package main

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/rpc"
)

// Bitrefill pays through an ERC-3009 TransferWithAuthorization, and the facilitator may not tell
// us the tx hash. USDC emits AuthorizationUsed(authorizer indexed, nonce indexed) on settlement,
// so we find the tx by that event, then sign the ExternalPurchaseCommitment over it.

var authorizationUsedTopic = crypto.Keccak256Hash([]byte("AuthorizationUsed(address,bytes32)"))

// entryToken is the token an outbox entry's authorization was signed over. Entries without one
// are Bitrefill's, which pays Base USDC.
func entryToken(e outboxEntry) (common.Address, error) {
	if e.Token == "" {
		if e.Provider == "" {
			return baseUSDC, nil
		}
		return common.Address{}, errors.New("outbox entry names no payment token")
	}
	if !common.IsHexAddress(e.Token) {
		return common.Address{}, errors.New("outbox entry has an invalid payment token")
	}
	return common.HexToAddress(e.Token), nil
}

type paymentChain interface {
	headerReader
	BlockNumber(ctx context.Context) (uint64, error)
	FilterLogs(ctx context.Context, q ethereum.FilterQuery) ([]types.Log, error)
	CallContract(ctx context.Context, msg ethereum.CallMsg, blockNumber *big.Int) ([]byte, error)
	TransactionReceipt(ctx context.Context, h common.Hash) (*types.Receipt, error)
}

var (
	authLogPollInterval = 3 * time.Second
	txLookupBudget      = 120 * time.Second
	outboxFlushBudget   = 10 * time.Second
)

const (
	authLogStartMargin = 20
	authSearchBlocks   = 3600
	authLogChunkMax    = 1000
	authLogChunkMin    = 10
	authExpirySlack    = 60

	expiredUnusedReason = "authorization expired unused; nothing was paid"
)

// authLogChunk is the eth_getLogs block span; it shrinks for the process when the RPC rejects a range.
var (
	authLogChunkMu sync.Mutex
	authLogChunk   uint64 = authLogChunkMax
)

func currentAuthLogChunk() uint64 {
	authLogChunkMu.Lock()
	defer authLogChunkMu.Unlock()
	return authLogChunk
}

// rememberAuthLogChunk keeps a span the RPC accepted after a range refusal.
func rememberAuthLogChunk(n uint64) {
	authLogChunkMu.Lock()
	defer authLogChunkMu.Unlock()
	if n < authLogChunk {
		authLogChunk = n
	}
}

// isLogRangeError matches providers' "block range too large" refusals, e.g. the public Base RPC's
// 413 {"code":-32614,"message":"eth_getLogs is limited to a 200 range"}.
func isLogRangeError(err error) bool {
	var he rpc.HTTPError
	if errors.As(err, &he) && he.StatusCode == http.StatusRequestEntityTooLarge {
		return true
	}
	var re rpc.Error
	if errors.As(err, &re) && re.ErrorCode() == -32614 {
		return true
	}
	m := strings.ToLower(err.Error())
	for _, s := range []string{"-32614", "range", "limited to", "too large"} {
		if strings.Contains(m, s) {
			return true
		}
	}
	return false
}

// findAuthorizationTx makes one pass over [fromBlock, min(latest, fromBlock+authSearchBlocks)].
func findAuthorizationTx(ctx context.Context, c paymentChain, usdc, payer common.Address, nonce [32]byte, fromBlock uint64) (common.Hash, bool, error) {
	latest, err := c.BlockNumber(ctx)
	if err != nil {
		return common.Hash{}, false, fmt.Errorf("read latest block: %w", err)
	}
	end := latest
	if cap := fromBlock + authSearchBlocks; cap < end {
		end = cap
	}
	topics := [][]common.Hash{{authorizationUsedTopic}, {common.BytesToHash(payer.Bytes())}, {common.Hash(nonce)}}
	chunk, shrunk := currentAuthLogChunk(), false
	for from := fromBlock; from <= end; {
		to := from + chunk - 1
		if to > end {
			to = end
		}
		logs, err := c.FilterLogs(ctx, ethereum.FilterQuery{
			FromBlock: new(big.Int).SetUint64(from), ToBlock: new(big.Int).SetUint64(to),
			Addresses: []common.Address{usdc}, Topics: topics,
		})
		if err != nil {
			if next := (to - from + 1) / 2; isLogRangeError(err) && ctx.Err() == nil && next >= authLogChunkMin {
				chunk, shrunk = next, true
				continue
			}
			return common.Hash{}, false, fmt.Errorf("filter logs: %w", err)
		}
		if shrunk {
			rememberAuthLogChunk(chunk)
			shrunk = false
		}
		from = to + 1
		for _, l := range logs {
			if !l.Removed {
				return l.TxHash, true, nil
			}
		}
	}
	return common.Hash{}, false, nil
}

func receiptAuthorizes(r *types.Receipt, usdc, payer common.Address, nonce [32]byte) bool {
	if r == nil {
		return false
	}
	for _, l := range r.Logs {
		if l != nil && l.Address == usdc && len(l.Topics) == 3 && l.Topics[0] == authorizationUsedTopic &&
			l.Topics[1] == common.BytesToHash(payer.Bytes()) && l.Topics[2] == common.Hash(nonce) {
			return true
		}
	}
	return false
}

// awaitPaymentTx polls for the payment tx until budget. A missing receipt or a failed search is
// retried, since load-balanced RPCs lag; only a revert is an error. lookupErr is the last such
// failure (RPC URL redacted) when the budget runs out without a find.
func awaitPaymentTx(ctx context.Context, c paymentChain, usdc, payer common.Address, nonce [32]byte, fromBlock uint64, hint common.Hash, budget time.Duration) (h common.Hash, found bool, lookupErr string, err error) {
	if hint != (common.Hash{}) {
		if r, err := c.TransactionReceipt(ctx, hint); err == nil && r != nil && receiptAuthorizes(r, usdc, payer, nonce) && r.Status == types.ReceiptStatusSuccessful {
			return hint, true, "", nil
		}
	}
	bctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	var last error
	for {
		h, ok, err := findAuthorizationTx(bctx, c, usdc, payer, nonce, fromBlock)
		if err == nil && ok {
			r, rerr := c.TransactionReceipt(bctx, h)
			switch {
			case rerr == nil && r != nil && r.Status != types.ReceiptStatusSuccessful:
				return common.Hash{}, false, "", fmt.Errorf("payment tx %s reverted", h)
			case rerr == nil && r != nil:
				return h, true, "", nil
			case rerr == nil:
				rerr = errors.New("no receipt")
			}
			err = fmt.Errorf("receipt for payment tx %s: %w", h, rerr)
		}
		if err != nil && bctx.Err() == nil {
			last = err
		}
		select {
		case <-bctx.Done():
			if ctx.Err() != nil {
				return common.Hash{}, false, "", ctx.Err()
			}
			if last != nil {
				return common.Hash{}, false, shortErr(last), nil
			}
			return common.Hash{}, false, "", nil
		case <-time.After(authLogPollInterval):
		}
	}
}

func requireSuccessful(ctx context.Context, c paymentChain, h common.Hash) error {
	r, err := c.TransactionReceipt(ctx, h)
	if err != nil {
		return fmt.Errorf("receipt for payment tx %s: %w", h, err)
	}
	if r == nil {
		return fmt.Errorf("receipt for payment tx %s: no receipt", h)
	}
	if r.Status != types.ReceiptStatusSuccessful {
		return fmt.Errorf("payment tx %s reverted", h)
	}
	return nil
}

var authorizationStateSelector = crypto.Keccak256([]byte("authorizationState(address,bytes32)"))[:4]

// authorizationUsed is the token's ERC-3009 authorizationState(payer, nonce): true once used or canceled.
func authorizationUsed(ctx context.Context, c paymentChain, usdc, payer common.Address, nonce [32]byte) (bool, error) {
	data := make([]byte, 0, 68)
	data = append(data, authorizationStateSelector...)
	data = append(data, common.LeftPadBytes(payer.Bytes(), 32)...)
	data = append(data, nonce[:]...)
	out, err := c.CallContract(ctx, ethereum.CallMsg{To: &usdc, Data: data}, nil)
	if err != nil {
		return false, fmt.Errorf("authorizationState: %w", err)
	}
	if len(out) != 32 {
		return false, fmt.Errorf("authorizationState: %d-byte result", len(out))
	}
	v := new(big.Int).SetBytes(out)
	if v.Sign() != 0 && v.Cmp(big.NewInt(1)) != 0 {
		return false, errors.New("authorizationState: result is not a bool")
	}
	return v.Sign() != 0, nil
}

// authorizationExpiredUnused reports whether e's authorization is past validBefore (plus slack) and
// the token says it was never used, so it can no longer move money. It needs no log search.
func authorizationExpiredUnused(ctx context.Context, c paymentChain, e outboxEntry) (bool, error) {
	now, err := chainNow(ctx, c)
	if err != nil {
		return false, err
	}
	if now <= e.ValidBefore+authExpirySlack {
		return false, nil
	}
	if !common.IsHexAddress(e.Payer) {
		return false, errors.New("outbox entry has an invalid payer")
	}
	nonce, err := parseNonce(e.Nonce)
	if err != nil {
		return false, err
	}
	usdc, err := entryToken(e)
	if err != nil {
		return false, err
	}
	used, err := authorizationUsed(ctx, c, usdc, common.HexToAddress(e.Payer), nonce)
	if err != nil {
		return false, err
	}
	return !used, nil
}

func parseNonce(s string) ([32]byte, error) {
	b, err := hexDecode32(s)
	if err != nil {
		return [32]byte{}, errors.New("outbox entry has an invalid nonce")
	}
	return b, nil
}

func hexDecode32(s string) ([32]byte, error) {
	var out [32]byte
	if len(s) != 66 || s[:2] != "0x" {
		return out, errors.New("bad length")
	}
	b := common.FromHex(s)
	if len(b) != 32 {
		return out, errors.New("bad hex")
	}
	copy(out[:], b)
	return out, nil
}

type flushEnv struct {
	dir         string
	chainID     int64
	chain       paymentChain
	facilitator string
	router      common.Address
	http        *http.Client
	keyFor      func(agentID string) (Signer, error)
	now         func() time.Time
}

func signEntry(ctx context.Context, s Signer, e *outboxEntry) error {
	tokHash, err := attributionTokenHash(e.AttributionToken)
	if err != nil {
		return err
	}
	txb, err := hexDecode32(e.TxHash)
	if err != nil {
		return errors.New("outbox entry has an invalid tx hash")
	}
	sig, err := signExternalPurchase(ctx, s, externalPurchaseCommitment{
		Payer: common.HexToAddress(e.Payer), TxHash: txb, InvoiceID: e.InvoiceID,
		BuyerAgentID: big.NewInt(e.BuyerAgentID), AttributionTokenHash: tokHash,
	}, e.ChainID)
	if err != nil {
		return err
	}
	e.BuyerSignature = sig
	return nil
}

// shortErr is err's text, RPC URL redacted, cut to 300 bytes: fit for LastError and tool output.
func shortErr(err error) string {
	m := redactRPCText(err)
	if len(m) > 300 {
		m = m[:300]
	}
	return m
}

const rpcURLMask = "<BASE_RPC_URL>"

// redactRPCText removes BASE_RPC_URL, which often carries an API key, from err's text. go-ethereum's
// HTTP transport returns a *url.Error that quotes the full URL.
func redactRPCText(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	var secrets []string
	var ue *url.Error
	if errors.As(err, &ue) {
		secrets = append(secrets, ue.URL)
	}
	if raw := strings.TrimSpace(os.Getenv("BASE_RPC_URL")); raw != "" {
		secrets = append(secrets, raw)
		if u, perr := url.Parse(raw); perr == nil {
			secrets = append(secrets, u.String(), u.Redacted(), u.EscapedPath(), u.Path, u.RawQuery)
			if u.User != nil {
				secrets = append(secrets, u.User.String())
				if pw, ok := u.User.Password(); ok {
					secrets = append(secrets, pw)
				}
			}
		}
	}
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, sec := range secrets {
		if len(sec) > 1 {
			msg = strings.ReplaceAll(msg, sec, rpcURLMask)
		}
	}
	return msg
}

// redactRPCErr is err with the RPC URL redacted, for errors returned to the caller.
func redactRPCErr(err error) error {
	if err == nil {
		return nil
	}
	return errors.New(redactRPCText(err))
}

// owns reports whether e was recorded by this deployment: same chain, facilitator and SplitRouter.
// Another signer on the same chain (say a mainnet-test one beside prod) shares the outbox dir, and
// reporting its entries here would sign for the wrong router and post to the wrong facilitator.
// An entry without these fields is not ours either.
func (env flushEnv) owns(e outboxEntry) bool {
	return e.ChainID == env.chainID && e.Facilitator != "" && strings.EqualFold(e.Facilitator, env.facilitator) &&
		env.router != (common.Address{}) && common.IsHexAddress(e.Router) && common.HexToAddress(e.Router) == env.router
}

func (env flushEnv) stamp(e *outboxEntry) {
	e.Facilitator = env.facilitator
	e.Router = env.router.Hex()
}

// advanceEntry takes one step and reports whether e changed. Every change is persisted, unless the
// stored entry moved on meanwhile; e then holds the stored entry.
func advanceEntry(ctx context.Context, env flushEnv, e *outboxEntry) bool {
	if !env.owns(*e) {
		return false
	}
	before := *e
	switch e.State {
	case stateAwaitingTx:
		advanceAwaiting(ctx, env, e)
	case stateReady:
		applyReport(e, sendReport(ctx, env.http, env.facilitator, *e), env.now().UTC())
	default:
		return false
	}
	changed := e.State != before.State || e.TxHash != before.TxHash || e.BuyerSignature != before.BuyerSignature ||
		e.LastError != before.LastError || e.Attempts != before.Attempts
	if changed {
		e.UpdatedAt = env.now().UTC()
		if _, err := updateOutboxEntry(env.dir, e); err != nil {
			e.LastError = "could not persist outbox entry: " + shortErr(err)
		}
	}
	return changed
}

func advanceAwaiting(ctx context.Context, env flushEnv, e *outboxEntry) {
	if !common.IsHexAddress(e.Payer) {
		e.LastError = "outbox entry has an invalid payer"
		return
	}
	payer := common.HexToAddress(e.Payer)
	nonce, err := parseNonce(e.Nonce)
	if err != nil {
		e.LastError = err.Error()
		return
	}
	usdc, err := entryToken(*e)
	if err != nil {
		e.LastError = err.Error()
		return
	}
	h, found, err := findAuthorizationTx(ctx, env.chain, usdc, payer, nonce, e.FromBlock)
	if err != nil || !found {
		expired, xerr := authorizationExpiredUnused(ctx, env.chain, *e)
		switch {
		case xerr == nil && expired:
			e.State = stateFailed
			e.LastError = expiredUnusedReason
		case err != nil:
			e.LastError = shortErr(err)
		case xerr != nil:
			e.LastError = shortErr(xerr)
		}
		return
	}
	if err := requireSuccessful(ctx, env.chain, h); err != nil {
		e.LastError = shortErr(err)
		return
	}
	e.TxHash = h.Hex()
	s, err := env.keyFor(strconv.FormatInt(e.BuyerAgentID, 10))
	if err != nil {
		e.LastError = "buyer key unavailable: " + shortErr(err)
		return
	}
	if s.Address() != payer {
		e.LastError = fmt.Sprintf("buyer key %s does not match payer %s", s.Address().Hex(), payer.Hex())
		return
	}
	if err := signEntry(ctx, s, e); err != nil {
		e.LastError = shortErr(err)
		return
	}
	e.State = stateReady
	e.LastError = ""
}

func flushOutbox(ctx context.Context, env flushEnv) []outboxEntry {
	_ = expireOutbox(env.dir, env.now().UTC())
	ctx, cancel := context.WithTimeout(ctx, outboxFlushBudget)
	defer cancel()
	es, _ := listOutbox(env.dir)
	for i := range es {
		if ctx.Err() != nil {
			break
		}
		if env.owns(es[i]) && (es[i].State == stateAwaitingTx || es[i].State == stateReady) {
			advanceEntry(ctx, env, &es[i])
		}
	}
	return es
}
