package main

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// Bitrefill pays through an ERC-3009 TransferWithAuthorization, and the facilitator may not tell
// us the tx hash. USDC emits AuthorizationUsed(authorizer indexed, nonce indexed) on settlement,
// so we find the tx by that event, then sign the ExternalPurchaseCommitment over it.

var authorizationUsedTopic = crypto.Keccak256Hash([]byte("AuthorizationUsed(address,bytes32)"))

type paymentChain interface {
	headerReader
	BlockNumber(ctx context.Context) (uint64, error)
	FilterLogs(ctx context.Context, q ethereum.FilterQuery) ([]types.Log, error)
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
	authLogChunk       = 1000
	authExpirySlack    = 60

	expiredUnusedReason = "authorization expired unused; nothing was paid"
)

// findAuthorizationTx makes one pass over [fromBlock, min(latest, fromBlock+authSearchBlocks)].
func findAuthorizationTx(ctx context.Context, c paymentChain, payer common.Address, nonce [32]byte, fromBlock uint64) (common.Hash, bool, error) {
	latest, err := c.BlockNumber(ctx)
	if err != nil {
		return common.Hash{}, false, fmt.Errorf("read latest block: %w", err)
	}
	end := latest
	if cap := fromBlock + authSearchBlocks; cap < end {
		end = cap
	}
	topics := [][]common.Hash{{authorizationUsedTopic}, {common.BytesToHash(payer.Bytes())}, {common.Hash(nonce)}}
	for from := fromBlock; from <= end; from += authLogChunk {
		to := from + authLogChunk - 1
		if to > end {
			to = end
		}
		logs, err := c.FilterLogs(ctx, ethereum.FilterQuery{
			FromBlock: new(big.Int).SetUint64(from), ToBlock: new(big.Int).SetUint64(to),
			Addresses: []common.Address{baseUSDC}, Topics: topics,
		})
		if err != nil {
			return common.Hash{}, false, fmt.Errorf("filter logs: %w", err)
		}
		for _, l := range logs {
			if !l.Removed {
				return l.TxHash, true, nil
			}
		}
	}
	return common.Hash{}, false, nil
}

func receiptAuthorizes(r *types.Receipt, payer common.Address, nonce [32]byte) bool {
	if r == nil {
		return false
	}
	for _, l := range r.Logs {
		if l != nil && l.Address == baseUSDC && len(l.Topics) == 3 && l.Topics[0] == authorizationUsedTopic &&
			l.Topics[1] == common.BytesToHash(payer.Bytes()) && l.Topics[2] == common.Hash(nonce) {
			return true
		}
	}
	return false
}

func awaitPaymentTx(ctx context.Context, c paymentChain, payer common.Address, nonce [32]byte, fromBlock uint64, hint common.Hash, budget time.Duration) (common.Hash, bool, error) {
	if hint != (common.Hash{}) {
		if r, err := c.TransactionReceipt(ctx, hint); err == nil && r != nil && receiptAuthorizes(r, payer, nonce) && r.Status == types.ReceiptStatusSuccessful {
			return hint, true, nil
		}
	}
	bctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	for {
		h, ok, err := findAuthorizationTx(bctx, c, payer, nonce, fromBlock)
		if err == nil && ok {
			if err := requireSuccessful(bctx, c, h); err != nil {
				return common.Hash{}, false, err
			}
			return h, true, nil
		}
		select {
		case <-bctx.Done():
			if ctx.Err() != nil {
				return common.Hash{}, false, ctx.Err()
			}
			return common.Hash{}, false, nil
		case <-time.After(authLogPollInterval):
		}
	}
}

func requireSuccessful(ctx context.Context, c paymentChain, h common.Hash) error {
	r, err := c.TransactionReceipt(ctx, h)
	if err != nil {
		return fmt.Errorf("receipt for payment tx %s: %w", h, err)
	}
	if r.Status != types.ReceiptStatusSuccessful {
		return fmt.Errorf("payment tx %s reverted", h)
	}
	return nil
}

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
	_, found, err := findAuthorizationTx(ctx, c, common.HexToAddress(e.Payer), nonce, e.FromBlock)
	if err != nil {
		return false, err
	}
	return !found, nil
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

func shortErr(err error) string {
	m := err.Error()
	if len(m) > 300 {
		m = m[:300]
	}
	return m
}

// advanceEntry takes one step and reports whether e changed. Every change is persisted.
func advanceEntry(ctx context.Context, env flushEnv, e *outboxEntry) bool {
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
		if err := writeOutboxEntry(env.dir, *e); err != nil {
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
	h, found, err := findAuthorizationTx(ctx, env.chain, payer, nonce, e.FromBlock)
	if err != nil {
		e.LastError = shortErr(err)
		return
	}
	if !found {
		expired, err := authorizationExpiredUnused(ctx, env.chain, *e)
		switch {
		case err != nil:
			e.LastError = shortErr(err)
		case expired:
			e.State = stateFailed
			e.LastError = expiredUnusedReason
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
		if es[i].ChainID == env.chainID && (es[i].State == stateAwaitingTx || es[i].State == stateReady) {
			advanceEntry(ctx, env, &es[i])
		}
	}
	return es
}
