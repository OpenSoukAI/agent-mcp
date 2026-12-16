package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// The spend ledger backs MAX_PAYMENT_PER_DAY. Every attempt is recorded before it is signed, so
// neither a restart nor a second signer process on this machine resets the count. Each attempt has
// its own file, and only that attempt may take it back: retries of one payment can overlap. Two
// processes that record at once each see the other's file: both may refuse, neither overspends.

const spendWindow = 24 * time.Hour

// spendHealBudget bounds the chain reads that look for payments that never went through.
var spendHealBudget = 10 * time.Second

type spendRecord struct {
	ChainID int64  `json:"chainId"`
	Payer   string `json:"payer"`
	Nonce   string `json:"nonce"`
	Token   string `json:"token"`
	Amount  string `json:"amount"`
	// ValidBefore is the last second the authorization can move money; the window runs from it.
	ValidBefore int64 `json:"validBefore"`
	// Settled means the token reported the authorization used, so it is not asked again.
	Settled bool `json:"settled,omitempty"`
}

func (r spendRecord) freesAt() time.Time {
	return time.Unix(r.ValidBefore, 0).Add(spendWindow)
}

func (r spendRecord) amount() (*big.Int, error) {
	n, ok := new(big.Int).SetString(r.Amount, 10)
	if !ok || n.Sign() < 0 {
		return nil, fmt.Errorf("invalid payment amount %q", r.Amount)
	}
	return n, nil
}

// payment names the authorization r is an attempt at: it can move money once, however many
// attempts signed it. The token is part of it because the merchant's 402 chooses the token.
func (r spendRecord) payment() string {
	id := fmt.Sprintf("%d:%s:%s:%s", r.ChainID, common.HexToAddress(r.Token).Hex(), common.HexToAddress(r.Payer).Hex(), strings.ToLower(r.Nonce))
	return fmt.Sprintf("%x", crypto.Keccak256([]byte(id)))
}

// countedSpend is one payment with all its attempts: the largest amount and the latest deadline.
type countedSpend struct {
	spendRecord
	value *big.Int
	paths []string
}

// spendMu keeps one reservation's write and count apart from another's in this process.
var spendMu sync.Mutex

// spendDir is the sibling of the response directory, like the outbox.
func spendDir(home func() (string, error)) (string, error) {
	rd, err := responseDir(home)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(rd), "spending"), nil
}

// reserve counts rec against MAX_PAYMENT_PER_DAY, or refuses it. Call it before signing; call
// release only when no signature left this process. Attempts at one payment count once. dial is
// used only when the limit would refuse, to drop earlier payments that never went through.
func (p spendPolicy) reserve(ctx context.Context, rec spendRecord, dial func(context.Context) (paymentChain, func(), error)) (release func(), err error) {
	if p.maxPerDay == nil {
		return func() {}, nil
	}
	amt, err := rec.amount()
	if err != nil {
		return nil, err
	}
	if !common.IsHexAddress(rec.Token) {
		return nil, fmt.Errorf("invalid payment token %q", rec.Token)
	}
	if amt.Cmp(p.maxPerDay) > 0 {
		return nil, fmt.Errorf("live price %s is above MAX_PAYMENT_PER_DAY %s", amt, p.maxPerDay)
	}
	dir, err := spendDir(os.UserHomeDir)
	if err != nil {
		return nil, fmt.Errorf("MAX_PAYMENT_PER_DAY is set, but spending cannot be recorded: %w", err)
	}
	var attempt [8]byte
	if _, err := rand.Read(attempt[:]); err != nil {
		return nil, fmt.Errorf("MAX_PAYMENT_PER_DAY is set, but spending cannot be recorded: %w", err)
	}
	path := filepath.Join(dir, fmt.Sprintf("%s-%x.json", rec.payment(), attempt))

	spendMu.Lock()
	defer spendMu.Unlock()
	if err := writeSpendRecord(path, rec); err != nil {
		return nil, fmt.Errorf("MAX_PAYMENT_PER_DAY is set, but the payment cannot be recorded in %s: %w", dir, err)
	}
	release = func() { _ = os.Remove(path) }

	total, counted, err := p.spent(dir, rec.ChainID)
	if err == nil && total.Cmp(p.maxPerDay) > 0 && dropUnusedSpends(ctx, counted, dial) {
		total, _, err = p.spent(dir, rec.ChainID)
	}
	if err != nil {
		release()
		return nil, err
	}
	if total.Cmp(p.maxPerDay) > 0 {
		release()
		before, earlier, err := p.spent(dir, rec.ChainID)
		if err != nil {
			return nil, err
		}
		return nil, p.dailyLimitError(amt, before, earlier)
	}
	return release, nil
}

// spent sums the payments on chainID by this signer's wallets that still count, and deletes
// records whose window has passed. An unreadable record is an error: it may hide a payment.
func (p spendPolicy) spent(dir string, chainID int64) (*big.Int, map[string]*countedSpend, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("MAX_PAYMENT_PER_DAY is set, but %s cannot be read: %w", dir, err)
	}
	counted := map[string]*countedSpend{}
	for _, d := range ents {
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json") {
			continue
		}
		path := filepath.Join(dir, d.Name())
		data, err := os.ReadFile(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue // another signer process removed it
		}
		if err != nil {
			return nil, nil, fmt.Errorf("MAX_PAYMENT_PER_DAY is set, but %s cannot be read: %w", path, err)
		}
		var r spendRecord
		if err := json.Unmarshal(data, &r); err != nil {
			return nil, nil, corruptSpendError(path)
		}
		n, err := r.amount()
		if err != nil || !common.IsHexAddress(r.Payer) || !common.IsHexAddress(r.Token) {
			return nil, nil, corruptSpendError(path)
		}
		if !time.Now().Before(r.freesAt()) {
			_ = os.Remove(path)
			continue
		}
		if r.ChainID != chainID || !signerKeys.holds(common.HexToAddress(r.Payer)) {
			continue
		}
		c := counted[r.payment()]
		if c == nil {
			counted[r.payment()] = &countedSpend{spendRecord: r, value: n, paths: []string{path}}
			continue
		}
		c.paths = append(c.paths, path)
		c.ValidBefore = max(c.ValidBefore, r.ValidBefore)
		c.Settled = c.Settled || r.Settled
		if n.Cmp(c.value) > 0 {
			c.value, c.Amount = n, r.Amount
		}
	}
	total := new(big.Int)
	for _, c := range counted {
		total.Add(total, c.value)
	}
	return total, counted, nil
}

func corruptSpendError(path string) error {
	return fmt.Errorf("MAX_PAYMENT_PER_DAY is set, but the spending record %s is corrupt, so today's total is unknown. "+
		"Ask the user to check that file", path)
}

// dropUnusedSpends deletes payments whose authorization expired without moving money, and reports
// whether it deleted any. A payment it cannot check keeps counting.
func dropUnusedSpends(ctx context.Context, recs map[string]*countedSpend, dial func(context.Context) (paymentChain, func(), error)) bool {
	ctx, cancel := context.WithTimeout(ctx, spendHealBudget)
	defer cancel()
	var chain paymentChain
	dropped := false
	for _, r := range recs {
		if r.Settled || time.Now().Unix() <= r.ValidBefore+authExpirySlack {
			continue
		}
		if chain == nil {
			c, done, err := dial(ctx)
			if err != nil {
				return dropped
			}
			defer done()
			chain = c
		}
		nonce, err := parseNonce(r.Nonce)
		if err != nil {
			continue
		}
		// The chain's own clock decides: a fast local clock must not drop a live authorization.
		now, err := chainNow(ctx, chain)
		if err != nil || now <= r.ValidBefore+authExpirySlack {
			continue
		}
		used, err := authorizationUsed(ctx, chain, common.HexToAddress(r.Token), common.HexToAddress(r.Payer), nonce)
		if err != nil {
			continue
		}
		if used {
			r.Settled = true
			_ = writeSpendRecord(r.paths[0], r.spendRecord)
			continue
		}
		for _, path := range r.paths {
			if os.Remove(path) == nil {
				dropped = true
			}
		}
	}
	return dropped
}

func writeSpendRecord(path string, r spendRecord) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeEnvFileAtomic(path, data)
}

func (p spendPolicy) dailyLimitError(amt, spent *big.Int, earlier map[string]*countedSpend) error {
	var next time.Time
	for _, r := range earlier {
		if next.IsZero() || r.freesAt().Before(next) {
			next = r.freesAt()
		}
	}
	msg := fmt.Sprintf("this payment of %s would pass MAX_PAYMENT_PER_DAY %s: %s was already spent in the last 24 hours (USDC base units)",
		amt, p.maxPerDay, spent)
	if !next.IsZero() {
		msg += "; the next part frees up at " + next.UTC().Format(time.RFC3339)
	}
	return errors.New(msg + ". Tell the user: only they can raise the limit")
}
