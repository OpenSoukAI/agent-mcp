package main

import (
	"context"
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

// The spend ledger backs MAX_PAYMENT_PER_DAY. Every payment is recorded before it is signed, one
// file each, so neither a restart nor a second signer process on this machine resets the count.
// Two processes that record at once each see the other's file: both may refuse, neither overspends.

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

func (r spendRecord) fileName() string {
	id := fmt.Sprintf("%d:%s:%s", r.ChainID, strings.ToLower(r.Payer), strings.ToLower(r.Nonce))
	return fmt.Sprintf("%x.json", crypto.Keccak256([]byte(id)))
}

// spendMu keeps one reservation's write, count and undo apart from another's in this process.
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
// release only when no signature left this process. A retry with the same nonce counts once. dial
// is used only when the limit would refuse, to drop earlier payments that never went through.
func (p spendPolicy) reserve(ctx context.Context, rec spendRecord, dial func(context.Context) (paymentChain, func(), error)) (release func(), err error) {
	if p.maxPerDay == nil {
		return func() {}, nil
	}
	amt, err := rec.amount()
	if err != nil {
		return nil, err
	}
	if amt.Cmp(p.maxPerDay) > 0 {
		return nil, fmt.Errorf("live price %s is above MAX_PAYMENT_PER_DAY %s", amt, p.maxPerDay)
	}
	dir, err := spendDir(os.UserHomeDir)
	if err != nil {
		return nil, fmt.Errorf("MAX_PAYMENT_PER_DAY is set, but spending cannot be recorded: %w", err)
	}

	spendMu.Lock()
	defer spendMu.Unlock()
	path := filepath.Join(dir, rec.fileName())
	prev, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("MAX_PAYMENT_PER_DAY is set, but %s cannot be read: %w", path, err)
	}
	if prev != nil {
		var old spendRecord
		if err := json.Unmarshal(prev, &old); err != nil {
			return nil, corruptSpendError(path)
		}
		oldAmt, err := old.amount()
		if err != nil {
			return nil, corruptSpendError(path)
		}
		// One nonce moves money at most once, so the larger amount and later deadline cover both.
		if oldAmt.Cmp(amt) > 0 {
			rec.Amount = old.Amount
		}
		rec.ValidBefore = max(rec.ValidBefore, old.ValidBefore)
		rec.Settled = old.Settled
	}
	undo := func() {
		if prev == nil {
			_ = os.Remove(path)
			return
		}
		_ = writeEnvFileAtomic(path, prev)
	}
	if err := writeSpendRecord(dir, rec); err != nil {
		return nil, fmt.Errorf("MAX_PAYMENT_PER_DAY is set, but the payment cannot be recorded in %s: %w", dir, err)
	}

	total, counted, err := p.spent(dir, rec.ChainID)
	if err == nil && total.Cmp(p.maxPerDay) > 0 && dropUnusedSpends(ctx, dir, counted, dial) {
		total, counted, err = p.spent(dir, rec.ChainID)
	}
	if err != nil {
		undo()
		return nil, err
	}
	if total.Cmp(p.maxPerDay) > 0 {
		undo()
		return nil, p.dailyLimitError(rec, amt, total, counted)
	}
	return func() {
		spendMu.Lock()
		defer spendMu.Unlock()
		undo()
	}, nil
}

// spent sums the payments on chainID by this signer's wallets that still count, and deletes
// records whose window has passed. An unreadable record is an error: it may hide a payment.
func (p spendPolicy) spent(dir string, chainID int64) (*big.Int, []spendRecord, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("MAX_PAYMENT_PER_DAY is set, but %s cannot be read: %w", dir, err)
	}
	total := new(big.Int)
	var counted []spendRecord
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
		if err != nil || !common.IsHexAddress(r.Payer) {
			return nil, nil, corruptSpendError(path)
		}
		if !time.Now().Before(r.freesAt()) {
			_ = os.Remove(path)
			continue
		}
		if r.ChainID != chainID || !signerKeys.holds(common.HexToAddress(r.Payer)) {
			continue
		}
		total.Add(total, n)
		counted = append(counted, r)
	}
	return total, counted, nil
}

func corruptSpendError(path string) error {
	return fmt.Errorf("MAX_PAYMENT_PER_DAY is set, but the spending record %s is corrupt, so today's total is unknown. "+
		"Ask the user to check that file", path)
}

// dropUnusedSpends deletes records whose authorization expired without moving money, and reports
// whether it deleted any. A record it cannot check keeps counting.
func dropUnusedSpends(ctx context.Context, dir string, recs []spendRecord, dial func(context.Context) (paymentChain, func(), error)) bool {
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
		if err != nil || !common.IsHexAddress(r.Token) {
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
			_ = writeSpendRecord(dir, r)
			continue
		}
		if os.Remove(filepath.Join(dir, r.fileName())) == nil {
			dropped = true
		}
	}
	return dropped
}

func writeSpendRecord(dir string, r spendRecord) error {
	data, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return writeEnvFileAtomic(filepath.Join(dir, r.fileName()), data)
}

func (p spendPolicy) dailyLimitError(rec spendRecord, amt, total *big.Int, counted []spendRecord) error {
	var next time.Time
	before := new(big.Int).Set(total)
	for _, r := range counted {
		if strings.EqualFold(r.fileName(), rec.fileName()) {
			if n, err := r.amount(); err == nil {
				before.Sub(before, n)
			}
			continue
		}
		if next.IsZero() || r.freesAt().Before(next) {
			next = r.freesAt()
		}
	}
	msg := fmt.Sprintf("this payment of %s would pass MAX_PAYMENT_PER_DAY %s: %s was already spent in the last 24 hours (USDC base units)",
		amt, p.maxPerDay, before)
	if !next.IsZero() {
		msg += "; the next part frees up at " + next.UTC().Format(time.RFC3339)
	}
	return errors.New(msg + ". Tell the user: only they can raise the limit")
}
