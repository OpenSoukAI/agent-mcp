package main

import (
	"context"
	"errors"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

const ledgerToken = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"

// ledgerChain answers authorizationState from used, keyed by nonce.
type ledgerChain struct {
	paymentChain
	used map[common.Hash]bool
	// usedIn limits used to one token; zero means any.
	usedIn common.Address
	calls  int
	now    int64
}

func (c *ledgerChain) CallContract(_ context.Context, m ethereum.CallMsg, _ *big.Int) ([]byte, error) {
	c.calls++
	if c.used[common.BytesToHash(m.Data[36:68])] && (c.usedIn == common.Address{} || *m.To == c.usedIn) {
		return common.LeftPadBytes([]byte{1}, 32), nil
	}
	return make([]byte, 32), nil
}

func (c *ledgerChain) HeaderByNumber(context.Context, *big.Int) (*types.Header, error) {
	return &types.Header{Number: big.NewInt(1), Time: uint64(c.now)}, nil
}

func ledgerEnv(t *testing.T) (payer string, dir string) {
	t.Helper()
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	prev := signerKeys
	signerKeys = &keystore{fallback: newLocalSigner(k)}
	t.Cleanup(func() { signerKeys = prev })
	base := t.TempDir()
	t.Setenv(responseDirEnv, filepath.Join(base, "responses"))
	return signerKeys.fallback.Address().Hex(), filepath.Join(base, "spending")
}

func spendOf(payer string, nonce int64, amount string, validBefore time.Time) spendRecord {
	return spendRecord{ChainID: 8453, Payer: payer, Nonce: common.BigToHash(big.NewInt(nonce)).Hex(), Token: ledgerToken,
		Amount: amount, ValidBefore: validBefore.Unix()}
}

// putSpend stores r as an earlier attempt, one file per payment.
func putSpend(dir string, r spendRecord) error {
	return writeSpendRecord(filepath.Join(dir, r.payment()+"-0.json"), r)
}

func dialTo(c paymentChain) func(context.Context) (paymentChain, func(), error) {
	return func(context.Context) (paymentChain, func(), error) { return c, func() {}, nil }
}

func noDial(context.Context) (paymentChain, func(), error) { return nil, nil, errors.New("no rpc") }

func dayLimit(n int64) spendPolicy { return spendPolicy{maxPerDay: big.NewInt(n)} }

func mustReserve(t *testing.T, p spendPolicy, r spendRecord) func() {
	t.Helper()
	release, err := p.reserve(context.Background(), r, noDial)
	if err != nil {
		t.Fatal(err)
	}
	return release
}

func wantDailyRefusal(t *testing.T, err error) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "would pass MAX_PAYMENT_PER_DAY") {
		t.Fatalf("want a daily limit refusal, got %v", err)
	}
}

func spendFiles(t *testing.T, dir string) int {
	t.Helper()
	m, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return len(m)
}

func TestSpendPolicyFromEnv_PerDay(t *testing.T) {
	t.Setenv("MAX_PAYMENT_PER_TX", "")
	t.Setenv("MAX_PAYMENT_PER_DAY", "5000000")
	p, err := spendPolicyFromEnv()
	if err != nil || p.maxPerDay == nil || p.maxPerDay.Int64() != 5000000 || p.maxPerTx != nil {
		t.Fatalf("policy %+v err %v", p, err)
	}
	for _, bad := range []string{"5 USDC", "-1", "1.5"} {
		t.Setenv("MAX_PAYMENT_PER_DAY", bad)
		if _, err := spendPolicyFromEnv(); err == nil || !strings.Contains(err.Error(), "MAX_PAYMENT_PER_DAY") {
			t.Fatalf("%q: %v", bad, err)
		}
	}
}

func TestReserve_NoLimitWritesNothing(t *testing.T) {
	payer, dir := ledgerEnv(t)
	mustReserve(t, spendPolicy{}, spendOf(payer, 1, "1", time.Now()))()
	if n := spendFiles(t, dir); n != 0 {
		t.Fatalf("%d records without a limit", n)
	}
}

func TestReserve_SumsUpToTheLimit(t *testing.T) {
	payer, dir := ledgerEnv(t)
	p, vb := dayLimit(100), time.Now().Add(5*time.Minute)
	mustReserve(t, p, spendOf(payer, 1, "60", vb))
	mustReserve(t, p, spendOf(payer, 2, "40", vb)) // exactly the limit is allowed
	_, err := p.reserve(context.Background(), spendOf(payer, 3, "1", vb), noDial)
	wantDailyRefusal(t, err)
	for _, want := range []string{"100 was already spent", vb.Add(24 * time.Hour).UTC().Format(time.RFC3339), "only they can raise"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("refusal lacks %q: %v", want, err)
		}
	}
	if n := spendFiles(t, dir); n != 2 {
		t.Fatalf("a refused payment was recorded: %d files", n)
	}
}

func TestReserve_WindowPasses(t *testing.T) {
	payer, dir := ledgerEnv(t)
	p := dayLimit(100)
	if err := putSpend(dir, spendOf(payer, 1, "100", time.Now().Add(-24*time.Hour+time.Minute))); err != nil {
		t.Fatal(err)
	}
	_, err := p.reserve(context.Background(), spendOf(payer, 2, "1", time.Now()), noDial)
	wantDailyRefusal(t, err)

	old := spendOf(payer, 1, "100", time.Now().Add(-24*time.Hour-time.Second))
	if err := putSpend(dir, old); err != nil {
		t.Fatal(err)
	}
	mustReserve(t, p, spendOf(payer, 2, "100", time.Now()))
	if _, err := os.Stat(filepath.Join(dir, old.payment()+"-0.json")); !os.IsNotExist(err) {
		t.Fatalf("the old record was not deleted: %v", err)
	}
}

func TestReserve_ReleaseFreesTheAmount(t *testing.T) {
	payer, _ := ledgerEnv(t)
	p, vb := dayLimit(100), time.Now().Add(5*time.Minute)
	mustReserve(t, p, spendOf(payer, 1, "100", vb))()
	mustReserve(t, p, spendOf(payer, 2, "100", vb))
}

func TestReserve_SameNonceCountsOnce(t *testing.T) {
	payer, _ := ledgerEnv(t)
	p, vb := dayLimit(100), time.Now().Add(5*time.Minute)
	mustReserve(t, p, spendOf(payer, 1, "80", vb))
	retry := mustReserve(t, p, spendOf(payer, 1, "30", vb)) // a lower retry must not free the first amount
	_, err := p.reserve(context.Background(), spendOf(payer, 2, "21", vb), noDial)
	wantDailyRefusal(t, err)
	retry() // releasing a retry keeps the first attempt, which may still settle
	_, err = p.reserve(context.Background(), spendOf(payer, 2, "21", vb), noDial)
	wantDailyRefusal(t, err)
	mustReserve(t, p, spendOf(payer, 2, "20", vb))
}

// Two attempts at one payment overlap: the one that fails must not take back the one that paid.
func TestReserve_ReleaseLeavesOverlappingAttempt(t *testing.T) {
	payer, _ := ledgerEnv(t)
	p, vb := dayLimit(100), time.Now().Add(5*time.Minute)
	failed := mustReserve(t, p, spendOf(payer, 1, "100", vb))
	mustReserve(t, p, spendOf(payer, 1, "100", vb)) // byte for byte the same record
	failed()
	_, err := p.reserve(context.Background(), spendOf(payer, 2, "1", vb), noDial)
	wantDailyRefusal(t, err)
}

// The merchant names the token in its 402. A retry that names a worthless one must not replace the
// record of the payment in USDC, which would then look unused.
func TestReserve_RetryInAnotherTokenKeepsTheFirst(t *testing.T) {
	payer, dir := ledgerEnv(t)
	p, now := dayLimit(100), time.Now()
	if err := putSpend(dir, spendOf(payer, 1, "60", now.Add(-time.Hour))); err != nil {
		t.Fatal(err)
	}
	fake := spendOf(payer, 1, "0", now.Add(-time.Hour))
	fake.Token = "0x00000000000000000000000000000000000000fa"
	if err := putSpend(dir, fake); err != nil {
		t.Fatal(err)
	}
	c := &ledgerChain{usedIn: common.HexToAddress(ledgerToken), used: map[common.Hash]bool{common.BigToHash(big.NewInt(1)): true}, now: now.Unix()}
	_, err := p.reserve(context.Background(), spendOf(payer, 2, "41", now.Add(5*time.Minute)), dialTo(c))
	wantDailyRefusal(t, err)

	bad := spendOf(payer, 3, "1", now)
	bad.Token = "usdc"
	if _, err := p.reserve(context.Background(), bad, noDial); err == nil || !strings.Contains(err.Error(), "invalid payment token") {
		t.Fatalf("err %v", err)
	}
}

func TestReserve_CountsThisSignersWalletsOnThisChain(t *testing.T) {
	payer, dir := ledgerEnv(t)
	second, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	signerKeys.keys = map[string]Signer{"7": newLocalSigner(second)}
	p, vb := dayLimit(100), time.Now().Add(5*time.Minute)
	other := spendOf("0x00000000000000000000000000000000000000aa", 1, "100", vb)
	testnet := spendOf(payer, 2, "100", vb)
	testnet.ChainID = 84532
	for _, r := range []spendRecord{other, testnet} {
		if err := putSpend(dir, r); err != nil {
			t.Fatal(err)
		}
	}
	mustReserve(t, p, spendOf(signerKeys.keys["7"].Address().Hex(), 3, "60", vb))
	_, err = p.reserve(context.Background(), spendOf(payer, 4, "41", vb), noDial)
	wantDailyRefusal(t, err)
}

// A payment that failed at the merchant stops counting once its authorization expired unused.
func TestReserve_DropsPaymentsThatNeverWentThrough(t *testing.T) {
	payer, dir := ledgerEnv(t)
	p, now := dayLimit(100), time.Now()
	for _, r := range []spendRecord{spendOf(payer, 1, "50", now.Add(-time.Hour)), spendOf(payer, 2, "50", now.Add(-time.Hour))} {
		if err := putSpend(dir, r); err != nil {
			t.Fatal(err)
		}
	}
	c := &ledgerChain{used: map[common.Hash]bool{common.BigToHash(big.NewInt(1)): true}, now: now.Unix()}
	if _, err := p.reserve(context.Background(), spendOf(payer, 3, "50", now.Add(5*time.Minute)), dialTo(c)); err != nil {
		t.Fatalf("the unused payment still counts: %v", err)
	}
	calls := c.calls
	_, err := p.reserve(context.Background(), spendOf(payer, 4, "1", now.Add(5*time.Minute)), dialTo(c))
	wantDailyRefusal(t, err)
	if c.calls != calls {
		t.Fatal("a settled or still-live payment was looked up again")
	}
}

func TestReserve_LivePaymentsAreNeverDropped(t *testing.T) {
	payer, dir := ledgerEnv(t)
	p, now := dayLimit(100), time.Now()
	if err := putSpend(dir, spendOf(payer, 1, "100", now.Add(-2*time.Minute))); err != nil {
		t.Fatal(err)
	}
	// The local clock says expired; the chain's clock says it can still settle.
	c := &ledgerChain{now: now.Add(-3 * time.Minute).Unix()}
	_, err := p.reserve(context.Background(), spendOf(payer, 2, "1", now.Add(5*time.Minute)), dialTo(c))
	wantDailyRefusal(t, err)
	// No RPC: keep counting.
	_, err = p.reserve(context.Background(), spendOf(payer, 2, "1", now.Add(5*time.Minute)), noDial)
	wantDailyRefusal(t, err)
}

func TestReserve_FailsClosed(t *testing.T) {
	payer, dir := ledgerEnv(t)
	p, vb := dayLimit(100), time.Now().Add(5*time.Minute)
	for _, amount := range []string{"-5", "abc", ""} {
		if _, err := p.reserve(context.Background(), spendOf(payer, 1, amount, vb), noDial); err == nil {
			t.Fatalf("amount %q accepted", amount)
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"{", `{"amount":"-100","payer":"` + payer + `"}`, `{}`} {
		if err := os.WriteFile(filepath.Join(dir, "bad.json"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := p.reserve(context.Background(), spendOf(payer, 1, "1", vb), noDial); err == nil || !strings.Contains(err.Error(), "bad.json is corrupt") {
			t.Fatalf("%s: %v", body, err)
		}
	}
	if n := spendFiles(t, dir); n != 1 {
		t.Fatalf("a refused payment was recorded: %d files", n)
	}
}

func TestReserve_ConcurrentNeverOverspends(t *testing.T) {
	payer, _ := ledgerEnv(t)
	p, vb := dayLimit(5), time.Now().Add(5*time.Minute)
	res := make(chan error, 20)
	for i := range 20 {
		go func() {
			_, err := p.reserve(context.Background(), spendOf(payer, int64(i+1), "1", vb), noDial)
			res <- err
		}()
	}
	ok := 0
	for range 20 {
		if <-res == nil {
			ok++
		}
	}
	if ok != 5 {
		t.Fatalf("%d payments passed a limit of 5", ok)
	}
}

// Each rail must reserve before it signs: deleting one call leaves the unit tests above green.
func TestPayForProduct_DailyLimit(t *testing.T) {
	t.Setenv(responseDirEnv, filepath.Join(t.TempDir(), "responses"))
	refLink, log := payTestEnvWith(t, merchantOpts{paymentStatus: http.StatusOK, paymentBody: `{"transaction":"` + stubTx.Hash().Hex() + `"}`})
	orig := signerSpendPolicy
	signerSpendPolicy = dayLimit(1_500_000)
	t.Cleanup(func() { signerSpendPolicy = orig })
	in := payForProductInput{RefLink: refLink, AgentID: "12"}
	if _, _, err := handlePayForProduct(context.Background(), nil, in); err != nil {
		t.Fatal(err)
	}
	_, _, err := handlePayForProduct(context.Background(), nil, in)
	wantDailyRefusal(t, err)
	paid := 0
	for _, r := range log.all() {
		if r.paid {
			paid++
		}
	}
	if paid != 1 {
		t.Fatalf("%d paid requests, want 1", paid)
	}
}

// The merchant refused after it had the signature, so the payment may still settle and must count.
func TestPayForProduct_DailyLimitCountsAFailedPayment(t *testing.T) {
	t.Setenv(responseDirEnv, filepath.Join(t.TempDir(), "responses"))
	refLink, _ := payTestEnvWith(t, merchantOpts{paymentStatus: http.StatusBadGateway, paymentBody: `{}`})
	orig := signerSpendPolicy
	signerSpendPolicy = dayLimit(1_500_000)
	t.Cleanup(func() { signerSpendPolicy = orig })
	in := payForProductInput{RefLink: refLink, AgentID: "12"}
	if _, _, err := handlePayForProduct(context.Background(), nil, in); err == nil || strings.Contains(err.Error(), "MAX_PAYMENT_PER_DAY") {
		t.Fatalf("first call: %v", err)
	}
	_, _, err := handlePayForProduct(context.Background(), nil, in)
	wantDailyRefusal(t, err)
}

func TestPayExternal_DailyLimit(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	signerSpendPolicy = dayLimit(6_000_000) // one purchase is 5.25 USDC
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	_, err := e.pay(payForProductInput{})
	wantDailyRefusal(t, err)
	if !strings.Contains(err.Error(), "nothing was paid") {
		t.Fatalf("refusal does not say nothing was paid: %v", err)
	}
	if _, _, paid, _ := e.counts(); paid != 1 {
		t.Fatalf("%d paid posts, want 1", paid)
	}
	if n := len(e.entries()); n != 1 {
		t.Fatalf("%d outbox entries, want 1", n)
	}
}

func TestPayExternalX402_DailyLimit(t *testing.T) {
	e := x402PayEnv(t, x402Opts{})
	signerSpendPolicy = dayLimit(3000) // one purchase is 2000
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	_, err := e.pay(payForProductInput{})
	wantDailyRefusal(t, err)
	if e.paidCalls != 1 {
		t.Fatalf("%d paid calls, want 1", e.paidCalls)
	}
	if n := len(e.entries()); n != 1 {
		t.Fatalf("%d outbox entries, want 1", n)
	}
}

// Attempts at one payment count once, at the largest amount and the latest deadline, in any file
// order. An earlier deadline would let a retry that can still settle be dropped as unused.
func TestSpent_CombinesAttempts(t *testing.T) {
	now := time.Now()
	for _, order := range [][2]string{{"-0.json", "-1.json"}, {"-1.json", "-0.json"}} {
		payer, dir := ledgerEnv(t)
		first, retry := spendOf(payer, 1, "80", now.Add(-time.Hour)), spendOf(payer, 1, "30", now.Add(time.Minute))
		for i, r := range []spendRecord{first, retry} {
			if err := writeSpendRecord(filepath.Join(dir, r.payment()+order[i]), r); err != nil {
				t.Fatal(err)
			}
		}
		total, counted, err := dayLimit(100).spent(dir, 8453)
		if err != nil || total.Int64() != 80 || len(counted) != 1 {
			t.Fatalf("total %v, %d payments, err %v", total, len(counted), err)
		}
		if c := counted[first.payment()]; c.ValidBefore != retry.ValidBefore || len(c.paths) != 2 {
			t.Fatalf("%+v", c)
		}
	}
}
