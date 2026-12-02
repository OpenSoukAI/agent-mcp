package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

type fakePaymentChain struct {
	mu         sync.Mutex
	logs       []types.Log
	receipts   map[common.Hash]*types.Receipt
	latest     uint64
	headerTime uint64
	queries    []ethereum.FilterQuery
	// receiptMisses makes the next n receipt reads answer NotFound, as a lagging RPC node does.
	receiptMisses int
	filterErr     error
}

func newFakePaymentChain() *fakePaymentChain {
	return &fakePaymentChain{receipts: map[common.Hash]*types.Receipt{}}
}

func (f *fakePaymentChain) HeaderByNumber(_ context.Context, _ *big.Int) (*types.Header, error) {
	return &types.Header{Time: f.headerTime, Number: new(big.Int).SetUint64(f.latest)}, nil
}

func (f *fakePaymentChain) BlockNumber(context.Context) (uint64, error) { return f.latest, nil }

func (f *fakePaymentChain) FilterLogs(_ context.Context, q ethereum.FilterQuery) ([]types.Log, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries = append(f.queries, q)
	if f.filterErr != nil {
		return nil, f.filterErr
	}
	var out []types.Log
	for _, l := range f.logs {
		if l.BlockNumber < q.FromBlock.Uint64() || l.BlockNumber > q.ToBlock.Uint64() {
			continue
		}
		if len(q.Addresses) == 1 && l.Address != q.Addresses[0] {
			continue
		}
		ok := len(l.Topics) == len(q.Topics)
		for i := 0; ok && i < len(q.Topics); i++ {
			if len(q.Topics[i]) == 1 && q.Topics[i][0] != l.Topics[i] {
				ok = false
			}
		}
		if ok {
			out = append(out, l)
		}
	}
	return out, nil
}

func (f *fakePaymentChain) TransactionReceipt(_ context.Context, h common.Hash) (*types.Receipt, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.receiptMisses > 0 {
		f.receiptMisses--
		return nil, ethereum.NotFound
	}
	r, ok := f.receipts[h]
	if !ok {
		return nil, ethereum.NotFound
	}
	return r, nil
}

var (
	testPayer = common.HexToAddress("0x1111111111111111111111111111111111111111")
	testNonce = [32]byte{0xab, 0xcd}
	testTx    = common.HexToHash("0x7777")
)

func authLog(payer common.Address, nonce [32]byte, block uint64, tx common.Hash) types.Log {
	return types.Log{
		Address: baseUSDC, BlockNumber: block, TxHash: tx,
		Topics: []common.Hash{authorizationUsedTopic, common.BytesToHash(payer.Bytes()), common.Hash(nonce)},
	}
}

func (f *fakePaymentChain) addPayment(block uint64, tx common.Hash, status uint64) {
	l := authLog(testPayer, testNonce, block, tx)
	f.logs = append(f.logs, l)
	f.receipts[tx] = &types.Receipt{Status: status, TxHash: tx, Logs: []*types.Log{&l}}
}

func TestFindAuthorizationTx_FiltersByPayerAndNonce(t *testing.T) {
	c := newFakePaymentChain()
	c.latest = 200
	other := [32]byte{0x01}
	c.logs = append(c.logs, authLog(testPayer, other, 150, common.HexToHash("0x1")))
	c.logs = append(c.logs, authLog(testPayer, testNonce, 160, testTx))
	h, ok, err := findAuthorizationTx(context.Background(), c, testPayer, testNonce, 100)
	if err != nil || !ok || h != testTx {
		t.Fatalf("got %s %v %v", h, ok, err)
	}
	q := c.queries[0]
	if len(q.Addresses) != 1 || q.Addresses[0] != baseUSDC || len(q.Topics) != 3 {
		t.Fatalf("bad query %+v", q)
	}
	if q.Topics[0][0] != authorizationUsedTopic || q.Topics[1][0] != common.BytesToHash(testPayer.Bytes()) || q.Topics[2][0] != common.Hash(testNonce) {
		t.Fatal("bad topics")
	}
	if authorizationUsedTopic != crypto.Keccak256Hash([]byte("AuthorizationUsed(address,bytes32)")) {
		t.Fatal("bad topic hash")
	}
}

func TestFindAuthorizationTx_ChunksAndCapsRange(t *testing.T) {
	c := newFakePaymentChain()
	c.latest = 100 + 5000
	_, ok, err := findAuthorizationTx(context.Background(), c, testPayer, testNonce, 100)
	if err != nil || ok {
		t.Fatalf("%v %v", ok, err)
	}
	want := [][2]uint64{{100, 1099}, {1100, 2099}, {2100, 3099}, {3100, 3700}}
	if len(c.queries) != len(want) {
		t.Fatalf("got %d queries", len(c.queries))
	}
	for i, w := range want {
		if c.queries[i].FromBlock.Uint64() != w[0] || c.queries[i].ToBlock.Uint64() != w[1] {
			t.Errorf("query %d = [%v,%v], want %v", i, c.queries[i].FromBlock, c.queries[i].ToBlock, w)
		}
	}
}

func TestAwaitPaymentTx_UsesVerifiedHint(t *testing.T) {
	c := newFakePaymentChain()
	c.latest = 200
	c.addPayment(150, testTx, types.ReceiptStatusSuccessful)
	h, ok, _, err := awaitPaymentTx(context.Background(), c, testPayer, testNonce, 100, testTx, time.Second)
	if err != nil || !ok || h != testTx {
		t.Fatalf("got %s %v %v", h, ok, err)
	}
	if len(c.queries) != 0 {
		t.Error("hint should skip the log search")
	}
}

func TestAwaitPaymentTx_IgnoresHintWithoutAuthorization(t *testing.T) {
	c := newFakePaymentChain()
	c.latest = 200
	bogus := common.HexToHash("0xbad")
	c.receipts[bogus] = &types.Receipt{Status: types.ReceiptStatusSuccessful, TxHash: bogus}
	c.addPayment(150, testTx, types.ReceiptStatusSuccessful)
	h, ok, _, err := awaitPaymentTx(context.Background(), c, testPayer, testNonce, 100, bogus, time.Second)
	if err != nil || !ok || h != testTx {
		t.Fatalf("got %s %v %v", h, ok, err)
	}
}

func TestAwaitPaymentTx_RevertedTxIsError(t *testing.T) {
	c := newFakePaymentChain()
	c.latest = 200
	c.addPayment(150, testTx, types.ReceiptStatusFailed)
	_, _, _, err := awaitPaymentTx(context.Background(), c, testPayer, testNonce, 100, common.Hash{}, time.Second)
	if err == nil {
		t.Fatal("want reverted error")
	}
}

func TestAwaitPaymentTx_TimesOutUnfound(t *testing.T) {
	old := authLogPollInterval
	authLogPollInterval = 10 * time.Millisecond
	defer func() { authLogPollInterval = old }()
	c := newFakePaymentChain()
	c.latest = 200
	h, ok, lookupErr, err := awaitPaymentTx(context.Background(), c, testPayer, testNonce, 100, common.Hash{}, 50*time.Millisecond)
	if err != nil || ok || h != (common.Hash{}) || lookupErr != "" {
		t.Fatalf("got %s %v %v", h, ok, err)
	}
	if len(c.queries) < 2 {
		t.Error("expected repeated polling")
	}
}

func expiryEntry() outboxEntry {
	e := testEntry("inv-1")
	e.ValidBefore = 1000
	e.FromBlock = 100
	e.Nonce = common.Hash(testNonce).Hex()
	e.State = stateAwaitingTx
	e.TxHash, e.BuyerSignature = "", ""
	return e
}

func TestAuthorizationExpiredUnused(t *testing.T) {
	c := newFakePaymentChain()
	c.latest = 200
	e := expiryEntry()
	c.headerTime = 1060
	if got, err := authorizationExpiredUnused(context.Background(), c, e); err != nil || got {
		t.Fatalf("at the slack boundary: %v %v", got, err)
	}
	c.headerTime = 1061
	if got, err := authorizationExpiredUnused(context.Background(), c, e); err != nil || !got {
		t.Fatalf("beyond, no log: %v %v", got, err)
	}
	c.logs = append(c.logs, authLog(testPayer, testNonce, 150, testTx))
	if got, err := authorizationExpiredUnused(context.Background(), c, e); err != nil || got {
		t.Fatalf("beyond, with log: %v %v", got, err)
	}
}

const (
	testRouter      = "0x2222222222222222222222222222222222222222"
	testFacilitator = "http://facilitator.test"
)

func flushTestEnv(t *testing.T, c paymentChain, signer Signer, facilitator string) flushEnv {
	t.Helper()
	t.Setenv("SPLIT_ROUTER_ADDRESS", testRouter)
	t.Setenv("CHAIN_ID", "8453")
	if facilitator == "" {
		facilitator = testFacilitator
	}
	return flushEnv{
		dir: filepath.Join(t.TempDir(), "outbox"), chainID: 8453, chain: c, facilitator: facilitator,
		router: common.HexToAddress(testRouter),
		http:   http.DefaultClient,
		keyFor: func(string) (Signer, error) { return signer, nil },
		now:    time.Now,
	}
}

func signerEntry(t *testing.T, s Signer) outboxEntry {
	e := expiryEntry()
	e.Payer = s.Address().Hex()
	e.AttributionToken = base64.RawURLEncoding.EncodeToString([]byte("raw-token-bytes"))
	e.Facilitator, e.Router = testFacilitator, testRouter
	return e
}

func TestAdvanceEntry_AwaitingToReadySigns(t *testing.T) {
	s := externalPurchaseTestSigner(t)
	c := newFakePaymentChain()
	c.latest = 200
	payer := s.Address()
	l := authLog(payer, testNonce, 150, testTx)
	c.logs = append(c.logs, l)
	c.receipts[testTx] = &types.Receipt{Status: types.ReceiptStatusSuccessful, TxHash: testTx, Logs: []*types.Log{&l}}
	env := flushTestEnv(t, c, s, "")
	e := signerEntry(t, s)
	if !advanceEntry(context.Background(), env, &e) {
		t.Fatal("expected change")
	}
	if e.State != stateReady || e.TxHash != testTx.Hex() || e.BuyerSignature == "" {
		t.Fatalf("bad entry %+v", e)
	}
	tokHash, _ := attributionTokenHash(e.AttributionToken)
	digest, err := computeExternalPurchaseDigest(externalPurchaseCommitment{
		Payer: s.Address(), TxHash: testTx, InvoiceID: e.InvoiceID, BuyerAgentID: big.NewInt(e.BuyerAgentID), AttributionTokenHash: tokHash,
	}, 8453, common.HexToAddress("0x2222222222222222222222222222222222222222"))
	if err != nil {
		t.Fatal(err)
	}
	sig := common.FromHex(e.BuyerSignature)
	sig[64] -= 27
	pub, err := crypto.SigToPub(digest, sig)
	if err != nil || crypto.PubkeyToAddress(*pub) != s.Address() {
		t.Fatalf("signature does not recover to the payer: %v", err)
	}
	got, ok, err := readOutboxEntry(env.dir, 8453, e.InvoiceID)
	if err != nil || !ok || got.State != stateReady || got.BuyerSignature != e.BuyerSignature {
		t.Fatalf("file not updated: %v %v %+v", err, ok, got)
	}
}

func TestAdvanceEntry_KeyMismatchStays(t *testing.T) {
	s := externalPurchaseTestSigner(t)
	other, _ := newLocalSignerFromHex("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")
	c := newFakePaymentChain()
	c.latest = 200
	l := authLog(s.Address(), testNonce, 150, testTx)
	c.logs = append(c.logs, l)
	c.receipts[testTx] = &types.Receipt{Status: types.ReceiptStatusSuccessful, TxHash: testTx, Logs: []*types.Log{&l}}
	env := flushTestEnv(t, c, other, "")
	e := signerEntry(t, s)
	advanceEntry(context.Background(), env, &e)
	if e.State != stateAwaitingTx || e.BuyerSignature != "" {
		t.Fatalf("must stay awaiting without signature: %+v", e)
	}
	if !containsAll(e.LastError, s.Address().Hex(), other.Address().Hex()) {
		t.Errorf("LastError = %q", e.LastError)
	}
}

func containsAll(s string, subs ...string) bool {
	s = strings.ToLower(s)
	for _, x := range subs {
		if !strings.Contains(s, strings.ToLower(x)) {
			return false
		}
	}
	return true
}

func TestAdvanceEntry_ExpiredUnusedFails(t *testing.T) {
	s := externalPurchaseTestSigner(t)
	c := newFakePaymentChain()
	c.latest = 200
	c.headerTime = 5000
	env := flushTestEnv(t, c, s, "")
	e := signerEntry(t, s)
	if !advanceEntry(context.Background(), env, &e) {
		t.Fatal("expected change")
	}
	if e.State != stateFailed || e.LastError != "authorization expired unused; nothing was paid" {
		t.Fatalf("bad entry %+v", e)
	}
}

func TestFlushOutbox_BoundedAndSkipsOtherChains(t *testing.T) {
	old := outboxFlushBudget
	outboxFlushBudget = 250 * time.Millisecond
	defer func() { outboxFlushBudget = old }()
	var mu sync.Mutex
	sent := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		sent++
		mu.Unlock()
		select {
		case <-time.After(200 * time.Millisecond):
		case <-r.Context().Done():
		}
		w.WriteHeader(500)
	}))
	defer srv.Close()
	s := externalPurchaseTestSigner(t)
	env := flushTestEnv(t, newFakePaymentChain(), s, srv.URL)
	for _, id := range []string{"a", "b", "c"} {
		e := testEntry(id)
		e.State = stateReady
		e.Facilitator, e.Router = srv.URL, testRouter
		if err := writeOutboxEntry(env.dir, e); err != nil {
			t.Fatal(err)
		}
	}
	other := testEntry("sepolia")
	other.ChainID = 84532
	done := testEntry("done")
	done.State = stateDone
	failed := testEntry("failed")
	failed.State = stateFailed
	for _, e := range []outboxEntry{other, done, failed} {
		if err := writeOutboxEntry(env.dir, e); err != nil {
			t.Fatal(err)
		}
	}
	start := time.Now()
	out := flushOutbox(context.Background(), env)
	if d := time.Since(start); d > 450*time.Millisecond {
		t.Fatalf("took %v", d)
	}
	if len(out) != 6 {
		t.Fatalf("got %d entries", len(out))
	}
	mu.Lock()
	defer mu.Unlock()
	if sent < 1 || sent > 2 {
		t.Errorf("sent %d reports", sent)
	}
	got, _, _ := readOutboxEntry(env.dir, 84532, "sepolia")
	if got.Attempts != 0 || got.State != stateReady {
		t.Errorf("other chain touched: %+v", got)
	}
}

func TestAwaitPaymentTx_ReceiptNotFoundThenFound(t *testing.T) {
	old := authLogPollInterval
	authLogPollInterval = 10 * time.Millisecond
	defer func() { authLogPollInterval = old }()
	c := newFakePaymentChain()
	c.latest = 200
	c.addPayment(150, testTx, types.ReceiptStatusSuccessful)
	c.receiptMisses = 1
	h, ok, _, err := awaitPaymentTx(context.Background(), c, testPayer, testNonce, 100, common.Hash{}, time.Second)
	if err != nil || !ok || h != testTx {
		t.Fatalf("a lagging receipt must be retried: %s %v %v", h, ok, err)
	}
}

// An entry recorded by another deployment on the same chain (other facilitator or SplitRouter),
// or one without those fields, is never reported by this one.
func TestFlushOutbox_SkipsOtherDeployments(t *testing.T) {
	var mu sync.Mutex
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		_ = json.NewDecoder(r.Body).Decode(&m)
		mu.Lock()
		sent = append(sent, m["invoiceId"].(string))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"status":"recorded","purchaseId":1}`))
	}))
	defer srv.Close()
	env := flushTestEnv(t, newFakePaymentChain(), externalPurchaseTestSigner(t), srv.URL)
	mk := func(id, fac, router string) {
		e := testEntry(id)
		e.Facilitator, e.Router = fac, router
		if err := writeOutboxEntry(env.dir, e); err != nil {
			t.Fatal(err)
		}
	}
	mk("mine", srv.URL, testRouter)
	mk("foreign-facilitator", "https://facilitator.other.example", testRouter)
	mk("foreign-router", srv.URL, "0x9999999999999999999999999999999999999999")
	mk("legacy", "", "")
	flushOutbox(context.Background(), env)
	mu.Lock()
	defer mu.Unlock()
	if len(sent) != 1 || sent[0] != "mine" {
		t.Fatalf("reported %v; want only mine", sent)
	}
	for _, id := range []string{"foreign-facilitator", "foreign-router", "legacy"} {
		if got, _, _ := readOutboxEntry(env.dir, 8453, id); got.State != stateReady || got.Attempts != 0 {
			t.Fatalf("%s touched: %+v", id, got)
		}
	}
}

func TestAwaitPaymentTx_ReturnsLastLookupError(t *testing.T) {
	old := authLogPollInterval
	authLogPollInterval = 10 * time.Millisecond
	defer func() { authLogPollInterval = old }()
	c := newFakePaymentChain()
	c.latest = 200
	c.filterErr = errors.New("query exceeds max block range 500")
	_, ok, lookupErr, err := awaitPaymentTx(context.Background(), c, testPayer, testNonce, 100, common.Hash{}, 50*time.Millisecond)
	if err != nil || ok || !strings.Contains(lookupErr, "max block range") {
		t.Fatalf("got ok=%v lookupErr=%q err=%v", ok, lookupErr, err)
	}
}

func TestRedactRPC(t *testing.T) {
	for _, raw := range []string{
		"https://base-mainnet.g.alchemy.com/v2/" + "SECRETKEY123",
		"https://rpc.example/?apikey=" + "SECRETKEY123",
		"https://user:" + "SECRETKEY123" + "@rpc.example/",
	} {
		t.Setenv("BASE_RPC_URL", raw)
		u, _ := url.Parse(raw)
		cases := []error{
			fmt.Errorf("filter logs: %w", &url.Error{Op: "Post", URL: u.Redacted(), Err: errors.New("EOF")}),
			fmt.Errorf("filter logs: %w", &url.Error{Op: "Post", URL: raw, Err: errors.New("EOF")}),
			errors.New("dial " + raw + " failed"),
		}
		for _, c := range cases {
			if got := shortErr(c); strings.Contains(got, "SECRETKEY123") {
				t.Fatalf("%s: %q", raw, got)
			}
			if got := redactRPCErr(c).Error(); strings.Contains(got, "SECRETKEY123") {
				t.Fatalf("%s: %q", raw, got)
			}
		}
	}
}
