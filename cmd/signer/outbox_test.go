package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

func testEntry(invoice string) outboxEntry {
	return outboxEntry{
		ChainID: 8453, InvoiceID: invoice, Payer: "0x1111111111111111111111111111111111111111",
		Nonce: "0x" + strings.Repeat("ab", 32), IdempotencyKey: "key-1", AttributionToken: "tok",
		TxHash: "0xdead", BuyerSignature: "0xsig", BuyerAgentID: 42, State: stateReady,
		CreatedAt: time.Now().UTC(), UpdatedAt: time.Now().UTC(),
	}
}

func TestOutboxDir_SiblingOfResponses(t *testing.T) {
	t.Setenv(responseDirEnv, "/a/b/responses")
	got, err := outboxDir(func() (string, error) { return "/h", nil })
	if err != nil || got != "/a/b/outbox" {
		t.Fatalf("got %q, %v", got, err)
	}
	t.Setenv(responseDirEnv, "")
	got, err = outboxDir(func() (string, error) { return "/h", nil })
	if err != nil || got != "/h/.config/opensouk/outbox" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestWriteOutboxEntry_AtomicAndPrivate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	e := testEntry("../x")
	if err := writeOutboxEntry(dir, e); err != nil {
		t.Fatal(err)
	}
	di, _ := os.Stat(dir)
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", di.Mode().Perm())
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("want 1 file, got %d", len(ents))
	}
	name := ents[0].Name()
	want := fmt.Sprintf("8453-%x.json", crypto.Keccak256([]byte("../x")))
	if name != want {
		t.Fatalf("name %q want %q", name, want)
	}
	fi, _ := os.Stat(filepath.Join(dir, name))
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("file mode %v", fi.Mode().Perm())
	}
	got, ok, err := readOutboxEntry(dir, 8453, "../x")
	if err != nil || !ok || got.InvoiceID != "../x" || got.BuyerAgentID != 42 || got.State != stateReady {
		t.Fatalf("roundtrip: %+v %v %v", got, ok, err)
	}
	if _, ok, err := readOutboxEntry(dir, 8453, "nope"); ok || err != nil {
		t.Fatalf("missing: %v %v", ok, err)
	}
}

func TestWriteOutboxEntry_TightensExistingDir(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := writeOutboxEntry(dir, testEntry("a")); err != nil {
		t.Fatal(err)
	}
	di, _ := os.Stat(dir)
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", di.Mode().Perm())
	}
}

func TestListOutbox_SkipsTmpAndReportsCorrupt(t *testing.T) {
	dir := t.TempDir()
	if err := writeOutboxEntry(dir, testEntry("a")); err != nil {
		t.Fatal(err)
	}
	os.WriteFile(filepath.Join(dir, "x.json.tmp"), []byte("{broken"), 0o600)
	os.WriteFile(filepath.Join(dir, "8453-bad.json"), []byte("{broken"), 0o600)
	es, errs := listOutbox(dir)
	if len(es) != 1 || len(errs) != 1 {
		t.Fatalf("entries %d errs %v", len(es), errs)
	}
	es, errs = listOutbox(filepath.Join(dir, "missing"))
	if len(es) != 0 || len(errs) != 0 {
		t.Fatalf("missing dir: %d %v", len(es), errs)
	}
}

func TestFindByIdempotencyKey(t *testing.T) {
	dir := t.TempDir()
	e := testEntry("a")
	writeOutboxEntry(dir, e)
	payer := common.HexToAddress(e.Payer)
	if got, ok, err := findByIdempotencyKey(dir, 8453, payer, "key-1"); err != nil || !ok || got.InvoiceID != "a" {
		t.Fatalf("match: %+v %v %v", got, ok, err)
	}
	for name, c := range map[string]struct {
		chain int64
		p     common.Address
		k     string
	}{
		"payer": {8453, common.HexToAddress("0x2222222222222222222222222222222222222222"), "key-1"},
		"chain": {1, payer, "key-1"},
		"key":   {8453, payer, "other"},
		"empty": {8453, payer, ""},
	} {
		if _, ok, _ := findByIdempotencyKey(dir, c.chain, c.p, c.k); ok {
			t.Fatalf("%s: matched", name)
		}
	}
	e2 := testEntry("b")
	e2.IdempotencyKey = ""
	writeOutboxEntry(dir, e2)
	if _, ok, _ := findByIdempotencyKey(dir, 8453, payer, ""); ok {
		t.Fatal("empty key matched")
	}
}

func TestSendReport_StatusMapping(t *testing.T) {
	cases := []struct {
		name   string
		status int
		body   string
		retry  bool
		want   string
	}{
		{"ok", 200, `{"status":"reported","purchaseId":17,"amountUsdc":"5250000","priceFlagged":false}`, false, "recorded"},
		{"400", 400, `{"error":"transaction reverted"}`, false, "rejected"},
		{"409", 409, `{"error":"already reported"}`, false, "rejected"},
		{"503", 503, `{}`, true, "queued"},
		{"429", 429, `{}`, false, "queued"},
		{"502", 502, `bad gateway`, false, "queued"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var got map[string]any
			var path string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				path = r.URL.Path
				json.NewDecoder(r.Body).Decode(&got)
				if c.retry {
					w.Header().Set("Retry-After", "15")
				}
				w.WriteHeader(c.status)
				w.Write([]byte(c.body))
			}))
			defer srv.Close()
			r := sendReport(context.Background(), srv.Client(), srv.URL, testEntry("inv"))
			if r.Outcome != c.want {
				t.Fatalf("outcome %q (%+v)", r.Outcome, r)
			}
			if path != "/external/purchase" {
				t.Fatalf("path %q", path)
			}
			if _, isNum := got["buyerAgentId"].(float64); !isNum || got["invoiceId"] != "inv" || got["txHash"] != "0xdead" || got["attributionToken"] != "tok" || got["buyerSignature"] != "0xsig" {
				t.Fatalf("body %v", got)
			}
			switch c.want {
			case "recorded":
				if r.PurchaseID != "17" || r.Status != "reported" || r.PriceFlagged == nil || *r.PriceFlagged {
					t.Fatalf("%+v", r)
				}
			case "rejected":
				if !strings.Contains(c.body, r.Error) || r.Error == "" {
					t.Fatalf("error %q", r.Error)
				}
			case "queued":
				if r.Error == "" {
					t.Fatalf("queued reason empty")
				}
			}
		})
	}
	t.Run("closed", func(t *testing.T) {
		srv := httptest.NewServer(http.NotFoundHandler())
		url := srv.URL
		srv.Close()
		r := sendReport(context.Background(), http.DefaultClient, url, testEntry("inv"))
		if r.Outcome != "queued" || r.Error == "" {
			t.Fatalf("%+v", r)
		}
	})
}

func TestApplyReport_Transitions(t *testing.T) {
	now := time.Now().UTC()
	f := false
	e := testEntry("a")
	applyReport(&e, reportOutcome{Outcome: "recorded", Status: "reported", PurchaseID: "17", PriceFlagged: &f}, now)
	if e.State != stateDone || e.PurchaseID != "17" || e.ReportStatus != "reported" || e.PriceFlagged == nil || !e.UpdatedAt.Equal(now) {
		t.Fatalf("%+v", e)
	}
	e = testEntry("a")
	applyReport(&e, reportOutcome{Outcome: "rejected", Error: "reverted"}, now)
	if e.State != stateFailed || e.LastError != "reverted" {
		t.Fatalf("%+v", e)
	}
	e = testEntry("a")
	applyReport(&e, reportOutcome{Outcome: "queued", Error: "http 503"}, now)
	if e.State != stateReady || e.Attempts != 1 || e.LastError != "http 503" {
		t.Fatalf("%+v", e)
	}
}

func TestExpireOutbox(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().UTC()
	mk := func(id string, st outboxState, age time.Duration) {
		e := testEntry(id)
		e.State = st
		e.CreatedAt = now.Add(-age)
		e.UpdatedAt = now.Add(-age)
		if err := writeOutboxEntry(dir, e); err != nil {
			t.Fatal(err)
		}
	}
	day := 24 * time.Hour
	mk("old-ready", stateReady, 31*day)
	mk("new-ready", stateReady, 29*day)
	mk("old-done", stateDone, 31*day)
	mk("old-await", stateAwaitingTx, 31*day)
	if err := expireOutbox(dir, now); err != nil {
		t.Fatal(err)
	}
	e, _, _ := readOutboxEntry(dir, 8453, "old-ready")
	if e.State != stateFailed || e.LastError != "gave up after 30 days" {
		t.Fatalf("%+v", e)
	}
	if e, _, _ := readOutboxEntry(dir, 8453, "new-ready"); e.State != stateReady {
		t.Fatalf("%+v", e)
	}
	if _, ok, _ := readOutboxEntry(dir, 8453, "old-done"); ok {
		t.Fatal("done entry kept")
	}
	if e, ok, _ := readOutboxEntry(dir, 8453, "old-await"); !ok || e.State != stateAwaitingTx {
		t.Fatalf("%+v", e)
	}
}

func TestFindByIdempotencyKey_FailsClosedOnUnreadableEntries(t *testing.T) {
	dir := t.TempDir()
	e := testEntry("a")
	payer := common.HexToAddress(e.Payer)
	os.WriteFile(filepath.Join(dir, "8453-bad.json"), []byte("{broken"), 0o600)
	if _, ok, err := findByIdempotencyKey(dir, 8453, payer, "key-1"); ok || err == nil {
		t.Fatalf("no match with corrupt file: ok=%v err=%v; want error", ok, err)
	}
	writeOutboxEntry(dir, e)
	if got, ok, err := findByIdempotencyKey(dir, 8453, payer, "key-1"); err != nil || !ok || got.InvoiceID != "a" {
		t.Fatalf("match beside corrupt file: %+v %v %v", got, ok, err)
	}
}

// Two writers in one process (get_bitrefill_order while pay_for_product waits) must not collide.
func TestWriteOutboxEntry_ConcurrentWriters(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			e := testEntry("same")
			e.Attempts = i
			if err := writeOutboxEntry(dir, e); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent write: %v", err)
	}
	es, lerrs := listOutbox(dir)
	if len(es) != 1 || len(lerrs) != 0 {
		t.Fatalf("entries %d errs %v", len(es), lerrs)
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 {
		t.Fatalf("leftover files: %d", len(ents))
	}
}

// A writer holding a stale copy must not overwrite a newer state.
func TestUpdateOutboxEntry_StaleCopyDoesNotRegress(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "outbox")
	if err := writeOutboxEntry(dir, testEntry("a")); err != nil {
		t.Fatal(err)
	}
	a, _, _ := readOutboxEntry(dir, 8453, "a")
	b := a
	a.State = stateDone
	if ok, err := updateOutboxEntry(dir, &a); err != nil || !ok {
		t.Fatalf("first update: %v %v", ok, err)
	}
	b.Attempts++
	b.LastError = "http 503"
	if ok, err := updateOutboxEntry(dir, &b); err != nil || ok {
		t.Fatalf("stale update applied: %v %v", ok, err)
	}
	if b.State != stateDone {
		t.Fatalf("stale copy not reloaded: %+v", b)
	}
	got, _, _ := readOutboxEntry(dir, 8453, "a")
	if got.State != stateDone || got.Attempts != 0 {
		t.Fatalf("on disk %+v", got)
	}
}
