package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/x402-foundation/x402/go/mechanisms/evm"
	x402types "github.com/x402-foundation/x402/go/types"
)

// ── router pins: the external branch must not change the router path ─────────

func TestPayForProduct_RouterOutputKeysUnchanged(t *testing.T) {
	t.Setenv(responseDirEnv, filepath.Join(t.TempDir(), "responses"))
	out := paySucceeding(t, "7")
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	var got []string
	for k := range m {
		got = append(got, k)
	}
	sort.Strings(got)
	want := []string{"content_type", "escrow_id", "latency_ms", "next_steps", "response", "response_bytes", "response_file", "settled_product_id", "tx_hash"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Fatalf("router output keys changed:\n got %v\nwant %v", got, want)
	}
}

func TestPayForProduct_RouterMakesNoRefLinkCall(t *testing.T) {
	base := t.TempDir()
	t.Setenv(responseDirEnv, filepath.Join(base, "responses"))
	if stubTxErr != nil {
		t.Fatal(stubTxErr)
	}
	refLink, log := payTestEnvWith(t, merchantOpts{paymentStatus: http.StatusOK, paymentBody: `{"transaction":"` + stubTx.Hash().Hex() + `"}`})
	_, out, err := handlePayForProduct(context.Background(), nil, payForProductInput{RefLink: refLink, AgentID: "7"})
	if err != nil || out.EscrowID != "4242" {
		t.Fatalf("router purchase: err=%v out=%+v", err, out)
	}
	for _, p := range log.allPaths() {
		if strings.HasPrefix(p, "/r/") || strings.HasPrefix(p, "/x402/") || p == "/external/purchase" {
			t.Fatalf("router path made a call it never made before: %s (all: %v)", p, log.allPaths())
		}
	}
	if _, err := os.Stat(filepath.Join(base, "outbox")); !os.IsNotExist(err) {
		t.Fatalf("router path touched the outbox dir: %v", err)
	}
}

// ── external (Bitrefill) path ───────────────────────────────────────────────

const (
	extSlug       = "amazon_com-usa"
	extPkg        = "5"
	extInvoice    = "75b1204f-8b36-42bf-a84b-2296d03195e0"
	extSession    = "sess-SECRET-ext-0001"
	extRouter     = "0x2222222222222222222222222222222222222222"
	extRegistry   = "0x3333333333333333333333333333333333333333"
	extPaidAmount = "5250000"
)

// extChainClockAhead puts the stub chain's clock an hour ahead of the host, so a test can tell
// which clock validBefore was taken from.
const extChainClockAhead = 3600

var extTxHash = common.HexToHash("0xabababababababababababababababababababababababababababababababab")

type extOpts struct {
	signer        Signer // default: a fresh local key
	chainID       string // CHAIN_ID; default 8453
	tokChain      int64  // token chain; default 8453
	productID     string // token product id; default the derived Bitrefill id
	rBody         string // /r 200 body; default the external settlement
	owner, wallet *common.Address
	mutate402     func(string) string
	payStatus     int // paid POST status; default 200
	createStatus  int // default 200
	createBody    string
	noLog         bool
	facilitator   func(n int) (int, string) // n is 1-based
	status        func(e *extEnv) string    // status body; default delivered
	statusCode    int                       // status route HTTP code; default 200
	inspectOnPaid func(e *extEnv)
	rpcPath       string         // BASE_RPC_URL path; default /rpc
	rpcDeadAfter  bool           // once paid, the RPC drops every connection
	facRetryAfter string         // Retry-After on a facilitator 503
	create401     int            // invoice creates answered 401 before the normal reply; -1 always
	status401     int            // status reads answered 401 before the normal reply; -1 always
	usdc          common.Address // token of the AuthorizationUsed log; default Base USDC
	routerToken   common.Address // SplitRouter.usdc(); default usdc
	tokenName     string         // token name(); default "USD Coin"; "-" reverts
}

type extEnv struct {
	t       *testing.T
	srv     *httptest.Server
	refLink string
	rawTok  string
	key     *ecdsa.PrivateKey
	signer  Signer
	base    string
	opts    extOpts

	mu                                           sync.Mutex
	bitrefillCalls, creates, paidPosts, facCalls int
	statusCalls                                  int
	createHeaders, paidHeaders                   http.Header
	paidHeader                                   string
	payer                                        common.Address
	nonce                                        common.Hash
	paid                                         bool
	facBodies                                    []map[string]any
	signIns                                      int
	create401Left, status401Left                 int
	sleeps                                       []time.Duration
	tokenCalls                                   []string
}

// unauthorized answers 401 while *left is nonzero; -1 never runs out.
func (e *extEnv) unauthorized(w http.ResponseWriter, left *int) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if *left == 0 {
		return false
	}
	if *left > 0 {
		*left--
	}
	w.WriteHeader(http.StatusUnauthorized)
	_, _ = w.Write([]byte(`{"error_code":"UNAUTHORIZED"}`))
	return true
}

func (e *extEnv) outbox() string { return filepath.Join(e.base, "outbox") }

func (e *extEnv) counts() (bitrefill, creates, paid, fac int) {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.bitrefillCalls, e.creates, e.paidPosts, e.facCalls
}

func (e *extEnv) entries() []outboxEntry {
	es, errs := listOutbox(e.outbox())
	if len(errs) > 0 {
		e.t.Fatalf("outbox: %v", errs)
	}
	return es
}

func (e *extEnv) onlyEntry() outboxEntry {
	es := e.entries()
	if len(es) != 1 {
		e.t.Fatalf("want 1 outbox entry, got %d", len(es))
	}
	return es[0]
}

func externalPayEnv(t *testing.T, opts extOpts) *extEnv {
	t.Helper()
	e := &extEnv{t: t, opts: opts, base: t.TempDir()}
	if opts.signer == nil {
		k, err := crypto.GenerateKey()
		if err != nil {
			t.Fatal(err)
		}
		e.key = k
		opts.signer = newLocalSigner(k)
		e.opts.signer = opts.signer
	}
	e.signer = opts.signer
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	settlement := `{"mode":"external","provider":"bitrefill","productSlug":"` + extSlug + `","packageValue":"` + extPkg +
		`","settlementAddresses":["` + brPayTo + `"],"affiliateId":"opensouk","affiliateHeader":"X-Bitrefill-Affiliate-Id","invoiceUrl":""}`
	rBody := opts.rBody
	if rBody == "" {
		rBody = `{"settlement":` + settlement + `}`
	}

	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		opts := e.opts
		if strings.HasPrefix(r.URL.Path, "/x402/") {
			e.bitrefillCalls++
		}
		e.mu.Unlock()
		switch {
		case r.URL.Path == "/.well-known/opensouk":
			_, _ = w.Write([]byte(`{"attestationPubKey":"` + hexKey(pub) + `"}`))
		case strings.HasPrefix(r.URL.Path, "/r/"):
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(rBody))
		case r.URL.Path == "/x402/connect":
			if r.Header.Get("SIGN-IN-WITH-X") == "" {
				w.WriteHeader(http.StatusPaymentRequired)
				_, _ = w.Write(brRewrite(brFixture(t, "connect-402.json"), e.srv))
				return
			}
			e.mu.Lock()
			e.signIns++
			e.mu.Unlock()
			_, _ = w.Write([]byte(`{"token":"` + extSession + `","expires_in":7200}`))
		case r.URL.Path == "/x402/invoice/create":
			e.mu.Lock()
			e.creates++
			e.createHeaders = r.Header.Clone()
			e.mu.Unlock()
			if e.unauthorized(w, &e.create401Left) {
				return
			}
			if opts.createStatus != 0 && opts.createStatus != http.StatusOK {
				w.WriteHeader(opts.createStatus)
				_, _ = w.Write([]byte(opts.createBody))
				return
			}
			_, _ = w.Write(brFixture(t, "invoice-create.json"))
		case r.URL.Path == "/x402/invoice/pay" && r.Header.Get("PAYMENT-SIGNATURE") == "":
			body := string(brFixture(t, "invoice-pay-402.json"))
			if opts.mutate402 != nil {
				body = opts.mutate402(body)
			}
			w.WriteHeader(http.StatusPaymentRequired)
			_, _ = w.Write([]byte(body))
		case r.URL.Path == "/x402/invoice/pay":
			h := r.Header.Get("PAYMENT-SIGNATURE")
			var p struct {
				Payload struct {
					Authorization struct {
						From  string `json:"from"`
						Nonce string `json:"nonce"`
					} `json:"authorization"`
				} `json:"payload"`
			}
			_ = decodeX402Header(h, &p)
			e.mu.Lock()
			e.paidPosts++
			e.paidHeader = h
			e.paidHeaders = r.Header.Clone()
			e.payer = common.HexToAddress(p.Payload.Authorization.From)
			e.nonce = common.HexToHash(p.Payload.Authorization.Nonce)
			e.paid = true
			e.mu.Unlock()
			if opts.inspectOnPaid != nil {
				opts.inspectOnPaid(e)
			}
			st := opts.payStatus
			if st == 0 {
				st = http.StatusOK
			}
			w.WriteHeader(st)
			_, _ = w.Write([]byte(`{}`))
		case r.URL.Path == "/x402/invoice/status":
			e.mu.Lock()
			e.statusCalls++
			e.mu.Unlock()
			if e.unauthorized(w, &e.status401Left) {
				return
			}
			if opts.statusCode != 0 {
				w.WriteHeader(opts.statusCode)
				return
			}
			if opts.status != nil {
				_, _ = w.Write([]byte(opts.status(e)))
				return
			}
			_, _ = w.Write(brFixture(t, "status-delivered.json"))
		case r.URL.Path == "/external/purchase":
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			e.mu.Lock()
			e.facCalls++
			n := e.facCalls
			e.facBodies = append(e.facBodies, m)
			e.mu.Unlock()
			st, body := http.StatusOK, `{"status":"recorded","purchaseId":17,"priceFlagged":false}`
			if opts.facilitator != nil {
				st, body = opts.facilitator(n)
			}
			if st == http.StatusServiceUnavailable && opts.facRetryAfter != "" {
				w.Header().Set("Retry-After", opts.facRetryAfter)
			}
			w.WriteHeader(st)
			_, _ = w.Write([]byte(body))
		case strings.HasPrefix(r.URL.Path, "/rpc"):
			e.mu.Lock()
			dead := e.paid && e.opts.rpcDeadAfter
			e.mu.Unlock()
			if dead {
				if hj, ok := w.(http.Hijacker); ok {
					if c, _, err := hj.Hijack(); err == nil {
						c.Close()
						return
					}
				}
			}
			e.serveRPC(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(e.srv.Close)

	tok := validTestToken()
	tok.MerchantEndpoint = ""
	tok.ChainID = 8453
	if opts.tokChain != 0 {
		tok.ChainID = opts.tokChain
	}
	tok.ProductID = normalizeHex32(externalProductID("bitrefill", extSlug, extPkg))
	if opts.productID != "" {
		tok.ProductID = opts.productID
	}
	tok.SetupURL = e.srv.URL + "/.well-known/opensouk"
	e.rawTok = signTestToken(t, priv, tok)
	e.refLink = e.srv.URL + "/r/" + e.rawTok

	chain := opts.chainID
	if chain == "" {
		chain = "8453"
	}
	t.Setenv("CHAIN_ID", chain)
	t.Setenv("ATTESTATION_ORIGIN", e.srv.URL)
	t.Setenv("BITREFILL_API_ORIGIN", e.srv.URL)
	t.Setenv("FACILITATOR_ORIGIN", e.srv.URL)
	rpcPath := opts.rpcPath
	if rpcPath == "" {
		rpcPath = "/rpc"
	}
	t.Setenv("BASE_RPC_URL", e.srv.URL+rpcPath)
	t.Setenv("SPLIT_ROUTER_ADDRESS", extRouter)
	t.Setenv("AGENT_REGISTRY_ADDRESS", extRegistry)
	t.Setenv(responseDirEnv, filepath.Join(e.base, "responses"))
	t.Setenv("BITREFILL_DELIVERY_WAIT", "2s")

	resetExtGlobals(t)
	e.create401Left, e.status401Left = opts.create401, opts.status401
	reportRetrySleep = func(ctx context.Context, d time.Duration) error {
		e.mu.Lock()
		e.sleeps = append(e.sleeps, d)
		e.mu.Unlock()
		return ctx.Err()
	}
	prev := signerKeys
	signerKeys = &keystore{fallback: opts.signer}
	t.Cleanup(func() { signerKeys = prev })
	return e
}

func resetExtGlobals(t *testing.T) {
	t.Helper()
	pa, tb, fb, dp, rr := authLogPollInterval, txLookupBudget, outboxFlushBudget, deliveryPollInterval, reportRetryInterval
	authLogPollInterval, txLookupBudget, outboxFlushBudget = 10*time.Millisecond, 300*time.Millisecond, time.Second
	deliveryPollInterval, reportRetryInterval = 20*time.Millisecond, 50*time.Millisecond
	reset := func() {
		bitrefillSessionMu.Lock()
		bitrefillSessions = map[string]bitrefillSession{}
		bitrefillSessionMu.Unlock()
		pubKeyCacheMu.Lock()
		pubKeyCache = map[string]string{}
		pubKeySetCache = map[string]map[uint8]string{}
		pubKeyCacheMu.Unlock()
		routerTokenMu.Lock()
		routerTokenCache = map[string]common.Address{}
		routerTokenMu.Unlock()
	}
	reset()
	orig := signerSpendPolicy
	signerSpendPolicy = spendPolicy{}
	origSleep := reportRetrySleep
	resetAuthLogChunk(t)
	t.Cleanup(func() {
		reset()
		signerSpendPolicy = orig
		reportRetrySleep = origSleep
		authLogPollInterval, txLookupBudget, outboxFlushBudget, deliveryPollInterval, reportRetryInterval = pa, tb, fb, dp, rr
	})
}

func (e *extEnv) authLog() *types.Log {
	e.mu.Lock()
	defer e.mu.Unlock()
	usdc := e.opts.usdc
	if usdc == (common.Address{}) {
		usdc = baseUSDC
	}
	return &types.Log{
		Address:     usdc,
		Topics:      []common.Hash{authorizationUsedTopic, common.BytesToHash(e.payer.Bytes()), e.nonce},
		Data:        []byte{},
		BlockNumber: 1001,
		TxHash:      extTxHash,
		BlockHash:   common.HexToHash("0x01"),
	}
}

func (e *extEnv) serveRPC(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     any               `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	body, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad rpc", 400)
		return
	}
	reply := func(result any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	remarshal := func(v interface{ MarshalJSON() ([]byte, error) }) map[string]any {
		raw, err := v.MarshalJSON()
		if err != nil {
			e.t.Errorf("marshal: %v", err)
		}
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		return m
	}
	e.mu.Lock()
	paid, noLog := e.paid, e.opts.noLog
	e.mu.Unlock()
	switch req.Method {
	case "eth_chainId":
		reply("0x2105")
	case "eth_blockNumber":
		reply("0x3e8")
	case "eth_getBlockByNumber":
		h := &types.Header{Number: big.NewInt(1000), Time: uint64(time.Now().Unix() + extChainClockAhead), Difficulty: big.NewInt(0), GasLimit: 30_000_000}
		reply(remarshal(h))
	case "eth_call":
		var call struct {
			Data  string `json:"data"`
			Input string `json:"input"`
		}
		_ = json.Unmarshal(req.Params[0], &call)
		d := call.Input
		if d == "" {
			d = call.Data
		}
		if tm, err := tokenReadABI.MethodById(common.FromHex(d)[:4]); err == nil {
			e.mu.Lock()
			e.tokenCalls = append(e.tokenCalls, tm.Name)
			rt, name := e.opts.routerToken, e.opts.tokenName
			if rt == (common.Address{}) {
				rt = e.opts.usdc
			}
			if rt == (common.Address{}) {
				rt = baseUSDC
			}
			e.mu.Unlock()
			if tm.Name == "usdc" {
				out, _ := tm.Outputs.Pack(rt)
				reply("0x" + common.Bytes2Hex(out))
				return
			}
			if name == "-" {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{"code": 3, "message": "execution reverted"}})
				return
			}
			if name == "" {
				name = "USD Coin"
			}
			out, _ := tm.Outputs.Pack(name)
			reply("0x" + common.Bytes2Hex(out))
			return
		}
		m, err := identityRegistryABI.MethodById(common.FromHex(d)[:4])
		if err != nil {
			reply("0x")
			return
		}
		addr := e.signer.Address()
		if m.Name == "ownerOf" && e.opts.owner != nil {
			addr = *e.opts.owner
		}
		if m.Name == "getAgentWallet" {
			addr = common.Address{}
			if e.opts.wallet != nil {
				addr = *e.opts.wallet
			}
		}
		out, _ := m.Outputs.Pack(addr)
		reply("0x" + common.Bytes2Hex(out))
	case "eth_getLogs":
		if !paid || noLog {
			reply([]any{})
			return
		}
		reply([]any{remarshal(e.authLog())})
	case "eth_getTransactionReceipt":
		if !paid || noLog {
			reply(nil)
			return
		}
		rc := &types.Receipt{Status: types.ReceiptStatusSuccessful, CumulativeGasUsed: 21000, TxHash: extTxHash,
			BlockHash: common.HexToHash("0x01"), BlockNumber: big.NewInt(1001), Logs: []*types.Log{e.authLog()}}
		reply(remarshal(rc))
	default:
		reply(nil)
	}
}

func (e *extEnv) pay(in payForProductInput) (payForProductOutput, error) {
	e.t.Helper()
	in.RefLink = e.refLink
	if in.AgentID == "" {
		in.AgentID = "7"
	}
	_, out, err := handlePayForProduct(context.Background(), nil, in)
	return out, err
}

func outKeys(t *testing.T, out payForProductOutput) map[string]any {
	t.Helper()
	raw, err := json.Marshal(out)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	return m
}

func TestPayExternal_HappyPath(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.SettlementMode != "external" || out.InvoiceID != extInvoice || out.AmountUSDC != extPaidAmount ||
		out.PaymentStatus != "settled" || out.OrderStatus != "delivered" || out.ReportStatus != "recorded" || out.PurchaseID != "17" {
		t.Fatalf("output: %+v", out)
	}
	if out.TxHash != extTxHash.Hex() {
		t.Fatalf("tx_hash %q", out.TxHash)
	}
	if out.Response != `{"code":"TEST-CODE-0000","pin":"1234"}` || out.ContentType != "application/json" || out.ResponseBytes != len(out.Response) {
		t.Fatalf("response %q (%d) %q", out.Response, out.ResponseBytes, out.ContentType)
	}
	saved, err := os.ReadFile(out.ResponseFile)
	if err != nil || strings.TrimSpace(string(saved)) != strings.TrimSpace(string(brFixture(t, "status-delivered.json"))) {
		t.Fatalf("response_file %q: %v %q", out.ResponseFile, err, saved)
	}
	m := outKeys(t, out)
	for _, k := range []string{"escrow_id", "settled_product_id"} {
		if _, ok := m[k]; ok {
			t.Fatalf("external output carries %s", k)
		}
	}
	if strings.Contains(out.NextSteps, "escrow_id") || strings.Contains(out.NextSteps, "vote") {
		t.Fatalf("next_steps mentions votes/escrow: %s", out.NextSteps)
	}
	if en := e.onlyEntry(); en.State != stateDone {
		t.Fatalf("entry state %s", en.State)
	}
	if len(e.facBodies) != 1 {
		t.Fatalf("facilitator calls %d", len(e.facBodies))
	}
	fb := e.facBodies[0]
	if fb["buyerAgentId"] != float64(7) || fb["invoiceId"] != extInvoice || fb["txHash"] != extTxHash.Hex() || fb["attributionToken"] != e.rawTok {
		t.Fatalf("report body: %v", fb)
	}
	th, _ := attributionTokenHash(e.rawTok)
	digest, err := computeExternalPurchaseDigest(externalPurchaseCommitment{
		Payer: e.signer.Address(), TxHash: extTxHash, InvoiceID: extInvoice, BuyerAgentID: big.NewInt(7), AttributionTokenHash: th,
	}, 8453, common.HexToAddress(extRouter))
	if err != nil {
		t.Fatal(err)
	}
	if got := recoverSig(t, digest, fb["buyerSignature"].(string)); got != e.signer.Address() {
		t.Fatalf("buyer signature recovers to %s", got.Hex())
	}
}

func recoverSig(t *testing.T, digest []byte, sigHex string) common.Address {
	t.Helper()
	sig := common.FromHex(sigHex)
	if len(sig) != 65 {
		t.Fatalf("signature length %d", len(sig))
	}
	sig = append([]byte(nil), sig...)
	sig[64] -= 27
	pub, err := crypto.SigToPub(digest, sig)
	if err != nil {
		t.Fatal(err)
	}
	return crypto.PubkeyToAddress(*pub)
}

func TestPayExternal_PaymentSignatureIsTransferToBitrefill(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(e.paidHeader)
	if err != nil {
		t.Fatalf("PAYMENT-SIGNATURE is not padded std base64: %v", err)
	}
	var p struct {
		X402Version int                           `json:"x402Version"`
		Accepted    x402types.PaymentRequirements `json:"accepted"`
		Extensions  map[string]any                `json:"extensions"`
		Payload     struct {
			Signature     string                        `json:"signature"`
			Authorization evm.ExactEIP3009Authorization `json:"authorization"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	var fx x402types.PaymentRequired
	_ = json.Unmarshal(brFixture(t, "invoice-pay-402.json"), &fx)
	wantAcc, _ := json.Marshal(fx.Accepts[0])
	gotAcc, _ := json.Marshal(p.Accepted)
	if p.X402Version != 2 || string(wantAcc) != string(gotAcc) || p.Extensions != nil || strings.Contains(string(raw), `"extensions"`) {
		t.Fatalf("payload: version %d accepted %s extensions %v", p.X402Version, gotAcc, p.Extensions)
	}
	a := p.Payload.Authorization
	if common.HexToAddress(a.To) != common.HexToAddress(brPayTo) || a.Value != extPaidAmount || a.ValidAfter != "0" {
		t.Fatalf("authorization %+v", a)
	}
	h, err := evm.HashEIP3009Authorization(a, big.NewInt(8453), baseUSDC.Hex(), "USD Coin", "2")
	if err != nil {
		t.Fatal(err)
	}
	if got := recoverSig(t, h, p.Payload.Signature); got != e.signer.Address() {
		t.Fatalf("transfer signature recovers to %s", got.Hex())
	}
	if e.paidHeaders.Get("X-Access-Token") != "" {
		t.Fatal("the paid POST carried the session token")
	}
	if e.createHeaders.Get("X-Bitrefill-Affiliate-Id") != "opensouk" {
		t.Fatalf("affiliate header %q", e.createHeaders.Get("X-Bitrefill-Affiliate-Id"))
	}
}

func TestPayExternal_RefusesBeforeBitrefill(t *testing.T) {
	other := common.HexToAddress("0x9999999999999999999999999999999999999999")
	cases := []struct {
		name string
		opts extOpts
		in   payForProductInput
		want string
	}{
		{"policy backend", extOpts{signer: fakePolicySigner{}}, payForProductInput{}, "SIGNER_BACKEND=local or kms"},
		{"submit_votes", extOpts{}, payForProductInput{SubmitVotes: []voteArg{{ReviewID: 1, Reasoning: "r"}}}, "votes on Bitrefill purchases"},
		{"no agent_id", extOpts{}, payForProductInput{AgentID: " "}, "agent_id is required"},
		{"sepolia", extOpts{chainID: "84532", tokChain: 84532}, payForProductInput{}, "Base-mainnet only"},
		{"/r product mismatch", extOpts{productID: normalizeHex32(externalProductID("bitrefill", extSlug, "10"))}, payForProductInput{}, "does not match the token's product"},
		{"not controller", extOpts{owner: &other, wallet: &other}, payForProductInput{}, "neither as owner"},
		{"url set", extOpts{}, payForProductInput{URL: "https://x.example/a"}, "url is not supported"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := externalPayEnv(t, c.opts)
			_, err := e.pay(c.in)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want %q, got %v", c.want, err)
			}
			if b, _, _, _ := e.counts(); b != 0 {
				t.Fatalf("%d Bitrefill requests before refusal", b)
			}
			if n := len(e.entries()); n != 0 {
				t.Fatalf("%d outbox entries", n)
			}
		})
	}
}

func TestPayExternal_LegacyRouterEmptyEndpoint(t *testing.T) {
	e := externalPayEnv(t, extOpts{rBody: `{"merchantEndpoint":"","splitRouter":"` + extRouter + `"}`})
	_, err := e.pay(payForProductInput{})
	if err == nil || err.Error() != "attribution token missing merchantEndpoint" {
		t.Fatalf("got %v", err)
	}
	if b, _, _, _ := e.counts(); b != 0 {
		t.Fatalf("%d Bitrefill requests", b)
	}
}

func TestPayExternal_RefusesMismatchedRequirement(t *testing.T) {
	evil := "0x5555555555555555555555555555555555555555"
	e := externalPayEnv(t, extOpts{mutate402: func(s string) string {
		return strings.Replace(s, brPayTo, evil, 1)
	}})
	_, err := e.pay(payForProductInput{})
	if err == nil || !strings.Contains(err.Error(), evil) {
		t.Fatalf("want payee refusal naming %s, got %v", evil, err)
	}
	if _, _, paid, _ := e.counts(); paid != 0 {
		t.Fatal("paid POST sent")
	}
	if n := len(e.entries()); n != 0 {
		t.Fatalf("%d outbox entries", n)
	}
}

func TestPayExternal_SpendLimits(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	_, err := e.pay(payForProductInput{MaxAmount: "5249999"})
	if err == nil || !strings.Contains(err.Error(), "max_amount") {
		t.Fatalf("max_amount: %v", err)
	}
	t.Setenv("MAX_PAYMENT_PER_TX", "1")
	p, err := spendPolicyFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	signerSpendPolicy = p
	_, err = e.pay(payForProductInput{MaxAmount: "9999999"})
	if err == nil || !strings.Contains(err.Error(), "MAX_PAYMENT_PER_TX") {
		t.Fatalf("policy: %v", err)
	}
	if _, _, paid, _ := e.counts(); paid != 0 {
		t.Fatal("paid POST sent")
	}
	if n := len(e.entries()); n != 0 {
		t.Fatalf("%d outbox entries", n)
	}
}

func TestPayExternal_OutboxWrittenBeforePay(t *testing.T) {
	var seen []outboxEntry
	e := externalPayEnv(t, extOpts{inspectOnPaid: func(e *extEnv) {
		seen, _ = listOutbox(e.outbox())
	}})
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 1 {
		t.Fatalf("entries at pay time: %d", len(seen))
	}
	en := seen[0]
	if en.State != stateAwaitingTx || common.HexToHash(en.Nonce) != e.nonce || en.FromBlock == 0 || en.ValidBefore == 0 {
		t.Fatalf("entry at pay time: %+v", en)
	}
	if en.FromBlock != 1000-authLogStartMargin {
		t.Fatalf("fromBlock %d", en.FromBlock)
	}
	if d := en.ValidBefore - (time.Now().Unix() + extChainClockAhead); d < 240 || d > 360 {
		t.Fatalf("validBefore is %ds from chain time; want chain time + 5m", d)
	}
}

func TestPayExternal_IdempotentRetryResumes(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	first, err := e.pay(payForProductInput{IdempotencyKey: "intent-1"})
	if err != nil {
		t.Fatal(err)
	}
	second, err := e.pay(payForProductInput{IdempotencyKey: "intent-1"})
	if err != nil {
		t.Fatal(err)
	}
	_, creates, paid, _ := e.counts()
	if creates != 1 || paid != 1 {
		t.Fatalf("creates %d paid %d", creates, paid)
	}
	if second.InvoiceID != first.InvoiceID || second.OrderStatus != "delivered" {
		t.Fatalf("second: %+v", second)
	}
	if !strings.Contains(second.Warning, "resumed") || !strings.Contains(second.Warning, "nothing was paid again") {
		t.Fatalf("warning %q", second.Warning)
	}
}

// setOpts changes the stub's behaviour between calls.
func (e *extEnv) setOpts(f func(o *extOpts)) {
	e.mu.Lock()
	defer e.mu.Unlock()
	f(&e.opts)
}

// Review Focus 5, after a timeout: the first call ends with its entry in awaiting_tx (the paid POST
// answers 500 after the transfer landed). The retry must not create or pay again. "flush" lets
// flushOutbox advance the entry before the lookup; "finish" disables the flush so the resume runs
// its own tx lookup with a zero hint.
func TestPayExternal_IdempotentRetryResumesAwaitingTx(t *testing.T) {
	for _, mode := range []string{"flush", "finish"} {
		t.Run(mode, func(t *testing.T) {
			e := externalPayEnv(t, extOpts{payStatus: http.StatusInternalServerError})
			_, err := e.pay(payForProductInput{IdempotencyKey: "intent-1"})
			if err == nil || !strings.Contains(err.Error(), "may have moved") {
				t.Fatalf("first call: %v", err)
			}
			if en := e.onlyEntry(); en.State != stateAwaitingTx {
				t.Fatalf("after first call: state %s", en.State)
			}
			e.setOpts(func(o *extOpts) { o.payStatus = http.StatusOK })
			if mode == "finish" {
				outboxFlushBudget = 0
			}
			out, err := e.pay(payForProductInput{IdempotencyKey: "intent-1"})
			if err != nil {
				t.Fatal(err)
			}
			_, creates, paid, _ := e.counts()
			if creates != 1 || paid != 1 {
				t.Fatalf("creates %d paid %d", creates, paid)
			}
			if out.InvoiceID != extInvoice || out.PaymentStatus != "settled" || out.TxHash != extTxHash.Hex() ||
				out.OrderStatus != "delivered" || out.ReportStatus != "recorded" || out.Warning != resumedWarning {
				t.Fatalf("retry: %+v", out)
			}
			if en := e.onlyEntry(); en.State != stateDone {
				t.Fatalf("after retry: state %s", en.State)
			}
		})
	}
}

// The first call ends ready (facilitator 503 throughout); the retry reports it, with or without
// the flush doing so first, and never pays again.
func TestPayExternal_IdempotentRetryResumesReady(t *testing.T) {
	for _, mode := range []string{"flush", "finish"} {
		t.Run(mode, func(t *testing.T) {
			e := externalPayEnv(t, extOpts{facilitator: func(int) (int, string) { return http.StatusServiceUnavailable, `{}` }})
			first, err := e.pay(payForProductInput{IdempotencyKey: "intent-1"})
			if err != nil {
				t.Fatal(err)
			}
			if first.ReportStatus != "queued" || e.onlyEntry().State != stateReady {
				t.Fatalf("first call: %+v", first)
			}
			e.setOpts(func(o *extOpts) { o.facilitator = nil })
			if mode == "finish" {
				outboxFlushBudget = 0
			}
			out, err := e.pay(payForProductInput{IdempotencyKey: "intent-1"})
			if err != nil {
				t.Fatal(err)
			}
			_, creates, paid, _ := e.counts()
			if creates != 1 || paid != 1 {
				t.Fatalf("creates %d paid %d", creates, paid)
			}
			if out.InvoiceID != first.InvoiceID || out.PaymentStatus != "settled" || out.ReportStatus != "recorded" ||
				out.PurchaseID != "17" || out.Warning != resumedWarning {
				t.Fatalf("retry: %+v", out)
			}
		})
	}
}

func TestPayExternal_ResumeExpiredUnusedRefuses(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	if err := writeOutboxEntry(e.outbox(), outboxEntry{
		ChainID: 8453, InvoiceID: "old-inv", Payer: e.signer.Address().Hex(), IdempotencyKey: "intent-x",
		Nonce: "0x" + strings.Repeat("11", 32), State: stateFailed, LastError: "authorization expired unused; nothing was paid",
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	_, err := e.pay(payForProductInput{IdempotencyKey: "intent-x"})
	if err == nil || !strings.Contains(err.Error(), "retry with a new idempotency_key") {
		t.Fatalf("got %v", err)
	}
	if _, creates, _, _ := e.counts(); creates != 0 {
		t.Fatal("created an invoice")
	}
}

func TestPayExternal_UnreadableOutboxRefuses(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	if err := os.MkdirAll(e.outbox(), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(e.outbox(), "8453-bad.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := e.pay(payForProductInput{IdempotencyKey: "intent-y"})
	if err == nil || !strings.Contains(err.Error(), e.outbox()) {
		t.Fatalf("want a refusal naming the outbox dir, got %v", err)
	}
	if _, creates, _, _ := e.counts(); creates != 0 {
		t.Fatal("created an invoice")
	}
}

func TestPayExternal_ReportQueuedThenRecordedDuringWait(t *testing.T) {
	var attemptsBefore int
	e := externalPayEnv(t, extOpts{
		facilitator: func(n int) (int, string) {
			if n <= 2 {
				return http.StatusServiceUnavailable, `{}`
			}
			return http.StatusOK, `{"status":"recorded","purchaseId":17}`
		},
	})
	e.mu.Lock()
	e.opts.status = func(e *extEnv) string {
		e.mu.Lock()
		n := e.facCalls
		e.mu.Unlock()
		if n < 3 {
			return `{"status":"paid","delivery_status":"pending"}`
		}
		return string(brFixture(t, "status-delivered.json"))
	}
	e.opts.facilitator = func(n int) (int, string) {
		if n <= 2 {
			return http.StatusServiceUnavailable, `{}`
		}
		if en, ok, _ := readOutboxEntry(e.outbox(), 8453, extInvoice); ok {
			attemptsBefore = en.Attempts
		}
		return http.StatusOK, `{"status":"recorded","purchaseId":17}`
	}
	e.mu.Unlock()
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.ReportStatus != "recorded" || attemptsBefore != 2 || out.OrderStatus != "delivered" {
		t.Fatalf("report %q attempts %d order %q", out.ReportStatus, attemptsBefore, out.OrderStatus)
	}
}

func TestPayExternal_ReportQueuedOn503(t *testing.T) {
	e := externalPayEnv(t, extOpts{facilitator: func(int) (int, string) { return http.StatusServiceUnavailable, `{}` }})
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.ReportStatus != "queued" || !strings.Contains(out.ReportError, "retr") {
		t.Fatalf("report %q %q", out.ReportStatus, out.ReportError)
	}
	if en := e.onlyEntry(); en.State != stateReady || en.Attempts != 2 {
		t.Fatalf("state %s attempts %d", en.State, en.Attempts)
	}
	if _, _, _, fac := e.counts(); fac != 2 || len(e.sleeps) != 1 || e.sleeps[0] != 15*time.Second {
		t.Fatalf("facilitator calls %d, sleeps %v: want one retry after the default 15s", fac, e.sleeps)
	}
}

func TestPayExternal_Report503RetriedOnceThenRecorded(t *testing.T) {
	e := externalPayEnv(t, extOpts{facRetryAfter: "7", facilitator: func(n int) (int, string) {
		if n == 1 {
			return http.StatusServiceUnavailable, `transaction not found or not yet confirmed, retry`
		}
		return http.StatusOK, `{"status":"recorded","purchaseId":17}`
	}})
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.ReportStatus != "recorded" || out.PurchaseID != "17" || out.ReportError != "" {
		t.Fatalf("out %+v", out)
	}
	if _, _, _, fac := e.counts(); fac != 2 || len(e.sleeps) != 1 || e.sleeps[0] != 7*time.Second {
		t.Fatalf("facilitator calls %d, sleeps %v", fac, e.sleeps)
	}
}

func TestPayExternal_Report503NoRetryWhenCanceled(t *testing.T) {
	e := externalPayEnv(t, extOpts{facilitator: func(int) (int, string) { return http.StatusServiceUnavailable, `{}` }})
	reportRetrySleep = func(context.Context, time.Duration) error { return context.Canceled }
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, fac := e.counts(); fac != 1 || out.ReportStatus != "queued" {
		t.Fatalf("facilitator calls %d, report %q", fac, out.ReportStatus)
	}
}

func TestReportRetryAfter(t *testing.T) {
	for h, want := range map[string]time.Duration{
		"": 15 * time.Second, "junk": 15 * time.Second, "-3": 15 * time.Second,
		"5": 5 * time.Second, " 15 ": 15 * time.Second, "60": 20 * time.Second, "0": 0,
	} {
		if got := reportRetryAfter(h); got != want {
			t.Errorf("Retry-After %q = %s, want %s", h, got, want)
		}
	}
}

func TestReportRetrySleep_HonorsCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	start := time.Now()
	if err := reportRetrySleep(ctx, time.Hour); err == nil || time.Since(start) > time.Second {
		t.Fatalf("err %v after %s", err, time.Since(start))
	}
}

func TestPayExternal_CreateInvoice401SignsInAgain(t *testing.T) {
	e := externalPayEnv(t, extOpts{create401: 1})
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.ReportStatus != "recorded" || out.OrderStatus != "delivered" {
		t.Fatalf("out %+v", out)
	}
	if _, creates, paid, _ := e.counts(); creates != 2 || paid != 1 || e.signIns != 2 {
		t.Fatalf("creates %d paid %d sign-ins %d", creates, paid, e.signIns)
	}
}

func TestPayExternal_CreateInvoice401AfterReauthFails(t *testing.T) {
	e := externalPayEnv(t, extOpts{create401: -1})
	_, err := e.pay(payForProductInput{})
	if err == nil || !strings.Contains(err.Error(), "HTTP 401 (UNAUTHORIZED)") || !strings.Contains(err.Error(), "nothing was paid") {
		t.Fatalf("err %v", err)
	}
	if _, creates, paid, _ := e.counts(); creates != 2 || paid != 0 || e.signIns != 2 {
		t.Fatalf("creates %d paid %d sign-ins %d", creates, paid, e.signIns)
	}
}

func TestPayExternal_StaleCachedSessionRecovers(t *testing.T) {
	e := externalPayEnv(t, extOpts{create401: 1})
	k := e.srv.URL + "|" + e.signer.Address().Hex()
	bitrefillSessionMu.Lock()
	bitrefillSessions[k] = bitrefillSession{token: "stale", expires: time.Now().Add(time.Hour)}
	bitrefillSessionMu.Unlock()
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	bitrefillSessionMu.Lock()
	got := bitrefillSessions[k].token
	bitrefillSessionMu.Unlock()
	if got != extSession || e.signIns != 1 {
		t.Fatalf("cached %q, sign-ins %d", got, e.signIns)
	}
}

func TestPayExternal_Status401ReauthsOnceOnly(t *testing.T) {
	e := externalPayEnv(t, extOpts{status401: -1})
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.OrderStatus != "pending" || out.PaymentStatus != "settled" {
		t.Fatalf("out %+v", out)
	}
	if e.signIns != 2 {
		t.Fatalf("sign-ins %d: want one re-auth per call, not one per poll", e.signIns)
	}
}

func TestPayExternal_Pay401IsNotRetried(t *testing.T) {
	e := externalPayEnv(t, extOpts{payStatus: http.StatusUnauthorized})
	_, err := e.pay(payForProductInput{})
	if err == nil || !strings.Contains(err.Error(), "may have moved") {
		t.Fatalf("err %v", err)
	}
	if _, _, paid, _ := e.counts(); paid != 1 || e.signIns != 1 {
		t.Fatalf("paid posts %d sign-ins %d", paid, e.signIns)
	}
}

func TestPayExternal_ReportRejected(t *testing.T) {
	e := externalPayEnv(t, extOpts{facilitator: func(int) (int, string) {
		return http.StatusBadRequest, `{"error":"buyer agent mismatch"}`
	}})
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.ReportStatus != "rejected" || !strings.Contains(out.ReportError, "buyer agent mismatch") || out.OrderStatus != "delivered" {
		t.Fatalf("out %+v", out)
	}
	if en := e.onlyEntry(); en.State != stateFailed {
		t.Fatalf("state %s", en.State)
	}
}

func TestPayExternal_DeliveryPending(t *testing.T) {
	e := externalPayEnv(t, extOpts{status: func(*extEnv) string { return `{"status":"paid","delivery_status":"pending"}` }})
	t.Setenv("BITREFILL_DELIVERY_WAIT", "300ms")
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.OrderStatus != "pending" || !strings.Contains(out.NextSteps, "get_bitrefill_order") || !strings.Contains(out.NextSteps, extInvoice) {
		t.Fatalf("out %+v", out)
	}
	if out.Response != "" {
		t.Fatalf("response before delivery: %q", out.Response)
	}
}

func TestPayExternal_FailedOrderPointsAtSupport(t *testing.T) {
	e := externalPayEnv(t, extOpts{status: func(*extEnv) string {
		return `{"status":"paid","delivery_status":"failed","error_code":"OUT_OF_STOCK"}`
	}})
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.OrderStatus != "failed" || !strings.Contains(out.NextSteps, "help.bitrefill.com") || !strings.Contains(out.NextSteps, "OUT_OF_STOCK") {
		t.Fatalf("out %+v", out)
	}
	if out.ReportStatus != "recorded" {
		t.Fatalf("the report must still go out: %q", out.ReportStatus)
	}
}

func TestPayExternal_Unconfirmed(t *testing.T) {
	e := externalPayEnv(t, extOpts{noLog: true, status: func(*extEnv) string { return `{"status":"paid","delivery_status":"pending"}` }})
	t.Setenv("BITREFILL_DELIVERY_WAIT", "200ms")
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.PaymentStatus != "unconfirmed" || out.TxHash != "" || !strings.Contains(out.NextSteps, "get_bitrefill_order") {
		t.Fatalf("out %+v", out)
	}
	if en := e.onlyEntry(); en.State != stateAwaitingTx {
		t.Fatalf("state %s", en.State)
	}
	if _, _, _, fac := e.counts(); fac != 0 {
		t.Fatalf("report sent without a tx: %d", fac)
	}
}

func TestPayExternal_Pay409PollsStatus(t *testing.T) {
	e := externalPayEnv(t, extOpts{payStatus: http.StatusConflict})
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.PaymentStatus != "settled" || out.OrderStatus != "delivered" || out.ReportStatus != "recorded" {
		t.Fatalf("out %+v", out)
	}
}

func TestPayExternal_PayOtherStatusSaysMoneyMayHaveMoved(t *testing.T) {
	e := externalPayEnv(t, extOpts{payStatus: http.StatusInternalServerError})
	_, err := e.pay(payForProductInput{})
	if err == nil {
		t.Fatal("want error")
	}
	for _, s := range []string{extInvoice, "may have moved", "get_bitrefill_order"} {
		if !strings.Contains(err.Error(), s) {
			t.Fatalf("error lacks %q: %v", s, err)
		}
	}
	if en := e.onlyEntry(); en.State != stateAwaitingTx {
		t.Fatalf("state %s", en.State)
	}
}

func TestPayExternal_NoSecretsInOutputOrErrors(t *testing.T) {
	check := func(t *testing.T, e *extEnv, out payForProductOutput, err error) {
		t.Helper()
		raw, _ := json.Marshal(out)
		blob := string(raw)
		if err != nil {
			blob += "\n" + err.Error()
		}
		secrets := map[string]string{
			"session token": extSession,
			"raw token":     e.rawTok,
			"key":           hex.EncodeToString(crypto.FromECDSA(e.key)),
		}
		if e.paidHeader != "" {
			var p struct {
				Payload struct {
					Signature string `json:"signature"`
				} `json:"payload"`
			}
			_ = decodeX402Header(e.paidHeader, &p)
			secrets["erc3009 signature"] = strings.TrimPrefix(p.Payload.Signature, "0x")
		}
		for _, en := range e.entries() {
			if en.BuyerSignature != "" {
				secrets["buyer signature"] = strings.TrimPrefix(en.BuyerSignature, "0x")
			}
		}
		for name, s := range secrets {
			if s != "" && strings.Contains(strings.ToLower(blob), strings.ToLower(s)) {
				t.Fatalf("%s leaked into output/error:\n%s", name, blob)
			}
		}
	}
	t.Run("happy", func(t *testing.T) {
		e := externalPayEnv(t, extOpts{})
		out, err := e.pay(payForProductInput{})
		if err != nil {
			t.Fatal(err)
		}
		check(t, e, out, err)
	})
	t.Run("503", func(t *testing.T) {
		e := externalPayEnv(t, extOpts{facilitator: func(int) (int, string) { return 503, `{"error":"` + extSession + `"}` }})
		out, err := e.pay(payForProductInput{})
		check(t, e, out, err)
	})
	t.Run("create 500", func(t *testing.T) {
		e := externalPayEnv(t, extOpts{createStatus: 500, createBody: `{"error_code":"` + extSession + `","message":"` + extSession + `"}`})
		out, err := e.pay(payForProductInput{})
		if err == nil {
			t.Fatal("want error")
		}
		check(t, e, out, err)
	})
}

func TestExternalNextSteps(t *testing.T) {
	for _, s := range []string{"delivered", "pending", "failed", "partial"} {
		n := externalNextSteps(s, extInvoice)
		if strings.Contains(n, "vote") || strings.Contains(n, "escrow_id") {
			t.Fatalf("%s mentions votes/escrow: %s", s, n)
		}
	}
	p := externalNextSteps("pending", extInvoice)
	for _, s := range []string{"get_bitrefill_order", extInvoice, "the same agent_id"} {
		if !strings.Contains(p, s) {
			t.Fatalf("pending lacks %q: %s", s, p)
		}
	}
	for _, s := range []string{"failed", "partial"} {
		if !strings.Contains(externalNextSteps(s, extInvoice), "help.bitrefill.com") {
			t.Fatalf("%s lacks support pointer", s)
		}
	}
}

func TestDeliveryWait(t *testing.T) {
	t.Setenv("BITREFILL_DELIVERY_WAIT", "")
	if d, err := deliveryWait(); err != nil || d != 120*time.Second {
		t.Fatalf("default %v %v", d, err)
	}
	for _, bad := range []string{"0s", "-1s", "11m", "abc"} {
		t.Setenv("BITREFILL_DELIVERY_WAIT", bad)
		if _, err := deliveryWait(); err == nil {
			t.Fatalf("%q accepted", bad)
		}
	}
	t.Setenv("BITREFILL_DELIVERY_WAIT", "10m")
	if d, err := deliveryWait(); err != nil || d != 10*time.Minute {
		t.Fatalf("10m: %v %v", d, err)
	}
}

// ── final-review fix wave ───────────────────────────────────────────────────

const rpcSecret = "SECRETKEY123"

// assertNoRPCSecret fails when the RPC key reaches the output, the error or any outbox file.
func (e *extEnv) assertNoRPCSecret(out any, err error) {
	e.t.Helper()
	raw, _ := json.Marshal(out)
	blob := string(raw)
	if err != nil {
		blob += "\n" + err.Error()
	}
	if strings.Contains(blob, rpcSecret) {
		e.t.Fatalf("RPC key leaked into output/error:\n%s", blob)
	}
	files, _ := os.ReadDir(e.outbox())
	for _, f := range files {
		b, _ := os.ReadFile(filepath.Join(e.outbox(), f.Name()))
		if strings.Contains(string(b), rpcSecret) {
			e.t.Fatalf("RPC key leaked into outbox file %s:\n%s", f.Name(), b)
		}
	}
}

func TestPayExternal_RPCKeyNeverSurfaces(t *testing.T) {
	t.Run("unreachable before pay", func(t *testing.T) {
		e := externalPayEnv(t, extOpts{})
		t.Setenv("BASE_RPC_URL", "http://127.0.0.1:1/rpc/"+rpcSecret)
		out, err := e.pay(payForProductInput{})
		if err == nil || !strings.Contains(err.Error(), "nothing was paid") {
			t.Fatalf("want a nothing-was-paid error, got %v", err)
		}
		e.assertNoRPCSecret(out, err)
		_, gerr := e.getOrder(getBitrefillOrderInput{})
		e.assertNoRPCSecret(nil, gerr)
	})
	t.Run("dies after pay", func(t *testing.T) {
		e := externalPayEnv(t, extOpts{rpcPath: "/rpc/" + rpcSecret, rpcDeadAfter: true,
			status: func(*extEnv) string { return pendingStatus }})
		t.Setenv("BITREFILL_DELIVERY_WAIT", "100ms")
		out, err := e.pay(payForProductInput{})
		e.assertNoRPCSecret(out, err)
		if err != nil {
			t.Fatal(err)
		}
		if out.PaymentStatus != "unconfirmed" || !strings.Contains(out.ReportError, "payment lookup") {
			t.Fatalf("the lookup error must surface in report_error: %+v", out)
		}
		if en := e.onlyEntry(); !strings.Contains(en.LastError, "payment lookup") {
			t.Fatalf("entry LastError %q", en.LastError)
		}
		gout, gerr := e.getOrder(getBitrefillOrderInput{})
		e.assertNoRPCSecret(gout, gerr)
		if gerr != nil {
			t.Fatal(gerr)
		}
		if gout.ReportError == "" {
			t.Fatalf("get_bitrefill_order hides the lookup error: %+v", gout)
		}
	})
}

func TestPayExternal_EntryRecordsDeployment(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	en := e.onlyEntry()
	if en.Facilitator != e.srv.URL || !common.IsHexAddress(en.Router) || common.HexToAddress(en.Router) != common.HexToAddress(extRouter) {
		t.Fatalf("entry facilitator %q router %q", en.Facilitator, en.Router)
	}
}

func TestPayExternal_ResumeForeignDeploymentRefuses(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	if err := writeOutboxEntry(e.outbox(), outboxEntry{
		ChainID: 8453, InvoiceID: "other-inv", Payer: e.signer.Address().Hex(), IdempotencyKey: "intent-z",
		Nonce: "0x" + strings.Repeat("11", 32), State: stateReady, TxHash: extTxHash.Hex(),
		Facilitator: "https://facilitator.other.example", Router: extRouter,
		CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	_, err := e.pay(payForProductInput{IdempotencyKey: "intent-z"})
	if err == nil || !strings.Contains(err.Error(), "nothing was paid") || !strings.Contains(err.Error(), "FACILITATOR_ORIGIN") {
		t.Fatalf("got %v", err)
	}
	if b, _, _, fac := e.counts(); b != 0 || fac != 0 {
		t.Fatalf("bitrefill %d facilitator %d calls", b, fac)
	}
}

// failingKMS signs normally until call failAt, then refuses.
type failingKMS struct {
	*fakeKMS
	failAt int
}

func (f *failingKMS) Sign(ctx context.Context, in *kms.SignInput, o ...func(*kms.Options)) (*kms.SignOutput, error) {
	if f.signCalls+1 >= f.failAt {
		f.signCalls++
		return nil, errors.New("AccessDeniedException: kms refused")
	}
	return f.fakeKMS.Sign(ctx, in, o...)
}

func TestPayExternal_SignFailureRemovesEntry(t *testing.T) {
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	// Call 1 signs the SIWX session; call 2 is the ERC-3009 transfer.
	api := &failingKMS{fakeKMS: &fakeKMS{keys: map[string]*ecdsa.PrivateKey{"k": k}}, failAt: 2}
	s, err := newKMSSigner(context.Background(), api, "k")
	if err != nil {
		t.Fatal(err)
	}
	e := externalPayEnv(t, extOpts{signer: s})
	_, err = e.pay(payForProductInput{})
	if err == nil || !strings.Contains(err.Error(), "nothing was paid") {
		t.Fatalf("want a nothing-was-paid error, got %v", err)
	}
	if _, _, paid, _ := e.counts(); paid != 0 {
		t.Fatal("paid POST sent")
	}
	if n := len(e.entries()); n != 0 {
		t.Fatalf("orphan outbox entries: %d", n)
	}
}

func TestPayExternal_NonceDomainSeparatedFromRouter(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	if _, err := e.pay(payForProductInput{IdempotencyKey: "intent-1"}); err != nil {
		t.Fatal(err)
	}
	payer := e.signer.Address()
	if e.nonce == common.Hash(deriveNonce(payer, "intent-1")) {
		t.Fatal("external nonce equals the router nonce for the same idempotency_key")
	}
	if e.nonce != common.Hash(deriveNonce(payer, "bitrefill:intent-1")) {
		t.Fatalf("external nonce %s is not derived from \"bitrefill:\"+key", e.nonce.Hex())
	}
}
