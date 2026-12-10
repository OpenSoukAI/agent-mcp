package main

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"math/big"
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
	"github.com/x402-foundation/x402/go/mechanisms/evm"
	x402types "github.com/x402-foundation/x402/go/types"
)

// Real 402s captured unpaid from two live x402 merchants (Base mainnet). Both are v2: the
// requirements are in the PAYMENT-REQUIRED header; CoinGecko's body carries no accepts at all.
const (
	tbsPayTo       = "0xd6fCE15298Fc9D60f867d9455D497177Da9BFB0a"
	coingeckoPayTo = "0x110cdBba7FE6434Ec4CE3464CC523942ad6Fb784"
	// circleSepoliaUSDC is Circle's Base Sepolia USDC; the testnet SplitRouter pays in mockUSDC.
	circleSepoliaUSDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
	mockUSDC          = "0x254a83eEbF1913E56EA951bf12FE375Aa86175b9"
)

func x402Fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "x402", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func headerWith(k, v string) http.Header {
	h := http.Header{}
	h.Set(k, v)
	return h
}

// x402V2Header encodes a v2 PAYMENT-REQUIRED header from the tbs capture with accepts[0] changed.
func x402V2Header(t *testing.T, mutate func(a map[string]any)) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(x402Fixture(t, "tbs-weather-current.payment-required"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	mutate(m["accepts"].([]any)[0].(map[string]any))
	out, _ := json.Marshal(m)
	return base64.StdEncoding.EncodeToString(out)
}

// x402V1Body is an x402 v1 402 body in the shape of x402types.PaymentRequiredV1.
func x402V1Body(network, asset, payTo, amount string) string {
	return `{"x402Version":1,"error":"X-PAYMENT header is required","accepts":[{"scheme":"exact","network":"` + network +
		`","maxAmountRequired":"` + amount + `","resource":"https://api.example.com/v1/weather","description":"weather",` +
		`"mimeType":"application/json","payTo":"` + payTo + `","maxTimeoutSeconds":60,"asset":"` + asset +
		`","extra":{"name":"USD Coin","version":"2"}}]}`
}

func TestParseX402Challenge_RealTBS(t *testing.T) {
	offers, err := parseX402Challenge(headerWith("Payment-Required", x402Fixture(t, "tbs-weather-current.payment-required")),
		[]byte(x402Fixture(t, "tbs-weather-current.body.json")))
	if err != nil {
		t.Fatal(err)
	}
	if len(offers) != 1 || offers[0].version != 2 || offers[0].resource == nil ||
		offers[0].resource.URL != "https://x402.tbs-digital.com/weather/current" {
		t.Fatalf("offers %+v", offers)
	}
	o, err := selectX402Offer(offers, []string{strings.ToLower(tbsPayTo)}, 8453, baseUSDC)
	if err != nil {
		t.Fatal(err)
	}
	if o.req.Amount != "2000" || o.req.PayTo != tbsPayTo || o.req.Network != "eip155:8453" || o.req.MaxTimeoutSeconds != 300 ||
		o.req.Extra["name"] != "USD Coin" || o.req.Extra["version"] != "2" {
		t.Fatalf("offer %+v", o.req)
	}
	_, err = selectX402Offer(offers, []string{coingeckoPayTo}, 8453, baseUSDC)
	if err == nil || !strings.Contains(err.Error(), "payTo") || !strings.Contains(err.Error(), "nothing was paid") {
		t.Fatalf("foreign payTo: %v", err)
	}
}

func TestParseX402Challenge_RealCoinGeckoPicksBase(t *testing.T) {
	body := []byte(x402Fixture(t, "coingecko-simple-price.body.json"))
	if _, err := parseX402Challenge(http.Header{}, body); err == nil {
		t.Fatal("the body alone carries no requirements; it must not parse as an offer")
	}
	offers, err := parseX402Challenge(headerWith("PAYMENT-REQUIRED", x402Fixture(t, "coingecko-simple-price.payment-required")), body)
	if err != nil {
		t.Fatal(err)
	}
	if len(offers) != 3 {
		t.Fatalf("want the Base, Solana and Polygon offers, got %d", len(offers))
	}
	o, err := selectX402Offer(offers, []string{coingeckoPayTo}, 8453, baseUSDC)
	if err != nil || o.req.Network != "eip155:8453" || o.req.Amount != "5000" || o.req.MaxTimeoutSeconds != 60 {
		t.Fatalf("offer %+v err %v", o.req, err)
	}
	_, err = selectX402Offer(offers, []string{coingeckoPayTo}, 84532, common.HexToAddress(mockUSDC))
	if err == nil || !strings.Contains(err.Error(), "no payment on chain 84532") || !strings.Contains(err.Error(), `"eip155:8453"`) {
		t.Fatalf("wrong chain: %v", err)
	}
}

func TestParseX402Challenge_V1Body(t *testing.T) {
	offers, err := parseX402Challenge(http.Header{}, []byte(x402V1Body("base", baseUSDC.Hex(), tbsPayTo, "1500")))
	if err != nil {
		t.Fatal(err)
	}
	if len(offers) != 1 || offers[0].version != 1 || offers[0].req.Amount != "1500" || offers[0].req.Extra["name"] != "USD Coin" {
		t.Fatalf("offers %+v", offers)
	}
	if _, err := selectX402Offer(offers, []string{tbsPayTo}, 8453, baseUSDC); err != nil {
		t.Fatal(err)
	}
	if _, err := selectX402Offer(offers, []string{tbsPayTo}, 84532, common.HexToAddress(mockUSDC)); err == nil {
		t.Fatal("v1 network base accepted on Base Sepolia")
	}
	sep, _ := parseX402Challenge(http.Header{}, []byte(x402V1Body("base-sepolia", mockUSDC, tbsPayTo, "1500")))
	if _, err := selectX402Offer(sep, []string{tbsPayTo}, 84532, common.HexToAddress(mockUSDC)); err != nil {
		t.Fatal(err)
	}
	if _, err := selectX402Offer(sep, []string{tbsPayTo}, 31337, common.HexToAddress(mockUSDC)); err == nil {
		t.Fatal("v1 offer accepted on a chain with no v1 network name")
	}
}

func TestSelectX402Offer_Refusals(t *testing.T) {
	for name, tc := range map[string]struct {
		mutate func(a map[string]any)
		want   string
	}{
		"payTo outside settlement": {func(a map[string]any) { a["payTo"] = coingeckoPayTo }, "payTo"},
		"asset not USDC":           {func(a map[string]any) { a["asset"] = "0x4200000000000000000000000000000000000006" }, "asset"},
		"asset is Sepolia USDC":    {func(a map[string]any) { a["asset"] = circleSepoliaUSDC }, "asset"},
		"network another chain":    {func(a map[string]any) { a["network"] = "eip155:84532" }, "no payment on chain 8453"},
		"network v1 name in v2":    {func(a map[string]any) { a["network"] = "base" }, "no payment on chain 8453"},
		"scheme not exact":         {func(a map[string]any) { a["scheme"] = "upto" }, "scheme"},
		"zero amount":              {func(a map[string]any) { a["amount"] = "0" }, "amount"},
		"non-integer amount":       {func(a map[string]any) { a["amount"] = "0.002" }, "amount"},
	} {
		t.Run(name, func(t *testing.T) {
			offers, err := parseX402Challenge(headerWith("PAYMENT-REQUIRED", x402V2Header(t, tc.mutate)), nil)
			if err != nil {
				t.Fatal(err)
			}
			_, err = selectX402Offer(offers, []string{tbsPayTo}, 8453, baseUSDC)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), "refusing before signing") {
				t.Fatalf("got %v, want an error naming %q", err, tc.want)
			}
		})
	}
}

func TestCheckX402Settlement(t *testing.T) {
	endpoint := "https://x402.tbs-digital.com/weather/current"
	tok := validTestToken()
	tok.ProductID = normalizeHex32(externalEndpointProductID(endpoint))
	// The live testnet catalog lists this endpoint under this product id.
	if tok.ProductID != "0x27b845e10c9ed9361d0637add73c5548c75cf848cfccae2b3ca33ae2a7a99f83" {
		t.Fatalf("product id %s", tok.ProductID)
	}
	ok := externalSettlement{Mode: "external", Provider: "x402", Endpoint: endpoint, SettlementAddresses: []string{tbsPayTo}}
	if err := checkX402Settlement(tok, ok, 8453); err != nil {
		t.Fatal(err)
	}
	for name, s := range map[string]externalSettlement{
		"bitrefill":        {Mode: "external", Provider: "bitrefill", Endpoint: endpoint, SettlementAddresses: []string{tbsPayTo}},
		"no addresses":     {Mode: "external", Provider: "x402", Endpoint: endpoint},
		"zero address":     {Mode: "external", Provider: "x402", Endpoint: endpoint, SettlementAddresses: []string{"0x0000000000000000000000000000000000000000"}},
		"no endpoint":      {Mode: "external", Provider: "x402", SettlementAddresses: []string{tbsPayTo}},
		"other endpoint":   {Mode: "external", Provider: "x402", Endpoint: endpoint + "s", SettlementAddresses: []string{tbsPayTo}},
		"relative":         {Mode: "external", Provider: "x402", Endpoint: "/weather/current", SettlementAddresses: []string{tbsPayTo}},
		"bad address text": {Mode: "external", Provider: "x402", Endpoint: endpoint, SettlementAddresses: []string{"merchant"}},
	} {
		if err := checkX402Settlement(tok, s, 8453); err == nil || !strings.Contains(err.Error(), "nothing was paid") {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestX402Nonce_DomainSeparated(t *testing.T) {
	payer := common.HexToAddress(tbsPayTo)
	a, b, c := x402Nonce(payer, "k"), externalNonce(payer, "k"), deriveNonce(payer, "k")
	if a == b || a == c || x402Nonce(payer, "k") != a {
		t.Fatal("x402 nonce is not a stable, separate derivation")
	}
}

// ── end to end: pay_for_product against a stub merchant, API, facilitator and chain ───────────

type x402Opts struct {
	chainID       int64  // default 8453
	endpointPath  string // registered path; default /weather/current
	challenge     func(*x402Env) (http.Header, string)
	catalog       func(*x402Env) string
	paidStatus    int  // default 200
	noPayResponse bool // paid reply without PAYMENT-RESPONSE
	probeStatus   int  // unpaid reply status; default 402
	facilitator   func(n int) (int, string)
	facHeader     http.Header
	settlement    []string // default the tbs payTo
}

type x402Env struct {
	*extEnv
	xo                  x402Opts
	endpoint            string
	tokProduct          string
	mu2                 sync.Mutex
	probes, paidCalls   int
	paidMethod, paidURL string
	paidHdr, probeHdr   http.Header
	catalogCalls        int
}

func x402PayEnv(t *testing.T, xo x402Opts) *x402Env {
	t.Helper()
	if xo.chainID == 0 {
		xo.chainID = 8453
	}
	if xo.endpointPath == "" {
		xo.endpointPath = "/weather/current"
	}
	if xo.settlement == nil {
		xo.settlement = []string{tbsPayTo}
	}
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	usdc := baseUSDC
	if xo.chainID != 8453 {
		usdc = common.HexToAddress(mockUSDC)
	}
	ext := &extEnv{t: t, key: k, signer: newLocalSigner(k), base: t.TempDir()}
	ext.opts = extOpts{signer: ext.signer, usdc: usdc}
	e := &x402Env{extEnv: ext, xo: xo}
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}

	e.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/.well-known/opensouk":
			_, _ = w.Write([]byte(`{"attestationPubKey":"` + hexKey(pub) + `"}`))
		case strings.HasPrefix(r.URL.Path, "/r/"):
			addrs, _ := json.Marshal(e.xo.settlement)
			_, _ = w.Write([]byte(`{"settlement":{"mode":"external","provider":"x402","endpoint":"` + e.endpoint +
				`","settlementAddresses":` + string(addrs) + `}}`))
		case r.URL.Path == "/v1/merchant/3/catalog":
			e.mu2.Lock()
			e.catalogCalls++
			e.mu2.Unlock()
			if r.URL.Query().Get("chain_id") == "" {
				http.Error(w, "chain_id", 400)
				return
			}
			if e.xo.catalog != nil {
				_, _ = w.Write([]byte(e.xo.catalog(e)))
				return
			}
			_, _ = w.Write([]byte(`{"products":[{"product_id":"` + e.tokProduct + `","price_usdc":2000}],"truncated":false}`))
		case r.URL.Path == "/external/purchase":
			var m map[string]any
			_ = json.NewDecoder(r.Body).Decode(&m)
			e.extEnv.mu.Lock()
			e.facCalls++
			n := e.facCalls
			e.facBodies = append(e.facBodies, m)
			e.extEnv.mu.Unlock()
			st, body := http.StatusOK, `{"status":"confirmed","purchaseId":21,"amountUsdc":"2000","priceFlagged":false}`
			if e.xo.facilitator != nil {
				st, body = e.xo.facilitator(n)
			}
			for k, v := range e.xo.facHeader {
				w.Header()[k] = v
			}
			w.WriteHeader(st)
			_, _ = w.Write([]byte(body))
		case strings.HasPrefix(r.URL.Path, "/rpc"):
			e.serveRPC(w, r)
		case strings.HasPrefix(r.URL.Path, "/weather/") || strings.HasPrefix(r.URL.Path, "/tokens/"):
			e.serveMerchant(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(e.srv.Close)
	e.endpoint = e.srv.URL + xo.endpointPath

	tok := validTestToken()
	tok.MerchantEndpoint = ""
	tok.ChainID = xo.chainID
	tok.ProductID = normalizeHex32(externalEndpointProductID(e.endpoint))
	tok.SetupURL = e.srv.URL + "/.well-known/opensouk"
	e.tokProduct = tok.ProductID
	e.rawTok = signTestToken(t, priv, tok)
	e.refLink = e.srv.URL + "/r/" + e.rawTok

	t.Setenv("CHAIN_ID", big.NewInt(xo.chainID).String())
	t.Setenv("ATTESTATION_ORIGIN", e.srv.URL)
	t.Setenv("FACILITATOR_ORIGIN", e.srv.URL)
	t.Setenv("BASE_RPC_URL", e.srv.URL+"/rpc")
	t.Setenv("SPLIT_ROUTER_ADDRESS", extRouter)
	t.Setenv("AGENT_REGISTRY_ADDRESS", extRegistry)
	t.Setenv(responseDirEnv, filepath.Join(e.base, "responses"))
	t.Setenv("X402_REPORT_WAIT", "2s")
	resetExtGlobals(t)
	reportRetrySleep = func(ctx context.Context, d time.Duration) error {
		e.extEnv.mu.Lock()
		e.sleeps = append(e.sleeps, d)
		e.extEnv.mu.Unlock()
		return ctx.Err()
	}
	prev := signerKeys
	signerKeys = &keystore{fallback: e.signer}
	t.Cleanup(func() { signerKeys = prev })
	return e
}

func (e *x402Env) serveMerchant(w http.ResponseWriter, r *http.Request) {
	sig := r.Header.Get("PAYMENT-SIGNATURE")
	if sig == "" {
		sig = r.Header.Get("X-PAYMENT")
	}
	if sig == "" {
		e.mu2.Lock()
		e.probes++
		e.probeHdr = r.Header.Clone()
		e.mu2.Unlock()
		if e.xo.probeStatus != 0 {
			w.WriteHeader(e.xo.probeStatus)
			return
		}
		h, body := http.Header{"Payment-Required": {x402Fixture(e.t, "tbs-weather-current.payment-required")}}, x402Fixture(e.t, "tbs-weather-current.body.json")
		if e.xo.challenge != nil {
			h, body = e.xo.challenge(e)
		}
		for k, v := range h {
			w.Header()[k] = v
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusPaymentRequired)
		_, _ = w.Write([]byte(body))
		return
	}
	var p struct {
		Payload struct {
			Authorization struct {
				From  string `json:"from"`
				Nonce string `json:"nonce"`
			} `json:"authorization"`
		} `json:"payload"`
	}
	_ = decodeX402Header(sig, &p)
	e.mu2.Lock()
	e.paidCalls++
	e.paidMethod, e.paidURL, e.paidHdr = r.Method, r.URL.String(), r.Header.Clone()
	e.mu2.Unlock()
	e.extEnv.mu.Lock()
	e.paidHeader = sig
	e.payer = common.HexToAddress(p.Payload.Authorization.From)
	e.nonce = common.HexToHash(p.Payload.Authorization.Nonce)
	e.paid = true
	e.extEnv.mu.Unlock()
	if !e.xo.noPayResponse {
		pr, _ := encodeX402Header(map[string]any{"success": true, "transaction": extTxHash.Hex(), "network": "eip155:8453", "payer": p.Payload.Authorization.From})
		w.Header().Set("PAYMENT-RESPONSE", pr)
	}
	w.Header().Set("Content-Type", "application/json")
	st := e.xo.paidStatus
	if st == 0 {
		st = http.StatusOK
	}
	w.WriteHeader(st)
	_, _ = w.Write([]byte(`{"temp_c":21.3,"city":"Paris"}`))
}

func (e *x402Env) calls() (probes, paid, catalog, fac int) {
	e.mu2.Lock()
	defer e.mu2.Unlock()
	e.extEnv.mu.Lock()
	defer e.extEnv.mu.Unlock()
	return e.probes, e.paidCalls, e.catalogCalls, e.facCalls
}

// refusedBeforeSigning asserts nothing reached the merchant with a payment and nothing was stored.
func (e *x402Env) refusedBeforeSigning(err error, want string) {
	e.t.Helper()
	if err == nil || !strings.Contains(err.Error(), want) || !strings.Contains(err.Error(), "nothing was paid") {
		e.t.Fatalf("want a refusal naming %q, got %v", want, err)
	}
	if _, paid, _, fac := e.calls(); paid != 0 || fac != 0 {
		e.t.Fatalf("refused purchase still paid %d times and reported %d times", paid, fac)
	}
	if es, _ := listOutbox(e.outbox()); len(es) != 0 {
		e.t.Fatalf("refused purchase left %d outbox entries", len(es))
	}
}

func TestPayExternalX402_HappyPathRealTBSChallenge(t *testing.T) {
	e := x402PayEnv(t, x402Opts{})
	out, err := e.pay(payForProductInput{Request: &payRequest{Query: map[string]string{"city": "Paris"}}})
	if err != nil {
		t.Fatal(err)
	}
	en := e.onlyEntry()
	if en.Provider != "x402" || en.State != stateDone || en.InvoiceID != en.Nonce || !x402NonceForm(en.Nonce) {
		t.Fatalf("entry %+v", en)
	}
	if out.SettlementMode != "external" || out.InvoiceID != en.Nonce || out.AmountUSDC != "2000" || out.TxHash != extTxHash.Hex() ||
		out.PaymentStatus != "settled" || out.ReportStatus != "recorded" || out.PurchaseID != "21" || out.OrderStatus != "" || out.EscrowID != "" {
		t.Fatalf("output %+v", out)
	}
	if out.Response != `{"temp_c":21.3,"city":"Paris"}` || out.ContentType != "application/json" || out.ResponseFile == "" {
		t.Fatalf("response %q %q %q", out.Response, out.ContentType, out.ResponseFile)
	}
	if b, err := os.ReadFile(out.ResponseFile); err != nil || string(b) != out.Response {
		t.Fatalf("response file: %v %q", err, b)
	}

	// The request: GET by default, the agent's query, no OpenSouk headers to a third party.
	if e.paidMethod != http.MethodGet || e.paidURL != "/weather/current?city=Paris" {
		t.Fatalf("paid request %s %s", e.paidMethod, e.paidURL)
	}
	for _, h := range []http.Header{e.probeHdr, e.paidHdr} {
		for k := range h {
			if strings.HasPrefix(strings.ToLower(k), "x-referrer") {
				t.Fatalf("sent %s to the merchant", k)
			}
		}
	}

	// The payment: a v2 PAYMENT-SIGNATURE whose accepted is the merchant's offer byte for byte,
	// and a TransferWithAuthorization to the payTo signed by the payer.
	raw, err := base64.StdEncoding.DecodeString(e.paidHeader)
	if err != nil {
		t.Fatal(err)
	}
	var p struct {
		X402Version int             `json:"x402Version"`
		Accepted    json.RawMessage `json:"accepted"`
		Resource    *x402types.ResourceInfo
		Payload     struct {
			Signature     string                        `json:"signature"`
			Authorization evm.ExactEIP3009Authorization `json:"authorization"`
		} `json:"payload"`
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		t.Fatal(err)
	}
	var fx x402types.PaymentRequired
	_ = decodeX402Header(x402Fixture(t, "tbs-weather-current.payment-required"), &fx)
	want, _ := json.Marshal(fx.Accepts[0])
	if p.X402Version != 2 || string(p.Accepted) != string(want) || p.Resource == nil || p.Resource.URL != fx.Resource.URL {
		t.Fatalf("payload version %d accepted %s resource %+v", p.X402Version, p.Accepted, p.Resource)
	}
	a := p.Payload.Authorization
	if a.To != tbsPayTo || a.Value != "2000" || a.From != e.signer.Address().Hex() || a.Nonce != en.Nonce {
		t.Fatalf("authorization %+v", a)
	}
	h, err := evm.HashEIP3009Authorization(a, big.NewInt(8453), baseUSDC.Hex(), "USD Coin", "2")
	if err != nil {
		t.Fatal(err)
	}
	if recoverSig(t, h, p.Payload.Signature) != e.signer.Address() {
		t.Fatal("transfer signature does not recover to the payer")
	}

	// The report: invoiceId is the nonce, signed over by the payer.
	if len(e.facBodies) != 1 {
		t.Fatalf("reports %d", len(e.facBodies))
	}
	fb := e.facBodies[0]
	if fb["invoiceId"] != en.Nonce || fb["txHash"] != extTxHash.Hex() || fb["buyerAgentId"] != float64(7) || fb["attributionToken"] != e.rawTok {
		t.Fatalf("report %v", fb)
	}
	th, _ := attributionTokenHash(e.rawTok)
	digest, err := computeExternalPurchaseDigest(externalPurchaseCommitment{
		Payer: e.signer.Address(), TxHash: extTxHash, InvoiceID: en.Nonce, BuyerAgentID: big.NewInt(7), AttributionTokenHash: th,
	}, 8453, common.HexToAddress(extRouter))
	if err != nil {
		t.Fatal(err)
	}
	if recoverSig(t, digest, fb["buyerSignature"].(string)) != e.signer.Address() {
		t.Fatal("report signature does not recover to the payer")
	}
}

func x402NonceForm(s string) bool {
	if len(s) != 66 || s[:2] != "0x" {
		return false
	}
	for _, c := range s[2:] {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

func TestPayExternalX402_RealCoinGeckoChallengePaysBaseOffer(t *testing.T) {
	e := x402PayEnv(t, x402Opts{
		settlement: []string{coingeckoPayTo},
		challenge: func(e *x402Env) (http.Header, string) {
			return http.Header{"Payment-Required": {x402Fixture(e.t, "coingecko-simple-price.payment-required")}},
				x402Fixture(e.t, "coingecko-simple-price.body.json")
		},
		catalog: func(e *x402Env) string {
			return `{"products":[{"product_id":"` + e.tokProduct + `","price_usdc":5000}]}`
		},
	})
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.AmountUSDC != "5000" || out.ReportStatus != "recorded" {
		t.Fatalf("output %+v", out)
	}
	var p struct {
		Accepted x402types.PaymentRequirements `json:"accepted"`
	}
	_ = decodeX402Header(e.paidHeader, &p)
	if p.Accepted.Network != "eip155:8453" || p.Accepted.PayTo != coingeckoPayTo {
		t.Fatalf("accepted %+v", p.Accepted)
	}
}

func TestPayExternalX402_RefusesPayToOutsideSettlement(t *testing.T) {
	e := x402PayEnv(t, x402Opts{settlement: []string{coingeckoPayTo}})
	_, err := e.pay(payForProductInput{})
	e.refusedBeforeSigning(err, "payTo")
}

func TestPayExternalX402_RefusesWrongAssetOrNetwork(t *testing.T) {
	for name, mutate := range map[string]func(a map[string]any){
		"asset":   func(a map[string]any) { a["asset"] = "0x4200000000000000000000000000000000000006" },
		"network": func(a map[string]any) { a["network"] = "eip155:84532" },
	} {
		t.Run(name, func(t *testing.T) {
			e := x402PayEnv(t, x402Opts{challenge: func(e *x402Env) (http.Header, string) {
				return http.Header{"Payment-Required": {x402V2Header(e.t, mutate)}}, "{}"
			}})
			_, err := e.pay(payForProductInput{})
			e.refusedBeforeSigning(err, map[string]string{"asset": "asset", "network": "no payment on chain 8453"}[name])
		})
	}
}

func TestPayExternalX402_RefusesPriceTheFacilitatorWouldReject(t *testing.T) {
	for name, tc := range map[string]struct {
		catalog string
		want    string
	}{
		"far above listed": {`{"products":[{"product_id":"%P","price_usdc":1000}]}`, "listed price is 1000"},
		"band edge +11%":   {`{"products":[{"product_id":"%P","price_usdc":1801}]}`, "listed price is 1801"},
		"no price":         {`{"products":[{"product_id":"%P","price_usdc":null}]}`, "no listed price"},
		"not listed":       {`{"products":[]}`, "not in the merchant's catalog"},
	} {
		t.Run(name, func(t *testing.T) {
			e := x402PayEnv(t, x402Opts{catalog: func(e *x402Env) string { return strings.ReplaceAll(tc.catalog, "%P", e.tokProduct) }})
			_, err := e.pay(payForProductInput{})
			e.refusedBeforeSigning(err, tc.want)
		})
	}
	// 2000 against 1819 is 9.95% off: inside the band.
	e := x402PayEnv(t, x402Opts{catalog: func(e *x402Env) string {
		return `{"products":[{"product_id":"` + e.tokProduct + `","price_usdc":1819}]}`
	}})
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
}

func TestPayExternalX402_SpendLimitsBeforeSigning(t *testing.T) {
	e := x402PayEnv(t, x402Opts{})
	_, err := e.pay(payForProductInput{MaxAmount: "1999"})
	e.refusedBeforeSigning(err, "exceeds approved max_amount")
}

func TestPayExternalX402_NonPaymentProbeRefuses(t *testing.T) {
	e := x402PayEnv(t, x402Opts{probeStatus: http.StatusBadRequest})
	_, err := e.pay(payForProductInput{})
	e.refusedBeforeSigning(err, "HTTP 400, not 402")
}

func TestPayExternalX402_EarlyRefusals(t *testing.T) {
	e := x402PayEnv(t, x402Opts{})
	for want, in := range map[string]payForProductInput{
		"votes on x402":         {SubmitVotes: []voteArg{{ReviewID: 1, Reasoning: "x"}}},
		"differs from the ref":  {ProductID: "0x00000000000000000000000000000000000000000000000000000000000000aa"},
		"not on the product's":  {URL: "https://elsewhere.example/weather/current"},
		"only GET and POST":     {Request: &payRequest{Method: "PUT"}},
		"a GET request carries": {Request: &payRequest{Method: "GET", Body: "{}"}},
		"non-negative integer":  {AgentID: "-1"},
	} {
		if _, err := e.pay(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	if probes, paid, _, _ := e.calls(); probes != 0 || paid != 0 {
		t.Fatalf("early refusals reached the merchant: probes %d paid %d", probes, paid)
	}
}

func TestPayExternalX402_TemplatedEndpointNeedsConcreteURL(t *testing.T) {
	e := x402PayEnv(t, x402Opts{endpointPath: "/tokens/:address"})
	_, err := e.pay(payForProductInput{})
	if err == nil || !strings.Contains(err.Error(), "template") {
		t.Fatalf("templated endpoint without url: %v", err)
	}
	if probes, _, _, _ := e.calls(); probes != 0 {
		t.Fatal("probed a template")
	}
	if _, err := e.pay(payForProductInput{URL: e.srv.URL + "/tokens/0xabc/extra"}); err == nil {
		t.Fatal("url that does not fit the template accepted")
	}
	out, err := e.pay(payForProductInput{URL: e.srv.URL + "/tokens/0xdac17f958d2ee523a2206206994597c13d831ec7"})
	if err != nil || out.ReportStatus != "recorded" {
		t.Fatalf("concrete url: %v %+v", err, out)
	}
	if e.paidURL != "/tokens/0xdac17f958d2ee523a2206206994597c13d831ec7" {
		t.Fatalf("paid %s", e.paidURL)
	}
}

func TestPayExternalX402_V1ChallengeSendsXPayment(t *testing.T) {
	e := x402PayEnv(t, x402Opts{challenge: func(e *x402Env) (http.Header, string) {
		return http.Header{}, x402V1Body("base", baseUSDC.Hex(), tbsPayTo, "2000")
	}})
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	if e.paidHdr.Get("X-PAYMENT") == "" || e.paidHdr.Get("PAYMENT-SIGNATURE") != "" {
		t.Fatalf("v1 payment header missing: %v", e.paidHdr)
	}
	var p x402types.PaymentPayloadV1
	if err := decodeX402Header(e.paidHdr.Get("X-PAYMENT"), &p); err != nil {
		t.Fatal(err)
	}
	if p.X402Version != 1 || p.Scheme != "exact" || p.Network != "base" || p.Payload["signature"] == nil {
		t.Fatalf("v1 payload %+v", p)
	}
}

func sepoliaChallenge(asset string, extra map[string]any) func(e *x402Env) (http.Header, string) {
	return func(e *x402Env) (http.Header, string) {
		return http.Header{"Payment-Required": {x402V2Header(e.t, func(a map[string]any) {
			a["network"], a["asset"] = "eip155:84532", asset
			if extra == nil {
				delete(a, "extra")
			} else {
				a["extra"] = extra
			}
		})}}, ""
	}
}

type paidAuth struct {
	Accepted map[string]any `json:"accepted"`
	Payload  struct {
		Signature     string                        `json:"signature"`
		Authorization evm.ExactEIP3009Authorization `json:"authorization"`
	} `json:"payload"`
}

func TestPayExternalX402_RouterTokenOnBaseSepolia(t *testing.T) {
	e := x402PayEnv(t, x402Opts{chainID: 84532, challenge: sepoliaChallenge(mockUSDC, nil)})
	out, err := e.pay(payForProductInput{})
	if err != nil || out.ReportStatus != "recorded" {
		t.Fatalf("%v %+v", err, out)
	}
	var p paidAuth
	_ = decodeX402Header(e.paidHeader, &p)
	if _, ok := p.Accepted["extra"]; ok {
		t.Fatal("accepted gained an extra the merchant did not send")
	}
	// MockUSDC's domain: its name(), version "2" (its version() reverts).
	h, _ := evm.HashEIP3009Authorization(p.Payload.Authorization, big.NewInt(84532), mockUSDC, "USD Coin", "2")
	if recoverSig(t, h, p.Payload.Signature) != e.signer.Address() {
		t.Fatal("not signed under MockUSDC's domain")
	}

	circle := x402PayEnv(t, x402Opts{chainID: 84532, challenge: sepoliaChallenge(circleSepoliaUSDC, map[string]any{"name": "USDC", "version": "2"})})
	_, err = circle.pay(payForProductInput{})
	if err == nil || !strings.Contains(err.Error(), "not the protocol's payment token "+mockUSDC) || !strings.Contains(err.Error(), "nothing was paid") {
		t.Fatalf("Circle USDC on a MockUSDC router: %v", err)
	}
	if _, paid, _, _ := circle.calls(); paid != 0 {
		t.Fatal("paid an asset the router does not count")
	}
}

func TestPayExternalX402_MainnetRouterMustPayBaseUSDC(t *testing.T) {
	e := x402PayEnv(t, x402Opts{})
	e.setOpts(func(o *extOpts) { o.routerToken = common.HexToAddress(mockUSDC) })
	_, err := e.pay(payForProductInput{})
	if err == nil || !strings.Contains(err.Error(), "not Base USDC") || !strings.Contains(err.Error(), "nothing was paid") {
		t.Fatalf("got %v", err)
	}
	if probes, paid, _, _ := e.calls(); probes != 0 || paid != 0 {
		t.Fatalf("probes %d paid %d", probes, paid)
	}
}

func TestPayExternalX402_DomainFallbackReadsTokenName(t *testing.T) {
	t.Run("name from the token", func(t *testing.T) {
		e := x402PayEnv(t, x402Opts{chainID: 84532, challenge: sepoliaChallenge(mockUSDC, nil)})
		e.setOpts(func(o *extOpts) { o.tokenName = "Mock Dollar" })
		if _, err := e.pay(payForProductInput{}); err != nil {
			t.Fatal(err)
		}
		var p paidAuth
		_ = decodeX402Header(e.paidHeader, &p)
		h, _ := evm.HashEIP3009Authorization(p.Payload.Authorization, big.NewInt(84532), mockUSDC, "Mock Dollar", "2")
		if recoverSig(t, h, p.Payload.Signature) != e.signer.Address() {
			t.Fatal("domain name not read from the token")
		}
	})
	t.Run("extra wins", func(t *testing.T) {
		e := x402PayEnv(t, x402Opts{chainID: 84532, challenge: sepoliaChallenge(mockUSDC, map[string]any{"name": "Merchant Says", "version": "3"})})
		e.setOpts(func(o *extOpts) { o.tokenName = "-" })
		if _, err := e.pay(payForProductInput{}); err != nil {
			t.Fatal(err)
		}
		var p paidAuth
		_ = decodeX402Header(e.paidHeader, &p)
		h, _ := evm.HashEIP3009Authorization(p.Payload.Authorization, big.NewInt(84532), mockUSDC, "Merchant Says", "3")
		if recoverSig(t, h, p.Payload.Signature) != e.signer.Address() {
			t.Fatal("extra.name/version not used")
		}
	})
	t.Run("name unreadable", func(t *testing.T) {
		e := x402PayEnv(t, x402Opts{chainID: 84532, challenge: sepoliaChallenge(mockUSDC, nil)})
		e.setOpts(func(o *extOpts) { o.tokenName = "-" })
		_, err := e.pay(payForProductInput{})
		if err == nil || !strings.Contains(err.Error(), "name()") || !strings.Contains(err.Error(), "nothing was paid") {
			t.Fatalf("got %v", err)
		}
		if _, paid, _, _ := e.calls(); paid != 0 {
			t.Fatal("paid without a domain")
		}
		if entries, _ := listOutbox(e.outbox()); len(entries) != 0 {
			t.Fatalf("outbox kept %d entries for an unsigned payment", len(entries))
		}
	})
}

func TestPayExternalX402_ReportRetriedOn503And429(t *testing.T) {
	for _, st := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		e := x402PayEnv(t, x402Opts{
			facHeader: http.Header{"Retry-After": {"1"}},
			facilitator: func(n int) (int, string) {
				if n < 3 {
					return st, `{"error":"transaction not found or not yet confirmed, retry"}`
				}
				return http.StatusOK, `{"status":"confirmed","purchaseId":21,"priceFlagged":false}`
			},
		})
		out, err := e.pay(payForProductInput{})
		if err != nil || out.ReportStatus != "recorded" || out.PurchaseID != "21" {
			t.Fatalf("%d: %v %+v", st, err, out)
		}
		if _, _, _, fac := e.calls(); fac != 3 || len(e.sleeps) != 2 {
			t.Fatalf("%d: reports %d sleeps %v", st, fac, e.sleeps)
		}
	}
}

func TestPayExternalX402_ReportTerminalOn400And409(t *testing.T) {
	for _, st := range []int{http.StatusBadRequest, http.StatusConflict} {
		e := x402PayEnv(t, x402Opts{facilitator: func(int) (int, string) {
			return st, `{"error":"amount paid is not within 10% of the product's listed price"}`
		}})
		out, err := e.pay(payForProductInput{})
		if err != nil || out.ReportStatus != "rejected" || !strings.Contains(out.ReportError, "within 10%") || out.PaymentStatus != "settled" {
			t.Fatalf("%d: %v %+v", st, err, out)
		}
		if _, _, _, fac := e.calls(); fac != 1 {
			t.Fatalf("%d: terminal answer retried: %d reports", st, fac)
		}
		if en := e.onlyEntry(); en.State != stateFailed {
			t.Fatalf("%d: entry %s", st, en.State)
		}
	}
}

func TestPayExternalX402_ReportQueuedWhenWaitRunsOut(t *testing.T) {
	e := x402PayEnv(t, x402Opts{facilitator: func(int) (int, string) { return http.StatusServiceUnavailable, `{}` }})
	t.Setenv("X402_REPORT_WAIT", "0s")
	out, err := e.pay(payForProductInput{})
	if err != nil || out.ReportStatus != "queued" || !strings.Contains(out.NextSteps, "Do not pay again") {
		t.Fatalf("%v %+v", err, out)
	}
	if en := e.onlyEntry(); en.State != stateReady || en.BuyerSignature == "" {
		t.Fatalf("entry %+v", en)
	}
}

func TestPayExternalX402_IdempotentRetryResumes(t *testing.T) {
	e := x402PayEnv(t, x402Opts{facilitator: func(n int) (int, string) {
		if n == 1 {
			return http.StatusServiceUnavailable, `{}`
		}
		return http.StatusOK, `{"status":"confirmed","purchaseId":21}`
	}})
	t.Setenv("X402_REPORT_WAIT", "0s")
	first, err := e.pay(payForProductInput{IdempotencyKey: "intent-9"})
	if err != nil || first.ReportStatus != "queued" {
		t.Fatalf("%v %+v", err, first)
	}
	second, err := e.pay(payForProductInput{IdempotencyKey: "intent-9"})
	if err != nil {
		t.Fatal(err)
	}
	probes, paid, _, _ := e.calls()
	if probes != 1 || paid != 1 {
		t.Fatalf("retry reached the merchant again: probes %d paid %d", probes, paid)
	}
	if second.ReportStatus != "recorded" || second.InvoiceID != first.InvoiceID || second.Warning != resumedWarning || second.ResponseFile != first.ResponseFile {
		t.Fatalf("resume %+v", second)
	}
	if first.InvoiceID != "0x"+common.Bytes2Hex(func() []byte { n := x402Nonce(e.signer.Address(), "intent-9"); return n[:] }()) {
		t.Fatal("idempotent nonce not derived from the key")
	}
}

func TestPayExternalX402_PaidRequestFailureSaysMoneyMayHaveMoved(t *testing.T) {
	e := x402PayEnv(t, x402Opts{paidStatus: http.StatusInternalServerError})
	_, err := e.pay(payForProductInput{})
	if err == nil || !strings.Contains(err.Error(), "money may have moved") || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("%v", err)
	}
	if en := e.onlyEntry(); en.State != stateAwaitingTx || en.Provider != "x402" {
		t.Fatalf("entry %+v", en)
	}
	if _, _, _, fac := e.calls(); fac != 0 {
		t.Fatal("reported a purchase whose payment was not confirmed")
	}
}

func TestPayExternalX402_FindsTxWithoutPaymentResponse(t *testing.T) {
	e := x402PayEnv(t, x402Opts{noPayResponse: true})
	out, err := e.pay(payForProductInput{})
	if err != nil || out.TxHash != extTxHash.Hex() || out.ReportStatus != "recorded" {
		t.Fatalf("%v %+v", err, out)
	}
}

func TestGetBitrefillOrder_RefusesX402Entry(t *testing.T) {
	e := x402PayEnv(t, x402Opts{})
	out, err := e.pay(payForProductInput{})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = handleGetBitrefillOrder(context.Background(), nil, getBitrefillOrderInput{InvoiceID: out.InvoiceID, AgentID: "7"})
	if err == nil || !strings.Contains(err.Error(), "x402 purchase") {
		t.Fatalf("%v", err)
	}
}

func TestPayExternalX402_KeyUsedForBitrefillRefuses(t *testing.T) {
	e := x402PayEnv(t, x402Opts{})
	ts := time.Now().UTC()
	prior := outboxEntry{ChainID: 8453, InvoiceID: "inv-1", Payer: e.signer.Address().Hex(), IdempotencyKey: "intent-1",
		State: stateDone, CreatedAt: ts, UpdatedAt: ts}
	if err := writeOutboxEntry(e.outbox(), prior); err != nil {
		t.Fatal(err)
	}
	_, err := e.pay(payForProductInput{IdempotencyKey: "intent-1"})
	if err == nil || !strings.Contains(err.Error(), "already used for a Bitrefill purchase") {
		t.Fatalf("%v", err)
	}
	if probes, paid, _, _ := e.calls(); probes != 0 || paid != 0 {
		t.Fatal("reached the merchant")
	}
}
