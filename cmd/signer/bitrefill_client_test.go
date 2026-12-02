package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
	"github.com/x402-foundation/x402/go/mechanisms/evm"
	x402types "github.com/x402-foundation/x402/go/types"
)

const (
	brFixtureAddr = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
	brPayTo       = "0x480CD46E6faDe651a0437DeaddA53D5c8e7D846A"
)

func brFixture(t *testing.T, name string) []byte {
	t.Helper()
	b, err := os.ReadFile("testdata/bitrefill/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// brRewrite points the fixture's api.bitrefill.com URLs and domain at the stub.
func brRewrite(b []byte, srv *httptest.Server) []byte {
	host := strings.TrimPrefix(srv.URL, "http://")
	s := strings.ReplaceAll(string(b), "https://api.bitrefill.com", srv.URL)
	s = strings.ReplaceAll(s, `"domain":"api.bitrefill.com"`, `"domain":"`+host+`"`)
	return []byte(s)
}

func brTestClient(srv *httptest.Server) *bitrefillClient {
	return &bitrefillClient{origin: srv.URL, http: srv.Client(), now: time.Now}
}

func brTestSigner(t *testing.T) Signer {
	t.Helper()
	s, err := newLocalSignerFromHex(testLocalKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func fixtureInfo(t *testing.T) siwxInfo {
	t.Helper()
	var env struct {
		Ext map[string]struct {
			Info siwxInfo `json:"info"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(brFixture(t, "connect-402.json"), &env); err != nil {
		t.Fatal(err)
	}
	return env.Ext["sign-in-with-x"].Info
}

func TestBuildSIWXMessage_Golden(t *testing.T) {
	want := strings.Join([]string{
		"api.bitrefill.com wants you to sign in with your Ethereum account:",
		brFixtureAddr,
		"",
		"Sign in to Bitrefill to access your orders and gift card codes. Sign this message with the same wallet that paid the invoice (no account or password needed).",
		"",
		"URI: https://api.bitrefill.com/x402/connect",
		"Version: 1",
		"Chain ID: 8453",
		"Nonce: b3c41f18430b818729d7f00679ab71a0",
		"Issued At: 2026-12-02T18:12:02.122Z",
		"Expiration Time: 2026-12-02T18:17:02.122Z",
		"Resources:",
		"- https://api.bitrefill.com/x402/connect",
	}, "\n")
	got := buildSIWXMessage(fixtureInfo(t), common.HexToAddress(brFixtureAddr))
	if got != want {
		t.Fatalf("message mismatch:\n%s\nwant:\n%s", got, want)
	}
	info := fixtureInfo(t)
	info.NotBefore, info.RequestID = "2026-12-02T18:00:00Z", "rid"
	g := buildSIWXMessage(info, common.HexToAddress(brFixtureAddr))
	if !strings.Contains(g, "Expiration Time: 2026-12-02T18:17:02.122Z\nNot Before: 2026-12-02T18:00:00Z\nRequest ID: rid\nResources:") {
		t.Fatalf("optional lines misplaced:\n%s", g)
	}
}

type connectStub struct {
	srv       *httptest.Server
	signIns   atomic.Int32
	challenge atomic.Int32
	mutate    func(string) string
	got       chan map[string]any
}

func newConnectStub(t *testing.T) *connectStub {
	t.Helper()
	cs := &connectStub{got: make(chan map[string]any, 8)}
	cs.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/x402/connect" {
			http.NotFound(w, r)
			return
		}
		h := r.Header.Get("SIGN-IN-WITH-X")
		if h == "" {
			cs.challenge.Add(1)
			body := string(brRewrite(brFixture(t, "connect-402.json"), cs.srv))
			if cs.mutate != nil {
				body = cs.mutate(body)
			}
			w.WriteHeader(402)
			_, _ = w.Write([]byte(body))
			return
		}
		cs.signIns.Add(1)
		raw, err := base64.StdEncoding.DecodeString(h)
		if err != nil {
			w.WriteHeader(400)
			return
		}
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		cs.got <- m
		_, _ = w.Write([]byte(`{"token":"sess-SECRET-1","token_header":"X-Access-Token","expires_in":7200}`))
	}))
	t.Cleanup(cs.srv.Close)
	return cs
}

func TestBitrefillSession_SignsChallenge(t *testing.T) {
	cs := newConnectStub(t)
	c := brTestClient(cs.srv)
	s := brTestSigner(t)
	tok, err := c.session(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	if tok != "sess-SECRET-1" {
		t.Fatalf("token %q", tok)
	}
	m := <-cs.got
	if m["address"] != s.Address().Hex() || m["chainId"] != "eip155:8453" || m["type"] != "eip191" {
		t.Fatalf("header fields: %v", m)
	}
	info := fixtureInfo(t)
	host := strings.TrimPrefix(cs.srv.URL, "http://")
	if m["domain"] != host || m["uri"] != cs.srv.URL+"/x402/connect" || m["nonce"] != info.Nonce ||
		m["issuedAt"] != info.IssuedAt || m["expirationTime"] != info.ExpirationTime || m["version"] != "1" || m["statement"] != info.Statement {
		t.Fatalf("info fields not echoed: %v", m)
	}
	if rs, _ := m["resources"].([]any); len(rs) != 1 || rs[0] != cs.srv.URL+"/x402/connect" {
		t.Fatalf("resources: %v", m["resources"])
	}
	sigHex, _ := m["signature"].(string)
	sig, err := hexDecode0x(sigHex)
	if err != nil || len(sig) != 65 {
		t.Fatalf("signature: %v len %d", err, len(sig))
	}
	info.Domain, info.URI, info.Resources = host, cs.srv.URL+"/x402/connect", []string{cs.srv.URL + "/x402/connect"}
	msg := buildSIWXMessage(info, s.Address())
	sig[64] -= 27
	pub, err := crypto.SigToPub(accounts.TextHash([]byte(msg)), sig)
	if err != nil || crypto.PubkeyToAddress(*pub) != s.Address() {
		t.Fatalf("signature does not recover the signer: %v", err)
	}
}

func hexDecode0x(s string) ([]byte, error) {
	return common.FromHex(s), nil
}

func TestBitrefillSession_CachedUntilFiveMinutesBeforeExpiry(t *testing.T) {
	cs := newConnectStub(t)
	c := brTestClient(cs.srv)
	base := time.Now()
	c.now = func() time.Time { return base }
	s := brTestSigner(t)
	for i := 0; i < 2; i++ {
		if _, err := c.session(context.Background(), s); err != nil {
			t.Fatal(err)
		}
	}
	if n := cs.signIns.Load(); n != 1 {
		t.Fatalf("sign-ins = %d, want 1", n)
	}
	c.now = func() time.Time { return base.Add(6899 * time.Second) }
	_, _ = c.session(context.Background(), s)
	if n := cs.signIns.Load(); n != 1 {
		t.Fatalf("sign-ins at +6899s = %d, want 1", n)
	}
	c.now = func() time.Time { return base.Add(6901 * time.Second) }
	_, _ = c.session(context.Background(), s)
	if n := cs.signIns.Load(); n != 2 {
		t.Fatalf("sign-ins at +6901s = %d, want 2", n)
	}
}

func TestBitrefillSession_RefusesForeignDomain(t *testing.T) {
	for name, mut := range map[string]func(string) string{
		"domain": func(b string) string {
			return strings.Replace(b, `"domain":"`, `"domain":"evil.example","x":"`, 1)
		},
		"uri": func(b string) string {
			i := strings.Index(b, `"uri":"`)
			j := strings.Index(b[i+7:], `"`)
			return b[:i+7] + "https://evil.example/x402/connect" + b[i+7+j:]
		},
	} {
		t.Run(name, func(t *testing.T) {
			cs := newConnectStub(t)
			cs.mutate = mut
			c := brTestClient(cs.srv)
			_, err := c.session(context.Background(), brTestSigner(t))
			if err == nil || !strings.Contains(err.Error(), "evil.example") {
				t.Fatalf("want error naming evil.example, got %v", err)
			}
			if n := cs.signIns.Load(); n != 0 {
				t.Fatalf("signed in %d times against a foreign challenge", n)
			}
		})
	}
}

func TestCreateInvoice_Body(t *testing.T) {
	var gotBody, gotTok, gotAff string
	var affSet bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotBody, gotTok = string(b), r.Header.Get("X-Access-Token")
		_, affSet = r.Header["X-Bitrefill-Affiliate-Id"]
		gotAff = r.Header.Get(bitrefillAffiliateHeader)
		if r.URL.Path != "/x402/invoice/create" || r.Method != "POST" {
			t.Errorf("%s %s", r.Method, r.URL.Path)
		}
		_, _ = w.Write(brFixture(t, "invoice-create.json"))
	}))
	defer srv.Close()
	c := brTestClient(srv)
	inv, err := c.createInvoice(context.Background(), "sess-SECRET-1", "amazon_com-usa", "5", "opensouk")
	if err != nil {
		t.Fatal(err)
	}
	if gotBody != `{"items":[{"product_id":"amazon_com-usa","package_value":"5"}]}` {
		t.Fatalf("body %s", gotBody)
	}
	if gotTok != "sess-SECRET-1" || gotAff != "opensouk" {
		t.Fatalf("headers tok=%q aff=%q", gotTok, gotAff)
	}
	if inv.InvoiceID != "75b1204f-8b36-42bf-a84b-2296d03195e0" || inv.PriceUSDC != "5250000" || inv.ExpiresInMinutes != 30 {
		t.Fatalf("invoice %+v", inv)
	}
	if _, err := c.createInvoice(context.Background(), "sess-SECRET-1", "amazon_com-usa", "5", ""); err != nil {
		t.Fatal(err)
	}
	if affSet {
		t.Fatal("affiliate header sent with empty affiliate id")
	}
}

func TestCreateInvoice_RecipientProductRefused(t *testing.T) {
	for _, body := range []string{
		`{"error_code":"RECIPIENT_REQUIRED"}`,
		`{"error_code":"BAD","message":"this product needs a Recipient phone number"}`,
		`{"message":"Refill not supported"}`,
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(400)
			_, _ = w.Write([]byte(body))
		}))
		_, err := brTestClient(srv).createInvoice(context.Background(), "t", "x", "5", "")
		srv.Close()
		if err == nil || !strings.Contains(err.Error(), "needs a recipient") || !strings.Contains(err.Error(), "nothing was paid") {
			t.Fatalf("body %s: err %v", body, err)
		}
	}
}

func TestCreateInvoice_BitrefillNameIsNotARecipientRefusal(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(400)
		_, _ = w.Write([]byte(`{"error_code":"INVALID_PACKAGE","message":"see https://docs.bitrefill.com/x402 for Bitrefill packages"}`))
	}))
	defer srv.Close()
	_, err := brTestClient(srv).createInvoice(context.Background(), "t", "x", "5", "")
	if err == nil || strings.Contains(err.Error(), "needs a recipient") {
		t.Fatalf("got %v", err)
	}
}

// pay settles on-chain, so neither the http.Client nor the call may cut it below 90 s.
func TestPay_EffectiveTimeoutAtLeast90s(t *testing.T) {
	c, err := newBitrefillClient()
	if err != nil {
		t.Fatal(err)
	}
	if c.http.Timeout != 0 && c.http.Timeout < 90*time.Second {
		t.Fatalf("http.Client.Timeout %v caps pay", c.http.Timeout)
	}
	var left time.Duration
	c.origin = "http://stub.invalid"
	c.http.Transport = rtFunc(func(r *http.Request) (*http.Response, error) {
		d, ok := r.Context().Deadline()
		if !ok {
			t.Error("pay request has no deadline")
		}
		left = time.Until(d)
		return &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: r}, nil
	})
	if _, err := c.pay(context.Background(), "inv", "H"); err != nil {
		t.Fatal(err)
	}
	if left < 85*time.Second {
		t.Fatalf("pay deadline %v, want about 90s", left)
	}
}

type rtFunc func(*http.Request) (*http.Response, error)

func (f rtFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestCreateInvoice_ErrorsNeverCarryToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(500)
		_ = json.NewEncoder(w).Encode(map[string]any{"headers": r.Header, "error_code": r.Header.Get("X-Access-Token")})
	}))
	defer srv.Close()
	_, err := brTestClient(srv).createInvoice(context.Background(), "sess-SECRET-1", "x", "5", "")
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), "sess-SECRET-1") {
		t.Fatalf("error leaks the token: %v", err)
	}
}

func TestPaymentRequired_PrefersStdHeader(t *testing.T) {
	fixture := brFixture(t, "invoice-pay-402.json")
	var other x402types.PaymentRequired
	_ = json.Unmarshal(fixture, &other)
	other.Accepts[0].Amount = "999"
	otherJSON, _ := json.Marshal(other)
	mode := "header"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PAYMENT-SIGNATURE") != "" || r.Method != "POST" || r.URL.Path != "/x402/invoice/pay" {
			t.Errorf("unexpected request %s %s", r.Method, r.URL.Path)
		}
		switch mode {
		case "header":
			w.Header().Set("PAYMENT-REQUIRED", base64.StdEncoding.EncodeToString(fixture))
			w.WriteHeader(402)
			_, _ = w.Write(otherJSON)
		case "body":
			w.WriteHeader(402)
			_, _ = w.Write(fixture)
		default:
			_, _ = w.Write(fixture)
		}
	}))
	defer srv.Close()
	c := brTestClient(srv)
	pr, err := c.paymentRequired(context.Background(), "inv")
	if err != nil || pr.Accepts[0].Amount != "5250000" {
		t.Fatalf("header: %v %+v", err, pr.Accepts)
	}
	mode = "body"
	pr, err = c.paymentRequired(context.Background(), "inv")
	if err != nil || pr.Accepts[0].Amount != "5250000" {
		t.Fatalf("body: %v", err)
	}
	mode = "200"
	if _, err = c.paymentRequired(context.Background(), "inv"); err == nil {
		t.Fatal("200 must be an error")
	}
}

func TestSelectBitrefillRequirement(t *testing.T) {
	var base x402types.PaymentRequired
	if err := json.Unmarshal(brFixture(t, "invoice-pay-402.json"), &base); err != nil {
		t.Fatal(err)
	}
	clone := func(mut func(*x402types.PaymentRequired)) x402types.PaymentRequired {
		var pr x402types.PaymentRequired
		_ = json.Unmarshal(brFixture(t, "invoice-pay-402.json"), &pr)
		if mut != nil {
			mut(&pr)
		}
		return pr
	}
	baseIdx := func(pr *x402types.PaymentRequired) int {
		for i, a := range pr.Accepts {
			if a.Network == bitrefillNetwork {
				return i
			}
		}
		t.Fatal("no base entry")
		return -1
	}
	settle := []string{brPayTo}
	cases := []struct {
		name    string
		pr      x402types.PaymentRequired
		settle  []string
		wantErr string
	}{
		{"ok", clone(nil), settle, ""},
		{"lowercased settlement", clone(nil), []string{strings.ToLower(brPayTo)}, ""},
		{"payTo changed", clone(func(p *x402types.PaymentRequired) {
			p.Accepts[baseIdx(p)].PayTo = "0x0000000000000000000000000000000000000bad"
		}), settle, "payee"},
		{"amount high", clone(func(p *x402types.PaymentRequired) { p.Accepts[baseIdx(p)].Amount = "5250001" }), settle, "amount"},
		{"amount low", clone(func(p *x402types.PaymentRequired) { p.Accepts[baseIdx(p)].Amount = "5249999" }), settle, "amount"},
		{"asset changed", clone(func(p *x402types.PaymentRequired) {
			p.Accepts[baseIdx(p)].Asset = "0x0000000000000000000000000000000000000bad"
		}), settle, "asset"},
		{"scheme upto", clone(func(p *x402types.PaymentRequired) { p.Accepts[baseIdx(p)].Scheme = "upto" }), settle, "scheme"},
		{"base removed", clone(func(p *x402types.PaymentRequired) {
			i := baseIdx(p)
			p.Accepts = append(p.Accepts[:i], p.Accepts[i+1:]...)
		}), settle, "network"},
		{"empty accepts", clone(func(p *x402types.PaymentRequired) { p.Accepts = nil }), settle, "network"},
		{"empty settlement", clone(nil), nil, "payee"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := selectBitrefillRequirement(tc.pr, tc.settle, "5250000")
			if tc.wantErr == "" {
				if err != nil || got.Network != bitrefillNetwork || got.PayTo != brPayTo {
					t.Fatalf("got %+v, %v", got, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("want error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestX402Header_StdPadded(t *testing.T) {
	// {"a":"b"} is 9 bytes (no padding); {"a":"bb"} is 10 (two '='); {"a":"bbb"} is 11 (one '=').
	for _, in := range []map[string]string{{"a": "b"}, {"a": "bb"}, {"a": "bbb"}} {
		h, err := encodeX402Header(in)
		if err != nil {
			t.Fatal(err)
		}
		raw, _ := json.Marshal(in)
		if strings.ContainsAny(h, "-_") || (len(raw)%3 != 0) != strings.HasSuffix(h, "=") {
			t.Fatalf("not std padded: %q", h)
		}
		for _, hh := range []string{h, strings.TrimRight(h, "=")} {
			var dst map[string]string
			if err := decodeX402Header(hh, &dst); err != nil || dst["a"] != in["a"] {
				t.Fatalf("decode %q: %v %v", hh, err, dst)
			}
		}
	}
	h, _ := encodeX402Header(map[string]string{"a": "b\xff\xfe?>"})
	if strings.ContainsAny(h, "-_") {
		t.Fatalf("url-safe alphabet: %q", h)
	}
}

func TestPay_TxHintFromPaymentResponse(t *testing.T) {
	hash := "0x" + strings.Repeat("01", 32)
	mk := func(tx string) string {
		return base64.StdEncoding.EncodeToString([]byte(`{"success":true,"transaction":"` + tx + `"}`))
	}
	var hdrName, hdrVal string
	status := 200
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("PAYMENT-SIGNATURE") != "PAYHDR" {
			t.Errorf("payment header missing")
		}
		b, _ := io.ReadAll(r.Body)
		if string(b) != `{"invoice_id":"inv-1"}` {
			t.Errorf("body %s", b)
		}
		if hdrName != "" {
			w.Header().Set(hdrName, hdrVal)
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()
	c := brTestClient(srv)
	hdrName, hdrVal = "PAYMENT-RESPONSE", mk(hash)
	res, err := c.pay(context.Background(), "inv-1", "PAYHDR")
	if err != nil || res.Status != 200 || res.TxHint != common.HexToHash(hash) {
		t.Fatalf("%+v %v", res, err)
	}
	hdrName = "X-PAYMENT-RESPONSE"
	res, _ = c.pay(context.Background(), "inv-1", "PAYHDR")
	if res.TxHint != common.HexToHash(hash) {
		t.Fatalf("X- header not read: %+v", res)
	}
	hdrVal = mk("0x12")
	res, _ = c.pay(context.Background(), "inv-1", "PAYHDR")
	if res.TxHint != (common.Hash{}) {
		t.Fatalf("short hash accepted: %+v", res)
	}
	hdrName, status = "", 409
	res, err = c.pay(context.Background(), "inv-1", "PAYHDR")
	if err != nil || res.Status != 409 {
		t.Fatalf("409: %+v %v", res, err)
	}
}

func TestBitrefillStatus_OrderStatus(t *testing.T) {
	for _, tc := range []struct {
		s    bitrefillStatus
		want string
	}{
		{bitrefillStatus{DeliveryStatus: "all_delivered"}, "delivered"},
		{bitrefillStatus{}, "pending"},
		{bitrefillStatus{ErrorCode: "X"}, "failed"},
		{bitrefillStatus{ErrorCode: "X", DeliveryStatus: "partially_delivered"}, "partial"},
	} {
		if got := tc.s.orderStatus(); got != tc.want {
			t.Errorf("%+v = %q, want %q", tc.s, got, tc.want)
		}
	}
}

func TestBitrefillStatus_Requests(t *testing.T) {
	// status-delivered.json is an ASSUMED shape until a live purchase confirms the paid flow
	// (ticket 12); status-unpaid.json is the live 403 captured on 2026-12-02.
	mode := "delivered"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Access-Token") != "sess-SECRET-1" || r.URL.Query().Get("invoice_id") != "a/b" {
			t.Errorf("request %s %v", r.URL, r.Header)
		}
		switch mode {
		case "delivered":
			_, _ = w.Write(brFixture(t, "status-delivered.json"))
		case "403":
			w.WriteHeader(403)
			_, _ = w.Write(brFixture(t, "status-unpaid.json"))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	c := brTestClient(srv)
	st, raw, err := c.status(context.Background(), "sess-SECRET-1", "a/b")
	if err != nil || st.orderStatus() != "delivered" || len(raw) == 0 || len(st.RedemptionInfo) == 0 {
		t.Fatalf("%+v %v", st, err)
	}
	mode = "403"
	_, _, err = c.status(context.Background(), "sess-SECRET-1", "a/b")
	if err == nil || !strings.Contains(err.Error(), "not the paying wallet or the invoice is unpaid") || strings.Contains(err.Error(), "sess-SECRET-1") {
		t.Fatalf("403: %v", err)
	}
	mode = "404"
	if _, _, err = c.status(context.Background(), "sess-SECRET-1", "a/b"); err == nil || !strings.Contains(err.Error(), "not found") {
		t.Fatalf("404: %v", err)
	}
}

func TestValidInvoiceID(t *testing.T) {
	for _, s := range []string{"75b1204f-8b36-42bf-a84b-2296d03195e0", "a/"} {
		if !validInvoiceID(s) {
			t.Errorf("%q should be valid", s)
		}
	}
	for _, s := range []string{"", strings.Repeat("a", 129), "a b", "a\x7f", "é"} {
		if validInvoiceID(s) {
			t.Errorf("%q should be invalid", s)
		}
	}
	if !validInvoiceID(strings.Repeat("a", 128)) {
		t.Error("128 bytes should be valid")
	}
}

func TestErc3009TransferTypedData_MatchesUpstreamHash(t *testing.T) {
	auth := evm.ExactEIP3009Authorization{
		From: "0x976EA74026E726554dB657fA54763abd0C3a0aa9", To: brPayTo,
		Value: "5250000", ValidAfter: "0", ValidBefore: "1893456000", Nonce: b32a,
	}
	td, err := erc3009TransferTypedData(auth, big.NewInt(8453), baseUSDC.Hex(), "USD Coin", "2")
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := apitypes.TypedDataAndHash(td)
	if err != nil {
		t.Fatal(err)
	}
	want, err := evm.HashEIP3009Authorization(auth, big.NewInt(8453), baseUSDC.Hex(), "USD Coin", "2")
	if err != nil {
		t.Fatal(err)
	}
	if common.BytesToHash(got) != common.BytesToHash(want) {
		t.Fatalf("hash %x != upstream %x", got, want)
	}
	rtd, _ := erc3009ReceiveTypedData(auth, big.NewInt(8453), baseUSDC.Hex(), "USD Coin", "2")
	rh, _, _ := apitypes.TypedDataAndHash(rtd)
	if common.BytesToHash(rh) == common.BytesToHash(got) {
		t.Fatal("Transfer and Receive hashes must differ")
	}
}
