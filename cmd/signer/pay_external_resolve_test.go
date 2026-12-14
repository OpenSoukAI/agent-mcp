package main

import (
	"context"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/common"
)

const extTestToken = "TOKEN-abc_123"

func extTestProductID(slug, pkg string) string {
	return normalizeHex32(externalProductID("bitrefill", slug, pkg))
}

func extTestSettlementJSON() string {
	return `{"mode":"external","provider":"bitrefill","productSlug":"amazon","packageValue":"5","settlementAddresses":["0x52908400098527886e0f7030069857d2e4169ee7"],"affiliateId":"aff","affiliateHeader":"X-Bitrefill-Affiliate-Id","invoiceUrl":""}`
}

func TestFetchExternalSettlement_Statuses(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		body    string
		wantOK  bool
		wantErr string
		legacy  bool
	}{
		{"external", 200, `{"token":"` + extTestToken + `","settlement":` + extTestSettlementJSON() + `}`, true, "", false},
		{"router no endpoint", 200, `{"token":"` + extTestToken + `","merchantEndpoint":""}`, false, "", true},
		{"router bad endpoint", 200, `{"token":"` + extTestToken + `","merchantEndpoint":"ftp://m.example/x"}`, false, "", true},
		{"404", 404, `{"error":"product not available"}`, false, "product not available", false},
		{"403", 403, `{"code":"merchant_not_trading","fix":"accept the terms"}`, false, "accept the terms", false},
		{"400", 400, `{"error":"invalid token"}`, false, "ref link rejected", false},
		{"503", 503, `{"error":"retry"}`, false, "retry shortly", false},
		{"malformed", 200, `{"token":"` + extTestToken + `","settlement":"oops"}`, false, "unreadable", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotPath, gotAccept string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotPath, gotAccept = r.URL.Path, r.Header.Get("Accept")
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer srv.Close()
			s, err := fetchExternalSettlement(context.Background(), srv.Client(), srv.URL, 8453, extTestToken)
			if gotPath != "/r/8453/"+extTestToken || gotAccept != "application/json" {
				t.Fatalf("request path %q accept %q", gotPath, gotAccept)
			}
			switch {
			case tc.wantOK:
				if err != nil {
					t.Fatal(err)
				}
				if s.Provider != "bitrefill" || s.ProductSlug != "amazon" || s.PackageValue != "5" ||
					len(s.SettlementAddresses) != 1 || s.AffiliateID != "aff" || s.AffiliateHeader != bitrefillAffiliateHeader {
					t.Fatalf("parsed %+v", s)
				}
				if !common.IsHexAddress(s.SettlementAddresses[0]) {
					t.Fatal("address not parsed")
				}
			case tc.legacy:
				if !errors.Is(err, errLegacyRouterToken) {
					t.Fatalf("want legacy, got %v", err)
				}
			default:
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want %q, got %v", tc.wantErr, err)
				}
			}
			if err != nil && strings.Contains(err.Error(), extTestToken) {
				t.Fatalf("error leaks the token: %v", err)
			}
		})
	}
}

func TestFetchExternalSettlement_ClosedServerAndRedirect(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	_, err := fetchExternalSettlement(context.Background(), nil, url, 8453, extTestToken)
	if err == nil || !strings.Contains(err.Error(), "retry shortly") || strings.Contains(err.Error(), extTestToken) {
		t.Fatalf("closed server: %v", err)
	}

	hit := false
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hit = true }))
	defer other.Close()
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusFound)
	}))
	defer srv2.Close()
	_, err = fetchExternalSettlement(context.Background(), nil, srv2.URL, 8453, extTestToken)
	if err == nil || hit {
		t.Fatalf("redirect must not be followed: hit=%v err=%v", hit, err)
	}
}

type fakePolicySigner struct{ refuseSigner }

func TestRequireExternalBackend(t *testing.T) {
	if err := requireExternalBackend(localTestSigner(t)); err != nil {
		t.Fatal(err)
	}
	if err := requireExternalBackend(&kmsSigner{}); err != nil {
		t.Fatal(err)
	}
	if err := requireExternalBackend(fakePolicySigner{}); err == nil || !strings.Contains(err.Error(), "SIGNER_BACKEND=local or kms") {
		t.Fatalf("got %v", err)
	}
}

func TestExternalEarlyRefusal_Order(t *testing.T) {
	tok := decodedAttributionToken{ProductID: extTestProductID("amazon", "5")}
	local := localTestSigner(t)
	other := extTestProductID("amazon", "10")
	cases := []struct {
		name string
		in   payForProductInput
		s    Signer
		want string
	}{
		{"backend first", payForProductInput{SubmitVotes: []voteArg{{}}}, fakePolicySigner{}, "SIGNER_BACKEND"},
		{"votes", payForProductInput{SubmitVotes: []voteArg{{}}}, local, "votes on Bitrefill"},
		{"agent missing", payForProductInput{ProductID: other, URL: "u", Request: &payRequest{}}, local, "agent_id is required"},
		{"agent bad", payForProductInput{AgentID: "-1", ProductID: other}, local, "non-negative"},
		{"agent not int", payForProductInput{AgentID: "abc"}, local, "non-negative"},
		{"product", payForProductInput{AgentID: "7", ProductID: other, URL: "u", Request: &payRequest{}}, local, "product_id"},
		{"url", payForProductInput{AgentID: "7", ProductID: tok.ProductID, URL: "u", Request: &payRequest{}}, local, "url is not supported"},
		{"request", payForProductInput{AgentID: "7", Request: &payRequest{}}, local, "request is not supported"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := externalEarlyRefusal(tc.in, tok, tc.s)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}
	id, err := externalEarlyRefusal(payForProductInput{AgentID: "7", ProductID: strings.ToUpper(tok.ProductID[:2]) + tok.ProductID[2:]}, tok, local)
	if err != nil || id != 7 {
		t.Fatalf("happy: %d %v", id, err)
	}
}

func TestCheckExternalSettlement(t *testing.T) {
	good := externalSettlement{
		Mode: "external", Provider: "bitrefill", ProductSlug: "amazon", PackageValue: "5",
		SettlementAddresses: []string{"0x52908400098527886e0f7030069857d2e4169ee7"},
		AffiliateID:         "aff", AffiliateHeader: bitrefillAffiliateHeader,
	}
	tok := decodedAttributionToken{ProductID: extTestProductID("amazon", "5"), ChainID: 8453}
	mut := func(f func(*externalSettlement)) externalSettlement { s := good; f(&s); return s }
	cases := []struct {
		name  string
		s     externalSettlement
		tok   decodedAttributionToken
		chain int64
		bad   bool
	}{
		{"valid", good, tok, 8453, false},
		{"empty header ok", mut(func(s *externalSettlement) { s.AffiliateHeader = "" }), tok, 8453, false},
		{"router mode", mut(func(s *externalSettlement) { s.Mode = "router" }), tok, 8453, true},
		{"provider", mut(func(s *externalSettlement) { s.Provider = "amazon" }), tok, 8453, true},
		{"no addresses", mut(func(s *externalSettlement) { s.SettlementAddresses = nil }), tok, 8453, true},
		{"bad address", mut(func(s *externalSettlement) { s.SettlementAddresses = []string{"0xnotanaddress"} }), tok, 8453, true},
		{"slug", mut(func(s *externalSettlement) { s.ProductSlug = "Amazon" }), tok, 8453, true},
		{"package", mut(func(s *externalSettlement) { s.PackageValue = "5 " }), tok, 8453, true},
		{"header", mut(func(s *externalSettlement) { s.AffiliateHeader = "Authorization" }), tok, 8453, true},
		{"affiliate crlf", mut(func(s *externalSettlement) { s.AffiliateID = "a\r\nX: y" }), tok, 8453, true},
		{"product mismatch", mut(func(s *externalSettlement) { s.PackageValue = "10" }), tok, 8453, true},
		{"token chain", good, decodedAttributionToken{ProductID: tok.ProductID, ChainID: 84532}, 8453, true},
		{"configured chain", good, tok, 84532, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkExternalSettlement(tc.tok, tc.s, tc.chain)
			if (err != nil) != tc.bad {
				t.Fatalf("bad=%v err=%v", tc.bad, err)
			}
		})
	}
	if err := checkExternalSettlement(decodedAttributionToken{ProductID: tok.ProductID, ChainID: 84532}, good, 8453); !strings.Contains(err.Error(), "Base-mainnet only") {
		t.Fatalf("chain message: %v", err)
	}
}

type extCaller struct {
	owner, wallet common.Address
	ownerErr      error
}

func (f extCaller) CallContract(_ context.Context, msg ethereum.CallMsg, _ *big.Int) ([]byte, error) {
	m, err := identityRegistryABI.MethodById(msg.Data[:4])
	if err != nil {
		return nil, err
	}
	if m.Name == "ownerOf" {
		if f.ownerErr != nil {
			return nil, f.ownerErr
		}
		return m.Outputs.Pack(f.owner)
	}
	return m.Outputs.Pack(f.wallet)
}

func TestCheckAgentController(t *testing.T) {
	w := common.HexToAddress("0x1111111111111111111111111111111111111111")
	o := common.HexToAddress("0x2222222222222222222222222222222222222222")
	reg := common.HexToAddress("0x3333333333333333333333333333333333333333")
	id := big.NewInt(7)
	ctx := context.Background()
	if err := checkAgentController(ctx, extCaller{owner: w}, reg, id, w); err != nil {
		t.Fatal(err)
	}
	if err := checkAgentController(ctx, extCaller{owner: o, wallet: w}, reg, id, w); err != nil {
		t.Fatal(err)
	}
	err := checkAgentController(ctx, extCaller{owner: o, wallet: o}, reg, id, w)
	if err == nil || !strings.Contains(err.Error(), o.Hex()) || !strings.Contains(err.Error(), "agent wallet") {
		t.Fatalf("neither: %v", err)
	}
	err = checkAgentController(ctx, extCaller{ownerErr: errors.New("execution reverted")}, reg, id, w)
	if err == nil || !strings.Contains(err.Error(), "agent 7 does not exist") {
		t.Fatalf("revert: %v", err)
	}
	err = checkAgentController(ctx, extCaller{ownerErr: errors.New("dial tcp: refused")}, reg, id, w)
	if err == nil || strings.Contains(err.Error(), "does not exist") {
		t.Fatalf("rpc failure must not read as missing agent: %v", err)
	}
}

func TestFetchExternalSettlement_RouterEndpoint(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"token":"` + extTestToken + `","merchantEndpoint":"https://m.example/ref/x"}`))
	}))
	defer srv.Close()
	_, err := fetchExternalSettlement(context.Background(), srv.Client(), srv.URL, 8453, extTestToken)
	var routed *routerEndpointError
	if !errors.As(err, &routed) || routed.endpoint != "https://m.example/ref/x" {
		t.Fatalf("want router endpoint https://m.example/ref/x, got %v", err)
	}
}
