package main

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

const switchTestProductB = "0x00000000000000000000000000000000000000000000000000000000000000cd"

func switchTestProducts() []switchListingProduct {
	return []switchListingProduct{
		{ProductID: validTestProductID, EndpointURL: "https://api.seller.example/ref/fact"},
		{ProductID: switchTestProductB, EndpointURL: "https://api.seller.example/ref/joke"},
	}
}

func switchReply(dryRun, switched bool, ready ...bool) string {
	ids := []string{validTestProductID, switchTestProductB}
	paths := []string{"fact", "joke"}
	var products []string
	for i, r := range ready {
		problems := `[]`
		if !r {
			problems = `["payTo is not this chain's SplitRouter"]`
		}
		products = append(products, `{"product_id":"`+ids[i]+`","old_endpoint_url":"https://api.seller.example/`+paths[i]+
			`","endpoint_url":"https://api.seller.example/ref/`+paths[i]+`","method":"GET","ready":`+boolJSON(r)+
			`,"problems":`+problems+`}`)
	}
	return `{"merchant_id":5001,"dry_run":` + boolJSON(dryRun) + `,"switched":` + boolJSON(switched) +
		`,"products":[` + strings.Join(products, ",") + `],"endpoints_moved":` + string(rune('0'+len(ready))) + `}`
}

func boolJSON(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func boolPtr(b bool) *bool { return &b }

// Omitting dry_run must send dry_run:true: a real switch moves every listing at once, so it
// happens only when the caller asks for it by name.
func TestSwitchListings_DefaultsToDryRun(t *testing.T) {
	var got capturedRequest
	srv := fakeBackend(t, http.StatusOK, switchReply(true, false, true, true), &got)
	useFakeBackend(t, srv, "5001")

	_, out, err := handleSwitchListingsToReferral(t.Context(), nil, switchListingsInput{
		MerchantID: "5001",
		Products:   switchTestProducts(),
	})
	if err != nil {
		t.Fatalf("switch_listings_to_referral: %v", err)
	}
	if got.method != http.MethodPost || got.path != "/v1/merchant/switch-to-referral" {
		t.Errorf("sent %s %s", got.method, got.path)
	}
	var sent struct {
		MerchantID *int64 `json:"merchant_id"`
		Products   []struct {
			ProductID   string `json:"product_id"`
			EndpointURL string `json:"endpoint_url"`
		} `json:"products"`
		DryRun *bool `json:"dry_run"`
	}
	if err := json.Unmarshal(got.body, &sent); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if sent.DryRun == nil || !*sent.DryRun {
		t.Errorf("dry_run sent = %v, want an explicit true", sent.DryRun)
	}
	if sent.MerchantID == nil || *sent.MerchantID != 5001 {
		t.Errorf("merchant_id sent = %v, want the number 5001", sent.MerchantID)
	}
	if len(sent.Products) != 2 || sent.Products[1].ProductID != switchTestProductB ||
		sent.Products[1].EndpointURL != "https://api.seller.example/ref/joke" {
		t.Errorf("products sent = %+v", sent.Products)
	}
	assertSignedFor(t, got, merchantKeyAddr(t, "5001"))

	if !out.DryRun || out.Switched || len(out.Products) != 2 || out.EndpointsMoved != 2 {
		t.Errorf("out = %+v", out)
	}
	if out.Products[0].OldEndpointURL != "https://api.seller.example/fact" || out.Products[0].Method != "GET" {
		t.Errorf("product[0] = %+v", out.Products[0])
	}
	if !strings.Contains(out.NextStep, "dry_run false") {
		t.Errorf("next_step = %q, want it to say run again with dry_run false", out.NextStep)
	}
}

func TestSwitchListings_RealRunSendsFalseAndPointsAtCommission(t *testing.T) {
	var got capturedRequest
	srv := fakeBackend(t, http.StatusOK, switchReply(false, true, true, true), &got)
	useFakeBackend(t, srv, "5001")

	_, out, err := handleSwitchListingsToReferral(t.Context(), nil, switchListingsInput{
		MerchantID: "5001",
		Products:   switchTestProducts(),
		DryRun:     boolPtr(false),
	})
	if err != nil {
		t.Fatalf("switch_listings_to_referral: %v", err)
	}
	if !strings.Contains(string(got.body), `"dry_run":false`) {
		t.Errorf("body = %s, want dry_run false", got.body)
	}
	if !out.Switched || out.DryRun {
		t.Errorf("out = %+v", out)
	}
	if !strings.Contains(out.NextStep, "set_product_commission") || !strings.Contains(out.NextStep, "0") {
		t.Errorf("next_step = %q, want the commission step", out.NextStep)
	}
}

// A not-ready product is a successful answer with switched false, on a dry run and on a real
// run alike: the next step is to fix the endpoint, never to retry with dry_run false.
func TestSwitchListings_NotReadySaysFixTheEndpoints(t *testing.T) {
	for _, dry := range []bool{true, false} {
		var got capturedRequest
		srv := fakeBackend(t, http.StatusOK, switchReply(dry, false, true, false), &got)
		useFakeBackend(t, srv, "5001")

		_, out, err := handleSwitchListingsToReferral(t.Context(), nil, switchListingsInput{
			MerchantID: "5001",
			Products:   switchTestProducts(),
			DryRun:     boolPtr(dry),
		})
		if err != nil {
			t.Fatalf("dry_run=%v: %v", dry, err)
		}
		if out.Switched || out.Products[1].Ready || len(out.Products[1].Problems) != 1 {
			t.Errorf("dry_run=%v: out = %+v", dry, out)
		}
		if !strings.Contains(out.NextStep, "fix the listed problems") || strings.Contains(out.NextStep, "dry_run false") {
			t.Errorf("dry_run=%v: next_step = %q", dry, out.NextStep)
		}
	}
}

func TestSwitchListings_RefusesBeforeSending(t *testing.T) {
	cases := []struct {
		name string
		in   switchListingsInput
		want string
	}{
		{"no products", switchListingsInput{MerchantID: "5001"}, "products"},
		{"bad merchant", switchListingsInput{MerchantID: "x", Products: switchTestProducts()}, "merchant_id"},
		{"bad product id", switchListingsInput{MerchantID: "5001", Products: []switchListingProduct{
			{ProductID: "0xab", EndpointURL: "https://a.example/ref/x"}}}, "product_id"},
		{"relative url", switchListingsInput{MerchantID: "5001", Products: []switchListingProduct{
			{ProductID: validTestProductID, EndpointURL: "/ref/x"}}}, "endpoint_url"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got capturedRequest
			srv := fakeBackend(t, http.StatusOK, `{}`, &got)
			useFakeBackend(t, srv, "5001")
			_, _, err := handleSwitchListingsToReferral(t.Context(), nil, tc.in)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
			if got.path != "" {
				t.Errorf("a request was sent: %s", got.path)
			}
		})
	}
}

// The backend's refusal text is the actionable part — which asset, which product is missing,
// what to fix — so it must reach the caller whole, with the advice for its status.
func TestSwitchListings_PassesBackendRefusalsThrough(t *testing.T) {
	cases := []struct {
		name   string
		status int
		reply  string
		want   []string
	}{
		{"not usdc", http.StatusConflict,
			`{"error":"this listing pays in 0xabc on eip155:1; the router settles only USDC on eip155:8453, so it stays external"}`,
			[]string{"(409)", "pays in 0xabc on eip155:1", "stays external"}},
		{"store refusal", http.StatusConflict, `{"error":"merchant is suspended"}`,
			[]string{"merchant is suspended"}},
		{"missing products", http.StatusBadRequest,
			`{"error":"every live product must be listed","missing":["` + switchTestProductB + `"],"unknown":[]}`,
			[]string{"every live product must be listed", "missing: " + switchTestProductB, "set_product_active"}},
		{"url clash", http.StatusBadRequest,
			`{"error":"endpoint_url used by another product","product_id":"` + validTestProductID +
				`","endpoint_url":"https://a.example/ref/x","other_product_id":"` + switchTestProductB +
				`","other_endpoint_url":"https://a.example/ref/x"}`,
			[]string{"endpoint_url used by another product", "other_product_id: " + switchTestProductB}},
		{"role", http.StatusForbidden, `{"error":"caller is not the owner and holds no role that allows this"}`,
			[]string{"(403)", "PRODUCT_MANAGER"}},
		{"not trading", http.StatusForbidden,
			`{"error":"this merchant is not currently trading","code":"merchant_not_trading","fix":"accept the terms of service; then switch again"}`,
			[]string{"not currently trading", "fix: accept the terms of service"}},
		{"not claimed", http.StatusNotFound, `{"error":"not a claimed listing"}`,
			[]string{"not a claimed listing", "placeholder"}},
		{"unavailable", http.StatusServiceUnavailable, `{"error":"switch failed; retry"}`,
			[]string{"(503)", "switch failed; retry", "call again"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var got capturedRequest
			srv := fakeBackend(t, tc.status, tc.reply, &got)
			useFakeBackend(t, srv, "5001")
			_, _, err := handleSwitchListingsToReferral(t.Context(), nil, switchListingsInput{
				MerchantID: "5001", Products: switchTestProducts(),
			})
			if err == nil {
				t.Fatal("want an error")
			}
			if restStatus(err) != tc.status {
				t.Errorf("status = %d, want %d", restStatus(err), tc.status)
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %v\nwant it to mention %q", err, w)
				}
			}
		})
	}
}
