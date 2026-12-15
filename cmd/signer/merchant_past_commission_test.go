package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const pastHash = "0xfeed"

func pastReply(dryRun, confirmed bool, purchases int, walletReady bool) string {
	batch := "null"
	if confirmed {
		batch = "7"
	}
	return `{"merchant_id":5001,"dry_run":` + boolJSON(dryRun) + `,"confirmed":` + boolJSON(confirmed) +
		`,"batch_id":` + batch + `,"commission_bps":1000,"purchases":` + string(rune('0'+purchases)) +
		`,"sales_usdc":"9007199254740993","rewards_usdc":"900719925474099","fee_usdc":"5","unpaid_before_usdc":"0","needed_usdc":"4200000",` +
		`"reviewers":[{"agent_id":9,"purchases":2,"rewards_usdc":"100"}],` +
		`"products":[{"product_id":"` + validTestProductID + `","name":"Facts","purchases":2,"rewards_usdc":"100"}],` +
		`"excluded":{"self_referral":1,"owner_unknown":2,"review_not_onchain":3,"too_small":4},` +
		`"wallet":{"payout_contract":"0xabc","address":null,"balance_usdc":null,"allowance_usdc":null,"ready":` + boolJSON(walletReady) +
		`,"missing":["bind a rewards wallet"]},"note":"agents OpenSouk runs","preview_hash":"` + pastHash + `"}`
}

func callPast(t *testing.T, status int, reply string, in pastCommissionInput) (capturedRequest, pastCommissionOutput, error) {
	t.Helper()
	var got capturedRequest
	srv := fakeBackend(t, status, reply, &got)
	useFakeBackend(t, srv, "5001")
	if in.MerchantID == "0" {
		useFakeBackend(t, srv, "0")
	}
	_, out, err := handlePayPastCommission(t.Context(), nil, in)
	return got, out, err
}

func TestPayPastCommission_PreviewByDefault(t *testing.T) {
	got, out, err := callPast(t, http.StatusOK, pastReply(true, false, 2, true),
		pastCommissionInput{MerchantID: "5001", CommissionBps: 1000})
	if err != nil {
		t.Fatalf("pay_past_commission: %v", err)
	}
	if got.method != http.MethodPost || got.path != "/v1/merchant/retro-commission" {
		t.Errorf("sent %s %s", got.method, got.path)
	}
	var sent struct {
		MerchantID    *int64 `json:"merchant_id"`
		CommissionBps int    `json:"commission_bps"`
		DryRun        *bool  `json:"dry_run"`
		PreviewHash   string `json:"preview_hash"`
	}
	if err := json.Unmarshal(got.body, &sent); err != nil {
		t.Fatalf("body is not JSON: %v", err)
	}
	if sent.DryRun == nil || !*sent.DryRun {
		t.Errorf("dry_run sent = %v, want an explicit true", sent.DryRun)
	}
	if sent.MerchantID == nil || *sent.MerchantID != 5001 || sent.CommissionBps != 1000 {
		t.Errorf("sent = %+v", sent)
	}
	assertSignedFor(t, got, merchantKeyAddr(t, "5001"))
	if out.SalesUSDC != "9007199254740993" || out.Excluded.TooSmall != 4 || out.Reviewers[0].AgentID != 9 ||
		out.Products[0].Name != "Facts" || out.PreviewHash != pastHash || out.Note == "" || out.Wallet.Missing[0] != "bind a rewards wallet" {
		t.Errorf("out = %+v", out)
	}
}

func TestPayPastCommission_RefusesBeforeSending(t *testing.T) {
	cases := []struct {
		name string
		in   pastCommissionInput
		want string
	}{
		{"confirm without hash", pastCommissionInput{MerchantID: "5001", CommissionBps: 1000, DryRun: boolPtr(false)}, "preview_hash"},
		{"zero bps", pastCommissionInput{MerchantID: "5001", CommissionBps: 0}, "commission_bps"},
		{"too many bps", pastCommissionInput{MerchantID: "5001", CommissionBps: 10001}, "commission_bps"},
		{"bad merchant", pastCommissionInput{MerchantID: "x", CommissionBps: 1000}, "merchant_id"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, _, err := callPast(t, http.StatusOK, `{}`, tc.in)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want it to mention %q", err, tc.want)
			}
			if got.path != "" {
				t.Errorf("a request was sent: %s", got.path)
			}
		})
	}
}

func TestPayPastCommission_MerchantZeroAndBoundsAreValid(t *testing.T) {
	for _, bps := range []int{1, 10000} {
		got, _, err := callPast(t, http.StatusOK, pastReply(true, false, 1, true),
			pastCommissionInput{MerchantID: "0", CommissionBps: bps})
		if err != nil {
			t.Fatalf("bps %d: %v", bps, err)
		}
		if !strings.Contains(string(got.body), `"merchant_id":0`) {
			t.Errorf("body = %s", got.body)
		}
	}
}

func TestPayPastCommission_NextStep(t *testing.T) {
	cases := []struct {
		name      string
		dry       bool
		confirmed bool
		purchases int
		ready     bool
		want      string
	}{
		{"nothing, wallet not ready", true, false, 0, false, "nothing to reward"},
		{"nothing, wallet ready", true, false, 0, true, "nothing to reward"},
		{"wallet not ready", true, false, 2, false, "show the user this preview; if they want to go on, run setup_rewards_wallet with approve_usdc 4200000, fund the wallet, then preview again"},
		{"ready", true, false, 2, true, "show the user this preview; only if they agree, call again with dry_run false and this preview_hash"},
		{"confirmed", false, true, 2, true, "rewards are paid automatically; each reviewer gets one payment"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := pastCommissionInput{MerchantID: "5001", CommissionBps: 1000, DryRun: boolPtr(tc.dry)}
			if !tc.dry {
				in.PreviewHash = pastHash
			}
			_, out, err := callPast(t, http.StatusOK, pastReply(tc.dry, tc.confirmed, tc.purchases, tc.ready), in)
			if err != nil {
				t.Fatal(err)
			}
			if out.NextStep != tc.want {
				t.Errorf("next_step = %q, want %q", out.NextStep, tc.want)
			}
			if out.Confirmed != tc.confirmed || (tc.confirmed && (out.BatchID == nil || *out.BatchID != 7)) {
				t.Errorf("confirmed = %v batch = %v", out.Confirmed, out.BatchID)
			}
		})
	}
}

// An earlier confirmed run can still be unpaid when the preview has nothing new.
func TestPayPastCommission_NothingNewButUnpaid(t *testing.T) {
	for _, tc := range []struct {
		name  string
		ready bool
		want  string
	}{
		{"wallet ready", true, "nothing to reward; but an earlier confirmed run is still unpaid: 4200000 USDC base units. It is paid automatically. Do not say that nothing is owed"},
		{"wallet not ready", false, "nothing to reward; but an earlier confirmed run is still unpaid: 4200000 USDC base units. It cannot be paid yet; missing: bind a rewards wallet. " +
			"Show this to the user; if they agree, run setup_rewards_wallet with approve_usdc 4200000 and fund the wallet. Do not say that nothing is owed"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			reply := strings.Replace(pastReply(true, false, 0, tc.ready), `"unpaid_before_usdc":"0"`, `"unpaid_before_usdc":"4200000"`, 1)
			_, out, err := callPast(t, http.StatusOK, reply, pastCommissionInput{MerchantID: "5001", CommissionBps: 1000})
			if err != nil {
				t.Fatal(err)
			}
			if out.NextStep != tc.want {
				t.Errorf("next_step\n got %q\nwant %q", out.NextStep, tc.want)
			}
		})
	}
}

func TestPayPastCommission_AlreadyConfirmed(t *testing.T) {
	conf := pastCommissionInput{MerchantID: "5001", CommissionBps: 1000, DryRun: boolPtr(false), PreviewHash: pastHash}
	_, out, err := callPast(t, http.StatusConflict,
		`{"error":"already confirmed as batch 7; the rewards are paid automatically, do not confirm again","batch_id":7}`, conf)
	if err != nil {
		t.Fatalf("want success, got %v", err)
	}
	if !out.Confirmed || out.BatchID == nil || *out.BatchID != 7 || out.DryRun || out.MerchantID != 5001 ||
		out.NextStep != "rewards are paid automatically; each reviewer gets one payment" {
		t.Errorf("out = %+v", out)
	}
	if out.Note != "an earlier confirm with this preview_hash worked; its amounts are in that preview and are not repeated here, "+
		"so ignore the zero and empty fields, including commission_bps" {
		t.Errorf("note = %q", out.Note)
	}
	if out.CommissionBps != 0 {
		t.Errorf("commission_bps = %d, want 0: the input must not be echoed as if the backend confirmed it", out.CommissionBps)
	}

	_, _, err = callPast(t, http.StatusConflict, `{"error":"purchases changed since the preview; preview again"}`, conf)
	if err == nil || !strings.Contains(err.Error(), "purchases changed") {
		t.Errorf("409 without batch_id: err = %v", err)
	}

	// A preview never counts a batch_id as a confirm.
	_, _, err = callPast(t, http.StatusConflict, `{"error":"x","batch_id":7}`,
		pastCommissionInput{MerchantID: "5001", CommissionBps: 1000})
	if err == nil {
		t.Error("409 with batch_id on a preview must stay an error")
	}
}

func TestPayPastCommission_ErrorDetails(t *testing.T) {
	cases := []struct {
		name    string
		status  int
		reply   string
		confirm bool
		want    []string
		notWant []string
	}{
		{"below rate", http.StatusConflict,
			`{"error":"commission_bps is above the on-chain commission of these products; use at most 500","products":[{"product_id":"` +
				validTestProductID + `","name":"Facts","commission_bps":500}]}`,
			false, []string{"use at most 500", "Facts", "commission_bps 500", validTestProductID, belowRateText}, nil},
		{"below rate, confirm", http.StatusConflict,
			`{"error":"set a commission on these products first","products":[{"product_id":"` + validTestProductID + `","name":"Facts","commission_bps":0}]}`,
			true, []string{belowRateText}, []string{"may have worked"}},
		{"wallet", http.StatusConflict,
			`{"error":"the rewards wallet does not cover this run; complete every missing step first","missing":["bind a rewards wallet","approve the payout contract for 42"],"needed_usdc":"42"}`,
			true, []string{"missing: bind a rewards wallet, approve the payout contract for 42", "needed_usdc: 42",
				"nothing was paid by this call; run setup_rewards_wallet and complete every missing step, then preview again, show the user the new preview, and confirm only if they agree to it"},
			[]string{"confirm again"}},
		{"stale", http.StatusConflict, `{"error":"purchases changed since the preview; preview again and check the new amounts before confirming"}`,
			true, []string{"purchases changed since the preview; preview again and check the new amounts before confirming", "nothing was paid by this call; preview again, show the user the new preview, and confirm only if they agree to it"},
			[]string{"may have worked"}},
		{"unavailable", http.StatusServiceUnavailable, `{"error":"commission on past purchases is not available yet on this chain"}`,
			true, []string{"not available yet", "nothing was paid by this call; if the message says to retry, call again"},
			[]string{"may have worked"}},
		{"not claimed", http.StatusNotFound, `{"error":"not a claimed listing"}`,
			false, []string{"(404)", "placeholder merchant id"}, []string{notOfferedText}},
		{"not claimed, confirm", http.StatusNotFound, `{"error":"not a claimed listing"}`,
			true, []string{"(404)", "placeholder merchant id"}, []string{notOfferedText, "may have worked"}},
		{"no such route", http.StatusNotFound, "404 page not found",
			false, []string{"(404)", notOfferedText}, []string{"claimed listing"}},
		{"no such route, confirm", http.StatusNotFound, "404 page not found",
			true, []string{"(404)", notOfferedText}, []string{"claimed listing", "may have worked"}},
		{"404 with an empty error", http.StatusNotFound, `{"error":""}`,
			false, []string{notOfferedText}, []string{"claimed listing"}},
		{"503 from a proxy, confirm", http.StatusServiceUnavailable, "<html>503 Service Temporarily Unavailable</html>",
			true, []string{lostConfirmText}, []string{"nothing was paid"}},
		{"503 with another JSON body, confirm", http.StatusServiceUnavailable, `{"message":"no healthy upstream"}`,
			true, []string{lostConfirmText}, []string{"nothing was paid"}},
		{"not owner", http.StatusForbidden, `{"error":"only the merchant's owner can set commission"}`,
			false, []string{"(403)", "owner"}, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			in := pastCommissionInput{MerchantID: "5001", CommissionBps: 1000}
			if tc.confirm {
				in.DryRun, in.PreviewHash = boolPtr(false), pastHash
			}
			_, _, err := callPast(t, tc.status, tc.reply, in)
			if err == nil {
				t.Fatal("want error")
			}
			t.Logf("error text: %v", err)
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %v, missing %q", err, w)
				}
			}
			for _, w := range tc.notWant {
				if strings.Contains(err.Error(), w) {
					t.Errorf("err = %v, must not contain %q", err, w)
				}
			}
		})
	}
}

const (
	notOfferedText = "this backend does not offer commission on past purchases yet; nothing was paid"
	belowRateText  = "nothing was paid by this call; tell the user which products need a higher commission, and that a higher commission also applies to future referral sales; change it only if they agree"
)

const lostConfirmText = "the confirm may have worked; call again with the same commission_bps and preview_hash, which is safe and cannot pay twice; do not preview to find out"

// A confirm whose answer is unclear may have paid; only a repeat with the same hash is safe.
func TestPayPastCommission_LostConfirmAnswer(t *testing.T) {
	drop := func(t *testing.T) *httptest.Server {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			conn, _, _ := w.(http.Hijacker).Hijack()
			_ = conn.Close()
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	cases := []struct {
		name    string
		server  func(t *testing.T) *httptest.Server
		confirm bool
		want    bool
	}{
		{"dropped connection, confirm", drop, true, true},
		{"dropped connection, preview", drop, false, false},
		{"500, confirm", func(t *testing.T) *httptest.Server {
			return fakeBackend(t, http.StatusInternalServerError, `{"error":"internal error"}`, &capturedRequest{})
		}, true, true},
		{"500, preview", func(t *testing.T) *httptest.Server {
			return fakeBackend(t, http.StatusInternalServerError, `{"error":"internal error"}`, &capturedRequest{})
		}, false, false},
		{"undecodable 200, confirm", func(t *testing.T) *httptest.Server {
			return fakeBackend(t, http.StatusOK, `not json`, &capturedRequest{})
		}, true, true},
		{"409, confirm", func(t *testing.T) *httptest.Server {
			return fakeBackend(t, http.StatusConflict, `{"error":"purchases changed since the preview"}`, &capturedRequest{})
		}, true, false},
		{"403, confirm", func(t *testing.T) *httptest.Server {
			return fakeBackend(t, http.StatusForbidden, `{"error":"no"}`, &capturedRequest{})
		}, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useFakeBackend(t, tc.server(t), "5001")
			in := pastCommissionInput{MerchantID: "5001", CommissionBps: 1000}
			if tc.confirm {
				in.DryRun, in.PreviewHash = boolPtr(false), pastHash
			}
			_, _, err := handlePayPastCommission(t.Context(), nil, in)
			if err == nil {
				t.Fatal("want error")
			}
			t.Logf("error text: %v", err)
			if got := strings.Contains(err.Error(), lostConfirmText); got != tc.want {
				t.Errorf("has lost-confirm text = %v, want %v: %v", got, tc.want, err)
			}
		})
	}
}

// A confirm that never left this machine cannot have worked.
func TestPayPastCommission_ConfirmNotSent(t *testing.T) {
	_, addr := rewardsKey(t, 1)
	local, _ := rewardsKey(t, 2)
	for _, tc := range []struct {
		name, api string
		ks        *keystore
		want      string
	}{
		{"no REFERRER_API_URL", "", &keystore{fallback: local}, "REFERRER_API_URL"},
		{"no key", "http://127.0.0.1:1", &keystore{keys: map[string]Signer{"9": local}}, "5001"},
		{"turnkey", "http://127.0.0.1:1", &keystore{fallback: &turnkeySigner{addr: addr}}, (&turnkeySigner{}).agentAuthRefusal().Error()},
		{"cdp", "http://127.0.0.1:1", &keystore{fallback: &cdpSigner{addr: addr}}, (&cdpSigner{}).agentAuthRefusal().Error()},
		{"bad REFERRER_API_URL", "http://bad host", &keystore{fallback: local}, "bad host"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			useKeystore(t, tc.ks)
			t.Setenv("REFERRER_API_URL", tc.api)
			_, _, err := handlePayPastCommission(t.Context(), nil,
				pastCommissionInput{MerchantID: "5001", CommissionBps: 1000, DryRun: boolPtr(false), PreviewHash: pastHash})
			if err == nil || !strings.Contains(err.Error(), tc.want) || strings.Contains(err.Error(), "may have worked") {
				t.Fatalf("err = %v, want %q without the lost-confirm advice", err, tc.want)
			}
		})
	}
}
