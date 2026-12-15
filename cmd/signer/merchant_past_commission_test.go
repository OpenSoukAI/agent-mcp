package main

import (
	"encoding/json"
	"net/http"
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
		{"wallet not ready", true, false, 2, false, "run setup_rewards_wallet with approve_usdc 4200000, fund the wallet, then preview again"},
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
		name   string
		status int
		reply  string
		want   []string
	}{
		{"below rate", http.StatusConflict,
			`{"error":"commission_bps is above the on-chain commission of these products; use at most 500","products":[{"product_id":"` +
				validTestProductID + `","name":"Facts","commission_bps":500}]}`,
			[]string{"use at most 500", "Facts", "commission_bps 500", validTestProductID}},
		{"wallet", http.StatusConflict,
			`{"error":"the rewards wallet does not cover this run","missing":["bind a rewards wallet","approve the payout contract for 42"],"needed_usdc":"42"}`,
			[]string{"missing: bind a rewards wallet, approve the payout contract for 42", "needed_usdc: 42", "setup_rewards_wallet"}},
		{"not claimed", http.StatusNotFound, `{"error":"not a claimed listing"}`,
			[]string{"(404)", "placeholder merchant id"}},
		{"not owner", http.StatusForbidden, `{"error":"only the merchant's owner can set commission"}`,
			[]string{"(403)", "owner"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := callPast(t, tc.status, tc.reply,
				pastCommissionInput{MerchantID: "5001", CommissionBps: 1000})
			if err == nil {
				t.Fatal("want error")
			}
			for _, w := range tc.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("err = %v, missing %q", err, w)
				}
			}
		})
	}
}
