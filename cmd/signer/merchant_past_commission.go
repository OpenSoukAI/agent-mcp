package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"strings"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// ── pay_past_commission ─────────────────────────────────────────────────────────
//
// POST /v1/merchant/retro-commission. A preview (dry_run true) prices commission on past direct
// purchases; a confirm with the preview's hash makes the backend pay the reviewers from the
// merchant's rewards wallet, and nothing can undo it.

type pastCommissionInput struct {
	MerchantID    string `json:"merchant_id" jsonschema:"the claimed listing's merchant id, a decimal string"`
	CommissionBps int    `json:"commission_bps" jsonschema:"commission rate in basis points, 1 to 10000; 1000 = 10%"`
	DryRun        *bool  `json:"dry_run,omitempty" jsonschema:"omitted = true = preview only; false confirms and needs preview_hash"`
	PreviewHash   string `json:"preview_hash,omitempty" jsonschema:"preview_hash of a preview the user has seen; required when dry_run is false"`
}

type pastReviewer struct {
	AgentID     int64  `json:"agent_id"`
	Purchases   int    `json:"purchases"`
	RewardsUSDC string `json:"rewards_usdc"`
}

type pastProduct struct {
	ProductID   string `json:"product_id"`
	Name        string `json:"name"`
	Purchases   int    `json:"purchases"`
	RewardsUSDC string `json:"rewards_usdc"`
}

type pastExcluded struct {
	SelfReferral     int `json:"self_referral"`
	OwnerUnknown     int `json:"owner_unknown"`
	ReviewNotOnchain int `json:"review_not_onchain"`
	TooSmall         int `json:"too_small"`
}

type pastWallet struct {
	PayoutContract string   `json:"payout_contract"`
	Address        *string  `json:"address"`
	BalanceUSDC    *string  `json:"balance_usdc"`
	AllowanceUSDC  *string  `json:"allowance_usdc"`
	Ready          bool     `json:"ready"`
	Missing        []string `json:"missing"`
}

// pastCommissionOutput mirrors the endpoint's body. USDC amounts are decimal strings of base units.
type pastCommissionOutput struct {
	MerchantID       int64          `json:"merchant_id"`
	DryRun           bool           `json:"dry_run"`
	Confirmed        bool           `json:"confirmed"`
	BatchID          *int64         `json:"batch_id"`
	CommissionBps    int            `json:"commission_bps"`
	Purchases        int            `json:"purchases"`
	SalesUSDC        string         `json:"sales_usdc"`
	RewardsUSDC      string         `json:"rewards_usdc"`
	FeeUSDC          string         `json:"fee_usdc"`
	UnpaidBeforeUSDC string         `json:"unpaid_before_usdc"`
	NeededUSDC       string         `json:"needed_usdc"`
	Reviewers        []pastReviewer `json:"reviewers"`
	Products         []pastProduct  `json:"products"`
	Excluded         pastExcluded   `json:"excluded"`
	Wallet           pastWallet     `json:"wallet"`
	Note             string         `json:"note"`
	PreviewHash      string         `json:"preview_hash"`
	NextStep         string         `json:"next_step"`
}

const (
	pastNextNothing   = "nothing to reward"
	pastNextUnpaid    = pastNextNothing + "; but an earlier confirmed run is still unpaid: %s USDC base units. %s. Do not say that nothing is owed"
	pastUnpaidReady   = "It is paid automatically"
	pastUnpaidMissing = "It cannot be paid yet; missing: %s. Show this to the user; if they agree, run setup_rewards_wallet with approve_usdc %s and fund the wallet"
	pastNextConfirmed = "rewards are paid automatically; each reviewer gets one payment"
	pastNextShow      = "show the user this preview; only if they agree, call again with dry_run false and this preview_hash"
	pastNextWallet    = "show the user this preview; if they want to go on, run setup_rewards_wallet with approve_usdc %s, fund the wallet, then preview again"

	pastNothingPaid = "nothing was paid by this call; "
	pastNotOffered  = "this backend does not offer commission on past purchases yet; nothing was paid"
	pastBelowRate   = pastNothingPaid + "tell the user which products need a higher commission, and that a higher commission also applies to future referral sales; " +
		"change it only if they agree (set_product_commission), then preview again"
	// A repeat confirm with the same hash returns the batch the first one made.
	pastLostConfirm = "the confirm may have worked; call again with the same commission_bps and preview_hash, which is safe and cannot pay twice; do not preview to find out"
	pastAlreadyNote = "an earlier confirm with this preview_hash worked; its amounts are in that preview and are not repeated here, " +
		"so ignore the zero and empty fields, including commission_bps"
)

func handlePayPastCommission(
	ctx context.Context,
	_ *sdkmcp.CallToolRequest,
	in pastCommissionInput,
) (*sdkmcp.CallToolResult, pastCommissionOutput, error) {
	merchantID, err := parseMerchantID(in.MerchantID)
	if err != nil {
		return nil, pastCommissionOutput{}, err
	}
	restID, err := merchantIDForREST(merchantID)
	if err != nil {
		return nil, pastCommissionOutput{}, err
	}
	if in.CommissionBps < 1 || in.CommissionBps > 10000 {
		return nil, pastCommissionOutput{}, fmt.Errorf("commission_bps %d is out of range: use 1 to 10000 (1000 = 10%%)", in.CommissionBps)
	}
	dryRun := in.DryRun == nil || *in.DryRun
	if !dryRun && in.PreviewHash == "" {
		return nil, pastCommissionOutput{}, errors.New("preview_hash is required when dry_run is false: call with dry_run true first, show the user the preview, " +
			"and confirm with that preview's preview_hash only if they agree")
	}

	body, err := json.Marshal(map[string]any{
		"merchant_id": restID, "commission_bps": in.CommissionBps, "dry_run": dryRun, "preview_hash": in.PreviewHash,
	})
	if err != nil {
		return nil, pastCommissionOutput{}, fmt.Errorf("encode request: %w", err)
	}

	var out pastCommissionOutput
	err = callAuthedInto(ctx, "pay_past_commission", http.MethodPost, "/v1/merchant/retro-commission",
		body, merchantID, map[int]string{
			http.StatusBadRequest: "the request was refused; the message names the field",
			http.StatusForbidden:  "the signing key must be the owner of this merchant id; if the message says the merchant is suspended, contact OpenSouk",
			http.StatusNotFound: "this merchant id is not a claimed listing: pass the placeholder merchant id of the page you claimed, " +
				"also when you linked your own identity to it",
			http.StatusConflict:           pastNothingPaid + "preview again, show the user the new preview, and confirm only if they agree to it",
			http.StatusServiceUnavailable: pastNothingPaid + "if the message says to retry, call again",
		}, &out)
	if err != nil {
		if batchID, ok := alreadyConfirmedBatch(err, dryRun); ok {
			return nil, pastCommissionOutput{
				MerchantID: restID, Confirmed: true, BatchID: &batchID,
				PreviewHash: in.PreviewHash, Note: pastAlreadyNote, NextStep: pastNextConfirmed,
			}, nil
		}
		err = withPastDetails(err)
		if !dryRun && confirmMayHaveWorked(err) {
			err = addAdvice(err, pastLostConfirm)
		}
		return nil, pastCommissionOutput{}, err
	}
	out.NextStep = pastNextStep(out)
	return nil, out, nil
}

// confirmMayHaveWorked is true when the backend may have the confirm and did not refuse it. The
// endpoint sends its own 503 before it writes anything; a proxy's 503 says nothing about that.
func confirmMayHaveWorked(err error) bool {
	var se *restStatusError
	if errors.As(err, &se) {
		return se.Status >= 500 && (se.Status != http.StatusServiceUnavailable || backendMessage(se.Body) == "")
	}
	var sent *maybeSentError
	return errors.As(err, &sent)
}

func addAdvice(err error, advice string) error {
	var se *restStatusError
	if errors.As(err, &se) {
		if se.Advice != "" {
			advice = se.Advice + "; " + advice
		}
		se.Advice = advice
		return se
	}
	return fmt.Errorf("%w — %s", err, advice)
}

// alreadyConfirmedBatch reports a 409 that carries batch_id on a confirm: an earlier confirm with
// this preview_hash worked and its answer was lost.
func alreadyConfirmedBatch(err error, dryRun bool) (int64, bool) {
	var se *restStatusError
	if dryRun || !errors.As(err, &se) || se.Status != http.StatusConflict {
		return 0, false
	}
	var b struct {
		BatchID *int64 `json:"batch_id"`
	}
	if json.Unmarshal(se.Body, &b) != nil || b.BatchID == nil {
		return 0, false
	}
	return *b.BatchID, true
}

func pastNextStep(out pastCommissionOutput) string {
	switch {
	case out.Confirmed:
		return pastNextConfirmed
	case out.Purchases == 0:
		if unpaid, ok := new(big.Int).SetString(out.UnpaidBeforeUSDC, 10); !ok || unpaid.Sign() <= 0 {
			return pastNextNothing
		}
		then := pastUnpaidReady
		if !out.Wallet.Ready {
			then = fmt.Sprintf(pastUnpaidMissing, strings.Join(out.Wallet.Missing, ", "), out.NeededUSDC)
		}
		return fmt.Sprintf(pastNextUnpaid, out.UnpaidBeforeUSDC, then)
	case !out.Wallet.Ready:
		return fmt.Sprintf(pastNextWallet, out.NeededUSDC)
	}
	return pastNextShow
}

// withPastDetails adds the fields the backend sends beside "error" to the error text, and drops
// the advice for the endpoint's own 404 and 503 when the endpoint did not answer.
func withPastDetails(err error) error {
	var se *restStatusError
	if !errors.As(err, &se) {
		return err
	}
	if backendMessage(se.Body) == "" {
		switch se.Status {
		case http.StatusNotFound:
			se.Advice = pastNotOffered
		case http.StatusServiceUnavailable:
			se.Advice = ""
		}
		return se
	}
	var extra struct {
		Products []struct {
			ProductID     string `json:"product_id"`
			Name          string `json:"name"`
			CommissionBps int    `json:"commission_bps"`
		} `json:"products"`
		Missing    []string `json:"missing"`
		NeededUSDC string   `json:"needed_usdc"`
	}
	if json.Unmarshal(se.Body, &extra) != nil {
		return err
	}
	var parts []string
	if len(extra.Products) > 0 {
		var ps []string
		for _, p := range extra.Products {
			ps = append(ps, fmt.Sprintf("%s %s: commission_bps %d", p.Name, p.ProductID, p.CommissionBps))
		}
		parts = append(parts, "products: "+strings.Join(ps, "; "))
		se.Advice = pastBelowRate
	}
	if len(extra.Missing) > 0 {
		parts = append(parts, "missing: "+strings.Join(extra.Missing, ", "))
		parts = append(parts, "needed_usdc: "+extra.NeededUSDC)
		se.Advice = pastNothingPaid + "run setup_rewards_wallet and complete every missing step, then preview again, " +
			"show the user the new preview, and confirm only if they agree to it"
	}
	if len(parts) > 0 {
		se.Detail += " (" + strings.Join(parts, "; ") + ")"
	}
	return se
}
