package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// ── switch_listings_to_referral ─────────────────────────────────────────────────
//
// A merchant that claimed a page OpenSouk listed for it moves every listed product to its
// referral URL in one call: POST /v1/merchant/switch-to-referral. Product ids stay the same and
// nothing goes on-chain. The backend probes every new URL and writes only when all are ready
// and dry_run is false.

type switchListingProduct struct {
	ProductID   string `json:"product_id"`   // 0x-prefixed 32-byte hex
	EndpointURL string `json:"endpoint_url"` // the product's new referral URL
}

type switchListingsInput struct {
	MerchantID string                 `json:"merchant_id"` // decimal; the claimed listing's merchant id
	Products   []switchListingProduct `json:"products"`
	DryRun     *bool                  `json:"dry_run,omitempty"` // omitted = true
}

type switchedProduct struct {
	ProductID      string   `json:"product_id"`
	OldEndpointURL string   `json:"old_endpoint_url"`
	EndpointURL    string   `json:"endpoint_url"`
	Method         string   `json:"method"`
	Ready          bool     `json:"ready"`
	Problems       []string `json:"problems"`
}

type switchListingsOutput struct {
	MerchantID     int64             `json:"merchant_id"`
	DryRun         bool              `json:"dry_run"`
	Switched       bool              `json:"switched"`
	Products       []switchedProduct `json:"products"`
	EndpointsMoved int               `json:"endpoints_moved"`
	NextStep       string            `json:"next_step"`
}

const (
	switchNextRealRun    = "every product is ready: run again with dry_run false to switch"
	switchNextCommission = "set a commission on each product with set_product_commission; these products start at 0"
	switchNextFix        = "fix the listed problems on your /ref/ endpoints and run the dry run again"
)

func handleSwitchListingsToReferral(
	ctx context.Context,
	_ *sdkmcp.CallToolRequest,
	in switchListingsInput,
) (*sdkmcp.CallToolResult, switchListingsOutput, error) {
	merchantID, err := parseMerchantID(in.MerchantID)
	if err != nil {
		return nil, switchListingsOutput{}, err
	}
	restID, err := merchantIDForREST(merchantID)
	if err != nil {
		return nil, switchListingsOutput{}, err
	}
	if len(in.Products) == 0 {
		return nil, switchListingsOutput{}, fmt.Errorf("products is empty: list every live product with its new endpoint_url")
	}
	for i, p := range in.Products {
		if _, err := parseProductID(p.ProductID); err != nil {
			return nil, switchListingsOutput{}, fmt.Errorf("products[%d]: %w", i, err)
		}
		if !isHTTPURL(p.EndpointURL) {
			return nil, switchListingsOutput{}, fmt.Errorf("products[%d]: endpoint_url must be an absolute http(s) URL (the product's referral endpoint)", i)
		}
	}
	dryRun := in.DryRun == nil || *in.DryRun

	body, err := json.Marshal(map[string]any{"merchant_id": restID, "products": in.Products, "dry_run": dryRun})
	if err != nil {
		return nil, switchListingsOutput{}, fmt.Errorf("encode request: %w", err)
	}

	var out switchListingsOutput
	err = callAuthedInto(ctx, "switch_listings_to_referral", http.MethodPost, "/v1/merchant/switch-to-referral",
		body, merchantID, map[int]string{
			http.StatusBadRequest: "the request was refused; the message names the product or field. Every live product must be listed once, " +
				"each with its own URL: turn a product you do not move off first with set_product_active",
			http.StatusForbidden: "the signing key must own this merchant id or hold PRODUCT_MANAGER for it; " +
				"if the message says the merchant is not trading, do what it says first",
			http.StatusNotFound: "this merchant id is not a claimed listing: pass the placeholder merchant id of the page you claimed, " +
				"also when you linked your own identity to it",
			http.StatusConflict:           "this listing cannot switch as it stands; the message says why",
			http.StatusServiceUnavailable: "the backend could not finish the check; call again",
		}, &out)
	if err != nil {
		return nil, switchListingsOutput{}, withSwitchDetails(err)
	}
	out.NextStep = switchNextStep(out)
	return nil, out, nil
}

func switchNextStep(out switchListingsOutput) string {
	for _, p := range out.Products {
		if !p.Ready {
			return switchNextFix
		}
	}
	if out.Switched {
		return switchNextCommission
	}
	if out.DryRun {
		return switchNextRealRun
	}
	return "nothing was switched; run the dry run again"
}

// withSwitchDetails adds the fields the backend sends beside "error" — which products are
// missing or unknown, which product holds a clashing URL, how to start trading — to the error text.
func withSwitchDetails(err error) error {
	var se *restStatusError
	if !errors.As(err, &se) || len(se.Body) == 0 {
		return err
	}
	var extra struct {
		Missing          []string `json:"missing"`
		Unknown          []string `json:"unknown"`
		ProductID        string   `json:"product_id"`
		EndpointURL      string   `json:"endpoint_url"`
		OtherProductID   string   `json:"other_product_id"`
		OtherEndpointURL string   `json:"other_endpoint_url"`
		Fix              string   `json:"fix"`
	}
	if json.Unmarshal(se.Body, &extra) != nil {
		return err
	}
	var parts []string
	add := func(k, v string) {
		if v != "" {
			parts = append(parts, k+": "+v)
		}
	}
	add("missing", strings.Join(extra.Missing, ", "))
	add("unknown", strings.Join(extra.Unknown, ", "))
	add("product_id", extra.ProductID)
	add("endpoint_url", extra.EndpointURL)
	add("other_product_id", extra.OtherProductID)
	add("other_endpoint_url", extra.OtherEndpointURL)
	add("fix", extra.Fix)
	if len(parts) > 0 {
		se.Detail += " (" + strings.Join(parts, "; ") + ")"
	}
	return se
}
