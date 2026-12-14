package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

const (
	externalResolveTimeout = 10 * time.Second
	externalResolveMaxBody = 1 << 20
	retryShortlyNote       = "retry shortly; nothing was paid"
)

// externalSettlement mirrors backend extmerchant.CamelJSON (the /r response's settlement block).
type externalSettlement struct {
	Mode                string   `json:"mode"`
	Provider            string   `json:"provider"`
	ProductSlug         string   `json:"productSlug"`
	PackageValue        string   `json:"packageValue"`
	SettlementAddresses []string `json:"settlementAddresses"`
	AffiliateID         string   `json:"affiliateId"`
	AffiliateHeader     string   `json:"affiliateHeader"`
	InvoiceURL          string   `json:"invoiceUrl"`
	Endpoint            string   `json:"endpoint"`
}

// errLegacyRouterToken: a router token with an empty merchantEndpoint; same text the decoder used.
var errLegacyRouterToken = errors.New("attribution token missing merchantEndpoint")

// routerEndpointError: an empty-endpoint token whose product now settles through the router
// (a listing switched to referral after the link was minted). The backend names the product's
// current endpoint; the caller pays it as a router purchase.
type routerEndpointError struct{ endpoint string }

func (e *routerEndpointError) Error() string { return "ref link settles through the router" }

// fetchExternalSettlement asks the backend what an empty-endpoint token settles as. The 200 body
// echoes the raw token, so no error here ever carries a response body or the token.
func fetchExternalSettlement(ctx context.Context, client *http.Client, apiBase string, chainID int64, rawToken string) (externalSettlement, error) {
	ctx, cancel := context.WithTimeout(ctx, externalResolveTimeout)
	defer cancel()
	c := http.Client{}
	if client != nil {
		c = *client
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	u := strings.TrimRight(apiBase, "/") + "/r/" + strconv.FormatInt(chainID, 10) + "/" + url.PathEscape(rawToken)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return externalSettlement{}, fmt.Errorf("build ref link request failed; nothing was paid")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		// url.Error embeds the URL (and so the token); report only the cause class.
		return externalSettlement{}, fmt.Errorf("ref link lookup unreachable; %s", retryShortlyNote)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, externalResolveMaxBody))
	if err != nil {
		return externalSettlement{}, fmt.Errorf("ref link lookup interrupted; %s", retryShortlyNote)
	}
	switch resp.StatusCode {
	case http.StatusOK:
		var parsed struct {
			Settlement       *externalSettlement `json:"settlement"`
			MerchantEndpoint string              `json:"merchantEndpoint"`
		}
		if err := json.Unmarshal(body, &parsed); err != nil {
			return externalSettlement{}, errors.New("ref link lookup returned an unreadable response; nothing was paid")
		}
		if parsed.Settlement == nil || parsed.Settlement.Mode != "external" {
			if u, err := url.Parse(parsed.MerchantEndpoint); err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != "" {
				return externalSettlement{}, &routerEndpointError{endpoint: parsed.MerchantEndpoint}
			}
			return externalSettlement{}, errLegacyRouterToken
		}
		return *parsed.Settlement, nil
	case http.StatusNotFound:
		return externalSettlement{}, errors.New("product not available; nothing was paid")
	case http.StatusForbidden:
		var e struct {
			Code string `json:"code"`
			Fix  string `json:"fix"`
		}
		_ = json.Unmarshal(body, &e)
		if e.Code == "merchant_not_trading" {
			return externalSettlement{}, fmt.Errorf("this merchant is not currently trading; nothing was paid. %s", e.Fix)
		}
		return externalSettlement{}, errors.New("ref link rejected (403); nothing was paid")
	case http.StatusBadRequest:
		return externalSettlement{}, errors.New("ref link rejected; nothing was paid")
	case http.StatusServiceUnavailable:
		return externalSettlement{}, fmt.Errorf("ref link lookup unavailable; %s", retryShortlyNote)
	default:
		return externalSettlement{}, fmt.Errorf("ref link lookup failed with HTTP %d; %s", resp.StatusCode, retryShortlyNote)
	}
}

func requireExternalBackend(s Signer) error {
	switch s.(type) {
	case *localSigner, *kmsSigner:
		return nil
	}
	return errors.New("purchases from external merchants (Bitrefill or x402) need SIGNER_BACKEND=local or kms; nothing was sent")
}

// externalEarlyRefusal runs the refusals that need no network. Order is pinned by a test.
func externalEarlyRefusal(in payForProductInput, tok decodedAttributionToken, s Signer) (int64, error) {
	if err := requireExternalBackend(s); err != nil {
		return 0, err
	}
	if len(in.SubmitVotes) > 0 {
		return 0, errors.New("votes on Bitrefill purchases are not supported yet; nothing was sent")
	}
	if strings.TrimSpace(in.AgentID) == "" {
		return 0, errors.New("agent_id is required for Bitrefill purchases; nothing was sent")
	}
	id, err := strconv.ParseInt(strings.TrimSpace(in.AgentID), 10, 64)
	if err != nil || id < 0 {
		return 0, errors.New("agent_id must be a non-negative integer; nothing was sent")
	}
	if strings.TrimSpace(in.ProductID) != "" {
		pid, err := normalizeProductID("product_id", in.ProductID)
		if err != nil {
			return 0, fmt.Errorf("%w; nothing was sent", err)
		}
		want, err := normalizeProductID("token product id", tok.ProductID)
		if err != nil || pid != want {
			return 0, errors.New("product_id differs from the ref link's product; Bitrefill purchases buy the link's own product; nothing was sent")
		}
	}
	if in.URL != "" {
		return 0, errors.New("url is not supported for Bitrefill purchases; nothing was sent")
	}
	if in.Request != nil {
		return 0, errors.New("request is not supported for Bitrefill purchases; nothing was sent")
	}
	return id, nil
}

// checkExternalSettlement is spec §5.2 checks 1-4 (settlement block, product id, chain).
func checkExternalSettlement(tok decodedAttributionToken, s externalSettlement, configuredChain int64) error {
	if s.Mode != "external" || s.Provider != externalProviderBitrefill {
		return errors.New("ref link settlement is not a Bitrefill external settlement; nothing was paid")
	}
	if len(s.SettlementAddresses) == 0 {
		return errors.New("ref link settlement has no settlement addresses; nothing was paid")
	}
	for _, a := range s.SettlementAddresses {
		if !common.IsHexAddress(a) {
			return errors.New("ref link settlement has an invalid settlement address; nothing was paid")
		}
	}
	if err := validateExternalSlug(s.ProductSlug); err != nil {
		return fmt.Errorf("ref link settlement slug invalid: %w; nothing was paid", err)
	}
	if err := validateExternalPackageValue(s.PackageValue); err != nil {
		return fmt.Errorf("ref link settlement package invalid: %w; nothing was paid", err)
	}
	if s.AffiliateHeader != "" && s.AffiliateHeader != bitrefillAffiliateHeader {
		return errors.New("ref link settlement names an unexpected affiliate header; nothing was paid")
	}
	if strings.ContainsAny(s.AffiliateID, "\r\n") {
		return errors.New("ref link settlement affiliate id is invalid; nothing was paid")
	}
	want := externalProductID(externalProviderBitrefill, s.ProductSlug, s.PackageValue)
	got, err := normalizeProductID("token product id", tok.ProductID)
	if err != nil || got != normalizeHex32(want) {
		return errors.New("ref link settlement does not match the token's product; nothing was paid")
	}
	if tok.ChainID != 8453 || configuredChain != 8453 {
		return errors.New("Bitrefill purchases are Base-mainnet only; nothing was paid")
	}
	return nil
}

func normalizeHex32(b [32]byte) string { return "0x" + common.Bytes2Hex(b[:]) }

// checkAgentController accepts the agent's ERC-721 owner or its bound agent wallet.
func checkAgentController(ctx context.Context, c contractCaller, registry common.Address, agentID *big.Int, wallet common.Address) error {
	owner, err := readIdentityAddress(ctx, c, registry, "ownerOf", agentID)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "revert") {
			return fmt.Errorf("agent %s does not exist", agentID)
		}
		return err
	}
	if owner == wallet {
		return nil
	}
	bound, err := readIdentityAddress(ctx, c, registry, "getAgentWallet", agentID)
	if err != nil {
		return err
	}
	if bound == wallet {
		return nil
	}
	return fmt.Errorf("signer wallet %s controls agent %s neither as owner (%s) nor as agent wallet (%s)", wallet.Hex(), agentID, owner.Hex(), bound.Hex())
}
