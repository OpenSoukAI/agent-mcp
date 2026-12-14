package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/accounts"
	"github.com/ethereum/go-ethereum/common"
	x402types "github.com/x402-foundation/x402/go/types"
)

var baseUSDC = common.HexToAddress("0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913")

const (
	bitrefillNetwork         = "eip155:8453"
	bitrefillAffiliateHeader = "X-Bitrefill-Affiliate-Id"
	defaultBitrefillOrigin   = "https://api.bitrefill.com"

	bitrefillMaxBody     = 1 << 20
	bitrefillCallTimeout = 30 * time.Second
	bitrefillPayTimeout  = 90 * time.Second
	bitrefillSessionSkew = 5 * time.Minute
)

// bitrefillOrigin is BITREFILL_API_ORIGIN or the default, scheme://host only.
func bitrefillOrigin() (string, error) {
	v := strings.TrimRight(strings.TrimSpace(os.Getenv("BITREFILL_API_ORIGIN")), "/")
	if v == "" {
		return defaultBitrefillOrigin, nil
	}
	u, err := url.Parse(v)
	if err != nil || u.Scheme == "" || u.Host == "" || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return "", fmt.Errorf("BITREFILL_API_ORIGIN %q: want scheme://host with no path", v)
	}
	return v, nil
}

// siwxInfo is the sign-in-with-x challenge Bitrefill returns on a 402.
type siwxInfo struct {
	Domain         string   `json:"domain"`
	URI            string   `json:"uri"`
	Version        string   `json:"version"`
	Nonce          string   `json:"nonce"`
	IssuedAt       string   `json:"issuedAt"`
	ExpirationTime string   `json:"expirationTime,omitempty"`
	NotBefore      string   `json:"notBefore,omitempty"`
	RequestID      string   `json:"requestId,omitempty"`
	Statement      string   `json:"statement,omitempty"`
	Resources      []string `json:"resources,omitempty"`
}

// buildSIWXMessage renders the EIP-4361 message for Base mainnet (Chain ID 8453).
func buildSIWXMessage(info siwxInfo, addr common.Address) string {
	lines := []string{
		info.Domain + " wants you to sign in with your Ethereum account:",
		addr.Hex(),
		"",
	}
	if info.Statement != "" {
		lines = append(lines, info.Statement)
	}
	lines = append(lines, "",
		"URI: "+info.URI,
		"Version: "+info.Version,
		"Chain ID: 8453",
		"Nonce: "+info.Nonce,
		"Issued At: "+info.IssuedAt)
	if info.ExpirationTime != "" {
		lines = append(lines, "Expiration Time: "+info.ExpirationTime)
	}
	if info.NotBefore != "" {
		lines = append(lines, "Not Before: "+info.NotBefore)
	}
	if info.RequestID != "" {
		lines = append(lines, "Request ID: "+info.RequestID)
	}
	if len(info.Resources) > 0 {
		lines = append(lines, "Resources:")
		for _, r := range info.Resources {
			lines = append(lines, "- "+r)
		}
	}
	return strings.Join(lines, "\n")
}

type bitrefillClient struct {
	origin string
	http   *http.Client
	now    func() time.Time
}

func newBitrefillClient() (*bitrefillClient, error) {
	origin, err := bitrefillOrigin()
	if err != nil {
		return nil, err
	}
	return &bitrefillClient{
		origin: origin,
		http: &http.Client{
			// No client-wide Timeout: it would cap pay below its 90 s context. Each call carries
			// its own deadline (bitrefillCallTimeout, or pay's 90 s).
			// A redirect could carry the session token to another host.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		now: time.Now,
	}, nil
}

type bitrefillSession struct {
	token   string
	expires time.Time
}

var (
	bitrefillSessionMu sync.Mutex
	bitrefillSessions  = map[string]bitrefillSession{}
)

// do sends one request and returns status, headers and the body capped at 1 MiB. Errors never
// include the request headers.
func (c *bitrefillClient) do(ctx context.Context, method, path string, query url.Values, body []byte, headers map[string]string) (int, http.Header, []byte, error) {
	return c.doWithin(ctx, bitrefillCallTimeout, method, path, query, body, headers)
}

func (c *bitrefillClient) doWithin(ctx context.Context, timeout time.Duration, method, path string, query url.Values, body []byte, headers map[string]string) (int, http.Header, []byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	u := c.origin + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, nil, nil, fmt.Errorf("bitrefill %s %s: build request", method, path)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return 0, nil, nil, fmt.Errorf("bitrefill %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, bitrefillMaxBody))
	if err != nil {
		return 0, nil, nil, fmt.Errorf("bitrefill %s %s: read body: %w", method, path, err)
	}
	return resp.StatusCode, resp.Header, b, nil
}

var safeErrorCode = regexp.MustCompile(`^[A-Z][A-Z0-9_]{1,63}$`)

type bitrefillHTTPError struct {
	status int
	msg    string
}

func (e *bitrefillHTTPError) Error() string { return e.msg }

func isBitrefillUnauthorized(err error) bool {
	var he *bitrefillHTTPError
	return errors.As(err, &he) && he.status == http.StatusUnauthorized
}

// statusError reports a status and the body's error_code only when it is an UPPER_SNAKE code, so
// a server that echoes a header value cannot put a token into the error.
func statusError(what string, status int, body []byte) error {
	var e struct {
		ErrorCode string `json:"error_code"`
	}
	_ = json.Unmarshal(body, &e)
	if safeErrorCode.MatchString(e.ErrorCode) {
		return &bitrefillHTTPError{status, fmt.Sprintf("bitrefill %s: HTTP %d (%s)", what, status, e.ErrorCode)}
	}
	return &bitrefillHTTPError{status, fmt.Sprintf("bitrefill %s: HTTP %d", what, status)}
}

func (c *bitrefillClient) sessionKey(s Signer) string { return c.origin + "|" + s.Address().Hex() }

// dropSession forgets the cached session for s if it is still token, so the next session call
// signs in again.
func (c *bitrefillClient) dropSession(s Signer, token string) {
	bitrefillSessionMu.Lock()
	defer bitrefillSessionMu.Unlock()
	if e, ok := bitrefillSessions[c.sessionKey(s)]; ok && e.token == token {
		delete(bitrefillSessions, c.sessionKey(s))
	}
}

// session returns a Bitrefill access token for s, signing in with SIWX when none is cached.
func (c *bitrefillClient) session(ctx context.Context, s Signer) (string, error) {
	key := c.sessionKey(s)
	bitrefillSessionMu.Lock()
	defer bitrefillSessionMu.Unlock()
	if e, ok := bitrefillSessions[key]; ok && c.now().Before(e.expires) {
		return e.token, nil
	}
	u, err := url.Parse(c.origin)
	if err != nil {
		return "", fmt.Errorf("bitrefill origin: %w", err)
	}
	status, _, body, err := c.do(ctx, http.MethodPost, "/x402/connect", nil, nil, nil)
	if err != nil {
		return "", err
	}
	if status != http.StatusPaymentRequired {
		return "", statusError("connect challenge", status, body)
	}
	var env struct {
		Extensions map[string]struct {
			Info siwxInfo `json:"info"`
		} `json:"extensions"`
	}
	if err := json.Unmarshal(body, &env); err != nil {
		return "", fmt.Errorf("bitrefill connect challenge: invalid JSON")
	}
	info := env.Extensions["sign-in-with-x"].Info
	if info.Domain != u.Host {
		return "", fmt.Errorf("bitrefill connect challenge names domain %q, expected %q; refusing to sign", info.Domain, u.Host)
	}
	cu, err := url.Parse(info.URI)
	if err != nil || cu.Host != u.Host || cu.Scheme != u.Scheme {
		return "", fmt.Errorf("bitrefill connect challenge uri %q is not on %q; refusing to sign", info.URI, u.Host)
	}
	if info.Nonce == "" || info.IssuedAt == "" || info.Version == "" {
		return "", errors.New("bitrefill connect challenge is missing nonce, issuedAt or version")
	}
	msg := []byte(buildSIWXMessage(info, s.Address()))
	var sig []byte
	if ms, ok := s.(MessageSigner); ok {
		sig, err = ms.SignPersonalMessage(ctx, msg)
	} else {
		sig, err = s.SignDigest(ctx, common.BytesToHash(accounts.TextHash(msg)))
	}
	if err != nil {
		return "", fmt.Errorf("sign bitrefill sign-in message: %w", err)
	}
	if len(sig) != 65 {
		return "", errors.New("sign bitrefill sign-in message: signature is not 65 bytes")
	}
	sig = append([]byte(nil), sig...)
	sig[64] += 27
	hdr, err := encodeX402Header(struct {
		siwxInfo
		Address   string `json:"address"`
		ChainID   string `json:"chainId"`
		Type      string `json:"type"`
		Signature string `json:"signature"`
	}{info, s.Address().Hex(), bitrefillNetwork, "eip191", "0x" + hex.EncodeToString(sig)})
	if err != nil {
		return "", err
	}
	status, _, body, err = c.do(ctx, http.MethodPost, "/x402/connect", nil, nil, map[string]string{"SIGN-IN-WITH-X": hdr})
	if err != nil {
		return "", err
	}
	if status != http.StatusOK {
		return "", statusError("connect", status, body)
	}
	var tok struct {
		Token     string `json:"token"`
		ExpiresIn int    `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &tok); err != nil || tok.Token == "" {
		return "", errors.New("bitrefill connect: response has no token")
	}
	bitrefillSessions[key] = bitrefillSession{
		token:   tok.Token,
		expires: c.now().Add(time.Duration(tok.ExpiresIn)*time.Second - bitrefillSessionSkew),
	}
	return tok.Token, nil
}

type bitrefillInvoice struct {
	InvoiceID        string `json:"invoice_id"`
	PriceUSDC        string `json:"price_usdc"`
	ExpiresInMinutes int    `json:"expires_in_minutes"`
}

func (c *bitrefillClient) createInvoice(ctx context.Context, token, slug, packageValue, affiliateID string) (bitrefillInvoice, error) {
	type item struct {
		ProductID    string `json:"product_id"`
		PackageValue string `json:"package_value"`
	}
	body, err := json.Marshal(struct {
		Items []item `json:"items"`
	}{[]item{{slug, packageValue}}})
	if err != nil {
		return bitrefillInvoice{}, err
	}
	h := map[string]string{"X-Access-Token": token}
	if affiliateID != "" {
		h[bitrefillAffiliateHeader] = affiliateID
	}
	status, _, resp, err := c.do(ctx, http.MethodPost, "/x402/invoice/create", nil, body, h)
	if err != nil {
		return bitrefillInvoice{}, err
	}
	if status != http.StatusOK && status != http.StatusCreated {
		if status == http.StatusBadRequest {
			if needsRecipient(resp) {
				return bitrefillInvoice{}, errors.New("this Bitrefill product needs a recipient (phone number or account) that the signer cannot supply; nothing was paid")
			}
		}
		return bitrefillInvoice{}, statusError("create invoice", status, resp)
	}
	var inv bitrefillInvoice
	if err := json.Unmarshal(resp, &inv); err != nil || inv.InvoiceID == "" || inv.PriceUSDC == "" {
		return bitrefillInvoice{}, errors.New("bitrefill create invoice: response lacks invoice_id or price_usdc")
	}
	return inv, nil
}

// needsRecipient looks only at error_code and message; "bitrefill" is stripped first so the
// vendor's name is not read as "refill".
func needsRecipient(body []byte) bool {
	var e struct {
		ErrorCode string `json:"error_code"`
		Message   string `json:"message"`
	}
	_ = json.Unmarshal(body, &e)
	l := strings.ToLower(e.ErrorCode + " " + e.Message)
	l = strings.ReplaceAll(l, "bitrefill", "")
	return strings.Contains(l, "recipient") || strings.Contains(l, "refill")
}

func invoiceBody(invoiceID string) []byte {
	b, _ := json.Marshal(map[string]string{"invoice_id": invoiceID})
	return b
}

// paymentRequired asks to pay without a payment header and returns the 402 challenge.
func (c *bitrefillClient) paymentRequired(ctx context.Context, invoiceID string) (x402types.PaymentRequired, error) {
	var pr x402types.PaymentRequired
	status, hdr, body, err := c.do(ctx, http.MethodPost, "/x402/invoice/pay", nil, invoiceBody(invoiceID), nil)
	if err != nil {
		return pr, err
	}
	if status != http.StatusPaymentRequired {
		return pr, statusError("pay challenge (expected 402)", status, body)
	}
	if h := hdr.Get("PAYMENT-REQUIRED"); h != "" {
		if err := decodeX402Header(h, &pr); err != nil {
			return pr, fmt.Errorf("bitrefill PAYMENT-REQUIRED header: %w", err)
		}
		return pr, nil
	}
	if err := json.Unmarshal(body, &pr); err != nil {
		return pr, errors.New("bitrefill pay challenge: invalid JSON body")
	}
	return pr, nil
}

// selectBitrefillRequirement returns the Base USDC "exact" entry only when its payee is one of
// the product's settlement addresses and its asset and amount are the expected ones.
func selectBitrefillRequirement(pr x402types.PaymentRequired, settlementAddresses []string, priceUSDC string) (x402types.PaymentRequirements, error) {
	want, ok := new(big.Int).SetString(priceUSDC, 10)
	if !ok || want.Sign() <= 0 {
		return x402types.PaymentRequirements{}, fmt.Errorf("invalid invoice price %q", priceUSDC)
	}
	var firstErr error
	for _, a := range pr.Accepts {
		if a.Network != bitrefillNetwork {
			continue
		}
		var err error
		got, gok := new(big.Int).SetString(a.Amount, 10)
		switch {
		case a.Scheme != "exact":
			err = fmt.Errorf("bitrefill 402 scheme %q is not \"exact\"", a.Scheme)
		case !common.IsHexAddress(a.Asset) || common.HexToAddress(a.Asset) != baseUSDC:
			err = fmt.Errorf("bitrefill 402 asset %q is not Base USDC %s", a.Asset, baseUSDC.Hex())
		case !gok || got.Cmp(want) != 0:
			err = fmt.Errorf("bitrefill 402 amount %q differs from the invoice price %s", a.Amount, priceUSDC)
		case !inSettlement(a.PayTo, settlementAddresses):
			err = fmt.Errorf("bitrefill 402 payee %q is not one of the product's settlement addresses", a.PayTo)
		}
		if err == nil {
			return a, nil
		}
		if firstErr == nil {
			firstErr = err
		}
	}
	if firstErr != nil {
		return x402types.PaymentRequirements{}, firstErr
	}
	return x402types.PaymentRequirements{}, fmt.Errorf("bitrefill 402 offers no %s entry (network)", bitrefillNetwork)
}

func inSettlement(payTo string, list []string) bool {
	if !common.IsHexAddress(payTo) {
		return false
	}
	p := common.HexToAddress(payTo)
	for _, s := range list {
		if common.IsHexAddress(s) && common.HexToAddress(s) == p {
			return true
		}
	}
	return false
}

// encodeX402Header is padded standard base64 of the JSON encoding of v.
func encodeX402Header(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// decodeX402Header accepts padded, then unpadded, standard base64.
func decodeX402Header(h string, dst any) error {
	b, err := base64.StdEncoding.DecodeString(h)
	if err != nil {
		var err2 error
		if b, err2 = base64.RawStdEncoding.DecodeString(h); err2 != nil {
			return errors.New("not base64")
		}
	}
	if err := json.Unmarshal(b, dst); err != nil {
		return errors.New("not JSON")
	}
	return nil
}

type bitrefillPayResult struct {
	Status    int
	TxHint    common.Hash
	LatencyMS int64
}

// pay settles the invoice with the signed payment header. A non-2xx status is returned, not an
// error, so the caller can tell a refusal from a transport failure.
func (c *bitrefillClient) pay(ctx context.Context, invoiceID, paymentHeader string) (bitrefillPayResult, error) {
	start := c.now()
	status, hdr, _, err := c.doWithin(ctx, bitrefillPayTimeout, http.MethodPost, "/x402/invoice/pay", nil, invoiceBody(invoiceID), map[string]string{"PAYMENT-SIGNATURE": paymentHeader})
	if err != nil {
		return bitrefillPayResult{}, err
	}
	return bitrefillPayResult{Status: status, LatencyMS: c.now().Sub(start).Milliseconds(), TxHint: paymentResponseTx(hdr)}, nil
}

// paymentResponseTx is the transaction named in the PAYMENT-RESPONSE (v2) or X-PAYMENT-RESPONSE
// (v1) header, or the zero hash. It is only a hint: the caller confirms it on chain.
func paymentResponseTx(hdr http.Header) common.Hash {
	h := hdr.Get("PAYMENT-RESPONSE")
	if h == "" {
		h = hdr.Get("X-PAYMENT-RESPONSE")
	}
	if h == "" {
		return common.Hash{}
	}
	var pr struct {
		Transaction string `json:"transaction"`
	}
	if decodeX402Header(h, &pr) != nil {
		return common.Hash{}
	}
	b, err := hex.DecodeString(strings.TrimPrefix(pr.Transaction, "0x"))
	if err != nil || len(b) != 32 {
		return common.Hash{}
	}
	return common.BytesToHash(b)
}

type bitrefillStatus struct {
	Status         string          `json:"status"`
	DeliveryStatus string          `json:"delivery_status"`
	RedemptionInfo json.RawMessage `json:"redemption_info"`
	ErrorCode      string          `json:"error_code"`
}

func (s bitrefillStatus) orderStatus() string {
	switch {
	case s.ErrorCode != "" && s.DeliveryStatus == "partially_delivered":
		return "partial"
	case s.ErrorCode != "":
		return "failed"
	case s.DeliveryStatus == "all_delivered":
		return "delivered"
	}
	return "pending"
}

// status returns the parsed order status and the raw body.
func (c *bitrefillClient) status(ctx context.Context, token, invoiceID string) (bitrefillStatus, []byte, error) {
	code, _, body, err := c.do(ctx, http.MethodGet, "/x402/invoice/status", url.Values{"invoice_id": {invoiceID}}, nil, map[string]string{"X-Access-Token": token})
	if err != nil {
		return bitrefillStatus{}, nil, err
	}
	switch code {
	case http.StatusOK:
	case http.StatusForbidden:
		return bitrefillStatus{}, nil, errors.New("bitrefill status: forbidden: not the paying wallet or the invoice is unpaid")
	case http.StatusNotFound:
		return bitrefillStatus{}, nil, errors.New("bitrefill status: invoice not found")
	default:
		return bitrefillStatus{}, nil, statusError("status", code, body)
	}
	var st bitrefillStatus
	if err := json.Unmarshal(body, &st); err != nil {
		return bitrefillStatus{}, nil, errors.New("bitrefill status: invalid JSON")
	}
	return st, body, nil
}

// validInvoiceID mirrors the backend: 1..128 printable ASCII bytes, no space.
func validInvoiceID(s string) bool {
	if len(s) < 1 || len(s) > 128 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7E {
			return false
		}
	}
	return true
}
