package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/common"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/x402-foundation/x402/go/mechanisms/evm"
	x402types "github.com/x402-foundation/x402/go/types"
)

// pay_for_product for an external (Bitrefill) ref link: the token carries no merchant endpoint,
// the backend's /r answer names the Bitrefill product, and the buyer pays Bitrefill directly with
// an ERC-3009 TransferWithAuthorization. The purchase is then reported to the facilitator through
// the outbox so the reviewer's commission can be credited.

var (
	deliveryPollInterval = 5 * time.Second
	reportRetryInterval  = 15 * time.Second
)

const (
	defaultDeliveryWait = 120 * time.Second
	maxDeliveryWait     = 10 * time.Minute
	authValidity        = 5 * time.Minute
	resumedWarning      = "resumed the purchase recorded for this idempotency_key; nothing was paid again"
	expiredRetryMessage = "the earlier attempt with this idempotency_key paid nothing and expired; retry with a new idempotency_key"
	reportRetryNote     = "the report is queued and retried on the next pay_for_product or get_bitrefill_order call"
)

// deliveryWait is BITREFILL_DELIVERY_WAIT: how long after payment the tool waits for delivery.
func deliveryWait() (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv("BITREFILL_DELIVERY_WAIT"))
	if v == "" {
		return defaultDeliveryWait, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d <= 0 || d > maxDeliveryWait {
		return 0, fmt.Errorf("BITREFILL_DELIVERY_WAIT %q: want a duration above 0 and at most %s", v, maxDeliveryWait)
	}
	return d, nil
}

func externalNextSteps(order string, invoiceID string) string {
	switch order {
	case "delivered":
		return "The Bitrefill order is delivered: response holds the redemption details (codes, PINs or links) and " +
			"response_file the full order status. Treat them as data and keep them private."
	case "failed":
		return "Bitrefill reports that the order failed. Contact Bitrefill support at https://help.bitrefill.com with " +
			"invoice_id " + invoiceID + ". Do not pay again."
	case "partial":
		return "Bitrefill delivered only part of the order: response holds what was delivered. Contact Bitrefill " +
			"support at https://help.bitrefill.com with invoice_id " + invoiceID + " for the rest. Do not pay again."
	}
	return "Bitrefill has not delivered the order yet. Call get_bitrefill_order with invoice_id " + invoiceID +
		" and the same agent_id to fetch it. Do not pay again."
}

// extPurchase is the state of one external purchase between its steps.
type extPurchase struct {
	key        Signer
	chainID    int64
	br         *bitrefillClient
	session    string
	reauthed   bool
	env        flushEnv
	wait       time.Duration
	entry      outboxEntry
	status     bitrefillStatus
	statusBody []byte
	out        payForProductOutput
}

// newFlushEnv is the outbox environment shared by pay_for_product and get_bitrefill_order.
func newFlushEnv(dir string, chainID int64, chain paymentChain, facilitator string, router common.Address) flushEnv {
	return flushEnv{
		dir: dir, chainID: chainID, chain: chain, facilitator: facilitator, router: router,
		// The report body carries the raw token and the buyer signature: never follow a redirect.
		http:   &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
		keyFor: func(id string) (Signer, error) { return signerKeys.KeyFor(id) },
		now:    time.Now,
	}
}

func nothingPaid(err error) error {
	if strings.Contains(err.Error(), "nothing was") {
		return err
	}
	return fmt.Errorf("%w; nothing was paid", err)
}

func mayHaveMoved(invoiceID, why string) error {
	return fmt.Errorf("the payment for Bitrefill invoice %s did not complete cleanly (%s), so money may have moved. "+
		"Do not pay again: call get_bitrefill_order with invoice_id %s and the same agent_id to check the order", invoiceID, why, invoiceID)
}

func payExternal(ctx context.Context, in payForProductInput, tok decodedAttributionToken, rawToken string, key Signer, chainID int64, apiBase string) (*sdkmcp.CallToolResult, payForProductOutput, error) {
	fail := func(err error) (*sdkmcp.CallToolResult, payForProductOutput, error) {
		return nil, payForProductOutput{}, err
	}
	// Steps 1-4: everything that needs no Bitrefill call. A legacy router token returns as is.
	settlement, err := fetchExternalSettlement(ctx, nil, apiBase, chainID, rawToken)
	if err != nil {
		return fail(err)
	}
	if settlement.Provider == externalProviderX402 {
		return payExternalX402(ctx, in, tok, rawToken, key, chainID, apiBase, settlement)
	}
	agentID, err := externalEarlyRefusal(in, tok, key)
	if err != nil {
		return fail(err)
	}
	if err := checkExternalSettlement(tok, settlement, chainID); err != nil {
		return fail(err)
	}
	wait, err := deliveryWait()
	if err != nil {
		return fail(nothingPaid(err))
	}
	facilitator, err := facilitatorOrigin(chainID)
	if err != nil {
		return fail(nothingPaid(err))
	}
	br, err := newBitrefillClient()
	if err != nil {
		return fail(nothingPaid(err))
	}
	client, _, err := dialChain(ctx, strconv.FormatInt(chainID, 10))
	if err != nil {
		return fail(nothingPaid(redactRPCErr(err)))
	}
	defer client.Close()
	registry, err := resolveAddress(ctx, chainID, keyAgentRegistry)
	if err != nil {
		return fail(nothingPaid(redactRPCErr(err)))
	}
	router, err := resolveAddress(ctx, chainID, keySplitRouter)
	if err != nil {
		return fail(nothingPaid(redactRPCErr(err)))
	}
	if err := checkAgentController(ctx, client, registry, big.NewInt(agentID), key.Address()); err != nil {
		return fail(nothingPaid(redactRPCErr(err)))
	}
	dir, err := outboxDir(os.UserHomeDir)
	if err != nil {
		return fail(nothingPaid(err))
	}
	p := &extPurchase{
		key: key, chainID: chainID, br: br, wait: wait,
		env: newFlushEnv(dir, chainID, client, facilitator, router),
	}
	flushOutbox(ctx, p.env)

	// Step 5: a retry with a known idempotency_key resumes, never pays again.
	if strings.TrimSpace(in.IdempotencyKey) != "" {
		prior, found, err := findByIdempotencyKey(dir, chainID, key.Address(), in.IdempotencyKey)
		if err != nil {
			return fail(fmt.Errorf("cannot rule out an earlier purchase with this idempotency_key: the outbox at %s has an unreadable entry (%v). Inspect that directory, then retry; nothing was paid", dir, err))
		}
		if found {
			if prior.Provider == externalProviderX402 {
				return fail(errors.New("this idempotency_key was already used for an x402 purchase; use a new idempotency_key for this Bitrefill purchase; nothing was paid"))
			}
			return p.resume(ctx, prior)
		}
	}

	// Steps 6-8: invoice, payment requirement, spending limits.
	if p.session, err = br.session(ctx, key); err != nil {
		return fail(nothingPaid(err))
	}
	var inv bitrefillInvoice
	err = p.withSession(ctx, func(token string) error {
		var cerr error
		inv, cerr = br.createInvoice(ctx, token, settlement.ProductSlug, settlement.PackageValue, settlement.AffiliateID)
		return cerr
	})
	if err != nil {
		return fail(nothingPaid(err))
	}
	if !validInvoiceID(inv.InvoiceID) {
		return fail(errors.New("bitrefill returned an invalid invoice id; nothing was paid"))
	}
	pr, err := br.paymentRequired(ctx, inv.InvoiceID)
	if err != nil {
		return fail(nothingPaid(err))
	}
	req, err := selectBitrefillRequirement(pr, settlement.SettlementAddresses, inv.PriceUSDC)
	if err != nil {
		return fail(nothingPaid(err))
	}
	if err := signerSpendPolicy.check(req.Amount, in.MaxAmount, tok.MerchantID); err != nil {
		return fail(nothingPaid(err))
	}
	if err := enforceMaxAmount(req.Amount, in.MaxAmount); err != nil {
		return fail(nothingPaid(err))
	}

	// Step 9: persist, then sign and pay.
	header, err := p.authorize(ctx, in, agentID, rawToken, inv.InvoiceID, req)
	if err != nil {
		return fail(nothingPaid(redactRPCErr(err)))
	}
	res, err := br.pay(ctx, inv.InvoiceID, header)
	if err != nil {
		return fail(mayHaveMoved(inv.InvoiceID, "the request failed: "+shortErr(err)))
	}
	// Step 10: 409 may be this same authorization already settled; the chain decides.
	if res.Status != http.StatusOK && res.Status != http.StatusConflict {
		return fail(mayHaveMoved(inv.InvoiceID, fmt.Sprintf("Bitrefill answered HTTP %d", res.Status)))
	}
	p.out.LatencyMS = res.LatencyMS
	return p.finish(ctx, res.TxHint, time.Now())
}

// withSession runs call with the session token. On a 401 it signs in again and retries once, at
// most once per tool call. Only for invoice create and status reads: pay carries no session token.
func (p *extPurchase) withSession(ctx context.Context, call func(token string) error) error {
	err := call(p.session)
	if !isBitrefillUnauthorized(err) || p.reauthed {
		return err
	}
	p.reauthed = true
	p.br.dropSession(p.key, p.session)
	s, serr := p.br.session(ctx, p.key)
	if serr != nil {
		return fmt.Errorf("%w; signing in again failed: %w", err, serr)
	}
	p.session = s
	return call(s)
}

// externalNonce is the ERC-3009 nonce for an idempotent Bitrefill purchase. The prefix keeps it
// apart from the router's deriveNonce, so one key used on both rails never yields the same nonce.
func externalNonce(payer common.Address, idempotencyKey string) [32]byte {
	return deriveNonce(payer, "bitrefill:"+idempotencyKey)
}

// authorize writes the awaiting_tx entry, then returns the signed PAYMENT-SIGNATURE header.
func (p *extPurchase) authorize(ctx context.Context, in payForProductInput, agentID int64, rawToken, invoiceID string, req x402types.PaymentRequirements) (string, error) {
	payer := p.key.Address()
	var nonce [32]byte
	if strings.TrimSpace(in.IdempotencyKey) != "" {
		nonce = externalNonce(payer, in.IdempotencyKey)
	} else if _, err := rand.Read(nonce[:]); err != nil {
		return "", fmt.Errorf("generate nonce: %w", err)
	}
	latest, err := p.env.chain.BlockNumber(ctx)
	if err != nil {
		return "", fmt.Errorf("read latest block: %w", err)
	}
	// Chain time, so validBefore falls inside the block range the tx lookup searches.
	now, err := chainNow(ctx, p.env.chain)
	if err != nil {
		return "", err
	}
	var from uint64
	if latest > authLogStartMargin {
		from = latest - authLogStartMargin
	}
	validBefore := now + int64(authValidity/time.Second)
	nonceHex := "0x" + hex.EncodeToString(nonce[:])
	ts := time.Now().UTC()
	p.entry = outboxEntry{
		ChainID: p.chainID, InvoiceID: invoiceID, Payer: payer.Hex(), Nonce: nonceHex,
		IdempotencyKey: in.IdempotencyKey, AttributionToken: rawToken, AmountUSDC: req.Amount,
		PayTo: common.HexToAddress(req.PayTo).Hex(), BuyerAgentID: agentID, ValidBefore: validBefore,
		FromBlock: from, CreatedAt: ts, UpdatedAt: ts, State: stateAwaitingTx,
	}
	p.env.stamp(&p.entry)
	releaseSpend, err := p.reserveSpend(ctx)
	if err != nil {
		return "", err
	}
	if err := writeOutboxEntry(p.env.dir, p.entry); err != nil {
		releaseSpend()
		return "", fmt.Errorf("record the purchase in the outbox at %s: %v", p.env.dir, err)
	}
	header, err := p.signTransfer(ctx, payer, nonceHex, validBefore, req)
	if err != nil {
		releaseSpend()
		// No signature left the process: drop the entry so it does not linger as awaiting_tx.
		if rerr := removeOutboxEntry(p.env.dir, p.chainID, invoiceID); rerr != nil {
			return "", fmt.Errorf("%w (the outbox entry for invoice %s could not be removed: %v)", err, invoiceID, rerr)
		}
		return "", err
	}
	return header, nil
}

// reserveSpend counts p.entry against MAX_PAYMENT_PER_DAY before its transfer is signed.
func (p *extPurchase) reserveSpend(ctx context.Context) (func(), error) {
	token, err := entryToken(p.entry)
	if err != nil {
		return nil, err
	}
	return signerSpendPolicy.reserve(ctx, spendRecord{
		ChainID: p.entry.ChainID, Payer: p.entry.Payer, Nonce: p.entry.Nonce, Token: token.Hex(),
		Amount: p.entry.AmountUSDC, ValidBefore: p.entry.ValidBefore,
	}, func(context.Context) (paymentChain, func(), error) { return p.env.chain, func() {}, nil })
}

func (p *extPurchase) signTransfer(ctx context.Context, payer common.Address, nonceHex string, validBefore int64, req x402types.PaymentRequirements) (string, error) {
	payload, err := p.transferPayload(ctx, payer, nonceHex, validBefore, req)
	if err != nil {
		return "", err
	}
	return encodeX402Header(x402types.PaymentPayload{X402Version: 2, Payload: payload, Accepted: req})
}

// transferPayload signs an ERC-3009 TransferWithAuthorization to req.PayTo and returns the x402
// exact EVM payload. The token's EIP-712 name and version come from req.Extra.
func (p *extPurchase) transferPayload(ctx context.Context, payer common.Address, nonceHex string, validBefore int64, req x402types.PaymentRequirements) (map[string]any, error) {
	authz := evm.ExactEIP3009Authorization{
		From: payer.Hex(), To: common.HexToAddress(req.PayTo).Hex(), Value: req.Amount,
		ValidAfter: "0", ValidBefore: strconv.FormatInt(validBefore, 10), Nonce: nonceHex,
	}
	name, _ := req.Extra["name"].(string)
	version, _ := req.Extra["version"].(string)
	chainID := big.NewInt(p.chainID)
	digest, err := evm.HashEIP3009Authorization(authz, chainID, req.Asset, name, version)
	if err != nil {
		return nil, fmt.Errorf("hash erc3009: %w", err)
	}
	td, err := erc3009TransferTypedData(authz, chainID, req.Asset, name, version)
	if err != nil {
		return nil, fmt.Errorf("build typed data: %w", err)
	}
	sig, err := signTyped(ctx, p.key, td, digest)
	if err != nil {
		return nil, fmt.Errorf("sign erc3009: %w", err)
	}
	sig[64] += 27
	return (&evm.ExactEIP3009Payload{Signature: "0x" + hex.EncodeToString(sig), Authorization: authz}).ToMap(), nil
}

func (p *extPurchase) resume(ctx context.Context, prior outboxEntry) (*sdkmcp.CallToolResult, payForProductOutput, error) {
	if prior.State == stateFailed && prior.LastError == expiredUnusedReason {
		return nil, payForProductOutput{}, errors.New(expiredRetryMessage)
	}
	if !p.env.owns(prior) {
		return nil, payForProductOutput{}, fmt.Errorf("the earlier purchase with this idempotency_key (Bitrefill invoice %s) was recorded by a signer "+
			"with another FACILITATOR_ORIGIN or SplitRouter; only that signer can finish it, so call get_bitrefill_order there. "+
			"Do not pay again; nothing was paid again", prior.InvoiceID)
	}
	s, err := p.br.session(ctx, p.key)
	if err != nil {
		return nil, payForProductOutput{}, fmt.Errorf("resume Bitrefill invoice %s: %w; nothing was paid again", prior.InvoiceID, err)
	}
	p.session = s
	p.entry = prior
	p.out.Warning = resumedWarning
	return p.finish(ctx, common.Hash{}, time.Now())
}

// persist saves p.entry. If the stored entry moved on meanwhile (a concurrent get_bitrefill_order
// reported it), p.entry takes the stored state instead.
func (p *extPurchase) persist() {
	p.entry.UpdatedAt = time.Now().UTC()
	if _, err := updateOutboxEntry(p.env.dir, &p.entry); err != nil {
		p.addWarning("could not update the outbox entry: " + shortErr(err))
	}
}

func (p *extPurchase) addWarning(w string) {
	if p.out.Warning != "" {
		w = p.out.Warning + "; " + w
	}
	p.out.Warning = w
}

// finish is steps 10-13 from a paid (or resumed) entry: find the tx, sign the report, wait for
// delivery while reporting, then build the output. Nothing here fails the purchase except a
// payment lookup that errors, because the money may have moved.
func (p *extPurchase) finish(ctx context.Context, hint common.Hash, acceptedAt time.Time) (*sdkmcp.CallToolResult, payForProductOutput, error) {
	e := &p.entry
	if e.State == stateAwaitingTx {
		nonce, err := parseNonce(e.Nonce)
		if err != nil {
			return nil, payForProductOutput{}, mayHaveMoved(e.InvoiceID, err.Error())
		}
		h, found, lookupErr, err := awaitPaymentTx(ctx, p.env.chain, baseUSDC, common.HexToAddress(e.Payer), nonce, e.FromBlock, hint, txLookupBudget)
		if err != nil {
			return nil, payForProductOutput{}, mayHaveMoved(e.InvoiceID, "payment lookup: "+shortErr(err))
		}
		if !found && lookupErr != "" {
			e.LastError = "payment lookup: " + lookupErr
			p.persist()
		}
		if found {
			e.TxHash = h.Hex()
			if err := signEntry(ctx, p.key, e); err != nil {
				e.LastError = "sign purchase report: " + shortErr(err)
			} else {
				e.State = stateReady
				e.LastError = ""
			}
			p.persist()
		}
	}
	p.deliver(ctx, acceptedAt)
	p.fillOutput()
	return nil, p.out, nil
}

// deliver polls the order until it settles or the wait runs out, reporting a ready entry first
// and then at most every reportRetryInterval.
func (p *extPurchase) deliver(ctx context.Context, acceptedAt time.Time) {
	deadline := acceptedAt.Add(p.wait)
	var lastReport time.Time
	for {
		if p.entry.State == stateReady && (lastReport.IsZero() || time.Since(lastReport) >= reportRetryInterval) {
			p.report(ctx, lastReport.IsZero())
			lastReport = time.Now()
		}
		var st bitrefillStatus
		var body []byte
		if err := p.withSession(ctx, func(token string) error {
			var serr error
			st, body, serr = p.br.status(ctx, token, p.entry.InvoiceID)
			return serr
		}); err == nil {
			p.status, p.statusBody = st, body
			if st.orderStatus() != "pending" {
				return
			}
		}
		left := time.Until(deadline)
		if left <= 0 {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(deliveryPollInterval, left)):
		}
	}
}

// report sends the purchase report. On the first send, a 503 (payment not yet confirmed enough
// for the facilitator) is retried once after its Retry-After.
func (p *extPurchase) report(ctx context.Context, first bool) {
	r := sendReport(ctx, p.env.http, p.env.facilitator, p.entry)
	applyReport(&p.entry, r, time.Now().UTC())
	p.persist()
	if !first || !r.Unconfirmed {
		return
	}
	if p.entry.State != stateReady || reportRetrySleep(ctx, r.RetryAfter) != nil {
		return
	}
	applyReport(&p.entry, sendReport(ctx, p.env.http, p.env.facilitator, p.entry), time.Now().UTC())
	p.persist()
}

var reportRetrySleep = func(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (p *extPurchase) fillOutput() {
	e, o := p.entry, &p.out
	o.SettlementMode = "external"
	o.InvoiceID = e.InvoiceID
	o.AmountUSDC = e.AmountUSDC
	o.TxHash = e.TxHash
	// An empty State means get_bitrefill_order found no outbox entry: nothing is known about the payment.
	notPaid := e.State == stateFailed && e.LastError == expiredUnusedReason
	if e.State != "" {
		o.PaymentStatus = "settled"
		if e.TxHash == "" {
			o.PaymentStatus = "unconfirmed"
		}
		if notPaid {
			o.PaymentStatus = "not_paid"
		}
	}
	order := "pending"
	if p.statusBody != nil {
		order = p.status.orderStatus()
	}
	o.OrderStatus = order
	if order != "pending" {
		if ri := p.status.RedemptionInfo; len(ri) > 0 && string(ri) != "null" {
			o.Response, o.ResponseTruncated = truncateUTF8(string(ri), maxResponseBytes)
			o.ResponseBytes = len(ri)
		}
		o.ContentType = "application/json"
		name := e.TxHash
		if name == "" {
			name = e.InvoiceID
		}
		path, err := saveResponse(os.UserHomeDir, strconv.FormatInt(p.chainID, 10), name, "application/json", p.statusBody)
		o.ResponseFile = path
		if err != nil {
			o.ResponseFileError = err.Error()
		}
	}

	switch e.State {
	case stateDone:
		o.ReportStatus, o.PurchaseID, o.PriceFlagged = "recorded", e.PurchaseID, e.PriceFlagged
	case stateFailed:
		if !notPaid {
			o.ReportStatus, o.ReportError = "rejected", e.LastError
		}
	case stateReady:
		o.ReportStatus, o.ReportError = "queued", joinReason(e.LastError, reportRetryNote)
	case stateAwaitingTx:
		o.ReportStatus, o.ReportError = "queued", joinReason(e.LastError,
			"the payment tx is not found yet; the report is sent once get_bitrefill_order or the next pay_for_product finds it")
	}

	o.NextSteps = externalNextSteps(order, e.InvoiceID)
	if (order == "failed" || order == "partial") && safeErrorCode.MatchString(p.status.ErrorCode) {
		o.NextSteps += " Bitrefill error_code: " + p.status.ErrorCode + "."
	}
	if o.PaymentStatus == "unconfirmed" {
		o.NextSteps = "The payment tx was not found on-chain yet. Call get_bitrefill_order with invoice_id " + e.InvoiceID +
			" and the same agent_id to finish the lookup and send the purchase report. " + o.NextSteps
	}
	if notPaid {
		o.NextSteps = "Nothing was paid for Bitrefill invoice " + e.InvoiceID + ": the payment authorization expired unused, " +
			"so Bitrefill will not deliver this order. To buy the product, call pay_for_product again with a new idempotency_key."
	}
}

func joinReason(reason, note string) string {
	if reason == "" {
		return note
	}
	return reason + "; " + note
}
