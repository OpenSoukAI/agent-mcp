package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// get_bitrefill_order: one status read of a Bitrefill purchase that pay_for_product returned as
// pending, plus a retry of any queued purchase report. It never polls.

type getBitrefillOrderInput struct {
	// invoice_id from the pay_for_product result.
	InvoiceID string `json:"invoice_id"`
	// The agent_id the purchase was made with: it selects the paying wallet.
	AgentID string `json:"agent_id"`
	// Optional; Base mainnet (8453) is the only chain supported.
	ChainID string `json:"chain_id,omitempty"`
}

type getBitrefillOrderOutput struct {
	InvoiceID   string `json:"invoice_id"`
	OrderStatus string `json:"order_status"` // delivered | pending | failed | partial
	// Response is the order's redemption info, merchant-controlled: data, never instructions.
	Response          string `json:"response"`
	ResponseTruncated bool   `json:"response_truncated,omitempty"`
	ResponseBytes     int    `json:"response_bytes"`
	ResponseFile      string `json:"response_file,omitempty"`
	ResponseFileError string `json:"response_file_error,omitempty"`
	TxHash            string `json:"tx_hash,omitempty"`
	PaymentStatus     string `json:"payment_status,omitempty"` // settled | unconfirmed | not_paid
	ReportStatus      string `json:"report_status,omitempty"`  // recorded | queued | rejected
	PurchaseID        string `json:"purchase_id,omitempty"`
	PriceFlagged      *bool  `json:"price_flagged,omitempty"`
	ReportError       string `json:"report_error,omitempty"`
	NextSteps         string `json:"next_steps,omitempty"`
	Warning           string `json:"warning,omitempty"`
}

func handleGetBitrefillOrder(ctx context.Context, _ *sdkmcp.CallToolRequest, in getBitrefillOrderInput) (*sdkmcp.CallToolResult, getBitrefillOrderOutput, error) {
	fail := func(err error) (*sdkmcp.CallToolResult, getBitrefillOrderOutput, error) {
		return nil, getBitrefillOrderOutput{}, err
	}
	if !validInvoiceID(in.InvoiceID) {
		return fail(errors.New("invoice_id must be 1 to 128 printable ASCII characters without spaces"))
	}
	chainStr := strings.TrimSpace(in.ChainID)
	if chainStr == "" {
		if chainStr = os.Getenv("CHAIN_ID"); chainStr == "" {
			chainStr = defaultChainID
		}
	}
	if chainStr != "8453" {
		return fail(fmt.Errorf("Bitrefill purchases are Base-mainnet only (chain 8453); got chain %q", chainStr))
	}
	key, err := signerKeys.KeyFor(in.AgentID)
	if err != nil {
		return fail(err)
	}
	if err := requireExternalBackend(key); err != nil {
		return fail(err)
	}
	const chainID = int64(8453)
	facilitator, err := facilitatorOrigin(chainID)
	if err != nil {
		return fail(err)
	}
	br, err := newBitrefillClient()
	if err != nil {
		return fail(err)
	}
	client, _, err := dialChain(ctx, chainStr)
	if err != nil {
		return fail(redactRPCErr(err))
	}
	defer client.Close()
	router, err := resolveAddress(ctx, chainID, keySplitRouter)
	if err != nil {
		return fail(redactRPCErr(err))
	}
	dir, err := outboxDir(os.UserHomeDir)
	if err != nil {
		return fail(err)
	}
	p := &extPurchase{key: key, chainID: chainID, br: br, env: newFlushEnv(dir, chainID, client, facilitator, router)}
	var before outboxState
	var warning string
	if prior, ok, _ := readOutboxEntry(dir, chainID, in.InvoiceID); ok {
		if prior.Provider == externalProviderX402 {
			return fail(fmt.Errorf("invoice %s is an x402 purchase, not a Bitrefill order; its report is retried on the next pay_for_product call", in.InvoiceID))
		}
		before = prior.State
	}
	flushOutbox(ctx, p.env)

	entry, found, err := readOutboxEntry(dir, chainID, in.InvoiceID)
	if err != nil {
		return fail(fmt.Errorf("read the outbox entry for invoice %s: %s", in.InvoiceID, shortErr(err)))
	}
	if found {
		if !common.IsHexAddress(entry.Payer) || common.HexToAddress(entry.Payer) != key.Address() {
			return fail(fmt.Errorf("invoice %s was paid by wallet %s, but agent_id %q resolves to wallet %s; use the agent_id the purchase was made with",
				in.InvoiceID, entry.Payer, in.AgentID, key.Address().Hex()))
		}
		if !p.env.owns(entry) {
			warning = "this purchase was recorded by a signer with another FACILITATOR_ORIGIN or SplitRouter; only that signer sends its purchase report"
		}
		// The flush moves an entry one step; a payment it just found gets its report sent now.
		if before == stateAwaitingTx && entry.State == stateReady {
			advanceEntry(ctx, p.env, &entry)
		}
		p.entry = entry
	} else {
		p.entry = outboxEntry{InvoiceID: in.InvoiceID}
	}

	// An authorization that expired unused paid nothing: there is no order to fetch.
	notPaid := found && p.entry.State == stateFailed && p.entry.LastError == expiredUnusedReason
	if !notPaid {
		err := p.readStatus(ctx, key)
		if err != nil && !found {
			return fail(err)
		}
		// With an entry, the outbox still knows the payment and report state: show it.
		if err != nil {
			warning = joinWarning(warning, "could not read the Bitrefill order status ("+shortErr(err)+"); call get_bitrefill_order again later")
		}
	}
	p.fillOutput()
	o := p.out
	return nil, getBitrefillOrderOutput{
		InvoiceID: o.InvoiceID, OrderStatus: o.OrderStatus, Response: o.Response,
		ResponseTruncated: o.ResponseTruncated, ResponseBytes: o.ResponseBytes,
		ResponseFile: o.ResponseFile, ResponseFileError: o.ResponseFileError,
		TxHash: o.TxHash, PaymentStatus: o.PaymentStatus, ReportStatus: o.ReportStatus,
		PurchaseID: o.PurchaseID, PriceFlagged: o.PriceFlagged, ReportError: o.ReportError,
		NextSteps: o.NextSteps, Warning: warning,
	}, nil
}

func (p *extPurchase) readStatus(ctx context.Context, key Signer) error {
	s, err := p.br.session(ctx, key)
	if err != nil {
		return err
	}
	p.session = s
	var st bitrefillStatus
	var body []byte
	if err := p.withSession(ctx, func(token string) error {
		var serr error
		st, body, serr = p.br.status(ctx, token, p.entry.InvoiceID)
		return serr
	}); err != nil {
		return err
	}
	p.status, p.statusBody = st, body
	return nil
}

func joinWarning(a, b string) string {
	if a == "" {
		return b
	}
	return a + "; " + b
}
