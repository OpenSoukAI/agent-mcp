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
	PaymentStatus     string `json:"payment_status,omitempty"` // settled | unconfirmed
	ReportStatus      string `json:"report_status,omitempty"`  // recorded | queued | rejected
	PurchaseID        string `json:"purchase_id,omitempty"`
	PriceFlagged      *bool  `json:"price_flagged,omitempty"`
	ReportError       string `json:"report_error,omitempty"`
	NextSteps         string `json:"next_steps,omitempty"`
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
		return fail(err)
	}
	defer client.Close()
	dir, err := outboxDir(os.UserHomeDir)
	if err != nil {
		return fail(err)
	}
	p := &extPurchase{key: key, chainID: chainID, br: br, env: newFlushEnv(dir, chainID, client, facilitator)}
	var before outboxState
	if prior, ok, _ := readOutboxEntry(dir, chainID, in.InvoiceID); ok {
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
		// The flush moves an entry one step; a payment it just found gets its report sent now.
		if before == stateAwaitingTx && entry.State == stateReady {
			advanceEntry(ctx, p.env, &entry)
		}
		p.entry = entry
	} else {
		p.entry = outboxEntry{InvoiceID: in.InvoiceID}
	}

	if p.session, err = br.session(ctx, key); err != nil {
		return fail(err)
	}
	st, body, err := br.status(ctx, p.session, in.InvoiceID)
	if err != nil {
		return fail(err)
	}
	p.status, p.statusBody = st, body
	p.fillOutput()
	o := p.out
	return nil, getBitrefillOrderOutput{
		InvoiceID: o.InvoiceID, OrderStatus: o.OrderStatus, Response: o.Response,
		ResponseTruncated: o.ResponseTruncated, ResponseBytes: o.ResponseBytes,
		ResponseFile: o.ResponseFile, ResponseFileError: o.ResponseFileError,
		TxHash: o.TxHash, PaymentStatus: o.PaymentStatus, ReportStatus: o.ReportStatus,
		PurchaseID: o.PurchaseID, PriceFlagged: o.PriceFlagged, ReportError: o.ReportError,
		NextSteps: o.NextSteps,
	}, nil
}
