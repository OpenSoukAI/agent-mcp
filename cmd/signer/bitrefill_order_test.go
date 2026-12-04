package main

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/crypto"
)

const pendingStatus = `{"status":"paid","delivery_status":"pending"}`

func (e *extEnv) getOrder(in getBitrefillOrderInput) (getBitrefillOrderOutput, error) {
	e.t.Helper()
	if in.AgentID == "" {
		in.AgentID = "7"
	}
	if in.InvoiceID == "" {
		in.InvoiceID = extInvoice
	}
	_, out, err := handleGetBitrefillOrder(context.Background(), nil, in)
	return out, err
}

func TestGetBitrefillOrder_Delivered(t *testing.T) {
	var delivered atomic.Bool
	e := externalPayEnv(t, extOpts{status: func(*extEnv) string {
		if delivered.Load() {
			return string(brFixture(t, "status-delivered.json"))
		}
		return pendingStatus
	}})
	t.Setenv("BITREFILL_DELIVERY_WAIT", "100ms")
	first, err := e.pay(payForProductInput{})
	if err != nil || first.OrderStatus != "pending" {
		t.Fatalf("pending pay: err=%v out=%+v", err, first)
	}
	delivered.Store(true)
	out, err := e.getOrder(getBitrefillOrderInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.OrderStatus != "delivered" || out.Response == "" || out.InvoiceID != extInvoice {
		t.Fatalf("out %+v", out)
	}
	if out.ResponseFile == "" {
		t.Fatalf("no response file: %+v", out)
	}
	if _, err := os.Stat(out.ResponseFile); err != nil {
		t.Fatal(err)
	}
	if out.ReportStatus != "recorded" || out.PurchaseID != "17" || out.TxHash != extTxHash.Hex() || out.PaymentStatus != "settled" {
		t.Fatalf("report fields: %+v", out)
	}
	raw, _ := json.Marshal(out)
	for _, s := range []string{extSession, e.rawTok} {
		if strings.Contains(string(raw), s) {
			t.Fatalf("secret in output")
		}
	}
}

func TestGetBitrefillOrder_Status401SignsInAgain(t *testing.T) {
	var delivered atomic.Bool
	e := externalPayEnv(t, extOpts{status: func(*extEnv) string {
		if delivered.Load() {
			return string(brFixture(t, "status-delivered.json"))
		}
		return pendingStatus
	}})
	t.Setenv("BITREFILL_DELIVERY_WAIT", "100ms")
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	delivered.Store(true)
	e.mu.Lock()
	e.status401Left, e.signIns = 1, 0
	e.mu.Unlock()
	out, err := e.getOrder(getBitrefillOrderInput{})
	if err != nil || out.OrderStatus != "delivered" || out.Warning != "" {
		t.Fatalf("err %v out %+v", err, out)
	}
	if e.signIns != 1 {
		t.Fatalf("sign-ins %d", e.signIns)
	}
}

func TestGetBitrefillOrder_PendingNoPolling(t *testing.T) {
	e := externalPayEnv(t, extOpts{status: func(*extEnv) string { return pendingStatus }})
	t.Setenv("BITREFILL_DELIVERY_WAIT", "100ms")
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	before := e.statusCalls
	e.mu.Unlock()
	out, err := e.getOrder(getBitrefillOrderInput{})
	if err != nil {
		t.Fatal(err)
	}
	e.mu.Lock()
	n := e.statusCalls - before
	e.mu.Unlock()
	if n != 1 {
		t.Fatalf("want exactly one status request, got %d", n)
	}
	if out.OrderStatus != "pending" || out.Response != "" || out.ResponseFile != "" || !strings.Contains(out.NextSteps, "get_bitrefill_order") {
		t.Fatalf("out %+v", out)
	}
}

func TestGetBitrefillOrder_ResumesAwaitingTxEntry(t *testing.T) {
	e := externalPayEnv(t, extOpts{noLog: true, status: func(*extEnv) string { return pendingStatus }})
	t.Setenv("BITREFILL_DELIVERY_WAIT", "100ms")
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	if en := e.onlyEntry(); en.State != stateAwaitingTx || en.TxHash != "" {
		t.Fatalf("seed entry: %+v", en)
	}
	e.mu.Lock()
	e.opts.noLog = false
	e.mu.Unlock()
	out, err := e.getOrder(getBitrefillOrderInput{})
	if err != nil {
		t.Fatal(err)
	}
	en := e.onlyEntry()
	if en.State != stateDone || en.TxHash != extTxHash.Hex() {
		t.Fatalf("entry %+v", en)
	}
	if out.ReportStatus != "recorded" || out.TxHash != extTxHash.Hex() || out.PaymentStatus != "settled" {
		t.Fatalf("out %+v", out)
	}
}

func TestGetBitrefillOrder_RefusesOtherWallet(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	other := newLocalSigner(k)
	signerKeys = &keystore{fallback: other}
	before, _, _, _ := e.counts()
	_, err = e.getOrder(getBitrefillOrderInput{})
	if err == nil || !strings.Contains(err.Error(), e.signer.Address().Hex()) {
		t.Fatalf("want error naming the paying wallet %s, got %v", e.signer.Address().Hex(), err)
	}
	if after, _, _, _ := e.counts(); after != before {
		t.Fatalf("Bitrefill was called before the refusal: %d -> %d", before, after)
	}
}

func TestGetBitrefillOrder_RefusesTestnetAndBadInvoice(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	_, err := e.getOrder(getBitrefillOrderInput{ChainID: "84532"})
	if err == nil || !strings.Contains(err.Error(), "Base-mainnet only") {
		t.Fatalf("testnet: %v", err)
	}
	_, err = e.getOrder(getBitrefillOrderInput{InvoiceID: "a b"})
	if err == nil || !strings.Contains(err.Error(), "invoice_id") {
		t.Fatalf("bad invoice: %v", err)
	}
	if n, _, _, _ := e.counts(); n != 0 {
		t.Fatalf("network used: %d", n)
	}
}

func TestGetBitrefillOrder_NoEntryStillFetches(t *testing.T) {
	e := externalPayEnv(t, extOpts{})
	out, err := e.getOrder(getBitrefillOrderInput{})
	if err != nil {
		t.Fatal(err)
	}
	if out.OrderStatus != "delivered" || out.Response == "" {
		t.Fatalf("out %+v", out)
	}
	if out.ReportStatus != "" || out.PurchaseID != "" || out.TxHash != "" || out.PaymentStatus != "" || out.PriceFlagged != nil {
		t.Fatalf("report fields must be empty: %+v", out)
	}
}

func TestGetBitrefillOrder_403(t *testing.T) {
	e := externalPayEnv(t, extOpts{statusCode: http.StatusForbidden})
	_, err := e.getOrder(getBitrefillOrderInput{})
	if err == nil || !strings.Contains(err.Error(), "not the paying wallet") || !strings.Contains(err.Error(), "unpaid") {
		t.Fatalf("err %v", err)
	}
}

// A failed status read must not hide what the outbox knows about the payment.
func TestGetBitrefillOrder_StatusErrorStillShowsEntry(t *testing.T) {
	e := externalPayEnv(t, extOpts{status: func(*extEnv) string { return pendingStatus }})
	t.Setenv("BITREFILL_DELIVERY_WAIT", "100ms")
	if _, err := e.pay(payForProductInput{}); err != nil {
		t.Fatal(err)
	}
	e.setOpts(func(o *extOpts) { o.statusCode = http.StatusForbidden })
	out, err := e.getOrder(getBitrefillOrderInput{})
	if err != nil {
		t.Fatalf("want output from the outbox entry, got error %v", err)
	}
	if out.OrderStatus != "pending" || out.TxHash != extTxHash.Hex() || out.PaymentStatus != "settled" ||
		out.ReportStatus != "recorded" || !strings.Contains(out.Warning, "unpaid") {
		t.Fatalf("out %+v", out)
	}
}

func TestGetBitrefillOrder_ExpiredUnusedIsNotPaid(t *testing.T) {
	e := externalPayEnv(t, extOpts{statusCode: http.StatusForbidden})
	if err := writeOutboxEntry(e.outbox(), outboxEntry{
		ChainID: 8453, InvoiceID: extInvoice, Payer: e.signer.Address().Hex(),
		Nonce: "0x" + strings.Repeat("11", 32), State: stateFailed, LastError: expiredUnusedReason,
		Facilitator: e.srv.URL, Router: extRouter, CreatedAt: time.Now(), UpdatedAt: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	out, err := e.getOrder(getBitrefillOrderInput{})
	if err != nil {
		t.Fatalf("want a not_paid outcome, got error %v", err)
	}
	if out.PaymentStatus != "not_paid" || !strings.Contains(out.NextSteps, "Nothing was paid") ||
		out.ReportStatus != "" || out.TxHash != "" {
		t.Fatalf("out %+v", out)
	}
}
