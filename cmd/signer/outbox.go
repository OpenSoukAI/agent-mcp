package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
)

// The outbox persists an external purchase before payment so its report to the facilitator can
// be retried. Entries hold a buyer signature and the raw attribution token: never log them.

const outboxRetention = 30 * 24 * time.Hour

type outboxState string

const (
	stateAwaitingTx outboxState = "awaiting_tx"
	stateReady      outboxState = "ready"
	stateDone       outboxState = "done"
	stateFailed     outboxState = "failed"
)

type outboxEntry struct {
	ChainID          int64       `json:"chainId"`
	InvoiceID        string      `json:"invoiceId"`
	Payer            string      `json:"payer"`
	Nonce            string      `json:"nonce"`
	IdempotencyKey   string      `json:"idempotencyKey"`
	AttributionToken string      `json:"attributionToken"`
	TxHash           string      `json:"txHash"`
	BuyerSignature   string      `json:"buyerSignature"`
	AmountUSDC       string      `json:"amountUsdc"`
	PayTo            string      `json:"payTo"`
	LastError        string      `json:"lastError"`
	PurchaseID       string      `json:"purchaseId"`
	ReportStatus     string      `json:"reportStatus"`
	BuyerAgentID     int64       `json:"buyerAgentId"`
	ValidBefore      int64       `json:"validBefore"`
	FromBlock        uint64      `json:"fromBlock"`
	CreatedAt        time.Time   `json:"createdAt"`
	UpdatedAt        time.Time   `json:"updatedAt"`
	Attempts         int         `json:"attempts"`
	State            outboxState `json:"state"`
	PriceFlagged     *bool       `json:"priceFlagged,omitempty"`
	// Provider is "" for entries written before x402 purchases existed: those are Bitrefill.
	Provider     string `json:"provider,omitempty"`
	ResponseFile string `json:"responseFile,omitempty"`
	// Token is the ERC-3009 token the authorization was signed over; "" means Base USDC.
	Token string `json:"token,omitempty"`
	// Facilitator and Router name the deployment that recorded the entry; only it may advance it.
	Facilitator string `json:"facilitator"`
	Router      string `json:"router"`
	// Rev counts writes; updateOutboxEntry refuses a copy whose Rev is stale.
	Rev int64 `json:"rev"`
}

// outboxMu serialises outbox writes in this process, so a get_bitrefill_order flush and a
// pay_for_product that is still waiting cannot interleave on one entry.
var outboxMu sync.Mutex

// outboxDir is the sibling of the response directory, so SIGNER_RESPONSE_DIR moves both.
func outboxDir(home func() (string, error)) (string, error) {
	rd, err := responseDir(home)
	if err != nil {
		return "", err
	}
	return filepath.Join(filepath.Dir(rd), "outbox"), nil
}

// outboxFileName hashes the invoice id so no merchant-controlled text reaches the file system.
func outboxFileName(chainID int64, invoiceID string) string {
	return fmt.Sprintf("%d-%x.json", chainID, crypto.Keccak256([]byte(invoiceID)))
}

func writeOutboxEntry(dir string, e outboxEntry) error {
	outboxMu.Lock()
	defer outboxMu.Unlock()
	return writeOutboxEntryLocked(dir, e)
}

func writeOutboxEntryLocked(dir string, e outboxEntry) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return err
	}
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	name := outboxFileName(e.ChainID, e.InvoiceID)
	f, err := os.CreateTemp(dir, name+".*.tmp")
	if err != nil {
		return err
	}
	tmp := f.Name()
	fail := func(err error) error {
		f.Close()
		os.Remove(tmp)
		return err
	}
	if err := f.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := f.Write(data); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, filepath.Join(dir, name)); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

// updateOutboxEntry writes e only if the stored entry still has e's Rev. Otherwise it loads the
// stored entry into e and returns false, so a stale copy never overwrites a newer state.
func updateOutboxEntry(dir string, e *outboxEntry) (bool, error) {
	outboxMu.Lock()
	defer outboxMu.Unlock()
	cur, found, err := readOutboxEntry(dir, e.ChainID, e.InvoiceID)
	if err != nil {
		return false, err
	}
	if found && cur.Rev != e.Rev {
		*e = cur
		return false, nil
	}
	next := *e
	next.Rev++
	if err := writeOutboxEntryLocked(dir, next); err != nil {
		return false, err
	}
	*e = next
	return true, nil
}

func removeOutboxEntry(dir string, chainID int64, invoiceID string) error {
	outboxMu.Lock()
	defer outboxMu.Unlock()
	err := os.Remove(filepath.Join(dir, outboxFileName(chainID, invoiceID)))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}

func readOutboxFile(path string) (outboxEntry, error) {
	var e outboxEntry
	data, err := os.ReadFile(path)
	if err != nil {
		return e, err
	}
	if err := json.Unmarshal(data, &e); err != nil {
		return e, fmt.Errorf("corrupt outbox entry %s: %v", filepath.Base(path), err)
	}
	return e, nil
}

func readOutboxEntry(dir string, chainID int64, invoiceID string) (outboxEntry, bool, error) {
	e, err := readOutboxFile(filepath.Join(dir, outboxFileName(chainID, invoiceID)))
	if errors.Is(err, fs.ErrNotExist) {
		return outboxEntry{}, false, nil
	}
	if err != nil {
		return outboxEntry{}, false, err
	}
	return e, true, nil
}

func listOutbox(dir string) ([]outboxEntry, []error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, []error{err}
	}
	var out []outboxEntry
	var errs []error
	for _, d := range ents {
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".json") {
			continue
		}
		e, err := readOutboxFile(filepath.Join(dir, d.Name()))
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, e)
	}
	return out, errs
}

func findByIdempotencyKey(dir string, chainID int64, payer common.Address, key string) (outboxEntry, bool, error) {
	if key == "" {
		return outboxEntry{}, false, nil
	}
	es, errs := listOutbox(dir)
	for _, e := range es {
		if e.ChainID == chainID && e.IdempotencyKey == key && common.IsHexAddress(e.Payer) && common.HexToAddress(e.Payer) == payer {
			return e, true, nil
		}
	}
	// An unreadable entry may be the one holding this key: fail closed rather than let a retry pay twice.
	if len(errs) > 0 {
		return outboxEntry{}, false, fmt.Errorf("outbox unreadable, cannot rule out a prior purchase: %w", errors.Join(errs...))
	}
	return outboxEntry{}, false, nil
}

type reportOutcome struct {
	Outcome      string // recorded | queued | rejected
	Status       string
	PurchaseID   string
	Error        string
	PriceFlagged *bool
	// Unconfirmed is a 503: the facilitator has not seen enough confirmations yet.
	Unconfirmed bool
	RetryAfter  time.Duration
}

const (
	defaultReportRetryAfter = 15 * time.Second
	maxReportRetryAfter     = 20 * time.Second
)

// reportRetryAfter reads a Retry-After in seconds, capped at maxReportRetryAfter.
func reportRetryAfter(h string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(h))
	if err != nil || n < 0 {
		return defaultReportRetryAfter
	}
	return min(time.Duration(n)*time.Second, maxReportRetryAfter)
}

func sendReport(ctx context.Context, client *http.Client, facilitator string, e outboxEntry) reportOutcome {
	body, err := json.Marshal(map[string]any{
		"invoiceId":        e.InvoiceID,
		"txHash":           e.TxHash,
		"attributionToken": e.AttributionToken,
		"buyerAgentId":     e.BuyerAgentID,
		"buyerSignature":   e.BuyerSignature,
	})
	if err != nil {
		return reportOutcome{Outcome: "queued", Error: "could not encode report"}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(facilitator, "/")+"/external/purchase", bytes.NewReader(body))
	if err != nil {
		return reportOutcome{Outcome: "queued", Error: "could not build report request"}
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		// err text carries the URL only, never the body, but keep the reason short anyway.
		return reportOutcome{Outcome: "queued", Error: "facilitator unreachable"}
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch {
	case resp.StatusCode == http.StatusOK:
		var ok struct {
			Status       string      `json:"status"`
			PurchaseID   json.Number `json:"purchaseId"`
			PriceFlagged *bool       `json:"priceFlagged"`
		}
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if err := dec.Decode(&ok); err != nil {
			return reportOutcome{Outcome: "queued", Error: "unreadable facilitator reply"}
		}
		return reportOutcome{Outcome: "recorded", Status: ok.Status, PurchaseID: ok.PurchaseID.String(), PriceFlagged: ok.PriceFlagged}
	case resp.StatusCode == http.StatusBadRequest || resp.StatusCode == http.StatusConflict:
		var er struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(raw, &er)
		msg := er.Error
		if msg == "" {
			msg = fmt.Sprintf("facilitator rejected the report (http %d)", resp.StatusCode)
		}
		if len(msg) > 300 {
			msg = msg[:300]
		}
		return reportOutcome{Outcome: "rejected", Error: msg}
	case resp.StatusCode == http.StatusServiceUnavailable:
		return reportOutcome{Outcome: "queued", Error: "facilitator http 503", Unconfirmed: true, RetryAfter: reportRetryAfter(resp.Header.Get("Retry-After"))}
	default:
		return reportOutcome{Outcome: "queued", Error: fmt.Sprintf("facilitator http %d", resp.StatusCode)}
	}
}

func applyReport(e *outboxEntry, r reportOutcome, now time.Time) {
	e.UpdatedAt = now
	switch r.Outcome {
	case "recorded":
		e.State = stateDone
		e.ReportStatus = r.Status
		e.PurchaseID = r.PurchaseID
		e.PriceFlagged = r.PriceFlagged
		e.LastError = ""
	case "rejected":
		e.State = stateFailed
		e.LastError = r.Error
	default:
		e.State = stateReady
		e.Attempts++
		e.LastError = r.Error
	}
}

func expireOutbox(dir string, now time.Time) error {
	es, _ := listOutbox(dir)
	var errs []error
	for _, e := range es {
		switch {
		case e.State == stateReady && now.Sub(e.CreatedAt) > outboxRetention:
			e.State = stateFailed
			e.LastError = "gave up after 30 days"
			e.UpdatedAt = now
			if _, err := updateOutboxEntry(dir, &e); err != nil {
				errs = append(errs, err)
			}
		case e.State == stateDone && now.Sub(e.UpdatedAt) > outboxRetention:
			if err := removeOutboxEntry(dir, e.ChainID, e.InvoiceID); err != nil {
				errs = append(errs, err)
			}
		}
	}
	return errors.Join(errs...)
}
