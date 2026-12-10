package main

import (
	"context"
	"encoding/json"
	"math/big"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
)

// testdata/merchant_reply_vectors.json is copied from the backend's internal/signing. If this
// signer's digest drifts from it, the backend rejects every reply.
func TestMerchantReply_BackendVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/merchant_reply_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		TypeString, DomainName, DomainVersion, SignerKey string
		Vectors                                          []struct {
			Name, MerchantID, InternalReviewID, Text, Nonce string
			ChainID                                         int64
			Expiry                                          uint64
			Digest, Signature, Signer                       string
		}
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if f.TypeString != replyTypeString || f.DomainName != replyDomainName || f.DomainVersion != replyDomainVersion {
		t.Fatalf("type or domain drifted from the backend: %q %q %q", f.TypeString, f.DomainName, f.DomainVersion)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	key, _ := crypto.HexToECDSA(strings.TrimPrefix(f.SignerKey, "0x"))
	for _, v := range f.Vectors {
		m := replyMessage{Text: v.Text, Expiry: v.Expiry}
		m.MerchantID, _ = new(big.Int).SetString(v.MerchantID, 10)
		m.InternalReviewID, _ = new(big.Int).SetString(v.InternalReviewID, 10)
		copy(m.Nonce[:], hexutil.MustDecode(v.Nonce))
		d, err := replyDigest(m, v.ChainID)
		if err != nil || hexutil.Encode(d) != v.Digest {
			t.Errorf("%s: digest %x (%v), backend %s", v.Name, d, err, v.Digest)
			continue
		}
		sig, err := signReply(context.Background(), newLocalSigner(key), m, v.ChainID)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if hexutil.Encode(sig) != v.Signature {
			t.Errorf("%s: signature %x, backend %s", v.Name, sig, v.Signature)
		}
	}
}

func TestReplyToReview_SignsWhatItSends(t *testing.T) {
	var got capturedRequest
	srv := fakeBackend(t, http.StatusCreated, `{"merchant_id":4,"internal_review_id":77,"signer":"0xabc",
		"merchant_reply":{"text":"Fixed in v2.","posted_at":"2026-12-10T12:00:00Z","edited_at":null},
		"editable_until":"2026-12-17T12:00:00Z"}`, &got)
	useFakeBackend(t, srv, "4")
	t.Setenv("CHAIN_ID", "84532")

	_, out, err := handleReplyToReview(t.Context(), nil, replyToReviewInput{MerchantID: "4", InternalReviewID: "77", Text: "Fixed in v2."})
	if err != nil {
		t.Fatal(err)
	}
	if out.Status != "posted" || out.EditableUntil != "2026-12-17T12:00:00Z" || out.MerchantReply.Text != "Fixed in v2." {
		t.Errorf("out: %+v", out)
	}
	if got.method != http.MethodPost || got.path != "/v1/merchant/review-reply" {
		t.Errorf("%s %s", got.method, got.path)
	}
	assertSignedFor(t, got, merchantKeyAddr(t, "4"))

	var body struct {
		MerchantID       *int64 `json:"merchant_id"`
		InternalReviewID *int64 `json:"internal_review_id"`
		Text             string `json:"text"`
		Nonce            string `json:"nonce"`
		Expiry           uint64 `json:"expiry"`
		Signature        string `json:"signature"`
	}
	if err := json.Unmarshal(got.body, &body); err != nil {
		t.Fatal(err)
	}
	if body.MerchantID == nil || *body.MerchantID != 4 || body.InternalReviewID == nil || *body.InternalReviewID != 77 || body.Text != "Fixed in v2." {
		t.Fatalf("body: %s", got.body)
	}
	if d := time.Until(time.Unix(int64(body.Expiry), 0)); d <= 0 || d > time.Hour { //nolint:gosec // test
		t.Errorf("expiry %d outside the backend's (now, now+1h]", body.Expiry)
	}
	m := replyMessage{MerchantID: big.NewInt(4), InternalReviewID: big.NewInt(77), Text: body.Text, Expiry: body.Expiry}
	copy(m.Nonce[:], hexutil.MustDecode(body.Nonce))
	digest, _ := replyDigest(m, 84532)
	sig := hexutil.MustDecode(body.Signature)
	sig[64] -= 27
	pub, err := crypto.SigToPub(digest, sig)
	if err != nil {
		t.Fatal(err)
	}
	if crypto.PubkeyToAddress(*pub).Hex() != merchantKeyAddr(t, "4") {
		t.Errorf("signature recovers to %s, not the merchant key", crypto.PubkeyToAddress(*pub).Hex())
	}
}

// Each call needs a fresh nonce: the backend burns one per accepted write.
func TestReplyToReview_FreshNonceEachCall(t *testing.T) {
	var got capturedRequest
	srv := fakeBackend(t, http.StatusOK, `{"merchant_reply":{"text":"x","posted_at":"2026-12-10T12:00:00Z","edited_at":"2026-12-11T12:00:00Z"}}`, &got)
	useFakeBackend(t, srv, "4")
	seen := map[string]bool{}
	for range 2 {
		_, out, err := handleReplyToReview(t.Context(), nil, replyToReviewInput{MerchantID: "4", InternalReviewID: "77", Text: "x"})
		if err != nil {
			t.Fatal(err)
		}
		if out.Status != "edited" {
			t.Errorf("status %q with edited_at set", out.Status)
		}
		var b struct{ Nonce string }
		_ = json.Unmarshal(got.body, &b)
		if seen[b.Nonce] {
			t.Fatalf("nonce %s reused", b.Nonce)
		}
		seen[b.Nonce] = true
	}
}

func TestReplyToReview_RefusesBeforeSending(t *testing.T) {
	var got capturedRequest
	srv := fakeBackend(t, http.StatusCreated, `{}`, &got)
	useFakeBackend(t, srv, "4")
	for name, in := range map[string]replyToReviewInput{
		"empty text":        {MerchantID: "4", InternalReviewID: "77", Text: "  "},
		"bad review id":     {MerchantID: "4", InternalReviewID: "0x4d", Text: "x"},
		"negative review":   {MerchantID: "4", InternalReviewID: "-1", Text: "x"},
		"bad merchant id":   {MerchantID: "four", InternalReviewID: "77", Text: "x"},
		"review over int64": {MerchantID: "4", InternalReviewID: "9223372036854775808", Text: "x"},
	} {
		if _, _, err := handleReplyToReview(t.Context(), nil, in); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if got.method != "" {
		t.Errorf("a refused call reached the backend: %s %s", got.method, got.path)
	}
}

func TestReplyToReview_ConflictCarriesAdvice(t *testing.T) {
	var got capturedRequest
	srv := fakeBackend(t, http.StatusConflict, `{"error":"the reply is locked: replies can be edited for 7 days","code":"reply_locked"}`, &got)
	useFakeBackend(t, srv, "4")
	_, _, err := handleReplyToReview(t.Context(), nil, replyToReviewInput{MerchantID: "4", InternalReviewID: "77", Text: "x"})
	if err == nil || restStatus(err) != http.StatusConflict || !strings.Contains(err.Error(), "locked") || !strings.Contains(err.Error(), "7 days") {
		t.Fatalf("err = %v", err)
	}
}

func TestReplyToReview_ForbiddenLeadsWithTheBackendsReason(t *testing.T) {
	var got capturedRequest
	srv := fakeBackend(t, http.StatusForbidden, `{"error":"signer 0xabc does not own merchant 4 or hold a role that allows replies","code":"not_merchant"}`, &got)
	useFakeBackend(t, srv, "4")
	_, _, err := handleReplyToReview(t.Context(), nil, replyToReviewInput{MerchantID: "4", InternalReviewID: "77", Text: "x"})
	if err == nil || restStatus(err) != http.StatusForbidden {
		t.Fatalf("err = %v", err)
	}
	msg := err.Error()
	_, advice, _ := strings.Cut(msg, " — ")
	if !strings.Contains(msg, "does not own merchant 4") || !strings.HasPrefix(advice, "the message above says which check failed") {
		t.Fatalf("a 403 for another reason must lead with the backend's reason, not the unclaimed case: %v", err)
	}
}
