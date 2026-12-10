package main

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/common/math"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// ── reply_to_review ─────────────────────────────────────────────────────────────
//
// A merchant's public reply to a review of its product. The backend stores the EIP-712
// MerchantReply signature with the text, so the reply is the merchant's own words: OpenSouk can
// hide it but not change it. The type is frozen; testdata/merchant_reply_vectors.json is copied
// from the backend's internal/signing and pins it.

const (
	replyTypeString    = "MerchantReply(uint256 merchantId,uint256 internalReviewId,string text,bytes32 nonce,uint64 expiry)"
	replyDomainName    = "OpenSouk Merchant Reply"
	replyDomainVersion = "1"
	// replyExpiry is how long the signature stays valid; the backend accepts at most one hour.
	replyExpiry = 10 * time.Minute
)

var replyTypehash = crypto.Keccak256Hash([]byte(replyTypeString))

type replyMessage struct {
	MerchantID       *big.Int
	InternalReviewID *big.Int
	Text             string
	Nonce            [32]byte
	Expiry           uint64
}

// replyDigest is the hand-rolled EIP-712 digest that signTyped checks the typed data against.
func replyDigest(m replyMessage, chainID int64) ([]byte, error) {
	b32, u256 := mustABIType("bytes32"), mustABIType("uint256")
	domain, err := abi.Arguments{{Type: b32}, {Type: b32}, {Type: b32}, {Type: u256}}.
		Pack(tosDomainTypehash, crypto.Keccak256Hash([]byte(replyDomainName)), crypto.Keccak256Hash([]byte(replyDomainVersion)), big.NewInt(chainID))
	if err != nil {
		return nil, err
	}
	packed, err := abi.Arguments{{Type: b32}, {Type: u256}, {Type: u256}, {Type: b32}, {Type: b32}, {Type: mustABIType("uint64")}}.
		Pack(replyTypehash, m.MerchantID, m.InternalReviewID, crypto.Keccak256Hash([]byte(m.Text)), m.Nonce, m.Expiry)
	if err != nil {
		return nil, err
	}
	d, s := crypto.Keccak256Hash(domain), crypto.Keccak256Hash(packed)
	return crypto.Keccak256([]byte{0x19, 0x01}, d[:], s[:]), nil
}

func replyTypedData(m replyMessage, chainID int64) apitypes.TypedData {
	return apitypes.TypedData{
		Types: apitypes.Types{
			"EIP712Domain": {{Name: "name", Type: "string"}, {Name: "version", Type: "string"}, {Name: "chainId", Type: "uint256"}},
			"MerchantReply": {
				{Name: "merchantId", Type: "uint256"}, {Name: "internalReviewId", Type: "uint256"}, {Name: "text", Type: "string"},
				{Name: "nonce", Type: "bytes32"}, {Name: "expiry", Type: "uint64"},
			},
		},
		PrimaryType: "MerchantReply",
		Domain:      apitypes.TypedDataDomain{Name: replyDomainName, Version: replyDomainVersion, ChainId: math.NewHexOrDecimal256(chainID)},
		Message: apitypes.TypedDataMessage{
			"merchantId": m.MerchantID.String(), "internalReviewId": m.InternalReviewID.String(), "text": m.Text,
			"nonce": hexutil.Encode(m.Nonce[:]), "expiry": strconv.FormatUint(m.Expiry, 10),
		},
	}
}

// signReply signs m through signTyped and returns v as 27/28.
func signReply(ctx context.Context, key Signer, m replyMessage, chainID int64) ([]byte, error) {
	want, err := replyDigest(m, chainID)
	if err != nil {
		return nil, err
	}
	sig, err := signTyped(ctx, key, replyTypedData(m, chainID), want)
	if err != nil {
		return nil, err
	}
	if len(sig) == 65 && sig[64] < 27 {
		sig[64] += 27
	}
	return sig, nil
}

type replyToReviewInput struct {
	MerchantID       string `json:"merchant_id"`        // decimal; the merchant's ERC-8004 id
	InternalReviewID string `json:"internal_review_id"` // decimal; the review's internal_id from query_registry or fetch_review
	Text             string `json:"text"`
}

type merchantReplyView struct {
	Text     string  `json:"text"`
	PostedAt string  `json:"posted_at"`
	EditedAt *string `json:"edited_at"`
}

type replyToReviewOutput struct {
	Status           string            `json:"status"` // "posted" or "edited"
	MerchantID       string            `json:"merchant_id"`
	InternalReviewID string            `json:"internal_review_id"`
	Signer           string            `json:"signer"`
	MerchantReply    merchantReplyView `json:"merchant_reply"`
	EditableUntil    string            `json:"editable_until"`
}

func handleReplyToReview(ctx context.Context, _ *sdkmcp.CallToolRequest, in replyToReviewInput) (*sdkmcp.CallToolResult, replyToReviewOutput, error) {
	const tool = "reply_to_review"
	merchantID, err := parseMerchantID(in.MerchantID)
	if err != nil {
		return nil, replyToReviewOutput{}, err
	}
	restMerchant, err := merchantIDForREST(merchantID)
	if err != nil {
		return nil, replyToReviewOutput{}, err
	}
	reviewID, ok := new(big.Int).SetString(strings.TrimSpace(in.InternalReviewID), 10)
	if !ok || reviewID.Sign() < 0 || !reviewID.IsInt64() {
		return nil, replyToReviewOutput{}, fmt.Errorf("internal_review_id must be a non-negative decimal integer: the review's internal_id")
	}
	if strings.TrimSpace(in.Text) == "" {
		return nil, replyToReviewOutput{}, fmt.Errorf("text is required")
	}
	chainID, err := configuredChainID()
	if err != nil {
		return nil, replyToReviewOutput{}, err
	}
	if err := requireAgentAuth(tool, merchantID); err != nil {
		return nil, replyToReviewOutput{}, err
	}
	key, err := signerKeys.KeyFor(merchantID.String())
	if err != nil {
		return nil, replyToReviewOutput{}, err
	}
	if _, ok := key.(*privySigner); ok {
		return nil, replyToReviewOutput{}, fmt.Errorf("%s: the Privy policy (v2) does not allow signing a MerchantReply; nothing was sent. Reply from the dashboard", tool)
	}

	msg := replyMessage{MerchantID: merchantID, InternalReviewID: reviewID, Text: in.Text,
		Expiry: uint64(time.Now().Add(replyExpiry).Unix())} //nolint:gosec // after 1970
	if _, err := rand.Read(msg.Nonce[:]); err != nil {
		return nil, replyToReviewOutput{}, fmt.Errorf("%s: nonce: %w", tool, err)
	}
	sig, err := signReply(ctx, key, msg, chainID)
	if err != nil {
		return nil, replyToReviewOutput{}, fmt.Errorf("%s: sign: %w", tool, err)
	}
	raw, err := json.Marshal(map[string]any{"merchant_id": restMerchant, "internal_review_id": reviewID.Int64(), "text": in.Text,
		"nonce": hexutil.Encode(msg.Nonce[:]), "expiry": msg.Expiry, "signature": hexutil.Encode(sig)})
	if err != nil {
		return nil, replyToReviewOutput{}, fmt.Errorf("encode request: %w", err)
	}
	var resp struct {
		Signer        string            `json:"signer"`
		MerchantReply merchantReplyView `json:"merchant_reply"`
		EditableUntil string            `json:"editable_until"`
	}
	path := "/v1/merchant/review-reply?chain_id=" + strconv.FormatInt(chainID, 10)
	err = callAuthedInto(ctx, tool, http.MethodPost, path, raw, merchantID, map[int]string{
		http.StatusServiceUnavailable: "merchant replies are not enabled on this backend yet",
		http.StatusForbidden: "the message above says which check failed: the signer must own the merchant or hold a product " +
			"or commission manager role, the review must be of this merchant's products, and an unclaimed OpenSouk page " +
			"cannot reply until its merchant claims it",
		http.StatusNotFound: "check merchant_id and internal_review_id (the review's internal_id, not its on-chain id)",
		http.StatusConflict: "a reply can be edited for 7 days after it is first posted and not while OpenSouk has hidden it; " +
			"the message above says which",
	}, &resp)
	if err != nil {
		return nil, replyToReviewOutput{}, err
	}
	out := replyToReviewOutput{Status: "posted", MerchantID: merchantID.String(), InternalReviewID: reviewID.String(),
		Signer: resp.Signer, MerchantReply: resp.MerchantReply, EditableUntil: resp.EditableUntil}
	if resp.MerchantReply.EditedAt != nil {
		out.Status = "edited"
	}
	return nil, out, nil
}
