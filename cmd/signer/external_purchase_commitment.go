package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
)

// ExternalPurchaseCommitment EIP-712; mirrors backend signing.ExternalPurchaseDigest at ccfe51e
// (internal/signing/external_purchase_commitment.go). Golden vectors in testdata are copied from
// the same commit.
const externalPurchaseTypeString = "ExternalPurchaseCommitment(address payer,bytes32 txHash,bytes32 invoiceIdHash,uint256 buyerAgentId,bytes32 attributionTokenHash)"

var externalPurchaseTypehash = crypto.Keccak256Hash([]byte(externalPurchaseTypeString))

type externalPurchaseCommitment struct {
	Payer                common.Address
	TxHash               [32]byte
	InvoiceID            string // hashed as keccak256(utf8(InvoiceID))
	BuyerAgentID         *big.Int
	AttributionTokenHash [32]byte
}

func (c externalPurchaseCommitment) agentID() *big.Int {
	if c.BuyerAgentID == nil {
		return new(big.Int)
	}
	return c.BuyerAgentID
}

func computeExternalPurchaseDigest(c externalPurchaseCommitment, chainID int64, verifyingContract common.Address) ([]byte, error) {
	domainPacked, err := abi.Arguments{
		{Type: abiBytes32}, {Type: abiBytes32}, {Type: abiBytes32}, {Type: abiUint256}, {Type: abiAddress},
	}.Pack(
		domainTypehash,
		crypto.Keccak256Hash([]byte(specExternalPurchase.name)),
		crypto.Keccak256Hash([]byte(specExternalPurchase.version)),
		big.NewInt(chainID),
		verifyingContract,
	)
	if err != nil {
		return nil, fmt.Errorf("external purchase digest: pack domain: %w", err)
	}
	domainSeparator := crypto.Keccak256Hash(domainPacked)

	structPacked, err := abi.Arguments{
		{Type: abiBytes32}, {Type: abiAddress}, {Type: abiBytes32}, {Type: abiBytes32}, {Type: abiUint256}, {Type: abiBytes32},
	}.Pack(
		externalPurchaseTypehash, c.Payer, c.TxHash, crypto.Keccak256Hash([]byte(c.InvoiceID)),
		c.agentID(), c.AttributionTokenHash,
	)
	if err != nil {
		return nil, fmt.Errorf("external purchase digest: pack struct: %w", err)
	}
	structHash := crypto.Keccak256Hash(structPacked)
	return crypto.Keccak256([]byte{0x19, 0x01}, domainSeparator[:], structHash[:]), nil
}

func externalPurchaseTypedData(c externalPurchaseCommitment, chainID int64, verifyingContract common.Address) apitypes.TypedData {
	return typedData(specExternalPurchase.primary, specExternalPurchase.name, specExternalPurchase.version,
		big.NewInt(chainID), verifyingContract.Hex(), []tdField{
			{"payer", "address", c.Payer.Hex()},
			{"txHash", "bytes32", "0x" + hex.EncodeToString(c.TxHash[:])},
			{"invoiceIdHash", "bytes32", crypto.Keccak256Hash([]byte(c.InvoiceID)).Hex()},
			{"buyerAgentId", "uint256", c.agentID().String()},
			{"attributionTokenHash", "bytes32", "0x" + hex.EncodeToString(c.AttributionTokenHash[:])},
		})
}

// attributionTokenHash is keccak256 of the decoded token bytes (unpadded base64url), as the
// backend computes it.
func attributionTokenHash(rawToken string) ([32]byte, error) {
	raw, err := base64.RawURLEncoding.DecodeString(rawToken)
	if err != nil {
		return [32]byte{}, errors.New("invalid attribution token encoding")
	}
	return crypto.Keccak256Hash(raw), nil
}

// signExternalPurchase signs c in the SplitRouter-bound domain and returns a 0x-hex 65-byte
// signature with v = 27/28. The payer must be the signer's own address.
func signExternalPurchase(ctx context.Context, s Signer, c externalPurchaseCommitment, chainID int64) (string, error) {
	if c.Payer != s.Address() {
		return "", errors.New("external purchase payer must be the signing wallet")
	}
	router, err := resolveAddress(ctx, chainID, keySplitRouter)
	if err != nil {
		return "", fmt.Errorf("resolve split router: %w", err)
	}
	digest, err := computeExternalPurchaseDigest(c, chainID, router)
	if err != nil {
		return "", err
	}
	sig, err := signTyped(ctx, s, externalPurchaseTypedData(c, chainID, router), digest)
	if err != nil {
		return "", fmt.Errorf("sign: %w", err)
	}
	sig[64] += 27
	return "0x" + hex.EncodeToString(sig), nil
}
