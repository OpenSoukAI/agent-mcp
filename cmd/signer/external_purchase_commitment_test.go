package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
)

// Vectors are copied byte-identical from backend ccfe51e
// internal/signing/testdata/external_purchase_vectors.json.
type externalPurchaseVectorFile struct {
	TypeString    string `json:"typeString"`
	DomainName    string `json:"domainName"`
	DomainVersion string `json:"domainVersion"`
	SignerKey     string `json:"signerKey"`
	Vectors       []struct {
		Name                 string `json:"name"`
		ChainID              int64  `json:"chainId"`
		VerifyingContract    string `json:"verifyingContract"`
		Payer                string `json:"payer"`
		TxHash               string `json:"txHash"`
		InvoiceID            string `json:"invoiceId"`
		InvoiceIDHash        string `json:"invoiceIdHash"`
		BuyerAgentID         string `json:"buyerAgentId"`
		AttributionTokenHash string `json:"attributionTokenHash"`
		Digest               string `json:"digest"`
		Signature            string `json:"signature"`
	} `json:"vectors"`
}

func loadExternalPurchaseVectors(t *testing.T) externalPurchaseVectorFile {
	t.Helper()
	raw, err := os.ReadFile("testdata/external_purchase_vectors.json")
	if err != nil {
		t.Fatal(err)
	}
	var f externalPurchaseVectorFile
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Vectors) == 0 {
		t.Fatal("no vectors")
	}
	return f
}

func vectorCommitment(t *testing.T, i int) (externalPurchaseCommitment, int64, common.Address) {
	t.Helper()
	f := loadExternalPurchaseVectors(t)
	v := f.Vectors[i]
	tx, err := hexToBytes32(v.TxHash)
	if err != nil {
		t.Fatal(err)
	}
	ath, err := hexToBytes32(v.AttributionTokenHash)
	if err != nil {
		t.Fatal(err)
	}
	id, ok := new(big.Int).SetString(v.BuyerAgentID, 10)
	if !ok {
		t.Fatal("bad agent id")
	}
	return externalPurchaseCommitment{
		Payer: common.HexToAddress(v.Payer), TxHash: tx, InvoiceID: v.InvoiceID,
		BuyerAgentID: id, AttributionTokenHash: ath,
	}, v.ChainID, common.HexToAddress(v.VerifyingContract)
}

func TestExternalPurchase_Vectors(t *testing.T) {
	f := loadExternalPurchaseVectors(t)
	if len(f.Vectors) != 2 {
		t.Fatalf("%d vectors, want 2", len(f.Vectors))
	}
	if f.TypeString != externalPurchaseTypeString {
		t.Errorf("type string drift: %q", f.TypeString)
	}
	if f.DomainName != specExternalPurchase.name || f.DomainVersion != specExternalPurchase.version {
		t.Errorf("domain drift: %q/%q", f.DomainName, f.DomainVersion)
	}
	signer, err := newLocalSignerFromHex(strings.TrimPrefix(f.SignerKey, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	for i, v := range f.Vectors {
		t.Run(v.Name, func(t *testing.T) {
			c, chainID, vc := vectorCommitment(t, i)
			if got := crypto.Keccak256Hash([]byte(v.InvoiceID)).Hex(); got != v.InvoiceIDHash {
				t.Errorf("invoiceIdHash %s != %s", got, v.InvoiceIDHash)
			}
			want, err := hexutil.Decode(v.Digest)
			if err != nil {
				t.Fatal(err)
			}
			got, err := computeExternalPurchaseDigest(c, chainID, vc)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(got) != hex.EncodeToString(want) {
				t.Errorf("digest %x != %x", got, want)
			}
			td := externalPurchaseTypedData(c, chainID, vc)
			h, _, err := apitypes.TypedDataAndHash(td)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(h) != hex.EncodeToString(want) {
				t.Errorf("typed-data hash %x != %x", h, want)
			}
			sig, err := signTyped(context.Background(), signer, td, got)
			if err != nil {
				t.Fatal(err)
			}
			sig[64] += 27
			if hexutil.Encode(sig) != v.Signature {
				t.Errorf("signature mismatch")
			}
		})
	}
}

func TestAttributionTokenHash_HashesDecodedBytes(t *testing.T) {
	tok := base64.RawURLEncoding.EncodeToString([]byte("payload-and-sig"))
	got, err := attributionTokenHash(tok)
	if err != nil {
		t.Fatal(err)
	}
	if common.Hash(got) != crypto.Keccak256Hash([]byte("payload-and-sig")) {
		t.Error("must hash the decoded bytes")
	}
	if common.Hash(got) == crypto.Keccak256Hash([]byte(tok)) {
		t.Error("hashed the text form")
	}
	for _, bad := range []string{"a+b/", "YWJj=", "!!!"} {
		if _, err := attributionTokenHash(bad); err == nil {
			t.Errorf("%q must be rejected", bad)
		}
	}
}

func externalPurchaseTestSigner(t *testing.T) Signer {
	t.Helper()
	f := loadExternalPurchaseVectors(t)
	s, err := newLocalSignerFromHex(strings.TrimPrefix(f.SignerKey, "0x"))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestSignExternalPurchase_UsesPinnedRouter(t *testing.T) {
	t.Setenv("SPLIT_ROUTER_ADDRESS", "0x2222222222222222222222222222222222222222")
	t.Setenv("CHAIN_ID", "8453")
	c, chainID, _ := vectorCommitment(t, 0)
	sig, err := signExternalPurchase(context.Background(), externalPurchaseTestSigner(t), c, chainID)
	if err != nil {
		t.Fatal(err)
	}
	if want := loadExternalPurchaseVectors(t).Vectors[0].Signature; sig != want {
		t.Error("signature does not match vector 0")
	}
}

func TestSignExternalPurchase_RefusesForeignPayer(t *testing.T) {
	t.Setenv("SPLIT_ROUTER_ADDRESS", "0x2222222222222222222222222222222222222222")
	t.Setenv("CHAIN_ID", "8453")
	c, chainID, _ := vectorCommitment(t, 0)
	c.Payer = common.HexToAddress("0x1111111111111111111111111111111111111111")
	sig, err := signExternalPurchase(context.Background(), externalPurchaseTestSigner(t), c, chainID)
	if err == nil || sig != "" {
		t.Fatalf("foreign payer must be refused, got sig=%q err=%v", sig, err)
	}
}
