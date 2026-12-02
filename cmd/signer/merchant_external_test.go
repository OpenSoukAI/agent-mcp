package main

import (
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sort"
	"strings"
	"sync"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

const steamUSA10ID = "0x000127b03ab581c3fc20214c69467c2fafcc03ea6d683c57f69b6f7928a0d5fc"

func TestExternalAddProductID(t *testing.T) {
	ext := func(mod func(*addProductInput)) addProductInput {
		in := addProductInput{MerchantID: "4", ExternalSlug: "steam-usa", ExternalPackageValue: "10"}
		mod(&in)
		return in
	}
	i64 := func(v int64) *int64 { return &v }
	cases := []struct {
		name     string
		in       addProductInput
		wantID   string
		wantExt  bool
		wantErrs string
	}{
		{"both fields derive", ext(func(*addProductInput) {}), steamUSA10ID, true, ""},
		{"matching product_id any case", ext(func(in *addProductInput) {
			in.ProductID = strings.ToUpper(steamUSA10ID[2:])
			in.ProductID = "0x" + in.ProductID
		}), steamUSA10ID, true, ""},
		{"price ok", ext(func(in *addProductInput) { in.PriceUSDC = i64(5250000) }), steamUSA10ID, true, ""},
		{"mismatched product_id", ext(func(in *addProductInput) { in.ProductID = validTestProductID }), "", true, steamUSA10ID},
		{"slug only", ext(func(in *addProductInput) { in.ExternalPackageValue = "" }), "", true, "together"},
		{"package only", ext(func(in *addProductInput) { in.ExternalSlug = "" }), "", true, "together"},
		{"endpoint_url set", ext(func(in *addProductInput) { in.EndpointURL = "https://x/y" }), "", true, "endpoint_url"},
		{"public_endpoint_url set", ext(func(in *addProductInput) { in.PublicEndpointURL = "https://x/y" }), "", true, "public_endpoint_url"},
		{"bad slug", ext(func(in *addProductInput) { in.ExternalSlug = "Steam USA" }), "", true, "external_slug"},
		{"bad package", ext(func(in *addProductInput) { in.ExternalPackageValue = "1 0" }), "", true, "external_package_value"},
		{"price zero", ext(func(in *addProductInput) { in.PriceUSDC = i64(0) }), "", true, "price_usdc"},
		{"price without external", addProductInput{MerchantID: "4", PriceUSDC: i64(5)}, "", false, "price_usdc"},
		{"neither", addProductInput{MerchantID: "4", ProductID: validTestProductID}, "", false, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			id, external, err := externalAddProductID(tc.in)
			if tc.wantErrs != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrs) {
					t.Fatalf("err = %v, want it to contain %q", err, tc.wantErrs)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if id != tc.wantID || external != tc.wantExt {
				t.Errorf("got (%q, %v), want (%q, %v)", id, external, tc.wantID, tc.wantExt)
			}
		})
	}
}

// chainStub is a JSON-RPC node that reports every product as absent, accepts one raw
// transaction and records its calldata.
type chainStub struct {
	t     *testing.T
	mu    sync.Mutex
	input []byte
	hash  common.Hash
}

func (c *chainStub) serve(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID     any               `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	body, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad rpc", 400)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	reply := func(result any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	switch req.Method {
	case "eth_chainId":
		reply("0x2105")
	case "eth_getBlockByNumber":
		h := &types.Header{Number: big.NewInt(1000), Difficulty: big.NewInt(0), GasLimit: 30_000_000, BaseFee: big.NewInt(1_000_000)}
		raw, _ := h.MarshalJSON()
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		reply(m)
	case "eth_maxPriorityFeePerGas", "eth_gasPrice":
		reply("0x3b9aca00")
	case "eth_getTransactionCount":
		reply("0x0")
	case "eth_getCode":
		reply("0x6001")
	case "eth_estimateGas":
		reply("0x30d40")
	case "eth_call":
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{
			"code": 3, "message": "execution reverted",
			"data": hexutil.Encode(crypto.Keccak256([]byte("ProductNotFound(uint256,bytes32)"))[:4]) + strings.Repeat("00", 64),
		}})
	case "eth_sendRawTransaction":
		var raw string
		_ = json.Unmarshal(req.Params[0], &raw)
		var tx types.Transaction
		if err := tx.UnmarshalBinary(common.FromHex(raw)); err != nil {
			c.t.Errorf("decode raw tx: %v", err)
		}
		c.mu.Lock()
		c.input, c.hash = tx.Data(), tx.Hash()
		c.mu.Unlock()
		reply(tx.Hash().Hex())
	case "eth_getTransactionReceipt":
		c.mu.Lock()
		h := c.hash
		c.mu.Unlock()
		rc := &types.Receipt{Status: types.ReceiptStatusSuccessful, CumulativeGasUsed: 21000, TxHash: h,
			BlockHash: common.HexToHash("0x01"), BlockNumber: big.NewInt(1001), Logs: []*types.Log{}}
		raw, _ := rc.MarshalJSON()
		var m map[string]any
		_ = json.Unmarshal(raw, &m)
		reply(m)
	default:
		reply(nil)
	}
}

func TestAddProduct_ExternalBody(t *testing.T) {
	var got capturedRequest
	backend := fakeBackend(t, 200, `{}`, &got)
	useFakeBackend(t, backend, "4")
	stub := &chainStub{t: t}
	rpc := httptest.NewServer(http.HandlerFunc(stub.serve))
	t.Cleanup(rpc.Close)
	t.Setenv("BASE_RPC_URL", rpc.URL)
	t.Setenv("PRODUCT_REGISTRY_ADDRESS", "0x000000000000000000000000000000000000dEaD")
	t.Setenv("CHAIN_ID", "8453")

	price := int64(5250000)
	_, out, err := handleAddProduct(t.Context(), nil, addProductInput{
		MerchantID: "4", CommissionBps: 500, Name: "Steam 10 USD",
		ExternalSlug: "steam-usa", ExternalPackageValue: "10", PriceUSDC: &price,
	})
	if err != nil {
		t.Fatalf("handleAddProduct: %v", err)
	}
	if !out.MetadataSynced || out.ProductID != steamUSA10ID {
		t.Errorf("output = %+v, want synced with product_id %s", out, steamUSA10ID)
	}

	if !strings.Contains(out.NextSteps, "external_slug") || !strings.Contains(out.NextSteps, "external_package_value") ||
		strings.Contains(out.NextSteps, "endpoint_url") {
		t.Errorf("next_steps = %q, want check_product_readiness with the external key", out.NextSteps)
	}

	body := sentBody(t, got)
	if body["external_slug"] != "steam-usa" || body["external_package_value"] != "10" ||
		body["product_id"] != steamUSA10ID || body["price_usdc"] != float64(price) {
		t.Errorf("backend body = %v", body)
	}
	for _, k := range []string{"endpoint_url", "public_endpoint_url"} {
		if _, ok := body[k]; ok {
			t.Errorf("external body carries %s: %v", k, body)
		}
	}

	stub.mu.Lock()
	input := stub.input
	stub.mu.Unlock()
	if len(input) < 4+64 {
		t.Fatalf("no addProduct transaction reached the chain (calldata %x)", input)
	}
	wantID := externalProductID(externalProviderBitrefill, "steam-usa", "10")
	if common.BytesToHash(input[4+32:4+64]) != common.Hash(wantID) {
		t.Errorf("on-chain productId = %x, want %x", input[4+32:4+64], wantID)
	}
}

func bodyKeys(t *testing.T, got capturedRequest) []string {
	t.Helper()
	var keys []string
	for k := range sentBody(t, got) {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func TestAddProduct_RouterBodyUnchanged(t *testing.T) {
	body := productMetadataBody(4, addProductInput{ProductID: validTestProductID, EndpointURL: "https://x/y", Name: "n"})
	keys := make([]string, 0, len(body))
	for k := range body {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if got := strings.Join(keys, " "); got != "endpoint_url merchant_id name product_id" {
		t.Errorf("router body keys = %s", got)
	}
	full := productMetadataBody(4, addProductInput{ProductID: validTestProductID, EndpointURL: "https://x/y", Name: "n",
		Description: "d", Category: "c", PublicEndpointURL: "https://x/z"})
	if _, ok := full["external_slug"]; ok || len(full) != 7 {
		t.Errorf("router body = %v", full)
	}
}

func TestCheckProductReadiness_External(t *testing.T) {
	var got capturedRequest
	reply := `{"pass":true,"checks":[{"name":"slug_format","ok":true}],"verified":true,"product_id":"` + steamUSA10ID + `","price_usdc":5250000}`
	srv := fakeBackend(t, 200, reply, &got)
	useFakeBackend(t, srv, "4")

	_, out, err := handleCheckProductReadiness(t.Context(), nil, checkProductReadinessInput{
		MerchantID: "4", ExternalSlug: "steam-usa", ExternalPackageValue: "10", ProductID: steamUSA10ID,
	})
	if err != nil {
		t.Fatalf("handleCheckProductReadiness: %v", err)
	}
	body := sentBody(t, got)
	if len(body) != 4 || body["merchant_id"] != float64(4) || body["external_slug"] != "steam-usa" ||
		body["external_package_value"] != "10" || body["product_id"] != steamUSA10ID {
		t.Errorf("body = %v", body)
	}
	if !out.Pass || out.Verified == nil || !*out.Verified || out.ProductID != steamUSA10ID ||
		out.PriceUSDC == nil || *out.PriceUSDC != 5250000 {
		t.Errorf("output = %+v", out)
	}

	// Without product_id the key is absent.
	got = capturedRequest{}
	if _, _, err := handleCheckProductReadiness(t.Context(), nil, checkProductReadinessInput{
		MerchantID: "4", ExternalSlug: "steam-usa", ExternalPackageValue: "10"}); err != nil {
		t.Fatal(err)
	}
	if _, ok := sentBody(t, got)["product_id"]; ok {
		t.Errorf("product_id sent although not given: %s", got.body)
	}
}

func TestCheckProductReadiness_ExternalRefusals(t *testing.T) {
	var got capturedRequest
	srv := fakeBackend(t, 200, `{}`, &got)
	useFakeBackend(t, srv, "4")
	cases := map[string]checkProductReadinessInput{
		"referral_url":   {MerchantID: "4", ExternalSlug: "s", ExternalPackageValue: "1", ReferralURL: "https://x/y"},
		"resource":       {MerchantID: "4", ExternalSlug: "s", ExternalPackageValue: "1", Resource: "https://x/y"},
		"public_url":     {MerchantID: "4", ExternalSlug: "s", ExternalPackageValue: "1", PublicURL: "https://x/y"},
		"together":       {MerchantID: "4", ExternalSlug: "s"},
		"together (pkg)": {MerchantID: "4", ExternalPackageValue: "1"},
	}
	for name, in := range cases {
		t.Run(name, func(t *testing.T) {
			if _, _, err := handleCheckProductReadiness(t.Context(), nil, in); err == nil {
				t.Fatal("want an error")
			}
			if got.path != "" {
				t.Errorf("a request was sent: %s", got.path)
			}
		})
	}
}

func TestCheckProductReadiness_RouterBodyUnchanged(t *testing.T) {
	var got capturedRequest
	srv := fakeBackend(t, 200, `{"pass":true,"checks":[]}`, &got)
	useFakeBackend(t, srv, "4")

	_, out, err := handleCheckProductReadiness(t.Context(), nil, checkProductReadinessInput{
		MerchantID: "4", ReferralURL: "https://x/y"})
	if err != nil {
		t.Fatal(err)
	}
	if k := strings.Join(bodyKeys(t, got), " "); k != "referral_url resource" {
		t.Errorf("router body keys = %s", k)
	}
	got = capturedRequest{}
	if _, _, err := handleCheckProductReadiness(t.Context(), nil, checkProductReadinessInput{
		MerchantID: "4", ReferralURL: "https://x/y", PublicURL: "https://x/z"}); err != nil {
		t.Fatal(err)
	}
	if k := strings.Join(bodyKeys(t, got), " "); k != "public_url referral_url resource" {
		t.Errorf("router body keys with public_url = %s", k)
	}
	raw, _ := json.Marshal(out)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	for _, k := range []string{"verified", "product_id", "price_usdc"} {
		if _, ok := m[k]; ok {
			t.Errorf("router output carries %s", k)
		}
	}
}
