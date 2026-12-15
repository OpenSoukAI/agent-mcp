package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/common"
)

// With no CHAIN_ID the signer serves Base mainnet: the production PAR and the production
// attestation origin, with no override needed.
func TestConfiguredChainID_DefaultsToMainnet(t *testing.T) {
	t.Setenv("CHAIN_ID", "")
	t.Setenv("PROTOCOL_ADDRESS_REGISTRY", "")
	t.Setenv("ATTESTATION_ORIGIN", "")
	got, err := configuredChainID()
	if err != nil {
		t.Fatal(err)
	}
	if got != 8453 {
		t.Fatalf("got %d, want 8453", got)
	}
	par, err := parAddressFor(got)
	if err != nil {
		t.Fatalf("parAddressFor(%d): %v", got, err)
	}
	if want := common.HexToAddress("0x6e3DCD1e6E40Ee8d3014F882c79e73D6c4F50487"); par != want {
		t.Fatalf("default chain PAR = %s, want %s", par.Hex(), want.Hex())
	}
	origin, err := attestationOrigin(got)
	if err != nil || origin != "https://api.opensouk.ai" {
		t.Fatalf("default chain origin = %q, err %v; want https://api.opensouk.ai", origin, err)
	}
}

func TestConfiguredChainID_ReadsEnv(t *testing.T) {
	t.Setenv("CHAIN_ID", "84532")
	got, err := configuredChainID()
	if err != nil || got != 84532 {
		t.Fatalf("got %d, %v", got, err)
	}
}

func TestConfiguredChainID_RejectsGarbage(t *testing.T) {
	t.Setenv("CHAIN_ID", "base")
	if _, err := configuredChainID(); err == nil {
		t.Fatal("want error for non-numeric CHAIN_ID")
	}
}

func TestProtocolKey_EnvVarNames(t *testing.T) {
	cases := map[protocolKey]string{
		keyReviewRegistry:   "REVIEW_REGISTRY_ADDRESS",
		keyEscrow:           "COMMISSION_ESCROW_ADDRESS",
		keyMerchantRegistry: "MERCHANT_REGISTRY_ADDRESS",
		keyProductRegistry:  "PRODUCT_REGISTRY_ADDRESS",
		keySplitRouter:      "SPLIT_ROUTER_ADDRESS",
	}
	for k, want := range cases {
		if got := k.envVar(); got != want {
			t.Errorf("%s: got %q want %q", k, got, want)
		}
	}
}

func TestResolveAddress_EnvOverrideWinsWithoutRPC(t *testing.T) {
	resetAddressCache()
	t.Setenv("REVIEW_REGISTRY_ADDRESS", "0x1111111111111111111111111111111111111111")
	calls := 0
	orig := callPAR
	callPAR = func(ctx context.Context, chainID int64, par common.Address, key protocolKey) (common.Address, error) {
		calls++
		return common.Address{}, errors.New("must not be called")
	}
	t.Cleanup(func() { callPAR = orig })

	got, err := resolveAddress(context.Background(), 84532, keyReviewRegistry)
	if err != nil {
		t.Fatal(err)
	}
	if got != common.HexToAddress("0x1111111111111111111111111111111111111111") {
		t.Fatalf("got %s", got.Hex())
	}
	if calls != 0 {
		t.Fatalf("PAR called %d times with env override set", calls)
	}
}

func TestResolveAddress_FallsBackToPARAndCaches(t *testing.T) {
	resetAddressCache()
	t.Setenv("REVIEW_REGISTRY_ADDRESS", "")
	t.Setenv("PROTOCOL_ADDRESS_REGISTRY", "")
	want := common.HexToAddress("0x2222222222222222222222222222222222222222")
	calls := 0
	orig := callPAR
	callPAR = func(ctx context.Context, chainID int64, par common.Address, key protocolKey) (common.Address, error) {
		calls++
		if chainID != 84532 || key != keyReviewRegistry {
			t.Fatalf("unexpected lookup chain=%d key=%s", chainID, key)
		}
		if par != common.HexToAddress("0xe6383d10EDb4c86F72d8327973d246680FFdDDdA") {
			t.Fatalf("unexpected PAR %s", par.Hex())
		}
		return want, nil
	}
	t.Cleanup(func() { callPAR = orig })

	for i := 0; i < 3; i++ {
		got, err := resolveAddress(context.Background(), 84532, keyReviewRegistry)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Fatalf("got %s", got.Hex())
		}
	}
	if calls != 1 {
		t.Fatalf("PAR called %d times, want 1 (cached)", calls)
	}
}

func TestResolveAddress_PAREnvOverride(t *testing.T) {
	resetAddressCache()
	t.Setenv("COMMISSION_ESCROW_ADDRESS", "")
	t.Setenv("PROTOCOL_ADDRESS_REGISTRY", "0x3333333333333333333333333333333333333333")
	orig := callPAR
	callPAR = func(ctx context.Context, chainID int64, par common.Address, key protocolKey) (common.Address, error) {
		if par != common.HexToAddress("0x3333333333333333333333333333333333333333") {
			t.Fatalf("PAR override ignored, got %s", par.Hex())
		}
		return common.HexToAddress("0x4444444444444444444444444444444444444444"), nil
	}
	t.Cleanup(func() { callPAR = orig })
	if _, err := resolveAddress(context.Background(), 31337, keyEscrow); err != nil {
		t.Fatal(err)
	}
}

func TestResolveAddress_UnknownChainNoOverrideErrors(t *testing.T) {
	resetAddressCache()
	t.Setenv("COMMISSION_ESCROW_ADDRESS", "")
	t.Setenv("PROTOCOL_ADDRESS_REGISTRY", "")
	_, err := resolveAddress(context.Background(), 31337, keyEscrow)
	if err == nil {
		t.Fatal("want error")
	}
	for _, s := range []string{"31337", "PROTOCOL_ADDRESS_REGISTRY", "COMMISSION_ESCROW_ADDRESS"} {
		if !strings.Contains(err.Error(), s) {
			t.Errorf("error %q should name %q", err, s)
		}
	}
}

func TestResolveAddress_PARZeroIsError(t *testing.T) {
	resetAddressCache()
	t.Setenv("PRODUCT_REGISTRY_ADDRESS", "")
	t.Setenv("PROTOCOL_ADDRESS_REGISTRY", "")
	orig := callPAR
	callPAR = func(ctx context.Context, chainID int64, par common.Address, key protocolKey) (common.Address, error) {
		return common.Address{}, nil
	}
	t.Cleanup(func() { callPAR = orig })
	_, err := resolveAddress(context.Background(), 84532, keyProductRegistry)
	if err == nil || !strings.Contains(err.Error(), "PRODUCT_REGISTRY") {
		t.Fatalf("want error naming the key, got %v", err)
	}
}

func TestAttestationOrigin_EnvWins(t *testing.T) {
	t.Setenv("ATTESTATION_ORIGIN", "https://api.example.test/")
	got, err := attestationOrigin(84532)
	if err != nil || got != "https://api.example.test" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestAttestationOrigin_MainnetDefault(t *testing.T) {
	t.Setenv("ATTESTATION_ORIGIN", "")
	got, err := attestationOrigin(8453)
	if err != nil || got != "https://api.opensouk.ai" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestAttestationOrigin_UnknownChainNeedsEnv(t *testing.T) {
	t.Setenv("ATTESTATION_ORIGIN", "")
	_, err := attestationOrigin(31337)
	if err == nil || !strings.Contains(err.Error(), "ATTESTATION_ORIGIN") {
		t.Fatalf("want error naming the env var, got %v", err)
	}
}

func TestAttestationOrigin_RejectsBareHost(t *testing.T) {
	t.Setenv("ATTESTATION_ORIGIN", "api.example.test")
	if _, err := attestationOrigin(84532); err == nil {
		t.Fatal("want error: origin needs a scheme")
	}
}

func TestWarnAddressOverrides_KnownChainWarns(t *testing.T) {
	t.Setenv("REVIEW_REGISTRY_ADDRESS", "0x1111111111111111111111111111111111111111")
	t.Setenv("MERCHANT_REWARDS_PAYOUT_ADDRESS", "0x1111111111111111111111111111111111111111")
	t.Setenv("COMMISSION_ESCROW_ADDRESS", "")
	var buf bytes.Buffer
	warnAddressOverrides(84532, &buf)
	out := buf.String()
	if !strings.Contains(out, "REVIEW_REGISTRY_ADDRESS") || !strings.Contains(out, "MERCHANT_REWARDS_PAYOUT_ADDRESS") || strings.Contains(out, "COMMISSION_ESCROW_ADDRESS") {
		t.Fatalf("want a warning naming only the set overrides, got %q", out)
	}
}

func TestWarnAddressOverrides_UnknownChainSilent(t *testing.T) {
	t.Setenv("REVIEW_REGISTRY_ADDRESS", "0x1111111111111111111111111111111111111111")
	var buf bytes.Buffer
	warnAddressOverrides(31337, &buf)
	if buf.Len() != 0 {
		t.Fatalf("anvil-style chain must not warn, got %q", buf.String())
	}
}

// TestNoRequireAddrLeft: every contract address comes from resolveAddress (env override, else
// the ProtocolAddressRegistry); a surviving requireAddr call would reintroduce a hand-typed
// address with no registry fallback.
func TestNoRequireAddrLeft(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "requireAddr(") {
			t.Errorf("%s still calls requireAddr; use resolveAddress", f)
		}
	}
}

func TestAttestationOrigin_TestnetDefault(t *testing.T) {
	t.Setenv("ATTESTATION_ORIGIN", "")
	got, err := attestationOrigin(84532)
	if err != nil || got != "https://api.sysdev.wtf" {
		t.Fatalf("got %q, %v", got, err)
	}
}

func TestResolveAddress_RejectsMalformedOverride(t *testing.T) {
	for _, bad := range []string{"0x1234", "garbage", "0xZZ"} {
		resetAddressCache()
		t.Setenv("REVIEW_REGISTRY_ADDRESS", bad)
		_, err := resolveAddress(context.Background(), 84532, keyReviewRegistry)
		if err == nil || !strings.Contains(err.Error(), "REVIEW_REGISTRY_ADDRESS") {
			t.Fatalf("override %q: want error naming the env var, got %v", bad, err)
		}
	}
}

func TestResolveAddress_RejectsZeroOverride(t *testing.T) {
	resetAddressCache()
	t.Setenv("COMMISSION_ESCROW_ADDRESS", "0x0000000000000000000000000000000000000000")
	_, err := resolveAddress(context.Background(), 84532, keyEscrow)
	if err == nil || !strings.Contains(err.Error(), "COMMISSION_ESCROW_ADDRESS") {
		t.Fatalf("want error naming the env var, got %v", err)
	}
}

func TestParAddressFor_RejectsMalformedOverride(t *testing.T) {
	t.Setenv("PROTOCOL_ADDRESS_REGISTRY", "not-an-address")
	_, err := parAddressFor(84532)
	if err == nil || !strings.Contains(err.Error(), "PROTOCOL_ADDRESS_REGISTRY") {
		t.Fatalf("want error naming the env var, got %v", err)
	}
}

// TestParGetAddress_NoContractAtPAR: an RPC whose chain has no contract at the registry
// address answers eth_call with empty data. That is a configuration error (wrong PAR for
// this RPC), and the message must say so rather than surface an ABI decode failure.
func TestParGetAddress_NoContractAtPAR(t *testing.T) {
	rpc := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":"0x"}`, req.ID)
	}))
	t.Cleanup(rpc.Close)
	t.Setenv("BASE_RPC_URL", rpc.URL)
	_, err := parGetAddress(context.Background(), 84532, common.HexToAddress("0xe6383d10EDb4c86F72d8327973d246680FFdDDdA"), keySplitRouter)
	if err == nil || !strings.Contains(err.Error(), "no contract") || !strings.Contains(err.Error(), "PROTOCOL_ADDRESS_REGISTRY") {
		t.Fatalf("want a no-contract error naming PROTOCOL_ADDRESS_REGISTRY, got %v", err)
	}
}

// TestParByChain_MainnetIsTheProductionPAR pins Base mainnet to the production registry deployed
// 2026-11-04 (contracts v1.0.0). Any other value sends every mainnet signature to the wrong
// verifyingContract and every PAR lookup to the wrong contracts.
func TestParByChain_MainnetIsTheProductionPAR(t *testing.T) {
	got, ok := parByChain[8453]
	if !ok {
		t.Fatal("Base mainnet (8453) has no built-in ProtocolAddressRegistry")
	}
	if want := common.HexToAddress("0x6e3DCD1e6E40Ee8d3014F882c79e73D6c4F50487"); got != want {
		t.Fatalf("parByChain[8453] = %s, want %s", got.Hex(), want.Hex())
	}
}

// TestParAddressFor_MainnetWithoutOverride: with PROTOCOL_ADDRESS_REGISTRY unset, mainnet resolves
// to the production registry instead of failing as an unknown chain.
func TestParAddressFor_MainnetWithoutOverride(t *testing.T) {
	t.Setenv("PROTOCOL_ADDRESS_REGISTRY", "")
	got, err := parAddressFor(8453)
	if err != nil {
		t.Fatalf("parAddressFor(8453): %v", err)
	}
	if want := common.HexToAddress("0x6e3DCD1e6E40Ee8d3014F882c79e73D6c4F50487"); got != want {
		t.Fatalf("parAddressFor(8453) = %s, want %s", got.Hex(), want.Hex())
	}
}

func TestFacilitatorOrigin(t *testing.T) {
	t.Setenv("FACILITATOR_ORIGIN", "")
	for chain, want := range map[int64]string{8453: "https://facilitator.opensouk.ai", 84532: "https://facilitator.sysdev.wtf"} {
		if got, err := facilitatorOrigin(chain); err != nil || got != want {
			t.Fatalf("chain %d: got %q, %v; want %q", chain, got, err, want)
		}
	}
	if _, err := facilitatorOrigin(1); err == nil || !strings.Contains(err.Error(), "FACILITATOR_ORIGIN") {
		t.Fatalf("want error naming FACILITATOR_ORIGIN, got %v", err)
	}
	t.Setenv("FACILITATOR_ORIGIN", "https://f.example.test/")
	if got, err := facilitatorOrigin(1); err != nil || got != "https://f.example.test" {
		t.Fatalf("override: got %q, %v", got, err)
	}
	for _, bad := range []string{"https://x/path", "x"} {
		t.Setenv("FACILITATOR_ORIGIN", bad)
		if _, err := facilitatorOrigin(8453); err == nil {
			t.Fatalf("%q: want error", bad)
		}
	}
}
