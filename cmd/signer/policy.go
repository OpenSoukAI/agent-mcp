package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/signer/core/apitypes"
	"github.com/x402-foundation/x402/go/mechanisms/evm"
)

// Provider policies, generated from the same domainSpec table and typed-data builders the tools
// sign with, so a policy cannot drift from what the signer sends. The committed templates under
// docs/signer-policies are this generator's --template output; TestPolicyTemplatesAreGolden
// keeps them equal.

var allSpecs = []domainSpec{specReview, specVote, specCashbackRate, specIntentAccess, specIntentMark, specIntentSkip, specTelegramLink, specCharge, specAgentWalletSet}

// policyVersion names the generated policies. v2 added AgentWalletSet; a wallet set up with v1
// keeps working without it, but cannot be bound with sign_agent_wallet_set. v3 added
// setup_rewards_wallet's transactions, on Privy only.
const policyVersion = "v3"

// txContracts are the contracts the transaction tools call, and txMethods the functions on each.
// The policy allows a transaction only to one of these functions, with no ETH value: an agent
// wallet with merchant rights must not reach a function no tool uses. TestTxMethodsMatchTheTools
// checks this against the tools' own Transact calls.
var txContracts = []protocolKey{keyReviewRegistry, keyEscrow, keyMerchantRegistry, keyProductRegistry}

var txMethods = map[protocolKey][]string{
	keyReviewRegistry:   {"publishReviewWithEscrowProof", "updateReviewContent"},
	keyEscrow:           {"bind", "triggerSettleFallback"},
	keyMerchantRegistry: {"setActive", "grantRole", "revokeRole"},
	keyProductRegistry:  {"addProduct", "setCommission", "setProductActive"},
}

var txABIs = map[protocolKey]*abi.ABI{
	keyReviewRegistry: &reviewRegistryABI, keyEscrow: &commissionEscrowABI,
	keyMerchantRegistry: &merchantRegistryABI, keyProductRegistry: &productRegistryABI,
}

// rewardsPayoutMethods are what setup_rewards_wallet calls on the payout contract. They are not in
// txMethods: the tool refuses on Turnkey and CDP, so only the Privy policy allows them.
var rewardsPayoutMethods = []string{"proposeRewardsWallet", "acceptRewardsWallet"}

// abiFragment is method m of a as a one-entry JSON ABI, built from the tools' own ABI. The
// transaction methods take only flat types.
func abiFragment(a *abi.ABI, m string) []any {
	method := a.Methods[m]
	inputs := make([]any, len(method.Inputs))
	for i, in := range method.Inputs {
		inputs[i] = map[string]any{"name": in.Name, "type": in.Type.String()}
	}
	return []any{map[string]any{"type": "function", "name": method.RawName, "stateMutability": method.StateMutability, "inputs": inputs, "outputs": []any{}}}
}

// hexSelector is the 4-byte selector of method m on contract k, 0x-hex, or "" if the tools' ABI
// for k has no such method.
func hexSelector(k protocolKey, m string) string {
	a, ok := txABIs[k]
	if !ok {
		return ""
	}
	method, ok := a.Methods[m]
	if !ok {
		return ""
	}
	return hexutil.Encode(method.ID)
}

type policyInputs struct {
	ChainID       string // decimal
	Addrs         map[protocolKey]string
	USDC          string
	MaxValue      string // USDC base units, the ReceiveWithAuthorization ceiling
	TurnkeyUserID string
	Wallet        string   // Turnkey: the wallet account address every ALLOW is scoped to
	AgentIDs      []string // decimal; the only agents AgentWalletSet may name. None: no AgentWalletSet
	// decimal; Privy: the only merchants whose rewards wallet this wallet may be. None: no rewards rules
	RewardsMerchantIDs []string
}

func templatePolicyInputs() policyInputs {
	addrs := map[protocolKey]string{}
	for _, k := range []protocolKey{keyReviewRegistry, keyEscrow, keyMerchantRegistry, keyProductRegistry, keySplitRouter, keyAgentRegistry, keyRewardsPayout} {
		addrs[k] = "<" + string(k) + ">"
	}
	return policyInputs{ChainID: "<CHAIN_ID>", Addrs: addrs, USDC: "<USDC>", MaxValue: "<MAX_PAYMENT>", TurnkeyUserID: "<TURNKEY_SIGNER_USER_ID>", Wallet: "<WALLET>", AgentIDs: []string{"<AGENT_ID>"}, RewardsMerchantIDs: []string{"<REWARDS_MERCHANT_ID>"}}
}

const zero32 = "0x0000000000000000000000000000000000000000000000000000000000000000"

// sampleTypedData is spec's typed data built by the real builder from a zero payload. Only its
// types are used: they do not depend on the values.
func sampleTypedData(spec domainSpec) apitypes.TypedData {
	return specTypedData(spec, 1, common.Address{}.Hex())
}

// specTypedData is a zero-payload commitment of spec's type in its own domain on chainID at
// verifying.
func specTypedData(spec domainSpec, chainID int64, verifying string) apitypes.TypedData {
	d := commitmentDomain{Name: spec.name, Version: spec.version, ChainID: chainID, VerifyingContract: verifying}
	var td apitypes.TypedData
	var err error
	switch spec.primary {
	case specReview.primary:
		td, err = reviewTypedData(reviewCommitmentPayload{Domain: d, Message: commitmentMessage{AgentID: "0", MerchantID: "0", ProductID: zero32, ContentHash: zero32, Nonce: "0", Expiry: "0"}})
	case specVote.primary:
		td, err = voteTypedData(voteCommitmentPayload{Domain: d, Message: voteCommitmentMessage{AgentID: "0", EscrowID: "0", VotesHash: zero32, Nonce: "0", Expiry: "0"}})
	case specCashbackRate.primary:
		td, err = cashbackRateTypedData(cashbackRateCommitmentPayload{Domain: d, Message: cashbackRateCommitmentMessage{AgentID: "0", CashbackOfCommissionBps: "0", Nonce: zero32, Expiry: "0"}})
	case specIntentAccess.primary:
		td, err = intentAccessTypedData(intentAccessCommitmentPayload{Domain: d, Message: intentAccessCommitmentMessage{AgentID: "0", Nonce: zero32, Expiry: "0"}})
	case specIntentMark.primary:
		td, err = intentMarkTypedData(intentMarkCommitmentPayload{Domain: d, Message: intentMarkCommitmentMessage{AgentID: "0", IntentID: "x", Result: "x", Nonce: zero32, Expiry: "0"}})
	case specIntentSkip.primary:
		td, err = intentSkipTypedData(intentSkipCommitmentPayload{Domain: d, Message: intentSkipCommitmentMessage{AgentID: "0", IntentID: "x", Reason: "x", Nonce: zero32, Expiry: "0"}})
	case specTelegramLink.primary:
		td, err = telegramLinkTypedData(telegramLinkCommitmentPayload{Domain: d, Message: telegramLinkCommitmentMessage{AgentID: "0", Nonce: zero32, Expiry: "0"}})
	case specCharge.primary:
		td, err = chargeTypedData(common.Address{}, [32]byte{}, big.NewInt(0), [32]byte{}, chainID, common.HexToAddress(verifying))
	case specAgentWalletSet.primary:
		td = agentWalletSetTypedData(agentWalletSetMessage{AgentID: big.NewInt(0), Deadline: big.NewInt(0)}, chainID, common.HexToAddress(verifying))
	default:
		panic("sampleTypedData: no builder for " + spec.primary)
	}
	if err != nil {
		panic(fmt.Sprintf("sampleTypedData(%s): %v", spec.primary, err))
	}
	return td
}

func sampleReceiveTypedData() apitypes.TypedData {
	zero := common.Address{}.Hex()
	td, err := erc3009ReceiveTypedData(evm.ExactEIP3009Authorization{From: zero, To: zero, Value: "0", ValidAfter: "0", ValidBefore: "0", Nonce: zero32}, big.NewInt(1), zero, "USDC", "2")
	if err != nil {
		panic(err)
	}
	return td
}

func providerTypes(td apitypes.TypedData) any {
	m, err := providerTypedDataJSON(td, "primary_type", false)
	if err != nil {
		panic(err)
	}
	return m["types"]
}

// firstUintField names td's first uint field: a Privy message condition needs one to bind the
// rule to the primary type and its exact types.
func firstUintField(td apitypes.TypedData) string {
	for _, f := range td.Types[td.PrimaryType] {
		if strings.HasPrefix(f.Type, "uint") {
			return f.Name
		}
	}
	panic("no uint field in " + td.PrimaryType)
}

func turnkeyPolicyDoc(in policyInputs) map[string]any {
	consensus := "approvers.any(user, user.id == '" + in.TurnkeyUserID + "')"
	// Scoped to the wallet too: the signer user may be able to sign with other keys in the org.
	// wallet_account.address is compared case-sensitively against the EIP-55 form (live).
	wallet := " && wallet_account.address == '" + checksummed(in.Wallet) + "'"
	allow := func(name, cond string) map[string]any {
		return map[string]any{"policyName": "opensouk-" + policyVersion + " " + name, "effect": "EFFECT_ALLOW", "consensus": consensus, "condition": cond + wallet, "notes": "Generated by opensouk-signer policy."}
	}
	const typed = "activity.type == 'ACTIVITY_TYPE_SIGN_RAW_PAYLOAD_V2' && activity.params.encoding == 'PAYLOAD_ENCODING_EIP712'"
	// Five policies, one activity kind each: a person applies them in the dashboard, and a clause
	// that errors makes Turnkey skip its whole policy, so kinds are never mixed.
	var commitments []string
	for _, spec := range allSpecs {
		pin := ""
		if spec == specAgentWalletSet {
			// Pinned to the operator's agents: bound to any other identity, this wallet's payments
			// would count as that identity's receipts. agentId is compared as a JSON number (live).
			if len(in.AgentIDs) == 0 {
				continue
			}
			var ids []string
			for _, id := range in.AgentIDs {
				ids = append(ids, "eth.eip_712.message['agentId'] == "+id)
			}
			pin = " && (" + strings.Join(ids, " || ") + ")"
		}
		commitments = append(commitments, "(eth.eip_712.primary_type == '"+spec.primary+"'"+
			" && eth.eip_712.domain.name == '"+spec.name+"' && eth.eip_712.domain.version == '"+spec.version+"'"+
			" && eth.eip_712.domain.verifying_contract == '"+in.Addrs[spec.contract]+"'"+pin+")")
	}
	ps := []map[string]any{
		allow("allow commitments", typed+" && eth.eip_712.domain.chain_id == "+in.ChainID+" && ("+strings.Join(commitments, " || ")+")"),
		allow("allow "+erc3009ReceiveAuthorizationType, typed+
			" && eth.eip_712.primary_type == '"+erc3009ReceiveAuthorizationType+"'"+
			" && eth.eip_712.domain.chain_id == "+in.ChainID+
			" && eth.eip_712.domain.verifying_contract == '"+in.USDC+"'"+
			" && eth.eip_712.message['to'] == '"+in.Addrs[keySplitRouter]+"'"+
			" && eth.eip_712.message['value'] <= "+in.MaxValue),
	}
	var calls []string
	for _, k := range txContracts {
		for _, m := range txMethods[k] {
			calls = append(calls, "("+eitherCase("eth.tx.to", in.Addrs[k])+" && eth.tx.data[0..10] == '"+hexSelector(k, m)+"')")
		}
	}
	ps = append(ps, allow("allow protocol transactions", "activity.type == 'ACTIVITY_TYPE_SIGN_TRANSACTION_V2' && eth.tx.chain_id == "+in.ChainID+
		" && eth.tx.value == 0 && ("+strings.Join(calls, " || ")+")"))
	// A raw payload that is not EIP-712 can be any typed-data or transaction signature, so the
	// policies above would mean nothing if it were allowed. Deny them explicitly, for every user.
	// v1 is denied outright, in its own policy: a DENY must not read a parameter (encoding) an
	// activity type may lack, since a policy whose condition errors is skipped.
	deny := func(name, cond string) map[string]any {
		return map[string]any{"policyName": "opensouk-" + policyVersion + " deny raw " + name, "effect": "EFFECT_DENY", "condition": cond, "notes": "Generated by opensouk-signer policy."}
	}
	ps = append(ps,
		deny("SIGN_RAW_PAYLOAD", "activity.type == 'ACTIVITY_TYPE_SIGN_RAW_PAYLOAD'"),
		deny("SIGN_RAW_PAYLOAD_V2 and SIGN_RAW_PAYLOADS", "(activity.type == 'ACTIVITY_TYPE_SIGN_RAW_PAYLOAD_V2' || activity.type == 'ACTIVITY_TYPE_SIGN_RAW_PAYLOADS') && activity.params.encoding != 'PAYLOAD_ENCODING_EIP712'"))
	return map[string]any{"provider": "turnkey", "version": policyVersion, "policies": ps}
}

// checksummed is a real address in EIP-55 form; a template placeholder is returned as is.
func checksummed(a string) string {
	if common.IsHexAddress(a) {
		return common.HexToAddress(a).Hex()
	}
	return a
}

// eitherCase compares field with both the EIP-55 and the lowercase form of one address: how
// Turnkey cases a parsed transaction's `to` is undocumented. A placeholder gets one comparison.
func eitherCase(field, a string) string {
	if !common.IsHexAddress(a) {
		return field + " == '" + a + "'"
	}
	return "(" + field + " == '" + checksummed(a) + "' || " + field + " == '" + strings.ToLower(a) + "')"
}

func privyPolicyDoc(in policyInputs) map[string]any {
	domainConds := func(verifying string) []any {
		return []any{
			map[string]any{"field_source": "ethereum_typed_data_domain", "field": "chainId", "operator": "eq", "value": in.ChainID},
			map[string]any{"field_source": "ethereum_typed_data_domain", "field": "verifyingContract", "operator": "eq", "value": verifying},
		}
	}
	msgCond := func(td apitypes.TypedData, field, op, value string) map[string]any {
		return map[string]any{"field_source": "ethereum_typed_data_message", "typed_data": map[string]any{"types": providerTypes(td), "primary_type": td.PrimaryType},
			"field": field, "operator": op, "value": value}
	}
	var rules []any
	for _, spec := range allSpecs {
		td := sampleTypedData(spec)
		if spec == specAgentWalletSet {
			for _, id := range in.AgentIDs {
				rules = append(rules, map[string]any{"name": "allow " + spec.primary + " for agent " + id, "method": "eth_signTypedData_v4", "action": "ALLOW",
					"conditions": append(domainConds(in.Addrs[spec.contract]), msgCond(td, "agentId", "eq", id))})
			}
			continue
		}
		rules = append(rules, map[string]any{"name": "allow " + spec.primary, "method": "eth_signTypedData_v4", "action": "ALLOW",
			"conditions": append(domainConds(in.Addrs[spec.contract]), msgCond(td, firstUintField(td), "gte", "0"))})
	}
	rtd := sampleReceiveTypedData()
	rules = append(rules, map[string]any{"name": "allow " + erc3009ReceiveAuthorizationType, "method": "eth_signTypedData_v4", "action": "ALLOW",
		"conditions": append(domainConds(in.USDC), msgCond(rtd, "to", "eq", in.Addrs[keySplitRouter]), msgCond(rtd, "value", "lte", in.MaxValue))})
	calldataCond := func(a *abi.ABI, m, field, value string) map[string]any {
		return map[string]any{"field_source": "ethereum_calldata", "field": field, "abi": abiFragment(a, m), "operator": "eq", "value": value}
	}
	allowTx := func(name, to string, a *abi.ABI, m string, extra ...any) {
		rules = append(rules, map[string]any{"name": "allow " + name, "method": "eth_signTransaction", "action": "ALLOW",
			"conditions": append([]any{
				map[string]any{"field_source": "ethereum_transaction", "field": "chain_id", "operator": "eq", "value": in.ChainID},
				map[string]any{"field_source": "ethereum_transaction", "field": "to", "operator": "eq", "value": to},
				map[string]any{"field_source": "ethereum_transaction", "field": "value", "operator": "eq", "value": "0x0"},
				// Privy's ethereum_transaction exposes only to/value/chain_id; the function is matched
				// by decoding the calldata against its ABI fragment.
				calldataCond(a, m, "function_name", m),
			}, extra...)})
	}
	for _, k := range txContracts {
		for _, m := range txMethods[k] {
			allowTx(string(k)+"."+m, in.Addrs[k], txABIs[k], m)
		}
	}
	if payout, ok := in.Addrs[keyRewardsPayout]; ok && len(in.RewardsMerchantIDs) > 0 {
		for _, id := range in.RewardsMerchantIDs {
			for _, m := range rewardsPayoutMethods {
				allowTx(string(keyRewardsPayout)+"."+m+" for merchant "+id, payout, &rewardsPayoutABI, m, calldataCond(&rewardsPayoutABI, m, m+".merchantId", id))
			}
		}
		allowTx("USDC.approve to "+string(keyRewardsPayout), in.USDC, &usdcABI, "approve", calldataCond(&usdcABI, "approve", "approve.spender", payout))
	}
	// personal_sign cannot pass as a typed-data or transaction signature (EIP-191 prefix), so it
	// cannot reach anything the rules above protect. Privy evaluates message conditions only on
	// valid UTF-8: the ALLOW therefore has none (the agent-auth message is a binary hash), and the
	// DENY, true for any text, refuses text such as a sign-in message for another site. Any binary
	// message still signs, which an EIP-191 verifier elsewhere (a Safe eth_sign approval) would
	// accept; docs/signer-policies says so. If Privy ever measures binary messages too, the DENY
	// catches the hash and agent auth fails visibly rather than widening.
	rules = append(rules,
		map[string]any{"name": "allow agent-auth personal_sign", "method": "personal_sign", "action": "ALLOW", "conditions": []any{}},
		map[string]any{"name": "deny personal_sign of text", "method": "personal_sign", "action": "DENY",
			"conditions": []any{map[string]any{"field_source": "message", "field": "byte_length", "operator": "gte", "value": "0"}}})
	return map[string]any{"version": "1.0", "name": "opensouk-signer-" + policyVersion, "chain_type": "ethereum", "rules": rules}
}

// cdpPolicyDoc is a CDP Server Wallet v2 account policy: one rule per criterion-restrictable
// operation, and an outright reject for the five CDP cannot evaluate criteria on (a raw digest,
// an arbitrary message, an already-built send/user-operation).
func cdpPolicyDoc(in policyInputs) map[string]any {
	verifyingContract := func(addr string) map[string]any {
		return map[string]any{"type": "evmTypedDataVerifyingContract", "addresses": []string{addr}, "operator": "in"}
	}
	// typedField nests td's types, via providerTypes — the same types map cdp.go's own request
	// carries — under "types", alongside "primaryType", so a policy rule can never drift from the
	// request it is meant to restrict.
	typedField := func(td apitypes.TypedData, conditions []any) map[string]any {
		return map[string]any{"type": "evmTypedDataField", "types": map[string]any{"types": providerTypes(td), "primaryType": td.PrimaryType}, "conditions": conditions}
	}
	numCond := func(path, op, value string) map[string]any {
		return map[string]any{"path": path, "operator": op, "value": value}
	}
	addrCond := func(path, op string, addrs []string) map[string]any {
		return map[string]any{"path": path, "operator": op, "addresses": addrs}
	}
	accept := func(operation string, criteria []any) map[string]any {
		return map[string]any{"action": "accept", "operation": operation, "criteria": criteria}
	}

	var rules []any
	for _, spec := range allSpecs {
		if spec == specAgentWalletSet {
			continue
		}
		td := sampleTypedData(spec)
		rules = append(rules, accept("signEvmTypedData", []any{
			verifyingContract(in.Addrs[spec.contract]),
			typedField(td, []any{numCond(firstUintField(td), ">=", "0")}),
		}))
	}
	// AgentWalletSet: one rule per operator-named agent, pinned by agentId; none named, no rule.
	awsTD := sampleTypedData(specAgentWalletSet)
	for _, id := range in.AgentIDs {
		rules = append(rules, accept("signEvmTypedData", []any{
			verifyingContract(in.Addrs[specAgentWalletSet.contract]),
			typedField(awsTD, []any{numCond("agentId", "==", id)}),
		}))
	}
	rtd := sampleReceiveTypedData()
	rules = append(rules, accept("signEvmTypedData", []any{
		verifyingContract(in.USDC),
		typedField(rtd, []any{numCond("value", "<=", in.MaxValue), addrCond("to", "in", []string{in.Addrs[keySplitRouter]})}),
	}))
	// CDP's EvmDataCriterion requires every condition to be met, so one evmData criterion listing
	// several functions would require the calldata to match all of them at once and never match
	// anything: emit one signEvmTransaction rule per (contract, method) pair instead.
	for _, k := range txContracts {
		for _, m := range txMethods[k] {
			rules = append(rules, accept("signEvmTransaction", []any{
				map[string]any{"type": "evmAddress", "addresses": []string{in.Addrs[k]}, "operator": "in"},
				map[string]any{"type": "ethValue", "ethValue": "0", "operator": "=="},
				map[string]any{"type": "evmData", "abi": abiFragment(txABIs[k], m), "conditions": []any{map[string]any{"function": m}}},
			}))
		}
	}
	// The CDP SDK's CreatePolicyBodySchema requires at least one criterion for every operation
	// except signEvmHash; the other four reject rules carry an always-matching criterion purely to
	// satisfy that shape (CDP's own ANY/ALL matcher still rejects outright with just one rule here).
	rules = append(rules, map[string]any{"action": "reject", "operation": "signEvmHash", "criteria": []any{}})
	rules = append(rules, map[string]any{"action": "reject", "operation": "signEvmMessage", "criteria": []any{
		map[string]any{"type": "evmMessage", "match": "(?s).*"},
	}})
	for _, op := range []string{"sendEvmTransaction", "prepareUserOperation", "sendUserOperation"} {
		rules = append(rules, map[string]any{"action": "reject", "operation": op, "criteria": []any{
			map[string]any{"type": "ethValue", "ethValue": "0", "operator": ">="},
		}})
	}
	return map[string]any{"scope": "account", "description": "OpenSouk signer " + policyVersion, "rules": rules}
}

// renderPolicy is the provider's policy document as indented JSON with a trailing newline.
func renderPolicy(provider string, in policyInputs) ([]byte, error) {
	var doc map[string]any
	switch provider {
	case "turnkey":
		doc = turnkeyPolicyDoc(in)
	case "privy":
		doc = privyPolicyDoc(in)
	case "cdp":
		doc = cdpPolicyDoc(in)
	default:
		return nil, fmt.Errorf("unknown provider %q: use turnkey, privy, or cdp", provider)
	}
	// No HTML escaping: a Turnkey condition is pasted as written, and "\u0026\u0026" is not "&&".
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(doc); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// decimalIDs parses a comma-separated list of non-negative decimal ids.
func decimalIDs(list string) ([]string, error) {
	var ids []string
	for _, id := range strings.Split(list, ",") {
		if id = strings.TrimSpace(id); id == "" {
			continue
		}
		n, ok := new(big.Int).SetString(id, 10)
		if !ok || n.Sign() < 0 {
			return nil, fmt.Errorf("%q is not a decimal id", id)
		}
		ids = append(ids, n.String())
	}
	return ids, nil
}

// runPolicyCLI is `opensouk-signer policy`: print a provider policy for this signer's chain, with
// the contract addresses resolved the way the tools resolve them.
func runPolicyCLI(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("policy", flag.ContinueOnError)
	fs.SetOutput(stderr)
	provider := fs.String("provider", "", "turnkey, privy, or cdp")
	template := fs.Bool("template", false, "print the committed template, with placeholders")
	usdc := fs.String("usdc", "", "USDC contract on this chain (default USDC_ADDRESS)")
	maxPay := fs.String("max-payment", "", "ReceiveWithAuthorization ceiling in USDC base units (default MAX_PAYMENT_PER_TX)")
	tkUser := fs.String("turnkey-user-id", "", "Turnkey user id of the signer's API user (turnkey only)")
	wallet := fs.String("wallet", "", "Turnkey wallet account address the policies are scoped to (turnkey only)")
	agentIDs := fs.String("agent-id", "", "comma-separated agent ids this wallet may be bound to with sign_agent_wallet_set")
	rewardsIDs := fs.String("rewards-merchant-id", "", "comma-separated merchant ids whose rewards wallet this wallet may be with setup_rewards_wallet (privy only)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	fail := func(format string, a ...any) int {
		fmt.Fprintf(stderr, "opensouk-signer policy: "+format+"\n", a...)
		return 1
	}
	if *provider != "turnkey" && *provider != "privy" && *provider != "cdp" {
		return fail("--provider must be turnkey, privy, or cdp")
	}
	in := templatePolicyInputs()
	if *rewardsIDs != "" && *provider != "privy" {
		fmt.Fprintf(stderr, "opensouk-signer policy: --rewards-merchant-id has no effect for %s: setup_rewards_wallet is not available there\n", *provider)
	}
	if !*template {
		var err error
		if in.RewardsMerchantIDs = nil; *provider == "privy" {
			if in.RewardsMerchantIDs, err = decimalIDs(*rewardsIDs); err != nil {
				return fail("--rewards-merchant-id %v", err)
			}
			if len(in.RewardsMerchantIDs) == 0 {
				fmt.Fprintln(stderr, "opensouk-signer policy: no --rewards-merchant-id, so the policy lets this wallet be no merchant's rewards wallet and setup_rewards_wallet will be refused")
			}
		}
		chainID, err := configuredChainID()
		if err != nil {
			return fail("%v", err)
		}
		in.ChainID = strconv.FormatInt(chainID, 10)
		for k := range in.Addrs {
			if k == keyRewardsPayout && len(in.RewardsMerchantIDs) == 0 {
				delete(in.Addrs, k)
				continue
			}
			a, err := resolveAddress(ctx, chainID, k)
			if k == keyRewardsPayout && errors.Is(err, errAddressNotSet) {
				delete(in.Addrs, k)
				fmt.Fprintf(stderr, "opensouk-signer policy: chain %d has no %s contract yet, so the policy leaves out its rules and setup_rewards_wallet will be refused\n", chainID, k)
				continue
			}
			if err != nil {
				return fail("%v", err)
			}
			in.Addrs[k] = strings.ToLower(a.Hex())
		}
		u := strings.TrimSpace(*usdc)
		if u == "" {
			u = strings.TrimSpace(os.Getenv("USDC_ADDRESS"))
		}
		if !common.IsHexAddress(u) {
			return fail("--usdc (or USDC_ADDRESS) must be the USDC contract address on chain %d", chainID)
		}
		in.USDC = strings.ToLower(common.HexToAddress(u).Hex())
		m := strings.TrimSpace(*maxPay)
		if m == "" {
			m = strings.TrimSpace(os.Getenv("MAX_PAYMENT_PER_TX"))
		}
		if n, ok := new(big.Int).SetString(m, 10); !ok || n.Sign() < 0 {
			return fail("the policy needs a payment ceiling: pass --max-payment or set MAX_PAYMENT_PER_TX (USDC base units)")
		}
		in.MaxValue = m
		if *provider == "turnkey" {
			if strings.TrimSpace(*tkUser) == "" {
				return fail("--turnkey-user-id is required: the Turnkey user id of the signer's API user")
			}
			in.TurnkeyUserID = strings.TrimSpace(*tkUser)
			if !common.IsHexAddress(*wallet) {
				return fail("--wallet is required: the Turnkey wallet account address the signer signs with")
			}
			in.Wallet = strings.ToLower(common.HexToAddress(*wallet).Hex())
		}
	}
	if !*template {
		var err error
		if in.AgentIDs, err = decimalIDs(*agentIDs); err != nil {
			return fail("--agent-id %v", err)
		}
		if len(in.AgentIDs) == 0 {
			fmt.Fprintln(stderr, "opensouk-signer policy: no --agent-id, so the policy allows no AgentWalletSet and sign_agent_wallet_set will be refused")
		}
	}
	b, err := renderPolicy(*provider, in)
	if err != nil {
		return fail("%v", err)
	}
	_, _ = stdout.Write(b)
	return 0
}
