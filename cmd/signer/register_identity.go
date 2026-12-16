package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
	"github.com/ethereum/go-ethereum/ethclient"

	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// ── register_identity ───────────────────────────────────────────────────────────
//
// Creates the wallet's ERC-8004 identity with IdentityRegistry.register(), then registers it with
// the backend. A mint cannot be undone or merged, so the tool never mints for a wallet that already
// owns an identity or has a transaction in flight; that also makes calling it again the retry path.

const registerIdentityTool = "register_identity"

var identityMintABI = mustParseABI(`[
	{"type":"function","name":"register","stateMutability":"nonpayable","inputs":[],"outputs":[{"name":"agentId","type":"uint256"}]},
	{"type":"function","name":"balanceOf","stateMutability":"view","inputs":[{"name":"owner","type":"address"}],"outputs":[{"name":"","type":"uint256"}]}
]`)

var erc721TransferTopic = crypto.Keccak256Hash([]byte("Transfer(address,address,uint256)"))

type registerIdentityInput struct {
	AgentID string `json:"agent_id,omitempty"` // an identity the wallet already owns: register it with OpenSouk, mint nothing
}

type registerIdentityOutput struct {
	AgentID string `json:"agent_id"`
	Wallet  string `json:"wallet"`
	// Created is false when the wallet already had an identity, so nothing was minted.
	Created    bool   `json:"created"`
	TxHash     string `json:"tx_hash,omitempty"`
	Registered string `json:"registered"` // "created" | "already_registered", at the backend
	NextSteps  string `json:"next_steps"`
}

func handleRegisterIdentity(ctx context.Context, _ *sdkmcp.CallToolRequest, in registerIdentityInput) (*sdkmcp.CallToolResult, registerIdentityOutput, error) {
	out, err := registerAgentIdentity(ctx, in)
	return nil, out, redactRPCErr(err)
}

func registerAgentIdentity(ctx context.Context, in registerIdentityInput) (registerIdentityOutput, error) {
	var none registerIdentityOutput
	if _, err := apiBaseURL(); err != nil {
		return none, err
	}
	if strings.TrimSpace(in.AgentID) != "" {
		id, err := parseAgentIdentityID(in.AgentID)
		if err != nil {
			return none, err
		}
		key, err := identityKey(id.String())
		if err != nil {
			return none, err
		}
		return finishIdentity(ctx, id, key, "")
	}

	key, err := identityKey("")
	if err != nil {
		return none, err
	}
	wallet := key.Address()
	client, chainID, err := dialChain(ctx, "")
	if err != nil {
		return none, err
	}
	defer client.Close()
	registry, err := resolveAddress(ctx, chainID, keyAgentRegistry)
	if err != nil {
		return none, err
	}

	owned, err := identityBalance(ctx, client, registry, wallet)
	if err != nil {
		return none, err
	}
	if owned.Sign() > 0 {
		id, err := knownIdentity(ctx, wallet, owned)
		if err != nil {
			return none, err
		}
		return finishIdentity(ctx, id, key, "")
	}
	if err := readyToMint(ctx, client, wallet); err != nil {
		return none, err
	}

	w := merchantWrite{
		tool: registerIdentityTool, addrKey: keyAgentRegistry, abi: identityMintABI, method: "register",
		advice: "check that the wallet " + wallet.Hex() + " holds a little ETH on this chain for the network fee",
	}
	receipt, err := w.transactReceipt(ctx, client, registry, transactOpts(ctx, key, big.NewInt(chainID)))
	if err != nil {
		return none, err
	}
	tx := receipt.TxHash.Hex()
	id, ok := mintedIdentity(receipt, registry, wallet)
	if !ok {
		return none, fmt.Errorf("%s: transaction %s was mined, but its receipt names no new identity for %s. Do not send another: look the transaction up in a block explorer", registerIdentityTool, tx, wallet.Hex())
	}
	return finishIdentity(ctx, id, key, tx)
}

// identityKey is the key that mints or registers. Only local and KMS keys: no provider policy
// allows register(), and Turnkey and CDP cannot sign the backend request either.
func identityKey(agentID string) (Signer, error) {
	key, err := signerKeys.KeyFor(agentID)
	if err != nil {
		if agentID == "" {
			return nil, errors.New("no wallet to create an identity for: set AGENT_PRIVATE_KEY (or * in AGENT_WALLETS for kms)")
		}
		return nil, err
	}
	switch key.(type) {
	case *localSigner, *kmsSigner:
		return key, nil
	}
	return nil, fmt.Errorf("%s needs SIGNER_BACKEND=local or kms; nothing was sent. Create the identity in the OpenSouk app instead", registerIdentityTool)
}

func parseAgentIdentityID(s string) (*big.Int, error) {
	id, ok := new(big.Int).SetString(strings.TrimSpace(s), 10)
	if !ok || id.Sign() < 0 || !id.IsInt64() {
		return nil, fmt.Errorf("invalid agent_id %q: want a decimal number", s)
	}
	return id, nil
}

func identityBalance(ctx context.Context, client *ethclient.Client, registry, wallet common.Address) (*big.Int, error) {
	var out []any
	c := bind.NewBoundContract(registry, identityMintABI, client, client, client)
	if err := c.Call(&bind.CallOpts{Context: ctx}, &out, "balanceOf", wallet); err != nil {
		return nil, fmt.Errorf("read the identities of %s: %w; nothing was sent", wallet.Hex(), err)
	}
	n, ok := out[0].(*big.Int)
	if !ok {
		return nil, fmt.Errorf("balanceOf returned %T", out[0])
	}
	return n, nil
}

// readyToMint refuses a wallet with a transaction in flight, which may be an earlier mint the
// balance does not show yet, and one with no ETH for the fee.
func readyToMint(ctx context.Context, client *ethclient.Client, wallet common.Address) error {
	mined, err := client.NonceAt(ctx, wallet, nil)
	if err != nil {
		return fmt.Errorf("read the transaction count of %s: %w; nothing was sent", wallet.Hex(), err)
	}
	pending, err := client.PendingNonceAt(ctx, wallet)
	if err != nil {
		return fmt.Errorf("read the pending transactions of %s: %w; nothing was sent", wallet.Hex(), err)
	}
	if pending > mined {
		return fmt.Errorf("wallet %s has a transaction that is not mined yet; it may be an earlier %s. Nothing was sent: wait a minute and call again", wallet.Hex(), registerIdentityTool)
	}
	eth, err := client.BalanceAt(ctx, wallet, nil)
	if err != nil {
		return fmt.Errorf("read the ETH balance of %s: %w; nothing was sent", wallet.Hex(), err)
	}
	if eth.Sign() == 0 {
		return fmt.Errorf("wallet %s has no ETH on this chain, and creating an identity costs a small network fee. Nothing was sent: ask the user to send it a little ETH, then call again. Buying through a normal ref link needs only USDC, and works without an identity", wallet.Hex())
	}
	return nil
}

func mintedIdentity(r *types.Receipt, registry, wallet common.Address) (*big.Int, bool) {
	for _, l := range r.Logs {
		if l != nil && l.Address == registry && len(l.Topics) == 4 && l.Topics[0] == erc721TransferTopic &&
			l.Topics[1] == (common.Hash{}) && l.Topics[2] == common.BytesToHash(wallet.Bytes()) {
			return l.Topics[3].Big(), true
		}
	}
	return nil, false
}

// knownIdentity names the one identity wallet owns, from the backend: the registry cannot list
// them by owner. Anything else is the user's choice.
func knownIdentity(ctx context.Context, wallet common.Address, owned *big.Int) (*big.Int, error) {
	ids, err := backendIdentities(ctx, wallet)
	if err != nil {
		return nil, fmt.Errorf("wallet %s already owns an identity, so none was created, but OpenSouk could not be asked which: %w", wallet.Hex(), err)
	}
	if len(ids) == 1 && owned.Cmp(big.NewInt(1)) == 0 {
		return big.NewInt(ids[0]), nil
	}
	known := "OpenSouk knows none of them"
	if len(ids) > 0 {
		s := make([]string, len(ids))
		for i, id := range ids {
			s[i] = strconv.FormatInt(id, 10)
		}
		known = "OpenSouk knows " + strings.Join(s, ", ")
	}
	return nil, fmt.Errorf("wallet %s already owns %s ERC-8004 identity token(s), so none was created; %s. Ask the user which one to use, "+
		"then call %s with that agent_id. The token ids are listed under the wallet in a block explorer", wallet.Hex(), owned, known, registerIdentityTool)
}

// backendIdentities reads GET /v1/agent?owner=, which needs no auth.
func backendIdentities(ctx context.Context, wallet common.Address) ([]int64, error) {
	base, err := apiBaseURL()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/agent?owner="+url.QueryEscape(wallet.Hex()), nil)
	if err != nil {
		return nil, err
	}
	resp, err := (&http.Client{Timeout: restTimeout}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, restError(registerIdentityTool, resp.StatusCode, raw, nil)
	}
	var list struct {
		Agents []struct {
			AgentID int64 `json:"agent_id"`
		} `json:"agents"`
	}
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("decode /v1/agent: %w", err)
	}
	ids := make([]int64, 0, len(list.Agents))
	for _, a := range list.Agents {
		ids = append(ids, a.AgentID)
	}
	return ids, nil
}

// finishIdentity registers id with the backend. tx is the mint, or "" when nothing was minted.
func finishIdentity(ctx context.Context, id *big.Int, key Signer, tx string) (registerIdentityOutput, error) {
	status, err := registerIdentity(ctx, registerIdentityTool, "/v1/agent/register", map[string]any{"agent_id": id.Int64()}, id, "agent")
	if err != nil {
		if tx == "" {
			return registerIdentityOutput{}, err
		}
		return registerIdentityOutput{}, fmt.Errorf("%w\n\nSTATE: agent id %s was created (tx %s) and belongs to %s, but OpenSouk did not register it yet. "+
			"Call %s again with agent_id %s: that only repeats the registration", err, id, tx, key.Address().Hex(), registerIdentityTool, id)
	}
	return registerIdentityOutput{
		AgentID: id.String(), Wallet: key.Address().Hex(), Created: tx != "", TxHash: tx, Registered: status,
		NextSteps: "Tell the user their agent id and keep it: pass it as agent_id from now on. Before the first review, call sign_tos_acceptance " +
			"with role reviewer and show the user the terms. To sell instead, call activate_merchant with this id as merchant_id. For a purchase made without an agent id, call bind_escrow to claim its cashback.",
	}, nil
}
