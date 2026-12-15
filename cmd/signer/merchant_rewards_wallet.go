package main

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/accounts/abi/bind"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/ethclient"
	sdkmcp "github.com/modelcontextprotocol/go-sdk/mcp"
)

// ── setup_rewards_wallet ────────────────────────────────────────────────────────
//
// Binds the wallet that pays a merchant's past commission on MerchantRewardsPayout and approves
// that contract to spend its USDC. The contract's keeper can then take up to the approved amount.

var rewardsPayoutABI = mustParseABI(`[
	{"type":"function","name":"proposeRewardsWallet","stateMutability":"nonpayable","inputs":[{"name":"merchantId","type":"uint256"},{"name":"wallet","type":"address"}],"outputs":[]},
	{"type":"function","name":"acceptRewardsWallet","stateMutability":"nonpayable","inputs":[{"name":"merchantId","type":"uint256"}],"outputs":[]},
	{"type":"function","name":"rewardsWalletOf","stateMutability":"view","inputs":[{"name":"merchantId","type":"uint256"}],"outputs":[{"name":"","type":"address"}]},
	{"type":"function","name":"pendingRewardsWalletOf","stateMutability":"view","inputs":[{"name":"merchantId","type":"uint256"}],"outputs":[{"name":"","type":"address"}]},
	{"type":"function","name":"merchantOfWallet","stateMutability":"view","inputs":[{"name":"wallet","type":"address"}],"outputs":[{"name":"bound","type":"bool"},{"name":"merchantId","type":"uint256"}]},
	{"type":"function","name":"usdc","stateMutability":"view","inputs":[],"outputs":[{"name":"","type":"address"}]}
]`)

var usdcABI = mustParseABI(`[
	{"type":"function","name":"approve","stateMutability":"nonpayable","inputs":[{"name":"spender","type":"address"},{"name":"amount","type":"uint256"}],"outputs":[{"name":"","type":"bool"}]},
	{"type":"function","name":"allowance","stateMutability":"view","inputs":[{"name":"owner","type":"address"},{"name":"spender","type":"address"}],"outputs":[{"name":"","type":"uint256"}]},
	{"type":"function","name":"balanceOf","stateMutability":"view","inputs":[{"name":"account","type":"address"}],"outputs":[{"name":"","type":"uint256"}]}
]`)

type setupRewardsWalletInput struct {
	MerchantID  string `json:"merchant_id" jsonschema:"the claimed listing's merchant id, a decimal string"`
	ApproveUSDC string `json:"approve_usdc" jsonschema:"USDC the payout contract must be allowed to take from the wallet, in base units as a decimal string (1000000 = 1 USDC); use needed_usdc from pay_past_commission's preview. An approval that is already higher stays as it is: see allowance_usdc"`
	Wallet      string `json:"wallet,omitempty" jsonschema:"0x address of the rewards wallet the user chose. Omit it to learn this signer's own wallet: nothing is sent"`
}

type rewardsStep struct {
	Step   string `json:"step"`   // propose | accept | approve
	Status string `json:"status"` // done | sent | waiting
	TxHash string `json:"tx_hash,omitempty"`
}

type setupRewardsWalletOutput struct {
	Wallet         string        `json:"wallet"`
	PayoutContract string        `json:"payout_contract" jsonschema:"the contract that may take USDC from the wallet; must equal wallet.payout_contract of pay_past_commission's preview"`
	Steps          []rewardsStep `json:"steps"`
	BalanceUSDC    string        `json:"balance_usdc"`
	AllowanceUSDC  string        `json:"allowance_usdc" jsonschema:"USDC base units the payout contract may now take from the wallet"`
	NextStep       string        `json:"next_step"`
}

const (
	rewardsDone    = "done"
	rewardsSent    = "sent"
	rewardsWaiting = "waiting"

	rewardsNotAvailable = "commission on past purchases is not available yet on this chain"
	rewardsNextReady    = "the rewards wallet is ready: %s pay_past_commission with dry_run true, show the user the preview, and confirm only if they agree"
	rewardsNextFund     = "send at least %s USDC base units to the rewards wallet %s on this chain, then %s pay_past_commission with dry_run true"
	rewardsNextWallet   = "the rewards wallet %[1]s needs its own signer: a second signer process with that wallet's key, because one process uses one key per merchant id. " +
		"Its operator must set REWARDS_MERCHANT_IDS there to include %[2]s. Then it must run setup_rewards_wallet with merchant_id %[2]s, wallet %[1]s and approve_usdc %[3]s; " +
		"a wallet without this tool calls %[4]s"
	rewardsNextPending = "; the proposal for %s is open: that wallet can still accept it and replace this one. " +
		"The owner %s can stop that by proposing another wallet; clearRewardsWallet removes the proposal too, but it also unbinds this wallet, and then no reward is paid until a wallet is bound again"
	rewardsNextMore  = "; the payout contract may take %s USDC base units from the wallet, more than approve_usdc"
	rewardsNotListed = "merchant %s is not in REWARDS_MERCHANT_IDS; nothing was sent. The operator of this signer, not the agent, must add it and restart the signer, " +
		"and only for a merchant whose reviewers this wallet should pay. Its owner on-chain is %s"
	rewardsOmitted = "wallet was omitted, so nothing was sent: this signer's own wallet is %[1]s and the owner of merchant %[2]s is %[3]s. " +
		"Show the user this wallet and approve_usdc %[4]s; only if they agree, call again with wallet %[1]s"
)

var rewardsReverts = newRevertTable(map[string]string{
	"NotMerchantOwner(uint256,address)":   "the signing key is not the merchant's owner on the chain this RPC node sees",
	"WalletAlreadyBound(address,uint256)": "the wallet is already bound to a merchant, and a wallet serves one merchant only",
	"NoPendingWallet(uint256)":            "this RPC node sees no live proposal for the merchant: the node may be behind, or the merchant changed owner",
	"NotPendingWallet(uint256,address)":   "this RPC node sees another wallet as the proposed one: the node may be behind, or the owner proposed another wallet",
})

func handleSetupRewardsWallet(
	ctx context.Context,
	_ *sdkmcp.CallToolRequest,
	in setupRewardsWalletInput,
) (*sdkmcp.CallToolResult, setupRewardsWalletOutput, error) {
	out, err := setupRewardsWallet(ctx, in)
	return nil, out, redactRPCErr(err)
}

func setupRewardsWallet(ctx context.Context, in setupRewardsWalletInput) (setupRewardsWalletOutput, error) {
	fail := func(err error) (setupRewardsWalletOutput, error) { return setupRewardsWalletOutput{}, err }
	id, err := parseMerchantID(in.MerchantID)
	if err != nil {
		return fail(err)
	}
	if _, err := merchantIDForREST(id); err != nil {
		return fail(err)
	}
	amount, err := parseApproveUSDC(in.ApproveUSDC)
	if err != nil {
		return fail(err)
	}
	named, err := parseRewardsWallet(in.Wallet)
	if err != nil {
		return fail(err)
	}
	key, err := signerKeys.KeyFor(id.String())
	if err != nil {
		return fail(err)
	}
	if u, ok := key.(agentAuthUnavailable); ok {
		return fail(fmt.Errorf("setup_rewards_wallet prepares pay_past_commission, which this signer cannot run; nothing was sent: %w", u.agentAuthRefusal()))
	}

	client, chainID, err := dialChain(ctx, "")
	if err != nil {
		return fail(err)
	}
	defer client.Close()
	payout, err := resolveAddress(ctx, chainID, keyRewardsPayout)
	if errors.Is(err, errAddressNotSet) {
		return fail(errors.New(rewardsNotAvailable))
	}
	if err != nil {
		return fail(err)
	}
	identity, err := resolveAddress(ctx, chainID, keyAgentRegistry)
	if err != nil {
		return fail(err)
	}

	st, err := readRewardsState(ctx, client, payout, identity, id, key.Address(), named)
	if err != nil {
		return fail(err)
	}
	steps, err := planRewardsSteps(st, id, amount, signerSpendPolicy.rewardsMerchants[id.String()])
	if err != nil {
		return fail(err)
	}

	auth := transactOpts(ctx, key, big.NewInt(chainID))
	txs := []struct {
		to    common.Address
		write merchantWrite
		args  []any
	}{
		{payout, merchantWrite{abi: rewardsPayoutABI, method: "proposeRewardsWallet"}, []any{id, st.wallet}},
		{payout, merchantWrite{abi: rewardsPayoutABI, method: "acceptRewardsWallet"}, []any{id}},
		{st.usdc, merchantWrite{abi: usdcABI, method: "approve"}, []any{payout, amount}},
	}
	for i, tx := range txs {
		if steps[i].Status != rewardsSent {
			continue
		}
		tx.write.tool = "setup_rewards_wallet " + steps[i].Step
		tx.write.reverts = rewardsReverts
		tx.write.advice = "check: does " + st.from.Hex() + " have ETH for gas on this chain? A Privy wallet also needs signer policy v3 made with --rewards-merchant-id " + id.String()
		hash, err := tx.write.transact(ctx, client, tx.to, auth, tx.args...)
		if err != nil {
			return fail(rewardsStepError(steps[:i], err))
		}
		steps[i].TxHash = hash
	}

	if steps[2].Status == rewardsSent {
		st.allowance = amount
	}
	return setupRewardsWalletOutput{
		Wallet:         st.wallet.Hex(),
		PayoutContract: payout.Hex(),
		Steps:          steps,
		BalanceUSDC:    st.balance.String(),
		AllowanceUSDC:  st.allowance.String(),
		NextStep:       rewardsNextStep(st, steps, id, amount, payout),
	}, nil
}

var decimalDigits = regexp.MustCompile(`^[0-9]+$`)

func parseApproveUSDC(s string) (*big.Int, error) {
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || !decimalDigits.MatchString(s) || n < 1 {
		return nil, fmt.Errorf("invalid approve_usdc %q: pass USDC base units as a decimal string, at least \"1\" (\"1000000\" = 1 USDC)", s)
	}
	return big.NewInt(n), nil
}

// parseRewardsWallet returns the zero address when no wallet is named.
func parseRewardsWallet(s string) (common.Address, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return common.Address{}, nil
	}
	if !common.IsHexAddress(s) {
		return common.Address{}, fmt.Errorf("invalid wallet %q: want a 0x-prefixed 20-byte hex address", s)
	}
	a := common.HexToAddress(s)
	if a == (common.Address{}) {
		return common.Address{}, errors.New("invalid wallet: the zero address cannot be a rewards wallet")
	}
	return a, nil
}

type rewardsState struct {
	from, owner, wallet common.Address
	usdc                common.Address
	omitted             bool           // the caller named no wallet, so wallet is from
	bound               common.Address // the merchant's rewards wallet, zero if none
	pending             common.Address // the merchant's live proposal, zero if none
	walletBound         bool           // to walletMerchant, which may be another merchant
	walletMerchant      *big.Int
	allowance, balance  *big.Int
}

func (st rewardsState) isOther(a common.Address) bool {
	return a != (common.Address{}) && a != st.from
}

// readRewardsState reads everything the steps depend on. named is the zero address when the caller
// named no wallet.
func readRewardsState(ctx context.Context, client *ethclient.Client, payout, identity common.Address, id *big.Int, from, named common.Address) (rewardsState, error) {
	st := rewardsState{from: from, wallet: named, omitted: named == (common.Address{})}
	read := func(to common.Address, a abi.ABI, method string, args ...any) ([]any, error) {
		var out []any
		if err := bind.NewBoundContract(to, a, client, client, client).Call(&bind.CallOpts{Context: ctx}, &out, method, args...); err != nil {
			return nil, fmt.Errorf("read %s on %s, nothing was sent: %w", method, to.Hex(), err)
		}
		return out, nil
	}
	readAddress := func(to common.Address, a abi.ABI, method string, args ...any) (common.Address, error) {
		out, err := read(to, a, method, args...)
		if err != nil {
			return common.Address{}, err
		}
		return out[0].(common.Address), nil
	}

	var err error
	if st.owner, err = readAddress(identity, identityRegistryABI, "ownerOf", id); err != nil {
		if _, missing := nonexistentToken.lookupErr(err); missing {
			return st, fmt.Errorf("merchant %s does not exist on this chain; nothing was sent", id)
		}
		return st, err
	}
	if st.usdc, err = readAddress(payout, rewardsPayoutABI, "usdc"); err != nil {
		return st, err
	}
	if st.bound, err = readAddress(payout, rewardsPayoutABI, "rewardsWalletOf", id); err != nil {
		return st, err
	}
	if st.pending, err = readAddress(payout, rewardsPayoutABI, "pendingRewardsWalletOf", id); err != nil {
		return st, err
	}
	if st.omitted {
		st.wallet = from
	}

	out, err := read(payout, rewardsPayoutABI, "merchantOfWallet", st.wallet)
	if err != nil {
		return st, err
	}
	st.walletBound, st.walletMerchant = out[0].(bool), out[1].(*big.Int)
	if out, err = read(st.usdc, usdcABI, "allowance", st.wallet, payout); err != nil {
		return st, err
	}
	st.allowance = out[0].(*big.Int)
	if out, err = read(st.usdc, usdcABI, "balanceOf", st.wallet); err != nil {
		return st, err
	}
	st.balance = out[0].(*big.Int)
	return st, nil
}

var nonexistentToken = newRevertTable(map[string]string{"ERC721NonexistentToken(uint256)": ""})

// planRewardsSteps refuses, or says for each step if it is done, to be sent now, or waits for the
// wallet. listed: the merchant is in REWARDS_MERCHANT_IDS.
func planRewardsSteps(st rewardsState, id, amount *big.Int, listed bool) ([]rewardsStep, error) {
	bound := st.walletBound && st.walletMerchant.Cmp(id) == 0
	proposed := bound || st.pending == st.wallet
	approved := st.allowance.Cmp(amount) >= 0
	isOwner, isWallet := st.from == st.owner, st.from == st.wallet
	step := func(name string, done, canSend bool) rewardsStep {
		switch {
		case done:
			return rewardsStep{Step: name, Status: rewardsDone}
		case canSend:
			return rewardsStep{Step: name, Status: rewardsSent}
		}
		return rewardsStep{Step: name, Status: rewardsWaiting}
	}
	steps := []rewardsStep{
		step("propose", proposed, isOwner),
		step("accept", bound, isWallet),
		step("approve", approved, isWallet),
	}
	sends := slices.ContainsFunc(steps, func(s rewardsStep) bool { return s.Status == rewardsSent })
	switch {
	case st.walletBound && !bound:
		return nil, fmt.Errorf("wallet %s is already the rewards wallet of merchant %s, and a wallet serves one merchant only; nothing was sent. Pass a different address as wallet",
			st.wallet.Hex(), st.walletMerchant)
	case !isOwner && !isWallet:
		return nil, fmt.Errorf("this signer's key %s is neither the owner %s of merchant %s nor the wallet %s; nothing was sent. Run this tool with the owner's key or the wallet's key",
			st.from.Hex(), st.owner.Hex(), id, st.wallet.Hex())
	// Anyone can propose this wallet or transfer a merchant identity to it, so neither shows that its
	// operator wants to pay for that merchant.
	case sends && !listed:
		return nil, fmt.Errorf(rewardsNotListed, id, st.owner.Hex())
	case st.omitted && (st.isOther(st.bound) || st.isOther(st.pending)):
		return nil, otherWalletError(st, id)
	case !proposed && !isOwner:
		return nil, fmt.Errorf("wallet %s is not proposed yet; nothing was sent: the owner of merchant %s (%s) must run this tool first with wallet %[1]s",
			st.wallet.Hex(), id, st.owner.Hex())
	case st.omitted && sends:
		return nil, fmt.Errorf(rewardsOmitted, st.wallet.Hex(), id, st.owner.Hex(), amount)
	}
	return steps, nil
}

func otherWalletError(st rewardsState, id *big.Int) error {
	var is, until []string
	if w := st.bound.Hex(); st.isOther(st.bound) {
		is = append(is, "wallet "+w+" is the rewards wallet of merchant "+id.String())
		until = append(until, w+" stays the rewards wallet until that one accepts or "+w+" is cleared")
	}
	if w := st.pending.Hex(); st.isOther(st.pending) {
		is = append(is, "wallet "+w+" is proposed as the rewards wallet of merchant "+id.String())
		until = append(until, "the proposal for "+w+" stays open until "+w+" accepts it or the owner replaces or clears it")
	}
	return fmt.Errorf("%s, and this signer's wallet is %s; nothing was sent. Ask the user which wallet to use and pass it as wallet. Only the owner %s can propose another wallet, and %s",
		strings.Join(is, ", "), st.from.Hex(), st.owner.Hex(), strings.Join(until, ", and "))
}

// rewardsStepError adds what earlier steps of this call sent.
func rewardsStepError(before []rewardsStep, err error) error {
	var sent []string
	for _, s := range before {
		if s.TxHash != "" {
			sent = append(sent, s.Step+" (tx "+s.TxHash+")")
		}
	}
	if len(sent) == 0 {
		return fmt.Errorf("%w. It is safe to run setup_rewards_wallet again with the same input", err)
	}
	return fmt.Errorf("%w. This call already sent: %s. Run setup_rewards_wallet again with the same input: it is safe and continues from there; if the RPC node was behind, wait a few seconds first",
		err, strings.Join(sent, ", "))
}

func rewardsNextStep(st rewardsState, steps []rewardsStep, id, amount *big.Int, payout common.Address) string {
	more := ""
	if st.allowance.Cmp(amount) > 0 {
		more = fmt.Sprintf(rewardsNextMore, st.allowance)
	}
	if st.bound == st.wallet && st.pending != (common.Address{}) {
		more += fmt.Sprintf(rewardsNextPending, st.pending.Hex(), st.owner.Hex())
	}
	var calls []string
	if steps[1].Status == rewardsWaiting {
		calls = append(calls, fmt.Sprintf("acceptRewardsWallet(%s) on %s", id, payout.Hex()))
	}
	if steps[2].Status == rewardsWaiting {
		calls = append(calls, fmt.Sprintf("approve(%s, %s) on USDC %s", payout.Hex(), amount, st.usdc.Hex()))
	}
	if len(calls) > 0 {
		return fmt.Sprintf(rewardsNextWallet, st.wallet.Hex(), id, amount, strings.Join(calls, " and ")) + more
	}
	run := "run"
	if st.from != st.owner {
		run = "the owner " + st.owner.Hex() + ", not this signer, must run"
	}
	if missing := new(big.Int).Sub(amount, st.balance); missing.Sign() > 0 {
		return fmt.Sprintf(rewardsNextFund, missing, st.wallet.Hex(), run) + more
	}
	return fmt.Sprintf(rewardsNextReady, run) + more
}
