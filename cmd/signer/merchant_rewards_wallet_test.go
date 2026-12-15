package main

import (
	"context"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

var (
	rwPayout   = common.HexToAddress("0x00000000000000000000000000000000000000A7")
	rwIdentity = common.HexToAddress("0x00000000000000000000000000000000000000A6")
	rwUSDC     = common.HexToAddress("0x00000000000000000000000000000000000000B1")
	rwPAR      = common.HexToAddress("0x00000000000000000000000000000000000000C1")
)

type rewardsTx struct {
	method string
	from   common.Address
	args   []any
	hash   string
}

// rewardsChain is a JSON-RPC node with the parts of MerchantRewardsPayout, the IdentityRegistry and
// USDC that setup_rewards_wallet touches. A transaction the contract would refuse fails its gas
// estimate with the contract's own error, as on a real node.
type rewardsChain struct {
	t  *testing.T
	mu sync.Mutex

	owner      map[string]common.Address
	bound      map[string]common.Address
	pending    map[string]common.Address
	proposer   map[string]common.Address
	merchantOf map[common.Address]string
	allowance  map[common.Address]*big.Int
	balance    map[common.Address]*big.Int

	sent     []rewardsTx
	requests int

	parUnset    bool   // the registry reverts AddressNotSet for every key
	lagOn       string // estimates of this method still see the state before the last transaction
	noReceiptOf string // transactions of this method are never reported as mined
	dropOn      string // the connection breaks on this RPC method
}

func newRewardsChain(t *testing.T) *rewardsChain {
	c := &rewardsChain{t: t,
		owner: map[string]common.Address{}, bound: map[string]common.Address{}, pending: map[string]common.Address{},
		proposer: map[string]common.Address{}, merchantOf: map[common.Address]string{},
		allowance: map[common.Address]*big.Int{}, balance: map[common.Address]*big.Int{}}
	srv := httptest.NewServer(http.HandlerFunc(c.serve))
	t.Cleanup(srv.Close)
	t.Setenv("BASE_RPC_URL", srv.URL)
	t.Setenv("CHAIN_ID", "84532")
	t.Setenv("AGENT_REGISTRY_ADDRESS", rwIdentity.Hex())
	t.Setenv("MERCHANT_REWARDS_PAYOUT_ADDRESS", rwPayout.Hex())
	t.Setenv("PROTOCOL_ADDRESS_REGISTRY", rwPAR.Hex())
	resetAddressCache()
	t.Cleanup(resetAddressCache)
	listRewardsMerchants(t, "4")
	return c
}

// listRewardsMerchants sets REWARDS_MERCHANT_IDS and loads it as a restart of the signer does.
func listRewardsMerchants(t *testing.T, ids string) {
	t.Helper()
	t.Setenv("REWARDS_MERCHANT_IDS", ids)
	p, err := spendPolicyFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	prev := signerSpendPolicy
	signerSpendPolicy = p
	t.Cleanup(func() { signerSpendPolicy = prev })
}

func (c *rewardsChain) bind(id string, w common.Address) { c.bound[id], c.merchantOf[w] = w, id }

func (c *rewardsChain) propose(id string, w common.Address) {
	c.pending[id], c.proposer[id] = w, c.owner[id]
}

func (c *rewardsChain) livePending(id string) common.Address {
	if c.proposer[id] != c.owner[id] {
		return common.Address{}
	}
	return c.pending[id]
}

type rpcRevert string // the custom error's signature

func (c *rewardsChain) decode(to common.Address, data []byte) (*abi.Method, []any, rpcRevert) {
	a := map[common.Address]*abi.ABI{rwPayout: &rewardsPayoutABI, rwIdentity: &identityRegistryABI, rwUSDC: &usdcABI, rwPAR: &parABI}[to]
	if a == nil {
		c.t.Errorf("call to unexpected contract %s", to)
		return nil, nil, "Unexpected()"
	}
	m, err := a.MethodById(data)
	if err != nil {
		c.t.Errorf("call to %s: %v", to, err)
		return nil, nil, "Unexpected()"
	}
	args, err := m.Inputs.Unpack(data[4:])
	if err != nil {
		c.t.Errorf("%s arguments: %v", m.Name, err)
		return nil, nil, "Unexpected()"
	}
	return m, args, ""
}

func (c *rewardsChain) view(to common.Address, data []byte) ([]byte, rpcRevert) {
	m, args, rev := c.decode(to, data)
	if rev != "" {
		return nil, rev
	}
	var out []any
	switch m.Name {
	case "getAddress":
		if c.parUnset {
			return nil, "AddressNotSet(bytes32)"
		}
		out = []any{rwPayout}
	case "ownerOf":
		o, ok := c.owner[args[0].(*big.Int).String()]
		if !ok {
			return nil, "ERC721NonexistentToken(uint256)"
		}
		out = []any{o}
	case "usdc":
		out = []any{rwUSDC}
	case "rewardsWalletOf":
		out = []any{c.bound[args[0].(*big.Int).String()]}
	case "pendingRewardsWalletOf":
		out = []any{c.livePending(args[0].(*big.Int).String())}
	case "merchantOfWallet":
		id, ok := c.merchantOf[args[0].(common.Address)]
		n, _ := new(big.Int).SetString("0"+id, 10)
		out = []any{ok, n}
	case "allowance":
		if args[1].(common.Address) != rwPayout {
			c.t.Errorf("allowance read for spender %s, want the payout contract", args[1])
		}
		out = []any{bigOrZero(c.allowance[args[0].(common.Address)])}
	case "balanceOf":
		out = []any{bigOrZero(c.balance[args[0].(common.Address)])}
	default:
		c.t.Errorf("unexpected read %s", m.Name)
	}
	b, err := m.Outputs.Pack(out...)
	if err != nil {
		c.t.Errorf("pack %s: %v", m.Name, err)
	}
	return b, ""
}

func bigOrZero(b *big.Int) *big.Int {
	if b == nil {
		return new(big.Int)
	}
	return b
}

// exec applies a transaction, or with dry set only says whether it would revert.
func (c *rewardsChain) exec(from, to common.Address, data []byte, dry bool) (*abi.Method, []any, rpcRevert) {
	m, args, rev := c.decode(to, data)
	if rev != "" {
		return nil, nil, rev
	}
	switch m.Name {
	case "proposeRewardsWallet":
		id, w := args[0].(*big.Int).String(), args[1].(common.Address)
		if from != c.owner[id] {
			return nil, nil, "NotMerchantOwner(uint256,address)"
		}
		if _, bound := c.merchantOf[w]; bound {
			return nil, nil, "WalletAlreadyBound(address,uint256)"
		}
		if !dry {
			c.propose(id, w)
		}
	case "acceptRewardsWallet":
		id := args[0].(*big.Int).String()
		p := c.livePending(id)
		if p == (common.Address{}) {
			return nil, nil, "NoPendingWallet(uint256)"
		}
		if from != p {
			return nil, nil, "NotPendingWallet(uint256,address)"
		}
		if !dry {
			delete(c.merchantOf, c.bound[id])
			delete(c.pending, id)
			c.bind(id, p)
		}
	case "approve":
		if args[0].(common.Address) != rwPayout {
			c.t.Errorf("approve names spender %s, want the payout contract", args[0])
		}
		if !dry {
			c.allowance[from] = args[1].(*big.Int)
		}
	default:
		c.t.Errorf("unexpected transaction %s", m.Name)
	}
	return m, args, ""
}

func (c *rewardsChain) serve(w http.ResponseWriter, r *http.Request) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.requests++
	var req struct {
		ID     any               `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	body, _ := io.ReadAll(r.Body)
	if err := json.Unmarshal(body, &req); err != nil {
		http.Error(w, "bad rpc", http.StatusBadRequest)
		return
	}
	if req.Method == c.dropOn {
		panic(http.ErrAbortHandler)
	}
	w.Header().Set("Content-Type", "application/json")
	reply := func(result any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}
	revert := func(sig rpcRevert) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "error": map[string]any{
			"code": 3, "message": "execution reverted",
			"data": hexutil.Encode(crypto.Keccak256([]byte(sig))[:4]) + strings.Repeat("00", 64)}})
	}
	marshalled := func(v interface{ MarshalJSON() ([]byte, error) }) {
		raw, _ := v.MarshalJSON()
		reply(json.RawMessage(raw))
	}
	var msg struct {
		From  common.Address `json:"from"`
		To    common.Address `json:"to"`
		Input hexutil.Bytes  `json:"input"`
	}
	switch req.Method {
	case "eth_call":
		_ = json.Unmarshal(req.Params[0], &msg)
		out, rev := c.view(msg.To, msg.Input)
		if rev != "" {
			revert(rev)
			return
		}
		reply(hexutil.Encode(out))
	case "eth_estimateGas":
		_ = json.Unmarshal(req.Params[0], &msg)
		m, _, rev := c.exec(msg.From, msg.To, msg.Input, true)
		if m != nil && m.Name == c.lagOn {
			rev = "NoPendingWallet(uint256)"
		}
		if rev != "" {
			revert(rev)
			return
		}
		reply("0x30d40")
	case "eth_sendRawTransaction":
		var raw string
		_ = json.Unmarshal(req.Params[0], &raw)
		var tx types.Transaction
		if err := tx.UnmarshalBinary(common.FromHex(raw)); err != nil {
			c.t.Errorf("decode raw tx: %v", err)
		}
		from, err := types.Sender(types.LatestSignerForChainID(big.NewInt(84532)), &tx)
		if err != nil {
			c.t.Errorf("sender: %v", err)
		}
		m, args, rev := c.exec(from, *tx.To(), tx.Data(), false)
		if rev != "" {
			revert(rev)
			return
		}
		c.sent = append(c.sent, rewardsTx{m.Name, from, args, tx.Hash().Hex()})
		reply(tx.Hash().Hex())
	case "eth_getTransactionReceipt":
		var h string
		_ = json.Unmarshal(req.Params[0], &h)
		for _, tx := range c.sent {
			if tx.hash == h && tx.method == c.noReceiptOf {
				reply(nil)
				return
			}
		}
		marshalled(&types.Receipt{Status: types.ReceiptStatusSuccessful, CumulativeGasUsed: 21000, TxHash: common.HexToHash(h),
			BlockHash: common.HexToHash("0x01"), BlockNumber: big.NewInt(1001), Logs: []*types.Log{}})
	case "eth_getBlockByNumber":
		marshalled(&types.Header{Number: big.NewInt(1000), Difficulty: big.NewInt(0), GasLimit: 30_000_000, BaseFee: big.NewInt(1_000_000)})
	case "eth_maxPriorityFeePerGas", "eth_gasPrice":
		reply("0x3b9aca00")
	case "eth_getTransactionCount":
		reply(hexutil.EncodeUint64(uint64(len(c.sent))))
	case "eth_getCode":
		reply("0x6001")
	case "eth_chainId":
		reply("0x14a34")
	default:
		c.t.Errorf("unexpected RPC method %s", req.Method)
		reply(nil)
	}
}

func (c *rewardsChain) methods() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []string
	for _, tx := range c.sent {
		out = append(out, tx.method)
	}
	return out
}

func rewardsKey(t *testing.T, seed byte) (Signer, common.Address) {
	t.Helper()
	k, err := crypto.ToECDSA(common.LeftPadBytes([]byte{seed}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := newLocalSigner(k)
	return s, s.Address()
}

// useSigner configures s for merchant 4 itself; useFallbackSigner only as the fallback key.
func useSigner(t *testing.T, s Signer) {
	t.Helper()
	useKeystore(t, &keystore{keys: map[string]Signer{"4": s}})
}

func useFallbackSigner(t *testing.T, s Signer) {
	t.Helper()
	useKeystore(t, &keystore{keys: map[string]Signer{}, fallback: s})
}

func useKeystore(t *testing.T, ks *keystore) {
	t.Helper()
	prev := signerKeys
	signerKeys = ks
	t.Cleanup(func() { signerKeys = prev })
}

const (
	rwReady = "the rewards wallet is ready: run pay_past_commission with dry_run true, show the user the preview, and confirm only if they agree"
	rwN     = "5000000"
)

func TestSetupRewardsWallet_States(t *testing.T) {
	ownerKey, owner := rewardsKey(t, 1)
	walletKey, wallet := rewardsKey(t, 2)
	strangerKey, _ := rewardsKey(t, 3)
	_, third := rewardsKey(t, 4)

	propose, accept, approve := "proposeRewardsWallet", "acceptRewardsWallet", "approve"
	mustRun := "the rewards wallet " + wallet.Hex() + " needs its own signer: a second signer process with that wallet's key, because one process uses one key per merchant id. " +
		"Its operator must set REWARDS_MERCHANT_IDS there to include 4. Then it must run setup_rewards_wallet with merchant_id 4, wallet " + wallet.Hex() +
		" and approve_usdc " + rwN + "; a wallet without this tool calls "
	callAccept := "acceptRewardsWallet(4) on " + rwPayout.Hex()
	callApprove := "approve(" + rwPayout.Hex() + ", " + rwN + ") on USDC " + rwUSDC.Hex()
	send := func(missing string, to common.Address) string {
		return "send at least " + missing + " USDC base units to the rewards wallet " + to.Hex() + " on this chain, then "
	}
	thenRun := "run pay_past_commission with dry_run true"
	ownerRuns := "the owner " + owner.Hex() + ", not this signer, must run pay_past_commission with dry_run true"
	omitted := func(w common.Address) []string {
		return []string{"wallet was omitted, so nothing was sent: this signer's own wallet is " + w.Hex() + " and the owner of merchant 4 is " + owner.Hex() +
			". Show the user this wallet and approve_usdc " + rwN + "; only if they agree, call again with wallet " + w.Hex()}
	}
	stillOpen := "; the proposal for " + third.Hex() + " is open: that wallet can still accept it and replace this one. The owner " + owner.Hex() +
		" can stop that by proposing another wallet; clearRewardsWallet removes the proposal too, but it also unbinds this wallet, and then no reward is paid until a wallet is bound again"
	notListed := []string{"merchant 4 is not in REWARDS_MERCHANT_IDS; nothing was sent. The operator of this signer, not the agent, must add it and restart the signer, " +
		"and only for a merchant whose reviewers this wallet should pay. Its owner on-chain is " + owner.Hex()}

	cases := []struct {
		name     string
		key      Signer
		fallback bool // the key is configured only as the fallback
		unlisted bool // REWARDS_MERCHANT_IDS names only merchant 7
		wallet   string
		setup    func(c *rewardsChain)
		sent     []string
		statuses string // propose accept approve
		next     string
		refusal  []string // parts of the error; nothing may be sent
	}{
		{name: "own wallet named, nothing set up", key: ownerKey, wallet: owner.Hex(),
			sent: []string{propose, accept, approve}, statuses: "sent sent sent", next: send(rwN, owner) + thenRun},
		{name: "own wallet named, the owner's key is the fallback", key: ownerKey, fallback: true, wallet: owner.Hex(),
			sent: []string{propose, accept, approve}, statuses: "sent sent sent", next: send(rwN, owner) + thenRun},
		{name: "omitted wallet, nothing set up", key: ownerKey, refusal: omitted(owner)},
		{name: "omitted wallet, own wallet pending", key: ownerKey,
			setup: func(c *rewardsChain) { c.propose("4", owner) }, refusal: omitted(owner)},
		{name: "omitted wallet, only the approval missing", key: ownerKey,
			setup: func(c *rewardsChain) { c.bind("4", owner) }, refusal: omitted(owner)},
		{name: "omitted wallet, pending wallet's own key", key: walletKey,
			setup: func(c *rewardsChain) { c.propose("4", wallet) }, refusal: omitted(wallet)},
		{name: "omitted wallet, nothing left to send", key: ownerKey,
			setup: func(c *rewardsChain) {
				c.bind("4", owner)
				c.allowance[owner], c.balance[owner] = big.NewInt(5000000), big.NewInt(5000000)
			},
			statuses: "done done done", next: rwReady},
		{name: "omitted wallet, another wallet bound", key: ownerKey,
			setup: func(c *rewardsChain) { c.bind("4", third) },
			refusal: []string{"wallet " + third.Hex() + " is the rewards wallet of merchant 4, and this signer's wallet is " + owner.Hex() +
				"; nothing was sent. Ask the user which wallet to use and pass it as wallet. Only the owner " + owner.Hex() +
				" can propose another wallet, and " + third.Hex() + " stays the rewards wallet until that one accepts or " + third.Hex() + " is cleared"}},
		{name: "omitted wallet, one other wallet bound and another pending", key: ownerKey,
			setup:   func(c *rewardsChain) { c.bind("4", third); c.propose("4", wallet) },
			refusal: []string{third.Hex() + " stays the rewards wallet", "the proposal for " + wallet.Hex() + " stays open"}},
		{name: "omitted wallet, another wallet bound and own wallet pending", key: ownerKey,
			setup:   func(c *rewardsChain) { c.bind("4", third); c.propose("4", owner) },
			refusal: []string{third.Hex(), "pass it as wallet"}},
		{name: "omitted wallet, another wallet pending", key: ownerKey,
			setup: func(c *rewardsChain) { c.propose("4", third) },
			refusal: []string{"wallet " + third.Hex() + " is proposed as the rewards wallet of merchant 4, and this signer's wallet is " + owner.Hex() +
				"; nothing was sent. Ask the user which wallet to use and pass it as wallet. Only the owner " + owner.Hex() +
				" can propose another wallet, and the proposal for " + third.Hex() + " stays open until " + third.Hex() + " accepts it or the owner replaces or clears it"}},
		{name: "omitted wallet, own wallet bound and another wallet pending", key: ownerKey,
			setup:   func(c *rewardsChain) { c.bind("4", owner); c.propose("4", third) },
			refusal: []string{third.Hex(), "stays open", "pass it as wallet"}},
		{name: "a former owner's proposal counts as absent", key: ownerKey, wallet: owner.Hex(),
			setup: func(c *rewardsChain) { c.pending["4"], c.proposer["4"] = third, third },
			sent:  []string{propose, accept, approve}, statuses: "sent sent sent", next: send(rwN, owner) + thenRun},
		{name: "named wallet replaces the bound one", key: ownerKey, wallet: owner.Hex(),
			setup: func(c *rewardsChain) { c.bind("4", third) },
			sent:  []string{propose, accept, approve}, statuses: "sent sent sent", next: send(rwN, owner) + thenRun},
		{name: "wallet bound, allowance too low", key: walletKey, wallet: wallet.Hex(),
			setup: func(c *rewardsChain) {
				c.bind("4", wallet)
				c.allowance[wallet], c.balance[wallet] = big.NewInt(4999999), big.NewInt(5000000)
			},
			sent: []string{approve}, statuses: "done done sent",
			next: "the rewards wallet is ready: " + ownerRuns + ", show the user the preview, and confirm only if they agree"},
		{name: "wallet bound, allowance above the amount", key: walletKey,
			setup: func(c *rewardsChain) {
				c.bind("4", wallet)
				c.allowance[wallet], c.balance[wallet] = big.NewInt(9000000), big.NewInt(4999999)
			},
			statuses: "done done done",
			next:     send("1", wallet) + ownerRuns + "; the payout contract may take 9000000 USDC base units from the wallet, more than approve_usdc"},
		{name: "own wallet bound to another merchant", key: ownerKey, wallet: owner.Hex(),
			setup:   func(c *rewardsChain) { c.bind("7", owner) },
			refusal: []string{owner.Hex(), "merchant 7", "one merchant", "nothing was sent"}},
		{name: "omitted wallet, own wallet bound to another merchant", key: ownerKey,
			setup:   func(c *rewardsChain) { c.bind("7", owner) },
			refusal: []string{owner.Hex(), "merchant 7", "one merchant"}},
		{name: "named wallet bound to another merchant", key: ownerKey, wallet: wallet.Hex(),
			setup:   func(c *rewardsChain) { c.bind("7", wallet) },
			refusal: []string{wallet.Hex(), "merchant 7", "one merchant"}},
		{name: "named wallet pending here but bound to another merchant", key: walletKey, wallet: wallet.Hex(),
			setup:   func(c *rewardsChain) { c.propose("4", wallet); c.bind("7", wallet) },
			refusal: []string{wallet.Hex(), "merchant 7", "one merchant"}},
		{name: "owner names another wallet", key: ownerKey, wallet: wallet.Hex(),
			sent: []string{propose}, statuses: "sent waiting waiting", next: mustRun + callAccept + " and " + callApprove},
		{name: "owner's fallback key names another wallet", key: ownerKey, fallback: true, wallet: wallet.Hex(),
			sent: []string{propose}, statuses: "sent waiting waiting", next: mustRun + callAccept + " and " + callApprove},
		{name: "owner names another wallet that is pending", key: ownerKey, wallet: wallet.Hex(),
			setup:    func(c *rewardsChain) { c.propose("4", wallet) },
			statuses: "done waiting waiting", next: mustRun + callAccept + " and " + callApprove},
		{name: "owner replaces the pending wallet", key: ownerKey, wallet: wallet.Hex(),
			setup: func(c *rewardsChain) { c.propose("4", third) },
			sent:  []string{propose}, statuses: "sent waiting waiting", next: mustRun + callAccept + " and " + callApprove},
		{name: "owner, other wallet approved more but not bound", key: ownerKey, wallet: wallet.Hex(),
			setup: func(c *rewardsChain) { c.allowance[wallet] = big.NewInt(5000001) },
			sent:  []string{propose}, statuses: "sent waiting done",
			next: mustRun + callAccept + "; the payout contract may take 5000001 USDC base units from the wallet, more than approve_usdc"},
		{name: "owner, other wallet bound but not approved", key: ownerKey, wallet: wallet.Hex(),
			setup:    func(c *rewardsChain) { c.bind("4", wallet) },
			statuses: "done done waiting", next: mustRun + callApprove},
		{name: "owner, other wallet complete", key: ownerKey, wallet: wallet.Hex(),
			setup: func(c *rewardsChain) {
				c.bind("4", wallet)
				c.allowance[wallet], c.balance[wallet] = big.NewInt(5000000), big.NewInt(6000000)
			},
			statuses: "done done done", next: rwReady},
		{name: "pending wallet's own key", key: walletKey, wallet: wallet.Hex(),
			setup: func(c *rewardsChain) { c.propose("4", wallet); c.bind("4", third) },
			sent:  []string{accept, approve}, statuses: "done sent sent", next: send(rwN, wallet) + ownerRuns},
		{name: "pending wallet's key is the fallback", key: walletKey, fallback: true, wallet: wallet.Hex(),
			setup: func(c *rewardsChain) { c.propose("4", wallet) },
			sent:  []string{accept, approve}, statuses: "done sent sent", next: send(rwN, wallet) + ownerRuns},

		{name: "not listed: the merchant was transferred to this wallet", key: ownerKey, unlisted: true, wallet: owner.Hex(), refusal: notListed},
		{name: "not listed: the merchant was transferred to the fallback key's wallet", key: ownerKey, fallback: true, unlisted: true, wallet: owner.Hex(), refusal: notListed},
		{name: "not listed: owner, wallet omitted", key: ownerKey, unlisted: true, refusal: notListed},
		{name: "not listed: owner, wallet omitted, another wallet bound", key: ownerKey, unlisted: true,
			setup: func(c *rewardsChain) { c.bind("4", third) }, refusal: notListed},
		{name: "not listed: owner, only the approval missing", key: ownerKey, unlisted: true, wallet: owner.Hex(),
			setup: func(c *rewardsChain) { c.bind("4", owner) }, refusal: notListed},
		{name: "not listed: owner names another wallet", key: ownerKey, unlisted: true, wallet: wallet.Hex(), refusal: notListed},
		{name: "not listed: proposed wallet's key", key: walletKey, unlisted: true, wallet: wallet.Hex(),
			setup: func(c *rewardsChain) { c.propose("4", wallet) }, refusal: notListed},
		{name: "not listed: proposed wallet's key, wallet omitted", key: walletKey, unlisted: true,
			setup: func(c *rewardsChain) { c.propose("4", wallet) }, refusal: notListed},
		{name: "not listed: proposed wallet's key is the fallback", key: walletKey, fallback: true, unlisted: true, wallet: wallet.Hex(),
			setup: func(c *rewardsChain) { c.propose("4", wallet) }, refusal: notListed},
		{name: "not listed: wallet bound but not approved", key: walletKey, unlisted: true, wallet: wallet.Hex(),
			setup: func(c *rewardsChain) { c.bind("4", wallet) }, refusal: notListed},
		{name: "not listed: wallet approved but not bound", key: walletKey, unlisted: true, wallet: wallet.Hex(),
			setup: func(c *rewardsChain) { c.propose("4", wallet); c.allowance[wallet] = big.NewInt(5000000) }, refusal: notListed},
		{name: "not listed: wallet not proposed", key: walletKey, unlisted: true, refusal: notListed},
		{name: "not listed: owner, nothing left to send", key: ownerKey, unlisted: true,
			setup: func(c *rewardsChain) {
				c.bind("4", owner)
				c.allowance[owner], c.balance[owner] = big.NewInt(5000000), big.NewInt(5000000)
			},
			statuses: "done done done", next: rwReady},
		{name: "not listed: owner, only the other wallet has steps left", key: ownerKey, unlisted: true, wallet: wallet.Hex(),
			setup:    func(c *rewardsChain) { c.propose("4", wallet) },
			statuses: "done waiting waiting", next: mustRun + callAccept + " and " + callApprove},
		{name: "not listed: wallet's key, nothing left to send", key: walletKey, unlisted: true, wallet: wallet.Hex(),
			setup: func(c *rewardsChain) {
				c.bind("4", wallet)
				c.allowance[wallet], c.balance[wallet] = big.NewInt(5000000), big.NewInt(5000000)
			},
			statuses: "done done done", next: "the rewards wallet is ready: " + ownerRuns + ", show the user the preview, and confirm only if they agree"},

		{name: "named wallet bound, another wallet pending", key: ownerKey, wallet: owner.Hex(),
			setup: func(c *rewardsChain) {
				c.bind("4", owner)
				c.propose("4", third)
				c.allowance[owner], c.balance[owner] = big.NewInt(5000000), big.NewInt(5000000)
			},
			statuses: "done done done", next: rwReady + stillOpen},
		{name: "named wallet bound but not approved, another wallet pending", key: ownerKey, wallet: wallet.Hex(),
			setup:    func(c *rewardsChain) { c.bind("4", wallet); c.propose("4", third) },
			statuses: "done done waiting", next: mustRun + callApprove + stillOpen},
		{name: "wallet's key before the owner proposed", key: walletKey,
			refusal: []string{"the owner of merchant 4", owner.Hex(), "must run this tool first with wallet " + wallet.Hex(), "nothing was sent"}},
		{name: "wallet's key while another wallet is pending", key: walletKey, wallet: wallet.Hex(),
			setup:   func(c *rewardsChain) { c.propose("4", third) },
			refusal: []string{"the owner of merchant 4", "must run this tool first with wallet " + wallet.Hex()}},
		{name: "key is neither owner nor wallet", key: strangerKey, wallet: wallet.Hex(),
			setup:   func(c *rewardsChain) { c.propose("4", wallet) },
			refusal: []string{"neither", owner.Hex(), wallet.Hex(), "nothing was sent"}},
		{name: "key is neither, although all is done", key: strangerKey, wallet: wallet.Hex(),
			setup:   func(c *rewardsChain) { c.bind("4", wallet); c.allowance[wallet] = big.NewInt(5000000) },
			refusal: []string{"neither"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c := newRewardsChain(t)
			c.owner["4"], c.owner["7"] = owner, third
			if tc.setup != nil {
				tc.setup(c)
			}
			if useSigner(t, tc.key); tc.fallback {
				useFallbackSigner(t, tc.key)
			}
			if tc.unlisted {
				listRewardsMerchants(t, "7")
			}

			_, out, err := handleSetupRewardsWallet(t.Context(), nil, setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: rwN, Wallet: tc.wallet})
			if got := c.methods(); !slices.Equal(got, tc.sent) {
				t.Errorf("sent %v, want %v", got, tc.sent)
			}
			if tc.refusal != nil {
				if err == nil {
					t.Fatalf("want a refusal, got %+v", out)
				}
				for _, part := range tc.refusal {
					if !strings.Contains(err.Error(), part) {
						t.Errorf("refusal %q misses %q", err, part)
					}
				}
				if tc.unlisted && err.Error() != tc.refusal[0] {
					t.Errorf("refusal\n got %q\nwant %q", err, tc.refusal[0])
				}
				return
			}
			if err != nil {
				t.Fatalf("setup_rewards_wallet: %v", err)
			}
			var names, statuses []string
			hashes := 0
			for _, s := range out.Steps {
				names, statuses = append(names, s.Step), append(statuses, s.Status)
				if (s.TxHash != "") != (s.Status == "sent") {
					t.Errorf("step %+v: tx_hash must be set exactly when the step was sent", s)
				}
				if s.TxHash != "" {
					if hashes < len(c.sent) && c.sent[hashes].hash != s.TxHash {
						t.Errorf("step %s reports %s, the chain got %s", s.Step, s.TxHash, c.sent[hashes].hash)
					}
					hashes++
				}
			}
			if strings.Join(names, " ") != "propose accept approve" || strings.Join(statuses, " ") != tc.statuses {
				t.Errorf("steps %v are %v, want propose accept approve: %s", names, statuses, tc.statuses)
			}
			if out.NextStep != tc.next {
				t.Errorf("next_step\n got %q\nwant %q", out.NextStep, tc.next)
			}
			want := tc.key.Address()
			if tc.wallet != "" {
				want = common.HexToAddress(tc.wallet)
			}
			if out.Wallet != want.Hex() || out.BalanceUSDC != bigOrZero(c.balance[want]).String() {
				t.Errorf("wallet %s with balance %s, want %s with %s", out.Wallet, out.BalanceUSDC, want, bigOrZero(c.balance[want]))
			}
			if out.PayoutContract != rwPayout.Hex() {
				t.Errorf("payout_contract %q, want %s", out.PayoutContract, rwPayout)
			}
			if got := bigOrZero(c.allowance[want]).String(); out.AllowanceUSDC != got {
				t.Errorf("allowance_usdc %s, on-chain it is %s", out.AllowanceUSDC, got)
			}
		})
	}
}

// With REWARDS_MERCHANT_IDS unset, no merchant is allowed.
func TestSetupRewardsWallet_NoListSendsNothing(t *testing.T) {
	c := newRewardsChain(t)
	key, owner := rewardsKey(t, 1)
	c.owner["4"] = owner
	useSigner(t, key)
	listRewardsMerchants(t, "")
	_, _, err := handleSetupRewardsWallet(t.Context(), nil, setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: rwN, Wallet: owner.Hex()})
	if err == nil || !strings.Contains(err.Error(), "merchant 4 is not in REWARDS_MERCHANT_IDS; nothing was sent") || len(c.methods()) != 0 {
		t.Fatalf("err = %v, sent %v", err, c.methods())
	}
}

func TestSetupRewardsWallet_RunTwiceSendsNothing(t *testing.T) {
	c := newRewardsChain(t)
	key, owner := rewardsKey(t, 1)
	c.owner["4"] = owner
	useSigner(t, key)
	in := setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: rwN, Wallet: owner.Hex()}
	if _, _, err := handleSetupRewardsWallet(t.Context(), nil, in); err != nil {
		t.Fatal(err)
	}
	if got := len(c.methods()); got != 3 {
		t.Fatalf("first run sent %d transactions, want 3", got)
	}
	_, out, err := handleSetupRewardsWallet(t.Context(), nil, in)
	if err != nil {
		t.Fatal(err)
	}
	if got := c.methods(); len(got) != 3 {
		t.Fatalf("second run sent %v", got[3:])
	}
	for _, s := range out.Steps {
		if s.Status != "done" || s.TxHash != "" {
			t.Errorf("second run reports %+v, want done without a tx_hash", s)
		}
	}
}

func TestSetupRewardsWallet_ApprovesExactAmount(t *testing.T) {
	for _, amount := range []string{"1", "5000000", "9223372036854775807"} {
		c := newRewardsChain(t)
		key, owner := rewardsKey(t, 1)
		c.owner["4"] = owner
		useSigner(t, key)
		if _, _, err := handleSetupRewardsWallet(t.Context(), nil, setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: amount, Wallet: owner.Hex()}); err != nil {
			t.Fatal(err)
		}
		last := c.sent[len(c.sent)-1]
		if last.method != "approve" || last.args[0] != rwPayout || last.args[1].(*big.Int).String() != amount {
			t.Errorf("approve_usdc %s: last transaction %s%v, want approve(%s, %s)", amount, last.method, last.args, rwPayout, amount)
		}
	}
}

func TestSetupRewardsWallet_RefusesOnTurnkeyAndCDP(t *testing.T) {
	_, addr := rewardsKey(t, 1)
	for name, s := range map[string]interface {
		Signer
		agentAuthUnavailable
	}{"turnkey": &turnkeySigner{addr: addr}, "cdp": &cdpSigner{addr: addr}} {
		t.Run(name, func(t *testing.T) {
			c := newRewardsChain(t)
			c.owner["4"] = addr
			useSigner(t, s)
			_, _, err := handleSetupRewardsWallet(t.Context(), nil, setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: rwN})
			if err == nil || !strings.Contains(err.Error(), s.agentAuthRefusal().Error()) || !strings.Contains(err.Error(), "nothing was sent") {
				t.Fatalf("err = %v, want the provider's merchant-tool refusal", err)
			}
			if c.requests != 0 {
				t.Fatalf("%d RPC requests before the refusal, want 0", c.requests)
			}
		})
	}
	for _, s := range []Signer{&localSigner{}, &kmsSigner{}, &privySigner{}} {
		if _, refuses := s.(agentAuthUnavailable); refuses {
			t.Errorf("%T would be refused", s)
		}
	}
}

func TestSetupRewardsWallet_RefusesBadInputBeforeAnyRPC(t *testing.T) {
	c := newRewardsChain(t)
	key, owner := rewardsKey(t, 1)
	c.owner["4"] = owner
	useSigner(t, key)
	for _, tc := range []struct {
		in   setupRewardsWalletInput
		want string
	}{
		{setupRewardsWalletInput{MerchantID: "x", ApproveUSDC: "1"}, "merchant_id"},
		{setupRewardsWalletInput{MerchantID: "18446744073709551616", ApproveUSDC: "1"}, "merchant_id"},
		{setupRewardsWalletInput{MerchantID: "4"}, "approve_usdc"},
		{setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: "0"}, "approve_usdc"},
		{setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: "-1"}, "approve_usdc"},
		{setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: "+1"}, "approve_usdc"},
		{setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: "1.5"}, "approve_usdc"},
		{setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: "1e6"}, "approve_usdc"},
		{setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: "0x10"}, "approve_usdc"},
		{setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: "9223372036854775808"}, "approve_usdc"},
		{setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: "1", Wallet: "0x1234"}, "wallet"},
		{setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: "1", Wallet: "vitalik.eth"}, "wallet"},
		{setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: "1", Wallet: common.Address{}.Hex()}, "zero address"},
	} {
		_, _, err := handleSetupRewardsWallet(t.Context(), nil, tc.in)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%+v: err = %v, want it to name %s", tc.in, err, tc.want)
		}
	}
	if c.requests != 0 {
		t.Errorf("%d RPC requests, want 0", c.requests)
	}
}

func TestSetupRewardsWallet_UnknownMerchant(t *testing.T) {
	c := newRewardsChain(t)
	key, _ := rewardsKey(t, 1)
	useSigner(t, key)
	_, _, err := handleSetupRewardsWallet(t.Context(), nil, setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: rwN})
	if err == nil || !strings.Contains(err.Error(), "merchant 4 does not exist on this chain") || len(c.methods()) != 0 {
		t.Fatalf("err = %v, sent %v", err, c.methods())
	}
}

func TestSetupRewardsWallet_NoPayoutContract(t *testing.T) {
	c := newRewardsChain(t)
	key, owner := rewardsKey(t, 1)
	c.owner["4"], c.parUnset = owner, true
	useSigner(t, key)
	t.Setenv("MERCHANT_REWARDS_PAYOUT_ADDRESS", "")
	_, _, err := handleSetupRewardsWallet(t.Context(), nil, setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: rwN})
	if err == nil || err.Error() != "commission on past purchases is not available yet on this chain" {
		t.Fatalf("err = %v", err)
	}
}

// The RPC node that estimates the next step may not have the block that mined the last one.
func TestSetupRewardsWallet_LaggingNodeAfterPropose(t *testing.T) {
	c := newRewardsChain(t)
	key, owner := rewardsKey(t, 1)
	c.owner["4"], c.lagOn = owner, "acceptRewardsWallet"
	useSigner(t, key)
	in := setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: rwN, Wallet: owner.Hex()}
	_, _, err := handleSetupRewardsWallet(t.Context(), nil, in)
	if got := c.methods(); !slices.Equal(got, []string{"proposeRewardsWallet"}) {
		t.Fatalf("sent %v, want only the proposal", got)
	}
	if err == nil {
		t.Fatal("want an error")
	}
	for _, part := range []string{"accept", "propose (tx " + c.sent[0].hash + ")", "again with the same input", "safe", "continues from there"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q misses %q", err, part)
		}
	}

	c.lagOn = ""
	_, out, err := handleSetupRewardsWallet(t.Context(), nil, in)
	if err != nil {
		t.Fatalf("second run: %v", err)
	}
	if got := c.methods(); !slices.Equal(got, []string{"proposeRewardsWallet", "acceptRewardsWallet", "approve"}) {
		t.Fatalf("both runs sent %v (%+v)", got, out)
	}
}

// A transaction that was broadcast but not seen mined must be named too.
func TestSetupRewardsWallet_NamesAnUnconfirmedTransaction(t *testing.T) {
	c := newRewardsChain(t)
	key, owner := rewardsKey(t, 1)
	c.owner["4"], c.noReceiptOf = owner, "acceptRewardsWallet"
	useSigner(t, key)
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	_, _, err := handleSetupRewardsWallet(ctx, nil, setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: rwN, Wallet: owner.Hex()})
	if got := c.methods(); !slices.Equal(got, []string{"proposeRewardsWallet", "acceptRewardsWallet"}) {
		t.Fatalf("sent %v", got)
	}
	if err == nil {
		t.Fatal("want an error")
	}
	for _, part := range []string{"propose (tx " + c.sent[0].hash + ")", c.sent[1].hash, "again with the same input"} {
		if !strings.Contains(err.Error(), part) {
			t.Errorf("error %q misses %q", err, part)
		}
	}
}

// BASE_RPC_URL often carries an API key, and a tool error goes to the agent.
func TestSetupRewardsWallet_ErrorsHideTheRPCURL(t *testing.T) {
	key, owner := rewardsKey(t, 1)
	for name, tc := range map[string]struct{ dropOn, url string }{
		"dial": {url: "http://[::1/v2/SECRETKEY123"},
		"read": {dropOn: "eth_call"},
		"send": {dropOn: "eth_sendRawTransaction"},
	} {
		t.Run(name, func(t *testing.T) {
			c := newRewardsChain(t)
			c.owner["4"], c.dropOn = owner, tc.dropOn
			useSigner(t, key)
			url := tc.url
			if url == "" {
				url = os.Getenv("BASE_RPC_URL") + "/v2/SECRETKEY123"
			}
			t.Setenv("BASE_RPC_URL", url)
			_, _, err := handleSetupRewardsWallet(t.Context(), nil, setupRewardsWalletInput{MerchantID: "4", ApproveUSDC: rwN, Wallet: owner.Hex()})
			if err == nil || strings.Contains(err.Error(), "SECRETKEY123") || !strings.Contains(err.Error(), rpcURLMask) {
				t.Fatalf("err = %v, want the RPC URL replaced by %s", err, rpcURLMask)
			}
		})
	}
}

// Selectors from the compiled contracts (forge inspect MerchantRewardsPayout methodIdentifiers) and
// the ERC-20 standard.
func TestRewardsWalletABIs_Selectors(t *testing.T) {
	for _, tc := range []struct {
		a             *abi.ABI
		method, hexID string
	}{
		{&rewardsPayoutABI, "proposeRewardsWallet", "0x9ad71645"},
		{&rewardsPayoutABI, "acceptRewardsWallet", "0x6283238f"},
		{&rewardsPayoutABI, "rewardsWalletOf", "0x180849fa"},
		{&rewardsPayoutABI, "pendingRewardsWalletOf", "0xf4c94708"},
		{&rewardsPayoutABI, "merchantOfWallet", "0x001b5b92"},
		{&rewardsPayoutABI, "usdc", "0x3e413bee"},
		{&usdcABI, "approve", "0x095ea7b3"},
		{&usdcABI, "allowance", "0xdd62ed3e"},
		{&usdcABI, "balanceOf", "0x70a08231"},
	} {
		if got := hexutil.Encode(tc.a.Methods[tc.method].ID); got != tc.hexID {
			t.Errorf("%s selector %s, want %s", tc.method, got, tc.hexID)
		}
	}
}
