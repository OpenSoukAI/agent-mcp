package main

import (
	"context"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/common/hexutil"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

var idRegistry = common.HexToAddress("0x00000000000000000000000000000000000000e1")

// idWorld is a registry on a stub chain plus the two backend routes the tool uses.
type idWorld struct {
	t      *testing.T
	wallet common.Address

	mu          sync.Mutex
	owned       int64
	noETH       bool
	inFlight    bool
	foreignLog  bool // the mint's Transfer log comes from another contract
	known       string
	regStatus   int
	sent        []string // selectors
	registered  []float64
	ownerLooked string
}

func newIDWorld(t *testing.T) *idWorld {
	k, err := crypto.GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	prev := signerKeys
	signerKeys = &keystore{fallback: newLocalSigner(k)}
	t.Cleanup(func() { signerKeys = prev })
	w := &idWorld{t: t, wallet: signerKeys.fallback.Address(), regStatus: http.StatusCreated, known: `{"agents":[]}`}
	srv := httptest.NewServer(http.HandlerFunc(w.serve))
	t.Cleanup(srv.Close)
	t.Setenv("BASE_RPC_URL", srv.URL+"/rpc")
	t.Setenv("CHAIN_ID", "84532")
	t.Setenv("REFERRER_API_URL", srv.URL)
	t.Setenv("AGENT_REGISTRY_ADDRESS", idRegistry.Hex())
	resetAddressCache()
	t.Cleanup(resetAddressCache)
	return w
}

func (w *idWorld) serve(rw http.ResponseWriter, r *http.Request) {
	w.mu.Lock()
	defer w.mu.Unlock()
	rw.Header().Set("Content-Type", "application/json")
	body, _ := io.ReadAll(r.Body)
	switch r.URL.Path {
	case "/v1/agent/register":
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		if r.Header.Get(agentSignatureHeader) == "" {
			w.t.Error("registration is not signed")
		}
		id, _ := m["agent_id"].(float64)
		w.registered = append(w.registered, id)
		rw.WriteHeader(w.regStatus)
		_, _ = rw.Write([]byte(`{"error":"stub"}`))
		return
	case "/v1/agent":
		w.ownerLooked = r.URL.Query().Get("owner")
		_, _ = rw.Write([]byte(w.known))
		return
	}
	var req struct {
		ID     any               `json:"id"`
		Method string            `json:"method"`
		Params []json.RawMessage `json:"params"`
	}
	_ = json.Unmarshal(body, &req)
	reply := func(v any) {
		_ = json.NewEncoder(rw).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": v})
	}
	marshalled := func(v interface{ MarshalJSON() ([]byte, error) }) {
		raw, _ := v.MarshalJSON()
		reply(json.RawMessage(raw))
	}
	switch req.Method {
	case "eth_call":
		reply(hexutil.Encode(common.LeftPadBytes(big.NewInt(w.owned).Bytes(), 32)))
	case "eth_getBalance":
		if w.noETH {
			reply("0x0")
			return
		}
		reply("0x2386f26fc10000")
	case "eth_getTransactionCount":
		if w.inFlight && strings.Contains(string(req.Params[1]), "pending") {
			reply("0x1")
			return
		}
		reply("0x0")
	case "eth_estimateGas":
		reply("0x30d40")
	case "eth_sendRawTransaction":
		var raw string
		_ = json.Unmarshal(req.Params[0], &raw)
		var tx types.Transaction
		if err := tx.UnmarshalBinary(common.FromHex(raw)); err != nil {
			w.t.Errorf("decode tx: %v", err)
		}
		if *tx.To() != idRegistry || tx.Value().Sign() != 0 {
			w.t.Errorf("tx to %s value %s", tx.To(), tx.Value())
		}
		w.sent = append(w.sent, hexutil.Encode(tx.Data()))
		w.owned++
		reply(tx.Hash().Hex())
	case "eth_getTransactionReceipt":
		var h string
		_ = json.Unmarshal(req.Params[0], &h)
		from := idRegistry
		if w.foreignLog {
			from = common.HexToAddress("0x00000000000000000000000000000000000000e2")
		}
		marshalled(&types.Receipt{Status: 1, TxHash: common.HexToHash(h), BlockHash: common.HexToHash("0x01"), BlockNumber: big.NewInt(2),
			Logs: []*types.Log{{Address: from, TxHash: common.HexToHash(h), Topics: []common.Hash{
				erc721TransferTopic, {}, common.BytesToHash(w.wallet.Bytes()), common.BigToHash(big.NewInt(4711))}}}})
	case "eth_getBlockByNumber":
		marshalled(&types.Header{Number: big.NewInt(1), Difficulty: big.NewInt(0), GasLimit: 30_000_000, BaseFee: big.NewInt(1)})
	case "eth_maxPriorityFeePerGas", "eth_gasPrice":
		reply("0x1")
	case "eth_getCode":
		reply("0x6001")
	default:
		w.t.Errorf("unexpected RPC method %s", req.Method)
		reply(nil)
	}
}

func (w *idWorld) call(agentID string) (registerIdentityOutput, error) {
	_, out, err := handleRegisterIdentity(context.Background(), nil, registerIdentityInput{AgentID: agentID})
	return out, err
}

func TestRegisterIdentity_MintsAndRegisters(t *testing.T) {
	w := newIDWorld(t)
	out, err := w.call("")
	if err != nil {
		t.Fatal(err)
	}
	if out.AgentID != "4711" || !out.Created || out.TxHash == "" || out.Registered != "created" || out.Wallet != w.wallet.Hex() {
		t.Fatalf("out %+v", out)
	}
	// register() of ERC-8004, the call the docs give for minting by hand.
	if len(w.sent) != 1 || w.sent[0] != hexutil.Encode(crypto.Keccak256([]byte("register()"))[:4]) {
		t.Fatalf("sent %v", w.sent)
	}
	if len(w.registered) != 1 || w.registered[0] != 4711 {
		t.Fatalf("registered %v", w.registered)
	}
}

func TestRegisterIdentity_FailedSyncSaysHowToFinish(t *testing.T) {
	w := newIDWorld(t)
	w.regStatus = http.StatusInternalServerError
	_, err := w.call("")
	if err == nil || !strings.Contains(err.Error(), "agent id 4711 was created") || !strings.Contains(err.Error(), "again with agent_id 4711") {
		t.Fatalf("err %v", err)
	}
	w.regStatus = http.StatusCreated
	out, err := w.call("4711")
	if err != nil || out.Created || out.AgentID != "4711" {
		t.Fatalf("out %+v err %v", out, err)
	}
	if len(w.sent) != 1 {
		t.Fatalf("%d mints", len(w.sent))
	}
}

func TestRegisterIdentity_NeverMintsASecond(t *testing.T) {
	for name, tc := range map[string]struct {
		owned int64
		known string
		id    string // "" = refused
	}{
		"one, known":       {1, `{"agents":[{"agent_id":9}]}`, "9"},
		"one, unknown":     {1, `{"agents":[]}`, ""},
		"two, one known":   {2, `{"agents":[{"agent_id":9}]}`, ""},
		"two, both known":  {2, `{"agents":[{"agent_id":9},{"agent_id":10}]}`, ""},
		"backend is broke": {1, `nope`, ""},
	} {
		t.Run(name, func(t *testing.T) {
			w := newIDWorld(t)
			w.owned, w.known, w.regStatus = tc.owned, tc.known, http.StatusConflict
			out, err := w.call("")
			if len(w.sent) != 0 {
				t.Fatal("minted a second identity")
			}
			if w.ownerLooked != w.wallet.Hex() {
				t.Fatalf("looked up owner %q", w.ownerLooked)
			}
			if tc.id == "" {
				if err == nil || !strings.Contains(err.Error(), "none was created") {
					t.Fatalf("err %v", err)
				}
				return
			}
			if err != nil || out.AgentID != tc.id || out.Created || out.Registered != "already_registered" {
				t.Fatalf("out %+v err %v", out, err)
			}
		})
	}
}

func TestRegisterIdentity_RefusesBeforeSending(t *testing.T) {
	for name, tc := range map[string]struct {
		set  func(*idWorld)
		want string
	}{
		"in flight": {func(w *idWorld) { w.inFlight = true }, "not mined yet"},
		"no ETH":    {func(w *idWorld) { w.noETH = true }, "has no ETH"},
		"no API":    {func(w *idWorld) { w.t.Setenv("REFERRER_API_URL", "") }, "REFERRER_API_URL"},
		"no key":    {func(*idWorld) { signerKeys = &keystore{keys: map[string]Signer{}} }, "AGENT_PRIVATE_KEY"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newIDWorld(t)
			tc.set(w)
			if _, err := w.call(""); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err %v", err)
			}
			if len(w.sent) != 0 {
				t.Fatal("a transaction was sent")
			}
		})
	}
}

func TestRegisterIdentity_IgnoresAnotherContractsLog(t *testing.T) {
	w := newIDWorld(t)
	w.foreignLog = true
	if _, err := w.call(""); err == nil || !strings.Contains(err.Error(), "Do not send another") {
		t.Fatalf("err %v", err)
	}
	if len(w.registered) != 0 {
		t.Fatal("registered an id from another contract's log")
	}
}

func TestRegisterIdentity_ProviderRefuses(t *testing.T) {
	w := newIDWorld(t)
	for _, s := range []Signer{&turnkeySigner{}, &privySigner{}, &cdpSigner{}} {
		signerKeys = &keystore{fallback: s}
		for _, id := range []string{"", "7"} {
			if _, err := w.call(id); err == nil || !strings.Contains(err.Error(), "SIGNER_BACKEND=local or kms") {
				t.Fatalf("%T: %v", s, err)
			}
		}
	}
	if len(w.sent)+len(w.registered) != 0 {
		t.Fatal("something was sent")
	}
}
