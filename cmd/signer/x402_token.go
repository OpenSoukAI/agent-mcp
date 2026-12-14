package main

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"

	"github.com/ethereum/go-ethereum"
	"github.com/ethereum/go-ethereum/accounts/abi"
	"github.com/ethereum/go-ethereum/common"
)

var tokenReadABI = func() abi.ABI {
	a, err := abi.JSON(strings.NewReader(`[
		{"inputs":[],"name":"usdc","outputs":[{"name":"","type":"address"}],"stateMutability":"view","type":"function"},
		{"inputs":[],"name":"name","outputs":[{"name":"","type":"string"}],"stateMutability":"view","type":"function"}]`))
	if err != nil {
		panic(err)
	}
	return a
}()

var (
	routerTokenMu    sync.Mutex
	routerTokenCache = map[string]common.Address{} // "<chainID>|<router>"
)

// routerToken is SplitRouter.usdc(), the only token the facilitator counts an external payment in.
// On Base mainnet it must be Circle's USDC.
func routerToken(ctx context.Context, c paymentChain, chainID int64, router common.Address) (common.Address, error) {
	key := strconv.FormatInt(chainID, 10) + "|" + router.Hex()
	routerTokenMu.Lock()
	cached, ok := routerTokenCache[key]
	routerTokenMu.Unlock()
	if ok {
		return cached, nil
	}
	data, err := tokenReadABI.Pack("usdc")
	if err != nil {
		return common.Address{}, err
	}
	out, err := c.CallContract(ctx, ethereum.CallMsg{To: &router, Data: data}, nil)
	if err != nil {
		return common.Address{}, fmt.Errorf("read SplitRouter %s usdc(): %w", router.Hex(), err)
	}
	vals, err := tokenReadABI.Unpack("usdc", out)
	if err != nil || len(vals) != 1 {
		return common.Address{}, fmt.Errorf("read SplitRouter %s usdc(): unexpected result", router.Hex())
	}
	token, _ := vals[0].(common.Address)
	if token == (common.Address{}) {
		return common.Address{}, fmt.Errorf("SplitRouter %s has no payment token", router.Hex())
	}
	if chainID == 8453 && token != baseUSDC {
		return common.Address{}, fmt.Errorf("SplitRouter %s pays in %s, not Base USDC %s", router.Hex(), token.Hex(), baseUSDC.Hex())
	}
	routerTokenMu.Lock()
	routerTokenCache[key] = token
	routerTokenMu.Unlock()
	return token, nil
}

// tokenName is the token's name(), the EIP-712 domain name of USDC-style tokens.
func tokenName(ctx context.Context, c paymentChain, token common.Address) (string, error) {
	data, err := tokenReadABI.Pack("name")
	if err != nil {
		return "", err
	}
	out, err := c.CallContract(ctx, ethereum.CallMsg{To: &token, Data: data}, nil)
	if err != nil {
		return "", fmt.Errorf("read token %s name(): %w", token.Hex(), err)
	}
	vals, err := tokenReadABI.Unpack("name", out)
	if err != nil || len(vals) != 1 {
		return "", fmt.Errorf("read token %s name(): unexpected result", token.Hex())
	}
	name, _ := vals[0].(string)
	if name == "" {
		return "", errors.New("the merchant's 402 names no EIP-712 domain and the token's name() is empty")
	}
	return name, nil
}
