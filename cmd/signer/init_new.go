package main

import (
	"context"
	"fmt"

	"github.com/ethereum/go-ethereum/common"
)

var defaultNewKey = generateKeyHex

// storedAgentKey finds AGENT_PRIVATE_KEY in env file entries. A missing, empty or placeholder
// value counts as none.
func storedAgentKey(entries [][2]string) (value string, found bool) {
	for _, e := range entries {
		if e[0] == "AGENT_PRIVATE_KEY" && e[1] != "" && e[1] != keyPlaceholder {
			return e[1], true
		}
	}
	return "", false
}

// runInitNew is `init --new`: create a key, store it in the env file, print only the address. It
// never replaces a key that is already there.
func runInitNew(ctx context.Context, d initDeps, keychain bool) int {
	if keychain {
		fmt.Fprintln(d.errOut, "opensouk-signer init: --new with --keychain is not supported yet")
		return 2
	}
	envPath, err := envFilePath(d.lookup, d.home)
	if err != nil {
		fmt.Fprintf(d.errOut, "opensouk-signer init: %v\n", err)
		return 1
	}
	unlock, ok := lockInit(d, envPath)
	if !ok {
		return 1
	}
	defer unlock()
	path, existing, entries, ok := readInitEnvFile(d)
	if !ok {
		return 1
	}
	if cur, found := storedAgentKey(entries); found {
		if unexpandedRef.MatchString(cur) {
			fmt.Fprintf(d.errOut, "opensouk-signer init: AGENT_PRIVATE_KEY in %s is an unexpanded reference, not a key; nothing changed. Fix that setting in the file, then run init --new again.\n", path)
			return 1
		}
		_, addr, err := parseAgentKey(cur)
		if err != nil {
			fmt.Fprintf(d.errOut, "opensouk-signer init: AGENT_PRIVATE_KEY in %s is not a valid key (%v); nothing changed. Fix or remove that line, then run init --new again.\n", path, err)
			return 1
		}
		fmt.Fprintf(d.out, "wallet already set up: %s (key in %s); nothing changed\n", addr.Hex(), path)
		return 0
	}

	raw, err := d.newKey()
	if err != nil {
		fmt.Fprintln(d.errOut, "opensouk-signer init: could not create a key")
		return 1
	}
	hexKey, _, err := parseAgentKey(raw)
	if err != nil {
		fmt.Fprintln(d.errOut, "opensouk-signer init: could not create a key")
		return 1
	}
	merged, err := mergeEnvKey(existing, "AGENT_PRIVATE_KEY", hexKey, false)
	if err != nil {
		fmt.Fprintf(d.errOut, "opensouk-signer init: %v\n", err)
		return 1
	}
	if err := writeEnvFileAtomic(path, merged); err != nil {
		fmt.Fprintf(d.errOut, "opensouk-signer init: could not write %s: %v\n", path, err)
		return 1
	}

	addr, ok := readBackKey(d, hexKey)
	if !ok {
		fmt.Fprintf(d.errOut, "opensouk-signer init: %s does not hold the new key after writing; check that file before using this wallet\n", path)
		return 1
	}
	fmt.Fprintf(d.out, "created a new wallet: %s\n", addr.Hex())
	fmt.Fprintf(d.out, "stored AGENT_PRIVATE_KEY in %s\n", path)
	fmt.Fprintln(d.out, "this is the only copy of the key: back it up, and keep only small amounts in this wallet")
	fmt.Fprintln(d.out, "restart your MCP client so the signer picks it up")
	return 0
}

// readBackKey reads the env file again and returns the address of the stored key, only when it is
// the key that was written.
func readBackKey(d initDeps, want string) (common.Address, bool) {
	quiet := d
	quiet.errOut = discardWriter{}
	_, _, entries, ok := readInitEnvFile(quiet)
	if !ok {
		return common.Address{}, false
	}
	cur, found := storedAgentKey(entries)
	if !found {
		return common.Address{}, false
	}
	got, addr, err := parseAgentKey(cur)
	if err != nil || got != want {
		return common.Address{}, false
	}
	return addr, true
}

type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }
