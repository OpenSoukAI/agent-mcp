package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/ethereum/go-ethereum/common"
)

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

// runInitNew is `init --new`: create a key, store it in the env file or, with keychain, the macOS
// Keychain, and print only the address. It never replaces or hides an existing setup: anything
// that could already supply a key makes it stop and write nothing.
func runInitNew(ctx context.Context, d initDeps, keychain bool) int {
	// At boot a value in the process environment beats the env file and the Keychain.
	for _, name := range []string{"AGENT_PRIVATE_KEY", "AGENT_KEYS", "SIGNER_BACKEND"} {
		v, ok := d.lookup(name)
		if !hasValue(v, ok) || (name == "SIGNER_BACKEND" && isLocalBackend(v)) {
			continue
		}
		fmt.Fprintf(d.errOut, "opensouk-signer init: %s is set in this environment; nothing changed\n", name)
		return 1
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
	envPlaceholder := false
	for _, e := range entries {
		switch {
		case e[0] == "AGENT_KEYS" && strings.TrimSpace(e[1]) != "",
			e[0] == "SIGNER_BACKEND" && strings.TrimSpace(e[1]) != "" && !isLocalBackend(e[1]):
			fmt.Fprintf(d.errOut, "opensouk-signer init: %s already sets %s; nothing changed\n", path, e[0])
			return 1
		case e[0] == "AGENT_PRIVATE_KEY" && (e[1] == "" || e[1] == keyPlaceholder):
			envPlaceholder = true
		}
	}

	// The Keychain is read on a Mac even without --keychain: the signer uses it at boot.
	var kcKey string
	if d.goos == "darwin" {
		keys, found, err := d.keychainRead(ctx, "AGENT_KEYS")
		if err != nil {
			fmt.Fprintf(d.errOut, "opensouk-signer init: could not check the Keychain: %v\n", err)
			return 1
		}
		if found && strings.TrimSpace(keys) != "" {
			fmt.Fprintf(d.errOut, "opensouk-signer init: the Keychain (service %s) already sets AGENT_KEYS; nothing changed\n", keychainService)
			return 1
		}
		cur, found, err := d.keychainRead(ctx, "AGENT_PRIVATE_KEY")
		if err != nil {
			fmt.Fprintf(d.errOut, "opensouk-signer init: could not check the Keychain: %v\n", err)
			return 1
		}
		if found && cur != "" && cur != keyPlaceholder {
			kcKey = cur
		}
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
		if fi, err := os.Stat(path); err == nil && d.goos != "windows" && fi.Mode().Perm()&0o077 != 0 {
			fmt.Fprintf(d.errOut, "opensouk-signer init: note: %s is open to other users and the signer refuses to start with it; run: chmod 600 %s\n", path, path)
		}
		return 0
	}
	if kcKey != "" {
		_, addr, err := parseAgentKey(kcKey)
		if err != nil {
			fmt.Fprintf(d.errOut, "opensouk-signer init: AGENT_PRIVATE_KEY in the Keychain (service %s) is not a valid key (%v); nothing changed. Fix or remove that item, then run init --new again.\n", keychainService, err)
			return 1
		}
		fmt.Fprintf(d.out, "wallet already set up: %s (key in the macOS Keychain); nothing changed\n", addr.Hex())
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
	var addr common.Address
	if keychain {
		if !storeKeychainKey(ctx, d, hexKey) {
			return 1
		}
		_, addr, _ = parseAgentKey(hexKey)
		if envPlaceholder {
			if err := removeEnvLine(path, existing); err != nil {
				fmt.Fprintf(d.errOut, "opensouk-signer init: warning: could not remove the empty AGENT_PRIVATE_KEY line from %s: %v\n", path, err)
			}
		}
	} else {
		merged, err := mergeEnvKey(existing, "AGENT_PRIVATE_KEY", hexKey, false)
		if err != nil {
			fmt.Fprintf(d.errOut, "opensouk-signer init: %v\n", err)
			return 1
		}
		if err := writeEnvFileAtomic(path, merged); err != nil {
			fmt.Fprintf(d.errOut, "opensouk-signer init: could not write %s: %v\n", path, err)
			return 1
		}
		if addr, ok = readBackKey(d, hexKey); !ok {
			fmt.Fprintf(d.errOut, "opensouk-signer init: %s does not hold the new key after writing; check that file before using this wallet\n", path)
			return 1
		}
	}
	fmt.Fprintf(d.out, "created a new wallet: %s\n", addr.Hex())
	if keychain {
		fmt.Fprintf(d.out, "stored AGENT_PRIVATE_KEY in the macOS Keychain (service %s)\n", keychainService)
	} else {
		fmt.Fprintf(d.out, "stored AGENT_PRIVATE_KEY in %s\n", path)
	}
	fmt.Fprintln(d.out, "this is the only copy of the key: back it up, and keep only small amounts in this wallet")
	fmt.Fprintln(d.out, "restart your MCP client so the signer picks it up")
	return 0
}

// readBackKey reads the env file again and returns the address of the stored key, only when it is
// the key that was written.
func readBackKey(d initDeps, want string) (common.Address, bool) {
	quiet := d
	quiet.errOut = io.Discard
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

func isLocalBackend(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "" || v == "local"
}
