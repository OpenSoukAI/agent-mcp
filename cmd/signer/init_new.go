package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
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

// checkExistingSetup looks for anything that could already supply a key. When it finds one, or
// cannot tell, it has reported that and done is true with init's exit code. Otherwise it returns
// the env file.
func checkExistingSetup(ctx context.Context, d initDeps) (f initEnvFile, code int, done bool) {
	// At boot a value in the process environment beats the env file and the Keychain.
	for _, name := range []string{"AGENT_PRIVATE_KEY", "AGENT_KEYS", "AGENT_WALLETS", "SIGNER_BACKEND"} {
		v, ok := d.lookup(name)
		if !hasValue(v, ok) || (name == "SIGNER_BACKEND" && isLocalBackend(v)) {
			continue
		}
		fmt.Fprintf(d.errOut, "opensouk-signer init: %s is set in this environment; nothing changed. The signer may already have a wallet: ask the user, and do not unset it\n", name)
		return f, 1, true
	}
	var ok bool
	if f, ok = readInitEnvFile(d); !ok {
		return f, 1, true
	}
	for _, e := range f.entries {
		switch {
		case (e[0] == "AGENT_KEYS" || e[0] == "AGENT_WALLETS") && strings.TrimSpace(e[1]) != "",
			e[0] == "SIGNER_BACKEND" && !isLocalBackend(e[1]):
			fmt.Fprintf(d.errOut, "opensouk-signer init: %s already sets %s; nothing changed\n", f.path, e[0])
			return f, 1, true
		}
	}

	// The Keychain is read on a Mac even without --keychain: the signer uses it at boot.
	var kcKey string
	if d.goos == "darwin" {
		keys, found, err := d.keychainRead(ctx, "AGENT_KEYS")
		if err != nil {
			fmt.Fprintf(d.errOut, "opensouk-signer init: could not check the Keychain: %v\n", err)
			return f, 1, true
		}
		if found && strings.TrimSpace(keys) != "" {
			fmt.Fprintf(d.errOut, "opensouk-signer init: the Keychain (service %s) already sets AGENT_KEYS; nothing changed\n", keychainService)
			return f, 1, true
		}
		cur, found, err := d.keychainRead(ctx, "AGENT_PRIVATE_KEY")
		if err != nil {
			fmt.Fprintf(d.errOut, "opensouk-signer init: could not check the Keychain: %v\n", err)
			return f, 1, true
		}
		if found && cur != "" && cur != keyPlaceholder {
			kcKey = cur
		}
	}

	if cur, found := storedAgentKey(f.entries); found {
		wallet := walletOf(cur)
		if wallet == "" {
			why := "is not a valid key, but it may be a damaged copy of a real one"
			if unexpandedRef.MatchString(cur) {
				why = "is a reference that was not filled in, so it may point at an existing wallet"
			}
			refuseUnusableKey(d, f.path, why)
			return f, 1, true
		}
		fmt.Fprintf(d.out, "wallet already set up: %s (key in %s); nothing changed\n", wallet, f.path)
		if fi, err := os.Stat(f.path); err == nil && d.goos != "windows" && fi.Mode().Perm()&0o077 != 0 {
			fmt.Fprintf(d.errOut, "opensouk-signer init: note: %s is open to other users and the signer refuses to start with it; run: chmod 600 %s\n", f.path, f.path)
		}
		return f, 0, true
	}
	if kcKey != "" {
		wallet := walletOf(kcKey)
		if wallet == "" {
			refuseUnusableKey(d, fmt.Sprintf("the Keychain (service %s)", keychainService), "is not a valid key, but it may be a damaged copy of a real one")
			return f, 1, true
		}
		fmt.Fprintf(d.out, "wallet already set up: %s (key in the macOS Keychain); nothing changed\n", wallet)
		return f, 0, true
	}
	return f, 0, false
}

func refuseUnusableKey(d initDeps, where, why string) {
	fmt.Fprintf(d.errOut, "opensouk-signer init: AGENT_PRIVATE_KEY in %s %s; nothing changed. The wallet's owner must correct it themselves. An agent must not open, print or delete it.\n", where, why)
}

// runInitNew is `init --new`: create a key, store it in the env file or, with keychain, the macOS
// Keychain, and print only the address. It never replaces or hides an existing setup.
func runInitNew(ctx context.Context, d initDeps, keychain bool) int {
	// Checked once before locking, so a wallet is reported even where no lock can be created: an
	// agent told of an error could create a second wallet elsewhere.
	f, code, done := checkExistingSetup(ctx, d)
	if done {
		return code
	}
	return withInitLock(d, f.path, func(d initDeps) int { return createWallet(ctx, d, keychain) })
}

// createWallet does the work of runInitNew; the caller holds the lock.
func createWallet(ctx context.Context, d initDeps, keychain bool) int {
	f, code, done := checkExistingSetup(ctx, d)
	if done {
		return code
	}
	raw, err := d.newKey()
	if err != nil {
		fmt.Fprintln(d.errOut, "opensouk-signer init: could not create a key")
		return 1
	}
	hexKey, addr, err := parseAgentKey(raw)
	if err != nil {
		fmt.Fprintln(d.errOut, "opensouk-signer init: could not create a key")
		return 1
	}
	where := f.path
	if keychain {
		if !storeKeychainKey(ctx, d, hexKey) {
			return 1
		}
		if f.placeholder {
			removeEnvPlaceholder(d, f)
		}
		where = fmt.Sprintf("the macOS Keychain (service %s)", keychainService)
	} else {
		merged, err := mergeEnvKey(f.data, "AGENT_PRIVATE_KEY", hexKey, false)
		if err != nil {
			fmt.Fprintf(d.errOut, "opensouk-signer init: %v\n", err)
			return 1
		}
		if err := writeEnvFileAtomic(f.path, merged); err != nil {
			fmt.Fprintf(d.errOut, "opensouk-signer init: could not write %s: %v\n", f.path, err)
			return 1
		}
		if !envFileHoldsKey(d, hexKey) {
			fmt.Fprintf(d.errOut, "opensouk-signer init: %s does not hold the new key after writing, so no wallet was created. The owner should check that file themselves; an agent must not open or print it\n", f.path)
			return 1
		}
	}
	fmt.Fprintf(d.out, "created a new wallet: %s\n", addr.Hex())
	fmt.Fprintf(d.out, "stored AGENT_PRIVATE_KEY in %s\n", where)
	fmt.Fprintln(d.out, "this is the only copy of the key. The wallet's owner should back it up themselves; an agent must not open or print it. Keep only small amounts in this wallet")
	fmt.Fprintln(d.out, "restart your MCP client so the signer picks it up")
	return 0
}

// envFileHoldsKey reads the env file again and reports whether it holds the key that was written.
func envFileHoldsKey(d initDeps, hexKey string) bool {
	d.errOut = io.Discard
	f, ok := readInitEnvFile(d)
	cur, found := storedAgentKey(f.entries)
	return ok && found && sameKey(cur, hexKey)
}

func isLocalBackend(v string) bool {
	v = strings.ToLower(strings.TrimSpace(v))
	return v == "" || v == "local"
}
