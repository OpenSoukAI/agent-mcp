package main

import (
	"context"
	"errors"
	"fmt"
	"os"
)

// walletOf returns the address whose key value is, or "" when value is not a valid key.
func walletOf(value string) string {
	_, addr, err := parseAgentKey(value)
	if err != nil {
		return ""
	}
	return addr.Hex()
}

// backupLabel names a backup after the wallet whose key it holds.
func backupLabel(wallet string) string {
	if wallet == "" {
		return "invalid"
	}
	return wallet
}

// refuseReplace reports that where already holds the key of wallet, or an invalid one when
// wallet is "".
func refuseReplace(d initDeps, where, wallet string) {
	if wallet == "" {
		fmt.Fprintf(d.errOut, "opensouk-signer init: %s already holds an AGENT_PRIVATE_KEY that is not a valid key; nothing changed. It may be a damaged copy of a real one. --force replaces it and keeps a backup.\n", where)
		return
	}
	fmt.Fprintf(d.errOut, "opensouk-signer init: %s already holds the key of wallet %s; nothing changed. It may be the only copy: move its funds or back it up first. --force replaces it and keeps a backup.\n", where, wallet)
}

func printReplaced(d initDeps, wallet, backup string) {
	if wallet == "" {
		fmt.Fprintf(d.out, "replaced a value that was not a valid key; %s\n", backup)
		return
	}
	fmt.Fprintf(d.out, "replaced the key of wallet %s; %s\n", wallet, backup)
}

// backupEnvFile saves data, the env file's old contents, next to the file, or next to the target
// of a symlinked one, and returns the backup's path. It never overwrites an earlier backup.
func backupEnvFile(path string, data []byte, wallet string) (string, error) {
	path, err := resolveEnvLink(path)
	if err != nil {
		return "", err
	}
	base := path + "." + backupLabel(wallet) + ".bak"
	for name, n := base, 1; ; name, n = fmt.Sprintf("%s.%d", base, n), n+1 {
		f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(data)
		if err == nil {
			err = f.Sync()
		}
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			os.Remove(name)
			return "", err
		}
		return name, nil
	}
}

// backupKeychainKey saves value, the old AGENT_PRIVATE_KEY item, as a second item, reads it back
// and returns its account. It never overwrites an earlier backup that differs.
func backupKeychainKey(ctx context.Context, d initDeps, value, wallet string) (string, error) {
	base := "AGENT_PRIVATE_KEY." + backupLabel(wallet)
	for account, n := base, 1; ; account, n = fmt.Sprintf("%s.%d", base, n), n+1 {
		cur, found, err := d.keychainRead(ctx, account)
		if err != nil {
			return "", err
		}
		if found && cur == value {
			return account, nil
		}
		if found {
			continue
		}
		if err := d.keychainWrite(ctx, account, value); err != nil {
			return "", err
		}
		got, found, err := d.keychainRead(ctx, account)
		if err != nil {
			return "", err
		}
		if !found || got != value {
			return "", errors.New("the Keychain did not store the backup")
		}
		return account, nil
	}
}
