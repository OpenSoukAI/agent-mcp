package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A startup error goes to the MCP client's log, so it must never repeat any part of a key.
func TestLoadKeystore_ErrorsNeverContainAKey(t *testing.T) {
	const (
		k1 = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
		k2 = "9f3b7e21c6d84a05be17f29064cd83a1752e0b9c4fd6183a7be520c91d46fa83"

		noColon = "AGENT_KEYS entry 1 is missing ':' (want agentId:0xkey)"
		badID   = "AGENT_KEYS entry 1: agent id must be a decimal number without sign or leading zeros (want agentId:0xkey)"
		badKey  = "AGENT_KEYS entry 1: invalid key (want 64 hex digits, with or without 0x)"
		badPriv = "AGENT_PRIVATE_KEY: invalid key (want 64 hex digits, with or without 0x)"
		rawKey  = "AGENT_WALLETS entry 1 looks like it contains a private key: it takes agentId:keyRef, and a raw key goes in AGENT_KEYS with SIGNER_BACKEND=local"
	)
	newKMS := func(context.Context) (kmsAPI, error) {
		return nil, errors.New("must refuse before calling the provider")
	}
	type tc struct{ name, setting, value, backend, want string }
	cases := []tc{
		{"no agent id", "AGENT_KEYS", "0x" + k1, "", noColon},
		{"second entry", "AGENT_KEYS", "5:0x" + k2 + ",0x" + k1, "", strings.Replace(noColon, "entry 1", "entry 2", 1)},
		{"equals sign", "AGENT_KEYS", "5=0x" + k1, "", noColon},
		{"empty agent id", "AGENT_KEYS", ":0x" + k1, "", badID},
		{"swapped", "AGENT_KEYS", "0x" + k1 + ":5", "", badID},
		{"two keys", "AGENT_KEYS", "0x" + k1 + ":0x" + k2, "", badID},
		{"digit too many", "AGENT_KEYS", "5:0x" + k1 + "1", "", badKey},
		{"letter O for zero", "AGENT_KEYS", "5:0x" + strings.Replace(k1, "0", "O", 1), "", badKey},
		{"space inside", "AGENT_KEYS", "5:0x" + k1[:30] + " " + k1[30:], "", badKey},
		{"duplicate", "AGENT_KEYS", "5:0x" + k1 + ",5:0x" + k2, "", "AGENT_KEYS entry 2 repeats an agent id from an earlier entry"},
		{"digit too many", "AGENT_PRIVATE_KEY", "0x" + k1 + "1", "", badPriv},
		{"letter O for zero", "AGENT_PRIVATE_KEY", "0x" + strings.Replace(k1, "0", "O", 1), "", badPriv},
	}
	for _, backend := range []string{"kms", "turnkey", "privy", "cdp"} {
		cases = append(cases,
			tc{"key", "AGENT_WALLETS", "5:0x" + k1, backend, rawKey},
			tc{"key without 0x", "AGENT_WALLETS", "5:" + k1, backend, rawKey},
			tc{"key with 0X", "AGENT_WALLETS", "5:0X" + k1, backend, rawKey},
			tc{"key with a comment", "AGENT_WALLETS", "5:" + k1 + " # main", backend, rawKey},
			tc{"key with a digit missing", "AGENT_WALLETS", "5:0x" + k1[:63], backend, rawKey},
			tc{"no agent id", "AGENT_WALLETS", "0x" + k1, backend, rawKey},
			tc{"swapped", "AGENT_WALLETS", "0x" + k1 + ":5", backend, rawKey},
		)
	}
	for _, c := range cases {
		t.Run(c.setting+" "+c.backend+" "+c.name, func(t *testing.T) {
			env := map[string]string{c.setting: c.value, "SIGNER_BACKEND": c.backend}
			_, _, err := loadKeystore(context.Background(), func(k string) string { return env[k] }, newKMS)
			if err == nil {
				t.Fatal("want an error")
			}
			if err.Error() != c.want {
				t.Errorf("error = %q, want %q", err, c.want)
			}
			for _, k := range []string{k1, k2} {
				for i := 0; i+8 <= len(k); i++ {
					if strings.Contains(err.Error(), k[i:i+8]) {
						t.Fatalf("error contains part of the key: %v", err)
					}
				}
			}
		})
	}
}
