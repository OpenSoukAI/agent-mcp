package main

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// A startup error goes to the MCP client's log, so it must never repeat a key.
func TestLoadKeystore_ErrorsNeverContainAKey(t *testing.T) {
	newKMS := func(context.Context) (kmsAPI, error) {
		return nil, errors.New("must refuse before calling the provider")
	}
	cases := map[string]struct {
		env  map[string]string
		want string
	}{
		"keys: no agent id":        {map[string]string{"AGENT_KEYS": "0x" + keyA}, "AGENT_KEYS entry 1 is missing ':'"},
		"keys: second entry":       {map[string]string{"AGENT_KEYS": "5:0x" + keyB + ",0x" + keyA}, "AGENT_KEYS entry 2 is missing ':'"},
		"keys: equals sign":        {map[string]string{"AGENT_KEYS": "5=0x" + keyA}, "AGENT_KEYS entry 1 is missing ':'"},
		"keys: empty agent id":     {map[string]string{"AGENT_KEYS": ":0x" + keyA}, "AGENT_KEYS entry 1: agent id must be"},
		"keys: swapped":            {map[string]string{"AGENT_KEYS": "0x" + keyA + ":5"}, "AGENT_KEYS entry 1: agent id must be"},
		"keys: swapped twice":      {map[string]string{"AGENT_KEYS": "0x" + keyA + ":0x" + keyB + ",0x" + keyA + ":0x" + keyB}, "AGENT_KEYS entry 1: agent id must be"},
		"keys: one digit too many": {map[string]string{"AGENT_KEYS": "5:0x" + keyA + "1"}, "AGENT_KEYS entry 1: invalid key"},
		"keys: duplicate":          {map[string]string{"AGENT_KEYS": "5:0x" + keyA + ",5:0x" + keyB}, "AGENT_KEYS entry 2 repeats an agent id"},
		"private key: too long":    {map[string]string{"AGENT_PRIVATE_KEY": "0x" + keyA + "1"}, "AGENT_PRIVATE_KEY: invalid key"},
	}
	for _, wallets := range []string{"5:0x" + keyA, "5:" + keyA, "0x" + keyA, "0x" + keyA + ":5", "5:0X" + keyA, "5:" + keyA + " # main", "5:0x" + keyA[:63]} {
		for _, backend := range []string{"kms", "turnkey", "privy", "cdp"} {
			cases[backend+" wallets: "+wallets] = struct {
				env  map[string]string
				want string
			}{map[string]string{"SIGNER_BACKEND": backend, "AGENT_WALLETS": wallets}, "AGENT_WALLETS entry 1 looks like it contains a private key"}
		}
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, _, err := loadKeystore(context.Background(), func(k string) string { return c.env[k] }, newKMS)
			if err == nil {
				t.Fatal("want an error")
			}
			for _, k := range []string{keyA[:60], keyB[:60]} {
				if strings.Contains(err.Error(), k) {
					t.Errorf("error contains the key: %v", err)
				}
			}
			if !strings.Contains(err.Error(), c.want) {
				t.Errorf("error = %q, want it to contain %q", err, c.want)
			}
		})
	}
}
