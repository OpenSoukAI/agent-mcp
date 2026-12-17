package main

import (
	"bytes"
	"context"
	"os"
	"strings"
	"testing"
)

func newDeps(t *testing.T) (d initDeps, out, errOut *bytes.Buffer, path string) {
	t.Helper()
	d, out, errOut, path = storageDeps(t, "linux")
	d.isTerminal = func() bool { return false }
	d.readSecret = func(string) (string, error) { t.Fatal("readSecret called"); return "", nil }
	d.readLine = func(string) (string, error) { t.Fatal("readLine called"); return "", nil }
	d.identity = nil
	d.newKey = func() (string, error) { return "0x" + testKeyHex, nil }
	return
}

func noKeyLeak(t *testing.T, out, errOut *bytes.Buffer) {
	t.Helper()
	if strings.Contains(out.String()+errOut.String(), testKeyHex) {
		t.Fatalf("key in output: %q %q", out, errOut)
	}
}

func TestRunInitNew_CreatesWallet(t *testing.T) {
	d, out, errOut, path := newDeps(t)
	if code := runInit(context.Background(), []string{"--new"}, d); code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	if got, _ := os.ReadFile(path); string(got) != "AGENT_PRIVATE_KEY=0x"+testKeyHex+"\n" {
		t.Fatalf("file = %q", got)
	}
	if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode().Perm())
	}
	want := "created a new wallet: " + testKeyAddr(t) + "\n" +
		"stored AGENT_PRIVATE_KEY in " + path + "\n" +
		"this is the only copy of the key: back it up, and keep only small amounts in this wallet\n" +
		"restart your MCP client so the signer picks it up\n"
	if out.String() != want {
		t.Fatalf("stdout = %q", out)
	}
	noKeyLeak(t, out, errOut)
}

func TestRunInitNew_KeepsOtherSettings(t *testing.T) {
	d, _, errOut, path := newDeps(t)
	writeTestEnv(t, path, "MAX_PAYMENT_PER_TX=1000000\nAGENT_PRIVATE_KEY=REPLACE_WITH_AGENT_KEY\n")
	if code := runInit(context.Background(), []string{"--new"}, d); code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	got, _ := os.ReadFile(path)
	if string(got) != "MAX_PAYMENT_PER_TX=1000000\nAGENT_PRIVATE_KEY=0x"+testKeyHex+"\n" {
		t.Fatalf("file = %q", got)
	}
}

func TestRunInitNew_ExistingKeyUntouched(t *testing.T) {
	d, out, errOut, path := newDeps(t)
	d.newKey = func() (string, error) { t.Fatal("newKey called"); return "", nil }
	body := "AGENT_PRIVATE_KEY=" + testKeyHex + "\n"
	writeTestEnv(t, path, body)
	if code := runInit(context.Background(), []string{"--new"}, d); code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("file changed: %q", got)
	}
	if !strings.Contains(out.String(), "wallet already set up: "+testKeyAddr(t)) {
		t.Fatalf("stdout = %q", out)
	}
	noKeyLeak(t, out, errOut)
}

func TestRunInitNew_ExistingInvalidKey(t *testing.T) {
	d, out, errOut, path := newDeps(t)
	d.newKey = func() (string, error) { t.Fatal("newKey called"); return "", nil }
	body := "AGENT_PRIVATE_KEY=0xnotakey\n"
	writeTestEnv(t, path, body)
	if code := runInit(context.Background(), []string{"--new"}, d); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("file changed: %q", got)
	}
	if s := out.String() + errOut.String(); strings.Contains(s, "notakey") || strings.Contains(s, "--force") {
		t.Fatalf("output = %q", s)
	}
}

func TestRunInitNew_UnexpandedReference(t *testing.T) {
	d, out, errOut, path := newDeps(t)
	d.newKey = func() (string, error) { t.Fatal("newKey called"); return "", nil }
	body := "AGENT_PRIVATE_KEY=${AGENT_PRIVATE_KEY}\n"
	writeTestEnv(t, path, body)
	if code := runInit(context.Background(), []string{"--new"}, d); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("file changed: %q", got)
	}
	e := errOut.String()
	if !strings.Contains(e, path) || !strings.Contains(e, "AGENT_PRIVATE_KEY") || strings.Contains(e, "--force") || out.Len() != 0 {
		t.Fatalf("stderr = %q stdout = %q", e, out)
	}
}

func TestRunInitNew_RefusesFlags(t *testing.T) {
	for _, args := range [][]string{{"--new", "--force"}, {"--new", "--agent-id", "7"}} {
		d, _, _, path := newDeps(t)
		if code := runInit(context.Background(), args, d); code != 2 {
			t.Fatalf("%v: exit = %d", args, code)
		}
		if _, err := os.Stat(path); err == nil {
			t.Fatalf("%v: file written", args)
		}
	}
}

func TestRunInitNew_AcceptsChainFlags(t *testing.T) {
	d, _, errOut, _ := newDeps(t)
	args := []string{"--chain-id", "84532", "--rpc-url", "https://sepolia.base.org", "--new"}
	if code := runInit(context.Background(), args, d); code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
}

func TestRunInitNew_KeychainNotSupported(t *testing.T) {
	d, out, errOut, path := newDeps(t)
	d.goos = "darwin"
	if code := runInit(context.Background(), []string{"--new", "--keychain"}, d); code != 2 {
		t.Fatalf("exit = %d", code)
	}
	if _, err := os.Stat(path); err == nil || out.Len() != 0 {
		t.Fatalf("wrote something: %q", out)
	}
	if !strings.Contains(errOut.String(), "--new with --keychain is not supported yet") {
		t.Fatalf("stderr = %q", errOut)
	}
}

// A write that does not land as created must not report success.
func TestRunInitNew_ReadBackMismatchFails(t *testing.T) {
	d, out, errOut, path := newDeps(t)
	other := strings.Repeat("1", 64)
	d.newKey = func() (string, error) {
		// Swap the file for another key between the write and the read-back.
		return "0x" + testKeyHex, nil
	}
	d.lookup = func(k string) (string, bool) {
		if k == "SIGNER_ENV_FILE" {
			if b, err := os.ReadFile(path); err == nil && strings.Contains(string(b), testKeyHex) {
				os.WriteFile(path, []byte("AGENT_PRIVATE_KEY=0x"+other+"\n"), 0o600)
			}
			return path, true
		}
		return "", false
	}
	if code := runInit(context.Background(), []string{"--new"}, d); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if strings.Contains(out.String(), "created") {
		t.Fatalf("stdout = %q", out)
	}
	noKeyLeak(t, out, errOut)
}

func TestDefaultNewKey(t *testing.T) {
	a, err := defaultInitDeps().newKey()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := defaultInitDeps().newKey()
	if a == b {
		t.Fatal("two keys equal")
	}
	for _, k := range []string{a, b} {
		if _, _, err := parseAgentKey(k); err != nil {
			t.Fatal(err)
		}
	}
}
