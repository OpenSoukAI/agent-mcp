package main

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
)

func newDeps(t *testing.T) (d initDeps, out, errOut *bytes.Buffer, path string) {
	t.Helper()
	d, out, errOut, path = storageDeps(t, "linux")
	d.isTerminal = func() bool { return false }
	d.readSecret = func(string) (string, error) { t.Fatal("readSecret called"); return "", nil }
	d.readLine = func(string) (string, error) { t.Fatal("readLine called"); return "", nil }
	d.identity = func(context.Context, int64, string, *big.Int) (common.Address, common.Address, error) {
		t.Fatal("identity called")
		return common.Address{}, common.Address{}, nil
	}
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
		"this is the only copy of the key. The wallet's owner should back it up themselves; an agent must not open or print it. Keep only small amounts in this wallet\n" +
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

// A write that does not land as created must not report success.
func TestRunInitNew_ReadBackMismatchFails(t *testing.T) {
	d, out, errOut, path := newDeps(t)
	other := strings.Repeat("1", 64)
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

func TestRunInitNew_ConcurrentRunsKeepOneWallet(t *testing.T) {
	for i := 0; i < 30; i++ {
		base, _, _, path := newDeps(t)
		base.newKey = generateKeyHex
		const n = 4
		outs := make([]*bytes.Buffer, n)
		codes := make([]int, n)
		var wg sync.WaitGroup
		start := make(chan struct{})
		for j := 0; j < n; j++ {
			d := base
			outs[j], d.out, d.errOut = &bytes.Buffer{}, &bytes.Buffer{}, &bytes.Buffer{}
			outs[j] = d.out.(*bytes.Buffer)
			wg.Add(1)
			go func(j int, d initDeps) {
				defer wg.Done()
				<-start
				codes[j] = runInit(context.Background(), []string{"--new"}, d)
			}(j, d)
		}
		close(start)
		wg.Wait()
		raw, _ := os.ReadFile(path)
		_, addr, err := parseAgentKey(strings.TrimSpace(strings.TrimPrefix(string(raw), "AGENT_PRIVATE_KEY=")))
		if err != nil {
			t.Fatalf("run %d: file = %q", i, raw)
		}
		created := 0
		for j := 0; j < n; j++ {
			if codes[j] != 0 {
				t.Fatalf("run %d: exit %d", i, codes[j])
			}
			if strings.Contains(outs[j].String(), "created a new wallet") {
				created++
			}
			if !strings.Contains(outs[j].String(), addr.Hex()) {
				t.Fatalf("run %d: output %q lacks stored address %s", i, outs[j], addr.Hex())
			}
		}
		if created != 1 {
			t.Fatalf("run %d: %d runs printed created", i, created)
		}
	}
}

func TestRunInitNew_StuckLock(t *testing.T) {
	old := initLockWait
	initLockWait = 150 * time.Millisecond
	defer func() { initLockWait = old }()
	d, out, errOut, path := newDeps(t)
	lock := path + ".lock"
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(lock, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runInit(context.Background(), []string{"--new"}, d); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("env file created")
	}
	if _, err := os.Stat(lock); err != nil {
		t.Fatal("foreign lock removed")
	}
	if !strings.Contains(errOut.String(), lock) || out.Len() != 0 {
		t.Fatalf("stderr = %q stdout = %q", errOut, out)
	}
}

func TestRunInitNew_NoLockLeftBehind(t *testing.T) {
	cases := map[string]string{
		"created": "",
		"already": "AGENT_PRIVATE_KEY=" + testKeyHex + "\n",
		"refused": "AGENT_PRIVATE_KEY=0xnotakey\n",
	}
	for name, body := range cases {
		d, _, _, path := newDeps(t)
		if body != "" {
			writeTestEnv(t, path, body)
		}
		runInit(context.Background(), []string{"--new"}, d)
		if _, err := os.Stat(path + ".lock"); err == nil {
			t.Fatalf("%s: lock file left behind", name)
		}
	}
}

func newMacDeps(t *testing.T) (d initDeps, kc *initKeychain, out, errOut *bytes.Buffer, path string) {
	t.Helper()
	d, kc, out, errOut, path = macDeps(t)
	d.isTerminal = func() bool { return false }
	d.readSecret = func(string) (string, error) { t.Fatal("readSecret called"); return "", nil }
	d.readLine = func(string) (string, error) { t.Fatal("readLine called"); return "", nil }
	d.identity = func(context.Context, int64, string, *big.Int) (common.Address, common.Address, error) {
		t.Fatal("identity called")
		return common.Address{}, common.Address{}, nil
	}
	d.newKey = func() (string, error) { return "0x" + testKeyHex, nil }
	return
}

func withEnv(d *initDeps, env map[string]string) {
	base := d.lookup
	d.lookup = func(k string) (string, bool) {
		if v, ok := env[k]; ok {
			return v, true
		}
		return base(k)
	}
}

func TestRunInitNew_ProcessEnvWins(t *testing.T) {
	for name, env := range map[string]map[string]string{
		"AGENT_PRIVATE_KEY": {"AGENT_PRIVATE_KEY": "0x" + testKeyHex},
		"AGENT_KEYS":        {"AGENT_KEYS": "7:0x" + testKeyHex},
		"SIGNER_BACKEND":    {"SIGNER_BACKEND": "turnkey"},
		"AGENT_WALLETS":     {"AGENT_WALLETS": "*:some-wallet"},
	} {
		d, out, errOut, path := newDeps(t)
		d.newKey = func() (string, error) { t.Fatal("newKey called"); return "", nil }
		withEnv(&d, env)
		if code := runInit(context.Background(), []string{"--new"}, d); code != 1 {
			t.Fatalf("%s: exit = %d", name, code)
		}
		want := "opensouk-signer init: " + name + " is set in this environment; nothing changed. The signer may already have a wallet: ask the user, and do not unset it\n"
		if errOut.String() != want || out.Len() != 0 {
			t.Fatalf("%s: stderr = %q stdout = %q", name, errOut, out)
		}
		if _, err := os.Stat(filepath.Dir(path)); err == nil {
			t.Fatalf("%s: wrote something", name)
		}
	}
	d, _, errOut, _ := newDeps(t)
	withEnv(&d, map[string]string{"SIGNER_BACKEND": "local", "AGENT_KEYS": "", "AGENT_PRIVATE_KEY": "${AGENT_PRIVATE_KEY}"})
	if code := runInit(context.Background(), []string{"--new"}, d); code != 0 {
		t.Fatalf("local backend: exit = %d %q", code, errOut)
	}
}

func TestRunInitNew_RefusesOtherSetups(t *testing.T) {
	for name, body := range map[string]string{
		"AGENT_KEYS":     "AGENT_KEYS=7:0x" + testKeyHex + "\n",
		"SIGNER_BACKEND": "SIGNER_BACKEND=turnkey\n",
		"AGENT_WALLETS":  "AGENT_WALLETS=*:some-wallet\n",
	} {
		d, out, errOut, path := newDeps(t)
		d.newKey = func() (string, error) { t.Fatal("newKey called"); return "", nil }
		writeTestEnv(t, path, body)
		if code := runInit(context.Background(), []string{"--new"}, d); code != 1 {
			t.Fatalf("%s: exit = %d", name, code)
		}
		if got, _ := os.ReadFile(path); string(got) != body {
			t.Fatalf("%s: file changed: %q", name, got)
		}
		if want := "opensouk-signer init: " + path + " already sets " + name + "; nothing changed\n"; errOut.String() != want {
			t.Fatalf("%s: stderr = %q", name, errOut)
		}
		noKeyLeak(t, out, errOut)
	}
	d, _, errOut, path := newDeps(t)
	writeTestEnv(t, path, "SIGNER_BACKEND=local\n")
	if code := runInit(context.Background(), []string{"--new"}, d); code != 0 {
		t.Fatalf("local: exit = %d %q", code, errOut)
	}
	if got, _ := os.ReadFile(path); string(got) != "SIGNER_BACKEND=local\nAGENT_PRIVATE_KEY=0x"+testKeyHex+"\n" {
		t.Fatalf("file = %q", got)
	}
}

func TestRunInitNew_MacKeychainKeyNotHidden(t *testing.T) {
	d, kc, out, errOut, path := newMacDeps(t)
	d.newKey = func() (string, error) { t.Fatal("newKey called"); return "", nil }
	kc.items["AGENT_PRIVATE_KEY"] = "0x" + testKeyHex
	if code := runInit(context.Background(), []string{"--new"}, d); code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	want := "wallet already set up: " + testKeyAddr(t) + " (key in the macOS Keychain); nothing changed\n"
	if out.String() != want {
		t.Fatalf("stdout = %q", out)
	}
	if _, err := os.Stat(path); err == nil || kc.writes != 0 {
		t.Fatalf("wrote something: writes = %d", kc.writes)
	}
	noKeyLeak(t, out, errOut)
}

func TestRunInitNew_MacKeychainAgentKeysRefuses(t *testing.T) {
	d, kc, out, errOut, path := newMacDeps(t)
	d.newKey = func() (string, error) { t.Fatal("newKey called"); return "", nil }
	kc.items["AGENT_KEYS"] = "7:0x" + testKeyHex
	if code := runInit(context.Background(), []string{"--new"}, d); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if !strings.Contains(errOut.String(), "AGENT_KEYS") || kc.writes != 0 {
		t.Fatalf("stderr = %q", errOut)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("env file written")
	}
	noKeyLeak(t, out, errOut)
}

func TestRunInitNew_MacKeychainReadError(t *testing.T) {
	for _, args := range [][]string{{"--new"}, {"--new", "--keychain"}} {
		d, kc, out, _, path := newMacDeps(t)
		d.newKey = func() (string, error) { t.Fatal("newKey called"); return "", nil }
		kc.readErr = errors.New("locked")
		if code := runInit(context.Background(), args, d); code != 1 {
			t.Fatalf("%v: exit = %d", args, code)
		}
		if _, err := os.Stat(path); err == nil || kc.writes != 0 || out.Len() != 0 {
			t.Fatalf("%v: wrote something", args)
		}
	}
}

func TestRunInitNew_KeychainStores(t *testing.T) {
	d, kc, out, errOut, path := newMacDeps(t)
	if code := runInit(context.Background(), []string{"--new", "--keychain"}, d); code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	if kc.items["AGENT_PRIVATE_KEY"] != "0x"+testKeyHex || len(kc.items) != 1 {
		t.Fatalf("keychain = %d items", len(kc.items))
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("env file written")
	}
	lines := strings.Split(out.String(), "\n")
	if lines[0] != "created a new wallet: "+testKeyAddr(t) || lines[1] != "stored AGENT_PRIVATE_KEY in the macOS Keychain (service opensouk-signer)" {
		t.Fatalf("stdout = %q", out)
	}
	noKeyLeak(t, out, errOut)
	if _, err := os.Stat(path + ".lock"); err == nil {
		t.Fatal("lock left behind")
	}
}

func TestRunInitNew_KeychainDropsWrite(t *testing.T) {
	d, kc, out, errOut, _ := newMacDeps(t)
	kc.dropWrites = true
	if code := runInit(context.Background(), []string{"--new", "--keychain"}, d); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if strings.Contains(out.String(), "created") || !strings.Contains(errOut.String(), "the Keychain did not store the key") {
		t.Fatalf("stdout = %q stderr = %q", out, errOut)
	}
	noKeyLeak(t, out, errOut)
}

func TestRunInitNew_KeychainFlagEnvFileKeyWins(t *testing.T) {
	d, kc, out, errOut, path := newMacDeps(t)
	d.newKey = func() (string, error) { t.Fatal("newKey called"); return "", nil }
	body := "AGENT_PRIVATE_KEY=" + testKeyHex + "\n"
	writeTestEnv(t, path, body)
	if code := runInit(context.Background(), []string{"--new", "--keychain"}, d); code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	if got, _ := os.ReadFile(path); string(got) != body || kc.writes != 0 || len(kc.items) != 0 {
		t.Fatalf("something written: %q", got)
	}
	if !strings.Contains(out.String(), "wallet already set up: "+testKeyAddr(t)) {
		t.Fatalf("stdout = %q", out)
	}
	noKeyLeak(t, out, errOut)
}

func TestRunInitNew_KeychainRemovesEnvPlaceholder(t *testing.T) {
	for _, line := range []string{"AGENT_PRIVATE_KEY=" + keyPlaceholder, "AGENT_PRIVATE_KEY="} {
		d, kc, _, errOut, path := newMacDeps(t)
		writeTestEnv(t, path, "MAX_PAYMENT_PER_TX=1000000\n"+line+"\n")
		if code := runInit(context.Background(), []string{"--new", "--keychain"}, d); code != 0 {
			t.Fatalf("%q: exit = %d %q", line, code, errOut)
		}
		if got, _ := os.ReadFile(path); string(got) != "MAX_PAYMENT_PER_TX=1000000\n" {
			t.Fatalf("%q: file = %q", line, got)
		}
		if kc.items["AGENT_PRIVATE_KEY"] != "0x"+testKeyHex {
			t.Fatalf("%q: not stored", line)
		}
	}
}

func TestRunInitNew_KeychainEmptyOrPlaceholderCountsAsNone(t *testing.T) {
	for _, v := range []string{"", keyPlaceholder} {
		d, kc, _, errOut, _ := newMacDeps(t)
		kc.items["AGENT_PRIVATE_KEY"] = v
		if code := runInit(context.Background(), []string{"--new", "--keychain"}, d); code != 0 {
			t.Fatalf("%q: exit = %d %q", v, code, errOut)
		}
		if kc.items["AGENT_PRIVATE_KEY"] != "0x"+testKeyHex {
			t.Fatalf("%q: not replaced", v)
		}
	}
}

func TestRunInitNew_KeychainInvalidKey(t *testing.T) {
	d, kc, out, errOut, path := newMacDeps(t)
	d.newKey = func() (string, error) { t.Fatal("newKey called"); return "", nil }
	kc.items["AGENT_PRIVATE_KEY"] = "0xnotakeyatall"
	if code := runInit(context.Background(), []string{"--new", "--keychain"}, d); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	if s := out.String() + errOut.String(); strings.Contains(s, "notakeyatall") || strings.Contains(s, "--force") {
		t.Fatalf("output = %q", s)
	}
	if _, err := os.Stat(path); err == nil || kc.writes != 0 || kc.items["AGENT_PRIVATE_KEY"] != "0xnotakeyatall" {
		t.Fatal("something written")
	}
}

func TestRunInitNew_OpenEnvFileNotesChmod(t *testing.T) {
	d, out, errOut, path := newDeps(t)
	writeTestEnv(t, path, "AGENT_PRIVATE_KEY="+testKeyHex+"\n")
	if err := os.Chmod(path, 0o644); err != nil {
		t.Fatal(err)
	}
	if code := runInit(context.Background(), []string{"--new"}, d); code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	if !strings.Contains(out.String(), "wallet already set up") || !strings.Contains(errOut.String(), "chmod 600 "+path) {
		t.Fatalf("stdout = %q stderr = %q", out, errOut)
	}
	noKeyLeak(t, out, errOut)
}
