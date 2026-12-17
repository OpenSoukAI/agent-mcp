package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/ethereum/go-ethereum/crypto"
)

const oldKeyHex = "11111111111111111111111111111111111111111111111111111111111111aa"

func oldKeyAddr(t *testing.T) string {
	t.Helper()
	k, err := crypto.HexToECDSA(oldKeyHex)
	if err != nil {
		t.Fatal(err)
	}
	return crypto.PubkeyToAddress(k.PublicKey).Hex()
}

func noneLeaks(t *testing.T, output string, secrets ...string) {
	t.Helper()
	for _, s := range append(secrets, testKeyHex, oldKeyHex) {
		if strings.Contains(strings.ToLower(output), strings.ToLower(s)) {
			t.Fatalf("secret in output: %q", output)
		}
	}
}

func backups(t *testing.T, path string) []string {
	t.Helper()
	m, err := filepath.Glob(path + ".*.bak*")
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestRunInit_RefusalNamesTheWallet(t *testing.T) {
	const tail = "; nothing changed. It may be the only copy: move its funds or back it up first. --force replaces it and keeps a backup.\n"
	d, out, errOut, path := storageDeps(t, "linux")
	writeTestEnv(t, path, "AGENT_PRIVATE_KEY=0x"+oldKeyHex+"\n")
	code := runInit(context.Background(), []string{"--agent-id", "7"}, d)
	want := "opensouk-signer init: " + path + " already holds the key of wallet " + oldKeyAddr(t) + tail
	if code != 1 || !strings.HasSuffix(errOut.String(), want) {
		t.Fatalf("file: exit = %d %q", code, errOut)
	}
	noneLeaks(t, out.String()+errOut.String())

	d, kc, out, errOut, _ := macDeps(t)
	kc.items["AGENT_PRIVATE_KEY"] = "0x" + oldKeyHex
	code = runInit(context.Background(), []string{"--agent-id", "7", "--keychain"}, d)
	want = "opensouk-signer init: the Keychain (service opensouk-signer) already holds the key of wallet " + oldKeyAddr(t) + tail
	if code != 1 || kc.writes != 0 || !strings.HasSuffix(errOut.String(), want) {
		t.Fatalf("keychain: exit = %d %q", code, errOut)
	}
	noneLeaks(t, out.String()+errOut.String())
}

func TestRunInit_RefusalOfAnInvalidValue(t *testing.T) {
	const bad = oldKeyHex + " # my key"
	const tail = " already holds an AGENT_PRIVATE_KEY that is not a valid key; nothing changed. It may be a damaged copy of a real one. --force replaces it and keeps a backup.\n"
	d, out, errOut, path := storageDeps(t, "linux")
	writeTestEnv(t, path, "AGENT_PRIVATE_KEY="+bad+"\n")
	if code := runInit(context.Background(), []string{"--agent-id", "7"}, d); code != 1 || !strings.HasSuffix(errOut.String(), path+tail) {
		t.Fatalf("file: exit = %d %q", code, errOut)
	}
	noneLeaks(t, out.String()+errOut.String())

	d, kc, out, errOut, _ := macDeps(t)
	kc.items["AGENT_PRIVATE_KEY"] = bad
	if code := runInit(context.Background(), []string{"--agent-id", "7", "--keychain"}, d); code != 1 || kc.writes != 0 || !strings.HasSuffix(errOut.String(), "(service opensouk-signer)"+tail) {
		t.Fatalf("keychain: exit = %d %q", code, errOut)
	}
	noneLeaks(t, out.String()+errOut.String())
}

func TestRunInit_ForceBacksUpTheEnvFile(t *testing.T) {
	addr := oldKeyAddr(t)
	for name, c := range map[string]struct{ value, label, line string }{
		"valid":   {"0x" + oldKeyHex, addr, "replaced the key of wallet " + addr + "; the old settings file is saved at "},
		"invalid": {oldKeyHex + " # my key", "invalid", "replaced a value that was not a valid key; the old settings file is saved at "},
	} {
		d, out, errOut, path := storageDeps(t, "linux")
		body := "# mine\nCHAIN_ID=8453\nexport AGENT_PRIVATE_KEY=" + c.value + "\n"
		writeTestEnv(t, path, body)
		if code := runInit(context.Background(), []string{"--agent-id", "7", "--force"}, d); code != 0 {
			t.Fatalf("%s: exit = %d %q", name, code, errOut)
		}
		bak := path + "." + c.label + ".bak"
		if got, err := os.ReadFile(bak); err != nil || string(got) != body {
			t.Fatalf("%s: backup = %q %v", name, got, err)
		}
		if fi, err := os.Stat(bak); runtime.GOOS != "windows" && (err != nil || fi.Mode().Perm() != 0o600) {
			t.Fatalf("%s: backup mode = %v %v", name, fi, err)
		}
		if got, _ := os.ReadFile(path); string(got) != "# mine\nCHAIN_ID=8453\nexport AGENT_PRIVATE_KEY=0x"+testKeyHex+"\n" {
			t.Fatalf("%s: file = %q", name, got)
		}
		if !strings.Contains(out.String(), c.line+bak+"\n") {
			t.Fatalf("%s: stdout = %q", name, out)
		}
		noneLeaks(t, out.String()+errOut.String())
	}
}

func TestRunInit_ForceKeepsEarlierFileBackups(t *testing.T) {
	d, out, errOut, path := storageDeps(t, "linux")
	body := "AGENT_PRIVATE_KEY=0x" + oldKeyHex + "\n"
	writeTestEnv(t, path, body)
	bak := path + "." + oldKeyAddr(t) + ".bak"
	for _, p := range []string{bak, bak + ".1"} {
		if err := os.WriteFile(p, []byte("earlier"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if code := runInit(context.Background(), []string{"--agent-id", "7", "--force"}, d); code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	for p, want := range map[string]string{bak: "earlier", bak + ".1": "earlier", bak + ".2": body} {
		if got, err := os.ReadFile(p); err != nil || string(got) != want {
			t.Fatalf("%s = %q %v", p, got, err)
		}
	}
	if !strings.Contains(out.String(), bak+".2\n") {
		t.Fatalf("stdout = %q", out)
	}
}

// The name is short enough for the env file, its lock and its temp file, but not for the backup.
func TestRunInit_FileBackupFailsReplacesNothing(t *testing.T) {
	d, out, errOut, path := storageDeps(t, "linux")
	path = filepath.Join(filepath.Dir(path), strings.Repeat("n", 230))
	withEnv(&d, map[string]string{"SIGNER_ENV_FILE": path})
	body := "AGENT_PRIVATE_KEY=0x" + oldKeyHex + "\n"
	writeTestEnv(t, path, body)
	if code := runInit(context.Background(), []string{"--agent-id", "7", "--force"}, d); code != 1 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	if got, _ := os.ReadFile(path); string(got) != body {
		t.Fatalf("file = %q", got)
	}
	if !strings.Contains(errOut.String(), "could not back up the old key") || !strings.Contains(errOut.String(), "nothing changed") || out.Len() != 0 {
		t.Fatalf("stdout = %q stderr = %q", out, errOut)
	}
	noneLeaks(t, out.String()+errOut.String())
}

func TestRunInit_ForceWithNothingToLoseMakesNoBackup(t *testing.T) {
	for _, old := range []string{"0x" + testKeyHex, strings.ToUpper(testKeyHex), "", keyPlaceholder} {
		d, out, errOut, path := storageDeps(t, "linux")
		writeTestEnv(t, path, "AGENT_PRIVATE_KEY="+old+"\n")
		if code := runInit(context.Background(), []string{"--agent-id", "7", "--force"}, d); code != 0 {
			t.Fatalf("file %q: exit = %d %q", old, code, errOut)
		}
		if b := backups(t, path); len(b) != 0 || strings.Contains(out.String(), "replaced") {
			t.Fatalf("file %q: backups = %v stdout = %q", old, b, out)
		}

		d, kc, out, errOut, _ := macDeps(t)
		kc.items["AGENT_PRIVATE_KEY"] = old
		if code := runInit(context.Background(), []string{"--agent-id", "7", "--keychain", "--force"}, d); code != 0 {
			t.Fatalf("keychain %q: exit = %d %q", old, code, errOut)
		}
		if len(kc.items) != 1 || kc.items["AGENT_PRIVATE_KEY"] != "0x"+testKeyHex || strings.Contains(out.String(), "replaced") {
			t.Fatalf("keychain %q: %d items stdout = %q", old, len(kc.items), out)
		}
	}
}

// The backup goes where the link points: the owner chose that place for the secret.
func TestRunInit_ForceBackupFollowsSymlink(t *testing.T) {
	d, out, errOut, path := storageDeps(t, "linux")
	target := filepath.Join(t.TempDir(), "real.env")
	body := "AGENT_PRIVATE_KEY=0x" + oldKeyHex + "\n"
	writeTestEnv(t, target, body)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skip(err)
	}
	if code := runInit(context.Background(), []string{"--agent-id", "7", "--force"}, d); code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	b := backups(t, target)
	if len(b) != 1 || len(backups(t, path)) != 0 || !strings.Contains(out.String(), filepath.Base(b[0])) {
		t.Fatalf("backups = %v stdout = %q", b, out)
	}
	if got, _ := os.ReadFile(b[0]); string(got) != body {
		t.Fatalf("backup = %q", got)
	}
}

func TestRunInit_ForceBacksUpTheKeychainItem(t *testing.T) {
	addr := oldKeyAddr(t)
	for name, c := range map[string]struct{ value, account, line string }{
		"valid":   {"0x" + oldKeyHex, "AGENT_PRIVATE_KEY." + addr, "replaced the key of wallet " + addr},
		"invalid": {oldKeyHex + " # my key", "AGENT_PRIVATE_KEY.invalid", "replaced a value that was not a valid key"},
	} {
		d, kc, out, errOut, path := macDeps(t)
		kc.items["AGENT_PRIVATE_KEY"] = c.value
		if code := runInit(context.Background(), []string{"--agent-id", "7", "--keychain", "--force"}, d); code != 0 {
			t.Fatalf("%s: exit = %d %q", name, code, errOut)
		}
		if len(kc.items) != 2 || kc.items[c.account] != c.value || kc.items["AGENT_PRIVATE_KEY"] != "0x"+testKeyHex {
			t.Fatalf("%s: %d items", name, len(kc.items))
		}
		want := c.line + "; the old value is saved in the macOS Keychain (service opensouk-signer, account " + c.account + ")\n"
		if !strings.Contains(out.String(), want) {
			t.Fatalf("%s: stdout = %q", name, out)
		}
		if _, err := os.Stat(path); err == nil {
			t.Fatalf("%s: env file written", name)
		}
		noneLeaks(t, out.String()+errOut.String())
	}
}

func TestRunInit_ForceKeepsEarlierKeychainBackups(t *testing.T) {
	account := "AGENT_PRIVATE_KEY." + oldKeyAddr(t)
	d, kc, out, errOut, _ := macDeps(t)
	kc.items["AGENT_PRIVATE_KEY"] = "0x" + oldKeyHex
	kc.items[account] = "earlier"
	if code := runInit(context.Background(), []string{"--agent-id", "7", "--keychain", "--force"}, d); code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	if kc.items[account] != "earlier" || kc.items[account+".1"] != "0x"+oldKeyHex || !strings.Contains(out.String(), account+".1)") {
		t.Fatalf("%d items stdout = %q", len(kc.items), out)
	}
}

func TestRunInit_KeychainBackupFailsReplacesNothing(t *testing.T) {
	for name, set := range map[string]func(*initDeps, *initKeychain){
		"write fails": func(d *initDeps, kc *initKeychain) {
			d.keychainWrite = func(ctx context.Context, a, v string) error {
				if a != "AGENT_PRIVATE_KEY" {
					return errors.New("denied")
				}
				return kc.write(ctx, a, v)
			}
		},
		"write is dropped": func(d *initDeps, kc *initKeychain) {
			d.keychainWrite = func(ctx context.Context, a, v string) error {
				if a != "AGENT_PRIVATE_KEY" {
					return nil
				}
				return kc.write(ctx, a, v)
			}
		},
		"write is cut short": func(d *initDeps, kc *initKeychain) {
			d.keychainWrite = func(ctx context.Context, a, v string) error {
				if a != "AGENT_PRIVATE_KEY" {
					v = v[:10]
				}
				return kc.write(ctx, a, v)
			}
		},
		"old key unreadable": func(_ *initDeps, kc *initKeychain) { kc.readErr = errors.New("locked") },
	} {
		d, kc, out, errOut, _ := macDeps(t)
		kc.items["AGENT_PRIVATE_KEY"] = "0x" + oldKeyHex
		set(&d, kc)
		if code := runInit(context.Background(), []string{"--agent-id", "7", "--keychain", "--force"}, d); code != 1 {
			t.Fatalf("%s: exit = %d %q", name, code, errOut)
		}
		if kc.items["AGENT_PRIVATE_KEY"] != "0x"+oldKeyHex || out.Len() != 0 || !strings.Contains(errOut.String(), "nothing changed") {
			t.Fatalf("%s: stdout = %q stderr = %q", name, out, errOut)
		}
		noneLeaks(t, out.String()+errOut.String())
	}
}

// A failed replacement can leave the item damaged, so the owner must learn where the backup is.
func TestRunInit_ReplaceFailsAfterBackupSaysWhere(t *testing.T) {
	d, kc, out, errOut, _ := macDeps(t)
	kc.items["AGENT_PRIVATE_KEY"] = "0x" + oldKeyHex
	d.keychainWrite = func(ctx context.Context, a, v string) error {
		if a == "AGENT_PRIVATE_KEY" {
			return errors.New("denied")
		}
		return kc.write(ctx, a, v)
	}
	if code := runInit(context.Background(), []string{"--agent-id", "7", "--keychain", "--force"}, d); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	account := "AGENT_PRIVATE_KEY." + oldKeyAddr(t)
	if kc.items[account] != "0x"+oldKeyHex || !strings.Contains(errOut.String(), account) || strings.Contains(out.String(), "replaced") {
		t.Fatalf("stdout = %q stderr = %q", out, errOut)
	}
	noneLeaks(t, out.String()+errOut.String())
}
