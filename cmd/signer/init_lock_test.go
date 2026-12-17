package main

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// `init --new` stores a key in the env file while `init --keychain` waits at its prompt.
func TestInitLock_NewDuringKeychainPrompt(t *testing.T) {
	d, kc, out, errOut, path := macDeps(t)
	writeTestEnv(t, path, "AGENT_PRIVATE_KEY="+keyPlaceholder+"\n")
	d.readSecret = func(string) (string, error) {
		n := d
		n.out, n.errOut = &bytes.Buffer{}, &bytes.Buffer{}
		n.newKey = func() (string, error) { return "0x" + oldKeyHex, nil }
		if code := runInit(context.Background(), []string{"--new"}, n); code != 0 {
			t.Fatalf("--new: exit = %d %q", code, n.errOut)
		}
		return testKeyHex, nil
	}
	code := runInit(context.Background(), []string{"--agent-id", "7", "--keychain"}, d)
	if got, _ := os.ReadFile(path); string(got) != "AGENT_PRIVATE_KEY=0x"+oldKeyHex+"\n" {
		t.Fatalf("the new wallet's key is gone: file = %q", got)
	}
	if code != 1 || kc.writes != 0 || !strings.Contains(errOut.String(), "override the Keychain") {
		t.Fatalf("exit = %d writes = %d stdout = %q stderr = %q", code, kc.writes, out, errOut)
	}
}

// during starts run while the caller is inside its locked part, and gives it time to finish if
// nothing holds it back.
func during(run func()) (wait func()) {
	done := make(chan struct{})
	go func() { defer close(done); run() }()
	select {
	case <-done:
	case <-time.After(300 * time.Millisecond):
	}
	return func() { <-done }
}

// The user stores a key while `init --new` is between its check and its write.
func TestInitLock_InteractiveDuringNew(t *testing.T) {
	d, _, errOut, path := newDeps(t)
	i, iOut, iErr, _ := storageDeps(t, "linux")
	i.lookup = d.lookup
	var iCode int
	wait := func() {}
	d.newKey = func() (string, error) {
		wait = during(func() { iCode = runInit(context.Background(), []string{"--agent-id", "7"}, i) })
		return "0x" + oldKeyHex, nil
	}
	code := runInit(context.Background(), []string{"--new"}, d)
	wait()
	if code != 0 {
		t.Fatalf("--new: exit = %d %q", code, errOut)
	}
	if got, _ := os.ReadFile(path); string(got) != "AGENT_PRIVATE_KEY=0x"+oldKeyHex+"\n" {
		t.Fatalf("file = %q", got)
	}
	if iCode != 1 || strings.Contains(iOut.String(), "stored") || !strings.Contains(iErr.String(), oldKeyAddr(t)) {
		t.Fatalf("init reported a key that is gone: exit = %d stdout = %q stderr = %q", iCode, iOut, iErr)
	}
}

// `init --new` runs while `init --keychain` is between its check and the placeholder removal.
func TestInitLock_NewDuringKeychainStore(t *testing.T) {
	d, kc, _, errOut, path := macDeps(t)
	writeTestEnv(t, path, "AGENT_PRIVATE_KEY="+keyPlaceholder+"\n")
	n := d
	nOut := &bytes.Buffer{}
	n.out, n.errOut = nOut, &bytes.Buffer{}
	n.newKey = func() (string, error) { return "0x" + oldKeyHex, nil }
	wait := func() {}
	kc.onWrite = func(string) {
		wait = during(func() { runInit(context.Background(), []string{"--new"}, n) })
	}
	code := runInit(context.Background(), []string{"--agent-id", "7", "--keychain"}, d)
	wait()
	if code != 0 {
		t.Fatalf("exit = %d %q", code, errOut)
	}
	if want := "wallet already set up: " + testKeyAddr(t); !strings.Contains(nOut.String(), want) {
		t.Fatalf("--new stdout = %q, want %q", nOut, want)
	}
}

func TestInitLock_HeldDuringKeychainWrite(t *testing.T) {
	for _, args := range [][]string{{"--new", "--keychain"}, {"--agent-id", "7", "--keychain"}, {"--agent-id", "7", "--keychain", "--force"}} {
		d, kc, _, errOut, path := macDeps(t)
		d.newKey = func() (string, error) { return "0x" + testKeyHex, nil }
		if len(args) == 4 {
			kc.items["AGENT_PRIVATE_KEY"] = "0x" + oldKeyHex
		}
		writes := 0
		kc.onWrite = func(a string) {
			writes++
			if _, err := os.Stat(path + ".lock"); err != nil {
				t.Errorf("%v: no lock while writing %s", args, a)
			}
		}
		if code := runInit(context.Background(), args, d); code != 0 || writes == 0 {
			t.Fatalf("%v: exit = %d writes = %d %q", args, code, writes, errOut)
		}
	}
}

// lockWatcher fails the test when something is printed while the lock exists: a closed pipe ends
// the process at that write and leaves the lock behind.
type lockWatcher struct {
	t    *testing.T
	lock string
	bytes.Buffer
}

func (w *lockWatcher) Write(p []byte) (int, error) {
	if _, err := os.Stat(w.lock); err == nil {
		w.t.Errorf("printed while holding the lock: %q", p)
	}
	return w.Buffer.Write(p)
}

func TestInitLock_ReleasedBeforePrinting(t *testing.T) {
	for name, c := range map[string]struct {
		args []string
		body string
		code int
	}{
		"new":                  {[]string{"--new"}, "", 0},
		"interactive":          {[]string{"--agent-id", "7"}, "AGENT_KEYS=7:0x" + oldKeyHex + "\n", 0},
		"interactive refusal":  {[]string{"--agent-id", "7"}, "AGENT_PRIVATE_KEY=0x" + oldKeyHex + "\n", 1},
		"interactive replaces": {[]string{"--agent-id", "7", "--force"}, "AGENT_PRIVATE_KEY=0x" + oldKeyHex + "\n", 0},
	} {
		d, _, _, path := storageDeps(t, "linux")
		d.newKey = func() (string, error) { return "0x" + testKeyHex, nil }
		if c.body != "" {
			writeTestEnv(t, path, c.body)
		}
		out, errOut := &lockWatcher{t: t, lock: path + ".lock"}, &lockWatcher{t: t, lock: path + ".lock"}
		d.out, d.errOut = out, errOut
		if code := runInit(context.Background(), c.args, d); code != c.code || out.Len()+errOut.Len() == 0 {
			t.Fatalf("%s: exit = %d stdout = %q stderr = %q", name, code, out, errOut)
		}
		if _, err := os.Stat(path + ".lock"); err == nil {
			t.Fatalf("%s: lock left behind", name)
		}
	}
}

func TestInitLock_InteractiveStuckLock(t *testing.T) {
	old := initLockWait
	initLockWait = 100 * time.Millisecond
	defer func() { initLockWait = old }()
	d, out, errOut, path := storageDeps(t, "linux")
	writeTestEnv(t, path+".lock", "")
	if code := runInit(context.Background(), []string{"--agent-id", "7"}, d); code != 1 {
		t.Fatalf("exit = %d", code)
	}
	want := "opensouk-signer init: another opensouk-signer init is running; if not, delete " + path + ".lock and run it again\n"
	if !strings.HasSuffix(errOut.String(), want) || out.Len() != 0 {
		t.Fatalf("stdout = %q stderr = %q", out, errOut)
	}
	if _, err := os.Stat(path); err == nil {
		t.Fatal("env file written without the lock")
	}
}

func TestRunInitNew_ReportsWalletWithoutTheLock(t *testing.T) {
	const invalid = "is not a valid key, but it may be a damaged copy"
	for _, c := range []struct {
		name, value string
		code        int
	}{{"valid", testKeyHex, 0}, {"invalid", "0xnotakey", 1}} {
		check := func(where string, d initDeps, out, errOut *bytes.Buffer) {
			t.Helper()
			code := runInit(context.Background(), []string{"--new"}, d)
			ok := strings.Contains(out.String(), "wallet already set up: "+testKeyAddr(t))
			if c.code == 1 {
				ok = strings.Contains(errOut.String(), invalid)
			}
			if code != c.code || !ok || strings.Contains(errOut.String(), ".lock") {
				t.Fatalf("%s, %s: exit = %d stdout = %q stderr = %q", where, c.name, code, out, errOut)
			}
		}

		d, out, errOut, path := newDeps(t)
		writeTestEnv(t, path, "AGENT_PRIVATE_KEY="+c.value+"\n")
		writeTestEnv(t, path+".lock", "")
		check("stuck lock", d, out, errOut)

		if runtime.GOOS == "windows" || os.Getuid() == 0 {
			continue
		}
		d, out, errOut, path = newDeps(t)
		writeTestEnv(t, path, "AGENT_PRIVATE_KEY="+c.value+"\n")
		dir := filepath.Dir(path)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.Chmod(dir, 0o700) })
		check("read-only folder", d, out, errOut)
	}
}

func TestRunInitNew_InvalidKeyMessages(t *testing.T) {
	const tail = " nothing changed. The wallet's owner must correct it themselves. An agent must not open, print or delete it.\n"
	const damaged = " is not a valid key, but it may be a damaged copy of a real one;" + tail
	for _, c := range []struct{ value, want string }{
		{testKeyHex + " # my key", damaged},
		{"${WALLET_KEY}", " is a reference that was not filled in, so it may point at an existing wallet;" + tail},
	} {
		d, out, errOut, path := newDeps(t)
		writeTestEnv(t, path, "AGENT_PRIVATE_KEY="+c.value+"\n")
		code := runInit(context.Background(), []string{"--new"}, d)
		if want := "opensouk-signer init: AGENT_PRIVATE_KEY in " + path + c.want; code != 1 || errOut.String() != want || out.Len() != 0 {
			t.Fatalf("exit = %d stdout = %q stderr = %q", code, out, errOut)
		}
	}
	d, kc, out, errOut, _ := newMacDeps(t)
	kc.items["AGENT_PRIVATE_KEY"] = testKeyHex + "00"
	code := runInit(context.Background(), []string{"--new"}, d)
	if want := "opensouk-signer init: AGENT_PRIVATE_KEY in the Keychain (service opensouk-signer)" + damaged; code != 1 || errOut.String() != want || out.Len() != 0 {
		t.Fatalf("keychain: exit = %d stdout = %q stderr = %q", code, out, errOut)
	}
}
