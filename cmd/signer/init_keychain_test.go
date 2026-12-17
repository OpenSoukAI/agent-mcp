package main

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSecurityAddScript(t *testing.T) {
	got := securityAddScript("AGENT_PRIVATE_KEY", "0xabc")
	want := "add-generic-password -U -s opensouk-signer -a AGENT_PRIVATE_KEY -w 0xabc\n"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}

func TestKeychainWriteSecurity_ErrorNeverHoldsValue(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stub")
	}
	dir := t.TempDir()
	fake, argv := filepath.Join(dir, "security"), filepath.Join(dir, "argv")
	script := "#!/bin/sh\nprintf '%s\\n' \"$@\" > " + argv + "\nin=$(cat)\necho \"$in\"\necho \"$in\" | sed 's/0x//g' >&2\nexit 1\n"
	if err := os.WriteFile(fake, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	old := securityPath
	securityPath = fake
	t.Cleanup(func() { securityPath = old })
	const secret = "0xdeadbeefcafe"
	err := keychainWriteSecurity(context.Background(), "AGENT_PRIVATE_KEY", secret)
	if err == nil {
		t.Fatal("want error")
	}
	if strings.Contains(err.Error(), "deadbeefcafe") {
		t.Fatalf("error holds the value: %v", err)
	}
	if !strings.Contains(err.Error(), "add-generic-password") {
		t.Fatalf("stub output missing from error, scrub untested: %v", err)
	}
	if got, rerr := os.ReadFile(argv); rerr != nil || string(got) != "-i\n" {
		t.Fatalf("argv = %q, %v; want exactly -i", got, rerr)
	}
}

// splitSecurityLine mirrors split_line in Apple's SecurityTool/macOS/security.c.
func splitSecurityLine(line string) (args []string) {
	var cur []rune
	var quote rune
	in, esc := false, false
	for _, r := range line {
		switch {
		case esc:
			cur, esc = append(cur, r), false
		case in && r == '\\':
			esc = true
		case in && (quote != 0 && r == quote || quote == 0 && (r == ' ' || r == '\n')):
			args, cur, in, quote = append(args, string(cur)), nil, false, 0
		case in:
			cur = append(cur, r)
		case r == ' ' || r == '\n':
		case r == '"' || r == '\'':
			in, quote = true, r
		case r == '\\':
			in, esc = true, true
		default:
			in, cur = true, append(cur, r)
		}
	}
	return args
}

// A backup can hold a damaged value with any character in it.
func TestSecurityAddScript_QuotesOddValues(t *testing.T) {
	for _, v := range []string{"0xabc", "0xabc # my key", `a"b\c'd`, `"0xabc`, "'", `\`, "${X}", " lead"} {
		args := splitSecurityLine(securityAddScript("ACC", v))
		if len(args) != 8 || args[7] != v {
			t.Fatalf("%q read as %q", v, args)
		}
	}
}

func TestKeychainWriteSecurity_RefusesWhatTheToolCannotRead(t *testing.T) {
	old := securityPath
	securityPath = filepath.Join(t.TempDir(), "must-not-run")
	t.Cleanup(func() { securityPath = old })
	for _, v := range []string{"0xabc\ndelete-keychain", "a\rb", "a\x00b", strings.Repeat("a", 5000)} {
		err := keychainWriteSecurity(context.Background(), "ACC", v)
		if err == nil || !strings.Contains(err.Error(), "cannot be stored") || strings.Contains(err.Error(), v) {
			t.Fatalf("err = %v", err)
		}
	}
}

// The tool may echo only part of a damaged value.
func TestKeychainWriteSecurity_ScrubsPartOfAValue(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script stub")
	}
	fake := filepath.Join(t.TempDir(), "security")
	if err := os.WriteFile(fake, []byte("#!/bin/sh\ncat >/dev/null\necho 'bad option 0x"+testKeyHex+"' >&2\nexit 1\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	old := securityPath
	securityPath = fake
	t.Cleanup(func() { securityPath = old })
	err := keychainWriteSecurity(context.Background(), "ACC", "0x"+testKeyHex+" # my key")
	if err == nil || !strings.Contains(err.Error(), "bad option") || strings.Contains(err.Error(), testKeyHex) {
		t.Fatalf("err = %v", err)
	}
}
