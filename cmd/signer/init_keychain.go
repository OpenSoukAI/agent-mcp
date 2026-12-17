package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unicode"
)

var (
	plainValue = regexp.MustCompile(`^[0-9A-Za-z]+$`)
	longHex    = regexp.MustCompile(`[0-9a-fA-F]{32,}`)
)

// maxSecurityLine is the longest command security -i reads as one line.
const maxSecurityLine = 4095

// securityAddScript is the one command security -i reads on stdin. It never goes in argv,
// where ps would show the key. security takes a backslash inside quotes as an escape.
func securityAddScript(account, value string) string {
	if !plainValue.MatchString(value) {
		value = `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
	}
	return "add-generic-password -U -s " + keychainService + " -a " + account + " -w " + value + "\n"
}

// keychainWriteSecurity stores value as the Keychain item for account. security's output is
// scrubbed of value, with and without 0x, and of anything else key-like before it reaches the
// error, in case the tool echoes its input.
func keychainWriteSecurity(ctx context.Context, account, value string) error {
	script := securityAddScript(account, value)
	// The rest of a line cut short or broken in two would run as another command.
	if len(script) > maxSecurityLine || strings.ContainsFunc(value, unicode.IsControl) {
		return fmt.Errorf("writing %s: the value is too long or has control characters, so it cannot be stored in the Keychain", account)
	}
	ctx, cancel := context.WithTimeout(ctx, keychainTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, securityPath, "-i")
	cmd.Stdin = strings.NewReader(script)
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr, cmd.WaitDelay = &stdout, &stderr, time.Second
	err := cmd.Run()
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return fmt.Errorf("writing %s timed out after %s: macOS may be showing a Keychain access dialog", account, keychainTimeout)
	}
	if err != nil {
		detail := strings.TrimSpace(stderr.String() + " " + stdout.String())
		for _, v := range []string{value, strings.TrimPrefix(value, "0x")} {
			if v != "" {
				detail = strings.ReplaceAll(detail, v, "[redacted]")
			}
		}
		detail = longHex.ReplaceAllString(detail, "[redacted]")
		return fmt.Errorf("writing %s: %v: %s", account, err, detail)
	}
	return nil
}
