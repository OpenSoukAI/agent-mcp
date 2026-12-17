package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
)

var (
	initLockWait = 5 * time.Second
	initLockPoll = 50 * time.Millisecond
)

// lockInit takes an exclusive lock next to the env file so two init runs cannot both see no key
// and replace each other's. On failure it has reported the error; otherwise call unlock.
func lockInit(d initDeps, envPath string) (unlock func(), ok bool) {
	lock := envPath + ".lock"
	if err := os.MkdirAll(filepath.Dir(envPath), 0o700); err != nil {
		fmt.Fprintf(d.errOut, "opensouk-signer init: could not create %s: %v\n", filepath.Dir(envPath), err)
		return nil, false
	}
	deadline := time.Now().Add(initLockWait)
	for {
		f, err := os.OpenFile(lock, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			f.Close()
			return func() { os.Remove(lock) }, true
		}
		if !errors.Is(err, os.ErrExist) {
			fmt.Fprintf(d.errOut, "opensouk-signer init: could not create %s: %v\n", lock, err)
			return nil, false
		}
		if time.Now().After(deadline) {
			fmt.Fprintf(d.errOut, "opensouk-signer init: another opensouk-signer init is running; if not, delete %s and run it again\n", lock)
			return nil, false
		}
		time.Sleep(initLockPoll)
	}
}

type writerFunc func(p []byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// withInitLock runs f holding the lock and prints f's output after releasing it. A write to a
// closed pipe ends the process, which would leave the lock behind.
func withInitLock(d initDeps, envPath string, f func(initDeps) int) int {
	unlock, ok := lockInit(d, envPath)
	if !ok {
		return 1
	}
	var held []func()
	hold := func(w io.Writer) io.Writer {
		return writerFunc(func(p []byte) (int, error) {
			b := bytes.Clone(p)
			held = append(held, func() { w.Write(b) })
			return len(p), nil
		})
	}
	locked := d
	locked.out, locked.errOut = hold(d.out), hold(d.errOut)
	code := func() int {
		defer unlock()
		return f(locked)
	}()
	for _, print := range held {
		print()
	}
	return code
}
