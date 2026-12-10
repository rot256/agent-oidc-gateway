package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A supervised AWS command reports the child's exit status and terminating
// signal exactly as running it in place would.
func TestRunChildToolPassesThroughStatus(t *testing.T) {
	script := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ncase \"$1\" in\n  kill) kill -TERM $$ ;;\n  *) exit \"$1\" ;;\nesac\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		arg  string
		code int
		sig  syscall.Signal
	}{
		{"0", 0, 0},
		{"3", 3, 0},
		{"255", 255, 0},
		{"kill", 128 + int(syscall.SIGTERM), syscall.SIGTERM},
	} {
		code, sig, err := runChildTool(script, []string{"tool", tc.arg}, os.Environ())
		if err != nil || code != tc.code || sig != tc.sig {
			t.Fatalf("%s: code=%d sig=%v err=%v, want %d %v", tc.arg, code, sig, err, tc.code, tc.sig)
		}
	}
	if _, _, err := runChildTool(filepath.Join(t.TempDir(), "missing"), []string{"missing"}, nil); err == nil {
		t.Fatal("a missing program started")
	}
}
