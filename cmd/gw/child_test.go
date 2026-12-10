package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

// A supervised AWS command reports the child's exit status and terminating
// signal exactly as running it in place would.
func TestSuperviseChildPassesThroughStatus(t *testing.T) {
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
		code, sig, started := superviseChild([]string{script}, 127, []string{"tool", tc.arg}, os.Environ())
		if !started || code != tc.code || sig != tc.sig {
			t.Fatalf("%s: code=%d sig=%v started=%t, want %d %v", tc.arg, code, sig, started, tc.code, tc.sig)
		}
	}
}

// The supervised child is the program exec would run: the first candidate
// that starts, past missing ones, with exec's status when none does.
func TestSuperviseChildChoosesAsExec(t *testing.T) {
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	first := filepath.Join(dir, "first")
	second := filepath.Join(dir, "second")
	for i, path := range []string{first, second} {
		if err := os.WriteFile(path, []byte("#!/bin/sh\nexit "+string(rune('1'+i))+"\n"), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	noInterpreter := filepath.Join(dir, "no-interpreter")
	if err := os.WriteFile(noInterpreter, []byte("#!"+missing+"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	if code, _, started := superviseChild([]string{missing, noInterpreter, first, second}, 127, []string{"tool"}, nil); !started || code != 1 {
		t.Fatalf("ran code=%d started=%t, want the first runnable candidate", code, started)
	}
	if code, _, started := superviseChild([]string{missing, noInterpreter}, 127, []string{"tool"}, nil); started || code != 127 {
		t.Fatalf("no runnable candidate: code=%d started=%t, want 127", code, started)
	}
	unreadable := filepath.Join(dir, "unreadable")
	if err := os.WriteFile(unreadable, []byte("#!/bin/sh\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code, _, started := superviseChild([]string{unreadable, missing}, 127, []string{"tool"}, nil); started || code != 126 {
		t.Fatalf("non-executable candidate: code=%d started=%t, want 126", code, started)
	}
}

