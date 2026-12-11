package main

import (
	"context"
	"errors"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/sys/unix"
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

// After supervised aws fails, gw looks up the public IP only when AWS
// plausibly refused a request (the AWS CLI's 254 and 255, and 1 for a failed
// S3 transfer) and gw itself was not interrupted.
func TestSuperviseAWSRechecksOnlyAWSRefusals(t *testing.T) {
	script := filepath.Join(t.TempDir(), "aws")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nexit \"$1\"\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	var lookups int
	opts := gwclient.SessionOptions{
		Getenv: func(string) string { return "" },
		DetectSourceIP: func(context.Context, gwclient.GetenvFunc) (string, error) {
			lookups++
			return "", errors.New("no lookup in tests")
		},
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		ctx    context.Context
		status string
		lookup bool
	}{
		{t.Context(), "0", false},
		{t.Context(), "1", true},
		{t.Context(), "2", false},
		{t.Context(), "130", false},
		{t.Context(), "252", false},
		{t.Context(), "253", false},
		{t.Context(), "254", true},
		{t.Context(), "255", true},
		{cancelled, "254", false},
		{cancelled, "1", false},
	} {
		lookups = 0
		code, started := superviseAWS(tc.ctx, []string{script}, 127, []string{"aws", tc.status}, os.Environ(), opts, "93.184.216.34")
		if !started || strconv.Itoa(code) != tc.status || (lookups == 1) != tc.lookup {
			t.Fatalf("exit %s (cancelled %t): code=%d started=%t lookups=%d", tc.status, tc.ctx.Err() != nil, code, started, lookups)
		}
	}
}

// A SIGINT, SIGTERM or SIGQUIT that aws survives does not end gw, so it
// does not stop the recheck when aws later fails; one that arrives after
// aws ended cancels the recheck. ctx is cancelled by SIGINT and SIGTERM, as
// gw's main context is.
func TestSuperviseAWSRecheckAfterSurvivedSignal(t *testing.T) {
	script := filepath.Join(t.TempDir(), "aws")
	if err := os.WriteFile(script, []byte("#!/bin/sh\ntrap : INT TERM QUIT\nkill -\"$1\" $PPID\nsleep 0.2\nexit 254\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT} {
		ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
		var lookups int
		opts := gwclient.SessionOptions{
			Getenv: func(string) string { return "" },
			DetectSourceIP: func(context.Context, gwclient.GetenvFunc) (string, error) {
				lookups++
				return "", errors.New("no lookup in tests")
			},
		}
		code, started := superviseAWS(ctx, []string{script}, 127, []string{"aws", unix.SignalName(sig)[3:]}, os.Environ(), opts, "93.184.216.34")
		stop()
		if !started || code != 254 || lookups != 1 {
			t.Fatalf("%v aws survived: code=%d started=%t lookups=%d, want a recheck", sig, code, started, lookups)
		}
	}

	exit := filepath.Join(t.TempDir(), "aws")
	if err := os.WriteFile(exit, []byte("#!/bin/sh\nexit 254\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	for _, sig := range []syscall.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGQUIT} {
		ctx, stop := signal.NotifyContext(t.Context(), os.Interrupt, syscall.SIGTERM)
		var cancelled bool
		opts := gwclient.SessionOptions{
			Getenv: func(string) string { return "" },
			DetectSourceIP: func(ctx context.Context, _ gwclient.GetenvFunc) (string, error) {
				_ = syscall.Kill(os.Getpid(), sig)
				select {
				case <-ctx.Done():
					cancelled = true
				case <-time.After(5 * time.Second):
				}
				return "", ctx.Err()
			},
		}
		code, started := superviseAWS(ctx, []string{exit}, 127, []string{"aws"}, os.Environ(), opts, "93.184.216.34")
		stop()
		if !started || code != 254 || !cancelled {
			t.Fatalf("%v during the recheck: code=%d started=%t cancelled=%t", sig, code, started, cancelled)
		}
	}
}
