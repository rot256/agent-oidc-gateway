//go:build e2e

package e2e_test

import (
	"bytes"
	"errors"
	"io"
	"os/exec"
	"syscall"
	"testing"
)

type commandResult struct {
	out, err string
	code     int
}

func runCommand(t *testing.T, dir string, env []string, name string, args ...string) commandResult {
	t.Helper()
	var out, stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, &out, &stderr
	if err := cmd.Run(); err != nil && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() < 0) {
		t.Fatalf("run tool: %v", err)
	}
	return commandResult{out.String(), stderr.String(), cmd.ProcessState.ExitCode()}
}

func runCommandTTY(t *testing.T, dir string, env []string, name string, args ...string) commandResult {
	t.Helper()
	master, slave, err := openE2EPTY(24, 80)
	if err != nil {
		t.Fatal(err)
	}
	defer master.Close()
	defer slave.Close()
	var stderr bytes.Buffer
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir, cmd.Env, cmd.Stdout, cmd.Stderr = dir, env, slave, &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 1}
	if err := cmd.Run(); err != nil && (cmd.ProcessState == nil || cmd.ProcessState.ExitCode() < 0) {
		t.Fatalf("run tool on PTY: %v", err)
	}
	_ = slave.Close()
	out, err := io.ReadAll(master)
	if err != nil && !errors.Is(err, syscall.EIO) {
		t.Fatal(err)
	}
	return commandResult{string(out), stderr.String(), cmd.ProcessState.ExitCode()}
}

func requireCommandResult(t *testing.T, got, want commandResult) {
	t.Helper()
	if got != want {
		t.Fatalf("wrapped code %d, stdout %q, stderr %q\nnative code %d, stdout %q, stderr %q",
			got.code, got.out, got.err, want.code, want.out, want.err)
	}
}
