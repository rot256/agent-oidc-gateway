package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func TestExitCodeHelpTextMatchesConstants(t *testing.T) {
	t.Parallel()

	var root bytes.Buffer
	printUsage(&root)
	rootText := root.String()
	for _, tc := range []struct {
		code exitCode
		line string
	}{
		{exitOK, fmt.Sprintf("  %d   Approved or command completed", exitOK)},
		{exitError, fmt.Sprintf("  %d   Operational, policy, or canceled-request error", exitError)},
		{exitUsage, fmt.Sprintf("  %d   Invalid command or flag usage", exitUsage)},
		{exitGHUnsupportedHost, fmt.Sprintf("  %d   Unsupported host for bx gh (github.com only)", exitGHUnsupportedHost)},
		{exitMissingGrant, fmt.Sprintf("  %d   No matching provider grant (or authentication required for bx gh)", exitMissingGrant)},
		{exitPending, fmt.Sprintf("  %d  Request is pending human approval", exitPending)},
		{exitDeclined, fmt.Sprintf("  %d  Request was declined", exitDeclined)},
		{exitExpired, fmt.Sprintf("  %d  Request expired", exitExpired)},
		{exitPendingGone, fmt.Sprintf("  %d  Pending request is no longer available", exitPendingGone)},
	} {
		if !strings.Contains(rootText, tc.line) {
			t.Errorf("printUsage missing exit %d line %q", tc.code, tc.line)
		}
	}

	var waitHelp bytes.Buffer
	printWaitUsage(&waitHelp)
	wantWait := fmt.Sprintf("Exits %d when approved, %d when declined, %d when expired, %d when the",
		exitOK, exitDeclined, exitExpired, exitPendingGone)
	if !strings.Contains(waitHelp.String(), wantWait) {
		t.Errorf("printWaitUsage missing %q:\n%s", wantWait, waitHelp.String())
	}

	var statusHelp bytes.Buffer
	printStatusUsage(&statusHelp)
	wantStatus := fmt.Sprintf("With <request_id>, exits %d when approved, %d when pending, %d when declined,\n%d when expired, and %d when canceled",
		exitOK, exitPending, exitDeclined, exitExpired, exitError)
	if !strings.Contains(statusHelp.String(), wantStatus) {
		t.Errorf("printStatusUsage missing %q:\n%s", wantStatus, statusHelp.String())
	}
}

func TestExitCodeAliasesAndSignalHelper(t *testing.T) {
	t.Parallel()

	if exitGHError != exitError {
		t.Errorf("exitGHError = %d, want exitError (%d)", exitGHError, exitError)
	}
	if exitGHCancel != exitUsage {
		t.Errorf("exitGHCancel = %d, want exitUsage (%d)", exitGHCancel, exitUsage)
	}
	if exitGHAuth != exitMissingGrant {
		t.Errorf("exitGHAuth = %d, want exitMissingGrant (%d)", exitGHAuth, exitMissingGrant)
	}
	if got := exitForSignal(syscall.SIGTERM); got != exitSignalBase+exitCode(syscall.SIGTERM) {
		t.Errorf("exitForSignal(SIGTERM) = %d, want %d", got, 128+int(syscall.SIGTERM))
	}
}

func TestExecutableProbeMapping(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	execFile := filepath.Join(dir, "ok")
	if err := os.WriteFile(execFile, []byte("#!/bin/sh\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	noExecFile := filepath.Join(dir, "noexec")
	if err := os.WriteFile(noExecFile, []byte("plain"), 0o600); err != nil {
		t.Fatal(err)
	}
	missing := filepath.Join(dir, "missing")

	if got := executableStatus(execFile); got != executableOK || got.exitCode() != exitOK {
		t.Errorf("executableStatus(exec) = (%v, %d), want (executableOK, %d)", got, got.exitCode(), exitOK)
	}
	if got := executableStatus(noExecFile); got != executableNotExecutable || got.exitCode() != exitNotExecutable {
		t.Errorf("executableStatus(noexec) = (%v, %d), want (executableNotExecutable, %d)", got, got.exitCode(), exitNotExecutable)
	}
	if got := executableStatus(missing); got != executableNotFound || got.exitCode() != exitNotFound {
		t.Errorf("executableStatus(missing) = (%v, %d), want (executableNotFound, %d)", got, got.exitCode(), exitNotFound)
	}
}
