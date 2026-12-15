package main

import (
	"syscall"

	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
)

// exitCode is a process exit status produced by bx or propagated from a
// wrapped child process.
type exitCode int

const (
	exitOK                exitCode = 0
	exitError             exitCode = 1
	exitUsage             exitCode = 2
	exitGHUnsupportedHost exitCode = 3
	exitMissingGrant      exitCode = 4
	exitGHPending         exitCode = 8
	exitPending           exitCode = 10
	exitDeclined          exitCode = 11
	exitExpired           exitCode = 12
	exitPendingGone       exitCode = 13
	exitNotExecutable     exitCode = 126
	exitNotFound          exitCode = 127
	exitSignalBase        exitCode = 128
	exitSSHError          exitCode = exitCode(sshwire.ExitTransportError)

	// Explicit gh-CLI aliases for shared exit statuses.
	exitGHError  exitCode = exitError
	exitGHCancel exitCode = exitUsage
	exitGHAuth   exitCode = exitMissingGrant
)

func exitForSignal(sig syscall.Signal) exitCode {
	return exitSignalBase + exitCode(sig)
}

// executableProbe classifies a PATH/executable stat probe before mapping to
// a shell-compatible exit status.
type executableProbe int

const (
	executableOK executableProbe = iota
	executableNotFound
	executableNotExecutable
)

func (p executableProbe) exitCode() exitCode {
	switch p {
	case executableOK:
		return exitOK
	case executableNotExecutable:
		return exitNotExecutable
	default:
		return exitNotFound
	}
}

// ghResult is the outcome of a Bxtion-routed gh handler: either an exitCode
// or a signal to fall back to native gh.
type ghResult struct {
	code     exitCode
	fallback bool
}

func ghDone(code exitCode) ghResult { return ghResult{code: code} }
func ghFallback() ghResult          { return ghResult{fallback: true} }
