package sshgw

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
)

// UpstreamConnectStage classifies which phase of connecting to an upstream
// SSH server failed. Shared by bastion sessions and the stateless git relay.
type UpstreamConnectStage string

const (
	ConnectStageDial            UpstreamConnectStage = "dial"
	ConnectStageHandshake       UpstreamConnectStage = "handshake"
	ConnectStageHostKeyMismatch UpstreamConnectStage = "hostkey_mismatch"
	ConnectStageAuth            UpstreamConnectStage = "auth"
	ConnectStageOpenChannel     UpstreamConnectStage = "open_channel"
	ConnectStageEnv             UpstreamConnectStage = "env"
	ConnectStageExecRejected    UpstreamConnectStage = "exec_rejected"
	ConnectStageOther           UpstreamConnectStage = "other"
)

// AuditValue returns s if it is a known stage constant, else ConnectStageOther.
func (s UpstreamConnectStage) AuditValue() string {
	switch s {
	case ConnectStageDial,
		ConnectStageHandshake,
		ConnectStageHostKeyMismatch,
		ConnectStageAuth,
		ConnectStageOpenChannel,
		ConnectStageEnv,
		ConnectStageExecRejected,
		ConnectStageOther:
		return string(s)
	default:
		return string(ConnectStageOther)
	}
}

// UpstreamConnectError reports a failure connecting to an upstream SSH
// server: a box, or GitHub for the git relay. Stage classifies the failure
// for the agent's message, which stays short and secret-free; LogID names
// the gateway log line that records Err.
type UpstreamConnectError struct {
	Stage UpstreamConnectStage
	LogID string
	Err   error
}

// NewUpstreamConnectError returns a connect failure with a new log id.
func NewUpstreamConnectError(stage UpstreamConnectStage, err error) *UpstreamConnectError {
	return &UpstreamConnectError{Stage: stage, LogID: newLogID(), Err: err}
}

// AsUpstreamConnectError returns the connect failure err carries, or err as
// a failure of ConnectStageOther with a new log id.
func AsUpstreamConnectError(err error) *UpstreamConnectError {
	var ce *UpstreamConnectError
	if errors.As(err, &ce) {
		return ce
	}
	return NewUpstreamConnectError(ConnectStageOther, err)
}

func (e *UpstreamConnectError) Error() string { return e.Err.Error() }
func (e *UpstreamConnectError) Unwrap() error { return e.Err }

// LogFields returns the audit fields of the failure: its stage, the log id
// the agent's message names, and the underlying error. The error comes from
// dialing and talking to the configured upstream (its configured address,
// the upstream's replies), never from what the agent sent.
func (e *UpstreamConnectError) LogFields() []any {
	return []any{"stage", e.Stage.AuditValue(), "log_id", e.LogID, "error", e.Err.Error()}
}

func newLogID() string {
	var buf [4]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return "00000000"
	}
	return hex.EncodeToString(buf[:])
}

// sshExitConnectFailed is the exit status of a box command the gateway
// could not start because it could not reach or log in to the box: 255, as
// ssh itself exits when it cannot connect.
const sshExitConnectFailed = 255

// boxConnectMessage is the agent's message for a failure to reach or log in
// to a box. It names only the box and account (validated against the
// gateway's configuration when the agent logged in) and the log id; never
// addresses, keys or the upstream's error text.
func boxConnectMessage(box, account string, e *UpstreamConnectError) string {
	var msg string
	switch e.Stage {
	case ConnectStageDial:
		msg = "could not connect to box " + box + ": the box is unreachable"
	case ConnectStageHostKeyMismatch:
		msg = "could not connect to box " + box + ": its host key does not match the gateway's configuration"
	case ConnectStageAuth:
		msg = "could not connect to box " + box + ": the box refused the login as " + account
	default:
		msg = "could not run the command on box " + box
	}
	return "gateway: " + msg + " (log " + e.LogID + ")\n"
}
