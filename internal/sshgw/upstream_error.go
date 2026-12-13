package sshgw

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net"
	"slices"
	"sync"

	"golang.org/x/crypto/ssh"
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

// HandshakeFailure describes a failed SSH client handshake to an upstream,
// for HandshakeStage.
type HandshakeFailure struct {
	// Err is the handshake's error.
	Err error
	// HostKeyAlgorithms are the host key algorithms the client offered:
	// those of the pinned host keys.
	HostKeyAlgorithms []string
	// HostKeyRejected: the host key callback refused the server's key.
	HostKeyRejected bool
	// TransportFailed: reading from or writing to the connection failed
	// (end of file, a timeout, a reset) during the handshake.
	TransportFailed bool
	// AuthAttempted: the client sent an authentication request.
	AuthAttempted bool
}

// HandshakeStage classifies a failed handshake. A host key the pinned keys
// do not match is a host key mismatch, also when the server offers none of
// the pinned keys' algorithms (a key of another type), which fails before
// the host key callback runs. A connection that failed is a handshake
// failure even after an authentication request: only an answer the server
// sent can be a refused login.
func HandshakeStage(f HandshakeFailure) UpstreamConnectStage {
	var negErr *ssh.AlgorithmNegotiationError
	switch {
	case f.HostKeyRejected:
		return ConnectStageHostKeyMismatch
	case errors.As(f.Err, &negErr) && len(f.HostKeyAlgorithms) > 0 && slices.Equal(negErr.SupportedAlgorithms, f.HostKeyAlgorithms):
		return ConnectStageHostKeyMismatch
	case f.TransportFailed:
		return ConnectStageHandshake
	case f.AuthAttempted:
		return ConnectStageAuth
	}
	return ConnectStageHandshake
}

// HandshakeConn records whether reading from or writing to the connection
// failed while it was open, for HandshakeFailure.TransportFailed. Failures
// after it was closed (x/crypto/ssh closes it when the handshake fails, and
// its reader then fails) are the close's doing and not recorded.
type HandshakeConn struct {
	net.Conn
	mu      sync.Mutex
	closing bool
	failed  bool
}

// NewHandshakeConn wraps conn for an SSH client handshake.
func NewHandshakeConn(conn net.Conn) *HandshakeConn {
	return &HandshakeConn{Conn: conn}
}

func (c *HandshakeConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.markFailed()
	}
	return n, err
}

func (c *HandshakeConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.markFailed()
	}
	return n, err
}

// Close marks the connection closing, then closes it.
func (c *HandshakeConn) Close() error {
	c.mu.Lock()
	c.closing = true
	c.mu.Unlock()
	return c.Conn.Close()
}

func (c *HandshakeConn) markFailed() {
	c.mu.Lock()
	if !c.closing {
		c.failed = true
	}
	c.mu.Unlock()
}

// Failed reports whether a read or write failed while the connection was
// open.
func (c *HandshakeConn) Failed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failed
}
