// Package sshwire defines shared SSH channel wire constants and exit-status
// helpers used by sshgw, gitgw, gwclient, and cmd/bx.
package sshwire

import (
	"encoding/binary"

	"golang.org/x/crypto/ssh"
)

// ExitStatus is an RFC 4254 SSH exit-status value.
type ExitStatus uint32

const (
	// ExitOK indicates successful remote command completion.
	ExitOK ExitStatus = 0
	// ExitError indicates a generic remote command or refusal error.
	ExitError ExitStatus = 1
	// ExitTransportError is OpenSSH's 255 status for transport, connect, or
	// relay failures where the remote command result cannot be confirmed.
	ExitTransportError ExitStatus = 255
	// ExitStatusMax is the largest 8-bit exit status representable on POSIX.
	ExitStatusMax ExitStatus = 255
)

// AuditExitStatus is a signed exit status recorded in audit logs, where
// ExitStatusNone (-1) marks an operation that ended without a numeric status
// (such as termination by signal).
type AuditExitStatus int

// ExitStatusNone indicates no numeric exit status was reported.
const ExitStatusNone AuditExitStatus = -1

// ChannelRequestType names an SSH session channel request type (RFC 4254).
type ChannelRequestType string

const (
	// ReqExitStatus carries a big-endian uint32 exit status.
	ReqExitStatus ChannelRequestType = "exit-status"
	// ReqExitSignal carries a terminating signal name and metadata.
	ReqExitSignal ChannelRequestType = "exit-signal"
)

// ExitStatusPayload encodes code as the 4-byte RFC 4254 exit-status payload.
func ExitStatusPayload(code ExitStatus) []byte {
	var payload [4]byte
	binary.BigEndian.PutUint32(payload[:], uint32(code))
	return payload[:]
}

// SendExitStatus sends an RFC 4254 exit-status channel request without
// requesting a reply.
func SendExitStatus(ch ssh.Channel, code ExitStatus) (bool, error) {
	return ch.SendRequest(string(ReqExitStatus), false, ExitStatusPayload(code))
}
