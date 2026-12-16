package sshwire

import (
	"strings"

	"golang.org/x/crypto/ssh"
)

// ValidPTY checks the RFC 4254 pty-req before forwarding its fields.
func ValidPTY(payload []byte) bool {
	var req struct {
		Term                         string
		Columns, Rows, Width, Height uint32
		Modes                        []byte
	}
	if len(payload) > 4096 || ssh.Unmarshal(payload, &req) != nil || len(req.Term) > 256 || strings.IndexByte(req.Term, 0) >= 0 {
		return false
	}
	// A mode is a one-byte opcode followed by a four-byte value. OpenSSH
	// ends the list with TTY_OP_END, including when no modes are set.
	for len(req.Modes) > 1 {
		if len(req.Modes) < 6 || req.Modes[0] == 0 || req.Modes[0] >= 160 {
			return false
		}
		req.Modes = req.Modes[5:]
	}
	return len(req.Modes) == 1 && req.Modes[0] == 0
}

// ValidControl confines post-start traffic to terminal updates, signals,
// and OpenSSH's end-of-write notification. A second start is never valid.
func ValidControl(name string, payload []byte, pty bool) bool {
	switch name {
	case "eow@openssh.com":
		return len(payload) == 0
	case "window-change":
		return pty && len(payload) == 16
	case "signal":
		var req struct{ Signal string }
		if ssh.Unmarshal(payload, &req) != nil {
			return false
		}
		switch req.Signal {
		case "ABRT", "ALRM", "FPE", "HUP", "ILL", "INT", "KILL", "PIPE", "QUIT", "SEGV", "TERM", "USR1", "USR2":
			return true
		}
	}
	return false
}
