package sshwire

import (
	"golang.org/x/crypto/ssh"
	"testing"
)

func TestTerminalControls(t *testing.T) {
	pty := ssh.Marshal(struct {
		Term                         string
		Columns, Rows, Width, Height uint32
		Modes                        []byte
	}{"xterm-256color", 80, 24, 0, 0, []byte{1, 0, 0, 0, 3, 0}})
	if !ValidPTY(pty) || ValidPTY(pty[:len(pty)-1]) || ValidPTY(append(pty, 1)) {
		t.Fatal("bad PTY request validation")
	}
	signal := ssh.Marshal(struct{ Signal string }{"INT"})
	for _, tt := range []struct {
		name      string
		payload   []byte
		pty, want bool
	}{
		{"eow@openssh.com", nil, false, true},
		{"signal", signal, false, true},
		{"signal", signal[1:], true, false},
		{"window-change", make([]byte, 16), true, true},
		{"window-change", make([]byte, 16), false, false},
		{"window-change", make([]byte, 15), true, false},
		{"pty-req", pty, true, false},
		{"exec", nil, true, false},
		{"subsystem", nil, false, false},
		{"env", nil, true, false},
	} {
		if got := ValidControl(tt.name, tt.payload, tt.pty); got != tt.want {
			t.Errorf("%s (pty %v) = %v", tt.name, tt.pty, got)
		}
	}
}
