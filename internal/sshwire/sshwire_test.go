package sshwire

import (
	"bytes"
	"encoding/binary"
	"testing"
)

func TestExitStatusPayload(t *testing.T) {
	t.Parallel()

	for _, code := range []ExitStatus{ExitOK, ExitError, 42, ExitTransportError, ExitStatusMax} {
		got := ExitStatusPayload(code)
		var want [4]byte
		binary.BigEndian.PutUint32(want[:], uint32(code))
		if !bytes.Equal(got, want[:]) {
			t.Errorf("ExitStatusPayload(%d) = %x, want %x", code, got, want)
		}
	}
}

func TestConstantsMatchWireValues(t *testing.T) {
	t.Parallel()

	if ExitTransportError != 255 || ExitStatusMax != 255 {
		t.Fatalf("ExitTransportError=%d ExitStatusMax=%d, want 255", ExitTransportError, ExitStatusMax)
	}
	if ExitStatusNone != -1 {
		t.Fatalf("ExitStatusNone=%d, want -1", ExitStatusNone)
	}
	if ReqExitStatus != "exit-status" || ReqExitSignal != "exit-signal" {
		t.Fatalf("channel request names = (%q, %q)", ReqExitStatus, ReqExitSignal)
	}
}
