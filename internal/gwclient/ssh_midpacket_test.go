package gwclient

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"golang.org/x/crypto/ssh"
)

// midPacketChannel is a session channel whose transport ended in the
// middle of an SSH packet: x/crypto/ssh then hands out the output already
// received and reports io.ErrUnexpectedEOF while it is read (the window
// adjustment that reading triggers fails with the transport's error).
type midPacketChannel struct {
	ssh.Channel
	out []byte
}

func (c *midPacketChannel) Read(p []byte) (int, error) {
	if len(c.out) == 0 {
		return 0, io.EOF
	}
	// x/crypto/ssh hands out the received output in pieces, each read
	// reporting the transport's error.
	n := copy(p[:min(len(p), 1000)], c.out)
	c.out = c.out[n:]
	return n, io.ErrUnexpectedEOF
}

func (c *midPacketChannel) Stderr() io.ReadWriter { return emptyStream{} }

func (c *midPacketChannel) SendRequest(name string, _ bool, _ []byte) (bool, error) {
	return name == "exec", nil
}

func (c *midPacketChannel) CloseWrite() error { return nil }
func (c *midPacketChannel) Close() error      { return nil }

type emptyStream struct{}

func (emptyStream) Read([]byte) (int, error)    { return 0, io.EOF }
func (emptyStream) Write(p []byte) (int, error) { return len(p), nil }

// TestSessionEndingMidPacketIsConnectionClosed runs a session whose
// transport ended in the middle of a packet after the command started:
// reading the server's socket ended at end of file, and reading the output
// reports io.ErrUnexpectedEOF. That is the server closing the connection,
// which OpenSSH reports as "Connection to <host> closed by remote host."
// with exit 255: ErrSSHConnectionClosed, not a failed read.
func TestSessionEndingMidPacketIsConnectionClosed(t *testing.T) {
	conn := &sshTransportConn{readErr: io.EOF}
	ch := &midPacketChannel{out: []byte("output before the drop\n")}
	reqs := make(chan *ssh.Request)
	close(reqs)
	var stdout emptyStream
	code, err := runSSHSession(context.Background(), conn, ch, reqs, SSHExecRequest{Command: "cmd", Stdout: stdout})
	if code != sshExitTransportError || !errors.Is(err, ErrSSHConnectionClosed) {
		t.Fatalf("code=%d err=%v, want %d %v", code, err, sshExitTransportError, ErrSSHConnectionClosed)
	}
}

type recordingWriter struct{ bytes.Buffer }

// TestSessionEndingMidPacketDeliversReceivedOutput checks that all output
// received before the transport ended mid-packet reaches stdout, though
// each read of it reports io.ErrUnexpectedEOF.
func TestSessionEndingMidPacketDeliversReceivedOutput(t *testing.T) {
	want := bytes.Repeat([]byte("received output\n"), 4096)
	conn := &sshTransportConn{readErr: io.EOF}
	ch := &midPacketChannel{out: bytes.Clone(want)}
	reqs := make(chan *ssh.Request)
	close(reqs)
	var stdout recordingWriter
	code, err := runSSHSession(context.Background(), conn, ch, reqs, SSHExecRequest{Command: "cmd", Stdout: &stdout})
	if code != sshExitTransportError || !errors.Is(err, ErrSSHConnectionClosed) {
		t.Fatalf("code=%d err=%v, want %d %v", code, err, sshExitTransportError, ErrSSHConnectionClosed)
	}
	if !bytes.Equal(stdout.Bytes(), want) {
		t.Fatalf("stdout got %d of the %d bytes received", stdout.Len(), len(want))
	}
}
