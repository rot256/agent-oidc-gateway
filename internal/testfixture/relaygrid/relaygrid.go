// Package relaygrid is the deterministic test harness for the gateway's
// relays of an upstream SSH exec (git upload-pack and receive-pack, box
// exec): relay-completion-design.md, rule 93.
//
// A Case scripts what the upstream sends (Play), how its transport ends,
// and how the agent takes the relayed output (SinkWriter). The upstream
// runs over an sshtest.MemPipe, which behaves like TCP: everything written
// before a FIN or a reset is delivered, then EOF or ECONNRESET, and
// corruption applies exactly to what is written after it is switched on.
// Run inside a testing/synctest bubble, "the upstream sent X before the
// transport ended" is a fact of the script, not of timing, and every wait
// is deterministic. Oracle computes the outcome the relay must report from
// the script alone.
//
// The reproductions in the design note map onto the grid as follows:
//   - the original false failure (a completed push, then a TCP reset) and
//     B3 (fast completed sessions): exit-eof-close with every end and the
//     Fast sink; the server that waits succeeds, one that ends at once
//     fails closed;
//   - R1 (a disconnect synthesizes EOF) and B2 (a failed pong write ends
//     the mux): the Corrupt end, where x/crypto/ssh ends the connection
//     itself;
//   - R2 (a slow agent): the Slow sink;
//   - R3 (window-adjust write errors), B1 (exit status before trailing
//     output, then the connection lost) and B5 (box loss): the
//     exit-before-the-last-chunk orders with Lost, Reset and Corrupt;
//   - B4 (the agent's copy fails): the Fail sink.
package relaygrid

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// Event is one thing the scripted upstream sends.
type Event int

const (
	Stdout Event = iota // a chunk of stdout data
	Stderr              // a chunk of stderr data
	Exit                // exit-status Status
	EOF                 // SSH_MSG_CHANNEL_EOF
	Close               // SSH_MSG_CHANNEL_CLOSE
	Lost                // the transport ends here (FIN); later events are never sent
)

// End is how the upstream's transport ends after its last event.
type End string

const (
	// Wait: the server waits for the client to disconnect, as OpenSSH
	// (serverloop.c) and GitHub (the client sends the disconnect) do. It
	// answers keepalive@openssh.com, refused, as OpenSSH does.
	Wait End = "wait"
	// FIN: the server closes the TCP connection at once.
	FIN End = "fin"
	// Reset: the server resets the connection at once.
	Reset End = "reset"
	// Corrupt: the next packet fails its MAC, so x/crypto/ssh ends the
	// connection itself, as on an SSH disconnect message or a failed pong
	// write.
	Corrupt End = "corrupt"
)

// Sink is how the agent takes the relayed output.
type Sink string

const (
	Fast Sink = "fast" // takes every byte at once
	Slow Sink = "slow" // takes nothing until the test releases it
	Fail Sink = "fail" // fails part-way through stdout, as a closed agent channel does
)

const (
	// Chunk is the size of a stdout chunk: three exceed the window-adjust
	// threshold.
	Chunk = 100 << 10
	// Status is the scripted exit status: non-zero, so a forwarded status
	// is told from a default.
	Status = 7
	// Hung is the outcome of a relay still waiting when the test gives
	// up: for a command still running, the correct one.
	Hung = 1000
)

// Case is one scripted session.
type Case struct {
	Events []Event
	End    End
	Sink   Sink
}

// Name names the case for t.Run.
func (c Case) Name() string {
	var b strings.Builder
	for _, e := range c.Events {
		b.WriteString([]string{"out", "err", "exit", "eof", "close", "LOST"}[e])
		b.WriteByte('-')
	}
	return b.String() + string(c.End) + "/" + string(c.Sink)
}

// Has reports whether the script sends e.
func (c Case) Has(e Event) bool {
	for _, x := range c.Events {
		if x == e {
			return true
		}
	}
	return false
}

// Expectation is the oracle's verdict on a case.
type Expectation struct {
	Status         uint32
	Stdout, Stderr []byte // what the agent receives when Status is the upstream's
}

// ChunkBytes is the content of stdout chunk i.
func ChunkBytes(i int) []byte { return bytes.Repeat([]byte{byte('a' + i)}, Chunk) }

// StderrLine is the content of a stderr chunk.
var StderrLine = []byte("remote: progress\n")

// Oracle computes the outcome rule 93 requires from the script:
//   - the agent cannot take the output: 255 at once;
//   - the upstream has not ended its output and the connection is up: the
//     command is still running, and the relay keeps waiting (Hung);
//   - it sent an exit status and ended its output (EOF or close) before
//     the transport ended, and the connection was still up to answer the
//     keepalive (Wait): its status, with every byte delivered;
//   - otherwise 255.
func (c Case) Oracle() Expectation {
	var stdout, stderr []byte
	var exit, ended, lost bool
	chunk := 0
	for _, e := range c.Events {
		if lost {
			break
		}
		switch e {
		case Stdout:
			stdout = append(stdout, ChunkBytes(chunk)...)
			chunk++
		case Stderr:
			stderr = append(stderr, StderrLine...)
		case Exit:
			exit = true
		case EOF, Close:
			ended = true
		case Lost:
			lost = true
		}
	}
	switch {
	case c.Sink == Fail:
		return Expectation{Status: 255}
	case !ended && !lost && c.End == Wait:
		return Expectation{Status: Hung}
	case exit && ended && !lost && c.End == Wait:
		return Expectation{Status: Status, Stdout: stdout, Stderr: stderr}
	}
	return Expectation{Status: 255}
}

// Cases enumerates the grid: event orders × transport ends × agent
// sinks. The orders cover an exit status after all output and before the
// last chunk (as OpenSSH sends it, session.c session_exit_message);
// output ended by EOF, close, both or neither; and the transport lost
// part-way, before and after the exit status.
func Cases() []Case {
	orders := [][]Event{
		{Stdout, Stdout, Stdout, Stderr, Exit, EOF, Close},
		{Stdout, Stdout, Stdout, Stderr, EOF, Exit, Close},
		{Stdout, Stdout, Stdout, Stderr, Exit, EOF},
		{Stdout, Stdout, Stdout, Stderr, Exit, Close},
		{Stdout, Stdout, Stdout, Stderr, Exit},
		{Stdout, Stdout, Stderr, Exit, Stdout, EOF, Close},
		{Stdout, Stdout, Stderr, Exit, Lost, Stdout, EOF, Close},
		{Stdout, Lost, Stdout, Stdout, Stderr, Exit, EOF, Close},
	}
	var cases []Case
	for _, o := range orders {
		for _, end := range []End{Wait, FIN, Reset, Corrupt} {
			for _, sink := range []Sink{Fast, Slow, Fail} {
				cases = append(cases, Case{Events: o, End: end, Sink: sink})
			}
		}
	}
	return cases
}

// Keys is a scripted upstream's SSH identity and the key the relay logs in
// with.
type Keys struct {
	Server     *ssh.ServerConfig
	HostKey    string // authorized-keys form, for the relay's pin
	ClientPEM  string // the relay's private key
	clientAuth string
}

// NewKeys makes the keys and a server configuration that accepts only the
// client key.
func NewKeys(t testing.TB) Keys {
	t.Helper()
	hostPEM, hostAuth := sshtest.GenerateEd25519KeyPair(t)
	clientPEM, clientAuth := sshtest.GenerateEd25519KeyPair(t)
	host, err := ssh.ParsePrivateKey([]byte(hostPEM))
	if err != nil {
		t.Fatal(err)
	}
	k := Keys{HostKey: hostAuth, ClientPEM: clientPEM, clientAuth: clientAuth}
	k.Server = &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) == strings.TrimSpace(k.clientAuth) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	k.Server.AddHostKey(host)
	return k
}

// Play runs the scripted upstream for c on srv: it accepts one session
// channel and its exec request, plays the events, then ends the transport.
func Play(c Case, srv *sshtest.MemPipe, cfg *ssh.ServerConfig) {
	defer srv.Close()
	sc, chans, reqs, err := ssh.NewServerConn(srv, cfg)
	if err != nil {
		return
	}
	defer sc.Close()
	// A server that waits for the client answers keepalive@openssh.com
	// (refused, as OpenSSH does). One whose connection ends after the
	// script never answers it: the end comes first.
	go func() {
		for r := range reqs {
			if c.End == Wait && r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
	}()
	nc, ok := <-chans
	if !ok {
		return
	}
	go func() {
		for nc := range chans {
			_ = nc.Reject(ssh.Prohibited, "one session")
		}
	}()
	ch, chReqs, err := nc.Accept()
	if err != nil {
		return
	}
	for req := range chReqs {
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		_ = req.Reply(true, nil)
		break
	}
	go ssh.DiscardRequests(chReqs)
	go func() { _, _ = io.Copy(io.Discard, ch) }()

	chunk := 0
	for _, e := range c.Events {
		switch e {
		case Stdout:
			_, _ = ch.Write(ChunkBytes(chunk))
			chunk++
		case Stderr:
			_, _ = ch.Stderr().Write(StderrLine)
		case Exit:
			var p [4]byte
			binary.BigEndian.PutUint32(p[:], Status)
			_, _ = ch.SendRequest("exit-status", false, p[:])
		case EOF:
			_ = ch.CloseWrite()
		case Close:
			_ = ch.Close()
		case Lost:
			return
		}
	}
	switch c.End {
	case Wait:
		_ = sc.Wait()
	case FIN:
	case Reset:
		srv.Reset()
	case Corrupt:
		srv.Corrupt()
		_, _, _ = sc.SendRequest("keepalive@openssh.com", false, nil)
	}
}

// SinkWriter is the agent's side of one relayed stream.
type SinkWriter struct {
	mode    Sink
	release <-chan struct{}
	limit   int
	buf     bytes.Buffer
}

// NewSinks returns the agent's stdout and stderr for c. A Slow sink takes
// nothing until release is closed; a Fail sink fails on stdout after half
// a chunk, and takes stderr.
func NewSinks(c Case, release <-chan struct{}) (stdout, stderr *SinkWriter) {
	stdout = &SinkWriter{mode: c.Sink, release: release, limit: Chunk / 2}
	stderr = &SinkWriter{mode: c.Sink, release: release, limit: 1 << 30}
	if c.Sink == Fail {
		stderr.mode = Fast
	}
	return stdout, stderr
}

func (w *SinkWriter) Write(p []byte) (int, error) {
	switch w.mode {
	case Slow:
		<-w.release
	case Fail:
		if w.buf.Len()+len(p) > w.limit {
			return 0, errors.New("agent channel closed")
		}
	}
	return w.buf.Write(p)
}

// Bytes is what the agent received.
func (w *SinkWriter) Bytes() []byte { return w.buf.Bytes() }

// Known describes a case the relay gets wrong, and why. A racy one is
// wrong in some runs and right in others.
type Known struct {
	Reason string
	Racy   bool
}

// Judge compares the relay's outcome with the oracle. A known failure is
// skipped with its reason; one that is not racy and now matches fails, so
// the list stays true.
func Judge(t *testing.T, c Case, got uint32, stdout, stderr []byte, known Known, isKnown bool) {
	t.Helper()
	mismatch := Mismatch(c.Oracle(), got, stdout, stderr)
	switch {
	case isKnown && known.Racy:
		if mismatch == "" {
			mismatch = "matched the oracle"
		}
		t.Skipf("known racy failure, %s (this run: %s)", known.Reason, mismatch)
	case isKnown && mismatch == "":
		t.Fatalf("listed as a known failure (%s) but now matches the oracle: remove it from the list", known.Reason)
	case isKnown:
		t.Skipf("known failure, %s: %s", known.Reason, mismatch)
	case mismatch != "":
		t.Fatal(mismatch)
	}
}

// Mismatch describes how the outcome differs from want, or is empty.
func Mismatch(want Expectation, got uint32, stdout, stderr []byte) string {
	switch {
	case got == Hung && want.Status != Hung:
		return fmt.Sprintf("relay hung, want exit status %d", want.Status)
	case got != Hung && want.Status == Hung:
		return fmt.Sprintf("exit status %d, want the relay to keep waiting for the output's end", got)
	case got != want.Status:
		return fmt.Sprintf("exit status %d, want %d", got, want.Status)
	case want.Status == Status && (!bytes.Equal(stdout, want.Stdout) || !bytes.Equal(stderr, want.Stderr)):
		return fmt.Sprintf("agent got %d/%d bytes of stdout and %d/%d of stderr with status %d", len(stdout), len(want.Stdout), len(stderr), len(want.Stderr), got)
	}
	return ""
}
