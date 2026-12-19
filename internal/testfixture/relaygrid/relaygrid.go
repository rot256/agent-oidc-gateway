// Package relaygrid is the deterministic test harness for Baxter's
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
// the script alone, and Judge checks the relay against it: the exit status,
// every byte the agent received, and the keepalives the upstream saw.
//
// The reproductions in the design note map onto the grid as follows:
//   - the original false failure (a completed push, then a TCP reset) and
//     B3 (fast completed sessions): exit-eof-close with every end and the
//     Fast sink; the server that waits succeeds, one that ends at once
//     fails closed;
//   - R1 (a disconnect synthesizes EOF) and B2 (the mux ends itself): the
//     Corrupt end, where x/crypto/ssh ends the connection on a MAC
//     failure. A failed pong write ends the mux the same way, but cannot be
//     scripted: x/crypto/ssh v0.61.0 has no server-side ping@openssh.com;
//   - R2 (a slow agent): the Slow sink;
//   - R3 (window-adjust write errors): the WriteFail end, where the
//     Baxter's writes fail while the upstream's output still arrives; the
//     relay must deliver all of it, then report 255;
//   - B1 (exit status before trailing output, then the connection lost)
//     and B5 (box loss): the exit-before-the-last-chunk orders with Lost,
//     Reset and Corrupt;
//   - B4 (the agent's copy fails): the Fail sink;
//   - contradictory results (an exit status and an exit signal): the
//     Signal event and the SignalBeforeReply end.
package relaygrid

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"

	"golang.org/x/crypto/ssh"

	"github.com/zksecurity/baxter/internal/testfixture/sshtest"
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
	Signal              // exit-signal TERM
)

// End is how the upstream's transport ends after its last event.
type End string

const (
	// Wait: the server waits for the client to disconnect, as OpenSSH
	// (serverloop.c) and GitHub (the client sends the disconnect) do. It
	// answers keepalive@openssh.com, refused, as OpenSSH does.
	Wait End = "wait"
	// SignalBeforeReply: as Wait, but on the keepalive the server first
	// sends an exit-signal and waits for its acknowledgment, then replies:
	// the relay must take the signal into account.
	SignalBeforeReply       End = "signal-before-reply"
	QueuedSignalBeforeReply End = "queued-signal-before-reply"
	NoReply                 End = "no-reply"
	StallKeepalive          End = "stall-keepalive"
	CloseWriteFail          End = "close-write-fail"
	CloseWriteStall         End = "close-write-stall"
	FreezeAfterReply        End = "freeze-after-reply"
	EarlyWriteFail          End = "early-write-fail"
	// FIN: the server closes the TCP connection at once.
	FIN End = "fin"
	// Reset: the server resets the connection at once.
	Reset End = "reset"
	// Corrupt: the next packet fails its MAC, so x/crypto/ssh ends the
	// connection itself, as on an SSH disconnect message or a failed pong
	// write.
	Corrupt End = "corrupt"
	// WriteFail: after the SSH packet loop buffers the upstream's output,
	// Baxter's remaining writes fail, including window adjustments
	// for bytes its relay still has to read and deliver.
	WriteFail End = "write-fail"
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
	// NoExit is the outcome of a relay that ended the agent's channel
	// without an exit request, which the agent's ssh reports as 255 but
	// Baxter must not rely on.
	NoExit = 2000
	// SignalOutcome is the outcome of a relay that forwarded an exit
	// signal.
	SignalOutcome = 3000
)

// Case is one scripted session.
type Case struct {
	Events []Event
	End    End
	Sink   Sink
	// Prefix is stdout the upstream sends before the events: a push's
	// advertisement flush, so the relay takes its push paths.
	Prefix []byte
	// StderrPrefix precedes Prefix so a push refusal triggered by the
	// advertisement cannot close the upstream before the banner is sent.
	StderrPrefix []byte
	// Input, when non-nil, is the exact stdin the server must receive
	// before sending the rest of its output.
	Input []byte
	// FirstChunk optionally replaces the first stdout chunk.
	FirstChunk []byte
	// StderrChunk optionally replaces each stderr chunk.
	StderrChunk []byte
	// FailWindowOn selects the output stream that triggers EarlyWriteFail.
	FailWindowOn Event
	// IgnoreStdin simulates a command that never reads the agent's input.
	IgnoreStdin bool
	// StartEvents, if set, gates the script after the handshake and input.
	StartEvents   <-chan struct{}
	ExitStatus    uint32
	ForwardSignal bool
}

// Name names the case for t.Run.
func (c Case) Name() string {
	var b strings.Builder
	for _, e := range c.Events {
		b.WriteString([]string{"out", "err", "exit", "eof", "close", "LOST", "signal"}[e])
		b.WriteByte('-')
	}
	return b.String() + string(c.End) + "/" + string(c.Sink)
}

// Expectation is the oracle's verdict on a case.
type Expectation struct {
	Status uint32
	// Failed is a gateway-generated failure, distinct from a confirmed 255.
	Failed bool
	// Reason is the expected failure code. If a disconnect and an output
	// read can race, WindowMayFail permits a failed window adjustment too.
	Reason        string
	WindowMayFail bool
	// Stdout and Stderr are everything the upstream sent before the
	// transport ended, which the agent must receive in full unless its
	// sink fails (then a prefix), whatever the status.
	Stdout, Stderr []byte
	// Prefix: a fault interrupts delivery, so the agent receives a prefix of each.
	Prefix bool
	// Keepalive: the script permits the relay to attempt confirmation and
	// the peer can observe it, even when it withholds the reply.
	Keepalive bool
}

// CheckReason compares a failure's audit reason with the script's causes.
func (w Expectation) CheckReason(got string) error {
	if got == w.Reason || w.WindowMayFail && got == "upstream_window_failed" {
		return nil
	}
	if w.WindowMayFail {
		return fmt.Errorf("audit reason %q, want %q or upstream_window_failed", got, w.Reason)
	}
	return fmt.Errorf("audit reason %q, want %q", got, w.Reason)
}

// chunkBytes is the content of stdout chunk i.
func (c Case) chunkBytes(i int) []byte {
	if i == 0 && c.FirstChunk != nil {
		return c.FirstChunk
	}
	return bytes.Repeat([]byte{byte('a' + i)}, Chunk)
}

func (c Case) stderrBytes() []byte {
	if c.StderrChunk != nil {
		return c.StderrChunk
	}
	return StderrLine
}

// StderrLine is the default content of a stderr chunk.
var StderrLine = []byte("remote: progress\n")

// Oracle computes the outcome rule 93 requires from the script:
//   - the agent cannot take the output: 255 at once;
//   - the upstream has not ended its output and the connection is up: the
//     command is still running, and the relay keeps waiting (Hung);
//   - it sent one exit status, no exit signal, and ended its output (EOF
//     or close) before the transport ended, and the connection was still
//     up to answer the keepalive (Wait, or SignalBeforeReply on a channel
//     the server already closed, which cannot carry the signal): its
//     status;
//   - otherwise 255.
//
// In every case but a failing sink, the agent receives everything the
// upstream sent before the transport ended.
func (c Case) Oracle() Expectation {
	stdout := append([]byte(nil), c.Prefix...)
	stderr := append([]byte(nil), c.StderrPrefix...)
	var exit, signal, ended, closed, lost bool
	chunk := 0
	for _, e := range c.Events {
		if lost {
			break
		}
		switch e {
		case Stdout:
			stdout = append(stdout, c.chunkBytes(chunk)...)
			chunk++
		case Stderr:
			stderr = append(stderr, c.stderrBytes()...)
		case Exit:
			exit = true
		case Signal:
			signal = true
		case EOF:
			ended = true
		case Close:
			ended, closed = true, true
		case Lost:
			lost = true
		}
	}
	want := Expectation{Status: 255, Failed: true, Stdout: stdout, Stderr: stderr, Prefix: c.Sink == Fail || c.End == EarlyWriteFail}
	answers := c.End == Wait || c.End == CloseWriteFail || c.End == CloseWriteStall || c.End == FreezeAfterReply
	lateSignal := c.End == SignalBeforeReply || c.End == QueuedSignalBeforeReply
	waits := answers || lateSignal
	valid := exit && !signal || c.ForwardSignal && signal && !exit
	switch {
	case c.Sink == Fail:
		want.Reason = "output_incomplete"
	case c.End == EarlyWriteFail:
		want.Reason = "upstream_window_failed"
	case !ended && !lost && waits:
		want.Status, want.Failed = Hung, false
	case valid && ended && !lost && (answers || lateSignal && closed):
		want.Status, want.Failed = c.ExitStatus, false
		if signal {
			want.Status = SignalOutcome
		}
	case !valid || lateSignal && !closed && ended && !lost:
		want.Reason = "no_exit_status"
	default:
		want.Reason = "upstream_unconfirmed"
	}
	// A disconnect can prevent a window adjustment while buffered
	// output is still being read. Which error surfaces first depends
	// on whether the reader returns window before the transport breaks.
	broken := lost || c.End == FIN || c.End == Reset || c.End == Corrupt || c.End == WriteFail
	want.WindowMayFail = broken && c.Sink != Fail && len(stdout)+len(stderr) > 0
	want.Keepalive = c.Sink != Fail && valid && ended && !lost && (waits || c.End == NoReply)
	return want
}

// Cases enumerates the grid: event orders × transport ends × agent
// sinks. The orders cover an exit status after all output and before the
// last chunk (as OpenSSH sends it, session.c session_exit_message);
// output ended by EOF, close, both or neither; the transport lost
// part-way, before and after the exit status; and an exit signal after
// the exit status.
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
		{Stdout, Stdout, Stdout, Stderr, Exit, Signal, EOF, Close},
	}
	var cases []Case
	for _, o := range orders {
		for _, end := range []End{Wait, SignalBeforeReply, FIN, Reset, Corrupt, WriteFail} {
			// A running command with every window adjustment already sent
			// might never write again. The early-write-fail case tests a
			// blocked window explicitly.
			if end == WriteFail && !slices.Contains(o, EOF) && !slices.Contains(o, Close) {
				continue
			}
			for _, sink := range []Sink{Fast, Slow, Fail} {
				cases = append(cases, Case{Events: o, End: end, Sink: sink, ExitStatus: Status})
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

// Observed is what the scripted upstream saw of the relay's global
// requests.
type Observed struct {
	mu         sync.Mutex
	keepalives int
	problems   []string
}

func (o *Observed) problem(format string, args ...any) {
	o.mu.Lock()
	o.problems = append(o.problems, fmt.Sprintf(format, args...))
	o.mu.Unlock()
}

// Check reports what the relay did wrong with its global requests: any
// request other than keepalive@openssh.com, more than one, one sent before
// the upstream had sent its exit status and ended its output, or none when
// the upstream stayed up and the relay could request confirmation.
func (o *Observed) Check(want Expectation) []string {
	o.mu.Lock()
	defer o.mu.Unlock()
	problems := append([]string(nil), o.problems...)
	if o.keepalives > 1 {
		problems = append(problems, fmt.Sprintf("%d keepalives, want at most one", o.keepalives))
	}
	if want.Keepalive && o.keepalives != 1 {
		problems = append(problems, fmt.Sprintf("%d keepalives to confirm the exit status, want one", o.keepalives))
	}
	return problems
}

// Play runs the scripted upstream for c on srv: it accepts one session
// channel and its exec request, plays the events, then ends the transport.
// obs records the relay's global requests.
func Play(c Case, srv *sshtest.MemPipe, cfg *ssh.ServerConfig, obs *Observed) {
	defer srv.Close()
	sc, chans, reqs, err := ssh.NewServerConn(srv, cfg)
	if err != nil {
		return
	}
	defer sc.Close()

	var (
		mu      sync.Mutex
		exited  bool // the exit status was sent
		ended   bool // EOF or close was sent
		channel ssh.Channel
	)
	// A server that waits for the client answers keepalive@openssh.com
	// (refused, as OpenSSH does). One whose connection ends after the
	// script never answers it: the end comes first.
	go func() {
		for r := range reqs {
			mu.Lock()
			ready, ch := exited && ended, channel
			mu.Unlock()
			obs.mu.Lock()
			if r.Type == "keepalive@openssh.com" {
				obs.keepalives++
			}
			obs.mu.Unlock()
			switch {
			case r.Type != "keepalive@openssh.com":
				obs.problem("global request %q, want only keepalive@openssh.com", r.Type)
			case !ready:
				obs.problem("keepalive sent before the upstream sent its exit status and ended its output")
			}
			if !r.WantReply {
				obs.problem("keepalive did not request a reply")
				continue
			}
			switch c.End {
			case Wait, CloseWriteFail, CloseWriteStall, FreezeAfterReply:
				switch c.End {
				case CloseWriteFail:
					srv.FailPeerWrites()
				case CloseWriteStall:
					srv.StallPeerWrites()
				case FreezeAfterReply:
					srv.StallReads()
				}
				_ = r.Reply(false, nil)
			case SignalBeforeReply, QueuedSignalBeforeReply:
				if ch != nil {
					_, _ = ch.SendRequest("exit-signal", c.End == SignalBeforeReply, signalPayload())
				}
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
	mu.Lock()
	channel = ch
	mu.Unlock()

	if len(c.StderrPrefix) > 0 {
		_, _ = ch.Stderr().Write(c.StderrPrefix)
	}
	if len(c.Prefix) > 0 {
		_, _ = ch.Write(c.Prefix)
	}
	if c.IgnoreStdin {
		// Let the agent fill the receive window before the command exits.
		synctest.Wait()
	} else if c.Input != nil {
		stdin, err := io.ReadAll(ch)
		if err != nil || !bytes.Equal(stdin, c.Input) {
			obs.problem("upstream received stdin %q (%v), want %q", stdin, err, c.Input)
		}
	} else {
		go func() { _, _ = io.Copy(io.Discard, ch) }()
	}
	if c.StartEvents != nil {
		<-c.StartEvents
	}
	armWriteFailure := sync.OnceFunc(func() {
		if c.End != WriteFail {
			return
		}
		// The reply fences the preceding data through Baxter's packet
		// loop. With a slow sink the bytes are buffered there before its
		// readers try the window adjustments that will fail.
		_, _ = ch.SendRequest("relay-grid-buffered@fixture", true, nil)
		srv.FailPeerWrites()
	})
	failWindow := sync.OnceFunc(srv.FailPeerWrites)
	chunk := 0
	for _, e := range c.Events {
		if c.End == EarlyWriteFail && e == c.FailWindowOn {
			failWindow()
		}
		switch e {
		case Stdout:
			_, _ = ch.Write(c.chunkBytes(chunk))
			chunk++
		case Stderr:
			_, _ = ch.Stderr().Write(c.stderrBytes())
		case Exit:
			var p [4]byte
			binary.BigEndian.PutUint32(p[:], c.ExitStatus)
			mu.Lock()
			_, _ = ch.SendRequest("exit-status", c.End == EarlyWriteFail, p[:])
			exited = true
			mu.Unlock()
		case Signal:
			// Wait for the relay to record the signal before EOF or a reset.
			// Otherwise confirmation can fail while the conflicting signal
			// is still queued, changing the audit reason.
			_, _ = ch.SendRequest("exit-signal", true, signalPayload())
			mu.Lock()
			exited = true
			mu.Unlock()
		case EOF:
			armWriteFailure()
			if c.End == StallKeepalive {
				srv.StallPeerWrites()
			}
			mu.Lock()
			_ = ch.CloseWrite()
			ended = true
			mu.Unlock()
		case Close:
			armWriteFailure()
			mu.Lock()
			_ = ch.Close()
			ended = true
			mu.Unlock()
		case Lost:
			return
		}
	}
	armWriteFailure()
	switch c.End {
	case Wait, SignalBeforeReply, QueuedSignalBeforeReply, WriteFail, NoReply, StallKeepalive, CloseWriteFail, CloseWriteStall, FreezeAfterReply, EarlyWriteFail:
		_ = sc.Wait()
	case FIN:
	case Reset:
		srv.Reset()
	case Corrupt:
		srv.Corrupt()
		_, _, _ = sc.SendRequest("keepalive@openssh.com", false, nil)
	}
}

func signalPayload() []byte {
	return ssh.Marshal(struct {
		Signal     string
		CoreDumped bool
		Msg, Lang  string
	}{Signal: "TERM"})
}

// SinkWriter is the agent's side of one relayed stream.
type SinkWriter struct {
	mode    Sink
	release <-chan struct{}
	limit   int
	mu      sync.Mutex
	buf     bytes.Buffer
}

// NewSinks returns the agent's stdout and stderr for c. A Slow sink takes
// nothing until release is closed; a Fail sink fails on stdout after half
// a chunk, and takes stderr.
func NewSinks(c Case, release <-chan struct{}) (stdout, stderr *SinkWriter) {
	stdout = &SinkWriter{mode: c.Sink, release: release, limit: len(c.Prefix) + Chunk/2}
	stderr = &SinkWriter{mode: c.Sink, release: release, limit: 1 << 30}
	if c.Sink == Fail {
		stderr.mode = Fast
	}
	return stdout, stderr
}

func (w *SinkWriter) Write(p []byte) (int, error) {
	if w.mode == Slow {
		<-w.release
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.mode == Fail && w.buf.Len()+len(p) > w.limit {
		return 0, errors.New("agent channel closed")
	}
	return w.buf.Write(p)
}

// Bytes is what the agent received.
func (w *SinkWriter) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.buf.Bytes()...)
}

// Outcome is what a relay did in one case.
type Outcome struct {
	// Status is the exit status the agent received (or Hung, NoExit,
	// SignalOutcome).
	Status uint32
	// Stdout and Stderr are the bytes the agent received from the
	// upstream (an adapter removes Baxter's own message first).
	Stdout, Stderr []byte
	// Observed is what the upstream saw of the relay's global requests.
	Observed *Observed
	// Problems are adapter-specific failures, such as a missing audit
	// entry.
	Problems []string
}

// Judge compares the relay's outcome with the oracle.
func Judge(t *testing.T, c Case, got Outcome) {
	t.Helper()
	want := c.Oracle()
	problems := Mismatch(want, got.Status, got.Stdout, got.Stderr)
	if got.Observed != nil && got.Status != Hung {
		problems = append(problems, got.Observed.Check(want)...)
	}
	problems = append(problems, got.Problems...)
	if len(problems) > 0 {
		t.Fatal(strings.Join(problems, "; "))
	}
}

// Mismatch describes how the outcome differs from want.
func Mismatch(want Expectation, got uint32, stdout, stderr []byte) []string {
	switch {
	case got == Hung && want.Status != Hung:
		return []string{fmt.Sprintf("relay hung, want exit status %d", want.Status)}
	case got != Hung && want.Status == Hung:
		return []string{fmt.Sprintf("exit status %s, want the relay to keep waiting for the output's end", statusName(got))}
	case want.Status == Hung:
		return nil
	}
	var problems []string
	if got != want.Status {
		problems = append(problems, fmt.Sprintf("exit status %s, want %d", statusName(got), want.Status))
	}
	for _, s := range []struct {
		name      string
		got, want []byte
	}{{"stdout", stdout, want.Stdout}, {"stderr", stderr, want.Stderr}} {
		ok := bytes.Equal(s.got, s.want)
		if want.Prefix {
			ok = bytes.HasPrefix(s.want, s.got)
		}
		if !ok {
			what := "all"
			if want.Prefix {
				what = "a prefix"
			}
			problems = append(problems, fmt.Sprintf("agent got %d bytes of %s, want %s of the %d the upstream sent", len(s.got), s.name, what, len(s.want)))
		}
	}
	return problems
}

func statusName(s uint32) string {
	switch s {
	case NoExit:
		return "none (no exit request)"
	case SignalOutcome:
		return "an exit signal"
	case Hung:
		return "hung"
	}
	return fmt.Sprint(s)
}
