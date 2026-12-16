package sshgw

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
)

// UpstreamKeepaliveTimeout bounds the wait for the reply to the keepalive
// that confirms an upstream exec's result.
//
// On a live connection the reply takes one round trip to GitHub or the
// box: milliseconds, or a few hundred under load. The bound only matters
// when the upstream stops answering without closing the connection, and
// then decides how long a finished command waits before Baxter
// reports it as failed (255). It is the same bound as the upstream dial
// and handshake timeout (15 seconds, gitgw and sshgw defaultDialTimeout),
// the other wait on an upstream that does not answer: far above any round
// trip we can expect, yet short next to how long an agent waits for a git
// operation or a box command.
const UpstreamKeepaliveTimeout = 15 * time.Second

// errKeepaliveTimeout marks a confirmation that did not finish in time.
var errKeepaliveTimeout = errors.New("upstream keepalive unanswered")

// confirmUpstreamAlive decides whether an upstream exec's result can be
// trusted (design.md, "Git exit status"; rule 93). Call it once the exec
// has reported its exit status and both its output streams have ended.
//
// x/crypto/ssh cannot tell an EOF or channel close the upstream sent from
// one it synthesizes when the connection ends (mux.go, loop and dropAll),
// whatever ended it: a TCP reset or EOF, an SSH disconnect message, a MAC
// error, a failed write. It sends one keepalive@openssh.com global request
// and waits for the reply. Replies pass through the same packet loop, in
// wire order, as the channel's EOF and close: a reply (accepted or, as
// servers usually answer, refused) proves the loop was alive after those
// arrived, so they were the upstream's own and the output is complete. If
// the request fails, the connection ended first, the timeout passes, or
// ctx ends, the result cannot be confirmed and the caller fails closed.
//
// After a timeout or ctx ending the request may still be blocked writing
// to conn: the caller must then close the connection's raw transport, not
// only the SSH channel, whose close would wait for the same write.
func confirmUpstreamAlive(ctx context.Context, conn ssh.Conn) error {
	if err := context.Cause(ctx); err != nil {
		return err
	}
	reply := make(chan error, 1)
	go func() {
		_, _, err := conn.SendRequest("keepalive@openssh.com", true, nil)
		reply <- err
	}()
	select {
	case err := <-reply:
		return err
	case <-ctx.Done():
		return context.Cause(ctx)
	}
}

// UpstreamOutput drains an exec's output. When x/crypto/ssh returns data
// with an error from its window adjustment, abort releases the transport
// before the peer can get stuck waiting for more window. The bytes are
// valid, and closing the transport lets the SSH mux finish draining its
// receive buffers before the reader reaches EOF.
func UpstreamOutput(r io.Reader, abort func()) io.Reader {
	return upstreamOutput{r, abort}
}

type upstreamOutput struct {
	r     io.Reader
	abort func()
}

func (u upstreamOutput) Read(p []byte) (int, error) {
	n, err := u.r.Read(p)
	if n > 0 && err != nil && !errors.Is(err, io.EOF) {
		u.abort()
		return n, nil
	}
	return n, err
}

// ExitResult is what an upstream exec reported about its end.
type ExitResult struct {
	// Type is sshwire.ReqExitStatus or sshwire.ReqExitSignal, or empty when
	// the exec sent neither or its requests contradict each other.
	Type sshwire.ChannelRequestType
	// Payload is the request's payload, to forward unchanged.
	Payload []byte
	// Status is the exit status when Type is sshwire.ReqExitStatus.
	Status sshwire.ExitStatus
}

// Valid reports whether the exec sent exactly one well-formed exit request.
func (r ExitResult) Valid() bool { return r.Type != "" }

// ExitRequests consumes an upstream exec channel's requests and records its
// exit request. An exec reports its end once: a second exit-status or
// exit-signal, or a malformed one, makes the result invalid, as no single
// result can then be trusted.
//
// Requests are handed over by x/crypto/ssh's packet loop in wire order, but
// consumed here independently of it. ConfirmAndResult takes that into
// account: after the keepalive reply it collects every request the loop
// had already queued, so a request the upstream sent before answering the
// keepalive is always part of the result.
type ExitRequests struct {
	reqs  <-chan *ssh.Request
	known chan struct{}
	fence chan chan struct{}
	done  chan struct{}

	knownOnce sync.Once
	mu        sync.Mutex
	result    ExitResult
	got       bool
	conflict  bool
}

// NewExitRequests starts consuming reqs, an upstream exec channel's
// requests. It ends when reqs closes, with the channel.
func NewExitRequests(reqs <-chan *ssh.Request) *ExitRequests {
	e := &ExitRequests{
		reqs:  reqs,
		known: make(chan struct{}),
		fence: make(chan chan struct{}),
		done:  make(chan struct{}),
	}
	go e.run()
	return e
}

func (e *ExitRequests) run() {
	defer close(e.done)
	defer e.markKnown()
	for {
		select {
		case r, ok := <-e.reqs:
			if !ok {
				return
			}
			e.handle(r)
		case ack := <-e.fence:
			// Requests queued before the reply are already in the buffer.
		drain:
			for {
				select {
				case r, ok := <-e.reqs:
					if !ok {
						close(ack)
						return
					}
					e.handle(r)
				default:
					break drain
				}
			}
			close(ack)
		}
	}
}

func (e *ExitRequests) markKnown() {
	e.knownOnce.Do(func() { close(e.known) })
}

// handle records the exit before acknowledging it over the transport.
func (e *ExitRequests) handle(r *ssh.Request) {
	reqType := sshwire.ChannelRequestType(r.Type)
	isExit := reqType == sshwire.ReqExitStatus || reqType == sshwire.ReqExitSignal
	if isExit {
		e.mu.Lock()
		switch {
		case e.got:
			e.conflict = true
		case !validExitRequest(r):
			e.conflict = true
		default:
			e.got = true
			e.result = ExitResult{Type: reqType, Payload: append([]byte(nil), r.Payload...)}
			if reqType == sshwire.ReqExitStatus {
				e.result.Status = sshwire.ExitStatus(binary.BigEndian.Uint32(r.Payload))
			}
		}
		e.mu.Unlock()
		e.markKnown()
	}
	if r.WantReply {
		_ = r.Reply(isExit, nil)
	}
}

func validExitRequest(r *ssh.Request) bool {
	if sshwire.ChannelRequestType(r.Type) == sshwire.ReqExitStatus {
		return len(r.Payload) == 4
	}
	var signal struct {
		Name        string
		CoreDumped  bool
		Message     string
		LanguageTag string
	}
	return ssh.Unmarshal(r.Payload, &signal) == nil && signal.Name != ""
}

// Known is closed once the exec sent an exit request, or its requests
// ended without one.
func (e *ExitRequests) Known() <-chan struct{} { return e.known }

// Done is closed once the exec's requests have ended.
func (e *ExitRequests) Done() <-chan struct{} { return e.done }

// Result returns the exit request recorded so far.
func (e *ExitRequests) Result() ExitResult {
	e.mu.Lock()
	defer e.mu.Unlock()
	if !e.got || e.conflict {
		return ExitResult{}
	}
	return e.result
}

// ConfirmAndResult confirms the upstream on conn
// and returns the exit result as it stands once the confirmation's reply
// arrived, including requests the upstream sent before it. It returns an
// error when the upstream cannot be confirmed; the caller then closes the
// connection's raw transport.
func (e *ExitRequests) ConfirmAndResult(ctx context.Context, conn ssh.Conn, timeout time.Duration) (ExitResult, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, timeout, errKeepaliveTimeout)
	defer cancel()
	if err := confirmUpstreamAlive(ctx, conn); err != nil {
		return ExitResult{}, err
	}
	ack := make(chan struct{})
	select {
	case e.fence <- ack:
		select {
		case <-ack:
		case <-ctx.Done():
			return ExitResult{}, context.Cause(ctx)
		}
	case <-e.done:
	case <-ctx.Done():
		return ExitResult{}, context.Cause(ctx)
	}
	return e.Result(), nil
}
