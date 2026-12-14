package sshgw

import (
	"context"
	"errors"
	"io"
	"time"

	"golang.org/x/crypto/ssh"
)

// UpstreamKeepaliveTimeout bounds the wait for the reply to the keepalive
// that confirms an upstream exec's result (ConfirmUpstreamAlive).
//
// On a live connection the reply takes one round trip to GitHub or the
// box: milliseconds, or a few hundred under load. The bound only matters
// when the upstream stops answering without closing the connection, and
// then decides how long a finished command waits before the gateway
// reports it as failed (255). It is the same bound as the upstream dial
// and handshake timeout (15 seconds, gitgw and sshgw defaultDialTimeout),
// the other wait on an upstream that does not answer: far above any round
// trip we can expect, yet short next to how long an agent waits for a git
// operation or a box command.
const UpstreamKeepaliveTimeout = 15 * time.Second

// errKeepaliveTimeout is ConfirmUpstreamAlive's error when no reply came
// within the timeout.
var errKeepaliveTimeout = errors.New("upstream keepalive unanswered")

// ConfirmUpstreamAlive decides whether an upstream exec's result can be
// trusted (design.md, "Relay completion"; rule 93). Call it once the exec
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
// After a timeout or ctx ending, the request stays pending until the
// caller closes conn.
func ConfirmUpstreamAlive(ctx context.Context, conn ssh.Conn, timeout time.Duration) error {
	reply := make(chan error, 1)
	go func() {
		_, _, err := conn.SendRequest("keepalive@openssh.com", true, nil)
		reply <- err
	}()
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case err := <-reply:
		return err
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errKeepaliveTimeout
	}
}

// upstreamOutput reads an upstream exec's stdout or stderr for the box
// relay. x/crypto/ssh sends a window adjustment after each read and
// returns its error with the data read (channel.go, ReadExtended): failing
// to send to the upstream loses none of what it already sent, so the
// relay keeps reading the buffered output to its end and delivers it.
// Whether that end was the upstream's is for ConfirmUpstreamAlive to
// decide.
type upstreamOutput struct{ r io.Reader }

func (u upstreamOutput) Read(p []byte) (int, error) {
	n, err := u.r.Read(p)
	if n > 0 && err != nil && !errors.Is(err, io.EOF) {
		return n, nil
	}
	return n, err
}
