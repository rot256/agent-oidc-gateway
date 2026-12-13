package sshgw_test

import (
	"errors"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
)

// acceptEntered closes entered when Accept is first called.
type acceptEntered struct {
	net.Listener
	entered chan struct{}
	once    sync.Once
}

func (l *acceptEntered) Accept() (net.Conn, error) {
	l.once.Do(func() { close(l.entered) })
	return l.Listener.Accept()
}

// TestSecondServeIsRejected calls Serve twice on one server. The second
// call must fail with ErrAlreadyServing (closing its listener) rather than
// replace the first listener, and Close must then return and stop the
// first Serve.
func TestSecondServeIsRejected(t *testing.T) {
	e := newConcEnv(t)
	first := &acceptEntered{Listener: e.ln, entered: make(chan struct{})}
	firstDone := make(chan error, 1)
	go func() { firstDone <- e.srv.Serve(first) }()
	waitDone(t, "the first Serve's Accept", first.entered)

	second, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	secondDone := make(chan error, 1)
	go func() { secondDone <- e.srv.Serve(second) }()
	select {
	case err := <-secondDone:
		if !errors.Is(err, sshgw.ErrAlreadyServing) {
			t.Fatalf("second Serve = %v, want ErrAlreadyServing", err)
		}
	case <-time.After(2 * time.Second):
		// Let the cleanup's Close finish: it would wait for both.
		_ = second.Close()
		_ = e.ln.Close()
		t.Fatal("second Serve did not return")
	}
	if _, err := second.Accept(); err == nil {
		t.Fatal("the rejected Serve left its listener open")
	}

	closed := make(chan error, 1)
	go func() { closed <- e.srv.Close() }()
	select {
	case <-closed:
	case <-time.After(5 * time.Second):
		_ = e.ln.Close()
		t.Fatal("Close did not return")
	}
	select {
	case <-firstDone:
	case <-time.After(5 * time.Second):
		t.Fatal("the first Serve did not return after Close")
	}
}
