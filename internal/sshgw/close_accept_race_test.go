package sshgw_test

import (
	"net"
	"testing"
	"time"
)

// pausedAccept is a listener whose Accept, after accepting a connection,
// waits until the listener is closed before returning it, and whose
// returned connection's Close waits for release: Serve then holds a socket
// it accepted while Close runs, and closing it is observable.
type pausedAccept struct {
	net.Listener
	accepted chan net.Conn
	stopping chan struct{}
	closing  chan struct{}
	release  chan struct{}
}

type pausedClose struct {
	*net.TCPConn
	gate *pausedAccept
}

func (p *pausedAccept) Accept() (net.Conn, error) {
	c, err := p.Listener.Accept()
	if err != nil {
		return nil, err
	}
	p.accepted <- c
	<-p.stopping
	return &pausedClose{TCPConn: c.(*net.TCPConn), gate: p}, nil
}

func (p *pausedAccept) Close() error {
	err := p.Listener.Close()
	close(p.stopping)
	return err
}

func (c *pausedClose) Close() error {
	close(c.gate.closing)
	<-c.gate.release
	return c.TCPConn.Close()
}

// TestCloseWaitsForConcurrentAccept closes the server while Serve holds a
// connection it has just accepted. Close must not return before Serve has
// closed that socket: otherwise the server can still write to it after
// Close returned.
func TestCloseWaitsForConcurrentAccept(t *testing.T) {
	e := newConcEnv(t)
	p := &pausedAccept{Listener: e.ln, accepted: make(chan net.Conn), stopping: make(chan struct{}), closing: make(chan struct{}), release: make(chan struct{})}
	e.ln = p
	e.serve()
	client, err := net.Dial("tcp", p.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	<-p.accepted
	done := make(chan error, 1)
	go func() { done <- e.srv.Close() }()
	// Serve is closing the accepted socket, and that close is held.
	select {
	case <-p.closing:
	case <-time.After(10 * time.Second):
		t.Fatal("Serve did not close the socket it accepted during Close")
	}
	select {
	case <-done:
		close(p.release)
		t.Fatal("Server.Close returned before Serve had closed the socket it accepted")
	case <-time.After(200 * time.Millisecond):
	}
	close(p.release)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Server.Close did not return")
	}
}
