package sshgw_test

import (
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// gatedListener hands out a single connection, but only once the test
// releases it, and then reports net.ErrClosed after Close. This reproduces a
// Serve goroutine that was preempted between Accept returning and starting
// the connection handler while Server.Close ran to completion.
type gatedListener struct {
	conn          net.Conn
	acceptEntered chan struct{}
	release       chan struct{}
	closed        chan struct{}
	closeOnce     sync.Once
	handed        atomic.Bool
}

func (l *gatedListener) Accept() (net.Conn, error) {
	if l.handed.CompareAndSwap(false, true) {
		close(l.acceptEntered)
		<-l.release
		return l.conn, nil
	}
	<-l.closed
	return nil, net.ErrClosed
}

func (l *gatedListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *gatedListener) Addr() net.Addr { return l.conn.LocalAddr() }

// usageConn records whether anything other than Close touched the conn.
type usageConn struct {
	net.Conn
	used   atomic.Int64
	closed atomic.Bool
}

func (c *usageConn) Read(p []byte) (int, error) {
	c.used.Add(1)
	return c.Conn.Read(p)
}

func (c *usageConn) Write(p []byte) (int, error) {
	c.used.Add(1)
	return c.Conn.Write(p)
}

func (c *usageConn) SetDeadline(d time.Time) error {
	c.used.Add(1)
	return c.Conn.SetDeadline(d)
}

func (c *usageConn) Close() error {
	c.closed.Store(true)
	return c.Conn.Close()
}

// TestConcurrencyServeAcceptAfterClose checks Close's contract that no
// connection handler runs once Close has returned: a connection that Accept
// yields while Close runs (after the listener was closed) must be closed by
// Serve without being handled.
func TestConcurrencyServeAcceptAfterClose(t *testing.T) {
	env := newConcEnv(t)
	hostPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	caPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	for i := 0; i < concScale(10, 3); i++ {
		srvSide, clientSide := net.Pipe()
		conn := &usageConn{Conn: srvSide}
		ln := &gatedListener{
			conn:          conn,
			acceptEntered: make(chan struct{}),
			release:       make(chan struct{}),
			closed:        make(chan struct{}),
		}
		srv, err := sshgw.NewServer(sshgw.Config{HostKeyPEM: hostPEM, CAKeyPEM: caPEM}, env.svc, nil)
		if err != nil {
			t.Fatal(err)
		}
		base := takeGoroutineBaseline()

		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.Serve(ln) }()
		waitDone(t, "Accept", ln.acceptEntered)

		// Close waits for Serve, so Accept returns the connection while
		// Close is running (once it has closed the listener).
		closeDone := make(chan error, 1)
		go func() { closeDone <- srv.Close() }()
		waitDone(t, "listener close", ln.closed)
		close(ln.release)
		if err := waitDone(t, "Close", closeDone); err != nil {
			t.Fatalf("Close: %v", err)
		}
		if err := waitDone(t, "Serve", serveDone); err != nil {
			t.Fatalf("Serve returned %v after Close, want nil", err)
		}
		// Let any handler that was started anyway finish before inspecting.
		waitGoroutines(t, base)
		_ = clientSide.Close()

		if n := conn.used.Load(); n != 0 {
			t.Fatalf("iteration %d: connection handled after Close returned (%d reads, writes or deadline changes)", i, n)
		}
		if !conn.closed.Load() {
			t.Fatalf("iteration %d: connection accepted after Close was left open", i)
		}
	}
}
