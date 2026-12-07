package sshgw_test

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// pipeListener is an in-memory net.Listener (of memConns) so the gateway can run inside a
// synctest bubble, where real sockets would never count as durably blocked.
type pipeListener struct {
	conns     chan net.Conn
	closed    chan struct{}
	closeOnce sync.Once
}

func newPipeListener() *pipeListener {
	return &pipeListener{conns: make(chan net.Conn), closed: make(chan struct{})}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

func (l *pipeListener) Close() error {
	l.closeOnce.Do(func() { close(l.closed) })
	return nil
}

func (l *pipeListener) Addr() net.Addr { return pipeAddr{} }

func (l *pipeListener) dial() (net.Conn, error) {
	srvSide, clientSide := newMemConnPair()
	select {
	case l.conns <- srvSide:
		return clientSide, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}

// memConn is one end of a buffered in-memory connection. Unlike net.Pipe,
// writes do not wait for the peer to read, so both SSH peers can send their
// version banners at once. Blocking uses sync.Cond, which synctest treats as
// durably blocked. Deadlines are accepted and ignored.
type memConn struct {
	rx, tx *memBuf
}

type memBuf struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool
}

func newMemBuf() *memBuf {
	b := &memBuf{}
	b.cond = sync.NewCond(&b.mu)
	return b
}

func (b *memBuf) close() {
	b.mu.Lock()
	b.closed = true
	b.cond.Broadcast()
	b.mu.Unlock()
}

func newMemConnPair() (*memConn, *memConn) {
	a, b := newMemBuf(), newMemBuf()
	return &memConn{rx: a, tx: b}, &memConn{rx: b, tx: a}
}

func (c *memConn) Read(p []byte) (int, error) {
	c.rx.mu.Lock()
	defer c.rx.mu.Unlock()
	for c.rx.buf.Len() == 0 && !c.rx.closed {
		c.rx.cond.Wait()
	}
	if c.rx.buf.Len() == 0 {
		return 0, io.EOF
	}
	return c.rx.buf.Read(p)
}

func (c *memConn) Write(p []byte) (int, error) {
	c.tx.mu.Lock()
	defer c.tx.mu.Unlock()
	if c.tx.closed {
		return 0, net.ErrClosed
	}
	c.tx.buf.Write(p)
	c.tx.cond.Broadcast()
	return len(p), nil
}

func (c *memConn) Close() error {
	c.rx.close()
	c.tx.close()
	return nil
}

func (c *memConn) LocalAddr() net.Addr              { return pipeAddr{} }
func (c *memConn) RemoteAddr() net.Addr             { return pipeAddr{} }
func (c *memConn) SetDeadline(time.Time) error      { return nil }
func (c *memConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memConn) SetWriteDeadline(time.Time) error { return nil }

type pipeAddr struct{}

func (pipeAddr) Network() string { return "pipe" }
func (pipeAddr) String() string  { return "pipe" }

// TestTimingGrantExpiryClosesBastionConnection checks the per-connection
// grant watcher on fake time: periodic rechecks keep an idle bastion
// connection open for the grant's whole lifetime, and the connection is
// closed at the instant the grant expires, not a recheck interval (or any
// other delay) later.
func TestTimingGrantExpiryClosesBastionConnection(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			access  = 10 * time.Minute
			recheck = 3 * time.Minute
		)
		hostPEM, _ := sshtest.GenerateEd25519KeyPair(t)
		caPEM, _ := sshtest.GenerateEd25519KeyPair(t)
		_, boxHostKey := sshtest.GenerateEd25519KeyPair(t)
		acctPEM, _ := sshtest.GenerateEd25519KeyPair(t)
		signPEM, _ := sshtest.GenerateEd25519KeyPair(t)
		// The box is never dialled: no exec is run on this connection.
		cfg := concConfig(hostPEM, caPEM, signPEM, "127.0.0.1:1", boxHostKey, acctPEM, access)

		svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 100))
		if err != nil {
			t.Fatal(err)
		}
		defer svc.Close()
		srv, err := sshgw.NewServer(sshgw.Config{
			HostKeyPEM:      hostPEM,
			CAKeyPEM:        caPEM,
			RecheckInterval: recheck,
		}, svc, nil)
		if err != nil {
			t.Fatal(err)
		}
		ln := newPipeListener()
		serveDone := make(chan error, 1)
		go func() { serveDone <- srv.Serve(ln) }()
		defer func() {
			_ = srv.Close()
			<-serveDone
		}()

		sess, expiresAt := newConcSession(t, svc)
		if got := time.Until(expiresAt); got != access {
			t.Fatalf("grant lifetime = %s, want %s", got, access)
		}

		conn, err := ln.dial()
		if err != nil {
			t.Fatal(err)
		}
		c, chans, reqs, err := ssh.NewClientConn(conn, "pipe", &ssh.ClientConfig{
			Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
			User:            concBox + "+" + concAccount,
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(sess.signer)},
			HostKeyCallback: ssh.FixedHostKey(srv.HostPublicKey()),
		})
		if err != nil {
			t.Fatalf("handshake: %v", err)
		}
		client := ssh.NewClient(c, chans, reqs)
		defer client.Close()
		closed := make(chan struct{})
		go func() {
			_ = client.Wait()
			close(closed)
		}()

		isClosed := func() bool {
			select {
			case <-closed:
				return true
			default:
				return false
			}
		}

		// Several recheck intervals pass while the grant is live, up to one
		// tick before it expires.
		time.Sleep(time.Until(expiresAt.Add(-time.Nanosecond)))
		synctest.Wait()
		if isClosed() {
			t.Fatalf("connection closed %s before the grant expired", time.Until(expiresAt))
		}

		// The expiry timer fires exactly at expiresAt; nothing else may need
		// to elapse before the connection is closed.
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if !isClosed() {
			t.Fatal("connection still open once the grant expired")
		}
	})
}
