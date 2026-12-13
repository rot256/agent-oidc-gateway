package sshgw_test

import (
	"context"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// countedSocket counts the gateway's open agent sockets.
type countedSocket struct {
	*net.TCPConn
	count *atomic.Int32
	once  sync.Once
}

func (c *countedSocket) Close() error {
	err := c.TCPConn.Close()
	c.once.Do(func() { c.count.Add(-1) })
	return err
}

// newSocketCountEnv is a gateway over TCP whose agent sockets are counted
// in count, with MaxConnections = 1.
func newSocketCountEnv(t *testing.T, count *atomic.Int32) *concEnv {
	t.Helper()
	target := startFakeTarget(t)
	gwHostPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	gwCAPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	signPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	log := auditlog.New(io.Discard, 100)
	cfg := concConfig(gwHostPrivPEM, gwCAPrivPEM, signPrivPEM, target.addr(), target.hostKeyAuth, target.acctPrivPEM, time.Hour)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	git := &blockingGitHandler{started: make(chan struct{}, 64)}
	srv, err := sshgw.NewServer(sshgw.Config{HostKeyPEM: gwHostPrivPEM, CAKeyPEM: gwCAPrivPEM, GitHandler: git, MaxConnections: 1}, svc, log)
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	env := &concEnv{caKeyPEM: gwCAPrivPEM, target: target, git: git, svc: svc, srv: srv}
	env.ln = wrappingListener{Listener: tcp, wrap: func(c net.Conn) net.Conn {
		count.Add(1)
		return &countedSocket{TCPConn: c.(*net.TCPConn), count: count}
	}}
	t.Cleanup(func() {
		_ = srv.Close()
		_ = tcp.Close()
		if env.serveDone != nil {
			<-env.serveDone
		}
	})
	env.serve()
	return env
}

// TestConnectionLimitCountsOpenSockets connects one agent after another,
// each closing its connection, with MaxConnections = 1: a connection whose
// agent has gone must not keep its socket open (the agent's end of file
// leaves nothing to drain), so the limit holds, and Server.Close returns
// with no socket open.
func TestConnectionLimitCountsOpenSockets(t *testing.T) {
	var count atomic.Int32
	e := newSocketCountEnv(t, &count)
	s := e.newSession(t)
	for i, user := range []string{"git", "sign", concBox + "+" + concAccount, "git", "git"} {
		c, err := e.dialAs(user, s)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := c.NewSession(); err != nil {
			t.Fatal(err)
		}
		if n := count.Load(); n > 1 {
			t.Errorf("connection %d (%s) served with %d gateway sockets open at MaxConnections=1", i+1, user, n)
		}
		_ = c.Close()
	}
	_ = e.srv.Close()
	if n := count.Load(); n != 0 {
		t.Errorf("Server.Close returned with %d gateway sockets open", n)
	}
}

// stallAtEOF is an agent connection that, once it reads end of file,
// neither reads further nor closes until release is closed, as a slow
// client keeps the gateway's socket draining.
type stallAtEOF struct {
	net.Conn
	eof     chan struct{}
	release chan struct{}
	once    sync.Once
}

func (c *stallAtEOF) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err == io.EOF {
		c.once.Do(func() { close(c.eof) })
		<-c.release
	}
	return n, err
}

// TestDrainingSocketHoldsLimitAndCloses ends a session whose agent then
// stalls instead of closing, so the gateway's socket is draining. That
// socket still counts against MaxConnections = 1: another agent is served
// only once it is closed. And Server.Close does not wait for a draining
// socket: it closes it and returns with no socket open.
func TestDrainingSocketHoldsLimitAndCloses(t *testing.T) {
	for _, shutdown := range []bool{false, true} {
		name := "a new connection waits"
		if shutdown {
			name = "server shutdown closes it"
		}
		t.Run(name, func(t *testing.T) {
			var count atomic.Int32
			e := newSocketCountEnv(t, &count)
			s := e.newSession(t)
			raw, err := net.Dial("tcp", e.ln.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			defer raw.Close()
			stall := &stallAtEOF{Conn: raw, eof: make(chan struct{}), release: make(chan struct{})}
			var releaseOnce sync.Once
			release := func() { releaseOnce.Do(func() { close(stall.release) }) }
			defer release()
			c, chans, reqs, err := ssh.NewClientConn(stall, e.ln.Addr().String(), &ssh.ClientConfig{
				Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
				User:            "git",
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(s.signer)},
				HostKeyCallback: ssh.FixedHostKey(e.srv.HostPublicKey()),
			})
			if err != nil {
				t.Fatal(err)
			}
			client := ssh.NewClient(c, chans, reqs)
			defer client.Close()
			if err := e.svc.RevokeSession(context.Background(), s.id, "approver-1", nil); err != nil {
				t.Fatal(err)
			}
			select {
			case <-stall.eof:
			case <-time.After(5 * time.Second):
				t.Fatal("the gateway did not close the connection")
			}
			// The gateway's socket is draining now.
			if shutdown {
				closed := make(chan struct{})
				go func() {
					_ = e.srv.Close()
					close(closed)
				}()
				select {
				case <-closed:
				case <-time.After(3 * time.Second):
					t.Fatal("Server.Close waited for the draining socket")
				}
				if n := count.Load(); n != 0 {
					t.Fatalf("Server.Close returned with %d gateway sockets open", n)
				}
				return
			}
			s2 := e.newSession(t)
			served := make(chan int32, 1)
			go func() {
				c2, err := e.dialAs("git", s2)
				if err != nil {
					served <- -1
					return
				}
				served <- count.Load()
				_ = c2.Close()
			}()
			select {
			case n := <-served:
				t.Fatalf("a second connection was served (%d sockets open) while the first socket was draining", n)
			case <-time.After(300 * time.Millisecond):
			}
			release()
			select {
			case n := <-served:
				if n != 1 {
					t.Fatalf("second connection served with %d gateway sockets open, want 1", n)
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the second connection was never served")
			}
		})
	}
}
