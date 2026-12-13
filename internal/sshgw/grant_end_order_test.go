package sshgw_test

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// readRecordingConn records whether a read has failed.
type readRecordingConn struct {
	net.Conn
	mu     sync.Mutex
	failed bool
}

func (c *readRecordingConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.mu.Lock()
		c.failed = true
		c.mu.Unlock()
	}
	return n, err
}

func (c *readRecordingConn) readFailed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failed
}

// heldCloseConn is the gateway's connection to the box. Closing it closes
// the connection, then waits until hold is closed: whatever the gateway does
// before its next step happens first.
type heldCloseConn struct {
	net.Conn
	hold <-chan struct{}
}

func (c *heldCloseConn) Close() error {
	err := c.Conn.Close()
	<-c.hold
	return err
}

// TestGrantEndDropsAgentConnectionFirst checks that when a grant ends
// during a box session, the agent's connection is closed before the box
// connection is, so the agent sees the connection drop (OpenSSH prints
// "Connection to <host> closed by remote host.") and never a session
// channel the gateway closed after the box went away (OpenSSH stays silent).
// The box connection's close is held until the agent's session has ended,
// so a gateway that closes the box connection first ends the session over a
// still-open agent connection.
func TestGrantEndDropsAgentConnectionFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(svc *credservice.Manager, s concSession) error
	}{
		{"grant revoked", func(svc *credservice.Manager, s concSession) error {
			return svc.RevokeGrant(context.Background(), s.id, s.grantID, "approver-1", nil)
		}},
		{"session revoked", func(svc *credservice.Manager, s concSession) error {
			return svc.RevokeSession(context.Background(), s.id, "approver-1", nil)
		}},
		{"server closed", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostPEM, _ := sshtest.GenerateEd25519KeyPair(t)
			caPEM, _ := sshtest.GenerateEd25519KeyPair(t)
			boxHostPEM, boxHostKey := sshtest.GenerateEd25519KeyPair(t)
			acctPEM, acctPubAuth := sshtest.GenerateEd25519KeyPair(t)
			signPEM, _ := sshtest.GenerateEd25519KeyPair(t)
			cfg := concConfig(hostPEM, caPEM, signPEM, "127.0.0.1:1", boxHostKey, acctPEM, time.Hour)
			svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 100))
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()
			srv, err := sshgw.NewServer(sshgw.Config{HostKeyPEM: hostPEM, CAKeyPEM: caPEM}, svc, nil)
			if err != nil {
				t.Fatal(err)
			}

			boxLn, execStarted, _, closeBox := startPipeBox(t, boxHostPEM, acctPubAuth)
			defer closeBox()
			sessionEnded := make(chan struct{})
			srv.SetDialContextForTest(func(context.Context, string, string) (net.Conn, error) {
				c, err := boxLn.dial()
				if err != nil {
					return nil, err
				}
				return &heldCloseConn{Conn: c, hold: sessionEnded}, nil
			})
			ln := newPipeListener()
			serveDone := make(chan error, 1)
			go func() { serveDone <- srv.Serve(ln) }()
			defer func() {
				_ = srv.Close()
				<-serveDone
			}()

			sess, _ := newConcSession(t, svc)
			raw, err := ln.dial()
			if err != nil {
				t.Fatal(err)
			}
			conn := &readRecordingConn{Conn: raw}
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

			ch, chReqs, err := client.OpenChannel("session", nil)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"block"})); err != nil || !ok {
				t.Fatalf("exec: ok=%v err=%v", ok, err)
			}
			<-execStarted
			// The session ends when the gateway closes the channel or the
			// connection; note whether the connection had failed by then.
			droppedFirst := make(chan bool, 1)
			go func() {
				for r := range chReqs {
					if r.WantReply {
						_ = r.Reply(false, nil)
					}
				}
				droppedFirst <- conn.readFailed()
				close(sessionEnded)
			}()

			if tc.end == nil {
				go func() { _ = srv.Close() }()
			} else if err := tc.end(svc, sess); err != nil {
				t.Fatal(err)
			}
			select {
			case dropped := <-droppedFirst:
				if !dropped {
					t.Fatal("the gateway closed the agent's session over a live connection; want the connection dropped first")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the agent's session did not end after the grant ended")
			}
		})
	}
}

// cancelReportingGitHandler stands in for the git relay: it accepts the
// exec and, once its context is cancelled, ends the agent's session with an
// exit status, as a relay whose upstream was closed does.
type cancelReportingGitHandler struct {
	mu      sync.Mutex
	ctx     context.Context
	started chan struct{}
}

func (h *cancelReportingGitHandler) HandleExec(ctx context.Context, req sshgw.GitExecRequest) {
	h.mu.Lock()
	h.ctx = ctx
	h.mu.Unlock()
	if req.Request.WantReply {
		_ = req.Request.Reply(true, nil)
	}
	close(h.started)
	<-ctx.Done()
	_ = req.Channel.CloseWrite()
	_, _ = req.Channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{255}))
	_ = req.Channel.Close()
}

func (h *cancelReportingGitHandler) cancelled() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ctx != nil && h.ctx.Err() != nil
}

// lateCloseConn is the gateway's side of the agent's connection. A close
// after the git operation was cancelled (the order the test rejects) is
// held until the agent's session has ended, so whatever the cancelled
// relay sends meanwhile reaches the agent; a close that comes first goes
// through at once.
//
// With duringClose set, the first close instead runs duringClose and is
// held whatever the order, until the agent's session has ended or 2 s, so
// another closer runs while this close is still in progress.
type lateCloseConn struct {
	net.Conn
	git         *cancelReportingGitHandler
	agentEnded  <-chan struct{}
	duringClose func()
	once        sync.Once
}

func (c *lateCloseConn) Close() error {
	c.once.Do(func() {
		switch {
		case c.duringClose != nil:
			c.duringClose()
			select {
			case <-c.agentEnded:
			case <-time.After(2 * time.Second):
			}
		case c.git.cancelled():
			select {
			case <-c.agentEnded:
			case <-time.After(10 * time.Second):
			}
		}
	})
	return c.Conn.Close()
}

type wrappingListener struct {
	net.Listener
	wrap func(net.Conn) net.Conn
}

func (l wrappingListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.wrap(c), nil
}

// TestGitSessionEndDropsAgentConnectionFirst checks that when the session
// ends or the server shuts down during a git exec, the gateway closes the agent's connection before
// it cancels the git operation, as for box sessions: a cancelled relay
// would otherwise end the agent's session with an exit status over a live
// connection, which git's SSH client takes for the command ending instead
// of the connection being dropped.
func TestGitSessionEndDropsAgentConnectionFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(svc *credservice.Manager, srv *sshgw.Server, s concSession) error
	}{
		{"session revoked", func(svc *credservice.Manager, _ *sshgw.Server, s concSession) error {
			return svc.RevokeSession(context.Background(), s.id, "approver-1", nil)
		}},
		{"server closed", func(_ *credservice.Manager, srv *sshgw.Server, _ concSession) error {
			go func() { _ = srv.Close() }()
			return nil
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testGitEndDropsAgentConnectionFirst(t, tc.end, false)
		})
	}
	// The server shuts down while the session's revocation is still
	// closing the connection: Server.Close must not cancel the git
	// operation before that close has finished.
	t.Run("server closed while the revocation closes", func(t *testing.T) {
		testGitEndDropsAgentConnectionFirst(t, func(svc *credservice.Manager, _ *sshgw.Server, s concSession) error {
			return svc.RevokeSession(context.Background(), s.id, "approver-1", nil)
		}, true)
	})
}

func testGitEndDropsAgentConnectionFirst(t *testing.T, end func(*credservice.Manager, *sshgw.Server, concSession) error, closeServerDuringClose bool) {
	hostPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	caPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	_, boxHostKey := sshtest.GenerateEd25519KeyPair(t)
	acctPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	signPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	cfg := concConfig(hostPEM, caPEM, signPEM, "127.0.0.1:1", boxHostKey, acctPEM, time.Hour)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 100))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	git := &cancelReportingGitHandler{started: make(chan struct{})}
	srv, err := sshgw.NewServer(sshgw.Config{HostKeyPEM: hostPEM, CAKeyPEM: caPEM, GitHandler: git}, svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	agentEnded := make(chan struct{})
	pipe := newPipeListener()
	ln := wrappingListener{Listener: pipe, wrap: func(c net.Conn) net.Conn {
		lc := &lateCloseConn{Conn: c, git: git, agentEnded: agentEnded}
		if closeServerDuringClose {
			lc.duringClose = func() { go func() { _ = srv.Close() }() }
		}
		return lc
	}}
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ln) }()
	defer func() {
		_ = srv.Close()
		<-serveDone
	}()

	sess, _ := newConcSession(t, svc)
	raw, err := pipe.dial()
	if err != nil {
		t.Fatal(err)
	}
	conn := &readRecordingConn{Conn: raw}
	c, chans, reqs, err := ssh.NewClientConn(conn, "pipe", &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            "git",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(sess.signer)},
		HostKeyCallback: ssh.FixedHostKey(srv.HostPublicKey()),
	})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()

	ch, chReqs, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, ch) }()
	if ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"git-upload-pack 'o/r.git'"})); err != nil || !ok {
		t.Fatalf("exec: ok=%v err=%v", ok, err)
	}
	<-git.started
	droppedFirst := make(chan bool, 1)
	go func() {
		for r := range chReqs {
			if r.WantReply {
				_ = r.Reply(false, nil)
			}
		}
		droppedFirst <- conn.readFailed()
		close(agentEnded)
	}()

	if err := end(svc, srv, sess); err != nil {
		t.Fatal(err)
	}
	select {
	case dropped := <-droppedFirst:
		if !dropped {
			t.Fatal("the gateway ended the agent's git session over a live connection; want the connection dropped first")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the agent's git session did not end after the session ended")
	}
}

// firstReadErrConn records the first error reading from the connection.
type firstReadErrConn struct {
	net.Conn
	mu  sync.Mutex
	err error
}

func (c *firstReadErrConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.mu.Lock()
		if c.err == nil {
			c.err = err
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *firstReadErrConn) firstErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.err
}

// TestGrantEndWhileUploadingEndsWithEOF revokes the grant of a box session
// while the agent keeps uploading stdin, so data keeps arriving at the
// gateway's socket when the connection is closed.
// The agent must read end of file, as from a server closing the
// connection, not a reset: an SSH client reports a reset as failing to
// reach the server (OpenSSH and gw ssh print "Connection to <host> closed
// by remote host." only for the end of file).
//
// The same holds for git connections (a push uploading its pack) when the
// session ends.
func TestGrantEndWhileUploadingEndsWithEOF(t *testing.T) {
	t.Run("box exec, grant revoked", func(t *testing.T) { testUploadEndsWithEOF(t, false) })
	t.Run("git, session revoked", func(t *testing.T) { testUploadEndsWithEOF(t, true) })
}

func testUploadEndsWithEOF(t *testing.T, git bool) {
	env := newConcEnv(t)
	env.serve()
	sess := env.newSession(t)
	raw, err := net.Dial("tcp", env.ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	conn := &firstReadErrConn{Conn: raw}
	// The box's "cat", and the git handler, read stdin as it comes, so
	// the upload keeps streaming into the gateway until it closes.
	user, command := concBox+"+"+concAccount, "cat"
	if git {
		user, command = "git", "git-receive-pack 'test-repo.git'"
		env.git.drain.Store(true)
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, env.ln.Addr().String(), &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(sess.signer)},
		HostKeyCallback: ssh.FixedHostKey(env.srv.HostPublicKey()),
	})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	s, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	stdin, err := s.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := s.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, stdout) }()
	if err := s.Start(command); err != nil {
		t.Fatal(err)
	}
	if git {
		<-env.git.started
	}
	uploading := make(chan struct{})
	go func() {
		chunk := make([]byte, 32<<10)
		var once sync.Once
		for {
			if _, err := stdin.Write(chunk); err != nil {
				return
			}
			once.Do(func() { close(uploading) })
		}
	}()
	<-uploading

	var endErr error
	if git {
		endErr = env.svc.RevokeSession(context.Background(), sess.id, "approver-1", nil)
	} else {
		endErr = env.svc.RevokeGrant(context.Background(), sess.id, sess.grantID, "approver-1", nil)
	}
	if endErr != nil {
		t.Fatal(endErr)
	}
	done := make(chan error, 1)
	go func() { done <- s.Wait() }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the session did not end after the grant ended")
	}
	if err := conn.firstErr(); !errors.Is(err, io.EOF) {
		t.Fatalf("the agent's connection ended with %v, want end of file", err)
	}
}

// heldConn holds its first close until release is closed, recording
// whether the close had completed.
type heldConn struct {
	net.Conn
	entered chan struct{}
	release chan struct{}
	once    sync.Once
	mu      sync.Mutex
	done    bool
}

func (c *heldConn) Close() error {
	c.once.Do(func() {
		close(c.entered)
		<-c.release
		_ = c.Conn.Close()
		c.mu.Lock()
		c.done = true
		c.mu.Unlock()
	})
	return c.Conn.Close()
}

func (c *heldConn) closed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.done
}

// TestServerCloseWaitsForCloseInProgress calls Server.Close while another
// Close is still closing an agent's connection: the second call must not
// return before that close has finished, so its caller (the gateway
// shutting down) never goes on while connections are still open.
func TestServerCloseWaitsForCloseInProgress(t *testing.T) {
	hostPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	caPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	_, boxHostKey := sshtest.GenerateEd25519KeyPair(t)
	acctPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	signPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	cfg := concConfig(hostPEM, caPEM, signPEM, "127.0.0.1:1", boxHostKey, acctPEM, time.Hour)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 100))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	git := &cancelReportingGitHandler{started: make(chan struct{})}
	srv, err := sshgw.NewServer(sshgw.Config{HostKeyPEM: hostPEM, CAKeyPEM: caPEM, GitHandler: git}, svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	held := &heldConn{entered: make(chan struct{}), release: make(chan struct{})}
	pipe := newPipeListener()
	ln := wrappingListener{Listener: pipe, wrap: func(c net.Conn) net.Conn {
		held.Conn = c
		return held
	}}
	serveDone := make(chan error, 1)
	go func() { serveDone <- srv.Serve(ln) }()

	sess, _ := newConcSession(t, svc)
	raw, err := pipe.dial()
	if err != nil {
		t.Fatal(err)
	}
	c, chans, reqs, err := ssh.NewClientConn(raw, "pipe", &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            "git",
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(sess.signer)},
		HostKeyCallback: ssh.FixedHostKey(srv.HostPublicKey()),
	})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	client := ssh.NewClient(c, chans, reqs)
	defer client.Close()
	ch, _, err := client.OpenChannel("session", nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _, _ = io.Copy(io.Discard, ch) }()
	if ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"git-upload-pack 'o/r.git'"})); err != nil || !ok {
		t.Fatalf("exec: ok=%v err=%v", ok, err)
	}
	<-git.started

	first := make(chan struct{})
	go func() {
		_ = srv.Close()
		close(first)
	}()
	waitFor(t, "the first Close to start closing the connection", func() bool {
		select {
		case <-held.entered:
			return true
		default:
			return false
		}
	})
	second := make(chan bool, 1)
	go func() {
		_ = srv.Close()
		second <- held.closed()
	}()
	// The second Close must still be waiting while the connection's close
	// is held.
	select {
	case completed := <-second:
		if !completed {
			t.Fatal("a second Server.Close returned while the first was still closing a connection")
		}
	case <-time.After(200 * time.Millisecond):
	}
	close(held.release)
	select {
	case completed := <-second:
		if !completed {
			t.Fatal("a second Server.Close returned before the connection was closed")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the second Server.Close did not return")
	}
	<-first
	<-serveDone
}
