package gitgw

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// opCtxAuth wraps an authorizer, recording the context of the operation's
// first authorization: the operation's own context, cancelled when the
// operation is.
type opCtxAuth struct {
	Authorizer
	mu  sync.Mutex
	ctx context.Context
}

func (a *opCtxAuth) AuthorizeSession(ctx context.Context, sessionID string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	a.mu.Lock()
	if a.ctx == nil {
		a.ctx = ctx
	}
	a.mu.Unlock()
	return a.Authorizer.AuthorizeSession(ctx, sessionID, pair)
}

func (a *opCtxAuth) cancelled() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.ctx != nil && a.ctx.Err() != nil
}

// lateCloseConn is the gateway's side of the agent's connection. A close
// that comes after the operation was cancelled (the order this test
// rejects) is held until the agent's session has ended, so whatever the
// cancelled relay sends meanwhile reaches the agent. A close that comes
// first goes through at once.
//
// With duringClose set, the first close instead runs duringClose and is
// held whatever the order, until the agent's session has ended or 2 s, so
// another closer runs while this close is still in progress.
type lateCloseConn struct {
	net.Conn
	auth        *opCtxAuth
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
		case c.auth.cancelled():
			select {
			case <-c.agentEnded:
			case <-time.After(10 * time.Second):
			}
		}
	})
	return c.Conn.Close()
}

type lateCloseListener struct {
	net.Listener
	wrap func(net.Conn) net.Conn
}

func (l lateCloseListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.wrap(c), nil
}

// agentReadConn records whether a read on the agent's side has failed.
type agentReadConn struct {
	net.Conn
	mu     sync.Mutex
	failed bool
}

func (c *agentReadConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.mu.Lock()
		c.failed = true
		c.mu.Unlock()
	}
	return n, err
}

func (c *agentReadConn) readFailed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.failed
}

// TestGitGrantEndDropsAgentConnectionFirst checks that when the grant or the
// session ends during a git fetch over the gateway's SSH listener, the
// agent's connection is closed before the operation is cancelled. Cancelling
// first lets the relay end the agent's session with an exit status over a
// connection that is still open, which an SSH client takes for the command
// ending (exit status 255 without a word) instead of the connection being
// dropped (OpenSSH: "Connection to <host> closed by remote host.").
func TestGitGrantEndDropsAgentConnectionFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(mgr *credservice.Manager, sessionID, grantID string) error
		// closeServerDuringClose shuts the server down while the
		// connection close the end started is still in progress.
		closeServerDuringClose bool
	}{
		{"grant revoked", func(mgr *credservice.Manager, sessionID, grantID string) error {
			return mgr.RevokeGrant(context.Background(), sessionID, grantID, "approver", nil)
		}, false},
		{"session revoked", func(mgr *credservice.Manager, sessionID, _ string) error {
			return mgr.RevokeSession(context.Background(), sessionID, "approver", nil)
		}, false},
		{"server closed", nil, false},
		{"server closed while the revocation closes", func(mgr *credservice.Manager, sessionID, _ string) error {
			return mgr.RevokeSession(context.Background(), sessionID, "approver", nil)
		}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hostPEM, _ := sshtest.GenerateEd25519KeyPair(t)
			caPEM, _ := sshtest.GenerateEd25519KeyPair(t)
			repo := concOwner + "/" + concRepo
			cfg := &config.Config{
				Instance: "git-grant-end-order-test",
				SSH: sshpolicy.SSHConfig{
					Addr:    "127.0.0.1:0",
					HostKey: secret.New(hostPEM),
					CAKey:   secret.New(caPEM),
				},
				Lifetimes:        config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
				CredentialGroups: map[string][]string{"read": {"github:contents:read " + repo}},
				Access: map[string]*config.AccessEntry{
					config.BuiltinPermSessions: {Principals: []string{"user:approver"}},
					config.BuiltinPermRevoke:   {Principals: []string{"user:approver"}},
					"read":                     {Principals: []string{"user:approver"}},
				},
			}
			mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = mgr.Close() })
			auth := &opCtxAuth{Authorizer: mgr}
			e := newConcEnvWithAuthorizer(t, auth)

			srv, err := sshgw.NewServer(sshgw.Config{HostKeyPEM: hostPEM, CAKeyPEM: caPEM, GitHandler: e.h}, mgr, nil)
			if err != nil {
				t.Fatal(err)
			}
			tcp, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			agentEnded := make(chan struct{})
			ln := lateCloseListener{Listener: tcp, wrap: func(c net.Conn) net.Conn {
				lc := &lateCloseConn{Conn: c, auth: auth, agentEnded: agentEnded}
				if tc.closeServerDuringClose {
					lc.duringClose = func() { go func() { _ = srv.Close() }() }
				}
				return lc
			}}
			serveDone := make(chan error, 1)
			go func() { serveDone <- srv.Serve(ln) }()
			t.Cleanup(func() {
				_ = srv.Close()
				<-serveDone
			})

			ctx := t.Context()
			request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")
			identity, err := mgr.Admit(request)
			if err != nil {
				t.Fatal(err)
			}
			req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{
				{Permission: "github:contents:read", Target: repo},
			}})
			if err != nil || req.Status != credservice.RequestPending {
				t.Fatalf("request access: %+v, %v", req, err)
			}
			view, err := mgr.ApprovePageView(ctx, req.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := mgr.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), req.RequestID, "approver", nil); err != nil {
				t.Fatal(err)
			}
			pair, err := grants.ParsePair("github:contents:read", repo, nil)
			if err != nil {
				t.Fatal(err)
			}
			granted, err := mgr.AuthorizeSession(credservice.WithoutGrantActivity(ctx), req.SessionID, pair)
			if err != nil {
				t.Fatal(err)
			}

			agentPEM, agentPub := sshtest.GenerateEd25519KeyPair(t)
			agentKey, err := ssh.ParsePrivateKey([]byte(agentPEM))
			if err != nil {
				t.Fatal(err)
			}
			certRes, err := mgr.IssueSSHCertificate(ctx, identity, agentPub)
			if err != nil {
				t.Fatal(err)
			}
			certPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certRes.Certificate))
			if err != nil {
				t.Fatal(err)
			}
			signer, err := ssh.NewCertSigner(certPub.(*ssh.Certificate), agentKey)
			if err != nil {
				t.Fatal(err)
			}

			raw, err := net.Dial("tcp", tcp.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			conn := &agentReadConn{Conn: raw}
			c, chans, reqs, err := ssh.NewClientConn(conn, "gateway", &ssh.ClientConfig{
				Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
				User:            "git",
				Auth:            []ssh.AuthMethod{ssh.PublicKeys(signer)},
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
			if ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{"git-upload-pack '" + repo + ".git'"})); err != nil || !ok {
				t.Fatalf("exec: ok=%v err=%v", ok, err)
			}
			// The fetch is running once the ref advertisement arrives;
			// upload-pack then waits for the agent's wants.
			advertised := make(chan struct{})
			go func() {
				var first [1]byte
				if _, err := io.ReadFull(ch, first[:]); err == nil {
					close(advertised)
				}
				_, _ = io.Copy(io.Discard, ch)
			}()
			waitOrFatal(t, advertised, "ref advertisement")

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
				close(agentEnded)
			}()

			if tc.end == nil {
				go func() { _ = srv.Close() }()
			} else if err := tc.end(mgr, req.SessionID, granted.GrantID); err != nil {
				t.Fatal(err)
			}
			select {
			case dropped := <-droppedFirst:
				if !dropped {
					t.Fatal("the gateway ended the agent's git session over a live connection; want the connection dropped first")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the agent's git session did not end after the grant ended")
			}
			e.shutdown()
		})
	}
}

// TestGitWatcherDropsAgentConnectionFirst checks the relay itself: when the
// grant or the session ends during a fetch, or the gateway shuts down, it
// closes the agent's transport before cancelling the operation, so the agent
// never receives an exit status for an operation the gateway ended.
func TestGitWatcherDropsAgentConnectionFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(a *concAuth, h *Handler)
	}{
		{"grant revoked", func(a *concAuth, _ *Handler) { a.Revoke("alice") }},
		{"session ended", func(a *concAuth, _ *Handler) { a.EndSession("alice") }},
		{"gateway shutting down", func(_ *concAuth, h *Handler) { go func() { _ = h.Close() }() }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fake := newConcAuth(t, "alice")
			auth := &opCtxAuth{Authorizer: fake}
			e := newConcEnvWithAuthorizer(t, auth)

			server, client := net.Pipe()
			agentEnded := make(chan struct{})
			returned := make(chan struct{})
			go func() {
				defer close(returned)
				e.h.HandleExec(context.Background(), sshgw.GitExecRequest{
					SessionID: "alice",
					Command:   "git-upload-pack '" + concOwner + "/" + concRepo + ".git'",
					Channel:   &frameChannel{conn: server},
					Transport: &lateCloseConn{Conn: server, auth: auth, agentEnded: agentEnded},
				})
			}()
			// The agent's session ends with an exit status or with the
			// transport closing, whichever comes first.
			advertised := make(chan struct{})
			gotExit := make(chan bool, 1)
			go func() {
				defer close(agentEnded)
				sawStdout := false
				for {
					typ, _, err := readFrame(client)
					if err != nil {
						gotExit <- false
						return
					}
					switch typ {
					case frameStdout:
						if !sawStdout {
							sawStdout = true
							close(advertised)
						}
					case frameExit:
						gotExit <- true
						return
					}
				}
			}()
			waitOrFatal(t, advertised, "ref advertisement")

			tc.end(fake, e.h)
			select {
			case exited := <-gotExit:
				if exited {
					t.Fatal("the agent received an exit status for a fetch the gateway ended; want its transport closed first")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("the agent's fetch did not end after the grant ended")
			}
			_ = client.Close()
			waitOrFatal(t, returned, "HandleExec to return")
			e.shutdown()
		})
	}
}
