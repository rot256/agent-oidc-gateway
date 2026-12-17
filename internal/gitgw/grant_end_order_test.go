package gitgw

import (
	"context"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"errors"

	"github.com/quic-go/quic-go"
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/quictest"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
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

// lateCloseConn is Baxter's side of the agent's connection. A close
// that comes after the operation was cancelled (the order this test
// rejects) is held until the agent's session has ended, so whatever the
// cancelled relay sends meanwhile reaches the agent. A close that comes
// first goes through at once.
type lateCloseConn struct {
	net.Conn
	auth       *opCtxAuth
	agentEnded <-chan struct{}
	once       sync.Once
}

func (c *lateCloseConn) Close() error {
	c.once.Do(func() {
		if c.auth.cancelled() {
			select {
			case <-c.agentEnded:
			case <-time.After(10 * time.Second):
			}
		}
	})
	return c.Conn.Close()
}

// An interrupted fetch must end with a transport error, never an exit
// status that Git could mistake for a completed transfer.
func TestGitGrantEndInterruptsQUICFetch(t *testing.T) {
	for _, mode := range []string{"grant revoked", "session revoked", "server closed", "concurrent revoke and shutdown"} {
		t.Run(mode, func(t *testing.T) {
			repo := concOwner + "/" + concRepo
			cfg := &config.Config{
				Instance:         "git-grant-end-order-test",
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
			e := newConcEnvWithAuthorizer(t, mgr)
			defer e.shutdown()
			srv, err := sshgw.NewRelay(sshgw.Config{GitHandler: e.h}, mgr, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer srv.Close()
			dial := quictest.SSH(t, mgr.AgentTLSOptions(), srv.ServeQUIC)
			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			request, _, cert := enrolled.ClientCertificate(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)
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

			stream, err := dial(ctx, &cert, sshwire.Open{Operation: "git", Command: "git-upload-pack '" + repo + ".git'"})
			if err != nil {
				t.Fatal(err)
			}
			defer stream.Close()
			// upload-pack is now waiting for the agent to choose its wants.
			var first [1]byte
			if _, err := io.ReadFull(stream.Data, first[:]); err != nil {
				t.Fatalf("read ref advertisement: %v", err)
			}
			switch mode {
			case "grant revoked":
				err = mgr.RevokeGrant(ctx, req.SessionID, granted.GrantID, "approver", nil)
			case "server closed":
				go srv.Close()
			default:
				if mode == "concurrent revoke and shutdown" {
					go srv.Close()
				}
				err = mgr.RevokeSession(ctx, req.SessionID, "approver", nil)
			}
			if err != nil {
				t.Fatal(err)
			}
			result, err := stream.Receive(io.Discard, io.Discard, nil)
			if closed, ok := errors.AsType[*quic.ApplicationError](err); !ok || !closed.Remote {
				t.Fatalf("fetch ended with %v, %v, want remote close", result, err)
			}
		})
	}
}

// TestGitWatcherDropsAgentConnectionFirst checks the relay itself: when the
// grant or the session ends during a fetch, or Baxter shuts down, it
// closes the agent's transport before cancelling the operation, so the agent
// never receives an exit status for an operation Baxter ended.
func TestGitWatcherDropsAgentConnectionFirst(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(a *concAuth, h *Handler)
	}{
		{"grant revoked", func(a *concAuth, _ *Handler) { a.Revoke("alice") }},
		{"session ended", func(a *concAuth, _ *Handler) { a.EndSession("alice") }},
		{"Baxter shutting down", func(_ *concAuth, h *Handler) { go func() { _ = h.Close() }() }},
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
					t.Fatal("the agent received an exit status for a fetch Baxter ended; want its transport closed first")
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
