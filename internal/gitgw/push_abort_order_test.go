package gitgw

import (
	"context"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// closeMarkConn is the gateway's connection to the upstream; closed is
// closed when the gateway first closes it.
type closeMarkConn struct {
	net.Conn
	once   sync.Once
	closed chan struct{}
}

func (c *closeMarkConn) Close() error {
	c.once.Do(func() { close(c.closed) })
	return c.Conn.Close()
}

// orderTransport is the agent's transport. A close that comes after the
// upstream was closed (the order the test rejects) is held until the
// relay has sent the agent its exit status, or 10 s, so that exit status
// goes out over the live connection. A close that comes first goes through
// at once.
type orderTransport struct {
	net.Conn
	upstreamClosed <-chan struct{}
	exitSent       chan struct{}
	exitOnce       sync.Once

	mu     sync.Mutex
	closed bool
	once   sync.Once
}

func (c *orderTransport) Close() error {
	c.once.Do(func() {
		select {
		case <-c.upstreamClosed:
			select {
			case <-c.exitSent:
			case <-time.After(10 * time.Second):
			}
		default:
		}
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
	})
	return c.Conn.Close()
}

func (c *orderTransport) isClosed() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.closed
}

// exitRecordingChannel records whether an exit status was sent while the
// agent's transport was still open.
type exitRecordingChannel struct {
	ssh.Channel
	transport *orderTransport
	mu        sync.Mutex
	liveExit  bool
}

func (c *exitRecordingChannel) SendRequest(name string, wantReply bool, payload []byte) (bool, error) {
	if name == "exit-status" {
		if !c.transport.isClosed() {
			c.mu.Lock()
			c.liveExit = true
			c.mu.Unlock()
		}
		defer c.transport.exitOnce.Do(func() { close(c.transport.exitSent) })
	}
	return c.Channel.SendRequest(name, wantReply, payload)
}

func (c *exitRecordingChannel) sentLiveExit() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.liveExit
}

// TestPushGrantEndDropsAgentConnectionFirst ends a grant or the session at
// each point of a push: a grant backing one of the pushed refs after the
// push has started reaching GitHub or right after the per-ref
// authorization, the session at the final liveness check, and the grant
// the operation was admitted under right before the per-ref
// authorization. The relay must drop the agent's connection before
// aborting the upstream or answering:
// aborting first lets it send the agent an exit status (255, or 0 with a
// report-status refusal) over the live connection, which git's SSH client
// takes for the command ending.
func TestPushGrantEndDropsAgentConnectionFirst(t *testing.T) {
	for _, phase := range []pushEndPhase{
		pushEndAfterForwarding,
		pushEndBeforeBinding,
		pushEndSessionAtFinalCheck,
		pushEndAdmittingGrantBeforeRefs,
	} {
		t.Run(phase.String(), func(t *testing.T) { testPushGrantEndOrder(t, phase) })
	}
}

// pushEndPhase is when, during a push, a grant or the session ends.
type pushEndPhase int

const (
	// The other grant ends once the commands reach GitHub.
	pushEndAfterForwarding pushEndPhase = iota
	// The other grant ends right after the per-ref authorization.
	pushEndBeforeBinding
	// The session ends at the push's final liveness check.
	pushEndSessionAtFinalCheck
	// The grant the operation was admitted under ends right before the
	// per-ref authorization.
	pushEndAdmittingGrantBeforeRefs
)

func (p pushEndPhase) String() string {
	return [...]string{
		"other grant ends after forwarding starts",
		"other grant ends before the push is bound",
		"session ends at the final check",
		"admitting grant ends before per-ref authorization",
	}[p]
}

// revokeOnAuth runs hooks around the push's authorization calls:
// beforeRefs and afterRefs around a per-ref push authorization, and
// onSessionCheck before each liveness check (numbered from 1).
type revokeOnAuth struct {
	Authorizer
	mu                    sync.Mutex
	beforeRefs, afterRefs func()
	onSessionCheck        func(n int)
	hideSessionEnd        bool
	checks                int
}

// set changes the hooks under the lock the handler's calls take.
func (a *revokeOnAuth) set(fn func()) {
	a.mu.Lock()
	defer a.mu.Unlock()
	fn()
}

func (a *revokeOnAuth) AuthorizeGitPush(ctx context.Context, id, owner, repo string, refs ...grants.Target) (*credservice.AuthorizationResult, error) {
	a.mu.Lock()
	before, after := a.beforeRefs, a.afterRefs
	a.mu.Unlock()
	if len(refs) > 0 && before != nil {
		before()
	}
	res, err := a.Authorizer.AuthorizeGitPush(ctx, id, owner, repo, refs...)
	if len(refs) > 0 && after != nil {
		after()
	}
	return res, err
}

func (a *revokeOnAuth) SessionLive(id string) (<-chan struct{}, bool) {
	a.mu.Lock()
	a.checks++
	n, onCheck, hide := a.checks, a.onSessionCheck, a.hideSessionEnd
	a.mu.Unlock()
	if onCheck != nil {
		onCheck(n)
	}
	done, live := a.Authorizer.SessionLive(id)
	if hide {
		// The relay's watcher must not be what drops the connection.
		return nil, live
	}
	return done, live
}

func testPushGrantEndOrder(t *testing.T, phase pushEndPhase) {
	repo := concOwner + "/" + concRepo
	cfg := &config.Config{
		Instance:  "git-push-abort-order-test",
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
		CredentialGroups: map[string][]string{
			"write": {
				"github:contents:write " + repo + "@agent/{agent}/*",
				"github:contents:write " + repo + "@feat/*",
			},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver"}},
			"write":                    {Principals: []string{"user:approver"}},
		},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	authz := &revokeOnAuth{Authorizer: mgr}
	e := newConcEnvWithAuthorizer(t, authz)

	ctx := t.Context()
	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "pusher")
	identity, err := mgr.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	own := repo + "@" + identity.BranchPrefix().String() + "*"
	req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: []credservice.PairInput{
		{Permission: "github:contents:write", Target: own},
		{Permission: "github:contents:write", Target: repo + "@feat/*"},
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
	ownRef := "refs/heads/" + identity.BranchPrefix().String() + "x"
	featRef := "refs/heads/feat/x"
	// The grant the operation is admitted under, and the one backing only
	// the other ref.
	admitted, err := mgr.AuthorizeGitPush(credservice.WithoutGrantActivity(ctx), req.SessionID, concOwner, concRepo)
	if err != nil {
		t.Fatal(err)
	}
	var other string
	for _, ref := range []string{ownRef, featRef} {
		target := grants.Target{Kind: grants.TargetRepoBranch, Branch: strings.TrimPrefix(ref, "refs/heads/")}
		res, err := mgr.AuthorizeGitPush(credservice.WithoutGrantActivity(ctx), req.SessionID, concOwner, concRepo, target)
		if err != nil {
			t.Fatal(err)
		}
		if res.GrantID != admitted.GrantID {
			other = res.GrantID
		}
	}
	if other == "" {
		t.Fatal("both refs are backed by the grant the operation is admitted under")
	}

	upstreamClosed := make(chan struct{})
	e.h.dialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		c, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		return &closeMarkConn{Conn: c, closed: upstreamClosed}, nil
	}
	var recording *exitRecordingChannel
	e.bridge.mu.Lock()
	e.bridge.wrapExec = func(r *sshgw.GitExecRequest) {
		transport := &orderTransport{Conn: r.Transport.(net.Conn), upstreamClosed: upstreamClosed, exitSent: make(chan struct{})}
		recording = &exitRecordingChannel{Channel: r.Channel, transport: transport}
		r.Transport, r.Channel = transport, recording
	}
	e.bridge.mu.Unlock()
	revokeOther := func() {
		if err := mgr.RevokeGrant(context.Background(), req.SessionID, other, "approver", nil); err != nil {
			t.Error(err)
		}
	}
	switch phase {
	case pushEndBeforeBinding:
		authz.set(func() { authz.afterRefs = revokeOther })
	case pushEndSessionAtFinalCheck:
		// Neither the relay's watcher nor the end of the operation's
		// context (which the session's end also cancels) must be what
		// drops the connection: hide the one, and with one processor
		// the handler refuses the push before the other runs.
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
		// The first liveness check is the operation's admission, the
		// second the push's final check before forwarding.
		authz.set(func() {
			authz.hideSessionEnd = true
			authz.onSessionCheck = func(n int) {
				if n == 2 {
					if err := mgr.RevokeSession(context.Background(), req.SessionID, "approver", nil); err != nil {
						t.Error(err)
					}
				}
			}
		})
	case pushEndAdmittingGrantBeforeRefs:
		// The handler goes on to refuse the push in the goroutine that
		// revoked the grant; with one processor the relay's watcher,
		// woken by the revocation, does not get to drop the connection
		// first.
		defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(1))
		authz.set(func() {
			authz.beforeRefs = func() {
				if err := mgr.RevokeGrant(context.Background(), req.SessionID, admitted.GrantID, "approver", nil); err != nil {
					t.Error(err)
				}
			}
		})
	default:
		// Once the commands reach GitHub, end the other grant and hold
		// the push there until the gateway closes the upstream.
		e.up.setBeforeReceiveCommand(func() {
			revokeOther()
			select {
			case <-upstreamClosed:
			case <-time.After(10 * time.Second):
				t.Error("the gateway kept the push going after a grant backing it ended")
			}
		})
	}

	a := e.commit(e.mainOID, "own")
	b := e.commit(e.mainOID, "feat")
	out, err := concGit(e.local, e.clientEnv(req.SessionID), "push", e.url(), a+":"+ownRef, b+":"+featRef)
	if err == nil {
		t.Fatalf("push survived the grant ending:\n%s", out)
	}
	e.assertHandlersReturned()
	if recording == nil {
		t.Fatal("the push never reached the gateway")
	}
	if recording.sentLiveExit() {
		t.Fatalf("the relay sent an exit status over the agent's live connection after a grant backing the push ended; want the connection dropped first\n%s", out)
	}
}
