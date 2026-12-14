package sshgw_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// The tests in this file drive the gateway against an in-process
// golang.org/x/crypto/ssh target so they run without a real sshd. They
// exercise revocation, client disconnects, and server shutdown while many
// channels are opened, used, and closed concurrently.

const (
	concAccount  = "alice"
	concBox      = "box1"
	concBoundary = 5 * time.Second
)

// concScale returns full outside -short and reduced under -short so each
// test stays well under the CI budget with -race -count=20.
func concScale(full, reduced int) int {
	if testing.Short() {
		return reduced
	}
	return full
}

// fakeTarget is a minimal SSH server standing in for a box. It supports two
// exec commands: "cat" echoes stdin until EOF and exits 0; "block" ignores
// stdin and runs until its channel or connection is torn down, which is how a
// long-running remote process behaves. The "sftp" subsystem behaves like
// "block". If maxSessions is positive, each connection refuses session
// channels beyond that many open at once, as OpenSSH does with MaxSessions.
type fakeTarget struct {
	ln          net.Listener
	hostKeyAuth string
	acctPrivPEM string
	maxSessions atomic.Int64

	accepted     atomic.Int64 // TCP connections accepted so far
	activeConns  atomic.Int64
	activeExecs  atomic.Int64 // running "block" commands and sftp subsystems
	openSessions atomic.Int64 // open session channels across all connections
	blockStarts  chan struct{}

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	wg    sync.WaitGroup
}

func startFakeTarget(t *testing.T) *fakeTarget {
	t.Helper()
	hostPrivPEM, hostPubAuth := sshtest.GenerateEd25519KeyPair(t)
	acctPrivPEM, acctPubAuth := sshtest.GenerateEd25519KeyPair(t)
	hostSigner, err := ssh.ParsePrivateKey([]byte(hostPrivPEM))
	if err != nil {
		t.Fatal(err)
	}
	acctPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(acctPubAuth))
	if err != nil {
		t.Fatal(err)
	}
	acctPubBytes := acctPub.Marshal()

	cfg := &ssh.ServerConfig{
		Config: ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), acctPubBytes) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unknown key")
		},
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ft := &fakeTarget{
		ln:          ln,
		hostKeyAuth: hostPubAuth,
		acctPrivPEM: acctPrivPEM,
		blockStarts: make(chan struct{}, 1024),
		conns:       make(map[net.Conn]struct{}),
	}
	ft.wg.Add(1)
	go func() {
		defer ft.wg.Done()
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			ft.accepted.Add(1)
			ft.mu.Lock()
			ft.conns[c] = struct{}{}
			ft.mu.Unlock()
			ft.wg.Add(1)
			go func() {
				defer ft.wg.Done()
				ft.serveConn(c, cfg)
				ft.mu.Lock()
				delete(ft.conns, c)
				ft.mu.Unlock()
			}()
		}
	}()
	t.Cleanup(ft.close)
	return ft
}

func (ft *fakeTarget) addr() string { return ft.ln.Addr().String() }

func (ft *fakeTarget) close() {
	_ = ft.ln.Close()
	ft.mu.Lock()
	for c := range ft.conns {
		_ = c.Close()
	}
	ft.mu.Unlock()
	ft.wg.Wait()
}

func (ft *fakeTarget) serveConn(c net.Conn, cfg *ssh.ServerConfig) {
	defer c.Close()
	sconn, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	ft.activeConns.Add(1)
	defer ft.activeConns.Add(-1)
	ft.wg.Add(1)
	go func() {
		defer ft.wg.Done()
		ssh.DiscardRequests(reqs)
	}()
	var connSessions atomic.Int64
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		if limit := ft.maxSessions.Load(); limit > 0 && connSessions.Load() >= limit {
			_ = nc.Reject(ssh.Prohibited, "open failed")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		connSessions.Add(1)
		ft.openSessions.Add(1)
		ft.wg.Add(1)
		go func() {
			defer ft.wg.Done()
			defer ft.openSessions.Add(-1)
			defer connSessions.Add(-1)
			ft.serveSession(ch, chReqs)
		}()
	}
	_ = sconn.Close()
}

func (ft *fakeTarget) serveSession(ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer ch.Close()
	for req := range reqs {
		if req.Type == "subsystem" {
			var p struct{ Subsystem string }
			if err := ssh.Unmarshal(req.Payload, &p); err != nil || p.Subsystem != "sftp" {
				_ = req.Reply(false, nil)
				continue
			}
			ft.block(ch, req, reqs)
			return
		}
		if req.Type != "exec" {
			_ = req.Reply(false, nil)
			continue
		}
		var p struct{ Command string }
		if err := ssh.Unmarshal(req.Payload, &p); err != nil {
			_ = req.Reply(false, nil)
			continue
		}
		switch p.Command {
		case "cat":
			_ = req.Reply(true, nil)
			ft.wg.Add(1)
			go func() {
				defer ft.wg.Done()
				for r := range reqs {
					_ = r.Reply(false, nil)
				}
			}()
			_, _ = io.Copy(ch, ch)
			_ = ch.CloseWrite()
			_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
			return
		case "block":
			ft.block(ch, req, reqs)
			return
		default:
			_ = req.Reply(false, nil)
		}
	}
}

// block accepts req and runs until the channel or its connection is torn
// down.
func (ft *fakeTarget) block(ch ssh.Channel, req *ssh.Request, reqs <-chan *ssh.Request) {
	_ = req.Reply(true, nil)
	ft.activeExecs.Add(1)
	defer ft.activeExecs.Add(-1)
	ft.wg.Add(1)
	go func() {
		defer ft.wg.Done()
		_, _ = io.Copy(io.Discard, ch)
	}()
	ft.blockStarts <- struct{}{}
	// reqs is closed only when the channel or its connection is torn down;
	// stdin EOF does not end a "block" command.
	for r := range reqs {
		_ = r.Reply(false, nil)
	}
}

// waitBlockStarts waits until n "block" commands have started on the target.
func (ft *fakeTarget) waitBlockStarts(t *testing.T, n int) {
	t.Helper()
	timeout := time.NewTimer(concBoundary)
	defer timeout.Stop()
	for i := 0; i < n; i++ {
		select {
		case <-ft.blockStarts:
		case <-timeout.C:
			t.Fatalf("only %d of %d upstream execs started", i, n)
		}
	}
}

// blockingGitHandler holds every git exec open until its context ends.
type blockingGitHandler struct {
	started chan struct{}
	active  atomic.Int64
	// drain, when set, makes each exec read and discard its stdin, as a
	// relay forwarding a push to GitHub does.
	drain atomic.Bool
}

func (h *blockingGitHandler) HandleExec(ctx context.Context, req sshgw.GitExecRequest) {
	h.active.Add(1)
	defer h.active.Add(-1)
	if req.Request.WantReply {
		_ = req.Request.Reply(true, nil)
	}
	if h.drain.Load() {
		go func() { _, _ = io.Copy(io.Discard, req.Channel) }()
	}
	h.started <- struct{}{}
	<-ctx.Done()
}

type concEnv struct {
	caKeyPEM  string
	target    *fakeTarget
	git       *blockingGitHandler
	svc       *credservice.Manager
	srv       *sshgw.Server
	ln        net.Listener
	serveDone chan error
}

// gateOnlyService hides the credential service's revocation notifications
// from the gateway: SessionLive returns a done channel that never fires and
// AuthorizeSession results carry no Done channel. The per-connection
// watchers then never close a connection on revoke, so only the synchronous
// re-checks on each new channel and request can refuse access.
type gateOnlyService struct {
	*credservice.Manager
}

func (g gateOnlyService) SessionLive(sessionID string) (<-chan struct{}, bool) {
	_, ok := g.Manager.SessionLive(sessionID)
	return nil, ok
}

func (g gateOnlyService) AuthorizeSession(ctx context.Context, sessionID string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	res, err := g.Manager.AuthorizeSession(ctx, sessionID, pair)
	if res != nil {
		cp := *res
		cp.Done = nil
		res = &cp
	}
	return res, err
}

type concSession struct {
	id          string
	grantID     string
	signGrantID string
	signer      ssh.Signer
}

// newConcEnv builds a credential service with an auto-approved ssh and
// commit-signing grant to the in-process target and a gateway server
// listening on 127.0.0.1:0. The server does not serve until serve is called.
func newConcEnv(t *testing.T) *concEnv {
	t.Helper()
	return newConcEnvWith(t, nil)
}

// newConcEnvWith is newConcEnv with the gateway using wrap(svc) as its
// credential service, or svc itself if wrap is nil.
func newConcEnvWith(t *testing.T, wrap func(*credservice.Manager) sshgw.Authority, opts ...credservice.ManagerOption) *concEnv {
	t.Helper()
	target := startFakeTarget(t)
	gwHostPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	gwCAPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	signPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	log := auditlog.New(io.Discard, 100)
	cfg := concConfig(gwHostPrivPEM, gwCAPrivPEM, signPrivPEM, target.addr(), target.hostKeyAuth, target.acctPrivPEM, time.Hour)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })

	var gwSvc sshgw.Authority = svc
	if wrap != nil {
		gwSvc = wrap(svc)
	}
	git := &blockingGitHandler{started: make(chan struct{}, 1024)}
	srv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPrivPEM,
		CAKeyPEM:   gwCAPrivPEM,
		GitHandler: git,
	}, gwSvc, log)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	env := &concEnv{caKeyPEM: gwCAPrivPEM, target: target, git: git, svc: svc, srv: srv, ln: ln}
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
		if env.serveDone != nil {
			<-env.serveDone
		}
	})
	return env
}

// concConfig returns a gateway config with an auto-approved ssh grant for
// concAccount on concBox plus commit signing (access lifetime access) and
// approver-1 allowed to revoke.
func concConfig(hostKeyPEM, caKeyPEM, signKeyPEM, boxAddr, boxHostKey, boxAcctKeyPEM string, access time.Duration) *config.Config {
	return &config.Config{
		Instance: "gw1",
		SSH: sshpolicy.SSHConfig{
			Addr:    "127.0.0.1:0",
			HostKey: secret.New(hostKeyPEM),
			CAKey:   secret.New(caKeyPEM),
		},
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		CredentialGroups: map[string][]string{
			"box1": {"ssh:" + concBox + ":" + concAccount, sshpolicy.PermSignCommit},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			// Approved grants, not standing access: these tests revoke them.
			"box1": {Principals: []string{"user:approver-1"}},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(access))},
		},
		Signing: sshpolicy.SigningConfig{Key: secret.New(signKeyPEM)},
		GitHub: githubpolicy.GitHubConfig{
			Identity: githubpolicy.GitIdentity{Name: "Example Owner", Email: "owner@example.com"},
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			concBox: {
				Host:    boxAddr,
				HostKey: boxHostKey,
				Accounts: map[string]sshpolicy.BoxAccountConfig{
					concAccount: {Key: secret.New(boxAcctKeyPEM)},
				},
			},
		},
		LoadedAt: time.Now().UTC(),
	}
}

func (e *concEnv) serve() {
	e.serveDone = make(chan error, 1)
	go func() { e.serveDone <- e.srv.Serve(e.ln) }()
}

// newSession creates a session holding one approved grant for ssh to the
// target and commit signing, and an SSH user certificate bound to it.
func (e *concEnv) newSession(t *testing.T) concSession {
	t.Helper()
	s, _ := newConcSession(t, e.svc)
	return s
}

// newConcSession is newSession for a bare credential service; it also
// returns when the grant expires.
func newConcSession(t *testing.T, svc *credservice.Manager) (concSession, time.Time) {
	hard := false
	return newConcSessionWithRefresh(t, svc, &hard, "")
}

func newConcSessionWithRefresh(t *testing.T, svc *credservice.Manager, refresh *bool, modeSuffix string) (concSession, time.Time) {
	t.Helper()
	ctx := context.Background()
	permission := "ssh:" + concBox + ":" + concAccount + modeSuffix
	identity := newEnrolledIdentity(t, svc)
	req, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Refresh: refresh,
		Pairs: []credservice.PairInput{
			{Permission: permission, Target: concBox},
			{Permission: sshpolicy.PermSignCommit},
		},
	})
	if err != nil || req.Status != credservice.RequestPending {
		t.Fatalf("grant request failed: res=%+v err=%v", req, err)
	}
	view, err := svc.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	approveCtx := credservice.WithApprovalTerms(credservice.WithRequestNonce(ctx, view.RequestNonce), view.Terms)
	res, err := svc.ApproveRequest(approveCtx, req.RequestID, "approver-1", nil)
	if err != nil || res.Status != credservice.RequestApproved {
		t.Fatalf("approve grant request: res=%+v err=%v", res, err)
	}
	agentPrivPEM, agentPubAuth := sshtest.GenerateEd25519KeyPair(t)
	agentSigner, err := ssh.ParsePrivateKey([]byte(agentPrivPEM))
	if err != nil {
		t.Fatal(err)
	}
	certRes, err := svc.IssueSSHCertificate(ctx, identity, agentPubAuth)
	if err != nil {
		t.Fatal(err)
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certRes.Certificate))
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewCertSigner(pub.(*ssh.Certificate), agentSigner)
	if err != nil {
		t.Fatal(err)
	}
	boxPair := sshPairForTest()
	boxPair.Permission = permission
	auth, err := svc.AuthorizeSession(credservice.WithoutGrantActivity(ctx), req.SessionID, boxPair)
	if err != nil {
		t.Fatal(err)
	}
	signPair, err := grants.ParsePair(sshpolicy.PermSignCommit, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	signAuth, err := svc.AuthorizeSession(credservice.WithoutGrantActivity(ctx), req.SessionID, signPair)
	if err != nil {
		t.Fatal(err)
	}
	return concSession{id: req.SessionID, grantID: auth.GrantID, signGrantID: signAuth.GrantID, signer: signer}, auth.ExpiresAt
}

func (e *concEnv) dialAs(user string, s concSession) (*ssh.Client, error) {
	return ssh.Dial("tcp", e.ln.Addr().String(), &ssh.ClientConfig{
		Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
		User:            user,
		Auth:            []ssh.AuthMethod{ssh.PublicKeys(s.signer)},
		HostKeyCallback: ssh.FixedHostKey(e.srv.HostPublicKey()),
		Timeout:         concBoundary,
	})
}

func (e *concEnv) dialBox(t *testing.T, s concSession) *ssh.Client {
	t.Helper()
	c, err := e.dialAs(concBox+"+"+concAccount, s)
	if err != nil {
		t.Fatalf("dial %s+%s: %v", concBox, concAccount, err)
	}
	return c
}

// runCat runs "cat" through the bastion and checks the payload round-trips.
// A nil error means the gateway accepted the channel and the exec.
func runCat(c *ssh.Client, payload []byte) error {
	sess, err := c.NewSession()
	if err != nil {
		return err
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(payload)
	out, err := sess.Output("cat")
	if err != nil {
		return err
	}
	if !bytes.Equal(out, payload) {
		return fmt.Errorf("%w: got %q want %q", errCatMismatch, out, payload)
	}
	return nil
}

var errCatMismatch = errors.New("cat output mismatch")

// startBlocking starts the target's "block" command and returns a channel
// that receives the session's Wait result.
func startBlocking(t *testing.T, c *ssh.Client) (*ssh.Session, <-chan error) {
	t.Helper()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	if err := sess.Start("block"); err != nil {
		t.Fatalf("Start block: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	return sess, done
}

func startGitExec(t *testing.T, c *ssh.Client) <-chan error {
	t.Helper()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatalf("git NewSession: %v", err)
	}
	if err := sess.Start("git-upload-pack 'test-repo.git'"); err != nil {
		t.Fatalf("git Start: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	return done
}

func waitDone[T any](t *testing.T, what string, ch <-chan T) T {
	t.Helper()
	select {
	case v := <-ch:
		return v
	case <-time.After(concBoundary):
		t.Fatalf("%s did not finish within %s", what, concBoundary)
		var zero T
		return zero
	}
}

// waitFor polls cond until it holds or the deadline passes.
func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(concBoundary)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// goroutineBaseline is a goroutine count, in total and for goroutines that
// run or were started by gateway code. Comparing the gateway count as well
// keeps a leaked gateway goroutine from being hidden by unrelated
// goroutines (for example the credential service's) that end meanwhile.
type goroutineBaseline struct {
	total, gateway int
}

// gatewayFrames mark goroutines owned by the gateway: the first appears in
// the stack of every goroutine that runs, or was created by, a function of
// package sshgw (not of the sshgw_test package); the second marks the
// goroutine running Serve, even before it has entered Serve.
var gatewayFrames = [][]byte{
	[]byte("agent-oidc-gateway/internal/sshgw."),
	[]byte("sshgw_test.(*concEnv).serve"),
}

func takeGoroutineBaseline() goroutineBaseline {
	total, gateway, _ := countGoroutines()
	return goroutineBaseline{total: total, gateway: gateway}
}

func countGoroutines() (total, gateway int, dump []byte) {
	buf := make([]byte, 1<<20)
	for {
		n := runtime.Stack(buf, true)
		if n < len(buf) {
			buf = buf[:n]
			break
		}
		buf = make([]byte, 2*len(buf))
	}
	for _, g := range bytes.Split(buf, []byte("\n\n")) {
		total++
		for _, f := range gatewayFrames {
			if bytes.Contains(g, f) {
				gateway++
				break
			}
		}
	}
	return total, gateway, buf
}

// waitGoroutines polls until both goroutine counts are back at or below
// base, dumping all stacks on timeout.
func waitGoroutines(t *testing.T, base goroutineBaseline) {
	t.Helper()
	deadline := time.Now().Add(concBoundary)
	for {
		total, gateway, dump := countGoroutines()
		if total <= base.total && gateway <= base.gateway {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine leak: %d running (%d gateway), baseline %d (%d gateway)\n%s",
				total, gateway, base.total, base.gateway, dump)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// churn runs workers that open, use, and close "cat" exec channels on a set
// of connections until one fails. A success counts as late if the worker
// saw revokeReturned set before it opened the channel.
type churn struct {
	revokeStarted  atomic.Bool
	revokeReturned atomic.Bool
	stopping       atomic.Bool
	successes      atomic.Int64
	lateSuccesses  atomic.Int64
	workers        sync.WaitGroup
}

// startChurn starts nWorkers workers per client and returns once each has
// completed warmIters execs (or failed).
func startChurn(t *testing.T, env *concEnv, clients []*ssh.Client, nWorkers, warmIters int) *churn {
	t.Helper()
	ch := &churn{}
	var warm sync.WaitGroup
	warm.Add(len(clients) * nWorkers)
	ch.workers.Add(len(clients) * nWorkers)
	for ci, c := range clients {
		for w := 0; w < nWorkers; w++ {
			go func() {
				defer ch.workers.Done()
				warmed := false
				defer func() {
					if !warmed {
						warm.Done()
					}
				}()
				for i := 0; ; i++ {
					after := ch.revokeReturned.Load()
					err := runCat(c, fmt.Appendf(nil, "conn%d-worker%d-iter%d", ci, w, i))
					if errors.Is(err, errCatMismatch) {
						t.Error(err)
					}
					if err != nil {
						if !ch.revokeStarted.Load() && !ch.stopping.Load() {
							t.Errorf("exec failed before revoke started: %v", err)
						}
						return
					}
					ch.successes.Add(1)
					if after {
						ch.lateSuccesses.Add(1)
					}
					if !warmed && i+1 >= warmIters {
						warmed = true
						warm.Done()
					}
				}
			}()
		}
	}
	// If the test stops early, close the server so the workers stop, and
	// wait for them so none reports after the test has finished.
	t.Cleanup(func() {
		ch.stopping.Store(true)
		_ = env.srv.Close()
		ch.workers.Wait()
	})
	warm.Wait()
	return ch
}

func (ch *churn) wait(t *testing.T) {
	t.Helper()
	done := make(chan struct{})
	go func() { ch.workers.Wait(); close(done) }()
	waitDone(t, "churn workers", done)
}

// revoke revokes the session itself or the grant that covers it.
func revoke(t *testing.T, env *concEnv, kind string, s concSession) {
	t.Helper()
	var err error
	switch kind {
	case "session":
		err = env.svc.RevokeSession(context.Background(), s.id, "approver-1", nil)
	case "grant":
		err = env.svc.RevokeGrant(context.Background(), s.id, s.grantID, "approver-1", nil)
	default:
		t.Fatalf("unknown revoke kind %q", kind)
	}
	if err != nil {
		t.Fatalf("revoke %s: %v", kind, err)
	}
}

// TestConcurrencyRevokeWithChurningChannels revokes the session (or its
// grant) while workers keep opening, using, and closing exec channels and
// long-running execs are in flight. Invariants: no exec started after the
// revoke call returned succeeds, nothing fails before the revoke started,
// every connection and upstream exec is torn down promptly, reconnecting is
// refused, and no goroutine outlives the connections.
func TestConcurrencyRevokeWithChurningChannels(t *testing.T) {
	for _, kind := range []string{"session", "grant"} {
		t.Run(kind, func(t *testing.T) {
			env := newConcEnv(t)
			env.serve()
			sess := env.newSession(t)
			base := takeGoroutineBaseline()

			nConns := concScale(4, 2)
			nWorkers := concScale(6, 2)
			nBlockers := 2
			warmIters := concScale(5, 1)

			clients := make([]*ssh.Client, nConns)
			var blockDone []<-chan error
			for i := range clients {
				clients[i] = env.dialBox(t, sess)
				for j := 0; j < nBlockers; j++ {
					_, done := startBlocking(t, clients[i])
					blockDone = append(blockDone, done)
				}
			}
			env.target.waitBlockStarts(t, nConns*nBlockers)

			var gitDone <-chan error
			var gitClient *ssh.Client
			if kind == "session" {
				var err error
				gitClient, err = env.dialAs("git", sess)
				if err != nil {
					t.Fatalf("dial git: %v", err)
				}
				gitDone = startGitExec(t, gitClient)
				waitDone(t, "git exec start", env.git.started)
			}

			ch := startChurn(t, env, clients, nWorkers, warmIters)
			ch.revokeStarted.Store(true)
			revoke(t, env, kind, sess)
			ch.revokeReturned.Store(true)

			// Every worker must observe the revocation and stop.
			ch.wait(t)
			for i, done := range blockDone {
				if err := waitDone(t, fmt.Sprintf("blocking exec %d", i), done); err == nil {
					t.Errorf("blocking exec %d exited cleanly; want it killed by revoke", i)
				}
			}
			if gitDone != nil {
				waitDone(t, "git exec", gitDone)
			}

			if n := ch.lateSuccesses.Load(); n != 0 {
				t.Fatalf("%d execs started after revoke returned succeeded", n)
			}
			if ch.successes.Load() < int64(nConns*nWorkers*warmIters) {
				t.Fatalf("only %d successful execs before revoke", ch.successes.Load())
			}
			if _, err := env.svc.AuthorizeSession(context.Background(), sess.id, sshPairForTest()); err == nil {
				t.Fatal("AuthorizeSession succeeded after revoke")
			}
			if kind == "session" {
				if c, err := env.dialAs(concBox+"+"+concAccount, sess); err == nil {
					_ = c.Close()
					t.Fatal("reconnect after session revoke was accepted")
				}
			} else if c, err := env.dialAs(concBox+"+"+concAccount, sess); err != nil {
				t.Fatalf("reconnect after grant revoke failed handshake: %v", err)
			} else {
				s, err := c.NewSession()
				if err != nil {
					_ = c.Close()
					t.Fatalf("NewSession after grant revoke: %v", err)
				}
				var stderr bytes.Buffer
				s.Stderr = &stderr
				err = s.Run("echo nope")
				_ = s.Close()
				_ = c.Close()
				if err == nil || !strings.Contains(stderr.String(), "gw add 'ssh:"+concBox+":"+concAccount+":exec="+concBox+"'") {
					t.Fatalf("exec after grant revoke: err=%v stderr=%q", err, stderr.String())
				}
			}

			waitFor(t, "upstream execs torn down", func() bool { return env.target.activeExecs.Load() == 0 })
			waitFor(t, "upstream connections closed", func() bool { return env.target.activeConns.Load() == 0 })
			waitFor(t, "git handlers returned", func() bool { return env.git.active.Load() == 0 })

			for _, c := range clients {
				_ = c.Close()
			}
			if gitClient != nil {
				_ = gitClient.Close()
			}
			waitGoroutines(t, base)
		})
	}
}

// TestConcurrencyRevokeGateWithoutWatcher is the revoke churn test with the
// credential service's revocation notifications hidden from the gateway
// (gateOnlyService), so no watcher closes connections on revoke. Only the
// §3a re-checks on each new channel and each exec request stand between a
// revoked session and the box. Invariants: once revoke has returned, no
// churned exec succeeds, no new channel is accepted on a connection that
// was open before the revoke, and no exec is accepted on a channel that was
// opened before the revoke.
func TestConcurrencyRevokeGateWithoutWatcher(t *testing.T) {
	for _, kind := range []string{"session", "grant"} {
		t.Run(kind, func(t *testing.T) {
			env := newConcEnvWith(t, func(m *credservice.Manager) sshgw.Authority {
				return gateOnlyService{m}
			})
			env.serve()
			sess := env.newSession(t)
			base := takeGoroutineBaseline()

			nConns := concScale(3, 2)
			nWorkers := concScale(4, 2)
			warmIters := concScale(5, 1)
			nProbes := concScale(4, 2)

			var all []*ssh.Client
			clients := make([]*ssh.Client, nConns)
			for i := range clients {
				clients[i] = env.dialBox(t, sess)
				all = append(all, clients[i])
			}
			// Probes: idle connections with no channel yet, and channels
			// opened (and so checked) before the revoke but not yet used.
			fresh := make([]*ssh.Client, nProbes)
			for i := range fresh {
				fresh[i] = env.dialBox(t, sess)
				all = append(all, fresh[i])
			}
			openedConn := env.dialBox(t, sess)
			all = append(all, openedConn)
			opened := make([]*ssh.Session, nProbes)
			for i := range opened {
				s, err := openedConn.NewSession()
				if err != nil {
					t.Fatalf("NewSession before revoke: %v", err)
				}
				opened[i] = s
			}

			ch := startChurn(t, env, clients, nWorkers, warmIters)
			ch.revokeStarted.Store(true)
			revoke(t, env, kind, sess)
			ch.revokeReturned.Store(true)

			var lateChannels, lateExecs atomic.Int64
			var probes sync.WaitGroup
			for _, c := range fresh {
				probes.Add(1)
				go func() {
					defer probes.Done()
					if s, err := c.NewSession(); err == nil {
						if kind == "session" {
							lateChannels.Add(1)
						} else if err := s.Run("echo probe"); err == nil {
							lateExecs.Add(1)
						}
						_ = s.Close()
					}
				}()
			}
			for _, s := range opened {
				probes.Add(1)
				go func() {
					defer probes.Done()
					defer s.Close()
					if err := s.Run("echo probe"); err == nil {
						lateExecs.Add(1)
					}
				}()
			}
			probesDone := make(chan struct{})
			go func() { probes.Wait(); close(probesDone) }()
			waitDone(t, "probes", probesDone)
			ch.wait(t)

			if n := ch.lateSuccesses.Load(); n != 0 {
				t.Errorf("%d execs started after revoke returned succeeded", n)
			}
			if n := lateChannels.Load(); n != 0 {
				t.Errorf("%d channels opened after revoke returned were accepted", n)
			}
			if n := lateExecs.Load(); n != 0 {
				t.Errorf("%d execs on channels opened before revoke were accepted after it returned", n)
			}
			if ch.successes.Load() < int64(nConns*nWorkers*warmIters) {
				t.Errorf("only %d successful execs before revoke", ch.successes.Load())
			}

			for _, c := range all {
				_ = c.Close()
			}
			waitFor(t, "upstream execs torn down", func() bool { return env.target.activeExecs.Load() == 0 })
			waitFor(t, "upstream connections closed", func() bool { return env.target.activeConns.Load() == 0 })
			waitGoroutines(t, base)
		})
	}
}

// TestConcurrencyExecTeardown ends a client's session while several execs are
// running on the target, by disconnecting the client or revoking the session
// or its grant. Nothing else happens on the connection, so for a revoke only
// the gateway's own watcher can end it. The upstream execs and the upstream
// connection must be torn down and every handler goroutine must exit.
func TestConcurrencyExecTeardown(t *testing.T) {
	for _, how := range []string{"client disconnect", "session revoked", "grant revoked"} {
		t.Run(how, func(t *testing.T) {
			env := newConcEnv(t)
			env.serve()
			sess := env.newSession(t)
			base := takeGoroutineBaseline()

			nExecs := concScale(8, 3)
			client := env.dialBox(t, sess)
			dones := make([]<-chan error, nExecs)
			for i := range dones {
				_, dones[i] = startBlocking(t, client)
			}
			env.target.waitBlockStarts(t, nExecs)
			if got := env.target.activeConns.Load(); got != 1 {
				t.Fatalf("upstream connections = %d, want 1 shared by all channels", got)
			}

			switch how {
			case "client disconnect":
				_ = client.Close()
			case "session revoked":
				revoke(t, env, "session", sess)
			case "grant revoked":
				revoke(t, env, "grant", sess)
			}
			for i, done := range dones {
				if err := waitDone(t, fmt.Sprintf("exec %d", i), done); err == nil {
					t.Errorf("exec %d exited cleanly; want it torn down", i)
				}
			}
			waitFor(t, "upstream execs torn down", func() bool { return env.target.activeExecs.Load() == 0 })
			waitFor(t, "upstream connection closed", func() bool { return env.target.activeConns.Load() == 0 })

			_ = client.Close()
			waitGoroutines(t, base)
		})
	}
}

// TestConcurrencyServerCloseWithActiveConnections closes the server while
// bastion connections run long execs and churn short ones and git execs are
// in flight. Close must return promptly, Serve must return nil, git handlers
// must have returned by the time Close returns, every upstream exec and
// connection must be torn down, new connections must be refused, and the
// goroutine count must return to what it was before Serve started.
func TestConcurrencyServerCloseWithActiveConnections(t *testing.T) {
	env := newConcEnv(t)
	sess := env.newSession(t)
	base := takeGoroutineBaseline()
	env.serve()

	nConns := concScale(4, 2)
	nBlockers := 2
	nGit := concScale(3, 1)

	var blockDone []<-chan error
	var clients []*ssh.Client
	for i := 0; i < nConns; i++ {
		c := env.dialBox(t, sess)
		clients = append(clients, c)
		for j := 0; j < nBlockers; j++ {
			_, done := startBlocking(t, c)
			blockDone = append(blockDone, done)
		}
	}
	env.target.waitBlockStarts(t, nConns*nBlockers)

	var gitDone []<-chan error
	for i := 0; i < nGit; i++ {
		c, err := env.dialAs("git", sess)
		if err != nil {
			t.Fatalf("dial git: %v", err)
		}
		clients = append(clients, c)
		gitDone = append(gitDone, startGitExec(t, c))
		waitDone(t, "git exec start", env.git.started)
	}

	// Churn short execs on every bastion connection until Close tears it down.
	var churn sync.WaitGroup
	var started sync.WaitGroup
	for i := 0; i < nConns; i++ {
		churn.Add(1)
		started.Add(1)
		go func(c *ssh.Client) {
			defer churn.Done()
			first := true
			for j := 0; ; j++ {
				err := runCat(c, fmt.Appendf(nil, "churn-%d", j))
				if first {
					first = false
					started.Done()
				}
				if err != nil {
					if errors.Is(err, errCatMismatch) {
						t.Error(err)
					}
					return
				}
			}
		}(clients[i])
	}
	// If the test stops early, Close makes the churners stop; wait for them
	// so none reports after the test has finished.
	t.Cleanup(func() {
		_ = env.srv.Close()
		churn.Wait()
	})
	started.Wait()

	closeDone := make(chan error, 1)
	go func() { closeDone <- env.srv.Close() }()
	if err := waitDone(t, "Server.Close", closeDone); err != nil {
		t.Fatalf("Close: %v", err)
	}
	// Close waits for connection handlers, which wait for git handlers.
	if n := env.git.active.Load(); n != 0 {
		t.Fatalf("%d git handlers still running after Close returned", n)
	}
	if err := waitDone(t, "Serve", env.serveDone); err != nil {
		t.Fatalf("Serve returned %v after Close, want nil", err)
	}
	env.serveDone = nil

	if c, err := env.dialAs(concBox+"+"+concAccount, sess); err == nil {
		_ = c.Close()
		t.Fatal("connection accepted after Close returned")
	}

	for i, done := range blockDone {
		if err := waitDone(t, fmt.Sprintf("blocking exec %d", i), done); err == nil {
			t.Errorf("blocking exec %d exited cleanly; want it killed by Close", i)
		}
	}
	for i, done := range gitDone {
		waitDone(t, fmt.Sprintf("git exec %d", i), done)
	}
	churnDone := make(chan struct{})
	go func() { churn.Wait(); close(churnDone) }()
	waitDone(t, "churn workers", churnDone)

	waitFor(t, "upstream execs torn down", func() bool { return env.target.activeExecs.Load() == 0 })
	waitFor(t, "upstream connections closed", func() bool { return env.target.activeConns.Load() == 0 })
	for _, c := range clients {
		_ = c.Close()
	}
	waitGoroutines(t, base)
}

func sshPairForTest() grants.Pair {
	return grants.Pair{
		Permission: "ssh:" + concBox + ":" + concAccount,
		Target:     grants.Target{Kind: grants.TargetBox, Box: concBox},
	}
}

const sshSigPrefix = "-----BEGIN SSH SIGNATURE-----"

const concSignCommit = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
	"author Example Owner <owner@example.com> 1700000000 +0000\n" +
	"committer Example Owner <owner@example.com> 1700000000 +0000\n\nmessage\n"

// runSign has the gateway sign payload over a sign@ connection.
func runSign(c *ssh.Client, payload []byte) (string, error) {
	sess, err := c.NewSession()
	if err != nil {
		return "", err
	}
	defer sess.Close()
	sess.Stdin = bytes.NewReader(payload)
	out, err := sess.Output("sign")
	return string(out), err
}

type pendingSign struct {
	stdin  io.WriteCloser
	stdout *bytes.Buffer // read only after done has fired
	done   <-chan error
}

// startPendingSign starts a sign exec and sends part of the payload, leaving
// the gateway waiting for the rest.
func startPendingSign(t *testing.T, c *ssh.Client) pendingSign {
	t.Helper()
	sess, err := c.NewSession()
	if err != nil {
		t.Fatalf("sign NewSession: %v", err)
	}
	p := pendingSign{stdout: &bytes.Buffer{}}
	sess.Stdout = p.stdout
	if p.stdin, err = sess.StdinPipe(); err != nil {
		t.Fatal(err)
	}
	if err := sess.Start("sign"); err != nil {
		t.Fatalf("start sign: %v", err)
	}
	if _, err := io.WriteString(p.stdin, concSignCommit); err != nil {
		t.Fatalf("write sign payload: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- sess.Wait() }()
	p.done = done
	return p
}

// TestConcurrencySignTeardown ends sign@ sessions or grants while each is
// waiting for the rest of a signing payload, or closes the server. With the
// watcher active, session revoke and server close tear down every connection
// while a single-grant revoke aborts every pending sign channel without
// tearing down the reusable sign@ transport. With revocation notifications
// hidden (gateOnlyService), the client completes each payload after the revoke
// returned and the signing re-check must refuse it.
// Invariants: signs before the end succeed, no sign pending at the end
// produces a signature or exits 0, session/close tears down connections and
// refuses reconnects, grant revoke refuses follow-up sign commands on existing
// and fresh connections, and no goroutine is left behind.
func TestConcurrencySignTeardown(t *testing.T) {
	cases := []struct {
		name     string
		end      string
		gateOnly bool
	}{
		{"session revoked", "session", false},
		{"grant revoked", "grant", false},
		{"server closed", "close", false},
		{"session revoked without watcher", "session", true},
		{"grant revoked without watcher", "grant", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var wrap func(*credservice.Manager) sshgw.Authority
			if tc.gateOnly {
				wrap = func(m *credservice.Manager) sshgw.Authority { return gateOnlyService{m} }
			}
			env := newConcEnvWith(t, wrap)
			env.serve()
			sess := env.newSession(t)
			base := takeGoroutineBaseline()

			nConns := concScale(4, 2)
			clients := make([]*ssh.Client, nConns)
			connDone := make([]<-chan error, nConns)
			for i := range clients {
				c, err := env.dialAs("sign", sess)
				if err != nil {
					t.Fatalf("dial sign: %v", err)
				}
				clients[i] = c
				done := make(chan error, 1)
				go func() { done <- c.Wait() }()
				connDone[i] = done
			}

			// Concurrent signs on every connection succeed before the end.
			var signs sync.WaitGroup
			for i, c := range clients {
				signs.Add(1)
				go func() {
					defer signs.Done()
					sig, err := runSign(c, fmt.Appendf([]byte(concSignCommit), "sign request %d\n", i))
					if err != nil || !strings.HasPrefix(sig, sshSigPrefix) {
						t.Errorf("sign %d before %s: sig=%q err=%v", i, tc.end, sig, err)
					}
				}()
			}
			signs.Wait()

			pending := make([]pendingSign, nConns)
			for i, c := range clients {
				pending[i] = startPendingSign(t, c)
			}

			if tc.end == "close" {
				closeDone := make(chan error, 1)
				go func() { closeDone <- env.srv.Close() }()
				if err := waitDone(t, "Server.Close", closeDone); err != nil {
					t.Fatalf("Close: %v", err)
				}
			} else {
				sess.grantID = sess.signGrantID
				revoke(t, env, tc.end, sess)
			}
			if tc.gateOnly {
				for _, p := range pending {
					_ = p.stdin.Close()
				}
			}

			for i, p := range pending {
				err := waitDone(t, fmt.Sprintf("pending sign %d", i), p.done)
				if err == nil {
					t.Errorf("pending sign %d exited 0 after %s", i, tc.end)
				}
				if strings.Contains(p.stdout.String(), sshSigPrefix) {
					t.Errorf("pending sign %d produced a signature after %s", i, tc.end)
				}
			}
			if tc.end == "grant" {
				// Revoking one signing grant aborts only its active operations;
				// the shared sign@ transport stays open for other signing
				// permissions, while follow-up sign commands on both existing
				// and new connections are refused with the missing-grant hint.
				checkRefused := func(c *ssh.Client, label string) {
					s, err := c.NewSession()
					if err != nil {
						t.Fatalf("%s NewSession after grant revoke: %v", label, err)
					}
					var stdout, stderr bytes.Buffer
					s.Stdin = strings.NewReader("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n")
					s.Stdout = &stdout
					s.Stderr = &stderr
					err = s.Run("sign")
					_ = s.Close()
					if err == nil || strings.Contains(stdout.String(), sshSigPrefix) || !strings.Contains(stderr.String(), "gw add 'sign:commit'") {
						t.Fatalf("%s sign after grant revoke: err=%v stdout=%q stderr=%q", label, err, stdout.String(), stderr.String())
					}
				}
				checkRefused(clients[0], "existing sign@")
				c, err := env.dialAs("sign", sess)
				if err != nil {
					t.Fatalf("sign@ reconnect after grant revoke: %v", err)
				}
				checkRefused(c, "reconnect sign@")
				_ = c.Close()
			} else {
				for i, done := range connDone {
					waitDone(t, fmt.Sprintf("sign connection %d closed by the gateway", i), done)
				}
				if c, err := env.dialAs("sign", sess); err == nil {
					_ = c.Close()
					t.Fatalf("sign@ reconnect after %s was accepted", tc.end)
				}
			}

			for _, c := range clients {
				_ = c.Close()
			}
			if tc.end == "grant" {
				for i, done := range connDone {
					waitDone(t, fmt.Sprintf("sign connection %d closed", i), done)
				}
			}
			waitGoroutines(t, base)
		})
	}
}

func TestSSHCertificateExpiryClosesAuthenticatedConnections(t *testing.T) {
	e := newConcEnv(t)
	e.serve()
	session := e.newSession(t)
	ca, err := ssh.ParsePrivateKey([]byte(e.caKeyPEM))
	if err != nil {
		t.Fatal(err)
	}
	pem, _ := sshtest.GenerateEd25519KeyPair(t)
	key, err := ssh.ParsePrivateKey([]byte(pem))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	expiry := now.Truncate(time.Second).Add(3 * time.Second)
	cert := &ssh.Certificate{
		Key:             key.PublicKey(),
		CertType:        ssh.UserCert,
		KeyId:           session.id,
		ValidPrincipals: []string{session.id},
		ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
		ValidBefore:     uint64(expiry.Unix()),
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		t.Fatal(err)
	}
	session.signer, err = ssh.NewCertSigner(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	type closedConn struct {
		at  time.Time
		err error
	}
	defer func() {
		if _, ok := e.svc.SessionLive(session.id); !ok {
			t.Error("session ended before the certificate expiry check")
		}
	}()
	for _, user := range []string{"git", "sign", concBox + "+" + concAccount} {
		client, err := e.dialAs(user, session)
		if err != nil {
			t.Fatalf("dial %s: %v", user, err)
		}
		t.Cleanup(func() { _ = client.Close() })
		ch, err := client.NewSession()
		if err != nil {
			t.Fatalf("open %s channel before expiry: %v", user, err)
		}
		t.Cleanup(func() { _ = ch.Close() })
		done := make(chan closedConn, 1)
		go func() {
			err := client.Wait()
			done <- closedConn{at: time.Now(), err: err}
		}()
		defer func() {
			result := waitDone(t, user+" connection to close at certificate expiry", done)
			if result.at.Before(expiry) {
				t.Errorf("%s connection closed before certificate expiry: %v", user, result.err)
			}
			if late, err := client.NewSession(); err == nil {
				_ = late.Close()
				t.Errorf("%s opened a new channel after certificate expiry", user)
			}
		}()
	}
}

func TestSSHActivityRecordsOnlyAdmittedOperations(t *testing.T) {
	start := time.Now()
	var advance atomic.Int64
	clock := func() time.Time { return start.Add(time.Duration(advance.Load())) }
	env := newConcEnvWith(t, nil, credservice.WithClock(clock))
	env.serve()
	session, original := newConcSessionWithRefresh(t, env.svc, nil, ":exec")
	advance.Store(int64(20 * time.Second))
	client := env.dialBox(t, session)
	defer client.Close()

	grants := func() (box, sign credservice.GrantView) {
		t.Helper()
		snapshot, err := env.svc.StatusSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, g := range snapshot.Sessions[0].Grants {
			switch g.ID {
			case session.grantID:
				box = g
			case session.signGrantID:
				sign = g
			}
		}
		return box, sign
	}
	box, sign := grants()
	if !box.LastUsedAt.IsZero() || !sign.LastUsedAt.IsZero() {
		t.Fatal("certificate or handshake counted as activity")
	}
	ch, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	box, sign = grants()
	if !box.LastUsedAt.IsZero() || !box.ExpiresAt.Equal(original) || !sign.LastUsedAt.IsZero() {
		t.Fatalf("opening an empty SSH channel extended a grant: box=%+v sign=%+v", box, sign)
	}
	advance.Store(int64(35 * time.Second))
	ch.Stdin = strings.NewReader("sliding grant")
	if out, err := ch.Output("cat"); err != nil || string(out) != "sliding grant" {
		t.Fatalf("SSH exec: %q, %v", out, err)
	}
	box, sign = grants()
	if !box.ExpiresAt.Equal(original.Add(35*time.Second)) || !sign.LastUsedAt.IsZero() {
		t.Fatalf("SSH exec did not extend just the box grant: box=%+v sign=%+v", box, sign)
	}
	advance.Store(int64(45 * time.Second))
	signClient, err := env.dialAs("sign", session)
	if err != nil {
		t.Fatal(err)
	}
	defer signClient.Close()
	emptySign, err := signClient.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	_ = emptySign.Close()
	_, sign = grants()
	if !sign.LastUsedAt.IsZero() {
		t.Fatalf("opening an empty signing channel extended the grant: %+v", sign)
	}
	if out, err := runSign(signClient, []byte(concSignCommit)); err != nil || !strings.HasPrefix(out, sshSigPrefix) {
		t.Fatalf("SSH signing: %q, %v", out, err)
	}
	box, sign = grants()
	if !sign.ExpiresAt.Equal(original.Add(45*time.Second)) || !box.ExpiresAt.Equal(original.Add(35*time.Second)) {
		t.Fatalf("SSH signing did not extend just the signing grant: box=%+v sign=%+v", box, sign)
	}

}
