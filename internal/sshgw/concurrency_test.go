package sshgw_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/quictest"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

// The tests in this file drive Baxter against an in-process
// golang.org/x/crypto/ssh target so they run without a real sshd. They
// exercise revocation, client disconnects, and server shutdown while many
// channels are opened, used, and closed concurrently.

const (
	concAccount  = "alice"
	concBox      = "box1"
	concBoundary = 5 * time.Second
)

// fakeTarget is a minimal SSH server standing in for a box. It supports two
// exec commands: "cat" echoes stdin until EOF and exits 0; "block" ignores
// stdin and runs until its channel or connection is torn down, which is how a
// long-running remote process behaves. The "sftp" subsystem behaves like
// "block".
type fakeTarget struct {
	ln          net.Listener
	hostKeyAuth string
	acctPrivPEM string

	activeConns atomic.Int64
	commands    atomic.Int64
	activeExecs atomic.Int64 // running "block" commands and sftp subsystems
	blockStarts chan struct{}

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
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.UnknownChannelType, "session only")
			continue
		}
		ch, chReqs, err := nc.Accept()
		if err != nil {
			continue
		}
		ft.wg.Add(1)
		go func() {
			defer ft.wg.Done()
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
		ft.commands.Add(1)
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

func concConfig(boxAddr, boxHostKey, boxAcctKeyPEM string, access time.Duration) *config.Config {
	return &config.Config{
		Instance: "gw1",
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
			"box1": {"ssh:" + concBox + ":" + concAccount},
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

type concEnv struct {
	target *fakeTarget
	svc    *credservice.Manager
}

func newConcEnv(t *testing.T) *concEnv {
	t.Helper()
	target := startFakeTarget(t)
	cfg := concConfig(target.addr(), target.hostKeyAuth, target.acctPrivPEM, time.Hour)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 100))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	return &concEnv{target: target, svc: svc}
}

func allowBox(t *testing.T, svc *credservice.Manager, mode string) (*tls.Certificate, string) {
	t.Helper()
	peer, _, cert := enrolled.ClientCertificate(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token)
	identity, err := svc.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	return &cert, grantBox(t, svc, identity, mode)
}

func grantBox(t *testing.T, svc *credservice.Manager, identity credservice.Identity, mode string) string {
	t.Helper()
	ctx := t.Context()
	input := credservice.RequestAccessInput{
		Identity: identity, Pairs: []credservice.PairInput{{
			Permission: "ssh:" + concBox + ":" + concAccount + ":" + mode, Target: concBox,
		}},
	}
	req, err := svc.RequestAccess(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	v, err := svc.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	approval := credservice.WithApprovalTerms(credservice.WithRequestNonce(ctx, v.RequestNonce), v.Terms)
	if _, err = svc.ApproveRequest(approval, req.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	return req.SessionID
}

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

func sshPairForTest() grants.Pair {
	return grants.Pair{
		Permission: "ssh:" + concBox + ":" + concAccount,
		Target:     grants.Target{Kind: grants.TargetBox, Box: concBox},
	}
}

func TestQUICConcurrentAgents(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
	defer cancel()
	env := newConcEnv(t)
	first, session := allowBox(t, env.svc, "exec")
	second, _ := allowBox(t, env.svc, "exec")
	srv, err := sshgw.NewRelay(sshgw.Config{MaxConnsPerSession: 2}, env.svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	start := quictest.SSH(t, env.svc.AgentTLSOptions(), srv.ServeQUIC)
	open := sshwire.Open{Operation: "exec", Box: concBox, Account: concAccount, Command: "block"}
	dial := func(key *tls.Certificate) *sshwire.Client {
		t.Helper()
		ch, err := start(ctx, key, open)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ch.Close() })
		return ch
	}
	type stream struct {
		client *sshwire.Client
		ended  <-chan error
	}
	run := func(key *tls.Certificate) stream {
		t.Helper()
		ch := dial(key)
		ended := make(chan error, 1)
		ready := make(chan struct{})
		go func() {
			_, err := ch.Receive(nil, nil, func() error { close(ready); return nil })
			ended <- err
		}()
		select {
		case <-ready:
		case err := <-ended:
			t.Fatalf("relay ended before start: %v", err)
		case <-ctx.Done():
			t.Fatal(ctx.Err())
		}
		env.target.waitBlockStarts(t, 1)
		return stream{ch, ended}
	}
	interrupted := func(s stream) {
		t.Helper()
		select {
		case err := <-s.ended:
			if err == nil {
				t.Error("an interrupted command reported completion")
			}
		case <-time.After(concBoundary):
			t.Fatal("connection not interrupted")
		}
	}
	a, b := run(first), run(first)
	excess := dial(first)
	var stderr bytes.Buffer
	status, err := excess.Receive(nil, &stderr, nil)
	_ = excess.Close()
	if err != nil || !bytes.Equal(status.Payload, sshwire.ExitStatusPayload(sshwire.ExitError)) || !strings.Contains(stderr.String(), "connection limit") {
		t.Fatalf("limit: %v, %v, %q", status, err, stderr.String())
	}

	c, d := run(second), run(second)
	if err = env.svc.RevokeSession(ctx, session, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	interrupted(a)
	interrupted(b)
	waitFor(t, "only the second agent's commands", func() bool { return env.target.activeExecs.Load() == 2 })

	// A bad terminal control aborts just this operation. The sibling's
	// input can end while the remote process remains alive.
	if err = c.client.Send(sshwire.Message{Type: "window-change", Payload: make([]byte, 16)}); err != nil {
		t.Fatal(err)
	}
	interrupted(c)
	if err = d.client.Data.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "one remaining command", func() bool { return env.target.activeExecs.Load() == 1 })
	select {
	case <-d.ended:
		t.Fatal("sibling stopped before shutdown")
	default:
	}

	stopped := make(chan struct{})
	go func() { _ = srv.Close(); close(stopped) }()
	interrupted(d)
	select {
	case <-stopped:
	case <-time.After(concBoundary):
		t.Fatal("shutdown stalled")
	}
	waitFor(t, "all remote connections to close", func() bool { return env.target.activeConns.Load() == 0 && env.target.activeExecs.Load() == 0 })
}

type expiringBox struct {
	*credservice.Manager
	calls atomic.Int32
}

func (a *expiringBox) AuthorizeSession(ctx context.Context, session string, p grants.Pair) (*credservice.AuthorizationResult, error) {
	grant, err := a.Manager.AuthorizeSession(ctx, session, p)
	if err != nil {
		return nil, err
	}
	if a.calls.Add(1) > 1 {
		return nil, credservice.ErrAccessDenied
	}
	grant.ExpiresAt = time.Now().Add(400 * time.Millisecond)
	grant.Done = nil
	return grant, nil
}

// The expiry timer must interrupt a live command even if the authority
// has no asynchronous notification and the periodic recheck is far away.
func TestQUICExpiryWhileUploading(t *testing.T) {
	env := newConcEnv(t)
	svc := &expiringBox{Manager: env.svc}
	relay, err := sshgw.NewRelay(sshgw.Config{RecheckInterval: time.Hour}, svc, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer relay.Close()
	key, _ := allowBox(t, env.svc, "exec")
	start := quictest.SSH(t, svc.AgentTLSOptions(), relay.ServeQUIC)
	ctx, cancel := context.WithTimeout(t.Context(), concBoundary)
	defer cancel()
	ch, err := start(ctx, key, sshwire.Open{Operation: "exec", Box: concBox, Account: concAccount, Command: "block"})
	if err != nil {
		t.Fatal(err)
	}
	defer ch.Close()
	sent := make(chan error, 1)
	go func() {
		buf := make([]byte, 32<<10)
		for {
			if _, err := ch.Data.Write(buf); err != nil {
				sent <- err
				return
			}
		}
	}()
	started := false
	_, err = ch.Receive(nil, nil, func() error { started = true; return nil })
	if err == nil || !started || ctx.Err() != nil || svc.calls.Load() != 2 {
		t.Fatalf("expiry: started=%v, checks=%d, receive=%v, ctx=%v", started, svc.calls.Load(), err, ctx.Err())
	}
	select {
	case <-sent:
	case <-ctx.Done():
		t.Fatal("upload did not stop")
	}
	waitFor(t, "expired command teardown", func() bool { return env.target.activeConns.Load() == 0 })
}
