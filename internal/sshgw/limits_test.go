package sshgw_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

type limitEnv struct {
	*concEnv
	audit *auditlog.Logger
}

func newLimitEnv(t *testing.T, customize func(*sshgw.Config)) *limitEnv {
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
	srvCfg := sshgw.Config{
		HostKeyPEM: gwHostPrivPEM,
		CAKeyPEM:   gwCAPrivPEM,
		GitHandler: git,
	}
	if customize != nil {
		customize(&srvCfg)
	}
	srv, err := sshgw.NewServer(srvCfg, svc, log)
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
	env.serve()
	return &limitEnv{concEnv: env, audit: log}
}

func TestSSHChannelLimitsPerConnPerSessionAndGlobal(t *testing.T) {
	env := newLimitEnv(t, func(cfg *sshgw.Config) {
		cfg.MaxChannelsPerConn = 2
		cfg.MaxChannelsPerSession = 3
		cfg.MaxChannels = 4
		cfg.IdleChannelTimeout = 30 * time.Second
	})

	sessA := env.newSession(t)
	sessB := env.newSession(t)

	cA1 := env.dialBox(t, sessA)
	defer cA1.Close()
	cA2, err := env.dialAs("git", sessA)
	if err != nil {
		t.Fatalf("dial git: %v", err)
	}
	defer cA2.Close()
	cB1, err := env.dialAs("sign", sessB)
	if err != nil {
		t.Fatalf("dial sign: %v", err)
	}
	defer cB1.Close()

	// Per-connection cap (2): third session channel on cA1 must be rejected with ResourceShortage.
	sA1_1, err := cA1.NewSession()
	if err != nil {
		t.Fatalf("cA1 channel 1: %v", err)
	}
	defer sA1_1.Close()
	sA1_2, err := cA1.NewSession()
	if err != nil {
		t.Fatalf("cA1 channel 2: %v", err)
	}
	defer sA1_2.Close()

	if extra, err := cA1.NewSession(); err == nil {
		_ = extra.Close()
		t.Fatal("cA1 accepted 3rd channel past MaxChannelsPerConn=2")
	} else {
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.ResourceShortage {
			t.Fatalf("cA1 3rd channel err = %v, want ResourceShortage", err)
		}
	}

	// Per-identity cap (3): sessA already holds 2 on cA1, so cA2 can open 1 more (total 3), then 2nd fails.
	sA2_1, err := cA2.NewSession()
	if err != nil {
		t.Fatalf("cA2 channel 1: %v", err)
	}
	defer sA2_1.Close()
	if extra, err := cA2.NewSession(); err == nil {
		_ = extra.Close()
		t.Fatal("sessA accepted 4th channel past MaxChannelsPerSession=3")
	} else {
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.ResourceShortage {
			t.Fatalf("cA2 2nd channel err = %v, want ResourceShortage", err)
		}
	}

	// Global cap (4): sessB can open 1 channel (total 4 across A+B), then 2nd fails.
	sB1_1, err := cB1.NewSession()
	if err != nil {
		t.Fatalf("cB1 channel 1: %v", err)
	}
	defer sB1_1.Close()
	if extra, err := cB1.NewSession(); err == nil {
		_ = extra.Close()
		t.Fatal("server accepted 5th channel past MaxChannels=4")
	} else {
		var openErr *ssh.OpenChannelError
		if !errors.As(err, &openErr) || openErr.Reason != ssh.ResourceShortage {
			t.Fatalf("cB1 2nd channel err = %v, want ResourceShortage", err)
		}
	}

	// Closing a channel releases capacity across global, per-identity, and per-connection budgets.
	_ = sA1_1.Close()
	waitFor(t, "released channel slot reusable", func() bool {
		s, err := cA1.NewSession()
		if err != nil {
			return false
		}
		_ = s.Close()
		return true
	})
}

func TestSSHIdleChannelTimeout(t *testing.T) {
	env := newLimitEnv(t, func(cfg *sshgw.Config) {
		cfg.IdleChannelTimeout = 150 * time.Millisecond
		cfg.MaxChannelsPerConn = 1
	})

	sess := env.newSession(t)
	for _, tc := range []struct {
		name string
		dial func() *ssh.Client
	}{
		{name: "box", dial: func() *ssh.Client { return env.dialBox(t, sess) }},
		{name: "sign", dial: func() *ssh.Client {
			c, err := env.dialAs("sign", sess)
			if err != nil {
				t.Fatalf("dial sign: %v", err)
			}
			return c
		}},
		{name: "git", dial: func() *ssh.Client {
			c, err := env.dialAs("git", sess)
			if err != nil {
				t.Fatalf("dial git: %v", err)
			}
			return c
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := tc.dial()
			defer client.Close()

			ch, reqs, err := client.OpenChannel("session", nil)
			if err != nil {
				t.Fatalf("OpenChannel: %v", err)
			}
			defer ch.Close()
			go ssh.DiscardRequests(reqs)

			// Refused requests must not reset or extend the idle timeout.
			go func() {
				ticker := time.NewTicker(40 * time.Millisecond)
				defer ticker.Stop()
				for range 6 {
					<-ticker.C
					if _, err := ch.SendRequest("shell", true, nil); err != nil {
						return
					}
				}
			}()

			// Server must close the idle channel promptly and release the single channel slot.
			closed := make(chan struct{})
			go func() {
				_, _ = io.Copy(io.Discard, ch)
				close(closed)
			}()
			select {
			case <-closed:
			case <-time.After(3 * time.Second):
				t.Fatalf("%s idle channel did not time out", tc.name)
			}

			// Verify the single channel slot is freed after idle timeout.
			waitFor(t, tc.name+" channel slot freed", func() bool {
				s, err := client.NewSession()
				if err != nil {
					return false
				}
				_ = s.Close()
				return true
			})
		})
	}
}

func TestSSHPerIdentityConnectionLimit(t *testing.T) {
	env := newLimitEnv(t, func(cfg *sshgw.Config) {
		cfg.MaxConnsPerSession = 2
	})

	sessA := env.newSession(t)
	sessB := env.newSession(t)

	type result struct {
		mode   string
		client *ssh.Client
		err    error
	}
	probe := func(mode, user string) result {
		c, err := env.dialAs(user, sessA)
		if err != nil {
			return result{mode: mode, err: err}
		}
		// Dial can return before the server decides whether to admit the
		// connection. Successfully opening a channel proves admission.
		s, err := c.NewSession()
		if err == nil {
			_ = s.Close()
		}
		return result{mode: mode, client: c, err: err}
	}
	transportClosed := func(err error) bool {
		return errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
	}

	attempts := []struct{ mode, user string }{
		{"box", concBox + "+" + concAccount},
		{"git", "git"},
		{"sign", "sign"},
	}
	results := make(chan result, len(attempts))
	for _, a := range attempts {
		go func() { results <- probe(a.mode, a.user) }()
	}
	var admitted []*ssh.Client
	var refused []string
	for range attempts {
		r := waitDone(t, "sessA admission probe", results)
		if r.client == nil {
			t.Errorf("%s SSH handshake failed: %v", r.mode, r.err)
			continue
		}
		t.Cleanup(func() { _ = r.client.Close() })
		switch {
		case r.err == nil:
			admitted = append(admitted, r.client)
		case transportClosed(r.err):
			refused = append(refused, r.mode)
		default:
			t.Errorf("%s admission probe failed unexpectedly: %v", r.mode, r.err)
		}
	}
	if len(admitted) != 2 || len(refused) != 1 {
		t.Fatalf("sessA admitted %d and disconnected %d, want 2 admitted and 1 disconnected", len(admitted), len(refused))
	}

	// The transport carries no limit-specific SSH error. Match the gateway's
	// structured limit event to the identity and mode that disconnected.
	limitRefusals := 0
	for _, e := range env.audit.Tail() {
		if e.Message == "ssh_conn_limit_reached" {
			limitRefusals++
			for _, want := range []auditlog.Attr{
				{Key: "session", Value: sessA.id},
				{Key: "mode", Value: refused[0]},
				{Key: "limit", Value: "2"},
			} {
				if !slices.Contains(e.Attrs, want) {
					t.Fatalf("connection limit event missing %+v: %+v", want, e.Attrs)
				}
			}
		}
	}
	if limitRefusals != 1 {
		t.Fatalf("got %d connection limit events, want 1", limitRefusals)
	}

	// Another identity (sessB) is unaffected by sessA's per-identity cap.
	cB := env.dialBox(t, sessB)
	defer cB.Close()
	if err := runCat(cB, []byte("ok")); err != nil {
		t.Fatalf("sessB exec failed while sessA at limit: %v", err)
	}

	// Closing an admitted connection frees a slot. The server may not have
	// processed the close yet, so retry only if it still closes the transport.
	_ = admitted[0].Close()
	deadline := time.Now().Add(concBoundary)
	for {
		go func() { results <- probe("sign", "sign") }()
		r := waitDone(t, "sessA replacement probe", results)
		if r.client == nil {
			t.Fatalf("replacement SSH handshake failed: %v", r.err)
		}
		_ = r.client.Close()
		if r.err == nil {
			break
		}
		if !transportClosed(r.err) || time.Now().After(deadline) {
			t.Fatalf("sessA did not admit a replacement connection: %v", r.err)
		}
	}
}

func TestSSHListenerConnectionCap(t *testing.T) {
	env := newLimitEnv(t, func(cfg *sshgw.Config) {
		cfg.MaxConnections = 2
		cfg.HandshakeTimeout = 5 * time.Second
	})
	addr := env.ln.Addr().String()

	// Hold 2 raw TCP connections open so the listener cap is saturated.
	raw1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial raw1: %v", err)
	}
	defer raw1.Close()
	raw2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial raw2: %v", err)
	}
	defer raw2.Close()

	// Wait until both connections have been accepted and received the SSH banner.
	for i, c := range []net.Conn{raw1, raw2} {
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c, buf); err != nil {
			t.Fatalf("raw%d did not receive SSH banner: %v", i+1, err)
		}
	}

	// A 3rd connection must not receive the SSH banner while 2 connections are held.
	raw3, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial raw3: %v", err)
	}
	defer raw3.Close()
	_ = raw3.SetReadDeadline(time.Now().Add(200 * time.Millisecond))
	buf := make([]byte, 4)
	if n, err := raw3.Read(buf); err == nil || n > 0 {
		t.Fatalf("3rd connection received banner %q while listener at MaxConnections=2", buf[:n])
	}

	// Closing raw1 frees a listener slot and raw3 immediately receives the SSH banner.
	_ = raw1.Close()
	_ = raw3.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.ReadFull(raw3, buf); err != nil {
		t.Fatalf("raw3 did not receive banner after raw1 closed: %v", err)
	}
}

type delayedAuditWriter struct {
	needle []byte
	delay  time.Duration
}

func (w delayedAuditWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, w.needle) {
		time.Sleep(w.delay)
	}
	return len(p), nil
}

// TestSSHChannelSlotReleasedBeforeClientClose verifies that the server records
// the channel audit event and releases the per-connection channel slot before
// sending SSH_MSG_CHANNEL_CLOSE to the client. Otherwise, a client opening the
// next channel immediately upon observing channel close can hit "channel limit
// reached" whenever post-close logging or cleanup is delayed (the root cause of
// the bastion churn flake).
func TestSSHChannelSlotReleasedBeforeClientClose(t *testing.T) {
	newDelayedEnv := func(t *testing.T, maxChPerConn int, gateOnly bool, delay time.Duration) *concEnv {
		t.Helper()
		target := startFakeTarget(t)
		gwHostPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
		gwCAPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
		signPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
		log := auditlog.New(delayedAuditWriter{
			needle: []byte(`"msg":"ssh_bastion_channel"`),
			delay:  delay,
		}, 100)
		cfg := concConfig(gwHostPrivPEM, gwCAPrivPEM, signPrivPEM, target.addr(), target.hostKeyAuth, target.acctPrivPEM, time.Hour)
		svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = svc.Close() })

		var auth sshgw.Authority = svc
		if gateOnly {
			auth = gateOnlyService{svc}
		}
		srv, err := sshgw.NewServer(sshgw.Config{
			HostKeyPEM:         gwHostPrivPEM,
			CAKeyPEM:           gwCAPrivPEM,
			MaxChannelsPerConn: maxChPerConn,
		}, auth, log)
		if err != nil {
			t.Fatal(err)
		}
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		env := &concEnv{caKeyPEM: gwCAPrivPEM, target: target, svc: svc, srv: srv, ln: ln}
		t.Cleanup(func() {
			_ = srv.Close()
			_ = ln.Close()
			if env.serveDone != nil {
				<-env.serveDone
			}
		})
		env.serve()
		return env
	}

	t.Run("box_single_slot_delayed_audit", func(t *testing.T) {
		env := newDelayedEnv(t, 1, false, 80*time.Millisecond)
		sess := env.newSession(t)
		base := takeGoroutineBaseline()

		client := env.dialBox(t, sess)
		for i := range 4 {
			if err := runCat(client, fmt.Appendf(nil, "seq-%d", i)); err != nil {
				t.Fatalf("sequential exec %d with MaxChannelsPerConn=1 failed: %v", i, err)
			}
		}
		_ = client.Close()
		waitFor(t, "upstream execs torn down", func() bool { return env.target.activeExecs.Load() == 0 })
		waitFor(t, "upstream connections closed", func() bool { return env.target.activeConns.Load() == 0 })
		waitGoroutines(t, base)
	})

	t.Run("box_churn_delayed_audit", func(t *testing.T) {
		env := newDelayedEnv(t, 16, true, 120*time.Millisecond)
		sess := env.newSession(t)
		base := takeGoroutineBaseline()

		const (
			nConns    = 2
			nWorkers  = 4
			warmIters = 5
		)
		clients := make([]*ssh.Client, nConns)
		for i := range clients {
			clients[i] = env.dialBox(t, sess)
		}

		ch := startChurn(t, env, clients, nWorkers, warmIters)
		ch.revokeStarted.Store(true)
		revoke(t, env, "session", sess)
		ch.revokeReturned.Store(true)
		ch.wait(t)

		if n := ch.lateSuccesses.Load(); n != 0 {
			t.Errorf("%d execs started after revoke returned succeeded", n)
		}
		if ch.successes.Load() < int64(nConns*nWorkers*warmIters) {
			t.Errorf("only %d successful execs before revoke", ch.successes.Load())
		}
		for _, c := range clients {
			_ = c.Close()
		}
		waitFor(t, "upstream execs torn down", func() bool { return env.target.activeExecs.Load() == 0 })
		waitFor(t, "upstream connections closed", func() bool { return env.target.activeConns.Load() == 0 })
		waitGoroutines(t, base)
	})

	t.Run("sign_single_slot_sequential", func(t *testing.T) {
		env := newDelayedEnv(t, 1, false, 0)
		sess := env.newSession(t)
		base := takeGoroutineBaseline()

		client, err := env.dialAs("sign", sess)
		if err != nil {
			t.Fatal(err)
		}
		for i := range 4 {
			sig, err := runSign(client, fmt.Appendf([]byte(concSignCommit), "iter %d\n", i))
			if err != nil || !strings.HasPrefix(sig, sshSigPrefix) {
				t.Fatalf("sequential sign %d with MaxChannelsPerConn=1 failed: err=%v sig=%q", i, err, sig)
			}
		}
		_ = client.Close()
		waitGoroutines(t, base)
	})
}
