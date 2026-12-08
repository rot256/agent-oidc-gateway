package sshgw_test

import (
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
)

func newLimitEnv(t *testing.T, customize func(*sshgw.Config)) *concEnv {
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
	return env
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

	c1 := env.dialBox(t, sessA)
	defer c1.Close()
	c2, err := env.dialAs("git", sessA)
	if err != nil {
		t.Fatalf("dial git: %v", err)
	}
	defer c2.Close()

	// Third concurrent connection for sessA must be closed after registration rejects it.
	c3, err := env.dialAs("sign", sessA)
	if err == nil {
		defer c3.Close()
		done := make(chan error, 1)
		go func() { done <- c3.Wait() }()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			t.Fatal("3rd concurrent connection for sessA stayed open past MaxConnsPerSession=2")
		}
	}

	// Another identity (sessB) is unaffected by sessA's per-identity cap.
	cB := env.dialBox(t, sessB)
	defer cB.Close()
	if err := runCat(cB, []byte("ok")); err != nil {
		t.Fatalf("sessB exec failed while sessA at limit: %v", err)
	}

	// Closing one of sessA's connections frees a slot.
	_ = c2.Close()
	waitFor(t, "sessA connection slot freed", func() bool {
		c, err := env.dialAs("sign", sessA)
		if err != nil {
			return false
		}
		// Verify it stays open long enough to open a session channel.
		s, err := c.NewSession()
		if err != nil {
			_ = c.Close()
			return false
		}
		_ = s.Close()
		_ = c.Close()
		return true
	})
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
