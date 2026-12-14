package sshgw_test

import (
	"bytes"
	"context"
	"net"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
)

// Hold a successful service result before the front end starts writing it.
// Hide close notifications so the test exercises the delivery guard itself.
type pauseSignService struct {
	gateOnlyService
	signed  chan struct{}
	release <-chan struct{}
}

func (s pauseSignService) SignCommit(ctx context.Context, sessionID string, payload []byte) (*credservice.SignResult, error) {
	res, err := s.Manager.SignCommit(ctx, sessionID, payload)
	if err == nil {
		close(s.signed)
		<-s.release
	}
	return res, err
}

func TestConcurrencyRevokeBeforeSignDelivery(t *testing.T) {
	signed := make(chan struct{})
	release := make(chan struct{})
	env := newConcEnvWith(t, func(m *credservice.Manager) sshgw.Authority {
		return pauseSignService{gateOnlyService: gateOnlyService{m}, signed: signed, release: release}
	})
	defer func() {
		if release != nil {
			close(release)
		}
	}()

	env.serve()
	grant := env.newSession(t)
	client, err := env.dialAs("sign", grant)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	sess, err := client.NewSession()
	if err != nil {
		t.Fatal(err)
	}
	defer sess.Close()
	sess.Stdin = strings.NewReader(concSignCommit)
	var stdout bytes.Buffer
	sess.Stdout = &stdout
	done := make(chan error, 1)
	go func() { done <- sess.Run("sign") }()

	select {
	case <-signed:
	case err := <-done:
		t.Fatalf("signing finished before returning a service result: %v", err)
	case <-time.After(concBoundary):
		t.Fatal("signing did not return a service result")
	}
	grant.grantID = grant.signGrantID
	revoke(t, env, "grant", grant)
	close(release)
	release = nil

	select {
	case err := <-done:
		if err == nil || stdout.Len() != 0 {
			t.Fatalf("signature delivery after revoke: stdout length = %d, err = %v", stdout.Len(), err)
		}
	case <-time.After(concBoundary):
		t.Fatal("delivery did not finish")
	}
}

// An SSH write can return before the transport flushes its rekey queue, so the
// server flushes via keepalive@openssh.com while GuardDelivery is still active
// and releases the guard only once that round trip finishes. Verify both sides
// deterministically without the async watcher: revoking while the delivery
// flush is still pending closes the transport immediately, whereas revoking
// after a completed sign leaves a reused transport open for other operations.
func TestConcurrencyRevokeDuringAndAfterSignDeliveryFlush(t *testing.T) {
	t.Run("revoke_during_delivery_flush_closes_transport", func(t *testing.T) {
		env := newConcEnvWith(t, func(m *credservice.Manager) sshgw.Authority {
			return gateOnlyService{m}
		})
		env.serve()
		grant := env.newSession(t)
		base := takeGoroutineBaseline()

		addr := env.ln.Addr().String()
		rawConn, err := net.DialTimeout("tcp", addr, concBoundary)
		if err != nil {
			t.Fatal(err)
		}
		cconn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, &ssh.ClientConfig{
			Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
			User:            "sign",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(grant.signer)},
			HostKeyCallback: ssh.FixedHostKey(env.srv.HostPublicKey()),
			Timeout:         concBoundary,
		})
		if err != nil {
			_ = rawConn.Close()
			t.Fatal(err)
		}
		defer cconn.Close()

		// Capture global requests without replying so the server blocks inside
		// its guarded keepalive@openssh.com delivery flush.
		keepaliveSeen := make(chan *ssh.Request, 1)
		go func() {
			for req := range reqs {
				select {
				case keepaliveSeen <- req:
				default:
				}
			}
		}()
		closedReqs := make(chan *ssh.Request)
		close(closedReqs)
		client := ssh.NewClient(cconn, chans, closedReqs)
		defer client.Close()

		sess, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		defer sess.Close()
		sess.Stdin = strings.NewReader(concSignCommit)
		signDone := make(chan error, 1)
		go func() { signDone <- sess.Run("sign") }()

		select {
		case req := <-keepaliveSeen:
			if req.Type != "keepalive@openssh.com" || !req.WantReply {
				t.Fatalf("unexpected global request %q (wantReply=%v)", req.Type, req.WantReply)
			}
		case err := <-signDone:
			t.Fatalf("sign finished before delivery flush keepalive: %v", err)
		case <-time.After(concBoundary):
			t.Fatal("server did not send delivery-flush keepalive")
		}

		// Revoke while the delivery guard is still active (before replying to
		// keepalive). GuardDelivery must close the transport immediately.
		connClosed := make(chan error, 1)
		go func() { connClosed <- cconn.Wait() }()
		grant.grantID = grant.signGrantID
		revoke(t, env, "grant", grant)
		waitDone(t, "guarded transport closed on revoke during delivery flush", connClosed)
		if err := waitDone(t, "sign ended on revoke during delivery flush", signDone); err == nil {
			t.Fatal("sign exited 0 despite revoke during delivery flush")
		}
		_ = sess.Close()
		_ = client.Close()
		_ = cconn.Close()
		waitGoroutines(t, base)
	})

	t.Run("revoke_after_completed_sign_keeps_reused_transport_open", func(t *testing.T) {
		env := newConcEnvWith(t, func(m *credservice.Manager) sshgw.Authority {
			return gateOnlyService{m}
		})
		env.serve()
		grant := env.newSession(t)
		base := takeGoroutineBaseline()

		client, err := env.dialAs("sign", grant)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()

		for range 2 {
			sig, err := runSign(client, []byte(concSignCommit))
			if err != nil || !strings.HasPrefix(sig, sshSigPrefix) {
				t.Fatalf("signing before revoke failed: %v", err)
			}
		}

		grant.grantID = grant.signGrantID
		revoke(t, env, "grant", grant)

		if _, _, err := client.SendRequest("test-connection-open", true, nil); err != nil {
			t.Fatalf("reused sign@ transport closed after already-completed sign grant revoke: %v", err)
		}
		_ = client.Close()
		waitGoroutines(t, base)
	})
}
