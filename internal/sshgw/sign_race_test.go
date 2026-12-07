package sshgw_test

import (
	"bytes"
	"context"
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

func (s pauseSignService) SignCommit(ctx context.Context, sessionID string, payload []byte) (*credservice.SignCommitResult, error) {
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

// An SSH write can return before the transport flushes its rekey queue. Test
// the required lifetime directly without relying on triggering a rekey at an
// exact point in x/crypto/ssh: a completed sign channel must leave the still
// open transport registered with the grant, even without the async watcher.
func TestConcurrencyRevokeAfterSignChannelCloses(t *testing.T) {
	env := newConcEnvWith(t, func(m *credservice.Manager) sshgw.Authority {
		return gateOnlyService{m}
	})
	env.serve()
	grant := env.newSession(t)
	var clients [2]*ssh.Client
	for i := range clients {
		client, err := env.dialAs("sign", grant)
		if err != nil {
			t.Fatal(err)
		}
		defer client.Close()
		clients[i] = client

		for range 2 {
			sig, err := runSign(client, []byte(concSignCommit))
			if err != nil || !strings.HasPrefix(sig, sshSigPrefix) {
				t.Fatalf("connection %d: signing before revoke failed: %v", i, err)
			}
		}
		if _, _, err := client.SendRequest("test-connection-open", true, nil); err != nil {
			t.Fatalf("connection %d: transport did not outlive sign channels: %v", i, err)
		}
	}

	grant.grantID = grant.signGrantID
	revoke(t, env, "grant", grant)
	for _, client := range clients {
		done := make(chan error, 1)
		go func() { done <- client.Wait() }()
		waitDone(t, "signed connection closed after revoke", done)
	}
}
