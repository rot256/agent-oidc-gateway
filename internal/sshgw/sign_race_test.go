package sshgw_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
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
	env := newConcEnvWith(t, func(m *credservice.Manager) credservice.Service {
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
	sess.Stdin = strings.NewReader("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author Example Owner <owner@example.com> 1700000000 +0000\n" +
		"committer Example Owner <owner@example.com> 1700000000 +0000\n\nmessage\n")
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
