package credservice

import (
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func BenchmarkIdentityLookupWithPending10K(b *testing.B) {
	const pendingCount = 10_000
	now := time.Now().UTC()
	mgr, err := newTestManager(b, testConfig(), auditlog.New(io.Discard, 1),
		WithClock(func() time.Time { return now }), WithSweeperInterval(time.Hour), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = mgr.Close() })
	identity := newTestIdentity(b, mgr)
	if _, err := mgr.RequestAccess(b.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: "github:read", Target: "acme/widgets"},
	}}); err != nil {
		b.Fatal(err)
	}
	c := mgr.core
	c.mu.Lock()
	defer c.mu.Unlock()
	s := c.active[identity.ID()]
	s.nextPendingExpiry = now.Add(time.Minute)
	for i := range pendingCount {
		var hash [32]byte
		binary.LittleEndian.PutUint64(hash[:], uint64(i))
		s.pending[hash] = &pendingRequest{state: RequestPending, expiresAt: s.nextPendingExpiry}
	}
	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.slotForIdentityLocked(identity, now); err != nil {
			b.Fatal(err)
		}
	}
}
