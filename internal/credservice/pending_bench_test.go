package credservice

import (
	"encoding/binary"
	"io"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

func BenchmarkSessionLookupWithPending10K(b *testing.B) {
	const pendingCount = 10_000
	now := time.Now().UTC()
	c := newMemoryCore(testConfig(), auditlog.New(io.Discard, 1),
		func() time.Time { return now }, time.Hour, time.Minute, nil, nil, nil)
	b.Cleanup(func() { _ = c.close() })

	key, hash, err := generateSessionKey()
	if err != nil {
		b.Fatal(err)
	}
	s := &sessionState{
		id:         "benchmark",
		keyHash:    hash,
		lastUsedAt: now,
		pending:    make(map[[32]byte]*pendingRequest, pendingCount),
	}
	for i := range pendingCount {
		var requestHash [32]byte
		binary.LittleEndian.PutUint64(requestHash[:], uint64(i))
		s.pending[requestHash] = &pendingRequest{state: RequestPending, expiresAt: now.Add(time.Minute)}
		s.pendingOrd = append(s.pendingOrd, requestHash)
	}
	c.mu.Lock()
	c.sessionsByHash[hash] = s
	defer c.mu.Unlock()

	b.ReportAllocs()
	for b.Loop() {
		if _, err := c.lookupSessionLocked(key, "", now); err != nil {
			b.Fatal(err)
		}
	}
}
