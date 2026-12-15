package credservice

import (
	"testing"
	"testing/synctest"
	"time"
)

// TestRequestWindowDefaultsToADay checks that without requests.expiry a
// pending request waits 24h for a decision: still pending just before,
// expired at 24h.
func TestRequestWindowDefaultsToADay(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig())
		defer mgr.Close()
		identity := newTestIdentity(t, mgr)
		t0 := time.Now()
		req := timingRequest(t, mgr, identity, "", nil)
		if want := t0.Add(24 * time.Hour); !req.ExpiresAt.Equal(want) {
			t.Fatalf("request ExpiresAt = %v, want %v (24h after creation)", req.ExpiresAt, want)
		}
		sleepUntil(t, t0.Add(24*time.Hour-time.Second))
		if st, _ := pendingState(t, mgr, req.RequestID); st != RequestPending {
			t.Fatalf("request state 1s before 24h = %q, want pending", st)
		}
		sleepUntil(t, t0.Add(24*time.Hour))
		if st, _ := pendingState(t, mgr, req.RequestID); st != RequestExpired {
			t.Fatalf("request state at 24h = %q, want expired", st)
		}
	})
}
