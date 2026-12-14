package credservice

import (
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

// TestTimingRequestExpiryClockStepBack steps the gateway's wall clock back
// while a request is pending. The request expiry AfterFunc runs on the
// monotonic clock, so it fires while the wall clock is still short of
// expiresAt. It must re-arm for the remaining wall-clock time (as
// expireGrantContext does for grants) so that the request still expires,
// and wakes its long-poll, at exactly its wall-clock expiresAt instead of
// staying pending until something happens to look at it.
func TestTimingRequestExpiryClockStepBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const step = 5 * time.Second
		var skew atomic.Int64
		clock := func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
		mgr := newTimingManager(t, testConfig(), WithClock(clock))
		defer mgr.Close()

		identity := newTestIdentity(t, mgr)
		t0 := time.Now()
		r := timingRequest(t, mgr, identity, "", nil)
		expiresAt := t0.Add(requestExpiryDuration)
		if !r.ExpiresAt.Equal(expiresAt) {
			t.Fatalf("request ExpiresAt = %v, want %v", r.ExpiresAt, expiresAt)
		}

		sleepUntil(t, t0.Add(requestExpiryDuration-time.Minute))

		// The wall clock steps back; from now on the gateway sees
		// bubble time minus step.
		skew.Store(int64(-step))

		// The monotonic timer fires at bubble t0+requestExpiryDuration, wall expiresAt-step.
		sleepUntil(t, t0.Add(requestExpiryDuration))
		if st, _ := pendingState(t, mgr, r.RequestID); st != RequestPending {
			t.Fatalf("request state %q while the wall clock is short of expiresAt", st)
		}

		sleepUntil(t, t0.Add(requestExpiryDuration+step-tick))
		if st, _ := pendingState(t, mgr, r.RequestID); st != RequestPending {
			t.Fatalf("request state %q one tick before its wall-clock expiry", st)
		}

		sleepUntil(t, t0.Add(requestExpiryDuration+step))
		if st, _ := pendingState(t, mgr, r.RequestID); st != RequestExpired {
			t.Fatalf("request state %q at its wall-clock expiresAt, want expired", st)
		}
	})
}
