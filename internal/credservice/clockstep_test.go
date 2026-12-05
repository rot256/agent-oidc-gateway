package credservice

import (
	"context"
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
		ctx := context.Background()

		t0 := time.Now()
		r := timingRequest(t, mgr, "", "", nil)
		expiresAt := t0.Add(requestExpiryDuration)
		if !r.ExpiresAt.Equal(expiresAt) {
			t.Fatalf("request ExpiresAt = %v, want %v", r.ExpiresAt, expiresAt)
		}

		sleepUntil(t, t0.Add(requestExpiryDuration-time.Minute))
		type pollResult struct {
			res *AccessStatusResult
			err error
			at  time.Time
		}
		polled := make(chan pollResult, 1)
		go func() {
			res, err := mgr.AccessStatus(ctx, AccessStatusInput{
				SessionKey: r.SessionKey, RequestID: r.RequestID, WaitSeconds: 300,
			})
			polled <- pollResult{res, err, clock()}
		}()
		synctest.Wait()

		// The wall clock steps back; from now on the gateway sees
		// bubble time minus step.
		skew.Store(int64(-step))

		// The monotonic timer fires at bubble t0+15m, wall expiresAt-step.
		sleepUntil(t, t0.Add(requestExpiryDuration))
		if st, _ := pendingState(t, mgr, r.RequestID); st != RequestPending {
			t.Fatalf("request state %q while the wall clock is short of expiresAt", st)
		}

		sleepUntil(t, t0.Add(requestExpiryDuration+step-tick))
		if st, _ := pendingState(t, mgr, r.RequestID); st != RequestPending {
			t.Fatalf("request state %q one tick before its wall-clock expiry", st)
		}
		select {
		case p := <-polled:
			t.Fatalf("long-poll returned before expiry: %+v err=%v", p.res, p.err)
		default:
		}

		sleepUntil(t, t0.Add(requestExpiryDuration+step))
		if st, _ := pendingState(t, mgr, r.RequestID); st != RequestExpired {
			t.Fatalf("request state %q at its wall-clock expiresAt, want expired", st)
		}
		select {
		case p := <-polled:
			if p.err != nil || p.res.Status != RequestExpired {
				t.Fatalf("long-poll result = %+v err=%v, want expired", p.res, p.err)
			}
			if !p.at.Equal(expiresAt) {
				t.Fatalf("long-poll returned at wall %v, want %v", p.at, expiresAt)
			}
		default:
			t.Fatal("long-poll not woken at the request's wall-clock expiry")
		}
	})
}
