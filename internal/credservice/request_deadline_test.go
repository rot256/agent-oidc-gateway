package credservice

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestTimingRequestDeadlineReadUnderLock(t *testing.T) {
	tests := []struct {
		name  string
		check func(*testing.T, *Manager, *RequestAccessResult)
	}{
		{"view", func(t *testing.T, mgr *Manager, req *RequestAccessResult) {
			view, err := mgr.ApprovePageView(context.Background(), req.RequestID)
			if err != nil || view.State != RequestExpired {
				t.Fatalf("view at deadline = %+v, %v", view, err)
			}
		}},
		{"decline", func(t *testing.T, mgr *Manager, req *RequestAccessResult) {
			err := mgr.DeclineRequest(context.Background(), req.RequestID, "approver-1", nil)
			if !errors.Is(err, ErrRequestNotPending) {
				t.Fatalf("decline at deadline = %v, want ErrRequestNotPending", err)
			}
		}},
		{"poll", func(t *testing.T, mgr *Manager, req *RequestAccessResult) {
			res, err := mgr.AccessStatus(context.Background(), AccessStatusInput{
				SessionKey: req.SessionKey, RequestID: req.RequestID,
			})
			if err != nil || res.Status != RequestExpired {
				t.Fatalf("poll at deadline = %+v, %v", res, err)
			}
		}},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				before := time.Now()
				var core atomic.Pointer[memoryCore]
				clock := func() time.Time {
					c := core.Load()
					if c == nil {
						return before
					}
					// Model the deadline passing while the caller waits for the
					// core lock. No timer runs to perform the expiry for it.
					if c.mu.TryLock() {
						c.mu.Unlock()
						return before
					}
					return before.Add(requestExpiryDuration)
				}
				mgr := newTimingManager(t, testConfig(), WithClock(clock))
				defer mgr.Close()
				req := timingRequest(t, mgr, "", "", nil)
				core.Store(timingCore(t, mgr))

				test.check(t, mgr, req)
			})
		})
	}
}
