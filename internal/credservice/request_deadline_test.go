package credservice

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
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
				mgr, atDeadlineUnderLock := newDeadlineManager(t, testConfig())
				defer mgr.Close()
				req := timingRequest(t, mgr, "", "", nil)
				atDeadlineUnderLock(req.ExpiresAt)

				test.check(t, mgr, req)
			})
		})
	}
}

func TestTimingRefreshDeadlineReadUnderLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.Lifetimes.SessionIdle = cfg.Lifetimes.Access + cfg.Lifetimes.RefreshWindow + config.Duration(time.Hour)
		mgr, atDeadlineUnderLock := newDeadlineManager(t, cfg)
		defer mgr.Close()
		refresh := true
		req := timingRequest(t, mgr, "", "", &refresh)
		approved := approveRequest(t, mgr, req.RequestID)
		atDeadlineUnderLock(approved.ExpiresAt.Add(cfg.Lifetimes.RefreshWindow.Std()))

		res, err := mgr.RefreshAccess(context.Background(), "", req.SessionKey)
		if !errors.Is(err, ErrGrantNotRefreshable) {
			t.Fatalf("RefreshAccess at end of refresh window = %+v, %v, want ErrGrantNotRefreshable", res, err)
		}
	})
}

func TestTimingRequestRejectsIdleSessionAtLock(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		mgr, atDeadlineUnderLock := newDeadlineManager(t, cfg)
		defer mgr.Close()
		// Avoid repository preflight so the request reaches the final session lookup.
		input := RequestAccessInput{Pairs: []PairInput{{Permission: "token:use", Target: "openai@https://api.openai.com"}}}
		ctx := context.Background()
		req, err := mgr.RequestAccess(ctx, input)
		if err != nil {
			t.Fatal(err)
		}
		atDeadlineUnderLock(time.Now().Add(cfg.Lifetimes.SessionIdle.Std()))

		input.SessionKey = req.SessionKey
		res, err := mgr.RequestAccess(ctx, input)
		if !errors.Is(err, ErrInvalidSession) {
			t.Fatalf("RequestAccess at idle deadline = %+v, %v, want ErrInvalidSession", res, err)
		}
	})
}

func newDeadlineManager(t *testing.T, cfg *config.Config) (*Manager, func(time.Time)) {
	t.Helper()
	start := time.Now()
	var deadline atomic.Pointer[time.Time]
	var c *memoryCore
	clock := func() time.Time {
		at := deadline.Load()
		if at == nil {
			return start
		}
		// Model the deadline passing while the caller waits for the core lock.
		// No timer runs to perform the expiry for it.
		if c.mu.TryLock() {
			c.mu.Unlock()
			return at.Add(-tick)
		}
		return *at
	}
	mgr := newTimingManager(t, cfg, WithClock(clock))
	c = timingCore(t, mgr)
	return mgr, func(at time.Time) { deadline.Store(&at) }
}
