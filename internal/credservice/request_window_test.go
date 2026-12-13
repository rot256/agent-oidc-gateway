package credservice

import (
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
)

func withRequestExpiry(cfg *config.Config, d time.Duration) *config.Config {
	l := config.Lifetime(d)
	cfg.Requests.Expiry = &l
	return cfg
}

// TestRequestWindowConfigured checks that requests.expiry sets the window,
// and that adding pairs to the pending request keeps it fixed from creation.
func TestRequestWindowConfigured(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, withRequestExpiry(testConfig(), 2*time.Hour))
		defer mgr.Close()
		identity := newTestIdentity(t, mgr)
		t0 := time.Now()
		req := timingRequest(t, mgr, identity, "", nil)
		if want := t0.Add(2 * time.Hour); !req.ExpiresAt.Equal(want) {
			t.Fatalf("request ExpiresAt = %v, want %v", req.ExpiresAt, want)
		}

		time.Sleep(90 * time.Minute)
		added, err := mgr.RequestAccess(t.Context(), RequestAccessInput{
			Identity: identity,
			Pairs:    []PairInput{{Permission: "github:pull-requests:read", Target: "example/test-repo"}},
		})
		if err != nil || added.Status != RequestPending {
			t.Fatalf("append to pending request = %+v, %v", added, err)
		}
		if added.PendingID != req.PendingID || !added.ExpiresAt.Equal(req.ExpiresAt) {
			t.Fatalf("append moved the window: pending %s expires %v, want %s expires %v", added.PendingID, added.ExpiresAt, req.PendingID, req.ExpiresAt)
		}

		sleepUntil(t, t0.Add(2*time.Hour-time.Second))
		if st, _ := pendingState(t, mgr, req.PendingID); st != RequestPending {
			t.Fatalf("state 1s before the window ends = %q, want pending", st)
		}
		sleepUntil(t, t0.Add(2*time.Hour))
		if st, _ := pendingState(t, mgr, req.PendingID); st != RequestExpired {
			t.Fatalf("state when the window ends = %q, want expired", st)
		}
	})
}

// TestRequestWindowReload checks that a reload changing requests.expiry
// applies to new requests only: a request already pending keeps the
// deadline it was created with, whether the window shrinks or grows.
func TestRequestWindowReload(t *testing.T) {
	for _, tc := range []struct {
		name     string
		from, to time.Duration
	}{
		{"shorter", 2 * time.Hour, 10 * time.Minute},
		{"longer", 10 * time.Minute, 2 * time.Hour},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				mgr := newTimingManager(t, withRequestExpiry(testConfig(), tc.from))
				defer mgr.Close()
				c := timingCore(t, mgr)
				first := newTestIdentity(t, mgr)
				t0 := time.Now()
				old := timingRequest(t, mgr, first, "", nil)

				c.mu.RLock()
				next := *c.cfg
				c.mu.RUnlock()
				withRequestExpiry(&next, tc.to)
				if err := mgr.applyConfig(c, &next, nil); err != nil {
					t.Fatal(err)
				}

				// A reload resets admissions; a new identity asks after it.
				second := newTestIdentity(t, mgr)
				t1 := time.Now()
				fresh := timingRequest(t, mgr, second, "", nil)
				if want := t1.Add(tc.to); !fresh.ExpiresAt.Equal(want) {
					t.Fatalf("new request ExpiresAt = %v, want %v (reloaded window)", fresh.ExpiresAt, want)
				}
				view, err := mgr.ApprovePageView(t.Context(), old.RequestID)
				if err != nil || !view.ExpiresAt.Equal(t0.Add(tc.from)) {
					t.Fatalf("pending request after reload: view %+v err %v, want ExpiresAt %v", view, err, t0.Add(tc.from))
				}
				sleepUntil(t, t0.Add(tc.from-time.Second))
				if st, _ := pendingState(t, mgr, old.RequestID); st != RequestPending {
					t.Fatalf("old request 1s before its own deadline = %q, want pending", st)
				}
				sleepUntil(t, t0.Add(tc.from))
				if st, _ := pendingState(t, mgr, old.RequestID); st != RequestExpired {
					t.Fatalf("old request at its own deadline = %q, want expired", st)
				}
			})
		})
	}
}
