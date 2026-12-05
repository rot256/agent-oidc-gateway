package credservice

import (
	"context"
	"crypto/sha256"
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// The tests in this file run inside testing/synctest bubbles. The Manager is
// constructed inside the bubble with the default time.Now clock, so its
// sweeper goroutine, grant/lease/request AfterFunc timers and long-poll timers
// all run on the bubble's fake clock. time.Sleep advances that clock
// instantly, and synctest.Wait lets every timer that is due at the current
// instant fire before assertions run. Every test closes the Manager before
// the bubble ends; synctest.Test fails if any bubble goroutine is left
// behind, which doubles as a goroutine-leak check.
//
// One tick is 1ns, the resolution of time.Time comparisons in the code.

// timingNoSweep disables periodic sweeping for tests that exercise lazy
// pruning, so a sweeper tick landing on the same fake instant cannot change
// what a test observes.
const timingNoSweep = 10000 * time.Hour

const tick = time.Nanosecond

// timingWorkload returns full outside -short and short under it.
func timingWorkload(full, short int) int {
	if testing.Short() {
		return short
	}
	return full
}

func newTimingManager(t *testing.T, cfg *config.Config, opts ...ManagerOption) *Manager {
	t.Helper()
	all := append([]ManagerOption{WithSweeperInterval(timingNoSweep)}, opts...)
	mgr, err := NewUnlocked(cfg, auditlog.New(io.Discard, 50), append([]ManagerOption{WithGitHubRepoResolver(githubrepo.Resolve)}, all...)...)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	return mgr
}

func timingPair(t *testing.T) grants.Pair {
	t.Helper()
	p, err := grants.ParsePair("github:read", "example/test-repo", nil)
	if err != nil {
		t.Fatalf("ParsePair: %v", err)
	}
	return p
}

func timingRequest(t *testing.T, mgr *Manager, sessionKey, lifetime string, refresh *bool) *RequestAccessResult {
	t.Helper()
	res, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		SessionKey: sessionKey,
		Pairs:      []PairInput{{Permission: "github:read", Target: "example/test-repo"}},
		Lifetime:   lifetime,
		Refresh:    refresh,
	})
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}
	if res.Status != RequestPending {
		t.Fatalf("RequestAccess status = %q, want pending", res.Status)
	}
	return res
}

// sleepUntil advances the bubble clock to at and lets every timer due at
// that instant run to completion.
func sleepUntil(t *testing.T, at time.Time) {
	t.Helper()
	d := time.Until(at)
	if d < 0 {
		t.Fatalf("sleepUntil: %v is %v in the past", at, -d)
	}
	time.Sleep(d)
	synctest.Wait()
}

func isClosed(ch <-chan struct{}) bool {
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func timingCore(t *testing.T, mgr *Manager) *memoryCore {
	t.Helper()
	c, err := mgr.getCore()
	if err != nil {
		t.Fatalf("getCore: %v", err)
	}
	return c
}

// pendingState reads a request's state directly, without the lazy expiry
// that every public accessor performs, so tests can tell whether a timer or
// the sweeper (rather than the observing call) caused a transition.
func pendingState(t *testing.T, mgr *Manager, requestID string) (RequestState, bool) {
	t.Helper()
	c := timingCore(t, mgr)
	c.mu.Lock()
	defer c.mu.Unlock()
	pr, ok := c.pendingByHash[sha256.Sum256([]byte(requestID))]
	if !ok {
		return "", false
	}
	return pr.state, true
}

func sessionGrants(t *testing.T, mgr *Manager, sessionID string) []GrantView {
	t.Helper()
	snap, err := mgr.StatusSnapshot(context.Background())
	if err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	for _, s := range snap.Sessions {
		if s.ID == sessionID {
			return s.Grants
		}
	}
	return nil
}

// timingHasLeaseTimer reports whether any grant of the session has a
// background lease renewal scheduled.
func timingHasLeaseTimer(t *testing.T, mgr *Manager, sessionID string) bool {
	t.Helper()
	c := timingCore(t, mgr)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, g := range c.sessionsByID[sessionID].grants {
		if g.leaseTimer != nil {
			return true
		}
	}
	return false
}

// timingStopLeaseTimers stops every background lease renewal of the session
// so that only the request-path auto-refresh can extend its grants.
func timingStopLeaseTimers(t *testing.T, mgr *Manager, sessionID string) {
	t.Helper()
	c := timingCore(t, mgr)
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, g := range c.sessionsByID[sessionID].grants {
		if g.leaseTimer == nil {
			t.Fatal("lease has no background renewal timer")
		}
		g.leaseTimer.Stop()
		g.leaseTimer = nil
	}
}

func onlyGrant(t *testing.T, mgr *Manager, sessionID string) GrantView {
	t.Helper()
	gs := sessionGrants(t, mgr, sessionID)
	if len(gs) != 1 {
		t.Fatalf("session has %d grants, want 1", len(gs))
	}
	return gs[0]
}

// TestTimingGrantLifetimeBoundary checks that a default grant is live up to
// and including expiresAt-1ns and dead from expiresAt on
// (isGrantLiveLocked uses now.Before(expiresAt)), and that the expiry timer
// closes the grant's Done channel at exactly expiresAt.
func TestTimingGrantLifetimeBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		access := cfg.Lifetimes.Access.Std()
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		pair := timingPair(t)

		t0 := time.Now()
		r := timingRequest(t, mgr, "", "", nil)
		approved := approveRequest(t, mgr, r.RequestID)
		expiresAt := t0.Add(access)
		if !approved.ExpiresAt.Equal(expiresAt) {
			t.Fatalf("ExpiresAt = %v, want %v", approved.ExpiresAt, expiresAt)
		}

		sleepUntil(t, expiresAt.Add(-tick))
		res, err := mgr.Authorize(context.Background(), "", r.SessionKey, pair)
		if err != nil {
			t.Fatalf("Authorize at expiresAt-1ns: %v", err)
		}
		if !res.ExpiresAt.Equal(expiresAt) {
			t.Fatalf("Authorize changed a default grant's expiry: %v", res.ExpiresAt)
		}
		if _, err := mgr.AuthorizeSession(context.Background(), r.SessionID, pair); err != nil {
			t.Fatalf("AuthorizeSession at expiresAt-1ns: %v", err)
		}
		if isClosed(res.Done) {
			t.Fatal("grant Done closed before expiresAt")
		}

		sleepUntil(t, expiresAt)
		if !isClosed(res.Done) {
			t.Fatal("grant Done not closed at expiresAt")
		}
		if _, err := mgr.Authorize(context.Background(), "", r.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("Authorize at expiresAt: err = %v, want ErrAccessDenied", err)
		}
		if _, err := mgr.AuthorizeSession(context.Background(), r.SessionID, pair); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("AuthorizeSession at expiresAt: err = %v, want ErrAccessDenied", err)
		}
	})
}

// TestTimingRefreshWindowBoundary checks RefreshAccess against
// refreshWindowEnd = expiresAt + RefreshWindow: it succeeds at
// refreshWindowEnd-1ns, re-arming a fresh expiry timer, and is refused at
// refreshWindowEnd.
func TestTimingRefreshWindowBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		access := cfg.Lifetimes.Access.Std()
		window := cfg.Lifetimes.RefreshWindow.Std()
		idle := cfg.Lifetimes.SessionIdle.Std()
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		pair := timingPair(t)
		ctx := context.Background()

		t0 := time.Now()
		a := timingRequest(t, mgr, "", "", nil)
		b := timingRequest(t, mgr, "", "", nil)
		approveRequest(t, mgr, a.RequestID)
		approveRequest(t, mgr, b.RequestID)
		windowEnd := t0.Add(access + window)
		if g := onlyGrant(t, mgr, a.SessionID); !g.RefreshWindowEnd.Equal(windowEnd) {
			t.Fatalf("RefreshWindowEnd = %v, want %v", g.RefreshWindowEnd, windowEnd)
		}

		// Expired grants inside their refresh window are retained but not live.
		sleepUntil(t, t0.Add(access))
		if _, err := mgr.Authorize(ctx, "", a.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("Authorize after expiry: err = %v, want ErrAccessDenied", err)
		}

		// Keep both sessions inside their idle limit so the only thing that
		// differs at the boundary is the refresh window.
		sleepUntil(t, windowEnd.Add(-idle/2))
		for _, key := range []string{a.SessionKey, b.SessionKey} {
			if _, err := mgr.Capabilities(ctx, "", key); err != nil {
				t.Fatalf("Capabilities: %v", err)
			}
		}

		sleepUntil(t, windowEnd.Add(-tick))
		refreshed, err := mgr.RefreshAccess(ctx, "", a.SessionKey)
		if err != nil {
			t.Fatalf("RefreshAccess at windowEnd-1ns: %v", err)
		}
		now := time.Now()
		if refreshed.RefreshedCount != 1 {
			t.Fatalf("RefreshedCount = %d, want 1", refreshed.RefreshedCount)
		}
		newExp := now.Add(access)
		if g := refreshed.Grants[0]; !g.ExpiresAt.Equal(newExp) || !g.RefreshWindowEnd.Equal(newExp.Add(window)) {
			t.Fatalf("refreshed grant expires=%v window=%v, want %v and %v",
				g.ExpiresAt, g.RefreshWindowEnd, newExp, newExp.Add(window))
		}
		authA, err := mgr.Authorize(ctx, "", a.SessionKey, pair)
		if err != nil {
			t.Fatalf("Authorize after refresh: %v", err)
		}

		sleepUntil(t, windowEnd)
		if _, err := mgr.RefreshAccess(ctx, "", b.SessionKey); !errors.Is(err, ErrGrantNotRefreshable) {
			t.Fatalf("RefreshAccess at windowEnd: err = %v, want ErrGrantNotRefreshable", err)
		}
		if _, err := mgr.Authorize(ctx, "", b.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("Authorize on unrefreshed grant: err = %v, want ErrAccessDenied", err)
		}
		if gs := sessionGrants(t, mgr, b.SessionID); len(gs) != 0 {
			t.Fatalf("grant outside its refresh window still listed: %+v", gs)
		}

		// The refresh re-armed the expiry timer for the new expiresAt.
		sleepUntil(t, newExp.Add(-tick))
		if isClosed(authA.Done) {
			t.Fatal("refreshed grant Done closed before its new expiresAt")
		}
		if _, err := mgr.Authorize(ctx, "", a.SessionKey, pair); err != nil {
			t.Fatalf("Authorize at new expiresAt-1ns: %v", err)
		}
		sleepUntil(t, newExp)
		if !isClosed(authA.Done) {
			t.Fatal("refreshed grant Done not closed at its new expiresAt")
		}
		if _, err := mgr.Authorize(ctx, "", a.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("Authorize at new expiresAt: err = %v, want ErrAccessDenied", err)
		}
	})
}

// TestTimingRefreshRacesGrantExpiry refreshes a grant at the same fake
// instant as its expiry timer fires, in either order, and then runs a stale
// expiry callback after a refresh. In every case the refreshed grant must
// hand out an open Done channel that stays open until the new expiresAt
// (expireGrantContext re-arms instead of cancelling when the grant was
// extended underneath it).
func TestTimingRefreshRacesGrantExpiry(t *testing.T) {
	rounds := timingWorkload(8, 3)
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		access := cfg.Lifetimes.Access.Std()
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		pair := timingPair(t)
		ctx := context.Background()

		r := timingRequest(t, mgr, "", "", nil)
		approveRequest(t, mgr, r.RequestID)
		exp := onlyGrant(t, mgr, r.SessionID).ExpiresAt

		// authorizeOpen asserts the grant now expires at want and that a
		// fresh Authorize returns a Done channel that stays open until one
		// tick before want.
		authorizeOpen := func(step string, want time.Time) <-chan struct{} {
			t.Helper()
			res, err := mgr.Authorize(ctx, "", r.SessionKey, pair)
			if err != nil {
				t.Fatalf("%s: Authorize after refresh: %v", step, err)
			}
			if !res.ExpiresAt.Equal(want) {
				t.Fatalf("%s: ExpiresAt = %v, want %v", step, res.ExpiresAt, want)
			}
			if isClosed(res.Done) {
				t.Fatalf("%s: refreshed grant handed out a closed Done", step)
			}
			sleepUntil(t, want.Add(-tick))
			if isClosed(res.Done) {
				t.Fatalf("%s: refreshed grant Done closed before its new expiresAt", step)
			}
			return res.Done
		}

		// The refresher and the expiry timer both run at exp; synctest does
		// not order them, so the rounds exercise both interleavings.
		sleepUntil(t, exp.Add(-tick))
		var done <-chan struct{}
		for round := range rounds {
			refreshed := make(chan error, 1)
			go func() {
				time.Sleep(time.Until(exp))
				_, err := mgr.RefreshAccess(ctx, "", r.SessionKey)
				refreshed <- err
			}()
			sleepUntil(t, exp)
			if err := <-refreshed; err != nil {
				t.Fatalf("round %d: RefreshAccess at expiresAt: %v", round, err)
			}
			exp = exp.Add(access)
			done = authorizeOpen("race round", exp)
		}
		sleepUntil(t, exp)
		if !isClosed(done) {
			t.Fatal("grant Done not closed at its final expiresAt")
		}

		// A callback of the old timer that was already waiting on c.mu
		// when RefreshAccess stopped that timer runs after the refresh.
		if _, err := mgr.RefreshAccess(ctx, "", r.SessionKey); err != nil {
			t.Fatalf("RefreshAccess: %v", err)
		}
		exp = exp.Add(access)
		c := timingCore(t, mgr)
		c.mu.Lock()
		var g *grantState
		for _, gg := range c.sessionsByID[r.SessionID].grants {
			g = gg
		}
		c.mu.Unlock()
		c.expireGrantContext(g)
		done = authorizeOpen("stale callback", exp)
		sleepUntil(t, exp)
		if !isClosed(done) {
			t.Fatal("grant Done not closed at its expiresAt after a stale callback")
		}
	})
}

// TestTimingLeaseAutoRefreshLeeway checks that Authorize on a 3d lease
// extends the grant from expiresAt-renewalMargin on (inclusive) and not one
// tick earlier. The background renewal timer, which fires at the same
// instant, is stopped so only the Authorize path is exercised.
func TestTimingLeaseAutoRefreshLeeway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		access := cfg.Lifetimes.Access.Std()
		margin := renewalMargin(access)
		if margin != autoRefreshLeeway {
			t.Fatalf("renewalMargin(%v) = %v, want %v", access, margin, autoRefreshLeeway)
		}
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		pair := timingPair(t)
		ctx := context.Background()

		t0 := time.Now()
		noRefresh := false
		r := timingRequest(t, mgr, "", "3d", &noRefresh)
		approveRequest(t, mgr, r.RequestID)
		expiresAt := t0.Add(access)

		timingStopLeaseTimers(t, mgr, r.SessionID)

		sleepUntil(t, expiresAt.Add(-margin-tick))
		res, err := mgr.Authorize(ctx, "", r.SessionKey, pair)
		if err != nil {
			t.Fatalf("Authorize outside leeway: %v", err)
		}
		if !res.ExpiresAt.Equal(expiresAt) {
			t.Fatalf("Authorize outside leeway refreshed the lease: %v, want %v", res.ExpiresAt, expiresAt)
		}

		sleepUntil(t, expiresAt.Add(-margin))
		res, err = mgr.Authorize(ctx, "", r.SessionKey, pair)
		if err != nil {
			t.Fatalf("Authorize inside leeway: %v", err)
		}
		if want := time.Now().Add(access); !res.ExpiresAt.Equal(want) {
			t.Fatalf("Authorize inside leeway: ExpiresAt = %v, want %v", res.ExpiresAt, want)
		}
	})
}

// TestTimingTokenAutoRefreshLeeway checks the same leeway boundary on the
// AuthorizeToken path: a token on a 3d lease extends its grant from
// expiresAt-renewalMargin on and not one tick earlier.
func TestTimingTokenAutoRefreshLeeway(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := tokenTestConfig()
		access := cfg.Lifetimes.Access.Std()
		margin := renewalMargin(access)
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		ctx := context.Background()
		const dest = "https://api.example.com"

		t0 := time.Now()
		noRefresh := false
		r, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Pairs:    []PairInput{{Permission: "token:use", Target: "example-api@" + dest}},
			Lifetime: "3d",
			Refresh:  &noRefresh,
		})
		if err != nil {
			t.Fatalf("RequestAccess: %v", err)
		}
		approveRequest(t, mgr, r.RequestID)
		st, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: r.SessionKey, RequestID: r.RequestID})
		if err != nil || len(st.Tokens) != 1 {
			t.Fatalf("AccessStatus: res=%+v err=%v, want one token", st, err)
		}
		token := st.Tokens[0].Token
		expiresAt := t0.Add(access)
		timingStopLeaseTimers(t, mgr, r.SessionID)

		sleepUntil(t, expiresAt.Add(-margin-tick))
		res, err := mgr.AuthorizeToken(ctx, token, dest)
		if err != nil {
			t.Fatalf("AuthorizeToken outside leeway: %v", err)
		}
		if !res.ExpiresAt.Equal(expiresAt) {
			t.Fatalf("AuthorizeToken outside leeway refreshed the lease: %v, want %v", res.ExpiresAt, expiresAt)
		}

		sleepUntil(t, expiresAt.Add(-margin))
		res, err = mgr.AuthorizeToken(ctx, token, dest)
		if err != nil {
			t.Fatalf("AuthorizeToken inside leeway: %v", err)
		}
		if want := time.Now().Add(access); !res.ExpiresAt.Equal(want) {
			t.Fatalf("AuthorizeToken inside leeway: ExpiresAt = %v, want %v", res.ExpiresAt, want)
		}
	})
}

// TestTimingLeaseBackgroundRenewal checks the background renewal schedule of
// 3d and 7d leases: each renewal fires at exactly expiresAt-renewalMargin and
// extends by the access duration, no renewal is scheduled once expiresAt
// reaches leaseEnd, and the grant ends at exactly leaseEnd. A non-refreshable
// lease is capped at leaseEnd; a refreshable one is not (design §5.3:
// refreshing repeats with no absolute cap), so its last renewal runs past
// leaseEnd and the grant then behaves like a refreshable default grant.
func TestTimingLeaseBackgroundRenewal(t *testing.T) {
	for _, tc := range []struct {
		name     string
		lifetime string
		refresh  bool
		lease    time.Duration
		renewals int
	}{
		{"3d", "3d", false, 72 * time.Hour, 6},
		{"7d", "7d", false, 168 * time.Hour, 14},
		{"3d-refresh", "3d", true, 72 * time.Hour, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				cfg := testConfig()
				access := cfg.Lifetimes.Access.Std()
				window := cfg.Lifetimes.RefreshWindow.Std()
				margin := renewalMargin(access)
				mgr := newTimingManager(t, cfg)
				defer mgr.Close()
				pair := timingPair(t)
				ctx := context.Background()

				t0 := time.Now()
				refresh := tc.refresh
				r := timingRequest(t, mgr, "", tc.lifetime, &refresh)
				approveRequest(t, mgr, r.RequestID)
				leaseEnd := t0.Add(tc.lease)
				if g := onlyGrant(t, mgr, r.SessionID); !g.LeaseEnd.Equal(leaseEnd) || g.Refreshable != tc.refresh {
					t.Fatalf("LeaseEnd = %v refreshable = %v, want %v and %v", g.LeaseEnd, g.Refreshable, leaseEnd, tc.refresh)
				}

				exp := t0.Add(access)
				renewals := 0
				for exp.Before(leaseEnd) {
					fire := exp.Add(-margin)
					sleepUntil(t, fire.Add(-tick))
					if g := onlyGrant(t, mgr, r.SessionID); !g.ExpiresAt.Equal(exp) {
						t.Fatalf("renewal %d: ExpiresAt one tick early = %v, want %v", renewals+1, g.ExpiresAt, exp)
					}
					sleepUntil(t, fire)
					want := fire.Add(access)
					if !tc.refresh && want.After(leaseEnd) {
						want = leaseEnd
					}
					if g := onlyGrant(t, mgr, r.SessionID); !g.ExpiresAt.Equal(want) {
						t.Fatalf("renewal %d at %v: ExpiresAt = %v, want %v", renewals+1, fire.Sub(t0), g.ExpiresAt, want)
					}
					exp = want
					renewals++
				}
				if renewals != tc.renewals {
					t.Fatalf("renewals = %d, want %d", renewals, tc.renewals)
				}
				if tc.refresh && !exp.After(leaseEnd) {
					t.Fatalf("refreshable lease final ExpiresAt %v not past leaseEnd %v", exp, leaseEnd)
				}
				if timingHasLeaseTimer(t, mgr, r.SessionID) {
					t.Fatal("lease renewal still scheduled after expiresAt reached leaseEnd")
				}

				sleepUntil(t, leaseEnd.Add(-tick))
				if g := onlyGrant(t, mgr, r.SessionID); !g.ExpiresAt.Equal(exp) {
					t.Fatalf("ExpiresAt changed after the final renewal: %v", g.ExpiresAt)
				}
				res, err := mgr.Authorize(ctx, "", r.SessionKey, pair)
				if err != nil {
					t.Fatalf("Authorize at leaseEnd-1ns: %v", err)
				}
				if !res.ExpiresAt.Equal(exp) {
					t.Fatalf("Authorize at leaseEnd-1ns changed ExpiresAt to %v, want %v", res.ExpiresAt, exp)
				}

				if !tc.refresh {
					sleepUntil(t, leaseEnd)
					if !isClosed(res.Done) {
						t.Fatal("lease Done not closed at leaseEnd")
					}
					if gs := sessionGrants(t, mgr, r.SessionID); len(gs) != 0 {
						t.Fatalf("lease grant still listed at leaseEnd: %+v", gs)
					}
					if _, err := mgr.Authorize(ctx, "", r.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
						t.Fatalf("Authorize at leaseEnd: err = %v, want ErrAccessDenied", err)
					}
					if _, err := mgr.RefreshAccess(ctx, "", r.SessionKey); !errors.Is(err, ErrGrantNotRefreshable) {
						t.Fatalf("RefreshAccess at leaseEnd: err = %v, want ErrGrantNotRefreshable", err)
					}
					return
				}

				// Refreshable: leaseEnd is not an end; the grant lives until
				// the final renewal's expiry and is then kept for its refresh
				// window, where RefreshAccess renews it without a lease timer.
				sleepUntil(t, leaseEnd)
				if isClosed(res.Done) {
					t.Fatal("refreshable lease Done closed at leaseEnd")
				}
				if _, err := mgr.Authorize(ctx, "", r.SessionKey, pair); err != nil {
					t.Fatalf("Authorize on refreshable lease at leaseEnd: %v", err)
				}
				sleepUntil(t, exp.Add(-tick))
				if isClosed(res.Done) {
					t.Fatal("refreshable lease Done closed before its final expiresAt")
				}
				sleepUntil(t, exp)
				if !isClosed(res.Done) {
					t.Fatal("refreshable lease Done not closed at its final expiresAt")
				}
				if _, err := mgr.Authorize(ctx, "", r.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
					t.Fatalf("Authorize at final expiresAt: err = %v, want ErrAccessDenied", err)
				}
				if g := onlyGrant(t, mgr, r.SessionID); !g.RefreshWindowEnd.Equal(exp.Add(window)) {
					t.Fatalf("RefreshWindowEnd = %v, want %v", g.RefreshWindowEnd, exp.Add(window))
				}
				refreshed, err := mgr.RefreshAccess(ctx, "", r.SessionKey)
				if err != nil {
					t.Fatalf("RefreshAccess after leaseEnd: %v", err)
				}
				if want := exp.Add(access); !refreshed.Grants[0].ExpiresAt.Equal(want) {
					t.Fatalf("RefreshAccess after leaseEnd: ExpiresAt = %v, want %v", refreshed.Grants[0].ExpiresAt, want)
				}
				if timingHasLeaseTimer(t, mgr, r.SessionID) {
					t.Fatal("RefreshAccess after leaseEnd scheduled a lease renewal")
				}
			})
		})
	}
}

// TestTimingLeaseRenewalPolicyRecheck checks that once the approver loses
// permission, the grant stays live until the next background renewal and
// ends at exactly that instant.
func TestTimingLeaseRenewalPolicyRecheck(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		access := cfg.Lifetimes.Access.Std()
		margin := renewalMargin(access)
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		pair := timingPair(t)
		ctx := context.Background()

		t0 := time.Now()
		noRefresh := false
		r := timingRequest(t, mgr, "", "3d", &noRefresh)
		approveRequest(t, mgr, r.RequestID)

		fire1 := t0.Add(access - margin)
		sleepUntil(t, fire1)
		exp1 := fire1.Add(access)
		if g := onlyGrant(t, mgr, r.SessionID); !g.ExpiresAt.Equal(exp1) {
			t.Fatalf("first renewal: ExpiresAt = %v, want %v", g.ExpiresAt, exp1)
		}

		c := timingCore(t, mgr)
		c.mu.Lock()
		c.cfg.Access["all-github"] = &config.AccessEntry{Principals: []string{"user:someone-else"}}
		c.mu.Unlock()

		fire2 := exp1.Add(-margin)
		sleepUntil(t, fire2.Add(-tick))
		res, err := mgr.Authorize(ctx, "", r.SessionKey, pair)
		if err != nil {
			t.Fatalf("Authorize before the next renewal: %v", err)
		}

		sleepUntil(t, fire2)
		if gs := sessionGrants(t, mgr, r.SessionID); len(gs) != 0 {
			t.Fatalf("grant survived a failed policy recheck: %+v", gs)
		}
		if !isClosed(res.Done) {
			t.Fatal("grant Done not closed by failed policy recheck")
		}
		if _, err := mgr.Authorize(ctx, "", r.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("Authorize after failed recheck: err = %v, want ErrAccessDenied", err)
		}
		again, err := mgr.RequestAccess(ctx, RequestAccessInput{
			SessionKey: r.SessionKey,
			Pairs:      []PairInput{{Permission: "github:read", Target: "example/test-repo"}},
		})
		if err != nil {
			t.Fatalf("RequestAccess after failed recheck: %v", err)
		}
		if again.AlreadyGranted {
			t.Fatal("ended grant still reported as AlreadyGranted")
		}
	})
}

// TestTimingSessionIdleBoundary checks the idle timeout of a session without
// grants: alive at lastUsedAt+idle-1ns, gone at lastUsedAt+idle
// (pruneSessionLocked keeps it while now.Before(lastUsedAt+idle)); a use
// moves the deadline; a session holding a grant ignores idleness until the
// grant is no longer retained.
func TestTimingSessionIdleBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		idle := cfg.Lifetimes.SessionIdle.Std()
		access := cfg.Lifetimes.Access.Std()
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		ctx := context.Background()

		t0 := time.Now()
		untouched := timingRequest(t, mgr, "", "", nil)
		touched := timingRequest(t, mgr, "", "", nil)
		noRefresh := false
		withGrant := timingRequest(t, mgr, "", "", &noRefresh)
		approveRequest(t, mgr, withGrant.RequestID)

		sleepUntil(t, t0.Add(idle/2))
		if _, err := mgr.Capabilities(ctx, "", touched.SessionKey); err != nil {
			t.Fatalf("Capabilities: %v", err)
		}

		// SessionLive prunes but does not count as a use.
		sleepUntil(t, t0.Add(idle-tick))
		done, ok := mgr.SessionLive(untouched.SessionID)
		if !ok {
			t.Fatal("session gone one tick before its idle limit")
		}
		// There is no idle timer: the session ends when it is next pruned
		// (here by SessionLive itself; the sweeper is disabled).
		sleepUntil(t, t0.Add(idle))
		if _, ok := mgr.SessionLive(untouched.SessionID); ok {
			t.Fatal("session still live at its idle limit")
		}
		if !isClosed(done) {
			t.Fatal("idle session context not cancelled when pruned")
		}
		if _, err := mgr.Capabilities(ctx, "", untouched.SessionKey); !errors.Is(err, ErrInvalidSession) {
			t.Fatalf("Capabilities on idle session: err = %v, want ErrInvalidSession", err)
		}
		if _, ok := mgr.SessionLive(touched.SessionID); !ok {
			t.Fatal("session used at idle/2 expired at the original idle limit")
		}
		if _, ok := mgr.SessionLive(withGrant.SessionID); !ok {
			t.Fatal("session with a live grant expired from idleness")
		}

		sleepUntil(t, t0.Add(idle/2+idle-tick))
		if _, ok := mgr.SessionLive(touched.SessionID); !ok {
			t.Fatal("used session gone one tick before its moved idle limit")
		}
		sleepUntil(t, t0.Add(idle/2+idle))
		if _, ok := mgr.SessionLive(touched.SessionID); ok {
			t.Fatal("used session still live at its moved idle limit")
		}

		// With refresh=false the grant is not retained past expiresAt, so the
		// long-idle session ends with it.
		sleepUntil(t, t0.Add(access-tick))
		if _, ok := mgr.SessionLive(withGrant.SessionID); !ok {
			t.Fatal("session with a live grant gone before grant expiry")
		}
		sleepUntil(t, t0.Add(access))
		if _, ok := mgr.SessionLive(withGrant.SessionID); ok {
			t.Fatal("idle session survived the expiry of its only grant")
		}
	})
}

// TestTimingRequestExpiryBoundary checks the 15-minute pending request
// expiry: approval at expiresAt-1ns succeeds and is not undone by the expiry
// timer; at expiresAt (expirePendingIfDueLocked uses !now.Before) the timer
// expires the request on its own, approval is refused and the request never
// yields a grant.
func TestTimingRequestExpiryBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig())
		defer mgr.Close()
		pair := timingPair(t)
		ctx := context.Background()

		t0 := time.Now()
		early := timingRequest(t, mgr, "", "", nil)
		late := timingRequest(t, mgr, "", "", nil)
		expiresAt := t0.Add(requestExpiryDuration)
		if !late.ExpiresAt.Equal(expiresAt) {
			t.Fatalf("request ExpiresAt = %v, want %v", late.ExpiresAt, expiresAt)
		}

		sleepUntil(t, expiresAt.Add(-tick))
		view, err := mgr.ApprovePageView(ctx, late.RequestID)
		if err != nil || view.State != RequestPending || view.ExpiresIn != tick {
			t.Fatalf("ApprovePageView one tick early: view=%+v err=%v", view, err)
		}
		approveRequest(t, mgr, early.RequestID)

		// A long-poll started now is woken by the expiry timer, not by its
		// own 60s timer.
		type pollResult struct {
			res *AccessStatusResult
			err error
			at  time.Time
		}
		polled := make(chan pollResult, 1)
		go func() {
			res, err := mgr.AccessStatus(ctx, AccessStatusInput{
				SessionKey: late.SessionKey, RequestID: late.RequestID, WaitSeconds: 60,
			})
			polled <- pollResult{res, err, time.Now()}
		}()
		synctest.Wait()

		sleepUntil(t, expiresAt)
		if st, _ := pendingState(t, mgr, late.RequestID); st != RequestExpired {
			t.Fatalf("expiry timer did not expire request at expiresAt: state %q", st)
		}
		if st, _ := pendingState(t, mgr, early.RequestID); st != RequestApproved {
			t.Fatalf("approved request changed state at expiresAt: %q", st)
		}
		select {
		case p := <-polled:
			if p.err != nil || p.res.Status != RequestExpired || p.res.Reason != "request_expired" {
				t.Fatalf("long-poll result = %+v err=%v, want expired", p.res, p.err)
			}
			if !p.at.Equal(expiresAt) {
				t.Fatalf("long-poll returned at %v, want %v", p.at, expiresAt)
			}
		default:
			t.Fatal("long-poll not woken by request expiry")
		}

		res, err := mgr.ApproveRequest(ctx, late.RequestID, "approver-1", nil)
		if !errors.Is(err, ErrRequestNotPending) || res == nil || res.Status != RequestExpired {
			t.Fatalf("ApproveRequest at expiresAt: res=%+v err=%v, want expired/ErrRequestNotPending", res, err)
		}
		if err := mgr.DeclineRequest(ctx, late.RequestID, "approver-1", nil); !errors.Is(err, ErrRequestNotPending) {
			t.Fatalf("DeclineRequest at expiresAt: err = %v, want ErrRequestNotPending", err)
		}
		if _, err := mgr.Authorize(ctx, "", late.SessionKey, pair); !errors.Is(err, ErrRequestExpired) {
			t.Fatalf("Authorize on expired request: err = %v, want ErrRequestExpired", err)
		}
		if _, err := mgr.Authorize(ctx, "", early.SessionKey, pair); err != nil {
			t.Fatalf("Authorize on approved request: %v", err)
		}

		sleepUntil(t, expiresAt.Add(time.Minute))
		if _, err := mgr.ApproveRequest(ctx, late.RequestID, "approver-1", nil); !errors.Is(err, ErrRequestNotPending) {
			t.Fatalf("late ApproveRequest: err = %v, want ErrRequestNotPending", err)
		}
		st, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: late.SessionKey, RequestID: late.RequestID})
		if err != nil || st.Status != RequestExpired {
			t.Fatalf("AccessStatus after expiry: res=%+v err=%v", st, err)
		}
		if gs := sessionGrants(t, mgr, late.SessionID); len(gs) != 0 {
			t.Fatalf("expired request yielded grants: %+v", gs)
		}
	})
}

// TestTimingApproveRacesRequestExpiry starts several approvers and a decliner
// at the same fake instant as the request expiry timer (or one tick before
// it) and checks that exactly one terminal outcome results.
func TestTimingApproveRacesRequestExpiry(t *testing.T) {
	approvers := timingWorkload(8, 3)
	rounds := timingWorkload(6, 2)
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig())
		defer mgr.Close()
		pair := timingPair(t)
		ctx := context.Background()

		for round := range rounds {
			atExpiry := round%2 == 1
			r := timingRequest(t, mgr, "", "", nil)
			at := time.Now().Add(requestExpiryDuration)
			if !atExpiry {
				at = at.Add(-tick)
			}

			var approved, declined, notPending, other atomic.Int32
			var wg sync.WaitGroup
			wg.Add(approvers + 1)
			for range approvers {
				go func() {
					defer wg.Done()
					time.Sleep(time.Until(at))
					res, err := mgr.ApproveRequest(ctx, r.RequestID, "approver-1", nil)
					switch {
					case err == nil && res.Status == RequestApproved:
						approved.Add(1)
					case errors.Is(err, ErrRequestNotPending):
						notPending.Add(1)
					default:
						other.Add(1)
					}
				}()
			}
			go func() {
				defer wg.Done()
				time.Sleep(time.Until(at))
				switch err := mgr.DeclineRequest(ctx, r.RequestID, "approver-1", nil); {
				case err == nil:
					declined.Add(1)
				case errors.Is(err, ErrRequestNotPending):
					notPending.Add(1)
				default:
					other.Add(1)
				}
			}()
			wg.Wait()
			// Let the expiry timer fire if it has not yet.
			sleepUntil(t, r.ExpiresAt)

			if other.Load() != 0 {
				t.Fatalf("round %d: %d unexpected errors", round, other.Load())
			}
			wins := approved.Load() + declined.Load()
			if atExpiry {
				if wins != 0 {
					t.Fatalf("round %d: %d approvals and %d declines succeeded at expiry", round, approved.Load(), declined.Load())
				}
			} else if wins != 1 {
				t.Fatalf("round %d: %d approvals and %d declines succeeded one tick before expiry", round, approved.Load(), declined.Load())
			}
			if int(wins+notPending.Load()) != approvers+1 {
				t.Fatalf("round %d: outcomes do not add up", round)
			}

			st, _ := pendingState(t, mgr, r.RequestID)
			gs := sessionGrants(t, mgr, r.SessionID)
			_, authErr := mgr.Authorize(ctx, "", r.SessionKey, pair)
			switch {
			case approved.Load() == 1:
				if st != RequestApproved || len(gs) != 1 || authErr != nil {
					t.Fatalf("round %d: approval won but state=%q grants=%d auth=%v", round, st, len(gs), authErr)
				}
			case declined.Load() == 1:
				if st != RequestDeclined || len(gs) != 0 || !errors.Is(authErr, ErrRequestDeclined) {
					t.Fatalf("round %d: decline won but state=%q grants=%d auth=%v", round, st, len(gs), authErr)
				}
			default:
				if st != RequestExpired || len(gs) != 0 || !errors.Is(authErr, ErrRequestExpired) {
					t.Fatalf("round %d: expiry won but state=%q grants=%d auth=%v", round, st, len(gs), authErr)
				}
			}
		}
	})
}

// TestTimingSweeperReclaimsTerminalRequests checks that the sweeper removes
// a terminal request on the first tick at or after terminalAt+terminalGrace
// (!now.Before) and an idle session on the first tick at or after its idle
// limit.
func TestTimingSweeperReclaimsTerminalRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			interval = time.Minute
			grace    = 5 * time.Minute
		)
		cfg := testConfig()
		idle := cfg.Lifetimes.SessionIdle.Std()
		mgr := newTimingManager(t, cfg, WithSweeperInterval(interval), WithTerminalGrace(grace))
		defer mgr.Close()
		ctx := context.Background()
		c := timingCore(t, mgr)

		// Sweeper ticks land on t0+k*interval.
		t0 := time.Now()
		declined := timingRequest(t, mgr, "", "", nil)
		expired := timingRequest(t, mgr, declined.SessionKey, "", nil)
		// onTick is last used at t0, so its idle limit falls on a sweeper
		// tick.
		onTick := timingRequest(t, mgr, "", "", nil)
		if err := mgr.DeclineRequest(ctx, declined.RequestID, "approver-1", nil); err != nil {
			t.Fatalf("DeclineRequest: %v", err)
		}
		// Declined after a non-tick offset: eligible at t0+grace+30s, first
		// tick at or after that is t0+grace+interval.
		sleepUntil(t, t0.Add(30*time.Second))
		lateDeclined := timingRequest(t, mgr, declined.SessionKey, "", nil)
		if err := mgr.DeclineRequest(ctx, lateDeclined.RequestID, "approver-1", nil); err != nil {
			t.Fatalf("DeclineRequest: %v", err)
		}

		checkPresent := func(id string, want bool, when string) {
			t.Helper()
			st, ok := pendingState(t, mgr, id)
			if ok != want {
				t.Fatalf("%s: request present=%v (state %q), want present=%v", when, ok, st, want)
			}
		}

		sleepUntil(t, t0.Add(grace-tick))
		checkPresent(declined.RequestID, true, "declined, grace-1ns")
		sleepUntil(t, t0.Add(grace))
		checkPresent(declined.RequestID, false, "declined, grace")
		if _, err := mgr.ApprovePageView(ctx, declined.RequestID); !errors.Is(err, ErrRequestNotFound) {
			t.Fatalf("ApprovePageView on reclaimed request: err = %v", err)
		}
		checkPresent(lateDeclined.RequestID, true, "late declined, grace")

		sleepUntil(t, t0.Add(grace+interval-tick))
		checkPresent(lateDeclined.RequestID, true, "late declined, tick-1ns")
		sleepUntil(t, t0.Add(grace+interval))
		checkPresent(lateDeclined.RequestID, false, "late declined, tick")

		// Expired by its timer at t0+15m, reclaimed at t0+15m+grace.
		reclaimAt := t0.Add(requestExpiryDuration + grace)
		sleepUntil(t, reclaimAt.Add(-tick))
		if st, ok := pendingState(t, mgr, expired.RequestID); !ok || st != RequestExpired {
			t.Fatalf("expired request before reclaim: state %q present=%v", st, ok)
		}
		sleepUntil(t, reclaimAt)
		checkPresent(expired.RequestID, false, "expired, reclaim")

		sessionIDs := func() map[string]bool {
			c.mu.Lock()
			defer c.mu.Unlock()
			ids := make(map[string]bool, len(c.sessionsByID))
			for id := range c.sessionsByID {
				ids[id] = true
			}
			return ids
		}
		checkSessions := func(when string, onTickWant, offTickWant bool) {
			t.Helper()
			ids := sessionIDs()
			if len(ids) != btoi(onTickWant)+btoi(offTickWant) ||
				ids[onTick.SessionID] != onTickWant || ids[declined.SessionID] != offTickWant {
				t.Fatalf("%s: sessions on-tick=%v off-tick=%v (total %d), want %v and %v",
					when, ids[onTick.SessionID], ids[declined.SessionID], len(ids), onTickWant, offTickWant)
			}
		}

		// onTick was last used at t0: the t0+idle tick is exactly its idle
		// limit (!now.Before(lastUsedAt+idle)).
		sleepUntil(t, t0.Add(idle-tick))
		checkSessions("on-tick idle-1ns", true, true)
		sleepUntil(t, t0.Add(idle))
		checkSessions("on-tick idle", false, true)

		// The other session was last used at t0+30s; the sweeper drops it on
		// the first tick at or after t0+30s+idle.
		dropAt := t0.Add(idle + interval)
		sleepUntil(t, dropAt.Add(-tick))
		checkSessions("off-tick idle tick-1ns", false, true)
		sleepUntil(t, dropAt)
		checkSessions("off-tick idle tick", false, false)
	})
}

func btoi(b bool) int {
	if b {
		return 1
	}
	return 0
}

// TestTimingAccessStatusLongPollDeadline checks that a long-poll on a
// still-pending request returns at exactly start+WaitSeconds, releases its
// poll slot, and that an approval wakes it at the approval instant.
func TestTimingAccessStatusLongPollDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig())
		defer mgr.Close()
		ctx := context.Background()
		c := timingCore(t, mgr)

		type pollResult struct {
			res *AccessStatusResult
			err error
			at  time.Time
		}
		poll := func(r *RequestAccessResult, wait int) <-chan pollResult {
			ch := make(chan pollResult, 1)
			go func() {
				res, err := mgr.AccessStatus(ctx, AccessStatusInput{
					SessionKey: r.SessionKey, RequestID: r.RequestID, WaitSeconds: wait,
				})
				ch <- pollResult{res, err, time.Now()}
			}()
			synctest.Wait()
			return ch
		}
		activePolls := func(sessionID string) int {
			c.mu.Lock()
			defer c.mu.Unlock()
			return c.sessionsByID[sessionID].activePolls
		}

		r := timingRequest(t, mgr, "", "", nil)
		start := time.Now()
		ch := poll(r, 30)
		if n := activePolls(r.SessionID); n != 1 {
			t.Fatalf("activePolls during poll = %d, want 1", n)
		}
		deadline := start.Add(30 * time.Second)
		sleepUntil(t, deadline.Add(-tick))
		select {
		case p := <-ch:
			t.Fatalf("long-poll returned early at %v: %+v", p.at.Sub(start), p.res)
		default:
		}
		sleepUntil(t, deadline)
		select {
		case p := <-ch:
			if p.err != nil || p.res.Status != RequestPending {
				t.Fatalf("long-poll at deadline: res=%+v err=%v, want pending", p.res, p.err)
			}
			if !p.at.Equal(deadline) {
				t.Fatalf("long-poll returned at %v, want %v", p.at, deadline)
			}
		default:
			t.Fatal("long-poll did not return at its deadline")
		}
		if n := activePolls(r.SessionID); n != 0 {
			t.Fatalf("activePolls after poll = %d, want 0", n)
		}

		// An approval wakes the poll at the approval instant.
		start = time.Now()
		ch = poll(r, 60)
		approveAt := start.Add(20 * time.Second)
		sleepUntil(t, approveAt)
		approveRequest(t, mgr, r.RequestID)
		synctest.Wait()
		select {
		case p := <-ch:
			if p.err != nil || p.res.Status != RequestApproved {
				t.Fatalf("long-poll after approval: res=%+v err=%v", p.res, p.err)
			}
			if !p.at.Equal(approveAt) {
				t.Fatalf("long-poll woke at %v, want %v", p.at, approveAt)
			}
		default:
			t.Fatal("long-poll not woken by approval")
		}

		// Close ends an in-flight poll, either through the base context or
		// by expiring the request ("gateway shutdown"); which one the poll
		// observes is unordered. Either way Close itself must have ended the
		// pending request with the shutdown reason.
		r2 := timingRequest(t, mgr, "", "", nil)
		c.mu.Lock()
		pr2 := c.pendingByHash[sha256.Sum256([]byte(r2.RequestID))]
		c.mu.Unlock()
		ch = poll(r2, 600)
		if err := mgr.Close(); err != nil {
			t.Fatalf("Close: %v", err)
		}
		c.mu.Lock()
		st2, reason2 := pr2.state, pr2.reason
		c.mu.Unlock()
		if st2 != RequestExpired || reason2 != "gateway shutdown" {
			t.Fatalf("pending request after Close: state=%q reason=%q, want expired/gateway shutdown", st2, reason2)
		}
		if !isClosed(pr2.done) {
			t.Fatal("pending request done channel not closed by Close")
		}
		synctest.Wait()
		select {
		case p := <-ch:
			if p.err == nil && p.res.Status != RequestExpired {
				t.Fatalf("long-poll after Close: res=%+v, want an error or expired", p.res)
			}
		default:
			t.Fatal("long-poll not ended by Close")
		}
	})
}

// TestTimingAccessStatusWaitClamp checks that WaitSeconds above
// maxWaitSeconds is clamped to exactly maxWaitSeconds, and that
// WaitSeconds <= 0 returns at once without taking a poll slot. The request's
// expiry timer is stopped so only the poll's own timer can wake it.
func TestTimingAccessStatusWaitClamp(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig())
		defer mgr.Close()
		ctx := context.Background()
		c := timingCore(t, mgr)

		r := timingRequest(t, mgr, "", "", nil)
		for _, wait := range []int{0, -5} {
			start := time.Now()
			res, err := mgr.AccessStatus(ctx, AccessStatusInput{
				SessionKey: r.SessionKey, RequestID: r.RequestID, WaitSeconds: wait,
			})
			if err != nil || res.Status != RequestPending {
				t.Fatalf("WaitSeconds=%d: res=%+v err=%v, want pending", wait, res, err)
			}
			if !time.Now().Equal(start) {
				t.Fatalf("WaitSeconds=%d blocked for %v", wait, time.Since(start))
			}
		}

		c.mu.Lock()
		pr := c.pendingByHash[sha256.Sum256([]byte(r.RequestID))]
		pr.expiryTimer.Stop()
		pr.expiryTimer = nil
		c.mu.Unlock()

		sleepUntil(t, time.Now().Add(10*time.Second))
		start := time.Now()
		type pollResult struct {
			res *AccessStatusResult
			err error
			at  time.Time
		}
		ch := make(chan pollResult, 1)
		go func() {
			res, err := mgr.AccessStatus(ctx, AccessStatusInput{
				SessionKey: r.SessionKey, RequestID: r.RequestID, WaitSeconds: 4 * maxWaitSeconds,
			})
			ch <- pollResult{res, err, time.Now()}
		}()
		synctest.Wait()

		deadline := start.Add(maxWaitSeconds * time.Second)
		sleepUntil(t, deadline.Add(-tick))
		select {
		case p := <-ch:
			t.Fatalf("clamped long-poll returned early at %v: %+v", p.at.Sub(start), p.res)
		default:
		}
		sleepUntil(t, deadline)
		select {
		case p := <-ch:
			if !p.at.Equal(deadline) {
				t.Fatalf("clamped long-poll returned at %v, want %v", p.at.Sub(start), deadline.Sub(start))
			}
			// The request's 15m expiry passed while the poll waited; it is
			// applied lazily when the poll wakes.
			if p.err != nil || p.res.Status != RequestExpired {
				t.Fatalf("clamped long-poll: res=%+v err=%v, want expired", p.res, p.err)
			}
		default:
			t.Fatal("clamped long-poll did not return at maxWaitSeconds")
		}
	})
}

func TestTimingApprovalRejectsIdleExpiredSession(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.Lifetimes.SessionIdle = config.Duration(time.Second)
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		ctx := context.Background()

		early := timingRequest(t, mgr, "", "", nil)
		late := timingRequest(t, mgr, "", "", nil)
		time.Sleep(time.Second - tick)
		approveRequest(t, mgr, early.RequestID)
		time.Sleep(tick)

		if _, err := mgr.ApproveRequest(ctx, late.RequestID, "approver-1", nil); !errors.Is(err, ErrInvalidSession) {
			t.Fatalf("approval at idle deadline: %v, want ErrInvalidSession", err)
		}
		if _, ok := mgr.SessionLive(late.SessionID); ok {
			t.Fatal("approval revived an expired session")
		}
		if _, err := mgr.ApprovePageView(ctx, late.RequestID); !errors.Is(err, ErrRequestNotFound) {
			t.Fatalf("approval view after session expiration: %v, want ErrRequestNotFound", err)
		}
	})
}
