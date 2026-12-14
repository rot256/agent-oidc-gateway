package credservice

import (
	"context"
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
// sweeper goroutine, grant/request AfterFunc timers and long-poll timers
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

func newTimingManager(t *testing.T, cfg *config.Config, opts ...ManagerOption) *Manager {
	t.Helper()
	all := append([]ManagerOption{WithSweeperInterval(timingNoSweep)}, opts...)
	mgr, err := newTestManager(t, cfg, auditlog.New(io.Discard, 50), append([]ManagerOption{WithGitHubRepoResolver(githubrepo.Resolve)}, all...)...)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	return mgr
}

func timingPair(t *testing.T) grants.Pair {
	t.Helper()
	p, err := grants.ParsePair("github:contents:read", "example/test-repo", nil)
	if err != nil {
		t.Fatalf("ParsePair: %v", err)
	}
	return p
}

func timingRequest(t *testing.T, mgr *Manager, identity Identity, lifetime string, refresh *bool) *RequestAccessResult {
	t.Helper()
	res, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:contents:read", Target: "example/test-repo"}},
		Lifetime: lifetime,
		Refresh:  refresh,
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
	pr, ok := c.pendingByID[requestID]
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

// TestTimingGrantLifetimeBoundary checks that a hard grant is live up to
// and including expiresAt-1ns and dead from expiresAt on
// (isGrantLiveLocked uses now.Before(expiresAt)), and that the expiry timer
// closes the grant's Done channel at exactly expiresAt.
func TestTimingGrantLifetimeBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		access := cfg.Lifetimes.Idle.Std()
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		pair := timingPair(t)

		identity := newTestIdentity(t, mgr)
		t0 := time.Now()
		hard := false
		r := timingRequest(t, mgr, identity, "", &hard)
		approved := approveRequest(t, mgr, r.RequestID)
		expiresAt := t0.Add(access)
		if !approved.ExpiresAt.Equal(expiresAt) {
			t.Fatalf("ExpiresAt = %v, want %v", approved.ExpiresAt, expiresAt)
		}

		sleepUntil(t, expiresAt.Add(-tick))
		res, err := mgr.Authorize(context.Background(), identity, pair)
		if err != nil {
			t.Fatalf("Authorize at expiresAt-1ns: %v", err)
		}
		if !res.ExpiresAt.Equal(expiresAt) {
			t.Fatalf("Authorize changed a hard grant's expiry: %v", res.ExpiresAt)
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
		if _, err := mgr.Authorize(context.Background(), identity, pair); !errors.Is(err, ErrInvalidSession) {
			t.Fatalf("Authorize at expiresAt: err = %v, want inactive authority", err)
		}
		if _, err := mgr.AuthorizeSession(context.Background(), r.SessionID, pair); !errors.Is(err, ErrInvalidSession) {
			t.Fatalf("AuthorizeSession at expiresAt: err = %v, want inactive authority", err)
		}
	})
}

func timingWorkload(full, short int) int {
	if testing.Short() {
		return short
	}
	return full
}

func TestTimingRequestExpiryBoundary(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig())
		defer mgr.Close()
		pair := timingPair(t)
		ctx := t.Context()

		identity, lateIdentity := newTestIdentity(t, mgr), newTestIdentity(t, mgr)
		t0 := time.Now()
		early := timingRequest(t, mgr, identity, "", nil)
		late := timingRequest(t, mgr, lateIdentity, "", nil)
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

		sleepUntil(t, expiresAt)
		if st, _ := pendingState(t, mgr, late.RequestID); st != RequestExpired {
			t.Fatalf("expiry timer did not expire request at expiresAt: state %q", st)
		}
		if st, _ := pendingState(t, mgr, early.RequestID); st != RequestApproved {
			t.Fatalf("approved request changed state at expiresAt: %q", st)
		}
		res, err := mgr.ApproveRequest(requestNonceCtx(ctx, mgr, late.RequestID), late.RequestID, "approver-1", nil)
		if !errors.Is(err, ErrRequestNotPending) || res == nil || res.Status != RequestExpired {
			t.Fatalf("ApproveRequest at expiresAt: res=%+v err=%v, want expired/ErrRequestNotPending", res, err)
		}
		if err := mgr.DeclineRequest(requestNonceCtx(ctx, mgr, late.RequestID), late.RequestID, "approver-1", nil); !errors.Is(err, ErrRequestNotPending) {
			t.Fatalf("DeclineRequest at expiresAt: err = %v, want ErrRequestNotPending", err)
		}
		if _, err := mgr.Authorize(ctx, lateIdentity, pair); !errors.Is(err, ErrInvalidSession) {
			t.Fatalf("Authorize on expired request: err = %v, want ErrInvalidSession", err)
		}
		if _, err := mgr.Authorize(ctx, identity, pair); err != nil {
			t.Fatalf("Authorize on approved request: %v", err)
		}

		sleepUntil(t, expiresAt.Add(time.Minute))
		if _, err := mgr.ApproveRequest(requestNonceCtx(ctx, mgr, late.RequestID), late.RequestID, "approver-1", nil); !errors.Is(err, ErrRequestNotPending) {
			t.Fatalf("late ApproveRequest: err = %v, want ErrRequestNotPending", err)
		}
		st, err := mgr.ApprovePageView(ctx, late.RequestID)
		if err != nil || st.State != RequestExpired {
			t.Fatalf("approval page after expiry: view=%+v err=%v", st, err)
		}
		if gs := sessionGrants(t, mgr, late.SessionID); len(gs) != 0 {
			t.Fatalf("expired request yielded grants: %+v", gs)
		}
	})
}

func TestTimingApproveRacesRequestExpiry(t *testing.T) {
	approvers := timingWorkload(8, 3)
	rounds := timingWorkload(6, 2)
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig())
		defer mgr.Close()
		pair := timingPair(t)
		ctx := t.Context()

		for round := range rounds {
			identity := newTestIdentity(t, mgr)
			atExpiry := round%2 == 1
			r := timingRequest(t, mgr, identity, "", nil)
			approveCtx := approveCtxWithTerms(ctx, mgr, r.RequestID)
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
					res, err := mgr.ApproveRequest(approveCtx, r.RequestID, "approver-1", nil)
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
				switch err := mgr.DeclineRequest(approveCtx, r.RequestID, "approver-1", nil); {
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
			_, authErr := mgr.Authorize(ctx, identity, pair)
			switch {
			case approved.Load() == 1:
				if st != RequestApproved || len(gs) != 1 || authErr != nil {
					t.Fatalf("round %d: approval won but state=%q grants=%d auth=%v", round, st, len(gs), authErr)
				}
			case declined.Load() == 1:
				if st != RequestDeclined || len(gs) != 0 || !errors.Is(authErr, ErrInvalidSession) {
					t.Fatalf("round %d: decline won but state=%q grants=%d auth=%v", round, st, len(gs), authErr)
				}
			default:
				if st != RequestExpired || len(gs) != 0 || !errors.Is(authErr, ErrInvalidSession) {
					t.Fatalf("round %d: expiry won but state=%q grants=%d auth=%v", round, st, len(gs), authErr)
				}
			}
		}
	})
}

func TestTimingSweeperReclaimsTerminalRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const (
			interval = time.Minute
			grace    = 5 * time.Minute
		)
		cfg := testConfig()
		mgr := newTimingManager(t, cfg, WithSweeperInterval(interval), WithTerminalGrace(grace))
		defer mgr.Close()
		ctx := t.Context()
		identity := newTestIdentity(t, mgr)
		identity2 := newTestIdentity(t, mgr)

		// Sweeper ticks land on t0+k*interval.
		t0 := time.Now().Truncate(time.Minute)
		declined := timingRequest(t, mgr, identity, "", nil)
		if err := mgr.DeclineRequest(requestNonceCtx(ctx, mgr, declined.RequestID), declined.RequestID, "approver-1", nil); err != nil {
			t.Fatalf("DeclineRequest: %v", err)
		}
		expired := timingRequest(t, mgr, identity, "", nil)
		// Declined after a non-tick offset: eligible at t0+grace+30s, first
		// tick at or after that is t0+grace+interval.
		sleepUntil(t, t0.Add(30*time.Second))
		lateDeclined := timingRequest(t, mgr, identity2, "", nil)
		if err := mgr.DeclineRequest(requestNonceCtx(ctx, mgr, lateDeclined.RequestID), lateDeclined.RequestID, "approver-1", nil); err != nil {
			t.Fatalf("DeclineRequest: %v", err)
		}

		checkPresent := func(id string, want bool, when string) {
			t.Helper()
			st, ok := pendingState(t, mgr, id)
			if ok != want {
				t.Fatalf("%s: request present=%v (state %q), want present=%v", when, ok, st, want)
			}
		}

		sleepUntil(t, t0.Add(grace))
		checkPresent(declined.RequestID, true, "declined, grace-1ns")
		checkPresent(lateDeclined.RequestID, true, "late declined, grace")

		sleepUntil(t, t0.Add(grace+interval-tick))
		checkPresent(lateDeclined.RequestID, true, "late declined, tick-1ns")
		sleepUntil(t, t0.Add(grace+interval))
		checkPresent(declined.RequestID, false, "declined, first sweep after grace")
		checkPresent(lateDeclined.RequestID, false, "late declined, first sweep after grace")

		// Expired by its timer at expiresAt, reclaimed at expiresAt+grace.
		reclaimAt := expired.ExpiresAt.Add(grace)
		sleepUntil(t, reclaimAt.Add(-tick))
		if st, ok := pendingState(t, mgr, expired.RequestID); !ok || st != RequestExpired {
			t.Fatalf("expired request before reclaim: state %q present=%v", st, ok)
		}
		sleepUntil(t, reclaimAt.Truncate(interval).Add(interval))
		checkPresent(expired.RequestID, false, "expired, first sweep after grace")

	})
}
