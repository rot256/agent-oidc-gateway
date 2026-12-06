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

// TestTimingGrantLifetimeBoundary checks that a hard grant is live up to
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
		hard := false
		r := timingRequest(t, mgr, "", "", &hard)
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
		if _, err := mgr.Authorize(context.Background(), "", r.SessionKey, pair); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("Authorize at expiresAt: err = %v, want ErrAccessDenied", err)
		}
		if _, err := mgr.AuthorizeSession(context.Background(), r.SessionID, pair); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("AuthorizeSession at expiresAt: err = %v, want ErrAccessDenied", err)
		}
	})
}

// TestTimingSessionIdleBoundary checks the idle timeout of a session without
// grants: alive at lastUsedAt+idle-1ns, gone at lastUsedAt+idle
// (pruneSessionLocked keeps it while now.Before(lastUsedAt+idle)); a use
// moves the deadline; a session holding a grant ignores idleness until the
// grant expires.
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
		lateCtx := approveCtxWithTerms(ctx, mgr, late.RequestID)
		time.Sleep(time.Second - tick)
		approveRequest(t, mgr, early.RequestID)
		time.Sleep(tick)

		if _, err := mgr.ApproveRequest(lateCtx, late.RequestID, "approver-1", nil); !errors.Is(err, ErrInvalidSession) {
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
