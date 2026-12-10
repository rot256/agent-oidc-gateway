package statuspage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// createSession installs a verified session for tests that do not exercise OIDC.
func (h *Handler) createSession(w http.ResponseWriter, issuer string, user idp.User) error {
	return h.installSession(w, issuer, user, newTestLoginAttempt(h))
}

func newTestLoginAttempt(h *Handler) loginAttempt {
	return loginAttempt{sequence: h.nextLoginSequence.Add(1), expiresAt: h.now().Add(LoginAuthTimeout)}
}

const distinctLoginBurst = 1024

func TestDistinctVerifiedSubjectsDoNotBlockLogin(t *testing.T) {
	for _, count := range []int{maxRecentLoginSubjects, distinctLoginBurst} {
		t.Run(fmt.Sprint(count), func(t *testing.T) {
			h := NewHandler(&mockLockableService{}, nil, nil, "gw1")
			now := time.Now()
			h.now = func() time.Time { return now }

			// Start the authorized login immediately after a burst of denied
			// callbacks, without waiting for any ordering records to expire.
			for i := range count {
				sub := fmt.Sprintf("denied-%d", i)
				if err := h.createSession(httptest.NewRecorder(), "issuer", idp.User{Sub: sub}); !errors.Is(err, credservice.ErrNotAuthorized) {
					t.Fatalf("denied login %d = %v, want ErrNotAuthorized", i+1, err)
				}
			}
			w := httptest.NewRecorder()
			if err := h.createSession(w, "issuer", idp.User{Sub: "approver-1"}); err != nil {
				t.Fatalf("authorized login after the burst: %v", err)
			}
			if len(w.Result().Cookies()) != 1 {
				t.Fatal("authorized login did not receive a session cookie")
			}
		})
	}
}

func TestLoginOrderingOverflowRejectsOlderCallbacks(t *testing.T) {
	h := NewHandler(&mockLockableService{}, nil, nil, "gw1")
	now := time.Now()
	h.now = func() time.Time { return now }
	olderSame := newTestLoginAttempt(h)
	olderUnrelated := newTestLoginAttempt(h)
	for i := range distinctLoginBurst {
		err := h.createSession(httptest.NewRecorder(), "issuer", idp.User{Sub: fmt.Sprintf("denied-%d", i)})
		if !errors.Is(err, credservice.ErrNotAuthorized) {
			t.Fatalf("denied login %d = %v, want ErrNotAuthorized", i+1, err)
		}
	}
	for _, tc := range []struct {
		name    string
		subject string
		attempt loginAttempt
	}{
		{"same_subject", "denied-0", olderSame},
		{"unrelated_subject", "unrelated", olderUnrelated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			err := h.installSession(w, "issuer", idp.User{Sub: tc.subject, Username: "approver-1"}, tc.attempt)
			if !errors.Is(err, errStaleLogin) || len(w.Result().Cookies()) != 0 {
				t.Fatalf("older callback = %v, session cookie = %t, want errStaleLogin and no cookie", err, len(w.Result().Cookies()) != 0)
			}
		})
	}
}

func TestLogoutDoesNotAllowOlderLoginToRestoreSession(t *testing.T) {
	h := NewHandler(&mockLockableService{}, nil, nil, "gw1")
	now := time.Now()
	h.now = func() time.Time { return now }
	user := idp.User{Sub: "sub-1", Username: "approver-1"}
	older := newTestLoginAttempt(h)
	w := httptest.NewRecorder()
	if err := h.createSession(w, "issuer", user); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, concOrigin+"/logout", nil)
	r.AddCookie(w.Result().Cookies()[0])
	h.clearSession(httptest.NewRecorder(), r)
	w = httptest.NewRecorder()
	if err := h.installSession(w, "issuer", user, older); !errors.Is(err, errStaleLogin) || len(w.Result().Cookies()) != 0 {
		t.Fatalf("older callback = %v, session cookie = %t, want errStaleLogin and no cookie", err, len(w.Result().Cookies()) != 0)
	}
}

func TestLoginOrderingKeepsNewerCompletionsAtCapacity(t *testing.T) {
	h := NewHandler(&mockLockableService{}, nil, nil, "gw1")
	now := time.Now()
	h.now = func() time.Time { return now }
	for i := range maxRecentLoginSubjects - 1 {
		err := h.createSession(httptest.NewRecorder(), "issuer", idp.User{Sub: fmt.Sprint(i)})
		if !errors.Is(err, credservice.ErrNotAuthorized) {
			t.Fatal(err)
		}
	}
	overflow := newTestLoginAttempt(h)
	olderSame := newTestLoginAttempt(h)
	olderUnrelated := newTestLoginAttempt(h)
	if err := h.createSession(httptest.NewRecorder(), "issuer", idp.User{Sub: "denied"}); !errors.Is(err, credservice.ErrNotAuthorized) {
		t.Fatal(err)
	}
	if got := len(h.recentLogins); got != maxRecentLoginSubjects {
		t.Fatalf("recent completions = %d, want %d", got, maxRecentLoginSubjects)
	}
	if err := h.installSession(httptest.NewRecorder(), "issuer", idp.User{Sub: "overflow"}, overflow); !errors.Is(err, credservice.ErrNotAuthorized) {
		t.Fatalf("overflow callback = %v, want ErrNotAuthorized", err)
	}
	if got := len(h.recentLogins); got != 1 {
		t.Fatalf("recent completions after overflow = %d, want 1", got)
	}
	if err := h.installSession(httptest.NewRecorder(), "issuer", idp.User{Sub: "denied", Username: "approver-1"}, olderSame); !errors.Is(err, errStaleLogin) {
		t.Fatalf("callback newer than the floor but older than the subject's completion = %v, want errStaleLogin", err)
	}
	if err := h.installSession(httptest.NewRecorder(), "issuer", idp.User{Sub: "unrelated", Username: "approver-1"}, olderUnrelated); err != nil {
		t.Fatalf("unrelated callback newer than the floor = %v", err)
	}

	now = now.Add(loginStateTTL + LoginAuthTimeout)
	if err := h.createSession(httptest.NewRecorder(), "issuer", idp.User{Sub: "fresh", Username: "approver-1"}); err != nil {
		t.Fatalf("fresh login after expiry = %v", err)
	}
	if got := len(h.recentLogins); got != 1 {
		t.Fatalf("recent completions after expiry = %d, want 1", got)
	}
}

func TestReducedGroupsRetireOldSessionAfterLoginBurst(t *testing.T) {
	for _, tc := range []struct {
		name      string
		groups    []string
		newStatus int
	}{
		{"still_authorized", []string{"viewers"}, http.StatusSeeOther},
		{"access_removed", nil, http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, log := newGroupLoginService(t)
			auth := newGroupSwitchAuth(idp.User{
				Sub: "sub-alice", Username: "alice", Groups: []string{"viewers", "approvers"},
			})
			h := NewHandler(svc, auth, log, "gw1", WithBaseURL(concOrigin))
			now := time.Now()
			h.now = func() time.Time { return now }
			c := &concHarness{h: h, auth: auth.base}
			old := c.mustLogin(t)
			r := httptest.NewRequest(http.MethodGet, concOrigin, nil)
			r.AddCookie(old)
			oldSession, ok := h.authenticatedSession(r)
			if !ok {
				t.Fatal("initial login did not establish a session")
			}

			// Keep Alice's cookie live but age her beyond the ordering
			// window before filling the table with other subjects.
			now = now.Add(loginStateTTL + LoginAuthTimeout + time.Second)
			for i := range distinctLoginBurst {
				err := h.createSession(httptest.NewRecorder(), auth.Issuer(), idp.User{Sub: fmt.Sprint(i)})
				if !errors.Is(err, credservice.ErrNotAuthorized) {
					t.Fatalf("denied login %d = %v, want ErrNotAuthorized", i+1, err)
				}
			}
			if _, ok := h.authenticatedSession(r); !ok {
				t.Fatal("old session expired before Alice signed in again")
			}

			auth.setGroups(tc.groups)
			state, tx, err := c.startLogin()
			if err != nil {
				t.Fatal(err)
			}
			newer := c.finishLogin(state, tx)
			if groups, unlock, ok := h.lockLiveSessionGroups(oldSession); ok {
				unlock()
				t.Errorf("in-flight request can still use the old groups %v", groups)
			}
			if _, ok := h.authenticatedSession(r); ok {
				t.Error("old cookie remained valid after re-login")
			}
			if newer.Code != tc.newStatus {
				t.Fatalf("re-login = %d, want %d", newer.Code, tc.newStatus)
			}
		})
	}
}

func newGroupLoginService(t *testing.T) (*credservice.Manager, *auditlog.Logger) {
	t.Helper()
	cfg := testStatusConfig()
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"idp:viewers"}},
		config.BuiltinPermRevoke:   {Principals: []string{"idp:approvers"}},
	}
	log := auditlog.New(io.Discard, 100)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = svc.Close() })
	return svc, log
}

type overlappingLoginAuth struct {
	*groupSwitchAuth
	olderCode    string
	olderReady   chan struct{}
	releaseOlder chan struct{}
}

func (a *overlappingLoginAuth) ExchangeAndVerifyUser(ctx context.Context, code, redirectURI, verifier, nonce string) (idp.User, error) {
	user, err := a.groupSwitchAuth.ExchangeAndVerifyUser(ctx, code, redirectURI, verifier, nonce)
	if err != nil || code != a.olderCode {
		return user, err
	}
	close(a.olderReady)
	select {
	case <-a.releaseOlder:
		return user, nil
	case <-ctx.Done():
		return idp.User{}, ctx.Err()
	}
}

func TestOverlappingLoginDoesNotRestoreOlderGroups(t *testing.T) {
	for _, tc := range []struct {
		name          string
		newGroups     []string
		newStatus     int
		sessions      int
		delayCallback bool
		preSignIn     bool
	}{
		{"still_authorized", []string{"viewers"}, http.StatusSeeOther, 1, false, false},
		{"access_removed", nil, http.StatusForbidden, 0, false, false},
		{"access_removed_with_session", nil, http.StatusForbidden, 0, false, true},
		{"callback_starts_late", []string{"viewers"}, http.StatusSeeOther, 1, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc, log := newGroupLoginService(t)
			auth := &overlappingLoginAuth{
				groupSwitchAuth: newGroupSwitchAuth(idp.User{
					Sub: "sub-alice", Username: "alice", Groups: []string{"viewers", "approvers"},
				}),
				olderReady:   make(chan struct{}),
				releaseOlder: make(chan struct{}),
			}
			h := NewHandler(svc, auth, log, "gw1", WithBaseURL(concOrigin))
			c := &concHarness{h: h, auth: auth.base}
			var existing *http.Cookie
			if tc.preSignIn {
				existing = c.mustLogin(t)
			}
			olderState, olderTx, err := c.startLogin()
			if err != nil {
				t.Fatal(err)
			}
			auth.olderCode = olderState
			olderDone := make(chan concResp, 1)
			if !tc.delayCallback {
				go func() { olderDone <- c.finishLogin(olderState, olderTx) }()
				select {
				case <-auth.olderReady:
				case reply := <-olderDone:
					t.Fatalf("older login completed before returning its claims: %d", reply.Code)
				}
			}
			auth.setGroups(tc.newGroups)
			newerState, newerTx, err := c.startLogin()
			if err != nil {
				close(auth.releaseOlder)
				t.Fatal(err)
			}
			newer := c.finishLogin(newerState, newerTx)
			close(auth.releaseOlder)
			if tc.delayCallback {
				// Simulate older claims carried by the earlier authorization.
				auth.setGroups([]string{"viewers", "approvers"})
				olderDone <- c.finishLogin(olderState, olderTx)
			}
			older := <-olderDone
			if newer.Code != tc.newStatus {
				t.Fatalf("newer login = %d, want %d", newer.Code, tc.newStatus)
			}
			if cookie := older.cookie(sessionCookieName); cookie != nil || older.Code == http.StatusSeeOther {
				t.Fatalf("older callback restored a session: HTTP %d, session cookie = %t", older.Code, cookie != nil)
			}
			if active := c.sessionCount(); active != tc.sessions {
				t.Fatalf("active sessions = %d, want %d", active, tc.sessions)
			}
			if existing != nil {
				r := httptest.NewRequest(http.MethodGet, concOrigin, nil)
				r.AddCookie(existing)
				if _, ok := h.authenticatedSession(r); ok {
					t.Fatal("denied re-login did not retire the existing session")
				}
			}
			if sess := newer.cookie(sessionCookieName); tc.sessions == 1 {
				if resp := c.do(http.MethodGet, "/", sess, nil); resp.Code != http.StatusOK {
					t.Fatalf("newer session no longer works: %d", resp.Code)
				}
			}
		})
	}
}
