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
	attempt := loginAttempt{sequence: h.nextLoginSequence.Add(1), expiresAt: h.now().Add(LoginAuthTimeout)}
	return h.installSession(w, issuer, user, attempt)
}

func TestVerifiedLoginSubjectCapacity(t *testing.T) {
	const limit = maxVerifiedLoginSubjects
	h := NewHandler(&mockLockableService{}, nil, nil, "gw1")
	now := time.Now()
	h.now = func() time.Time { return now }

	for i := range 3 * limit {
		sub := fmt.Sprintf("denied-%d", i)
		err := h.createSession(httptest.NewRecorder(), "issuer", idp.User{Sub: sub})
		if got := len(h.latestLogin); got > limit {
			t.Fatalf("after %d distinct subjects, retained %d verified logins, want at most %d", i+1, got, limit)
		}
		if i < limit && !errors.Is(err, credservice.ErrNotAuthorized) {
			t.Fatalf("login %d = %v, want ErrNotAuthorized", i+1, err)
		}
		if i >= limit && !errors.Is(err, errLoginCapacity) {
			t.Fatalf("login %d = %v, want errLoginCapacity", i+1, err)
		}
	}
}

func TestVerifiedLoginOrderingAtCapacity(t *testing.T) {
	h := NewHandler(nil, nil, nil, "gw1")
	now := time.Now()
	h.now = func() time.Time { return now }
	lifetime := loginStateTTL + LoginAuthTimeout
	attempt := func() loginAttempt {
		return loginAttempt{sequence: h.nextLoginSequence.Add(1), expiresAt: now.Add(lifetime)}
	}
	first := loginSubject{"issuer", "first"}
	if err := h.registerVerifiedLogin(first, attempt()); err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Second)
	for i := 1; i < maxVerifiedLoginSubjects; i++ {
		if err := h.registerVerifiedLogin(loginSubject{"issuer", fmt.Sprint(i)}, attempt()); err != nil {
			t.Fatal(err)
		}
	}
	olderFirst := attempt()
	now = now.Add(time.Second)
	if err := h.registerVerifiedLogin(first, attempt()); err != nil {
		t.Fatalf("refresh existing subject at capacity: %v", err)
	}
	if err := h.registerVerifiedLogin(first, olderFirst); !errors.Is(err, errStaleLogin) {
		t.Fatalf("older callback at capacity = %v, want errStaleLogin", err)
	}

	untracked := loginSubject{"issuer", "untracked"}
	olderUntracked := attempt()
	if err := h.registerVerifiedLogin(untracked, attempt()); !errors.Is(err, errLoginCapacity) {
		t.Fatalf("new subject at capacity = %v, want errLoginCapacity", err)
	}
	now = now.Add(lifetime - time.Second)
	if err := h.registerVerifiedLogin(untracked, olderUntracked); !errors.Is(err, errStaleLogin) {
		t.Fatalf("older callback after capacity frees = %v, want errStaleLogin", err)
	}
	if err := h.registerVerifiedLogin(untracked, attempt()); err != nil {
		t.Fatalf("fresh callback after capacity frees: %v", err)
	}
	if got := len(h.latestLogin); got != 2 || h.latestLogin[first] == nil {
		t.Fatalf("retained %d subjects after expiry, want only refreshed and fresh subjects", got)
	}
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
	}{
		{"still_authorized", []string{"viewers"}, http.StatusSeeOther, 1, false},
		{"access_removed", nil, http.StatusForbidden, 0, false},
		{"callback_starts_late", []string{"viewers"}, http.StatusSeeOther, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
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
			defer svc.Close()
			auth := &overlappingLoginAuth{
				groupSwitchAuth: newGroupSwitchAuth(idp.User{
					Sub: "sub-alice", Username: "alice", Groups: []string{"viewers", "approvers"},
				}),
				olderReady:   make(chan struct{}),
				releaseOlder: make(chan struct{}),
			}
			h := NewHandler(svc, auth, log, "gw1", WithBaseURL(concOrigin))
			c := &concHarness{h: h, auth: auth.base}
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
			if n := c.sessionCount(); n != tc.sessions {
				t.Fatalf("active sessions = %d, want %d", n, tc.sessions)
			}
			if sess := newer.cookie(sessionCookieName); tc.sessions == 1 {
				if resp := c.do(http.MethodGet, "/", sess, nil); resp.Code != http.StatusOK {
					t.Fatalf("newer session no longer works: %d", resp.Code)
				}
			}
		})
	}
}
