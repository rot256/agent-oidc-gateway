package statuspage

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

// raceHookService wraps a Service and runs a one-shot hook inside IsLocked
// (which ServeHTTP calls right after authenticating the request) or inside
// ApproveRequest (after the approval, before the handler renders the page).
// The hooks let a test place a logout or session sweep deterministically
// between authentication and the CSRF token issued for the rendered page.
type raceHookService struct {
	credservice.Service
	onIsLocked atomic.Pointer[func()]
	onApproved atomic.Pointer[func()]
}

func (s *raceHookService) IsLocked() bool {
	if f := s.onIsLocked.Swap(nil); f != nil {
		(*f)()
	}
	return s.Service.IsLocked()
}

func (s *raceHookService) ApproveRequest(ctx context.Context, id, approver string, groups []string) (*credservice.ApproveRequestResult, error) {
	res, err := s.Service.ApproveRequest(ctx, id, approver, groups)
	if f := s.onApproved.Swap(nil); f != nil {
		(*f)()
	}
	return res, err
}

// logoutHook returns a hook that logs sess out through POST /logout.
func logoutHook(t *testing.T, c *concHarness, sess *http.Cookie) *func() {
	t.Helper()
	tok, err := c.csrfFrom(sess, "/")
	if err != nil {
		t.Fatal(err)
	}
	f := func() {
		if r := c.do(http.MethodPost, "/logout", sess, url.Values{"csrf_token": {tok}}); r.Code != http.StatusSeeOther {
			t.Errorf("POST /logout = %d %q, want 303", r.Code, r.Body)
		}
	}
	return &f
}

func wantLoginRedirect(t *testing.T, what string, r concResp, location string) {
	t.Helper()
	if r.Code != http.StatusSeeOther || r.Header.Get("Location") != location {
		t.Fatalf("%s = %d Location %q (%q), want 303 to %q", what, r.Code, r.Header.Get("Location"), r.Body, location)
	}
}

// TestConcurrencyPageRenderRacesLogout logs a session out after a page
// request has authenticated it but before the page's CSRF token is issued.
// The request must be treated like any other request without a live session
// (a redirect to the login page for GETs, 401 for POSTs), not fail with 500.
func TestConcurrencyPageRenderRacesLogout(t *testing.T) {
	t.Run("pages", func(t *testing.T) {
		svc, log := newConcService(t)
		hooked := &raceHookService{Service: svc}
		c := newConcHarness(hooked, log)
		res := newPendingRequest(t, svc)

		for _, tc := range []struct{ path, location string }{
			{"/", "/login"},
			{"/log", "/login?next=%2Flog"},
			{"/approve/" + res.RequestID, "/login?next=" + url.QueryEscape("/approve/"+res.RequestID)},
		} {
			sess := c.mustLogin(t)
			hooked.onIsLocked.Store(logoutHook(t, c, sess))
			wantLoginRedirect(t, "GET "+tc.path, c.do(http.MethodGet, tc.path, sess, nil), tc.location)
			if hooked.onIsLocked.Load() != nil {
				t.Fatalf("GET %s: logout hook did not run", tc.path)
			}
		}
	})

	t.Run("unlock", func(t *testing.T) {
		hooked := &raceHookService{Service: newSyncLockable(true, "unlock-passphrase")}
		c := newConcHarness(hooked, nil)
		sess := c.mustLogin(t)
		// The unlock page is the only page while locked, so its token comes
		// from /unlock rather than "/".
		tok, err := c.csrfFrom(sess, "/unlock")
		if err != nil {
			t.Fatal(err)
		}
		f := func() {
			if r := c.do(http.MethodPost, "/logout", sess, url.Values{"csrf_token": {tok}}); r.Code != http.StatusSeeOther {
				t.Errorf("POST /logout = %d %q, want 303", r.Code, r.Body)
			}
		}
		hooked.onIsLocked.Store(&f)
		wantLoginRedirect(t, "GET /unlock", c.do(http.MethodGet, "/unlock", sess, nil), "/login?next=%2Funlock")
	})

	t.Run("approve", func(t *testing.T) {
		svc, log := newConcService(t)
		hooked := &raceHookService{Service: svc}
		c := newConcHarness(hooked, log)
		res := newPendingRequest(t, svc)
		sess := c.mustLogin(t)
		tok, err := c.csrfFrom(sess, "/approve/"+res.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		hooked.onApproved.Store(logoutHook(t, c, sess))
		r := c.do(http.MethodPost, "/approve/"+res.RequestID+"/continue", sess, url.Values{"csrf_token": {tok}})
		if r.Code != http.StatusUnauthorized {
			t.Fatalf("POST approve with session logged out mid-request = %d %q, want 401", r.Code, r.Body)
		}
		// The approval itself went through exactly once.
		if n := countAudit(log, "grant_approved", res.RequestID); n != 1 {
			t.Fatalf("grant_approved logged %d times, want 1", n)
		}
		if _, err := svc.AuthorizeSession(context.Background(), res.SessionID, res.Pairs[0]); err != nil {
			t.Fatalf("AuthorizeSession after approval: %v", err)
		}
	})
}

// TestTimingPageRenderRacesSessionSweep has a session authenticate just
// before its expiry and then be swept, by another user's login, before the
// page's CSRF token is issued. The page must redirect to the login page.
func TestTimingPageRenderRacesSessionSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hooked := &raceHookService{Service: newSyncLockable(false, "")}
		c := newConcHarness(hooked, nil)
		sess := c.mustLogin(t)

		time.Sleep(sessionLifetime - time.Second)
		f := func() {
			time.Sleep(time.Second)
			if _, err := c.login(); err != nil {
				t.Error(err)
			}
		}
		hooked.onIsLocked.Store(&f)
		r := c.do(http.MethodGet, "/", sess, nil)
		wantLoginRedirect(t, "GET / with session swept mid-request", r, "/login")
		if strings.Contains(r.Body, "internal error") {
			t.Fatalf("GET / body %q", r.Body)
		}
		if got := c.sessionCount(); got != 1 {
			t.Fatalf("session table has %d entries, want only the new login", got)
		}
	})
}
