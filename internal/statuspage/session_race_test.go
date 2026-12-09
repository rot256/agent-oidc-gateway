package statuspage

import (
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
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
		path := "/approve/" + res.RequestID
		form := c.approvalForms(t, sess, path, 1)[0]
		hooked.onApproved.Store(logoutHook(t, c, sess))
		r := c.do(http.MethodPost, path+"/continue", sess, form)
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

type groupSwitchAuth struct {
	mu   sync.Mutex
	base *concUIAuth
	user idp.User
}

func newGroupSwitchAuth(user idp.User) *groupSwitchAuth {
	return &groupSwitchAuth{base: newConcUIAuth(), user: user}
}

func (a *groupSwitchAuth) setGroups(groups []string) {
	a.mu.Lock()
	a.user.Groups = append([]string(nil), groups...)
	a.mu.Unlock()
}

func (a *groupSwitchAuth) Issuer() string { return a.base.Issuer() }

func (a *groupSwitchAuth) LoginAuthorizeURL(ctx context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	return a.base.LoginAuthorizeURL(ctx, redirectURI, state, nonce, codeChallenge)
}

func (a *groupSwitchAuth) ExchangeAndVerifyUser(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.User, error) {
	if _, err := a.base.ExchangeAndVerifyUser(ctx, code, redirectURI, codeVerifier, expectedNonce); err != nil {
		return idp.User{}, err
	}
	a.mu.Lock()
	u := a.user
	u.Groups = append([]string(nil), a.user.Groups...)
	a.mu.Unlock()
	return u, nil
}

// TestApproveEvictedSessionDuringLookup blocks the approval POST's provider
// lookup while the approver logs in again with the approval group removed
// (evicting the earlier UI session). Releasing the lookup must refuse the
// approval with 401 and install no grant.
func TestApproveEvictedSessionDuringLookup(t *testing.T) {
	cfg := testStatusConfig()
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"idp:viewers"}},
		config.BuiltinPermRevoke:   {Principals: []string{"idp:approvers"}},
		"all-github":               {Principals: []string{"idp:approvers"}},
	}

	var blockNext atomic.Bool
	lookupEntered := make(chan struct{})
	lookupRelease := make(chan struct{})
	resolver := func(ctx context.Context, slug string) (githubpolicy.RepoIdentity, error) {
		if blockNext.CompareAndSwap(true, false) {
			close(lookupEntered)
			select {
			case <-lookupRelease:
			case <-ctx.Done():
				return githubpolicy.RepoIdentity{}, ctx.Err()
			}
		}
		return githubpolicy.RepoIdentity{ID: 42, DefaultBranch: "main"}, nil
	}

	log := auditlog.New(io.Discard, 200)
	svc, err := credservice.NewUnlocked(
		enrolled.Config(t, cfg, time.Now()),
		log,
		credservice.WithGitHubRepoIdentityResolver(resolver),
	)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	t.Cleanup(func() { _ = svc.Close() })

	auth := newGroupSwitchAuth(idp.User{
		Sub:      "sub-alice",
		Username: "alice",
		Groups:   []string{"viewers", "approvers"},
	})
	h := NewHandler(svc, auth, log, "gw1", WithBaseURL(concOrigin))
	c := &concHarness{h: h, auth: auth.base}

	sess1 := c.mustLogin(t)
	res := newPendingRequest(t, svc)
	path := "/approve/" + res.RequestID
	form := c.approvalForms(t, sess1, path, 1)[0]

	blockNext.Store(true)
	respCh := make(chan concResp, 1)
	go func() {
		respCh <- c.do(http.MethodPost, path+"/continue", sess1, form)
	}()

	<-lookupEntered

	// Approver logs in again after losing the approvers group; this evicts sess1.
	auth.setGroups([]string{"viewers"})
	if _, err := c.login(); err != nil {
		close(lookupRelease)
		t.Fatalf("second login: %v", err)
	}

	close(lookupRelease)
	resp := <-respCh

	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("POST approve after session eviction = %d %q, want 401", resp.Code, resp.Body)
	}
	if !strings.Contains(resp.Body, "Sign in again and reopen the page to continue.") {
		t.Fatalf("POST approve body = %q, want normal session-ended message", resp.Body)
	}
	if n := countAudit(log, "grant_approved", res.RequestID); n != 0 {
		t.Fatalf("grant_approved logged %d times, want 0", n)
	}
	if _, err := svc.AuthorizeSession(context.Background(), res.SessionID, res.Pairs[0]); err == nil {
		t.Fatalf("AuthorizeSession succeeded; evicted session must not install a grant")
	}
}
