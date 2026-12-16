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
	onIsLocked      atomic.Pointer[func()]
	onBeforeApprove atomic.Pointer[func()]
	onApproved      atomic.Pointer[func()]
	onBeforeDecline atomic.Pointer[func()]
	onBeforeRevoke  atomic.Pointer[func()]
}

func (s *raceHookService) IsLocked() bool {
	if f := s.onIsLocked.Swap(nil); f != nil {
		(*f)()
	}
	return s.Service.IsLocked()
}

func (s *raceHookService) ApproveRequest(ctx context.Context, id, approver string, groups []string) (*credservice.ApproveRequestResult, error) {
	if f := s.onBeforeApprove.Swap(nil); f != nil {
		(*f)()
	}
	res, err := s.Service.ApproveRequest(ctx, id, approver, groups)
	if f := s.onApproved.Swap(nil); f != nil {
		(*f)()
	}
	return res, err
}

func (s *raceHookService) DeclineRequest(ctx context.Context, id, approver string, groups []string) error {
	if f := s.onBeforeDecline.Swap(nil); f != nil {
		(*f)()
	}
	return s.Service.DeclineRequest(ctx, id, approver, groups)
}

func (s *raceHookService) RevokeGrant(ctx context.Context, sessionID, grantID, actor string, groups []string) error {
	if f := s.onBeforeRevoke.Swap(nil); f != nil {
		(*f)()
	}
	return s.Service.RevokeGrant(ctx, sessionID, grantID, actor, groups)
}

func (s *raceHookService) RevokeIdentity(ctx context.Context, principalID, actor string, groups []string) error {
	if f := s.onBeforeRevoke.Swap(nil); f != nil {
		(*f)()
	}
	return s.Service.RevokeIdentity(ctx, principalID, actor, groups)
}

func (s *raceHookService) RevokeAll(ctx context.Context, actor string, groups []string) (int, error) {
	if f := s.onBeforeRevoke.Swap(nil); f != nil {
		(*f)()
	}
	return s.Service.RevokeAll(ctx, actor, groups)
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
// before its maximum lifetime and then be swept, by another user's login,
// before the page's CSRF token is issued. The page must redirect to the
// login page. Authenticating restarts the idle timeout but not the maximum.
func TestTimingPageRenderRacesSessionSweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		hooked := &raceHookService{Service: newSyncLockable(false, "")}
		c := newConcHarness(hooked, nil)
		c.h.SetSessionLifetime(config.UISessionLifetime{Idle: time.Hour, Max: time.Hour})
		sess := c.mustLogin(t)

		time.Sleep(time.Hour - time.Second)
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

// TestRevokeEvictedSessionRefused verifies that UI-initiated revocations
// (grant, identity, all) and declines refuse with 401 when the operator's UI
// session is evicted after CSRF verification but before the mutation commits.
func TestRevokeEvictedSessionRefused(t *testing.T) {
	newEnv := func(t *testing.T) (*credservice.Manager, *raceHookService, *concHarness, *groupSwitchAuth, *auditlog.Logger) {
		t.Helper()
		cfg := testStatusConfig()
		cfg.Access = map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"idp:viewers"}},
			config.BuiltinPermRevoke:   {Principals: []string{"idp:approvers"}},
			"all-github":               {Principals: []string{"idp:approvers"}},
		}
		log := auditlog.New(io.Discard, 200)
		svc, err := credservice.NewUnlocked(
			enrolled.Config(t, cfg, time.Now()),
			log,
			credservice.WithGitHubRepoIdentityResolver(func(_ context.Context, _ string) (githubpolicy.RepoIdentity, error) {
				return githubpolicy.RepoIdentity{ID: 42, DefaultBranch: "main"}, nil
			}),
		)
		if err != nil {
			t.Fatalf("NewUnlocked: %v", err)
		}
		t.Cleanup(func() { _ = svc.Close() })

		hooked := &raceHookService{Service: svc}
		auth := newGroupSwitchAuth(idp.User{
			Sub:      "sub-alice",
			Username: "alice",
			Groups:   []string{"viewers", "approvers"},
		})
		h := NewHandler(hooked, auth, log, "gw1", WithBaseURL(concOrigin))
		c := &concHarness{h: h, auth: auth.base}
		return svc, hooked, c, auth, log
	}

	approveGrant := func(t *testing.T, svc *credservice.Manager, c *concHarness, sess *http.Cookie) (*credservice.RequestAccessResult, string, string) {
		t.Helper()
		res := newPendingRequest(t, svc)
		path := "/approve/" + res.RequestID
		form := c.approvalForms(t, sess, path, 1)[0]
		if r := c.do(http.MethodPost, path+"/continue", sess, form); r.Code != http.StatusOK {
			t.Fatalf("approve request: %d %q", r.Code, r.Body)
		}
		snap, err := svc.StatusSnapshot(context.Background())
		if err != nil {
			t.Fatalf("StatusSnapshot: %v", err)
		}
		if len(snap.Sessions) != 1 || len(snap.Sessions[0].Grants) != 1 {
			t.Fatalf("unexpected snapshot after approve: %+v", snap.Sessions)
		}
		return res, snap.Sessions[0].PrincipalID, snap.Sessions[0].Grants[0].ID
	}

	evictByRelogin := func(t *testing.T, c *concHarness, auth *groupSwitchAuth) *func() {
		f := func() {
			auth.setGroups([]string{"viewers"})
			if _, err := c.login(); err != nil {
				t.Errorf("evicting relogin: %v", err)
			}
		}
		return &f
	}

	for _, kind := range []string{"grant", "identity", "all"} {
		t.Run("revoke_"+kind, func(t *testing.T) {
			svc, hooked, c, auth, log := newEnv(t)
			sess1 := c.mustLogin(t)
			res, principalID, grantID := approveGrant(t, svc, c, sess1)

			tok, err := c.csrfFrom(sess1, "/")
			if err != nil {
				t.Fatal(err)
			}
			hooked.onBeforeRevoke.Store(evictByRelogin(t, c, auth))

			form := url.Values{"csrf_token": {tok}}
			path := "/revoke/" + kind
			switch kind {
			case "grant":
				form.Set("authority_id", res.SessionID)
				form.Set("grant_id", grantID)
			case "identity":
				form.Set("principal_id", principalID)
			}

			resp := c.do(http.MethodPost, path, sess1, form)
			if resp.Code != http.StatusUnauthorized {
				t.Fatalf("POST %s after session eviction = %d %q, want 401", path, resp.Code, resp.Body)
			}
			if !strings.Contains(resp.Body, "Sign in again and reopen the page to continue.") {
				t.Fatalf("POST %s body = %q, want session-ended message", path, resp.Body)
			}
			if hooked.onBeforeRevoke.Load() != nil {
				t.Fatalf("POST %s: eviction hook did not run", path)
			}
			if _, err := svc.AuthorizeSession(context.Background(), res.SessionID, res.Pairs[0]); err != nil {
				t.Fatalf("AuthorizeSession after refused revoke %s: %v (grant must stay live)", kind, err)
			}
			for _, ev := range []string{"grant_revoked", "session_revoked", "all_revoked"} {
				if n := countAudit(log, ev, ""); n != 0 {
					t.Fatalf("audit %s logged %d times, want 0", ev, n)
				}
			}
		})
	}

	t.Run("decline", func(t *testing.T) {
		svc, hooked, c, auth, _ := newEnv(t)
		sess1 := c.mustLogin(t)
		res := newPendingRequest(t, svc)
		path := "/approve/" + res.RequestID
		forms := c.approvalForms(t, sess1, path, 2)
		declineForm := forms[1]

		hooked.onBeforeDecline.Store(evictByRelogin(t, c, auth))
		resp := c.do(http.MethodPost, path+"/decline", sess1, declineForm)
		if resp.Code != http.StatusUnauthorized {
			t.Fatalf("POST decline after session eviction = %d %q, want 401", resp.Code, resp.Body)
		}
		view, err := svc.ApprovePageView(context.Background(), res.RequestID)
		if err != nil {
			t.Fatalf("ApprovePageView: %v", err)
		}
		if view.State != credservice.RequestPending {
			t.Fatalf("request state = %s, want pending after refused decline", view.State)
		}
	})
}

// TestApproveHoldsSessionLockThroughCommit checks that logout cannot
// acquire the session lock at the last expiry check before grant installation.
func TestApproveHoldsSessionLockThroughCommit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var h *Handler
		var sample atomic.Bool
		var held atomic.Bool
		clock := func() time.Time {
			if sample.Load() {
				locked := !h.sessMu.TryLock()
				if !locked {
					h.sessMu.Unlock()
				}
				held.Store(locked)
			}
			return time.Now()
		}
		log := auditlog.New(io.Discard, 200)
		svc, err := credservice.NewUnlocked(
			enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithClock(clock),
		)
		if err != nil {
			t.Fatal(err)
		}
		defer svc.Close()

		hooked := &raceHookService{Service: svc}
		c := newConcHarness(hooked, log)
		h = c.h
		sess := c.mustLogin(t)
		res, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
			Identity: newUIIdentity(t, svc),
			Pairs:    []credservice.PairInput{{Permission: "token:use", Target: "https://api.openai.com"}},
			Lifetime: "1h",
		})
		if err != nil {
			t.Fatal(err)
		}
		path := "/approve/" + res.RequestID
		form := c.approvalForms(t, sess, path, 1)[0]
		start := func() { sample.Store(true) }
		stop := func() { sample.Store(false) }
		hooked.onBeforeApprove.Store(&start)
		hooked.onApproved.Store(&stop)
		if resp := c.do(http.MethodPost, path+"/continue", sess, form); resp.Code != http.StatusOK {
			t.Fatalf("POST approve = %d %q, want 200", resp.Code, resp.Body)
		}
		if !held.Load() {
			t.Fatal("session lock was free at the final approval clock sample")
		}
		if _, err := svc.AuthorizeSession(t.Context(), res.SessionID, res.Pairs[0]); err != nil {
			t.Fatalf("approved grant is unusable: %v", err)
		}
	})
}
