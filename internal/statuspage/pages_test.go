package statuspage

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
)

func testReviewIdentity() credservice.IdentityView {
	enrolled := time.Date(2026, 12, 6, 9, 12, 0, 0, time.UTC)
	return credservice.IdentityView{
		Name: "workspace-00000042", Client: "test-agent", KeyType: "ML-DSA-65",
		Fingerprint: "sha256:" + strings.Repeat("1234567890abcdef", 4),
		EnrolledAt:  enrolled, CertificateExpires: enrolled.Add(7 * 24 * time.Hour),
		EnrollmentExpires: enrolled.Add(30 * 24 * time.Hour),
	}
}

type reviewRenderService struct {
	mockLockableService
	view       credservice.ApprovePageView
	snapshot   credservice.StatusSnapshot
	denied     bool
	approveErr error
	approved   int
	declined   int
}

func (s *reviewRenderService) ApprovePageView(context.Context, string) (*credservice.ApprovePageView, error) {
	return &s.view, nil
}

func (s *reviewRenderService) StatusSnapshot(context.Context) (*credservice.StatusSnapshot, error) {
	return &s.snapshot, nil
}

func (s *reviewRenderService) CanApprovePair(string, []string, grants.Pair) bool {
	return !s.denied
}

func (s *reviewRenderService) ApproveRequest(context.Context, string, string, []string) (*credservice.ApproveRequestResult, error) {
	s.approved++
	if s.approveErr != nil {
		return nil, s.approveErr
	}
	s.view.State = credservice.RequestApproved
	return &credservice.ApproveRequestResult{Status: s.view.State}, nil
}

func (s *reviewRenderService) DeclineRequest(context.Context, string, string, []string) error {
	s.declined++
	s.view.State = credservice.RequestDeclined
	return nil
}

func renderTestUI(t *testing.T, svc credservice.Service, log *auditlog.Logger) func(string, string, url.Values) *httptest.ResponseRecorder {
	t.Helper()
	h := NewHandler(svc, &stubUIAuth{}, log, "test gateway", WithBaseURL("https://ui.example"))
	w := httptest.NewRecorder()
	if err := h.createSession(w, "https://idp.example", idp.User{Sub: "approver-1"}); err != nil {
		t.Fatal(err)
	}
	session := w.Result().Cookies()[0]
	return func(method, path string, fields url.Values) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, "https://ui.example"+path, strings.NewReader(fields.Encode()))
		r.AddCookie(session)
		r.Header.Set("Origin", "https://ui.example")
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
}

func expectPage(t *testing.T, w *httptest.ResponseRecorder, status int, want, absent []string) {
	t.Helper()
	if w.Code != status || w.Header().Get("Content-Type") != "text/html; charset=utf-8" {
		t.Fatalf("status %d and content type %q, want %d and HTML\n%s", w.Code, w.Header().Get("Content-Type"), status, w.Body)
	}
	for _, text := range want {
		if !strings.Contains(w.Body.String(), text) {
			t.Errorf("page is missing %q\n%s", text, w.Body)
		}
	}
	for _, text := range absent {
		if strings.Contains(w.Body.String(), text) {
			t.Errorf("page unexpectedly contains %q\n%s", text, w.Body)
		}
	}
}

func TestReviewRendersIdentityTermsAndDecisionStates(t *testing.T) {
	const path = "/approve/deadbeef"
	const reason = "<img src=x onerror=alert(1)>"
	branch := "agent/workspace-00000042/" + strings.Repeat("long-branch-", 14)
	repo := grants.Pair{Permission: "github:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "example", Repo: "changes", Branch: branch}}
	danger := grants.Pair{Permission: "hcloud:dangerous", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod"}}
	scope := grants.Pair{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod", HasLabel: true, LabelKey: "env", LabelValue: "staging"}}
	identity := testReviewIdentity()
	view := credservice.ApprovePageView{
		RequestID: "deadbeef", State: credservice.RequestPending, ExpiresIn: time.Minute,
		Identity: identity, Terms: "abcd", Reason: reason, ActiveGrants: 2,
		Pairs: []grants.Pair{repo, danger},
		PairViews: []credservice.ApprovePairView{
			{Pair: repo, RepoFullName: "Example/Changes", RepoID: 1729, AccessDuration: 12 * time.Hour, Refresh: true, Extension: true},
			{Pair: danger, Lifetime: "never", Scope: []grants.Pair{scope}},
		},
	}
	svc := &reviewRenderService{view: view}
	request := renderTestUI(t, svc, nil)
	page := request(http.MethodGet, path, nil)
	expectPage(t, page, http.StatusOK, []string{
		"<h1>Approve access</h1>", "Request expires in 1 min", "Signed in as <bdi>approver-1", "test gateway",
		identity.Name, "Agent-chosen prefix", identity.Client, identity.KeyType, identity.Fingerprint,
		"2026-12-06 09:12 UTC", "2026-12-13 09:12 UTC", "2027-01-05 09:12 UTC", "Active grants <strong>2",
		"Reason (agent-supplied)", "&lt;img src=x onerror=alert(1)&gt;",
		"Requested permissions (2)", "GitHub write", "Example/Changes@" + branch, "Verified repo ID 1729",
		"12h idle", "Extends on use.", "Extends existing grant", "Hetzner Cloud dangerous actions", "prod[env=staging]",
		"No expiry", "Ends on revocation, restart, or loss of enrollment access.", "Dangerous",
		"Approve 2 permissions", "Decline", "approval_terms",
	}, []string{reason, "hcloud:dangerous", "github:write", "disabled", "class=\"status\"", "/approve/deadbeef…"})

	t.Run("repository recheck failure allows only decline", func(t *testing.T) {
		svc.approveErr = credservice.ErrRepositoryIdentity
		conflict := request(http.MethodPost, path+"/continue", url.Values{
			"csrf_token": {extractCSRF(t, page.Body.String())}, "approval_terms": {view.Terms},
		})
		expectPage(t, conflict, http.StatusConflict, []string{
			"Repository identity unverified", "Approval is blocked", "Decline",
		}, []string{"Verified repo ID", "Not authorized", "approval_terms", path + "/continue"})
		result := request(http.MethodPost, path+"/decline", url.Values{"csrf_token": {extractCSRF(t, conflict.Body.String())}})
		expectPage(t, result, http.StatusOK, []string{"<h1>Request declined</h1>", "No grants were created"}, []string{"approval_terms", path + "/decline"})
		if svc.approved != 1 || svc.declined != 1 {
			t.Fatalf("decision calls = %d approve and %d decline", svc.approved, svc.declined)
		}
	})

	t.Run("unverified evidence refuses a forged approval", func(t *testing.T) {
		svc.view = view
		svc.view.PairViews = append([]credservice.ApprovePairView(nil), view.PairViews...)
		svc.view.PairViews[0].RepoID = 0
		page := request(http.MethodGet, path, nil)
		expectPage(t, page, http.StatusOK, []string{"Repository identity unverified", path + "/decline"}, []string{path + "/continue", "Not authorized"})
		forged := request(http.MethodPost, path+"/continue", url.Values{
			"csrf_token": {extractCSRF(t, page.Body.String())}, "approval_terms": {view.Terms},
		})
		expectPage(t, forged, http.StatusConflict, []string{"Approval is blocked"}, []string{"approval_terms"})
		if svc.approved != 1 {
			t.Fatal("commit handler was called for an unverified repository")
		}
	})

	t.Run("policy denial never offers either decision", func(t *testing.T) {
		svc.view, svc.denied = view, true
		page := request(http.MethodGet, path, nil)
		expectPage(t, page, http.StatusOK, []string{"Not authorized", "All permissions in a request must be decided together."},
			[]string{"Repository identity unverified", "Verified repo ID", "Reason (agent-supplied)", path + "/continue", path + "/decline"})
		for _, action := range []string{"continue", "decline"} {
			page = request(http.MethodPost, path+"/"+action, url.Values{"csrf_token": {extractCSRF(t, page.Body.String())}})
			expectPage(t, page, http.StatusForbidden, []string{"Not authorized"}, []string{"approval_terms", path + "/decline"})
		}
		if svc.approved != 1 || svc.declined != 1 {
			t.Fatal("commit handler was called for a denied request")
		}
		svc.denied = false
	})

	for _, tc := range []struct {
		state credservice.RequestState
		copy  string
	}{
		{credservice.RequestApproved, "View active agents"},
		{credservice.RequestDeclined, "No grants were created"},
		{credservice.RequestExpired, "Ask the agent to submit a new request"},
		{credservice.RequestCanceled, "The agent canceled the request"},
	} {
		t.Run(string(tc.state), func(t *testing.T) {
			svc.view = view
			svc.view.State = tc.state
			page := request(http.MethodGet, path, nil)
			expectPage(t, page, http.StatusOK, []string{stateSpan(tc.state), tc.copy, identity.Name},
				[]string{"Request expires in", "approval_terms", path + "/continue", path + "/decline"})
		})
	}
}

func TestAgentListAndLogRenderOnlyRelevantState(t *testing.T) {
	identity := testReviewIdentity()
	stamp := identity.EnrolledAt
	pair := grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS}}
	pair.Target.AWS.Template = "deploy"
	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
		Reload:   credservice.ReloadStatus{At: stamp},
		Sessions: []credservice.SessionView{{ID: "pending-only", Identity: credservice.IdentityView{Name: "pending-only"}}},
	}}
	log := auditlog.New(io.Discard, 10)
	request := renderTestUI(t, svc, log)
	expectPage(t, request(http.MethodGet, "/", nil), http.StatusOK,
		[]string{"<h1>Active Agents</h1>", "No agents currently hold active grants."},
		[]string{"Config reload", "/revoke/all", "pending-only"})
	expectPage(t, request(http.MethodGet, "/log", nil), http.StatusOK,
		[]string{"<h1>Audit Log</h1>", "No events recorded yet."}, []string{"class=\"card log\""})

	svc.snapshot.Reload.Error = "<configuration error>"
	svc.snapshot.Sessions = append(svc.snapshot.Sessions, credservice.SessionView{
		Identity: identity, ID: "current-authority", ShortID: "short-hash", AuthorityExpires: stamp.Add(24 * time.Hour),
		Grants: []credservice.GrantView{
			{ID: "manual", ApprovedBy: "alice", Pairs: []grants.Pair{pair, pair}, ApprovedAt: stamp,
				LastUsedAt: stamp.Add(time.Hour), ExpiresAt: stamp.Add(2 * time.Hour), AccessDuration: time.Hour,
				Refreshable: true, SourceIP: "203.0.113.1"},
			{ID: "automatic", AutoApproved: true, ApprovedBy: "policy:none", Pairs: []grants.Pair{pair}, ApprovedAt: stamp, Lifetime: "never"},
		},
	})
	page := request(http.MethodGet, "/", nil)
	expectPage(t, page, http.StatusOK, []string{
		"Config reload failed (2026-12-06 09:12 UTC)", "&lt;configuration error&gt;", "Running previous configuration.",
		identity.Name, identity.Fingerprint, identity.Client, "Current access ends by 2026-12-07 09:12 UTC",
		"Approved by <bdi>alice</bdi>", "Auto-approved", "Last used 2026-12-06 10:12 UTC", "Unused", "AWS role",
		"Agent-reported IP <code>203.0.113.1</code> (unverified)", "1h idle", "Expires 2026-12-06 11:12 UTC",
	}, []string{"short-hash", "pending-only", "<configuration error>", "Grant 1", "policy:none", "T09:12:"})
	if strings.Count(page.Body.String(), "Expires 2026-12-06 11:12 UTC") != 1 ||
		!strings.Contains(page.Body.String(), "leaves enrollment certificates valid") ||
		!strings.Contains(page.Body.String(), `action="/revoke/identity"`) {
		t.Fatalf("grant expiry or revocation controls are wrong\n%s", page.Body)
	}
	log.Info("config_reloaded")
	log.Info("session_revoked")
	log.Warn("config_reload_failed", "reason", "could not read configuration")
	expectPage(t, request(http.MethodGet, "/log", nil), http.StatusOK,
		[]string{"Config reloaded", `<strong class="">Agent access revoked</strong>`, `class="warning-text">Config reload failed`}, nil)
}

func TestUnlockAndFormErrorsAreHumanReadable(t *testing.T) {
	svc := &reviewRenderService{mockLockableService: mockLockableService{
		locked: true, plan: &config.UnlockPlan{AcceptsAgeKey: true, Threshold: 1, Groups: []config.KeyGroupStatus{{Index: 1}}},
	}}
	request := renderTestUI(t, svc, nil)
	unlock := request(http.MethodGet, "/unlock", nil)
	expectPage(t, unlock, http.StatusOK, []string{"Locked", "<h1>Unlock</h1>", `<label for="age_key">Age secret key</label>`, "/logout"},
		[]string{"Key groups", "Group 1", "SOPS", "Passphrase"})
	expired := request(http.MethodPost, "/unlock", url.Values{"csrf_token": {"expired"}})
	expectPage(t, expired, http.StatusForbidden, []string{messageFormExpired, "Signed in as <bdi>approver-1", "/logout"},
		[]string{"invalid csrf token", "invalid origin"})
	if strings.Contains(statusCSS, "ellipsis") || !strings.Contains(statusCSS, "grid-template-columns: 1fr 1fr") {
		t.Fatal("approval layout must wrap text and give both decisions equal space")
	}
}

func TestReviewCommitErrorKeepsReviewVisible(t *testing.T) {
	pair := grants.Pair{Permission: "sign:commit"}
	svc := &reviewRenderService{approveErr: errors.New("internal diagnostic"), view: credservice.ApprovePageView{
		RequestID: "deadbeef", Terms: "f00d", Identity: testReviewIdentity(), State: credservice.RequestPending,
		Pairs: []grants.Pair{pair}, PairViews: []credservice.ApprovePairView{{Pair: pair, AccessDuration: time.Hour}},
	}}
	request := renderTestUI(t, svc, nil)
	path := "/approve/deadbeef"
	page := request(http.MethodGet, path, nil)
	form := url.Values{"csrf_token": {extractCSRF(t, page.Body.String())}, "approval_terms": {svc.view.Terms}}
	expectPage(t, request(http.MethodPost, path+"/continue", form), http.StatusServiceUnavailable,
		[]string{"The gateway could not save your decision.", "Sign commits", "Approve 1 permission"}, []string{"internal diagnostic"})
}
