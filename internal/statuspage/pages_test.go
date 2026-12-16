package statuspage

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/statusform"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func testReviewIdentity() credservice.IdentityView {
	enrolled := time.Date(2026, 12, 6, 9, 12, 0, 0, time.UTC)
	return credservice.IdentityView{
		Name: "workspace-2", Client: "test-agent", KeyType: "ML-DSA-65",
		Fingerprint: "sha256:" + strings.Repeat("1234567890abcdef", 4),
		EnrolledAt:  enrolled, CertificateExpires: enrolled.Add(7 * 24 * time.Hour),
		EnrollmentExpires: enrolled.Add(30 * 24 * time.Hour),
	}
}

type reviewRenderService struct {
	mockLockableService
	view         credservice.ApprovePageView
	snapshot     credservice.StatusSnapshot
	denied       bool
	hideSessions bool
	unlockErr    error
	requireBoth  bool
	approveErr   error
	approved     int
	declined     int
}

func (s *reviewRenderService) checkNonce(ctx context.Context, required bool) error {
	nonce, ok := credservice.RequestNonceFromContext(ctx)
	if !ok {
		if required {
			return credservice.ErrRequestReplaced
		}
		return nil
	}
	if s.view.RequestNonce == "" || nonce != s.view.RequestNonce {
		return credservice.ErrRequestReplaced
	}
	return nil
}

func (s *reviewRenderService) ReviewRequest(ctx context.Context, _ string, _ string, _ []string) (*credservice.ApprovePageView, error) {
	if err := s.checkNonce(ctx, false); err != nil {
		return nil, err
	}
	if s.denied {
		return nil, credservice.ErrNotAuthorized
	}
	return &s.view, nil
}

func (s *reviewRenderService) StatusSnapshot(context.Context) (*credservice.StatusSnapshot, error) {
	return &s.snapshot, nil
}

func (s *reviewRenderService) CanViewSessions(actor string, groups []string) bool {
	return !s.hideSessions && s.mockLockableService.CanViewSessions(actor, groups)
}

func (s *reviewRenderService) Unlock(ctx context.Context, input config.UnlockInput) error {
	if s.unlockErr != nil {
		return s.unlockErr
	}
	if s.requireBoth && (!input.HasPassphrase || input.Passphrase.Reveal() != s.pass || input.AgeSecretKey.Reveal() != s.ageKey) {
		return errors.New("both credentials are required")
	}
	return s.mockLockableService.Unlock(ctx, input)
}

func (s *reviewRenderService) ApproveRequest(ctx context.Context, _ string, _ string, _ []string) (*credservice.ApproveRequestResult, error) {
	if err := s.checkNonce(ctx, true); err != nil {
		return nil, err
	}
	s.approved++
	if s.approveErr != nil {
		return nil, s.approveErr
	}
	s.view.State = credservice.RequestApproved
	return &credservice.ApproveRequestResult{Status: s.view.State}, nil
}

func (s *reviewRenderService) DeclineRequest(ctx context.Context, _ string, _ string, _ []string) error {
	if err := s.checkNonce(ctx, true); err != nil {
		return err
	}
	s.declined++
	s.view.State = credservice.RequestDeclined
	return nil
}

func renderTestUI(t *testing.T, svc credservice.Service, log *auditlog.Logger) func(string, string, url.Values) *httptest.ResponseRecorder {
	t.Helper()
	h := NewHandler(svc, &stubUIAuth{}, log, "test Baxter", WithBaseURL("https://ui.example"))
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
	branch := "agent/workspace-2/" + strings.Repeat("long-branch-", 14)
	repo := grants.Pair{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "example", Repo: "changes", Branch: branch}}
	danger := grants.Pair{Permission: "hcloud:dangerous", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod"}}
	scope := grants.Pair{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod", HasLabel: true, LabelKey: "env", LabelValue: "staging"}}
	identity := testReviewIdentity()
	view := credservice.ApprovePageView{
		RequestID: "deadbeef", RequestNonce: "11223344", State: credservice.RequestPending, ExpiresIn: time.Minute,
		Identity: identity, Terms: "abcd",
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
		"<h1>Approve Access</h1>", `Request expires in <time class="countdown-clock"`, `>1 min</time>`, `data-remaining-seconds="60"`, "Signed in as <bdi title=\"approver-1\">approver-1",
		identity.Name, "Client <bdi>" + identity.Client + "</bdi>",
		"Requested Permissions", "<strong>GitHub</strong> <code><bdi>Example/Changes</bdi></code>", `<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>` + branch + `</bdi></code>`,
		"12h Idle", "Extends on use.", "Extends existing grant", `Hetzner Cloud:Dangerous</strong> <span class="pill danger">Dangerous</span>`, "prod[env=staging]",
		"No Expiry", "Ends on revocation, restart, or loss of enrollment access.", "Dangerous",
		`type="submit">Approve</button>`, "Decline", "approval_terms",
	}, []string{
		"Reason (agent-supplied)", "Agent-chosen prefix", "Key type", "Key Type", identity.KeyType,
		identity.Fingerprint, "2026-12-06 09:12 UTC", "2026-12-13 09:12 UTC", "2027-01-05 09:12 UTC",
		"Active grants", "Repository ID 1729", "Requested permissions (2)", "Approve 2 permissions",
		"hcloud:dangerous", "github:contents:write", "disabled", "class=\"status\"", "/approve/deadbeef…", "test Baxter",
	})

	t.Run("repository recheck failure allows only decline", func(t *testing.T) {
		svc.approveErr = &credservice.ApprovalEvidenceError{Repository: "example/changes", Cause: &credservice.RepositoryError{Repository: "example/changes", Cause: credservice.RepositoryIdentityChanged}}
		conflict := request(http.MethodPost, path+"/continue", url.Values{
			"csrf_token": {extractCSRF(t, page.Body.String())}, "approval_terms": {view.Terms}, "request_nonce": {view.RequestNonce},
		})
		expectPage(t, conflict, http.StatusConflict, []string{
			"This name now leads to a different repository than the one requested.", "Approval is blocked", "Decline",
		}, []string{"approval_terms", path + "/continue"})
		result := request(http.MethodPost, path+"/decline", url.Values{
			"csrf_token": {extractCSRF(t, conflict.Body.String())}, "request_nonce": {view.RequestNonce},
		})
		expectPage(t, result, http.StatusOK, []string{"<h1>Request Declined</h1>", "No grants were created"}, []string{"approval_terms", path + "/decline"})
		if svc.approved != 1 || svc.declined != 1 {
			t.Fatalf("decision calls = %d approve and %d decline", svc.approved, svc.declined)
		}
	})

	t.Run("unverified evidence refuses a forged approval", func(t *testing.T) {
		svc.view = view
		svc.view.PairViews = append([]credservice.ApprovePairView(nil), view.PairViews...)
		svc.view.PairViews[0].RepoID = 0
		page := request(http.MethodGet, path, nil)
		expectPage(t, page, http.StatusOK, []string{"Repository identity could not be verified.", path + "/decline"}, []string{path + "/continue", "Not authorized"})
		forged := request(http.MethodPost, path+"/continue", url.Values{
			"csrf_token": {extractCSRF(t, page.Body.String())}, "approval_terms": {view.Terms}, "request_nonce": {view.RequestNonce},
		})
		expectPage(t, forged, http.StatusConflict, []string{"Approval is blocked"}, []string{"approval_terms"})
		if svc.approved != 1 {
			t.Fatal("commit handler was called for an unverified repository")
		}
	})

	t.Run("policy denial never offers either decision", func(t *testing.T) {
		svc.view, svc.denied = view, true
		page := request(http.MethodGet, path, nil)
		private := []string{
			identity.Name, identity.Client, identity.Fingerprint, "2026-12-06", "example/changes",
			"Example/Changes", branch, "prod[env=staging]", "Active grants", "Extends existing grant",
			"Reason (agent-supplied)", "onerror=alert", "These grants are active.", "Access approved",
			"approval_terms", path + "/continue", path + "/decline",
		}
		for _, action := range []string{"continue", "decline"} {
			expectPage(t, page, http.StatusForbidden, []string{"Your account cannot review this request."}, private)
			page = request(http.MethodPost, path+"/"+action, url.Values{"csrf_token": {extractCSRF(t, page.Body.String())}, "request_nonce": {view.RequestNonce}})
			expectPage(t, page, http.StatusForbidden, []string{"Your account cannot review this request."}, private)
		}
		svc.view.State, svc.view.ApprovedGrantsActive = credservice.RequestApproved, true
		expectPage(t, request(http.MethodGet, path, nil), http.StatusForbidden, []string{"Your account cannot review this request."}, private)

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
		Reload: credservice.ReloadStatus{At: stamp},
	}}
	log := auditlog.New(io.Discard, 10)
	request := renderTestUI(t, svc, log)
	expectPage(t, request(http.MethodGet, "/", nil), http.StatusOK,
		[]string{"<h1>Active Agents</h1>", "No agents currently have active access or pending requests."},
		[]string{"Config reload", "/revoke/all", "pending-only"})
	expectPage(t, request(http.MethodGet, "/log", nil), http.StatusOK,
		[]string{"<h1>Audit Log</h1>", "No events recorded yet."}, []string{"class=\"card log\""})

	svc.snapshot.Sessions = []credservice.SessionView{
		{ID: "pending-only", Identity: credservice.IdentityView{Name: "pending-only"}, PendingRequests: 1},
		{ID: "ssh-only", Identity: credservice.IdentityView{Name: "ssh-only"}, HasSSHCertificate: true},
	}
	expectPage(t, request(http.MethodGet, "/", nil), http.StatusOK,
		[]string{"pending-only", "1 pending request", "ssh-only", "Live SSH certificate", "/revoke/all", "End Current Access for pending-only"},
		[]string{"/revoke/grant"})

	svc.snapshot.Reload.Error = "<configuration error>"
	svc.snapshot.AuditDropped = 7
	svc.snapshot.AuditWriteErrors = 2
	svc.snapshot.Sessions = append(svc.snapshot.Sessions, credservice.SessionView{
		Identity: identity, PrincipalID: "sha256:principal-1", ID: "current-authority", ShortID: "short-hash", AuthorityExpires: stamp.Add(24 * time.Hour),
		Grants: []credservice.GrantView{
			{ID: "manual", ApprovedBy: "alice", ReviewPairs: []credservice.ApprovePairView{{Pair: pair, AWSSourceIP: "203.0.113.1"}, {Pair: pair, AWSSourceIPs: []string{"192.0.2.0/24"}}}, ApprovedAt: stamp,
				LastUsedAt: stamp.Add(time.Hour), ExpiresAt: stamp.Add(2 * time.Hour), AccessDuration: time.Hour,
				Refreshable: true, SourceIP: "203.0.113.1"},
			{ID: "automatic", AutoApproved: true, ApprovedBy: "policy:none", ReviewPairs: []credservice.ApprovePairView{{Pair: pair, AWSSourceIPs: []string{"203.0.113.0/24"}, AWSSourceIP: "203.0.113.19"}}, ApprovedAt: stamp, Lifetime: "never"},
		},
	})
	page := request(http.MethodGet, "/", nil)
	expectPage(t, page, http.StatusOK, []string{
		"Config reload failed at 2026-12-06 09:12 UTC.", "&lt;configuration error&gt;", "The previous configuration is still in use.",
		"Audit log delivery degraded: 7 dropped, 2 write errors.",
		`<details class="card agent">`,
		identity.Name, identity.Fingerprint, identity.Client,
		"<dt>Current Access Ends</dt><dd>2026-12-07 09:12 UTC</dd>",
		"Soonest expiry 2026-12-06 11:12 UTC",
		"Approved by <code><bdi>alice</bdi></code>", "Auto-Approved", "Last used 2026-12-06 10:12 UTC", "AWS:Assume",
		"Agent-reported IP <code>203.0.113.1</code> (unverified)", "Allowed IPs <code>192.0.2.0/24</code>",
		"Configured IP Ceiling <code>203.0.113.0/24</code>", "Agent-reported IP <code>203.0.113.19</code> (unverified). Credentials are restricted to this address.",
		`Revoke AWS:Assume deploy for ` + identity.Name,
		`name="grant_id" value="manual"`, `name="grant_id" value="automatic"`,
		"1h Idle", "Expires 2026-12-06 11:12 UTC",
	}, []string{"short-hash", "<configuration error>", "Grant 1", "policy:none", "T09:12:", "Key Type", "Key type", identity.KeyType, `<details class="card agent" open`})
	if !strings.Contains(page.Body.String(), "Stored secrets and enrollment certificates stay") ||
		!strings.Contains(page.Body.String(), `action="/revoke/identity"`) {
		t.Fatalf("grant expiry or revocation controls are wrong\n%s", page.Body)
	}
	log.Info("ui_logout", "sub", "<reviewer>", "reason", "private-reason")
	log.Info("ssh_certificate_issued", "session", "safe-authority")
	log.Info("github_tool_call", "target", "private-repository")
	log.Info("config_reloaded")
	log.Info("session_revoked")
	log.Warn("config_reload_failed", "reason", "could not read configuration")
	expectPage(t, request(http.MethodGet, "/log", nil), http.StatusOK,
		[]string{"Config Reloaded", `<strong>Agent Access Revoked</strong>`, `class="warning-text">Config Reload Failed`,
			"UI Logout", "<dt>User</dt><dd><code><bdi>&lt;reviewer&gt;</bdi></code>", "SSH Certificate Issued", "GitHub Tool Call", "<dt>Authority</dt>"},
		[]string{"private-reason", "private-repository", `class="">`, "<dt>Sub</dt>", "<dt>Session</dt>"})
}

func TestLoginPromptsAndMultiKeyUnlock(t *testing.T) {
	svc := &reviewRenderService{}
	request := renderTestUI(t, svc, nil)
	expectPage(t, request(http.MethodGet, "/login?next=/approve/deadbeef", nil), http.StatusOK,
		[]string{"Sign in to review an access request.", "ui.example", "test Baxter"}, nil)

	svc.locked, svc.requireBoth = true, true
	svc.pass, svc.ageKey = "pass", "age-key"
	svc.plan = &config.UnlockPlan{
		AcceptsPassphrase: true, AcceptsAgeKey: true, Threshold: 2,
		Groups: []config.KeyGroupStatus{{Index: 1}, {Index: 2}},
	}
	expectPage(t, request(http.MethodGet, "/login", nil), http.StatusOK,
		[]string{"Baxter is locked. Sign in to unlock it."}, nil)
	page := request(http.MethodGet, "/unlock", nil)
	expectPage(t, page, http.StatusOK, []string{
		"Key Groups (0 of 2 Required)", "Enter the credentials required for the missing key groups.",
		`<label for="passphrase">`, `<label for="age_key">`,
	}, []string{">or</p>"})
	unlock := func(page *httptest.ResponseRecorder, ageKey string) *httptest.ResponseRecorder {
		t.Helper()
		return request(http.MethodPost, "/unlock", url.Values{
			"csrf_token": {extractCSRF(t, page.Body.String())}, "passphrase": {"pass"}, "age_key": {ageKey},
		})
	}
	one := unlock(page, "")
	expectPage(t, one, http.StatusForbidden, []string{"Check your passphrase or key and try again."}, nil)
	svc.unlockErr = config.ErrEmbeddedIdentityRecipient
	recipient := unlock(one, "bad-key")
	expectPage(t, recipient, http.StatusForbidden, []string{"The decrypted key is not an allowed recipient for this configuration."}, []string{"SOPS", "armored identity"})
	svc.unlockErr = nil
	if done := unlock(recipient, "age-key"); done.Code != http.StatusSeeOther || svc.IsLocked() {
		t.Fatalf("unlock with both credentials returned %d (locked = %v)", done.Code, svc.IsLocked())
	}
}

func TestInventoryAndRevokeConfirmations(t *testing.T) {
	identity := testReviewIdentity()
	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
		Clients:     []config.ClientSummary{{Name: "laptop", TokenHash: "sha256:" + strings.Repeat("ab", 32)}},
		Credentials: []cfgval.CredentialSummary{{Name: "deployment-key", LoadedAt: identity.EnrolledAt}},
		Secrets:     []secretpolicy.SecretSummary{{Name: "deploy", Destinations: []string{"https://example.net"}}},
		Boxes:       []sshpolicy.BoxSummary{{Name: "builder", Host: "build.example.net", Accounts: []string{"agent"}}},
	}}
	request := renderTestUI(t, svc, nil)
	page := request(http.MethodGet, "/", nil)
	expectPage(t, page, http.StatusOK,
		[]string{`<details class="inventory">`, "Configured Resources (1 client, 1 credential, 1 secret, 1 box)", "<caption>Clients</caption>",
			`<th scope="row">laptop</th><td><code>sha256:` + strings.Repeat("ab", 32) + `</code>`, "<caption>Credentials</caption>",
			"<caption>Secrets</caption>", "<caption>Boxes</caption>", "deployment-key", "build.example.net"},
		[]string{`<details class="inventory" open`})

	svc.hideSessions = true
	for _, tc := range []struct{ kind, title string }{
		{"grant", "Grant Revoked"}, {"identity", "Agent Access Revoked"}, {"all", "All Access Revoked"},
	} {
		page = request(http.MethodPost, "/revoke/"+tc.kind, url.Values{
			"csrf_token": {extractCSRF(t, page.Body.String())}, "authority_id": {"current"}, "grant_id": {"gr_example"},
		})
		expectPage(t, page, http.StatusOK, []string{"<h1>" + tc.title + "</h1>", "/logout"}, []string{`<a href="/">`})
	}
}

func TestUnlockAndFormErrorsAreHumanReadable(t *testing.T) {
	svc := &reviewRenderService{mockLockableService: mockLockableService{
		locked: true, plan: &config.UnlockPlan{AcceptsAgeKey: true, Threshold: 1, Groups: []config.KeyGroupStatus{{Index: 1}}},
	}}
	request := renderTestUI(t, svc, nil)
	unlock := request(http.MethodGet, "/unlock", nil)
	expectPage(t, unlock, http.StatusOK, []string{"Locked", "<h1>Unlock</h1>", `<label for="age_key">Age Secret Key</label>`, "/logout"},
		[]string{"Key Groups", "Group 1", "SOPS", "Passphrase"})
	expired := request(http.MethodPost, "/unlock", url.Values{"csrf_token": {"expired"}})
	expectPage(t, expired, http.StatusForbidden, []string{messageFormExpired, "Signed in as <bdi title=\"approver-1\">approver-1", "/logout"},
		[]string{"invalid csrf token", "invalid origin"})
	if strings.Contains(statusCSS, "ellipsis") || !strings.Contains(statusCSS, "grid-template-columns: 1fr 1fr") {
		t.Fatal("approval layout must wrap text and give both decisions equal space")
	}
}

func TestReviewCommitErrorKeepsReviewVisible(t *testing.T) {
	pair := grants.Pair{Permission: "sign:commit"}
	svc := &reviewRenderService{approveErr: errors.New("internal diagnostic"), view: credservice.ApprovePageView{
		RequestID: "deadbeef", RequestNonce: "11223344", Terms: "f00d", Identity: testReviewIdentity(), State: credservice.RequestPending,
		Pairs: []grants.Pair{pair}, PairViews: []credservice.ApprovePairView{{Pair: pair, AccessDuration: time.Hour}},
	}}
	request := renderTestUI(t, svc, nil)
	path := "/approve/deadbeef"
	page := request(http.MethodGet, path, nil)
	form := url.Values{"csrf_token": {extractCSRF(t, page.Body.String())}, "approval_terms": {svc.view.Terms}, "request_nonce": {svc.view.RequestNonce}}
	expectPage(t, request(http.MethodPost, path+"/continue", form), http.StatusServiceUnavailable,
		[]string{"Baxter could not save your decision.", "Signing:Commit", `type="submit">Approve</button>`}, []string{"internal diagnostic", "Approve 1 permission"})
}

func TestReviewShowsOnlyTheFailedBinding(t *testing.T) {
	repo := grants.Pair{Permission: "github:contents:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "one"}}
	otherRepo := repo
	otherRepo.Target.Repo = "two"
	zone := grants.Pair{Permission: "cloudflare:dns", Target: grants.Target{Kind: grants.TargetCloudflare, Cloudflare: "example.com"}}
	const resourceID = "9a7806061c88ada191ed06f989cc3dac"
	svc := &reviewRenderService{view: credservice.ApprovePageView{
		Identity: testReviewIdentity(), RequestID: "deadbeef", RequestNonce: "11223344", Terms: "abcd", State: credservice.RequestPending,
		Pairs: []grants.Pair{repo, otherRepo, zone},
		PairViews: []credservice.ApprovePairView{
			{Pair: repo, RepoFullName: "acme/one", RepoID: 11, AccessDuration: time.Hour},
			{Pair: otherRepo, RepoFullName: "acme/two", RepoID: 22, AccessDuration: time.Hour},
			{Pair: zone, CloudflareResource: resourceID, AccessDuration: time.Hour},
		},
	}}
	request := renderTestUI(t, svc, nil)
	const path = "/approve/deadbeef"
	for _, tc := range []struct {
		err     *credservice.ApprovalEvidenceError
		present string
		absent  string
	}{
		{&credservice.ApprovalEvidenceError{Repository: "acme/one", Cause: &credservice.RepositoryError{Repository: "acme/one", Cause: credservice.RepositoryLookupFailed}}, "Baxter could not check this repository with GitHub. Try again.", "Cloudflare zone identity could not be verified."},
		{&credservice.ApprovalEvidenceError{Pair: zone, Cause: credservice.ErrApprovalTermsChanged}, "Cloudflare zone identity could not be verified.", "Repository identity could not be verified."},
	} {
		svc.approveErr = tc.err
		page := request(http.MethodGet, path, nil)
		expectPage(t, page, http.StatusOK, []string{"acme/one", "acme/two", "example.com", "approval_terms"},
			[]string{"Repository ID", "Cloudflare zone ID", "verified when requested"})
		posted := request(http.MethodPost, path+"/continue", url.Values{"csrf_token": {extractCSRF(t, page.Body.String())}, "approval_terms": {svc.view.Terms}, "request_nonce": {svc.view.RequestNonce}})
		expectPage(t, posted, http.StatusConflict, []string{tc.present, "Approval is blocked", "acme/two", path + "/decline"},
			[]string{tc.absent, "Repository ID", "Cloudflare zone ID", "approval_terms", path + "/continue"})
		if strings.Count(posted.Body.String(), tc.present) != 1 {
			t.Fatal("verification failure marked more than one binding")
		}
	}
}

func TestFiniteLifetimeUsesEffectiveDuration(t *testing.T) {
	for _, label := range []string{"1h", "30m30m", "default"} {
		if got := grantLifetime(label, time.Hour, false, 0).Label; got != "1h Fixed" {
			t.Errorf("label %q rendered as %q", label, got)
		}
	}
	if got := grantLifetime("1h", time.Hour, true, 0); got.Label != "1h Idle" || got.Class != "" || got.Note != "Extends on use." {
		t.Errorf("idle lifetime rendered as %+v, want neutral pill", got)
	}
	if got := grantLifetime("", 0, false, 0).Label; got != "Lifetime Unavailable" {
		t.Errorf("missing terms rendered as %q", got)
	}
}

func TestReviewRequiresDisplayableIdentity(t *testing.T) {
	pair := grants.Pair{Permission: "sign:commit"}
	svc := &reviewRenderService{view: credservice.ApprovePageView{
		RequestID: "deadbeef", RequestNonce: "11223344", Terms: "abcd", State: credservice.RequestPending,
		Pairs: []grants.Pair{pair}, PairViews: []credservice.ApprovePairView{{Pair: pair, AccessDuration: time.Hour}},
	}}
	request := renderTestUI(t, svc, nil)
	const path = "/approve/deadbeef"
	page := request(http.MethodGet, path, nil)
	expectPage(t, page, http.StatusServiceUnavailable, []string{approvalDetailsMissing}, []string{"approval_terms"})
	form := url.Values{"csrf_token": {extractCSRF(t, page.Body.String())}, "approval_terms": {svc.view.Terms}, "request_nonce": {svc.view.RequestNonce}}
	expectPage(t, request(http.MethodPost, path+"/continue", form), http.StatusServiceUnavailable,
		[]string{approvalDetailsMissing}, []string{"approval_terms"})
	if svc.approved != 0 {
		t.Fatal("approval reached the decision handler without displayed identity")
	}

	// Only Name and Client are required; absent key type, fingerprint, dates, and grant count still render.
	svc.view.Identity = credservice.IdentityView{Name: "workspace-1", Client: "test-agent"}
	minimal := request(http.MethodGet, path, nil)
	expectPage(t, minimal, http.StatusOK, []string{"<h1>Approve Access</h1>", "workspace-1", "test-agent", "approval_terms"}, nil)
}

func TestRawSecretInventoryAndLiveGrant(t *testing.T) {
	identity := testReviewIdentity()
	pair := grants.Pair{Permission: "token:raw", Target: grants.Target{Kind: grants.TargetRawSecret, Secret: "deploy-key"}}
	secrets := map[string]secretpolicy.SecretConfig{
		"deploy-key": {Raw: true, Value: secret.New("never-render-raw-value")},
		"dual":       {Raw: true, Destinations: []string{"https://api.example.net"}},
		"forward":    {Destinations: []string{"https://forward.example.net"}},
	}
	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
		Credentials: secretpolicy.CredentialSummaries(secrets, identity.EnrolledAt),
		Secrets:     secretpolicy.SecretSummaries(secrets),
		Sessions: []credservice.SessionView{{ID: "current", Identity: identity, Grants: []credservice.GrantView{
			{ID: "gr_raw", Lifetime: "never", ReviewPairs: []credservice.ApprovePairView{{Pair: pair}}},
		}}},
	}}
	request := renderTestUI(t, svc, nil)
	expectPage(t, request(http.MethodGet, "/", nil), http.StatusOK, []string{
		`data-icon="secret-raw"`,
		`<span class="pill danger" tabindex="0" aria-describedby="unsafe-tip-0-0">Unsafe</span>`,
		`<span class="tip-body" role="tooltip" id="unsafe-tip-0-0">When the agent redeems this grant`,
		`Redemption Limit <strong class="warning-text">Unlimited</strong>`,
		"<caption>Secrets</caption>", "Raw delivery only", "Raw delivery enabled",
		"https://api.example.net", "https://forward.example.net", "raw secret ·",
	}, []string{"never-render-raw-value", "0 stored secret", "Key Type", identity.KeyType})
}

func TestStoredSecretsCountRendered(t *testing.T) {
	identity := testReviewIdentity()
	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
		Sessions: []credservice.SessionView{
			{ID: "one", Identity: identity, StoredSecrets: 1},
			{ID: "three", Identity: identity, StoredSecrets: 3},
		},
	}}
	request := renderTestUI(t, svc, nil)
	expectPage(t, request(http.MethodGet, "/", nil), http.StatusOK, []string{
		"1 stored secret",
		"3 stored secrets",
	}, nil)
}

func TestBarShowsDisplayNameAndIcon(t *testing.T) {
	log := auditlog.New(&bytes.Buffer{}, 50)
	h := NewHandler(&reviewRenderService{}, &stubUIAuth{}, log, "test Baxter", WithBaseURL("https://ui.example"))
	log.Info("ui_login_succeeded", "sub", "approver-1")
	log.Info("gateway_unlocked", "instance", "test Baxter")
	w := httptest.NewRecorder()
	if err := h.createSession(w, "https://idp.example", idp.User{Sub: "7003c520", Username: "approver-1", DisplayName: "Alice"}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "https://ui.example/log", nil)
	r.AddCookie(w.Result().Cookies()[0])
	page := httptest.NewRecorder()
	h.ServeHTTP(page, r)
	expectPage(t, page, http.StatusOK,
		[]string{`Signed in as <bdi title="approver-1">Alice</bdi>`, `<dd><bdi title="approver-1">Alice</bdi></dd>`, "Baxter Unlocked",
			`<link rel="icon" href="/favicon.ico"`, `<link rel="icon" href="/static/icon.svg"`, `<link rel="apple-touch-icon"`, `<img src="/static/icon.svg"`,
			`<link rel="icon" href="/static/icon-dark.svg" type="image/svg+xml" media="(prefers-color-scheme: dark)">`,
			`<source media="(prefers-color-scheme: dark)" srcset="/static/icon-dark.svg">`},
		[]string{"7003c520", "test Baxter"})

	w = httptest.NewRecorder()
	if err := h.createSession(w, "https://idp.example", idp.User{Sub: "8113d631", Username: "approver-1"}); err != nil {
		t.Fatal(err)
	}
	r = httptest.NewRequest(http.MethodGet, "https://ui.example/log", nil)
	r.AddCookie(w.Result().Cookies()[0])
	page = httptest.NewRecorder()
	h.ServeHTTP(page, r)
	expectPage(t, page, http.StatusOK, []string{`Signed in as <bdi title="approver-1">approver-1</bdi>`}, nil)

	for path, want := range map[string]struct{ contentType, prefix string }{
		"/static/icon.svg":      {"image/svg+xml", "<svg"},
		"/static/icon-dark.svg": {"image/svg+xml", "<svg"},
		"/favicon.ico":          {"image/x-icon", "\x00\x00\x01\x00"},
		"/apple-touch-icon.png": {"image/png", "\x89PNG"},
	} {
		icon := httptest.NewRecorder()
		h.ServeHTTP(icon, httptest.NewRequest(http.MethodGet, "https://ui.example"+path, nil))
		if icon.Code != http.StatusOK || icon.Header().Get("Content-Type") != want.contentType || !strings.HasPrefix(icon.Body.String(), want.prefix) {
			t.Fatalf("%s: status %d, type %q", path, icon.Code, icon.Header().Get("Content-Type"))
		}
	}
}

func TestDisplayNameOnlyFromCurrentSession(t *testing.T) {
	cfg := testStatusConfig()
	cfg.Access[config.BuiltinPermSessions] = &config.AccessEntry{Principals: []string{"user:approver-1", "user:other-approver"}}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	h := NewHandler(svc, &stubUIAuth{}, log, "", WithBaseURL("https://ui.example"))
	log.Info("ui_login_succeeded", "sub", "other-approver")
	log.Info("ui_login_succeeded", "sub", "approver-1")

	wOther := httptest.NewRecorder()
	if err := h.createSession(wOther, "https://idp.example", idp.User{Sub: "s-other", Username: "other-approver", DisplayName: "Bob"}); err != nil {
		t.Fatal(err)
	}
	wSelf := httptest.NewRecorder()
	if err := h.createSession(wSelf, "https://idp.example", idp.User{Sub: "s-self", Username: "approver-1", DisplayName: "Alice"}); err != nil {
		t.Fatal(err)
	}

	r := httptest.NewRequest(http.MethodGet, "https://ui.example/log", nil)
	r.AddCookie(wSelf.Result().Cookies()[0])
	page := httptest.NewRecorder()
	h.ServeHTTP(page, r)
	expectPage(t, page, http.StatusOK,
		[]string{`<dd><bdi title="approver-1">Alice</bdi></dd>`, `<dd><code><bdi>other-approver</bdi></code></dd>`},
		[]string{"Bob"})
}

func TestApprovedByShowsName(t *testing.T) {
	identity := testReviewIdentity()
	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{Sessions: []credservice.SessionView{{
		ID: "a1", PrincipalID: "pid", Identity: credservice.IdentityView{Name: identity.Name},
		Grants: []credservice.GrantView{{ID: "g1", ApprovedBy: "approver-1"}},
	}}}}
	h := NewHandler(svc, &stubUIAuth{}, nil, "", WithBaseURL("https://ui.example"))
	w := httptest.NewRecorder()
	if err := h.createSession(w, "https://idp.example", idp.User{Sub: "s1", Username: "approver-1", DisplayName: "Alice"}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, "https://ui.example/", nil)
	r.AddCookie(w.Result().Cookies()[0])
	page := httptest.NewRecorder()
	h.ServeHTTP(page, r)
	expectPage(t, page, http.StatusOK, []string{`Approved by <bdi title="approver-1">Alice</bdi>`}, nil)
}

func TestReviewNonAgentWriteDangerousPill(t *testing.T) {
	run := func(t *testing.T, resolverOpt credservice.ManagerOption, target func(prefix string) string, approveWant, approveAbsent, sessionsWant, sessionsAbsent []string) {
		t.Helper()
		cfg := testStatusConfig()
		cfg.CredentialGroups["all-github"] = append(cfg.CredentialGroups["all-github"], "github:contents:write acme/*@*")
		svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(&bytes.Buffer{}, 50), resolverOpt)
		if err != nil {
			t.Fatal(err)
		}
		defer svc.Close()

		identity := newUIIdentity(t, svc)
		req, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
			Identity: identity,
			Pairs:    []credservice.PairInput{{Permission: "github:contents:write", Target: target(identity.BranchPrefix().String())}},
		})
		if err != nil {
			t.Fatalf("RequestAccess: %v", err)
		}
		request := renderTestUI(t, svc, nil)
		page := request(http.MethodGet, "/approve/"+req.RequestID, nil)
		expectPage(t, page, http.StatusOK, approveWant, approveAbsent)

		// Approve and verify the sessions page renders Dangerous without any default-branch note.
		view, err := svc.ApprovePageView(t.Context(), req.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ApproveRequest(approveCtx(t.Context(), view), req.RequestID, "approver-1", nil); err != nil {
			t.Fatal(err)
		}
		sessions := request(http.MethodGet, "/", nil)
		expectPage(t, sessions, http.StatusOK, sessionsWant, sessionsAbsent)
	}

	withDefaultMain := credservice.WithGitHubRepoIdentityResolver(func(_ context.Context, slug string) (githubpolicy.RepoIdentity, error) {
		return githubpolicy.RepoIdentity{ID: githubrepo.ID(slug), DefaultBranch: "main"}, nil
	})
	withoutDefault := credservice.WithGitHubRepoResolver(githubrepo.Resolve)

	t.Run("default branch shows Dangerous pill and default branch note on approval only", func(t *testing.T) {
		approveWant := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>main</bdi></code>`, `<span class="pill danger">Dangerous: Default Branch</span>`}
		sessionsWant := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>main</bdi></code>`, `<span class="pill danger">Dangerous</span>`}
		run(t, withDefaultMain, func(string) string { return "acme/widgets@main" },
			approveWant,
			[]string{`Default branch: couldn't check`, `Not the default branch`},
			sessionsWant,
			[]string{`Default branch of this repository.`, `Default Branch`, `Default branch: couldn't check`, `Not the default branch`},
		)
	})
	t.Run("non-default non-agent branch shows confirmed non-default note on approval only", func(t *testing.T) {
		approveWant := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>release/v1</bdi></code>`, `<span class="pill danger">Dangerous</span>`, `Not the default branch`}
		sessionsWant := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>release/v1</bdi></code>`, `<span class="pill danger">Dangerous</span>`}
		run(t, withDefaultMain, func(string) string { return "acme/widgets@release/v1" },
			approveWant,
			[]string{`Default branch of this repository.`, `Default Branch`, `Default branch: couldn't check`},
			sessionsWant,
			[]string{`Default branch of this repository.`, `Default Branch`, `Default branch: couldn't check`, `Not the default branch`},
		)
	})
	t.Run("repo ID without default branch shows unchecked note on approval only", func(t *testing.T) {
		approveWant := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>main</bdi></code>`, `<span class="pill danger">Dangerous</span>`, `Default branch: couldn't check`}
		sessionsWant := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>main</bdi></code>`, `<span class="pill danger">Dangerous</span>`}
		run(t, withoutDefault, func(string) string { return "acme/widgets@main" },
			approveWant,
			[]string{`Default branch of this repository.`, `Default Branch`, `Not the default branch`},
			sessionsWant,
			[]string{`Default branch of this repository.`, `Default Branch`, `Default branch: couldn't check`, `Not the default branch`},
		)
	})
	t.Run("own agent prefix branch shows neither pill nor default note", func(t *testing.T) {
		want := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>agent/`}
		absent := []string{`<span class="pill danger">Dangerous`, `Default branch of this repository.`, `Default branch: couldn't check`, `Not the default branch`, `class="right-badge right-write"`}
		run(t, withDefaultMain, func(prefix string) string { return "acme/widgets@" + prefix + "work" },
			want, absent, want, absent)
	})
	t.Run("default branch under the agent prefix is flagged on approval only", func(t *testing.T) {
		// Baxter names the agent, so the default branch follows the
		// agent's prefix once it is known.
		var ownPrefix string
		withOwnDefault := credservice.WithGitHubRepoIdentityResolver(func(_ context.Context, slug string) (githubpolicy.RepoIdentity, error) {
			return githubpolicy.RepoIdentity{ID: githubrepo.ID(slug), DefaultBranch: ownPrefix + "release"}, nil
		})
		branchName := `<code class="branch-name"><bdi>agent/`
		run(t, withOwnDefault, func(prefix string) string { ownPrefix = prefix; return "acme/widgets@" + prefix + "release" },
			[]string{branchName, `<span class="pill danger">Dangerous: Default Branch</span>`},
			[]string{`Not the default branch`},
			[]string{branchName},
			[]string{`<span class="pill danger">Dangerous`, `Default branch of this repository.`},
		)
	})
	t.Run("bare write shows explicit @*, Dangerous pill, and default branch warning", func(t *testing.T) {
		approveWant := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>*</bdi></code>`, `<span class="pill danger">Dangerous</span>`, `Pattern can match the default branch (<code>main</code>).`}
		sessionsWant := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>*</bdi></code>`, `<span class="pill danger">Dangerous</span>`, `Pattern can match the default branch.`}
		run(t, withDefaultMain, func(string) string { return "acme/widgets" },
			approveWant, nil, sessionsWant, nil)
	})
	t.Run("bare write without known default branch still flags default branch", func(t *testing.T) {
		want := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>*</bdi></code>`, `<span class="pill danger">Dangerous</span>`, `Pattern can match the default branch.`}
		run(t, withoutDefault, func(string) string { return "acme/widgets" },
			want, nil, want, nil)
	})
	t.Run("failed default branch lookup shows unchecked note and refuses stale digest on recovery", func(t *testing.T) {
		var failLookup atomic.Bool
		opt := credservice.WithGitHubRepoIdentityResolver(func(_ context.Context, slug string) (githubpolicy.RepoIdentity, error) {
			if failLookup.Load() {
				return githubpolicy.RepoIdentity{}, errors.New("github timeout")
			}
			return githubpolicy.RepoIdentity{ID: githubrepo.ID(slug), DefaultBranch: "main"}, nil
		})
		cfg := testStatusConfig()
		cfg.CredentialGroups["all-github"] = append(cfg.CredentialGroups["all-github"], "github:contents:write acme/*@*")
		svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(&bytes.Buffer{}, 50), opt)
		if err != nil {
			t.Fatal(err)
		}
		defer svc.Close()

		identity := newUIIdentity(t, svc)
		req, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
			Identity: identity,
			Pairs:    []credservice.PairInput{{Permission: "github:contents:write", Target: "acme/widgets@release/v1"}},
		})
		if err != nil {
			t.Fatalf("RequestAccess: %v", err)
		}
		failLookup.Store(true)
		request := renderTestUI(t, svc, nil)
		page := request(http.MethodGet, "/approve/"+req.RequestID, nil)
		expectPage(t, page, http.StatusOK,
			[]string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>release/v1</bdi></code>`, `<span class="pill danger">Dangerous</span>`, `Default branch: couldn't check`},
			[]string{`Default branch of this repository.`, `Default Branch`, `Not the default branch`},
		)
		form := statusform.Approval(t, page.Body.String())

		// GitHub recovers and confirms release/v1 is not the default branch.
		// Posting the old unchecked digest must be refused with terms changed.
		failLookup.Store(false)
		post := request(http.MethodPost, "/approve/"+req.RequestID+"/continue", form)
		expectPage(t, post, http.StatusConflict,
			[]string{approvalTermsChanged, `Not the default branch`},
			[]string{`Default branch: couldn't check`},
		)
		if _, err := svc.AuthorizeSession(t.Context(), req.SessionID, req.Pairs[0]); err == nil {
			t.Fatal("AuthorizeSession succeeded after stale unchecked digest POST")
		}
	})
}

func TestApproveRoutesRejectOldAndMalformedIDs(t *testing.T) {
	svc := &reviewRenderService{view: credservice.ApprovePageView{
		RequestID: "deadbeef", RequestNonce: "11223344", State: credservice.RequestPending,
		Identity: testReviewIdentity(), Terms: "abcd",
		Pairs: []grants.Pair{{Permission: "sign:commit"}},
		PairViews: []credservice.ApprovePairView{{
			Pair: grants.Pair{Permission: "sign:commit"}, AccessDuration: time.Hour, Lifetime: "1h",
		}},
	}}
	request := renderTestUI(t, svc, nil)
	badIDs := []string{
		strings.Repeat("a", 64),
		"ABCDEFGH",
		"abc0defg",
		"abc1defg",
		"abc8defg",
		"abc9defg",
		"abcdefg",
		"abcdefghi",
		"not-base32!",
	}
	for _, id := range badIDs {
		for _, path := range []string{"/approve/" + id, "/approve/" + id + "/continue", "/approve/" + id + "/decline"} {
			method := http.MethodGet
			if strings.HasSuffix(path, "/continue") || strings.HasSuffix(path, "/decline") {
				method = http.MethodPost
			}
			w := request(method, path, nil)
			if w.Code != http.StatusNotFound {
				t.Errorf("%s %s = %d, want 404", method, path, w.Code)
			}
		}
	}
}

// reusedIDService forwards one external short request ID to whichever real
// request is currently mapped to it, exercising the full statuspage + credservice
// stack across ID reuse and mid-POST replacement races.
type reusedIDService struct {
	*credservice.Manager
	reusedID          string
	targetID          string
	unverifiedID      string
	switchBeforeWrite string
	switchAfterWrite  string
}

func (s *reusedIDService) mapID(id string) string {
	if id == s.reusedID && s.targetID != "" {
		return s.targetID
	}
	return id
}

func (s *reusedIDService) ReviewRequest(ctx context.Context, id, actor string, groups []string) (*credservice.ApprovePageView, error) {
	target := s.mapID(id)
	view, err := s.Manager.ReviewRequest(ctx, target, actor, groups)
	if err == nil && view != nil && id == s.reusedID {
		copied := *view
		copied.RequestID = s.reusedID
		if target == s.unverifiedID {
			copied.PairViews = slices.Clone(view.PairViews)
			for i := range copied.PairViews {
				copied.PairViews[i].RepoID = 0
			}
		}
		return &copied, nil
	}
	return view, err
}

func (s *reusedIDService) ApproveRequest(ctx context.Context, id, actor string, groups []string) (*credservice.ApproveRequestResult, error) {
	if s.switchBeforeWrite != "" {
		s.targetID = s.switchBeforeWrite
		s.switchBeforeWrite = ""
	}
	res, err := s.Manager.ApproveRequest(ctx, s.mapID(id), actor, groups)
	if s.switchAfterWrite != "" {
		s.targetID = s.switchAfterWrite
		s.switchAfterWrite = ""
	}
	return res, err
}

func (s *reusedIDService) DeclineRequest(ctx context.Context, id, actor string, groups []string) error {
	if s.switchBeforeWrite != "" {
		s.targetID = s.switchBeforeWrite
		s.switchBeforeWrite = ""
	}
	err := s.Manager.DeclineRequest(ctx, s.mapID(id), actor, groups)
	if s.switchAfterWrite != "" {
		s.targetID = s.switchAfterWrite
		s.switchAfterWrite = ""
	}
	return err
}

func TestStaleApprovalAndDeclineRedirectHomeOnReusedID(t *testing.T) {
	cfg := testStatusConfig()
	cfg.CredentialGroups["other-only"] = []string{"github:write other-org/*"}
	cfg.Access["other-only"] = &config.AccessEntry{Principals: []string{"user:other-approver"}}

	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	const reusedID = "deadbeef"

	newReq := func(perm, target string) *credservice.RequestAccessResult {
		t.Helper()
		res, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{
			Identity: newUIIdentity(t, mgr),
			Pairs:    []credservice.PairInput{{Permission: perm, Target: target}},
		})
		if err != nil {
			t.Fatalf("RequestAccess(%s %s): %v", perm, target, err)
		}
		return res
	}

	reqX := newReq("github:contents:read", "acme/original-repo")
	reqXApprove := newReq("github:contents:read", "acme/approve-swap-repo")
	reqY := newReq("github:contents:write", "acme/replacement-secret-repo")
	reqYTerminal := newReq("github:contents:write", "acme/replacement-terminal-repo")
	reqYUnauth := newReq("github:contents:write", "other-org/forbidden-replacement")
	reqYUnverified := newReq("github:contents:write", "acme/unverified-replacement")

	// Mark reqYTerminal declined so we also verify stale forms never show a terminal replacement.
	termView, err := mgr.ApprovePageView(ctx, reqYTerminal.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.DeclineRequest(credservice.WithRequestNonce(ctx, termView.RequestNonce), reqYTerminal.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}

	wrapped := &reusedIDService{Manager: mgr, reusedID: reusedID, targetID: reqX.RequestID, unverifiedID: reqYUnverified.RequestID}
	request := renderTestUI(t, wrapped, nil)

	// Load the approval page for X and capture its stale request_nonce and approval_terms.
	pageX := request(http.MethodGet, "/approve/"+reusedID, nil)
	expectPage(t, pageX, http.StatusOK, []string{"acme/original-repo", "request_nonce"}, []string{"replacement"})
	staleApprove := statusform.Approval(t, pageX.Body.String())
	staleDecline := statusform.Decline(t, pageX.Body.String())

	// CSRF tokens are single-use per POST, so issue a fresh session CSRF token
	// for each submission while keeping X's stale request_nonce and approval_terms.
	withFreshCSRF := func(base url.Values) url.Values {
		t.Helper()
		home := request(http.MethodGet, "/", nil)
		if home.Code != http.StatusOK {
			t.Fatalf("GET / = %d", home.Code)
		}
		out := make(url.Values, len(base))
		for k, v := range base {
			out[k] = append([]string(nil), v...)
		}
		out.Set("csrf_token", extractCSRF(t, home.Body.String()))
		return out
	}

	assertRedirectHome := func(t *testing.T, w *httptest.ResponseRecorder, forbidden ...string) {
		t.Helper()
		if w.Code != http.StatusSeeOther || w.Header().Get("Location") != "/" {
			t.Fatalf("status=%d Location=%q, want 303 to /\n%s", w.Code, w.Header().Get("Location"), w.Body)
		}
		for _, text := range forbidden {
			if strings.Contains(w.Body.String(), text) {
				t.Fatalf("redirect response leaked replacement request %q:\n%s", text, w.Body)
			}
		}
	}

	// Switch the reused ID to pending Y: both Approve and Decline must redirect to "/" and leave Y pending.
	wrapped.targetID = reqY.RequestID
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/continue", staleApprove), "replacement-secret-repo")
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/decline", withFreshCSRF(staleDecline)), "replacement-secret-repo")

	viewY, err := mgr.ApprovePageView(ctx, reqY.RequestID)
	if err != nil || viewY.State != credservice.RequestPending {
		t.Fatalf("Y changed state after stale X form submissions: %+v, %v", viewY, err)
	}
	snap, err := mgr.StatusSnapshot(ctx)
	if err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	for _, s := range snap.Sessions {
		if len(s.Grants) != 0 {
			t.Fatalf("stale X form installed grants on session %s: %+v", s.ID, s.Grants)
		}
	}

	// POST with absent or forged request_nonce must redirect home without deciding or revealing state,
	// including when the target is authorized, unauthorized, or unverified.
	wrapped.targetID = reqYUnverified.RequestID
	expectPage(t, request(http.MethodGet, "/approve/"+reusedID, nil), http.StatusOK,
		[]string{"acme/unverified-replacement", "Repository identity could not be verified."},
		[]string{"/approve/" + reusedID + "/continue"})

	for _, target := range []struct {
		name      string
		reqID     string
		terms     string
		forbidden []string
	}{
		{"authorized pending", reqY.RequestID, viewY.Terms, []string{"replacement-secret-repo"}},
		{"unauthorized", reqYUnauth.RequestID, staleApprove.Get("approval_terms"), []string{"forbidden-replacement", "Your account cannot review this request."}},
		{"unverified", reqYUnverified.RequestID, staleApprove.Get("approval_terms"), []string{"unverified-replacement", "Approval is blocked"}},
	} {
		wrapped.targetID = target.reqID
		for _, formCase := range []struct {
			name   string
			action string
			fields url.Values
		}{
			{"absent nonce continue", "continue", url.Values{"approval_terms": {target.terms}}},
			{"absent nonce decline", "decline", url.Values{}},
			{"forged nonce continue", "continue", url.Values{"approval_terms": {target.terms}, "request_nonce": {"deadbeef00000000"}}},
			{"forged nonce decline", "decline", url.Values{"request_nonce": {"deadbeef00000000"}}},
		} {
			t.Run(target.name+"/"+formCase.name, func(t *testing.T) {
				assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/"+formCase.action, withFreshCSRF(formCase.fields)), target.forbidden...)
				after, err := mgr.ApprovePageView(ctx, target.reqID)
				if err != nil || after.State != credservice.RequestPending {
					t.Fatalf("%s state changed after %s: %+v, %v", target.name, formCase.name, after, err)
				}
			})
		}
	}
	snap, err = mgr.StatusSnapshot(ctx)
	if err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	for _, s := range snap.Sessions {
		if len(s.Grants) != 0 {
			t.Fatalf("absent/forged nonce POST installed grants on session %s: %+v", s.ID, s.Grants)
		}
	}

	// Stale forms must also redirect home when Y is already terminal, unauthorized, or unverified.
	wrapped.targetID = reqYTerminal.RequestID
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/continue", withFreshCSRF(staleApprove)), "replacement-terminal-repo")
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/decline", withFreshCSRF(staleDecline)), "replacement-terminal-repo")

	wrapped.targetID = reqYUnauth.RequestID
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/continue", withFreshCSRF(staleApprove)), "forbidden-replacement")
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/decline", withFreshCSRF(staleDecline)), "forbidden-replacement")

	wrapped.targetID = reqYUnverified.RequestID
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/continue", withFreshCSRF(staleApprove)), "unverified-replacement", "Approval is blocked")
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/decline", withFreshCSRF(staleDecline)), "unverified-replacement", "Approval is blocked")
	if afterUnverified, err := mgr.ApprovePageView(ctx, reqYUnverified.RequestID); err != nil || afterUnverified.State != credservice.RequestPending {
		t.Fatalf("unverified replacement changed state after stale X forms: %+v, %v", afterUnverified, err)
	}

	// Mid-POST race: ID still points to X during pre-check, then switches to Y before Approve/Decline commits.
	wrapped.targetID = reqX.RequestID
	wrapped.switchBeforeWrite = reqY.RequestID
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/continue", withFreshCSRF(staleApprove)), "replacement-secret-repo")

	wrapped.targetID = reqX.RequestID
	wrapped.switchBeforeWrite = reqY.RequestID
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/decline", withFreshCSRF(staleDecline)), "replacement-secret-repo")

	viewY, err = mgr.ApprovePageView(ctx, reqY.RequestID)
	if err != nil || viewY.State != credservice.RequestPending {
		t.Fatalf("Y changed state after mid-POST replacement race: %+v, %v", viewY, err)
	}

	// Post-commit render race (decline): X is declined, then ID switches to Y before the post-decision page renders.
	wrapped.targetID = reqX.RequestID
	wrapped.switchAfterWrite = reqY.RequestID
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/decline", withFreshCSRF(staleDecline)), "replacement-secret-repo")
	viewX, err := mgr.ApprovePageView(ctx, reqX.RequestID)
	if err != nil || viewX.State != credservice.RequestDeclined {
		t.Fatalf("X was not declined before post-render switch: %+v, %v", viewX, err)
	}

	// Post-commit render race (approve): X is approved, then ID switches to Y before the post-decision page renders.
	wrapped.targetID = reqXApprove.RequestID
	pageXApprove := request(http.MethodGet, "/approve/"+reusedID, nil)
	expectPage(t, pageXApprove, http.StatusOK, []string{"acme/approve-swap-repo"}, []string{"replacement"})
	approveForm := statusform.Approval(t, pageXApprove.Body.String())
	wrapped.switchAfterWrite = reqY.RequestID
	assertRedirectHome(t, request(http.MethodPost, "/approve/"+reusedID+"/continue", approveForm), "replacement-secret-repo")
	viewXApprove, err := mgr.ApprovePageView(ctx, reqXApprove.RequestID)
	if err != nil || viewXApprove.State != credservice.RequestApproved {
		t.Fatalf("X was not approved before post-render switch: %+v, %v", viewXApprove, err)
	}
	viewY, err = mgr.ApprovePageView(ctx, reqY.RequestID)
	if err != nil || viewY.State != credservice.RequestPending {
		t.Fatalf("Y changed state after post-commit approve swap: %+v, %v", viewY, err)
	}
	snap, err = mgr.StatusSnapshot(ctx)
	if err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	var allGrants []credservice.GrantView
	for _, s := range snap.Sessions {
		allGrants = append(allGrants, s.Grants...)
	}
	if len(allGrants) != 1 || allGrants[0].Pairs[0].String() != "github:contents:read acme/approve-swap-repo" {
		t.Fatalf("unexpected grants after post-commit approve swap: %+v", allGrants)
	}
}

func TestApprovalTermsChangeRerendersWithWarning(t *testing.T) {
	cfg := testStatusConfig()
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	identity := newUIIdentity(t, mgr)
	req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{
		Identity: identity,
		Lifetime: "2h",
		Pairs:    []credservice.PairInput{{Permission: "github:contents:read", Target: "acme/terms-repo"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	request := renderTestUI(t, mgr, nil)
	path := "/approve/" + req.RequestID
	initial := request(http.MethodGet, path, nil)
	expectPage(t, initial, http.StatusOK, []string{"acme/terms-repo", "2h Idle"}, []string{"Extends existing grant"})
	staleForm := statusform.Approval(t, initial.Body.String())

	// Append another pair to the pending request, changing its terms digest while keeping the same ID and nonce.
	appended, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{
		Identity: identity,
		Lifetime: "2h",
		Pairs:    []credservice.PairInput{{Permission: "github:contents:write", Target: "acme/terms-repo"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if appended.RequestID == req.RequestID || appended.ApproveURL != req.ApproveURL {
		t.Fatalf("appended = (%q, %q), want distinct record ID with same URL %q", appended.RequestID, appended.ApproveURL, req.ApproveURL)
	}

	// Submitting the stale form for the SAME request (matching request_nonce, stale approval_terms)
	// must NOT redirect home; it must re-render with 409 and the warning showing the updated terms.
	conflict := request(http.MethodPost, path+"/continue", staleForm)
	expectPage(t, conflict, http.StatusConflict, []string{
		approvalTermsChanged,
		"acme/terms-repo",
		`<h3 class="repo-sublist-heading">Write</h3>`,
		`type="submit">Approve</button>`,
	}, nil)

	view, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil || view.State != credservice.RequestPending {
		t.Fatalf("terms-changed submission altered request state: %+v, %v", view, err)
	}

	// Approving the refreshed form succeeds.
	freshForm := statusform.Approval(t, conflict.Body.String())
	ok := request(http.MethodPost, path+"/continue", freshForm)
	expectPage(t, ok, http.StatusOK, []string{"<h1>Access Approved</h1>"}, nil)
}

func TestReviewGroupsRepoPermissionsAndSharedLifetime(t *testing.T) {
	identity := testReviewIdentity()
	repo := grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "gateway"}
	branches := []string{
		"agent/workspace-00000042/one",
		"agent/workspace-00000042/two",
		"agent/workspace-00000042/three",
		"agent/workspace-00000042/four",
		"agent/workspace-00000042/five",
		"agent/workspace-00000042/six",
	}
	pairs := []grants.Pair{
		{Permission: "github:contents:read", Target: repo},
		{Permission: "github:pull-requests:read", Target: repo},
		{Permission: "sign:commit"},
	}
	pairViews := []credservice.ApprovePairView{
		{Pair: pairs[0], RepoFullName: "acme/gateway", RepoID: 42, AccessDuration: 12 * time.Hour, Refresh: true},
		{Pair: pairs[1], RepoFullName: "acme/gateway", RepoID: 42, AccessDuration: 12 * time.Hour, Refresh: true},
		{Pair: pairs[2], AccessDuration: 12 * time.Hour, Refresh: true},
	}
	for _, br := range branches {
		p := grants.Pair{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "gateway", Branch: br}}
		pairs = append(pairs, p)
		pairViews = append(pairViews, credservice.ApprovePairView{
			Pair: p, RepoFullName: "acme/gateway", RepoID: 42, AccessDuration: 12 * time.Hour, Refresh: true,
		})
	}

	svc := &reviewRenderService{view: credservice.ApprovePageView{
		RequestID: "aaaaaaaa", State: credservice.RequestPending, ExpiresIn: 10 * time.Minute,
		Identity: identity, Terms: "abcd", RequestNonce: "nonce-9",
		Pairs: pairs, PairViews: pairViews,
	}}
	request := renderTestUI(t, svc, nil)
	page := request(http.MethodGet, "/approve/aaaaaaaa", nil)
	body := page.Body.String()
	want := []string{
		`data-icon="github"`,
		`<strong>GitHub</strong> <code><bdi>acme/gateway</bdi></code>`,
		`<ul class="repo-rights compact">`,
		`<span class="right-badge right-read">Contents:Read</span>`, `<span class="right-badge right-pr">PR:Read</span>`,
		`<h3 class="repo-sublist-heading">Write</h3>`,
		`data-icon="sign"`,
		`<strong>Signing:Commit</strong>`,
		`<div class="shared-lifetime">`, `12h Idle`, `Extends on use.`,
		`type="submit">Approve</button>`,
	}
	for _, br := range branches {
		want = append(want, `<code class="branch-name"><bdi>`+br+`</bdi></code>`)
	}
	expectPage(t, page, http.StatusOK, want, []string{
		`class="row-aside"`, `class="right-badge right-write"`, "Branch Permissions",
		"Repository ID", "verified when requested",
		"Reason", "should not appear", "Active grants", "Agent-chosen prefix",
		"Key type", "Key Type", identity.Fingerprint, "Approve 9 permissions", "Requested permissions (9)",
	})
	if n := strings.Count(body, "acme/gateway"); n != 1 {
		t.Errorf("repository name rendered %d times, want 1\n%s", n, body)
	}
	if n := strings.Count(body, "12h Idle"); n != 1 {
		t.Errorf("shared lifetime rendered %d times, want 1\n%s", n, body)
	}
	// GitHub repository groups appear before non-GitHub rows.
	if strings.Index(body, "acme/gateway") > strings.Index(body, "Signing:Commit") {
		t.Errorf("expected repository group before non-GitHub permissions\n%s", body)
	}
}

func TestReviewWriteAndBranchScopedPermissionsLayout(t *testing.T) {
	identity := testReviewIdentity()
	pairs := []grants.Pair{
		{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "app", Branch: "main"}},
		{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "app", Branch: "release/*", AllowDelete: true}},
		{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoTag, Owner: "acme", Repo: "app", Tag: "v*", AllowUpdate: true}},
	}
	pairViews := []credservice.ApprovePairView{
		{Pair: pairs[0], RepoFullName: "acme/app", RepoID: 7, AccessDuration: 30 * time.Minute, OutsideAgentPrefix: true, DefaultBranch: credservice.DefaultBranchConfirmedDefault},
		{Pair: pairs[1], RepoFullName: "acme/app", RepoID: 7, AccessDuration: 30 * time.Minute, OutsideAgentPrefix: true},
		{Pair: pairs[2], RepoFullName: "acme/app", RepoID: 7, AccessDuration: 30 * time.Minute, OutsideAgentPrefix: true},
	}
	svc := &reviewRenderService{view: credservice.ApprovePageView{
		RequestID: "deadbeef", State: credservice.RequestPending, ExpiresIn: 5 * time.Minute,
		Identity: identity, Terms: "abcd", RequestNonce: "11223344", Pairs: pairs, PairViews: pairViews,
	}}
	request := renderTestUI(t, svc, nil)
	page := request(http.MethodGet, "/approve/deadbeef", nil)
	body := page.Body.String()
	expectPage(t, page, http.StatusOK, []string{
		`<h3 class="repo-sublist-heading">Write</h3>`,
		`<code class="branch-name"><bdi>main</bdi></code>`,
		`<span class="pill danger">Dangerous: Default Branch</span>`,
		`<code class="branch-name"><bdi>release/* delete</bdi></code>`,
		`<code class="branch-name"><bdi>tag:v* update</bdi></code>`,
	}, []string{`class="right-badge right-write"`})
	if strings.Count(body, `<code class="branch-name"><bdi>main</bdi></code>`) != 1 {
		t.Errorf("main branch should appear once in Write, got:\n%s", body)
	}
}

func TestBuildPermissionEntriesFailClosedAndRepoIDGrouping(t *testing.T) {
	t.Run("unexpected github target kind fails closed", func(t *testing.T) {
		badPair := grants.Pair{Permission: "github:contents:read", Target: grants.Target{Kind: grants.TargetBox, Box: "builder"}}
		svc := &reviewRenderService{view: credservice.ApprovePageView{
			RequestID: "cccccccc", State: credservice.RequestPending, ExpiresIn: 5 * time.Minute,
			Identity: testReviewIdentity(), Terms: "abcd", RequestNonce: "nonce-bad",
			Pairs:     []grants.Pair{badPair},
			PairViews: []credservice.ApprovePairView{{Pair: badPair, RepoFullName: "acme/app", RepoID: 1, AccessDuration: time.Hour}},
		}}
		request := renderTestUI(t, svc, nil)
		page := request(http.MethodGet, "/approve/cccccccc", nil)
		expectPage(t, page, http.StatusServiceUnavailable, []string{approvalTargetError}, []string{"approval_terms", "/continue"})
	})

	t.Run("distinct verified RepoIDs never share a group heading", func(t *testing.T) {
		p1 := grants.Pair{Permission: "github:contents:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}}
		p2 := grants.Pair{Permission: "github:pull-requests:write", Target: grants.Target{Kind: grants.TargetRepo, Owner: "Acme", Repo: "App"}}
		p3 := grants.Pair{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "app", Branch: "agent/a/x"}}
		svc := &reviewRenderService{view: credservice.ApprovePageView{
			RequestID: "dddddddd", State: credservice.RequestPending, ExpiresIn: 5 * time.Minute,
			Identity: testReviewIdentity(), Terms: "abcd", RequestNonce: "nonce-ids",
			Pairs: []grants.Pair{p1, p2, p3},
			PairViews: []credservice.ApprovePairView{
				{Pair: p1, RepoFullName: "acme/app", RepoID: 10, AccessDuration: time.Hour},
				{Pair: p2, RepoFullName: "Acme/App", RepoID: 20, AccessDuration: time.Hour},
				{Pair: p3, RepoFullName: "acme/app", RepoID: 10, AccessDuration: time.Hour},
			},
		}}
		request := renderTestUI(t, svc, nil)
		page := request(http.MethodGet, "/approve/dddddddd", nil)
		body := page.Body.String()
		expectPage(t, page, http.StatusOK, []string{
			"acme/app", "Acme/App",
			`<span class="term-inline">(ID 10)</span>`,
			`<span class="term-inline">(ID 20)</span>`,
			"agent/a/x", "Contents:Read", "PR:Write",
		}, nil)
		if got := strings.Count(body, `class="permission-row permission-group"`); got != 2 {
			t.Fatalf("rendered %d repo groups for 2 distinct RepoIDs, want 2\n%s", got, body)
		}
	})
}

func TestCollidingRepoNamesShowIDOnlyOnCollision(t *testing.T) {
	base := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	appRepo := grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}
	appBranch := grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "app", Branch: "agent/worker-01/fix"}
	otherRepo := grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "other"}

	t.Run("same agent with recreated repo shows IDs only for colliding name", func(t *testing.T) {
		svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
			Sessions: []credservice.SessionView{{
				ID: "auth-1", PrincipalID: "pid-1",
				Identity: credservice.IdentityView{Name: "worker-01", Client: "cli"},
				Grants: []credservice.GrantView{
					{
						ID: "gr-1", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
						AccessDuration: time.Hour, OwnedByActor: true,
						ReviewPairs: []credservice.ApprovePairView{{
							Pair: grants.Pair{Permission: "github:contents:read", Target: appRepo}, RepoFullName: "acme/app", RepoID: 1, AccessDuration: time.Hour,
						}},
					},
					{
						ID: "gr-2", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
						AccessDuration: time.Hour, OwnedByActor: true,
						ReviewPairs: []credservice.ApprovePairView{{
							Pair: grants.Pair{Permission: "github:contents:read", Target: appRepo}, RepoFullName: "acme/app", RepoID: 2, AccessDuration: time.Hour,
						}},
					},
					{
						ID: "gr-3", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
						AccessDuration: time.Hour, OwnedByActor: true,
						ReviewPairs: []credservice.ApprovePairView{{
							Pair: grants.Pair{Permission: "github:contents:write", Target: appBranch}, RepoFullName: "acme/app", RepoID: 2, AccessDuration: time.Hour,
						}},
					},
					{
						ID: "gr-4", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
						AccessDuration: time.Hour, OwnedByActor: true,
						ReviewPairs: []credservice.ApprovePairView{{
							Pair: grants.Pair{Permission: "github:contents:read", Target: otherRepo}, RepoFullName: "acme/other", RepoID: 99, AccessDuration: time.Hour,
						}},
					},
				},
			}},
		}}
		request := renderTestUI(t, svc, nil)
		page := request(http.MethodGet, "/", nil)
		expectPage(t, page, http.StatusOK, []string{
			`<span class="term-inline">(ID 1)</span>`,
			`<span class="term-inline">(ID 2)</span>`,
			`aria-label="Revoke GitHub Contents:Read acme/app (ID 1) for worker-01"`,
			`aria-label="Revoke GitHub Contents:Read acme/app (ID 2) for worker-01"`,
			`aria-label="Revoke GitHub Contents:Write acme/app@agent/worker-01/fix (ID 2) for worker-01"`,
			`aria-label="Revoke GitHub Contents:Read acme/other for worker-01"`,
		}, []string{"(ID 99)"})
	})

	t.Run("two agents with different repo IDs for same name show IDs", func(t *testing.T) {
		svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
			Sessions: []credservice.SessionView{
				{
					ID: "auth-1", PrincipalID: "pid-1",
					Identity: credservice.IdentityView{Name: "worker-01", Client: "cli"},
					Grants: []credservice.GrantView{{
						ID: "gr-1", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
						AccessDuration: time.Hour, OwnedByActor: true,
						ReviewPairs: []credservice.ApprovePairView{{
							Pair: grants.Pair{Permission: "github:contents:read", Target: appRepo}, RepoFullName: "acme/app", RepoID: 1, AccessDuration: time.Hour,
						}},
					}},
				},
				{
					ID: "auth-2", PrincipalID: "pid-2",
					Identity: credservice.IdentityView{Name: "worker-02", Client: "cli"},
					Grants: []credservice.GrantView{{
						ID: "gr-2", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
						AccessDuration: time.Hour, OwnedByActor: true,
						ReviewPairs: []credservice.ApprovePairView{{
							Pair: grants.Pair{Permission: "github:contents:read", Target: appRepo}, RepoFullName: "acme/app", RepoID: 2, AccessDuration: time.Hour,
						}},
					}},
				},
			},
		}}
		request := renderTestUI(t, svc, nil)
		expectPage(t, request(http.MethodGet, "/", nil), http.StatusOK, []string{
			`<span class="term-inline">(ID 1)</span>`,
			`<span class="term-inline">(ID 2)</span>`,
			`aria-label="Revoke GitHub Contents:Read acme/app (ID 1) for worker-01"`,
			`aria-label="Revoke GitHub Contents:Read acme/app (ID 2) for worker-02"`,
		}, nil)
	})

	t.Run("two agents sharing the same verified repo ID hide ID", func(t *testing.T) {
		svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
			Sessions: []credservice.SessionView{
				{
					ID: "auth-1", PrincipalID: "pid-1",
					Identity: credservice.IdentityView{Name: "worker-01", Client: "cli"},
					Grants: []credservice.GrantView{{
						ID: "gr-1", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
						AccessDuration: time.Hour, OwnedByActor: true,
						ReviewPairs: []credservice.ApprovePairView{{
							Pair: grants.Pair{Permission: "github:contents:read", Target: appRepo}, RepoFullName: "acme/app", RepoID: 42, AccessDuration: time.Hour,
						}},
					}},
				},
				{
					ID: "auth-2", PrincipalID: "pid-2",
					Identity: credservice.IdentityView{Name: "worker-02", Client: "cli"},
					Grants: []credservice.GrantView{{
						ID: "gr-2", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
						AccessDuration: time.Hour, OwnedByActor: true,
						ReviewPairs: []credservice.ApprovePairView{{
							Pair: grants.Pair{Permission: "github:contents:read", Target: appRepo}, RepoFullName: "acme/app", RepoID: 42, AccessDuration: time.Hour,
						}},
					}},
				},
			},
		}}
		request := renderTestUI(t, svc, nil)
		expectPage(t, request(http.MethodGet, "/", nil), http.StatusOK, []string{
			`aria-label="Revoke GitHub Contents:Read acme/app for worker-01"`,
			`aria-label="Revoke GitHub Contents:Read acme/app for worker-02"`,
		}, []string{"(ID 42)"})
	})
}

func TestPermissionGroupsRenderIcons(t *testing.T) {
	pairs := []grants.Pair{
		{Permission: "github:contents:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "repo"}},
		{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS}},
		{Permission: "hcloud:write", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod"}},
		{Permission: "hetzner:storage:read", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "backup"}},
		{Permission: "cloudflare:dns", Target: grants.Target{Kind: grants.TargetCloudflare, Cloudflare: "example.com"}},
		{Permission: "token:raw", Target: grants.Target{Kind: grants.TargetRawSecret, Secret: "deploy-key"}},
		{Permission: "token:use", Target: grants.Target{Kind: grants.TargetDestination, Secret: "api-key", Destination: "https://api.example.com"}},
		{Permission: "sign:commit"},
		{Permission: "ssh:builder:agent", Target: grants.Target{Kind: grants.TargetBox, Box: "builder"}},
	}
	pairs[1].Target.AWS.Template = "deploy"
	var pvs []credservice.ApprovePairView
	for _, p := range pairs {
		pv := credservice.ApprovePairView{Pair: p, AccessDuration: time.Hour}
		if githubpolicy.IsPermission(p.Permission) {
			pv.RepoFullName, pv.RepoID = "acme/repo", 1
		}
		if p.Target.Kind == grants.TargetCloudflare {
			pv.CloudflareResource = "zone-1"
		}
		pvs = append(pvs, pv)
	}
	svc := &reviewRenderService{view: credservice.ApprovePageView{
		RequestID: "eeeeeeee", State: credservice.RequestPending, ExpiresIn: 5 * time.Minute,
		Identity: testReviewIdentity(), Terms: "abcd", RequestNonce: "nonce-icons", Pairs: pairs, PairViews: pvs,
	}}
	request := renderTestUI(t, svc, nil)
	page := request(http.MethodGet, "/approve/eeeeeeee", nil)
	body := page.Body.String()
	wantIcons := []string{
		`data-icon="github"`,
		`data-icon="aws"`,
		`data-icon="hetzner"`,
		`data-icon="cloudflare"`,
		`data-icon="secret-raw"`,
		`data-icon="secret-api"`,
		`data-icon="sign"`,
		`data-icon="ssh"`,
	}
	wantLabels := []string{
		"GitHub", "AWS:Assume", "Hetzner Cloud:Write", "Hetzner Storage:Read",
		"Cloudflare:dns", "Secret:Raw", "Secret:Use", "Signing:Commit", "SSH:Shell as agent",
	}
	expectPage(t, page, http.StatusOK, append(wantIcons, wantLabels...), nil)
	if got := strings.Count(body, `class="group-icon"`); got != len(pairs) {
		t.Fatalf("rendered %d group icons for %d permission groups, want %d", got, len(pairs), len(pairs))
	}
	if strings.Count(body, `aria-hidden="true"`) < len(pairs) {
		t.Fatalf("every group icon must be aria-hidden")
	}
	// Fallback icon for unknown/unavailable permission is also non-empty and aria-hidden.
	fallback := string(permissionIcon(permissionIconKind("unknown:perm")))
	if !strings.Contains(fallback, `data-icon="generic"`) || !strings.Contains(fallback, `currentColor`) || !strings.Contains(fallback, `aria-hidden="true"`) {
		t.Fatalf("unexpected fallback icon: %s", fallback)
	}
}

func TestSessionsPageCollapsedGroupedAndRevokeForms(t *testing.T) {
	base := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	remOne := 1
	repo1 := grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "gateway"}
	repo2 := grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "infra"}
	branches := []string{
		"agent/worker-01/one",
		"agent/worker-01/two",
		"agent/worker-01/three",
		"agent/worker-01/four",
		"agent/worker-01/five",
		"agent/worker-01/six",
	}

	var a1Grants []credservice.GrantView
	mk1 := func(id string, p grants.Pair, repoName string, repoID int64) credservice.GrantView {
		return credservice.GrantView{
			ID: id, ApprovedBy: "approver-1", ApprovedAt: base, ExpiresAt: base.Add(12 * time.Hour),
			AccessDuration: 12 * time.Hour, Refreshable: true, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair: p, RepoFullName: repoName, RepoID: repoID, AccessDuration: 12 * time.Hour, Refresh: true,
			}},
		}
	}
	a1Grants = append(a1Grants,
		mk1("gr-read", grants.Pair{Permission: "github:contents:read", Target: repo1}, "acme/gateway", 101),
		mk1("gr-pr", grants.Pair{Permission: "github:pull-requests:read", Target: repo1}, "acme/gateway", 101),
	)
	for i, br := range branches {
		p := grants.Pair{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "gateway", Branch: br}}
		a1Grants = append(a1Grants, mk1("gr-br-"+string(rune('1'+i)), p, "acme/gateway", 101))
	}
	a1Grants = append(a1Grants, mk1("gr-sign", grants.Pair{Permission: "sign:commit"}, "", 0))

	awsPair := grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS}}
	awsPair.Target.AWS.Template = "deploy"
	rawPair := grants.Pair{Permission: "token:raw", Target: grants.Target{Kind: grants.TargetRawSecret, Secret: "webhook-key"}}

	a2Grants := []credservice.GrantView{
		{
			ID: "gr-a2-r1-main-w", ApprovedBy: "approver-1", ApprovedAt: base,
			ExpiresAt: base.Add(30 * time.Minute), AccessDuration: 30 * time.Minute, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair:         grants.Pair{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "gateway", Branch: "main"}},
				RepoFullName: "acme/gateway", RepoID: 101,
				AccessDuration:     30 * time.Minute,
				OutsideAgentPrefix: true, DefaultBranch: credservice.DefaultBranchConfirmedDefault,
			}},
		},
		{
			ID: "gr-a2-r1-main-tag", ApprovedBy: "approver-1", ApprovedAt: base,
			ExpiresAt: base.Add(30 * time.Minute), AccessDuration: 30 * time.Minute, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair:         grants.Pair{Permission: "github:contents:write", Target: grants.Target{Kind: grants.TargetRepoTag, Owner: "acme", Repo: "gateway", Tag: "v*"}},
				RepoFullName: "acme/gateway", RepoID: 101,
				AccessDuration: 30 * time.Minute,
			}},
		},
		{
			ID: "gr-a2-r2-read", AutoApproved: true, ApprovedBy: "policy:none", ApprovedAt: base,
			ExpiresAt: base.Add(time.Hour), AccessDuration: time.Hour,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair: grants.Pair{Permission: "github:contents:read", Target: repo2}, RepoFullName: "acme/infra", RepoID: 202,
				AccessDuration: time.Hour,
			}},
		},
		{
			ID: "gr-a2-aws", ApprovedBy: "approver-1", ApprovedAt: base,
			ExpiresAt: base.Add(time.Hour), AccessDuration: time.Hour, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair: awsPair, AccessDuration: time.Hour, AWSIPLocked: true, AWSSourceIPs: []string{"198.51.100.0/24"},
			}},
		},
		{
			ID: "gr-a2-raw", ApprovedBy: "approver-1", ApprovedAt: base,
			ExpiresAt: base.Add(15 * time.Minute), AccessDuration: 15 * time.Minute, OwnedByActor: true,
			ReviewPairs: []credservice.ApprovePairView{{
				Pair: rawPair, AccessDuration: 15 * time.Minute, MaxRedemptions: 1, RemainingRedemptions: &remOne,
			}},
		},
	}

	id1 := testReviewIdentity()
	id1.Name, id1.Client = "worker-01", "dev-laptop"
	id2 := testReviewIdentity()
	id2.Name, id2.Client = "release-02", "ci-runner"
	id3 := testReviewIdentity()
	id3.Name, id3.Client = "idle-03", "workstation"

	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
		Sessions: []credservice.SessionView{
			{ID: "auth-1", PrincipalID: "pid-1", Identity: id1, LastUsedAt: base.Add(-5 * time.Minute), AuthorityExpires: base.Add(12 * time.Hour), Grants: a1Grants},
			{ID: "auth-2", PrincipalID: "pid-2", Identity: id2, AuthorityExpires: base.Add(12 * time.Hour), Grants: a2Grants},
			{ID: "auth-3", PrincipalID: "pid-3", Identity: id3, AuthorityExpires: base.Add(3 * time.Hour), PendingRequests: 1},
		},
	}}
	request := renderTestUI(t, svc, nil)
	page := request(http.MethodGet, "/", nil)
	body := page.Body.String()

	// All 3 agents and their nested Details sections are collapsed by default.
	if got := strings.Count(body, `<details class="card agent">`); got != 3 {
		t.Fatalf("got %d collapsed agent details, want 3", got)
	}
	if got := strings.Count(body, `<details class="agent-details">`); got != 3 {
		t.Fatalf("got %d collapsed nested Details sections, want 3", got)
	}
	want := []string{
		// Summary lines (shared approver + expiry hoisted on Agent 1; soonest on Agent 2)
		`<span>9 grants · 1 repository</span>`,
		`<span class="pill">12h Idle</span><span>Expires 2026-12-09 21:00 UTC</span>`,
		`<span>5 grants · 2 repositories</span>`,
		`<span>Soonest expiry 2026-12-09 09:15 UTC</span>`,
		`<span>No active grants · 1 pending request</span>`,
		`<span>Ends by 2026-12-09 12:00 UTC</span>`,
		// Repo grouping & right badges & icons
		`data-icon="github"`, `data-icon="sign"`, `data-icon="aws"`, `data-icon="secret-raw"`,
		`<ul class="repo-rights compact">`,
		`<div class="right-badge right-read has-revoke"><span>Contents:Read</span>`,
		`<div class="right-badge right-pr has-revoke"><span>PR:Read</span>`,
		`<code class="branch-name"><bdi>tag:v*</bdi></code>`,
		`class="badge-revoke"`,
		`class="revoke-x"`,
		`title="Revoke GitHub Contents:Read acme/gateway for worker-01"`,
		`title="Revoke Signing:Commit for worker-01"`,
		`<h3 class="repo-sublist-heading">Write</h3>`,
		// Safety signals
		`<span class="pill danger">Dangerous: Default Branch</span>`,
		`tabindex="0" aria-describedby="unsafe-tip-1-4">Unsafe</span>`,
		`<span class="tip-body" role="tooltip" id="unsafe-tip-1-4">`,
		// Identity metadata nested inside collapsed <details><summary>Details</summary>
		`<summary>Details</summary>`, `<dt>SPKI Fingerprint</dt>`, `<dt>Enrolled</dt>`, `<dt>Last Seen</dt><dd>2026-12-09 08:55 UTC</dd>`,
		`<dt>Certificate Expires</dt>`, `<dt>Enrollment Expires</dt>`,
		// Agent-level End Current Access forms
		`name="principal_id" value="pid-1"`, `name="principal_id" value="pid-2"`, `name="principal_id" value="pid-3"`,
		`End Current Access for worker-01`, `End Current Access for release-02`, `End Current Access for idle-03`,
	}
	expectPage(t, page, http.StatusOK, want, []string{
		`<details class="card agent" open`,
		`<details class="agent-details" open`,
		`>Revoke</button>`,
		"Key Type", "Key type", "ML-DSA-65",
		`class="right-badge right-write"`,
	})

	// Shared lifetime and expiry for Agent 1 are rendered once in the summary, not repeated per row.
	if got := strings.Count(body, "12h Idle"); got != 1 {
		t.Fatalf("shared 12h Idle rendered %d times, want 1", got)
	}
	if got := strings.Count(body, "Expires 2026-12-09 21:00 UTC"); got != 1 {
		t.Fatalf("shared expiry rendered %d times, want 1", got)
	}

	// Every grant has a revoke form with its authority_id, grant_id, and CSRF token.
	csrf := extractCSRF(t, body)
	for _, g := range a1Grants {
		wantForm := `<form class="revoke-form" method="post" action="/revoke/grant"><input type="hidden" name="csrf_token" value="` + csrf + `"><input type="hidden" name="authority_id" value="auth-1"><input type="hidden" name="grant_id" value="` + g.ID + `">`
		if !strings.Contains(body, wantForm) {
			t.Errorf("missing revoke form for auth-1 grant %s", g.ID)
		}
	}
	for _, g := range a2Grants {
		wantForm := `<form class="revoke-form" method="post" action="/revoke/grant"><input type="hidden" name="csrf_token" value="` + csrf + `"><input type="hidden" name="authority_id" value="auth-2"><input type="hidden" name="grant_id" value="` + g.ID + `">`
		if !strings.Contains(body, wantForm) {
			t.Errorf("missing revoke form for auth-2 grant %s", g.ID)
		}
	}
}

func TestSessionsHoistingDifferingRowsAndUniformTagCSS(t *testing.T) {
	base := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	repo := grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}
	branchMain := grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "app", Branch: "main"}
	branchDev := grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "app", Branch: "agent/a/dev"}

	// Agent A: shared approver (alice) AND shared expiry (12h Idle, 21:00) + default branch write on main.
	agentA := credservice.SessionView{
		ID: "auth-a", PrincipalID: "pid-a",
		Identity: credservice.IdentityView{Name: "agent-uniform", Client: "cli"},
		Grants: []credservice.GrantView{
			{
				ID: "gr-a-read", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(12 * time.Hour),
				AccessDuration: 12 * time.Hour, Refreshable: true, OwnedByActor: true,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "github:contents:read", Target: repo}, RepoFullName: "acme/app", RepoID: 7,
					AccessDuration: 12 * time.Hour, Refresh: true,
				}},
			},
			{
				ID: "gr-a-main", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(12 * time.Hour),
				AccessDuration: 12 * time.Hour, Refreshable: true, OwnedByActor: true,
				ReviewPairs: []credservice.ApprovePairView{
					{Pair: grants.Pair{Permission: "github:contents:write", Target: branchMain}, RepoFullName: "acme/app", RepoID: 7, AccessDuration: 12 * time.Hour, Refresh: true, OutsideAgentPrefix: true, DefaultBranch: credservice.DefaultBranchConfirmedDefault},
				},
			},
		},
	}

	// Agent B: shared approver (alice), differing expiries (1h Fixed vs 15m Fixed).
	agentB := credservice.SessionView{
		ID: "auth-b", PrincipalID: "pid-b",
		Identity: credservice.IdentityView{Name: "agent-mixed-expiry", Client: "cli"},
		Grants: []credservice.GrantView{
			{
				ID: "gr-b-1", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
				AccessDuration: time.Hour, OwnedByActor: true,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "github:contents:write", Target: branchDev}, RepoFullName: "acme/app", RepoID: 7,
					AccessDuration: time.Hour,
				}},
			},
			{
				ID: "gr-b-2", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(15 * time.Minute),
				AccessDuration: 15 * time.Minute, OwnedByActor: true,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "sign:commit"}, AccessDuration: 15 * time.Minute,
				}},
			},
		},
	}

	// Agent C: shared expiry (2h Fixed, 11:00), differing approvers (bob vs Auto-Approved).
	agentC := credservice.SessionView{
		ID: "auth-c", PrincipalID: "pid-c",
		Identity: credservice.IdentityView{Name: "agent-mixed-approver", Client: "cli"},
		Grants: []credservice.GrantView{
			{
				ID: "gr-c-1", ApprovedBy: "bob", ApprovedAt: base, ExpiresAt: base.Add(2 * time.Hour),
				AccessDuration: 2 * time.Hour, OwnedByActor: true,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "github:contents:read", Target: repo}, RepoFullName: "acme/app", RepoID: 7,
					AccessDuration: 2 * time.Hour,
				}},
			},
			{
				ID: "gr-c-2", AutoApproved: true, ApprovedBy: "policy:none", ApprovedAt: base, ExpiresAt: base.Add(2 * time.Hour),
				AccessDuration: 2 * time.Hour, OwnedByActor: true,
				ReviewPairs: []credservice.ApprovePairView{{
					Pair: grants.Pair{Permission: "sign:commit"}, AccessDuration: 2 * time.Hour,
				}},
			},
		},
	}

	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
		Sessions: []credservice.SessionView{agentA, agentB, agentC},
	}}
	request := renderTestUI(t, svc, nil)
	page := request(http.MethodGet, "/", nil)
	body := page.Body.String()

	sections := strings.Split(body, `<details class="card agent">`)
	if len(sections) != 4 {
		t.Fatalf("got %d agent cards, want 3", len(sections)-1)
	}
	cardA, cardB, cardC := sections[1], sections[2], sections[3]

	// Agent A: approver and expiry hoisted once in summary, absent from rows; main shows Merge + Dangerous + single revoke-x.
	sumA, bodyA, _ := strings.Cut(cardA, `</summary>`)
	if !strings.Contains(sumA, `Approved by <code><bdi>alice</bdi></code>`) || !strings.Contains(sumA, `12h Idle`) || !strings.Contains(sumA, `Expires 2026-12-09 21:00 UTC`) {
		t.Errorf("agent A summary missing hoisted approver/expiry:\n%s", sumA)
	}
	if strings.Contains(bodyA, "Approved by") || strings.Contains(bodyA, "12h Idle") || strings.Contains(bodyA, "Expires 2026-12-09 21:00 UTC") {
		t.Errorf("agent A body repeated hoisted approver/expiry:\n%s", bodyA)
	}
	if !strings.Contains(bodyA, `<code class="branch-name"><bdi>main</bdi></code>`) ||
		!strings.Contains(bodyA, `<span class="pill danger">Dangerous: Default Branch</span>`) ||
		strings.Count(bodyA, `value="gr-a-main"`) != 1 {
		t.Errorf("agent A branch row missing pattern/Dangerous/revoke-x:\n%s", bodyA)
	}

	// Agent B: approver hoisted once in summary, absent from body; differing expiries shown inline in body.
	sumB, bodyB, _ := strings.Cut(cardB, `</summary>`)
	if !strings.Contains(sumB, `Approved by <code><bdi>alice</bdi></code>`) || !strings.Contains(sumB, `Soonest expiry 2026-12-09 09:15 UTC`) {
		t.Errorf("agent B summary missing hoisted approver / soonest expiry:\n%s", sumB)
	}
	if strings.Contains(bodyB, "Approved by") {
		t.Errorf("agent B body repeated shared approver:\n%s", bodyB)
	}
	if !strings.Contains(bodyB, `<span class="pill">1h Fixed</span>`) || !strings.Contains(bodyB, `<span class="term">Expires 2026-12-09 10:00 UTC</span>`) ||
		!strings.Contains(bodyB, `<span class="pill">15m Fixed</span>`) || !strings.Contains(bodyB, `<span class="term">Expires 2026-12-09 09:15 UTC</span>`) {
		t.Errorf("agent B differing expiries missing inline:\n%s", bodyB)
	}

	// Agent C: expiry hoisted once in summary, absent from body; differing approvers shown inline in body.
	sumC, bodyC, _ := strings.Cut(cardC, `</summary>`)
	if !strings.Contains(sumC, `2h Fixed`) || !strings.Contains(sumC, `Expires 2026-12-09 11:00 UTC`) || strings.Contains(sumC, "Approved by") {
		t.Errorf("agent C summary should hoist expiry only:\n%s", sumC)
	}
	if strings.Contains(bodyC, "2h Fixed") || strings.Contains(bodyC, "Expires 2026-12-09 11:00 UTC") {
		t.Errorf("agent C body repeated hoisted expiry:\n%s", bodyC)
	}
	if !strings.Contains(bodyC, `<span class="row-meta">Approved by <code><bdi>bob</bdi></code></span>`) ||
		!strings.Contains(bodyC, `<span class="row-meta">Auto-Approved</span>`) {
		t.Errorf("agent C differing approvers missing inline:\n%s", bodyC)
	}

	// Shared tag base in style.css enforces identical height across pills and right badges,
	// and badge-revoke meets the 24x24px (1.5rem) minimum target size without growing the tag.
	for _, cssWant := range []string{
		".pill,\n.right-badge {",
		"display: inline-flex;",
		"align-items: center;",
		"box-sizing: border-box;",
		"block-size: 1.5rem;",
		"line-height: 1;",
		".badge-revoke {",
		"width: 1.5rem;",
		"height: 1.5rem;",
		"margin-block: -1px;",
		"background-clip: padding-box;",
	} {
		if !strings.Contains(statusCSS, cssWant) {
			t.Errorf("style.css missing tag/target rule %q", cssWant)
		}
	}
	if badgeBlock, _, ok := strings.Cut(statusCSS[strings.Index(statusCSS, ".badge-revoke {"):], "}"); !ok ||
		!strings.Contains(badgeBlock, "width: 1.5rem;") || !strings.Contains(badgeBlock, "height: 1.5rem;") {
		t.Errorf(".badge-revoke must have a 1.5rem x 1.5rem (24x24px) hit area:\n%s", badgeBlock)
	}
}

func TestCollapsedAgentSummaryRiskMarkersAndMixedExpiry(t *testing.T) {
	base := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	mainBranch := grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "app", Branch: "main"}
	hetznerDanger := grants.Pair{Permission: "hcloud:dangerous", Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "prod"}}
	rawSecret := grants.Pair{Permission: "token:raw", Target: grants.Target{Kind: grants.TargetRawSecret, Secret: "deploy-key"}}
	signPair := grants.Pair{Permission: "sign:commit"}

	sessions := []credservice.SessionView{
		{
			ID: "auth-safe", PrincipalID: "pid-safe",
			Identity: credservice.IdentityView{Name: "safe-worker", Client: "cli"},
			Grants: []credservice.GrantView{{
				ID: "gr-safe", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
				AccessDuration: time.Hour, OwnedByActor: true,
				ReviewPairs: []credservice.ApprovePairView{{Pair: signPair, AccessDuration: time.Hour}},
			}},
		},
		{
			ID: "auth-default-unsafe", PrincipalID: "pid-du",
			Identity: credservice.IdentityView{Name: "release-worker", Client: "ci"},
			Grants: []credservice.GrantView{
				{
					ID: "gr-main", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(30 * time.Minute),
					AccessDuration: 30 * time.Minute, OwnedByActor: true,
					ReviewPairs: []credservice.ApprovePairView{{
						Pair: grants.Pair{Permission: "github:contents:write", Target: mainBranch}, RepoFullName: "acme/app", RepoID: 7,
						AccessDuration: 30 * time.Minute, OutsideAgentPrefix: true, DefaultBranch: credservice.DefaultBranchConfirmedDefault,
					}},
				},
				{
					ID: "gr-raw", ApprovedBy: "alice", ApprovedAt: base, Lifetime: "never", OwnedByActor: true,
					ReviewPairs: []credservice.ApprovePairView{{Pair: rawSecret, Lifetime: "never"}},
				},
			},
		},
		{
			ID: "auth-all-risks", PrincipalID: "pid-all",
			Identity: credservice.IdentityView{Name: "ops-worker", Client: "cli"},
			Grants: []credservice.GrantView{
				{
					ID: "gr-all-main", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(15 * time.Minute),
					AccessDuration: 15 * time.Minute, OwnedByActor: true,
					ReviewPairs: []credservice.ApprovePairView{{
						Pair: grants.Pair{Permission: "github:contents:write", Target: mainBranch}, RepoFullName: "acme/app", RepoID: 7,
						AccessDuration: 15 * time.Minute, OutsideAgentPrefix: true, DefaultBranch: credservice.DefaultBranchConfirmedDefault,
					}},
				},
				{
					ID: "gr-all-danger", ApprovedBy: "alice", ApprovedAt: base, Lifetime: "never", OwnedByActor: true,
					ReviewPairs: []credservice.ApprovePairView{{Pair: hetznerDanger, Lifetime: "never"}},
				},
				{
					ID: "gr-all-raw", ApprovedBy: "alice", ApprovedAt: base, Lifetime: "never", OwnedByActor: true,
					ReviewPairs: []credservice.ApprovePairView{{Pair: rawSecret, Lifetime: "never"}},
				},
			},
		},
	}

	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{Sessions: sessions}}
	request := renderTestUI(t, svc, nil)
	page := request(http.MethodGet, "/", nil)
	body := page.Body.String()

	sections := strings.Split(body, `<details class="card agent">`)
	if len(sections) != 4 {
		t.Fatalf("got %d agent cards, want 3", len(sections)-1)
	}
	sumSafe, _, _ := strings.Cut(sections[1], `</summary>`)
	sumDU, _, _ := strings.Cut(sections[2], `</summary>`)
	sumAll, _, _ := strings.Cut(sections[3], `</summary>`)

	if strings.Contains(sumSafe, `pill danger`) {
		t.Errorf("safe agent summary unexpectedly showed danger pills:\n%s", sumSafe)
	}
	for _, want := range []string{
		`<span class="pill danger">Default Branch</span>`,
		`<span class="pill danger">Unsafe</span>`,
		`Soonest expiry 2026-12-09 09:30 UTC · 1 grant has no expiry`,
	} {
		if !strings.Contains(sumDU, want) {
			t.Errorf("release-worker summary missing %q:\n%s", want, sumDU)
		}
	}
	if strings.Contains(sumDU, `<span class="pill danger">Dangerous</span>`) {
		t.Errorf("release-worker summary should not duplicate Dangerous pill for Default Branch alone:\n%s", sumDU)
	}
	for _, want := range []string{
		`<span class="pill danger">Default Branch</span>`,
		`<span class="pill danger">Dangerous</span>`,
		`<span class="pill danger">Unsafe</span>`,
		`Soonest expiry 2026-12-09 09:15 UTC · 2 grants have no expiry`,
	} {
		if !strings.Contains(sumAll, want) {
			t.Errorf("ops-worker summary missing %q:\n%s", want, sumAll)
		}
	}
}

func TestMultiPairAndUnavailableGrantRevokeLabels(t *testing.T) {
	base := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	repo := grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}

	t.Run("multi-pair grant names all pairs on every chip", func(t *testing.T) {
		svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
			Sessions: []credservice.SessionView{{
				ID: "auth-1", PrincipalID: "pid-1",
				Identity: credservice.IdentityView{Name: "worker-01", Client: "cli"},
				Grants: []credservice.GrantView{{
					ID: "gr-multi", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
					AccessDuration: time.Hour, OwnedByActor: true,
					ReviewPairs: []credservice.ApprovePairView{
						{Pair: grants.Pair{Permission: "github:contents:read", Target: repo}, RepoFullName: "acme/app", RepoID: 7, AccessDuration: time.Hour},
						{Pair: grants.Pair{Permission: "github:pull-requests:read", Target: repo}, RepoFullName: "acme/app", RepoID: 7, AccessDuration: time.Hour},
					},
				}},
			}},
		}}
		request := renderTestUI(t, svc, nil)
		page := request(http.MethodGet, "/", nil)
		body := page.Body.String()
		wantLabel := `Revoke grant: GitHub Contents:Read acme/app, GitHub PR:Read acme/app for worker-01`
		expectPage(t, page, http.StatusOK, []string{
			`<div class="right-badge right-read has-revoke"><span>Contents:Read</span>`,
			`<div class="right-badge right-pr has-revoke"><span>PR:Read</span>`,
			`aria-label="` + wantLabel + `"`,
			`title="` + wantLabel + `"`,
		}, []string{
			`aria-label="Revoke GitHub Contents:Read acme/app for worker-01"`,
			`aria-label="Revoke GitHub PR:Read acme/app for worker-01"`,
		})
		if got := strings.Count(body, `aria-label="`+wantLabel+`"`); got != 2 {
			t.Fatalf("got %d chips with multi-pair revoke label, want 2\n%s", got, body)
		}
	})

	t.Run("unavailable permission rows have distinct labels with short grant ID", func(t *testing.T) {
		svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{
			Sessions: []credservice.SessionView{{
				ID: "auth-1", PrincipalID: "pid-1",
				Identity: credservice.IdentityView{Name: "worker-01", Client: "cli"},
				Grants: []credservice.GrantView{
					{
						ID: "gr_11111111aaaaaaaaaaaaaaaa", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
						AccessDuration: time.Hour, OwnedByActor: true,
					},
					{
						ID: "gr_22222222bbbbbbbbbbbbbbbb", ApprovedBy: "alice", ApprovedAt: base, ExpiresAt: base.Add(time.Hour),
						AccessDuration: time.Hour, OwnedByActor: true,
						ReviewPairs: []credservice.ApprovePairView{{
							Pair: grants.Pair{Permission: "unknown:perm"}, AccessDuration: time.Hour,
						}},
					},
				},
			}},
		}}
		request := renderTestUI(t, svc, nil)
		expectPage(t, request(http.MethodGet, "/", nil), http.StatusOK, []string{
			`aria-label="Revoke Permission Details Unavailable (gr_11111111) for worker-01"`,
			`aria-label="Revoke Permission Details Unavailable (gr_22222222) for worker-01"`,
		}, []string{
			`aria-label="Revoke Permission Details Unavailable for worker-01"`,
		})
	})
}

func TestReviewGitHubPermissionWarningsAndOptions(t *testing.T) {
	withDefaultMain := credservice.WithGitHubRepoIdentityResolver(func(_ context.Context, slug string) (githubpolicy.RepoIdentity, error) {
		return githubpolicy.RepoIdentity{ID: githubrepo.ID(slug), DefaultBranch: "main"}, nil
	})

	runCase := func(t *testing.T, pairs []credservice.PairInput, approveWant, approveAbsent, sessionsWant, sessionsAbsent []string) {
		t.Helper()
		cfg := testStatusConfig()
		cfg.Capabilities = map[string]config.CapabilityConfig{
			"github-read": {
				Description: "Read code, pull requests, issues and CI runs.",
				Pairs: []string{
					"github:contents:read={repo}",
					"github:pull-requests:read={repo}",
					"github:issues:read={repo}",
					"github:actions:read={repo}",
				},
			},
		}
		cfg.CredentialGroups["all-github"] = []string{
			"github:contents:read acme/*",
			"github:pull-requests:read acme/*",
			"github:issues:read acme/*",
			"github:actions:read acme/*",
			"github:contents:write acme/*@* delete",
			"github:contents:write acme/*@tag:* delete update",
			"github:pull-requests:write acme/*",
			"github:full",
		}
		svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 10), withDefaultMain)
		if err != nil {
			t.Fatal(err)
		}
		defer svc.Close()

		id := newUIIdentity(t, svc)
		req, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
			Identity: id,
			Pairs:    pairs,
		})
		if err != nil {
			t.Fatal(err)
		}
		h := NewHandler(svc, &stubUIAuth{}, auditlog.New(io.Discard, 10), "gw1", WithBaseURL("https://ui.example"))
		w := httptest.NewRecorder()
		if err := h.createSession(w, "https://idp.example", idp.User{Sub: "approver-1", Username: "approver-1"}); err != nil {
			t.Fatal(err)
		}
		cookie := w.Result().Cookies()[0]
		get := func(path string) *httptest.ResponseRecorder {
			r := httptest.NewRequest(http.MethodGet, "https://ui.example"+path, nil)
			r.AddCookie(cookie)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, r)
			return rec
		}

		expectPage(t, get("/approve/"+req.RequestID), http.StatusOK, approveWant, approveAbsent)

		view, err := svc.ApprovePageView(t.Context(), req.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.ApproveRequest(approveCtx(t.Context(), view), req.RequestID, "approver-1", nil); err != nil {
			t.Fatal(err)
		}
		expectPage(t, get("/"), http.StatusOK, sessionsWant, sessionsAbsent)
	}

	t.Run("PR write warns about approval capability", func(t *testing.T) {
		want := []string{`<span class="right-badge right-pr">PR:Write</span>`, `Can approve pull requests.</span>`}
		absent := []string{`<span class="pill danger">Dangerous</span>`, `Pull Requests Write`, `as Baxter's GitHub account`}
		runCase(t,
			[]credservice.PairInput{{Permission: "github:pull-requests:write", Target: "acme/widgets"}},
			want, absent, want, absent,
		)
	})
	t.Run("GitHub token exposes a keyboard-accessible danger warning", func(t *testing.T) {
		want := []string{"GitHub:Full", `tabindex="0" aria-describedby="github-token-tip-`, `role="tooltip" id="github-token-tip-`, "Gives full access to everything Baxter’s GitHub token can reach, as that account."}
		runCase(t, []credservice.PairInput{{Permission: "github:full"}}, want, nil, want, nil)
	})

	t.Run("wildcard reaching default branch names default branch", func(t *testing.T) {
		approveWant := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>m*</bdi></code>`, `<span class="pill danger">Dangerous</span>`, `Pattern can match the default branch (<code>main</code>).`}
		sessionsWant := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>m*</bdi></code>`, `<span class="pill danger">Dangerous</span>`}
		absent := []string{`Default branch of this repository.`}
		runCase(t,
			[]credservice.PairInput{{Permission: "github:contents:write", Target: "acme/widgets@m*"}},
			approveWant, absent, sessionsWant, absent,
		)
	})

	t.Run("foreign agent branch names owning agent", func(t *testing.T) {
		want := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<span class="pill danger">Dangerous</span>`, `Branch belongs to agent <code><bdi>other-2</bdi></code>.`}
		runCase(t,
			[]credservice.PairInput{{Permission: "github:contents:write", Target: "acme/widgets@agent/other-2/*"}},
			want, nil, want, nil,
		)
	})

	t.Run("branch delete option shows delete warning", func(t *testing.T) {
		want := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<span class="pill danger">Dangerous</span>`, `Allows deleting matching branches.`}
		absent := []string{`Allows overwriting existing tags.`}
		runCase(t,
			[]credservice.PairInput{{Permission: "github:contents:write", Target: "acme/widgets@release/* delete"}},
			want, absent, want, absent,
		)
	})

	t.Run("tag write shows delete and update options", func(t *testing.T) {
		want := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<span class="pill danger">Dangerous</span>`, `<code class="branch-name"><bdi>tag:v* delete update</bdi></code>`, `Allows deleting matching tags.`, `Allows overwriting existing tags.`}
		absent := []string{`Default branch of this repository.`}
		runCase(t,
			[]credservice.PairInput{{Permission: "github:contents:write", Target: "acme/widgets@tag:v* delete update"}},
			want, absent, want, absent,
		)
	})

	t.Run("immutable tag create shows neither Dangerous pill nor delete/update warnings", func(t *testing.T) {
		want := []string{`<h3 class="repo-sublist-heading">Write</h3>`, `<code class="branch-name"><bdi>tag:v*</bdi></code>`}
		absent := []string{`<span class="pill danger">Dangerous</span>`, `Allows deleting matching tags.`, `Allows overwriting existing tags.`}
		runCase(t,
			[]credservice.PairInput{{Permission: "github:contents:write", Target: "acme/widgets@tag:v*"}},
			want, absent, want, absent,
		)
	})

	t.Run("github-read capability expands to all four read rows", func(t *testing.T) {
		want := []string{
			`<bdi>github-read</bdi>`,
			`<summary>Show permissions</summary>`,
			`Actions:Read`,
			`Contents:Read`,
			`Issues:Read`,
			`PR:Read`,
		}
		absent := []string{`Can approve pull requests`, `<span class="pill danger">Dangerous</span>`}
		runCase(t,
			[]credservice.PairInput{{Permission: "github-read", Target: "acme/widgets"}},
			want, absent, want, absent,
		)
	})
}

func TestApprovalPageInvalidatesWhenRawBudgetSpent(t *testing.T) {
	cfg := testStatusConfig()
	cfg.Secrets = map[string]secretpolicy.SecretConfig{
		"deploy": {Value: secret.New("secret-val"), Raw: true},
	}
	cfg.CredentialGroups["raw-auto"] = []string{"token:raw deploy"}
	cfg.Access["raw-auto"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(3))}
	cfg.CredentialGroups["raw-manual"] = []string{"token:raw deploy"}
	cfg.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}

	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	peerReq, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)
	ctx := t.Context()
	identity, err := mgr.Admit(peerReq)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}

	if _, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{
		Identity:       identity,
		Lifetime:       "never",
		MaxRedemptions: new(3),
		Pairs:          []credservice.PairInput{{Permission: "token:raw", Target: "deploy"}},
	}); err != nil {
		t.Fatalf("initial auto raw request: %v", err)
	}
	pend, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{
		Identity:       identity,
		Lifetime:       "never",
		MaxRedemptions: new(5),
		Pairs:          []credservice.PairInput{{Permission: "token:raw", Target: "deploy"}},
	})
	if err != nil || pend.Status != credservice.RequestPending {
		t.Fatalf("pending raw extension: %+v, %v", pend, err)
	}

	request := renderTestUI(t, mgr, nil)
	path := "/approve/" + pend.RequestID
	initial := request(http.MethodGet, path, nil)
	expectPage(t, initial, http.StatusOK, []string{
		"Redemption Limit 5",
		"Extends existing grant (3 remaining)",
	}, nil)
	staleForm := statusform.Approval(t, initial.Body.String())

	// Spend 1 redemption on the existing raw grant via the agent HTTP API.
	redeemReq := httptest.NewRequestWithContext(ctx, http.MethodPost, enrolled.Origin+"/gw/v1/raw/redeem",
		strings.NewReader(`{"items":[{"secret":"deploy","max_value_bytes":32}],"available_value_bytes":32}`))
	redeemReq.TLS = peerReq.TLS
	redeemRec := httptest.NewRecorder()
	mgr.AgentHandler().ServeHTTP(redeemRec, redeemReq)
	if redeemRec.Code != http.StatusOK {
		t.Fatalf("raw redeem status = %d body = %s", redeemRec.Code, redeemRec.Body.String())
	}

	// Submitting the stale form fails with 409 and re-renders the updated remaining count.
	conflict := request(http.MethodPost, path+"/continue", staleForm)
	expectPage(t, conflict, http.StatusConflict, []string{
		approvalTermsChanged,
		"Redemption Limit 5",
		"Extends existing grant (2 remaining)",
	}, nil)

	// Approving the refreshed form succeeds.
	freshForm := statusform.Approval(t, conflict.Body.String())
	ok := request(http.MethodPost, path+"/continue", freshForm)
	expectPage(t, ok, http.StatusOK, []string{"<h1>Access Approved</h1>"}, nil)
}

func TestReviewAgentsProjects(t *testing.T) {
	base := time.Date(2026, 12, 9, 9, 0, 0, 0, time.UTC)
	id := testReviewIdentity()
	id.Name, id.Client = "worker-01", "dev-laptop"
	var gs []credservice.GrantView
	for i, perm := range []string{"github:projects:read", "github:projects:write"} {
		pair, err := grants.ParsePair(perm, fmt.Sprintf("Acme/%d", i+1), nil)
		if err != nil {
			t.Fatal(err)
		}
		gs = append(gs, credservice.GrantView{ID: fmt.Sprintf("gr-%d", i), ApprovedAt: base, ExpiresAt: base.Add(12 * time.Hour), ApprovedBy: "approver-1", AccessDuration: 12 * time.Hour, OwnedByActor: true, ReviewPairs: []credservice.ApprovePairView{{Pair: pair, AccessDuration: 12 * time.Hour}}})
	}
	svc := &reviewRenderService{snapshot: credservice.StatusSnapshot{Sessions: []credservice.SessionView{{ID: "auth-1", PrincipalID: "pid-1", Identity: id, AuthorityExpires: base.Add(12 * time.Hour), Grants: gs}}}}
	page := renderTestUI(t, svc, nil)(http.MethodGet, "/", nil)
	expectPage(t, page, http.StatusOK, []string{"GitHub Projects:Read", "GitHub Projects:Write", "acme/1", "acme/2", "Revoke GitHub Projects:Read acme/1", "Revoke GitHub Projects:Write acme/2"}, nil)
}
