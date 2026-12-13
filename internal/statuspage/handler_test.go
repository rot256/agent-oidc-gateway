package statuspage

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/statusform"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

type stubUIAuth struct {
	mu            sync.Mutex
	lastState     string
	lastNonce     string
	lastChallenge string
	lastRedirect  string
	sub           string
	username      string
	groups        []string
	failExchange  bool
}

func (u *stubUIAuth) Issuer() string {
	return "https://idp.example.com"
}

func (u *stubUIAuth) LoginAuthorizeURL(_ context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	u.mu.Lock()
	u.lastState = state
	u.lastNonce = nonce
	u.lastChallenge = codeChallenge
	u.lastRedirect = redirectURI
	u.mu.Unlock()
	return "https://idp.example.com/authorize?client_id=gateway-gw1&scope=openid&state=" + url.QueryEscape(state), nil
}

func (u *stubUIAuth) ExchangeAndVerifyUser(_ context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.failExchange || code == "" {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	if redirectURI != u.lastRedirect || expectedNonce != u.lastNonce {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != u.lastChallenge {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	sub := u.sub
	if sub == "" {
		sub = "approver-1"
	}
	username := u.username
	if username == "" {
		username = sub
	}
	return idp.User{Sub: sub, Username: username, Groups: append([]string(nil), u.groups...)}, nil
}

func newStatusTLSServer(t *testing.T, h http.Handler) (*httptest.Server, *http.Client) {
	t.Helper()
	ts := httptest.NewTLSServer(h)
	t.Cleanup(ts.Close)
	client := ts.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return ts, client
}

func extractCSRF(t *testing.T, htmlBody string) string {
	t.Helper()
	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := re.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("csrf_token not found in HTML:\n%s", htmlBody)
	}
	return m[1]
}

func approveCtx(ctx context.Context, view *credservice.ApprovePageView) context.Context {
	return credservice.WithApprovalTerms(credservice.WithRequestNonce(ctx, view.RequestNonce), view.Terms)
}

// signIn performs the real /login -> POST /login -> /login/callback flow and
// returns the verified __Host-gw_session cookie.
func signIn(t *testing.T, client *http.Client, baseURL string, auth *stubUIAuth) *http.Cookie {
	t.Helper()
	resp, err := client.Get(baseURL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login = %d, want 200", resp.StatusCode)
	}
	if rp := resp.Header.Get("Referrer-Policy"); rp != "same-origin" {
		t.Fatalf("Referrer-Policy = %q, want same-origin", rp)
	}
	body := string(bodyBytes)
	if strings.Contains(body, "style=") || strings.Contains(body, "<script") {
		t.Fatalf("login page must not contain inline styles or scripts")
	}
	if strings.Contains(body, "<img") || strings.Contains(body, "Peter van de Velde") || !strings.Contains(body, "gw1") {
		t.Fatalf("unexpected login page: %s", body)
	}
	csrf := extractCSRF(t, body)
	var loginCSRFCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == loginCSRFCookieName {
			loginCSRFCookie = c
			break
		}
	}
	if loginCSRFCookie == nil {
		t.Fatalf("missing %s cookie on GET /login", loginCSRFCookieName)
	}

	reqStart, _ := http.NewRequest(http.MethodPost, baseURL+"/login",
		strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	reqStart.AddCookie(loginCSRFCookie)
	reqStart.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqStart.Header.Set("Origin", baseURL)
	resp, err = client.Do(reqStart)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, want 303", resp.StatusCode)
	}
	var loginTxCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == loginTxCookieName {
			loginTxCookie = c
			break
		}
	}
	if loginTxCookie == nil {
		t.Fatalf("missing %s cookie on POST /login", loginTxCookieName)
	}
	if !loginTxCookie.Secure || !loginTxCookie.HttpOnly || loginTxCookie.SameSite != http.SameSiteLaxMode || loginTxCookie.Path != "/" {
		t.Fatalf("login tx cookie attributes invalid: %+v", loginTxCookie)
	}

	auth.mu.Lock()
	state := auth.lastState
	redirectURI := auth.lastRedirect
	auth.mu.Unlock()
	if !strings.HasPrefix(redirectURI, "https://") {
		t.Fatalf("login redirect_uri must use https://, got %q", redirectURI)
	}
	reqCB, _ := http.NewRequest(http.MethodGet, baseURL+"/login/callback?state="+url.QueryEscape(state)+"&code=login-code-ok", nil)
	reqCB.AddCookie(loginTxCookie)
	resp, err = client.Do(reqCB)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET /login/callback = %d, want 303", resp.StatusCode)
	}

	var sessCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
			break
		}
	}
	if sessCookie == nil {
		t.Fatalf("missing %s cookie after login callback", sessionCookieName)
	}
	if !sessCookie.Secure || !sessCookie.HttpOnly || sessCookie.SameSite != http.SameSiteLaxMode || sessCookie.Path != "/" {
		t.Fatalf("cookie attributes invalid: %+v", sessCookie)
	}
	return sessCookie
}

func testStatusConfig() *config.Config {
	return &config.Config{
		Instance: "gw1",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:       "https://idp.example.com",
			ClientID:     "gateway-gw1",
			ClientSecret: secret.New("do-not-leak-client-secret"),
		},
		CredentialGroups: map[string][]string{
			"all-github": {"github:* *"},
			"boxes":      {"ssh:*"},
			"secrets":    {"token:use *"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"all-github":               {Principals: []string{"user:approver-1"}},
			"boxes":                    {Principals: []string{"user:approver-1"}},
			"secrets":                  {Principals: []string{"user:approver-1"}},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		GitHub: githubpolicy.GitHubConfig{
			Token: secret.New("do-not-leak-github-token"),
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"openai": {
				Value:        secret.New("do-not-leak-openai-key"),
				Destinations: []string{"https://api.openai.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box1": {
				Host:     "box1.example.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]sshpolicy.BoxAccountConfig{"agent": {Key: secret.New("do-not-leak-box-key")}},
			},
		},
		LoadedAt: time.Now().UTC(),
	}
}

func TestUILoginApproveSessionsLogRevokeAndLogout(t *testing.T) {
	uiAuth := &stubUIAuth{}
	log := auditlog.New(&bytes.Buffer{}, 50)
	cfg := testStatusConfig()
	cfg.CredentialGroups["all-github"] = append(cfg.CredentialGroups["all-github"], "github:contents:write acme/*@*")
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	identity := newUIIdentity(t, svc)
	ownBranch := identity.BranchPrefix().String() + "work"
	res, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Identity: identity,
		Pairs: []credservice.PairInput{
			{Permission: "github:contents:write", Target: "acme/infra@" + ownBranch},
			{Permission: "github:contents:read", Target: "acme/private-notes"},
			{Permission: "token:use", Target: "https://api.openai.com"},
		},
	})
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}

	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))

	// 0. Removed login artwork is unavailable.
	resp, err := client.Get(ts.URL + "/static/bastion-bg.jpg")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("removed painting returned %d, want 404", resp.StatusCode)
	}

	// 1. Unauthenticated requests to /, /log, /approve/<id>, and POST /revoke/all are gated.
	for _, p := range []string{"/", "/log", "/approve/" + res.RequestID} {
		r, _ := client.Get(ts.URL + p)
		r.Body.Close()
		if r.StatusCode != http.StatusSeeOther || !strings.HasPrefix(r.Header.Get("Location"), "/login") {
			t.Fatalf("unauthenticated GET %s = %d loc=%q, want 303 -> /login", p, r.StatusCode, r.Header.Get("Location"))
		}
	}
	reqUnauthPost, _ := http.NewRequest(http.MethodPost, ts.URL+"/revoke/all", nil)
	r, _ := client.Do(reqUnauthPost)
	r.Body.Close()
	if r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauthenticated POST /revoke/all = %d, want 401", r.StatusCode)
	}

	// 2. Sign in via OIDC PKCE flow.
	cookie := signIn(t, client, ts.URL, uiAuth)

	doGet := func(path string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.AddCookie(cookie)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}
	doPost := func(path string, form url.Values, origin string) (*http.Response, string) {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(form.Encode()))
		req.AddCookie(cookie)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp, string(b)
	}

	// 3. Sessions page MUST NOT list pending requests.
	resp, sessHTML := doGet("/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(sessHTML, res.RequestID) || strings.Contains(sessHTML, "Pending") {
		t.Errorf("sessions page must never list pending requests")
	}

	// 4. The review shows the exact permissions and approves directly on POST.
	resp, apHTML := doGet("/approve/" + res.RequestID)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /approve = %d, want 200", resp.StatusCode)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("missing CSP header: %q", csp)
	}
	if strings.Contains(apHTML, "style=") {
		t.Errorf("approve page must not contain inline styles")
	}
	wantScript := `<script defer src="` + countdownAssetURL + `"></script>`
	if strings.Count(apHTML, "<script") != 1 || !strings.Contains(apHTML, wantScript) {
		t.Errorf("approve page must load only the deferred countdown script, no inline scripts")
	}
	for _, want := range []string{"<h1>Approve Access</h1>", "acme/infra", ownBranch, "api.openai.com", ">Approve</button>", ">Decline</button>"} {
		if !strings.Contains(apHTML, want) {
			t.Errorf("approve page missing %q", want)
		}
	}

	approval := statusform.Approval(t, apHTML)
	resp, _ = doPost("/approve/"+res.RequestID+"/continue", approval, "https://evil.example")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("continue with bad Origin = %d, want 403", resp.StatusCode)
	}
	resp, doneHTML := doPost("/approve/"+res.RequestID+"/continue", approval, ts.URL)
	if resp.StatusCode != http.StatusOK || !strings.Contains(doneHTML, `<h1>Access Approved</h1>`) {
		t.Fatalf("continue failed: status=%d body=%s", resp.StatusCode, doneHTML)
	}

	// 5. Old /callback route is gone (404 when authenticated).
	respCB, _ := doGet("/callback?state=any&code=any")
	if respCB.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /callback = %d, want 404 (approval callback removed)", respCB.StatusCode)
	}

	// 6. Log page escapes agent strings and never renders them as links.
	log.Info("github_tool_call", "payload", "private-provider-target")
	log.Info("ui_logout", "sub", `<script>alert("xss")</script> https://evil.example`)
	resp, logHTML := doGet("/log")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /log = %d, want 200", resp.StatusCode)
	}
	if strings.Contains(logHTML, "private-provider-target") {
		t.Fatal("log rendered an attribute outside the allowlist")
	}
	if !strings.Contains(logHTML, "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;") {
		t.Errorf("log page failed to HTML-escape script payload")
	}

	// 7. Sessions page shows live grant without secrets and enforces POST+CSRF+Origin on revokes.
	resp, sessHTML = doGet("/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", resp.StatusCode)
	}
	for _, s := range []string{cfg.IDP.ClientSecret.Reveal(), cfg.GitHub.Token.Reveal(), cfg.Secrets["openai"].Value.Reveal()} {
		if strings.Contains(sessHTML, s) {
			t.Errorf("secret %q leaked into sessions page", s)
		}
	}
	csrf := extractCSRF(t, sessHTML)
	snap, _ := svc.StatusSnapshot(context.Background())
	sid := snap.Sessions[0].ID
	gid := snap.Sessions[0].Grants[0].ID

	resp, _ = doGet("/revoke/grant")
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /revoke/grant = %d, want 405", resp.StatusCode)
	}
	form := url.Values{"csrf_token": {csrf}, "authority_id": {sid}, "grant_id": {gid}}
	resp, _ = doPost("/revoke/grant", form, "")
	if resp.StatusCode != http.StatusForbidden {
		t.Errorf("POST without Origin = %d, want 403", resp.StatusCode)
	}
	resp, _ = doPost("/revoke/grant", form, ts.URL)
	if resp.StatusCode != http.StatusSeeOther {
		t.Errorf("valid POST /revoke/grant = %d, want 303", resp.StatusCode)
	}

	// 8. Logout drops the session cookie so subsequent GET / redirects to /login.
	resp, sessHTML = doGet("/")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET / before logout = %d, want 200", resp.StatusCode)
	}
	logoutCSRF := extractCSRF(t, sessHTML)
	resp, _ = doPost("/logout", url.Values{"csrf_token": {logoutCSRF}}, ts.URL)
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("logout failed: status=%d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}
	resp, _ = doGet("/")
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("after logout, old cookie still accepted: status=%d", resp.StatusCode)
	}
}

type mockLockableService struct {
	locked              bool
	pass                string
	allowEmptyPass      bool
	lastUnlockInput     config.UnlockInput
	ageKey              string
	plan                *config.UnlockPlan
	statusSnapshotCalls int
	stored              []credservice.StoredSecretView
	storedDeletes       []storedDeleteCall
}

type storedDeleteCall struct{ creatorID, id, actor string }

func (m *mockLockableService) StoredSecrets(context.Context) ([]credservice.StoredSecretView, error) {
	if m.locked {
		return nil, credservice.ErrLocked
	}
	return m.stored, nil
}

func (m *mockLockableService) DeleteStoredSecrets(_ context.Context, creatorID, id, actor string, _ []string) (int, error) {
	if !m.CanRevokeAll(actor, nil) {
		return 0, credservice.ErrNotAuthorized
	}
	m.storedDeletes = append(m.storedDeletes, storedDeleteCall{creatorID, id, actor})
	return 1, nil
}

func (m *mockLockableService) IsLocked() bool                          { return m.locked }
func (m *mockLockableService) HasUnlock() bool                         { return true }
func (m *mockLockableService) UnlockPlan() *config.UnlockPlan          { return m.plan }
func (m *mockLockableService) CanAccessUI(sub string, _ []string) bool { return sub == "approver-1" }
func (m *mockLockableService) CanUnlock(sub string, _ []string) bool   { return sub == "approver-1" }
func (m *mockLockableService) CanViewSessions(sub string, _ []string) bool {
	return sub == "approver-1"
}
func (m *mockLockableService) CanRevokeAll(sub string, _ []string) bool { return sub == "approver-1" }
func (m *mockLockableService) CanApprovePair(string, []string, grants.Pair) bool {
	return false
}
func (m *mockLockableService) Unlock(_ context.Context, in config.UnlockInput) error {
	m.lastUnlockInput = in
	if !m.locked {
		return credservice.ErrAlreadyUnlocked
	}
	if (in.HasPassphrase && ((m.allowEmptyPass && in.Passphrase.IsEmpty()) || (m.pass != "" && in.Passphrase.Reveal() == m.pass))) ||
		(m.ageKey != "" && in.AgeSecretKey.Reveal() == m.ageKey) {
		m.locked = false
		return nil
	}
	return errors.New("bad unlock credential")
}
func (m *mockLockableService) StatusSnapshot(_ context.Context) (*credservice.StatusSnapshot, error) {
	m.statusSnapshotCalls++
	if m.locked {
		return nil, credservice.ErrLocked
	}
	return &credservice.StatusSnapshot{Instance: "gw1", GeneratedAt: time.Now().UTC()}, nil
}
func (m *mockLockableService) ReviewRequest(context.Context, string, string, []string) (*credservice.ApprovePageView, error) {
	return nil, credservice.ErrLocked
}
func (m *mockLockableService) ApproveRequest(context.Context, string, string, []string) (*credservice.ApproveRequestResult, error) {
	return nil, credservice.ErrLocked
}
func (m *mockLockableService) DeclineRequest(context.Context, string, string, []string) error {
	return credservice.ErrLocked
}
func (m *mockLockableService) RevokeGrant(context.Context, string, string, string, []string) error {
	return nil
}
func (m *mockLockableService) RevokeSession(context.Context, string, string, []string) error {
	return nil
}
func (m *mockLockableService) RevokeIdentity(context.Context, string, string, []string) error {
	return nil
}
func (m *mockLockableService) RevokeAll(context.Context, string, []string) (int, error) {
	return 0, nil
}
func (m *mockLockableService) Close() error { return nil }

func TestUnlockPage_RequiresUILoginAndUnlocksWithAgeKey(t *testing.T) {
	svc := &mockLockableService{
		locked: true,
		pass:   "unlock-secret",
		ageKey: "AGE-SECRET-KEY-1TEST",
		plan: &config.UnlockPlan{
			Threshold: 2,
			Groups: []config.KeyGroupStatus{
				{Index: 1, Satisfied: true},
				{Index: 2, Satisfied: false},
			},
			AcceptsPassphrase: true,
			AcceptsAgeKey:     true,
		},
	}
	uiAuth := &stubUIAuth{}
	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, auditlog.New(&bytes.Buffer{}, 20), "gw1"))

	// While locked, unauthenticated GET / redirects to /login (login works while locked!).
	resp, err := client.Get(ts.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || resp.Header.Get("Location") != "/login" {
		t.Fatalf("unauthenticated locked GET / = %d loc=%q, want 303 -> /login", resp.StatusCode, resp.Header.Get("Location"))
	}

	cookie := signIn(t, client, ts.URL, uiAuth)

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	req.AddCookie(cookie)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	body := string(bodyBytes)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("authenticated locked GET / = %d, want 200", resp.StatusCode)
	}
	for _, want := range []string{"Key Groups (1 of 2 Required)", "Group 1", "Ready", "Group 2", "Key Missing", `<label for="passphrase">`, `<label for="age_key">`, `class="button primary full"`} {
		if !strings.Contains(body, want) {
			t.Errorf("unlock page missing %q", want)
		}
	}
	csrf := extractCSRF(t, body)

	// Wrong passphrase stays locked.
	reqWrong, _ := http.NewRequest(http.MethodPost, ts.URL+"/unlock", strings.NewReader(url.Values{
		"csrf_token": {csrf},
		"passphrase": {"wrong"},
	}.Encode()))
	reqWrong.AddCookie(cookie)
	reqWrong.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqWrong.Header.Set("Origin", ts.URL)
	resp, _ = client.Do(reqWrong)
	wrongBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden || !svc.IsLocked() {
		t.Fatalf("wrong passphrase failed to stay locked: status=%d locked=%v", resp.StatusCode, svc.IsLocked())
	}
	csrf2 := extractCSRF(t, string(wrongBody))

	// Correct pasted age key unlocks and transitions to ready.
	reqAge, _ := http.NewRequest(http.MethodPost, ts.URL+"/unlock", strings.NewReader(url.Values{
		"csrf_token": {csrf2},
		"age_key":    {"AGE-SECRET-KEY-1TEST"},
	}.Encode()))
	reqAge.AddCookie(cookie)
	reqAge.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqAge.Header.Set("Origin", ts.URL)
	resp, _ = client.Do(reqAge)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || svc.IsLocked() {
		t.Fatalf("unlock via pasted age key failed: status=%d locked=%v", resp.StatusCode, svc.IsLocked())
	}

	reqReady, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqReady.AddCookie(cookie)
	resp, _ = client.Do(reqReady)
	readyBody, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(readyBody), "<h1>Active Agents</h1>") {
		t.Fatalf("expected Sessions page after unlock, got status=%d", resp.StatusCode)
	}
}

func TestSanitizeNextPath_RejectsOpenRedirects(t *testing.T) {
	cases := []struct {
		raw         string
		allowUnlock bool
		want        string
	}{
		{"", false, "/"},
		{"/", false, "/"},
		{"/log", false, "/log"},
		{"/unlock", false, "/"},
		{"/unlock", true, "/unlock"},
		{"/approve/ab234567", false, "/approve/ab234567"},
		{"/approve/deadbeef", false, "/approve/deadbeef"},
		{"/approve/" + strings.Repeat("a", 64), true, "/"},
		{"/approve/deadbeef0123", false, "/"},
		{"/approve/ABCDEFGH", true, "/"},
		{"/approve/abc0defg", true, "/"},
		{"/approve/abc1defg", true, "/"},
		{"/approve/abc8defg", true, "/"},
		{"/approve/abc9defg", true, "/"},
		{"/approve/abcdefg", true, "/"},
		{"/approve/abcdefghi", true, "/"},
		{"//evil.example", true, "/"},
		{`/\evil.example`, true, "/"},
		{"/\t/evil.example", true, "/"},
		{"/approve/ab234567?next=https://evil.example", true, "/"},
		{"/approve/ab234567#frag", true, "/"},
		{"/approve/not-hex!", true, "/"},
		{"/approve/ab234567/continue", true, "/"},
		{"https://evil.example/log", true, "/"},
		{"/login", true, "/"},
		{"/logout", true, "/"},
	}
	for _, tc := range cases {
		if got := sanitizeNextPath(tc.raw, tc.allowUnlock); got != tc.want {
			t.Errorf("sanitizeNextPath(%q, %v) = %q, want %q", tc.raw, tc.allowUnlock, got, tc.want)
		}
	}
}

func TestCSRFBindingAndLoginStateReplayProtection(t *testing.T) {
	uiAuth := &stubUIAuth{}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))

	// 1. /unlock returns 404 when HasUnlock() == false.
	cookieA := signIn(t, client, ts.URL, uiAuth)
	cookieB := signIn(t, client, ts.URL, uiAuth)

	reqUnlockGet, _ := http.NewRequest(http.MethodGet, ts.URL+"/unlock", nil)
	reqUnlockGet.AddCookie(cookieA)
	resp, _ := client.Do(reqUnlockGet)
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /unlock with HasUnlock()==false = %d, want 404", resp.StatusCode)
	}

	// 2. Unauthenticated POSTs to all protected routes return 401.
	for _, path := range []string{"/revoke/all", "/revoke/identity", "/revoke/grant", "/approve/deadbeef/continue", "/approve/deadbeef/decline", "/unlock", "/logout"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+path, nil)
		r, _ := client.Do(req)
		r.Body.Close()
		if r.StatusCode != http.StatusUnauthorized {
			t.Errorf("unauthenticated POST %s = %d, want 401", path, r.StatusCode)
		}
	}

	// 3. CSRF token bound to Session A MUST fail (403) on Session B, missing, wrong, and replayed.
	reqGetA, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqGetA.AddCookie(cookieA)
	respA, _ := client.Do(reqGetA)
	bodyA, _ := io.ReadAll(respA.Body)
	respA.Body.Close()
	csrfA := extractCSRF(t, string(bodyA))

	postWith := func(c *http.Cookie, tok string) int {
		form := url.Values{}
		if tok != "" {
			form.Set("csrf_token", tok)
		}
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/revoke/all", strings.NewReader(form.Encode()))
		req.AddCookie(c)
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", ts.URL)
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		return r.StatusCode
	}
	if code := postWith(cookieA, ""); code != http.StatusForbidden {
		t.Errorf("missing CSRF = %d, want 403", code)
	}
	if code := postWith(cookieA, "wrong-token"); code != http.StatusForbidden {
		t.Errorf("wrong CSRF = %d, want 403", code)
	}
	if code := postWith(cookieB, csrfA); code != http.StatusForbidden {
		t.Errorf("Session A CSRF used by Session B = %d, want 403", code)
	}
	if code := postWith(cookieA, csrfA); code != http.StatusSeeOther {
		t.Errorf("valid Session A CSRF = %d, want 303", code)
	}
	if code := postWith(cookieA, csrfA); code != http.StatusForbidden {
		t.Errorf("replayed Session A CSRF = %d, want 403", code)
	}

	// 4. Login callback is bound to the initiating browser's transaction cookie,
	// reusing state fails, and unauthorized stranger gets 403 with NO cookie.
	uiAuth.mu.Lock()
	usedLoginState := uiAuth.lastState
	uiAuth.mu.Unlock()
	respReuseNoCookie, _ := client.Get(ts.URL + "/login/callback?state=" + url.QueryEscape(usedLoginState) + "&code=ok")
	respReuseNoCookie.Body.Close()
	if respReuseNoCookie.StatusCode != http.StatusForbidden {
		t.Fatalf("login callback without tx cookie = %d, want 403", respReuseNoCookie.StatusCode)
	}

	// Start a fresh login in Browser A and verify Browser B cannot steal it.
	startLogin := func() (string, *http.Cookie) {
		respL, _ := client.Get(ts.URL + "/login")
		b, _ := io.ReadAll(respL.Body)
		respL.Body.Close()
		csrfTok := extractCSRF(t, string(b))
		var lc *http.Cookie
		for _, c := range respL.Cookies() {
			if c.Name == loginCSRFCookieName {
				lc = c
			}
		}
		reqS, _ := http.NewRequest(http.MethodPost, ts.URL+"/login", strings.NewReader(url.Values{"csrf_token": {csrfTok}}.Encode()))
		reqS.AddCookie(lc)
		reqS.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqS.Header.Set("Origin", ts.URL)
		respS, _ := client.Do(reqS)
		respS.Body.Close()
		var tx *http.Cookie
		for _, c := range respS.Cookies() {
			if c.Name == loginTxCookieName {
				tx = c
			}
		}
		if tx == nil {
			t.Fatalf("missing %s cookie", loginTxCookieName)
		}
		uiAuth.mu.Lock()
		st := uiAuth.lastState
		uiAuth.mu.Unlock()
		return st, tx
	}

	stateA, txA := startLogin()
	// Another browser with NO tx cookie gets 403 and NO session cookie.
	respNoTx, _ := client.Get(ts.URL + "/login/callback?state=" + url.QueryEscape(stateA) + "&code=ok")
	respNoTx.Body.Close()
	if respNoTx.StatusCode != http.StatusForbidden {
		t.Fatalf("callback without tx cookie = %d, want 403", respNoTx.StatusCode)
	}
	for _, c := range respNoTx.Cookies() {
		if c.Name == sessionCookieName {
			t.Fatalf("callback without tx cookie must not set session cookie")
		}
	}
	// Another browser with a DIFFERENT tx cookie gets 403 and does NOT consume stateA.
	reqWrongTx, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(stateA)+"&code=ok", nil)
	reqWrongTx.AddCookie(&http.Cookie{Name: loginTxCookieName, Value: "different-browser-token"})
	respWrongTx, _ := client.Do(reqWrongTx)
	respWrongTx.Body.Close()
	if respWrongTx.StatusCode != http.StatusForbidden {
		t.Fatalf("callback with wrong tx cookie = %d, want 403", respWrongTx.StatusCode)
	}
	// Original browser with txA still succeeds!
	reqOrig, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(stateA)+"&code=ok", nil)
	reqOrig.AddCookie(txA)
	respOrig, _ := client.Do(reqOrig)
	respOrig.Body.Close()
	if respOrig.StatusCode != http.StatusSeeOther {
		t.Fatalf("original browser callback after rejected foreign attempts = %d, want 303", respOrig.StatusCode)
	}
	// Replaying the same state + tx cookie now fails with 400 (expired/consumed).
	reqReplay, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(stateA)+"&code=ok", nil)
	reqReplay.AddCookie(txA)
	respReplay, _ := client.Do(reqReplay)
	respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed login state with tx cookie = %d, want 400", respReplay.StatusCode)
	}

	// Attempt login as stranger -> 403 "not authorized" and NO session cookie!
	strangerState, strangerTx := startLogin()
	uiAuth.mu.Lock()
	uiAuth.sub = "stranger-999"
	uiAuth.mu.Unlock()
	reqStranger, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(strangerState)+"&code=ok", nil)
	reqStranger.AddCookie(strangerTx)
	respStranger, _ := client.Do(reqStranger)
	strangerBody, _ := io.ReadAll(respStranger.Body)
	respStranger.Body.Close()
	if respStranger.StatusCode != http.StatusForbidden || !strings.Contains(string(strangerBody), "not authorized") {
		t.Fatalf("stranger login = %d body=%s, want 403 not authorized", respStranger.StatusCode, string(strangerBody))
	}
	for _, c := range respStranger.Cookies() {
		if c.Name == sessionCookieName {
			t.Fatalf("stranger login must NOT set %s cookie", sessionCookieName)
		}
	}
}

func TestApproverRoleRestrictionsAndDisallowedRows(t *testing.T) {
	cfg := testStatusConfig()
	cfg.CredentialGroups = map[string][]string{
		"github-read": {"github:read acme/*"},
		"boxes":       {"ssh:box1:agent"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:owner-1"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:owner-1"}},
		"github-read":              {Principals: []string{"user:owner-1", "user:reviewer-2"}},
		"boxes":                    {Principals: []string{"user:owner-1"}},
	}

	uiAuth := &stubUIAuth{sub: "reviewer-2"}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))

	reviewerCookie := signIn(t, client, ts.URL, uiAuth)

	// 1. Approver gets 403 "not authorized" on owner-only routes (/, /log, /revoke/*).
	for _, p := range []string{"/", "/log"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+p, nil)
		req.AddCookie(reviewerCookie)
		resp, _ := client.Do(req)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), messageForbidden) || !strings.Contains(string(b), "/logout") {
			t.Fatalf("approver GET %s = %d body=%q, want 403 not authorized", p, resp.StatusCode, string(b))
		}
	}
	for _, p := range []string{"/revoke/all", "/revoke/identity", "/revoke/grant"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+p, nil)
		req.AddCookie(reviewerCookie)
		resp, _ := client.Do(req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("approver POST %s = %d, want 403", p, resp.StatusCode)
		}
	}

	// 2. Mixed request: reviewer-2 can approve github:read, NOT ssh:box1:agent.
	mixedReqIdentity, mixedAgentName := newUIIdentityWithSlug(t, svc, "mixed-private-agent")
	if mixedAgentName != "mixed-private-agent" {
		t.Fatalf("mixedAgentName = %q, want mixed-private-agent", mixedAgentName)
	}
	mixedReq, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Identity: mixedReqIdentity,
		Pairs: []credservice.PairInput{
			{Permission: "github:read", Target: "acme/infra"},
			{Permission: "ssh:box1:agent", Target: "box1"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	reqAp, _ := http.NewRequest(http.MethodGet, ts.URL+"/approve/"+mixedReq.RequestID, nil)
	reqAp.AddCookie(reviewerCookie)
	respAp, _ := client.Do(reqAp)
	apBytes, _ := io.ReadAll(respAp.Body)
	respAp.Body.Close()
	apHTML := string(apBytes)
	if respAp.StatusCode != http.StatusForbidden || !strings.Contains(apHTML, "Your account cannot review this request.") {
		t.Fatalf("mixed-policy review = %d, want generic 403", respAp.StatusCode)
	}
	for _, private := range []string{"owner-1", "acme/infra", "box1", "test-agent", mixedAgentName, "Active grants", "/continue", "/decline"} {
		if strings.Contains(apHTML, private) {
			t.Errorf("mixed-policy denial disclosed %q", private)
		}
	}

	// Server-side enforcement: direct POST /continue AND POST /decline with a valid
	// request_nonce MUST return 403!
	mixedView, err := svc.ApprovePageView(context.Background(), mixedReq.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	apCSRF := extractCSRF(t, apHTML)
	reqCont, _ := http.NewRequest(http.MethodPost, ts.URL+"/approve/"+mixedReq.RequestID+"/continue",
		strings.NewReader(url.Values{"csrf_token": {apCSRF}, "request_nonce": {mixedView.RequestNonce}}.Encode()))
	reqCont.AddCookie(reviewerCookie)
	reqCont.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqCont.Header.Set("Origin", ts.URL)
	respCont, _ := client.Do(reqCont)
	respCont.Body.Close()
	if respCont.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed approver POST /continue = %d, want 403", respCont.StatusCode)
	}

	// Fetch a fresh CSRF token and test direct POST /decline -> 403 and request stays pending!
	reqAp2, _ := http.NewRequest(http.MethodGet, ts.URL+"/approve/"+mixedReq.RequestID, nil)
	reqAp2.AddCookie(reviewerCookie)
	respAp2, _ := client.Do(reqAp2)
	apBytes2, _ := io.ReadAll(respAp2.Body)
	respAp2.Body.Close()
	apCSRF2 := extractCSRF(t, string(apBytes2))

	reqDec, _ := http.NewRequest(http.MethodPost, ts.URL+"/approve/"+mixedReq.RequestID+"/decline",
		strings.NewReader(url.Values{"csrf_token": {apCSRF2}, "request_nonce": {mixedView.RequestNonce}}.Encode()))
	reqDec.AddCookie(reviewerCookie)
	reqDec.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDec.Header.Set("Origin", ts.URL)
	respDec, _ := client.Do(reqDec)
	respDec.Body.Close()
	if respDec.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed approver POST /decline = %d, want 403", respDec.StatusCode)
	}
	stAfter, err := svc.ApprovePageView(context.Background(), mixedReq.RequestID)
	if err != nil || stAfter.State != credservice.RequestPending {
		t.Fatalf("disallowed decline altered request status: status=%v err=%v", stAfter, err)
	}

	// 3. Allowed-only request renders enabled Approve button and approves directly.
	okReqIdentity := newUIIdentity(t, svc)
	okReq, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
		Identity: okReqIdentity,
		Pairs:    []credservice.PairInput{{Permission: "github:contents:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqOk, _ := http.NewRequest(http.MethodGet, ts.URL+"/approve/"+okReq.RequestID, nil)
	reqOk.AddCookie(reviewerCookie)
	respOk, _ := client.Do(reqOk)
	okBytes, _ := io.ReadAll(respOk.Body)
	respOk.Body.Close()
	okHTML := string(okBytes)
	if strings.Contains(okHTML, " blocked") || !strings.Contains(okHTML, ">Approve</button>") {
		t.Errorf("allowed-only request unexpectedly marked disallowed:\n%s", okHTML)
	}
	reqOkCont, _ := http.NewRequest(http.MethodPost, ts.URL+"/approve/"+okReq.RequestID+"/continue",
		strings.NewReader(statusform.Approval(t, okHTML).Encode()))
	reqOkCont.AddCookie(reviewerCookie)
	reqOkCont.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOkCont.Header.Set("Origin", ts.URL)
	respOkCont, _ := client.Do(reqOkCont)
	okContBody, _ := io.ReadAll(respOkCont.Body)
	respOkCont.Body.Close()
	if respOkCont.StatusCode != http.StatusOK || !strings.Contains(string(okContBody), `<h1>Access Approved</h1>`) {
		t.Fatalf("allowed approver POST /continue = %d body=%s, want 200 approved", respOkCont.StatusCode, string(okContBody))
	}
	stOK, err := svc.ApprovePageView(context.Background(), okReq.RequestID)
	if err != nil || stOK.State != credservice.RequestApproved {
		t.Fatalf("expected RequestApproved after direct POST /continue, got st=%+v err=%v", stOK, err)
	}
}

func TestUnlockEmptyPassphrase_InvalidCallbackNoSnapshot_LogHidesPending(t *testing.T) {
	// 1. Empty passphrase submission sets HasPassphrase=true and unlocks cleanly (#3).
	mockSvc := &mockLockableService{
		locked:         true,
		allowEmptyPass: true,
		plan:           &config.UnlockPlan{AcceptsPassphrase: true},
	}
	uiAuth := &stubUIAuth{}
	tsMock, client := newStatusTLSServer(t, NewHandler(mockSvc, uiAuth, auditlog.New(&bytes.Buffer{}, 20), "gw1"))
	cookie := signIn(t, client, tsMock.URL, uiAuth)

	reqGet, _ := http.NewRequest(http.MethodGet, tsMock.URL+"/unlock", nil)
	reqGet.AddCookie(cookie)
	resp, _ := client.Do(reqGet)
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	csrf := extractCSRF(t, string(bodyBytes))

	reqUnlock, _ := http.NewRequest(http.MethodPost, tsMock.URL+"/unlock", strings.NewReader(url.Values{
		"csrf_token": {csrf},
		"passphrase": {""},
	}.Encode()))
	reqUnlock.AddCookie(cookie)
	reqUnlock.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqUnlock.Header.Set("Origin", tsMock.URL)
	resp, _ = client.Do(reqUnlock)
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || mockSvc.IsLocked() {
		t.Fatalf("empty passphrase unlock failed: status=%d locked=%v", resp.StatusCode, mockSvc.IsLocked())
	}
	if !mockSvc.lastUnlockInput.HasPassphrase || !mockSvc.lastUnlockInput.Passphrase.IsEmpty() {
		t.Fatalf("unexpected unlock input: %+v", mockSvc.lastUnlockInput)
	}

	// 2. Removed /callback route returns 404 when authenticated without touching StatusSnapshot.
	mockSvc.statusSnapshotCalls = 0
	for _, path := range []string{"/callback", "/callback?state=bogus&code=abc"} {
		reqCB, _ := http.NewRequest(http.MethodGet, tsMock.URL+path, nil)
		reqCB.AddCookie(cookie)
		respCB, _ := client.Do(reqCB)
		respCB.Body.Close()
		if respCB.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s = %d, want 404", path, respCB.StatusCode)
		}
	}
	if mockSvc.statusSnapshotCalls != 0 {
		t.Fatalf("removed /callback called StatusSnapshot %d times, want 0", mockSvc.statusSnapshotCalls)
	}

	// 3. Pending request details are present in off-host audit log, NOT on browser /log (#17).
	var offHostLog bytes.Buffer
	log := auditlog.New(&offHostLog, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	pendReqIdentity := newUIIdentity(t, svc)
	pendReq, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Identity: pendReqIdentity,
		Pairs: []credservice.PairInput{
			{Permission: "github:read", Target: "acme/secret-pending-repo"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Off-host log still records request_created with the request ID.
	if !strings.Contains(offHostLog.String(), "request_created") || !strings.Contains(offHostLog.String(), pendReq.RequestID) {
		t.Fatalf("off-host audit log missing request_created details: %s", offHostLog.String())
	}

	uiAuth2 := &stubUIAuth{}
	tsLive, _ := newStatusTLSServer(t, NewHandler(svc, uiAuth2, log, "gw1"))
	ownerCookie := signIn(t, client, tsLive.URL, uiAuth2)

	reqLog, _ := http.NewRequest(http.MethodGet, tsLive.URL+"/log", nil)
	reqLog.AddCookie(ownerCookie)
	respLog, _ := client.Do(reqLog)
	logBytes, _ := io.ReadAll(respLog.Body)
	respLog.Body.Close()
	logHTML := string(logBytes)
	if respLog.StatusCode != http.StatusOK {
		t.Fatalf("GET /log = %d, want 200", respLog.StatusCode)
	}
	for _, forbidden := range []string{"request_created", pendReq.RequestID, "acme/secret-pending-repo"} {
		if strings.Contains(logHTML, forbidden) {
			t.Errorf("browser /log leaked pending request detail %q:\n%s", forbidden, logHTML)
		}
	}
	// Non-pending events like ui_login_succeeded still appear in /log.
	if !strings.Contains(logHTML, "UI Sign-In Succeeded") {
		t.Errorf("browser /log missing expected ui_login_succeeded event:\n%s", logHTML)
	}

	// 4. Hundreds of unauthenticated POST /login attempts cannot fill a table or lock out sign-in (V2-09).
	for i := 0; i < 300; i++ {
		rL, _ := client.Get(tsLive.URL + "/login")
		bL, _ := io.ReadAll(rL.Body)
		rL.Body.Close()
		csrfTok := extractCSRF(t, string(bL))
		var lc *http.Cookie
		for _, c := range rL.Cookies() {
			if c.Name == loginCSRFCookieName {
				lc = c
			}
		}
		reqS, _ := http.NewRequest(http.MethodPost, tsLive.URL+"/login", strings.NewReader(url.Values{"csrf_token": {csrfTok}}.Encode()))
		reqS.AddCookie(lc)
		reqS.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		reqS.Header.Set("Origin", tsLive.URL)
		rS, _ := client.Do(reqS)
		rS.Body.Close()
		if rS.StatusCode != http.StatusSeeOther {
			t.Fatalf("POST /login #%d = %d, want 303 (login must not lock out)", i, rS.StatusCode)
		}
	}
	// Owner can still complete full sign-in immediately afterwards.
	_ = signIn(t, client, tsLive.URL, uiAuth2)
}

func TestEndToEndHTTPOIDCProviderLoginGroupsAndApproval(t *testing.T) {
	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: privKey}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{jose.HeaderKey("kid"): "k1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	pubJWK := jose.JSONWebKey{Key: &privKey.PublicKey, KeyID: "k1", Algorithm: string(jose.ES256), Use: "sig"}

	var (
		mu        sync.Mutex
		nextSub   = "ops-user-1"
		nextGrps  = []string{"ops"}
		lastNonce string
		lastChal  string
		issuerURL string
	)
	idpSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                           issuerURL,
				"authorization_endpoint":           issuerURL + "/authorize",
				"token_endpoint":                   issuerURL + "/token",
				"jwks_uri":                         issuerURL + "/jwks",
				"code_challenge_methods_supported": []string{"S256"},
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{pubJWK}})
		case "/token":
			_ = r.ParseForm()
			mu.Lock()
			chal := lastChal
			nonce := lastNonce
			sub := nextSub
			grps := append([]string(nil), nextGrps...)
			mu.Unlock()
			sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
			if base64.RawURLEncoding.EncodeToString(sum[:]) != chal {
				http.Error(w, "pkce_mismatch", http.StatusBadRequest)
				return
			}
			now := time.Now().UTC()
			tok, err := jwt.Signed(signer).Claims(map[string]any{
				"iss":    issuerURL,
				"sub":    sub,
				"aud":    "gateway-gw1",
				"exp":    now.Add(10 * time.Minute).Unix(),
				"iat":    now.Unix(),
				"nonce":  nonce,
				"groups": grps,
			}).Serialize()
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": "unused-opaque",
				"token_type":   "Bearer",
				"id_token":     tok,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idpSrv.Close()
	issuerURL = idpSrv.URL

	cfg := testStatusConfig()
	cfg.IDP = config.IDPConfig{
		Issuer:      issuerURL,
		ClientID:    "gateway-gw1",
		GroupsClaim: "groups",
	}
	cfg.CredentialGroups = map[string][]string{
		"github-read":  {"github:read acme/*"},
		"github-write": {"github:contents:write acme/*"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:owner-1"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:owner-1"}},
		"github-read":              {Principals: []string{"idp:ops"}},
		"github-write":             {Principals: []string{"user:owner-1"}},
	}

	oidcClient, err := idp.NewClient(idp.Config{
		Issuer:      issuerURL,
		ClientID:    "gateway-gw1",
		GroupsClaim: "groups",
		HTTPClient:  idpSrv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := oidcClient.CheckCapabilities(context.Background()); err != nil {
		t.Fatalf("CheckCapabilities: %v", err)
	}

	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts, httpClient := newStatusTLSServer(t, NewHandler(svc, oidcClient, auditlog.New(&bytes.Buffer{}, 50), "gw1"))

	// Sign in through the real httptest OIDC provider.
	respLogin, err := httpClient.Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	loginBody, _ := io.ReadAll(respLogin.Body)
	respLogin.Body.Close()
	loginCSRF := extractCSRF(t, string(loginBody))
	var loginCSRFCookie *http.Cookie
	for _, c := range respLogin.Cookies() {
		if c.Name == loginCSRFCookieName {
			loginCSRFCookie = c
		}
	}

	reqStart, _ := http.NewRequest(http.MethodPost, ts.URL+"/login", strings.NewReader(url.Values{"csrf_token": {loginCSRF}}.Encode()))
	reqStart.AddCookie(loginCSRFCookie)
	reqStart.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqStart.Header.Set("Origin", ts.URL)
	respStart, err := httpClient.Do(reqStart)
	if err != nil {
		t.Fatal(err)
	}
	respStart.Body.Close()
	if respStart.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, want 303", respStart.StatusCode)
	}
	authLoc, err := url.Parse(respStart.Header.Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	q := authLoc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("state") == "" || q.Get("nonce") == "" {
		t.Fatalf("authorize redirect missing PKCE/state/nonce: %v", authLoc)
	}
	mu.Lock()
	lastNonce = q.Get("nonce")
	lastChal = q.Get("code_challenge")
	mu.Unlock()
	var txCookie *http.Cookie
	for _, c := range respStart.Cookies() {
		if c.Name == loginTxCookieName {
			txCookie = c
		}
	}

	reqCB, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(q.Get("state"))+"&code=oidc-code-1", nil)
	reqCB.AddCookie(txCookie)
	respCB, err := httpClient.Do(reqCB)
	if err != nil {
		t.Fatal(err)
	}
	respCB.Body.Close()
	if respCB.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET /login/callback = %d, want 303", respCB.StatusCode)
	}
	var sessCookie *http.Cookie
	for _, c := range respCB.Cookies() {
		if c.Name == sessionCookieName {
			sessCookie = c
		}
	}
	if sessCookie == nil {
		t.Fatalf("missing session cookie after OIDC login")
	}

	// Replaying the same login callback state MUST fail.
	reqReplay, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?state="+url.QueryEscape(q.Get("state"))+"&code=oidc-code-1", nil)
	reqReplay.AddCookie(txCookie)
	respReplay, _ := httpClient.Do(reqReplay)
	respReplay.Body.Close()
	if respReplay.StatusCode != http.StatusBadRequest {
		t.Fatalf("replayed OIDC login callback = %d, want 400", respReplay.StatusCode)
	}

	// Group member "ops" can approve github:read directly without another IdP redirect.
	readReqIdentity := newUIIdentity(t, svc)
	readReq, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Identity: readReqIdentity,
		Pairs: []credservice.PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqPage, _ := http.NewRequest(http.MethodGet, ts.URL+"/approve/"+readReq.RequestID, nil)
	reqPage.AddCookie(sessCookie)
	respPage, _ := httpClient.Do(reqPage)
	pageBytes, _ := io.ReadAll(respPage.Body)
	respPage.Body.Close()
	reqApprove, _ := http.NewRequest(http.MethodPost, ts.URL+"/approve/"+readReq.RequestID+"/continue",
		strings.NewReader(statusform.Approval(t, string(pageBytes)).Encode()))
	reqApprove.AddCookie(sessCookie)
	reqApprove.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqApprove.Header.Set("Origin", ts.URL)
	respApprove, _ := httpClient.Do(reqApprove)
	approveBody, _ := io.ReadAll(respApprove.Body)
	respApprove.Body.Close()
	if respApprove.StatusCode != http.StatusOK || !strings.Contains(string(approveBody), `<h1>Access Approved</h1>`) {
		t.Fatalf("group approver POST /continue = %d body=%s", respApprove.StatusCode, string(approveBody))
	}
	st, err := svc.ApprovePageView(context.Background(), readReq.RequestID)
	if err != nil || st.State != credservice.RequestApproved {
		t.Fatalf("expected RequestApproved via ops group membership, got st=%+v err=%v", st, err)
	}

	// Same user is NOT allowed to approve github:contents:write (wrong approver).
	writeReq, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
		Identity: readReqIdentity,
		Pairs:    []credservice.PairInput{{Permission: "github:contents:write", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqWPage, _ := http.NewRequest(http.MethodGet, ts.URL+"/approve/"+writeReq.RequestID, nil)
	reqWPage.AddCookie(sessCookie)
	respWPage, _ := httpClient.Do(reqWPage)
	wPageBytes, _ := io.ReadAll(respWPage.Body)
	respWPage.Body.Close()
	wCSRF := extractCSRF(t, string(wPageBytes))

	writeView, err := svc.ApprovePageView(context.Background(), writeReq.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	reqWApprove, _ := http.NewRequest(http.MethodPost, ts.URL+"/approve/"+writeReq.RequestID+"/continue",
		strings.NewReader(url.Values{"csrf_token": {wCSRF}, "request_nonce": {writeView.RequestNonce}}.Encode()))
	reqWApprove.AddCookie(sessCookie)
	reqWApprove.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqWApprove.Header.Set("Origin", ts.URL)
	respWApprove, _ := httpClient.Do(reqWApprove)
	respWApprove.Body.Close()
	if respWApprove.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong approver POST /continue = %d, want 403", respWApprove.StatusCode)
	}
}

func TestSessionsViewerSelfRevokeWithoutGatewayRevoke(t *testing.T) {
	cfg := testStatusConfig()
	cfg.CredentialGroups = map[string][]string{
		"github-read":  {"github:read acme/*"},
		"github-write": {"github:contents:write acme/*"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		config.BuiltinPermSessions: {Principals: []string{"user:alice", "user:bob"}},
		config.BuiltinPermRevoke:   {Principals: []string{"user:alice"}},
		"github-read":              {Principals: []string{"user:alice", "user:bob"}},
		"github-write":             {Principals: []string{"user:alice"}},
	}

	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// Alice approves grant 1, Bob approves grant 2 in the same session.
	r1Identity := newUIIdentity(t, svc)
	r1, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Identity: r1Identity,
		Pairs: []credservice.PairInput{{Permission: "github:contents:write", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	view1, err := svc.ApprovePageView(context.Background(), r1.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	gAlice, err := svc.ApproveRequest(approveCtx(context.Background(), view1), r1.RequestID, "alice", nil)
	if err != nil {
		t.Fatal(err)
	}
	r2, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
		Identity: r1Identity,
		Pairs:    []credservice.PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	view2, err := svc.ApprovePageView(context.Background(), r2.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	gBob, err := svc.ApproveRequest(approveCtx(context.Background(), view2), r2.RequestID, "bob", nil)
	if err != nil {
		t.Fatal(err)
	}

	uiAuth := &stubUIAuth{sub: "bob"}
	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))
	bobCookie := signIn(t, client, ts.URL, uiAuth)

	// Bob has gateway:sessions (NOT gateway:revoke): sees / and /log,
	// NO "Revoke all", NO "Revoke session", and "Revoke" ONLY on Bob's own grant!
	reqSess, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqSess.AddCookie(bobCookie)
	respSess, _ := client.Do(reqSess)
	sessBytes, _ := io.ReadAll(respSess.Body)
	respSess.Body.Close()
	sessHTML := string(sessBytes)
	if respSess.StatusCode != http.StatusOK {
		t.Fatalf("bob GET / = %d, want 200", respSess.StatusCode)
	}
	if strings.Contains(sessHTML, "/revoke/all") || strings.Contains(sessHTML, "/revoke/identity") {
		t.Errorf("bob without gateway:revoke should not see Revoke all / Revoke session buttons:\n%s", sessHTML)
	}
	if strings.Contains(sessHTML, gAlice.GrantID) {
		t.Errorf("bob without gateway:revoke should not see a Revoke form for alice's grant:\n%s", sessHTML)
	}
	if !strings.Contains(sessHTML, gBob.GrantID) {
		t.Errorf("bob should see a self-revoke form for his own grant %s:\n%s", gBob.GrantID, sessHTML)
	}

	// Server-side: Bob trying to revoke Alice's grant -> 403.
	csrf := extractCSRF(t, sessHTML)
	reqRevAlice, _ := http.NewRequest(http.MethodPost, ts.URL+"/revoke/grant", strings.NewReader(url.Values{
		"csrf_token":   {csrf},
		"authority_id": {r1.SessionID},
		"grant_id":     {gAlice.GrantID},
	}.Encode()))
	reqRevAlice.AddCookie(bobCookie)
	reqRevAlice.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRevAlice.Header.Set("Origin", ts.URL)
	respRevAlice, _ := client.Do(reqRevAlice)
	respRevAlice.Body.Close()
	if respRevAlice.StatusCode != http.StatusForbidden {
		t.Fatalf("bob POST /revoke/grant on alice's grant = %d, want 403", respRevAlice.StatusCode)
	}

	// Fresh CSRF: Bob revoking his own grant succeeds (303 -> /).
	reqSess2, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqSess2.AddCookie(bobCookie)
	respSess2, _ := client.Do(reqSess2)
	sessBytes2, _ := io.ReadAll(respSess2.Body)
	respSess2.Body.Close()
	csrf2 := extractCSRF(t, string(sessBytes2))

	reqRevBob, _ := http.NewRequest(http.MethodPost, ts.URL+"/revoke/grant", strings.NewReader(url.Values{
		"csrf_token":   {csrf2},
		"authority_id": {r1.SessionID},
		"grant_id":     {gBob.GrantID},
	}.Encode()))
	reqRevBob.AddCookie(bobCookie)
	reqRevBob.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqRevBob.Header.Set("Origin", ts.URL)
	respRevBob, _ := client.Do(reqRevBob)
	respRevBob.Body.Close()
	if respRevBob.StatusCode != http.StatusSeeOther || respRevBob.Header.Get("Location") != "/" {
		t.Fatalf("bob self-revoke POST /revoke/grant = %d loc=%q, want 303 -> /", respRevBob.StatusCode, respRevBob.Header.Get("Location"))
	}
}

func TestLoginCSRFFaviconAndReuseHardening(t *testing.T) {
	uiAuth := &stubUIAuth{}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	now := time.Date(2026, 12, 4, 20, 0, 0, 0, time.UTC)
	h := NewHandler(svc, uiAuth, log, "gw1")
	h.now = func() time.Time { return now }

	ts, client := newStatusTLSServer(t, h)

	// 1. Unknown unauthenticated GET paths (such as browser /favicon.ico fetches)
	// return 404 without redirecting to /login or mutating login cookies.
	for _, p := range []string{
		"/robots.txt",
		"/static/missing.css",
		"/approve/not-hex",
		"/approve/" + strings.Repeat("a", 64),
		"/approve/ABCDEFGH",
		"/approve/abc0defg",
		"/approve/abcdefg",
	} {
		resp, err := client.Get(ts.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Fatalf("unauthenticated GET %s = %d, want 404", p, resp.StatusCode)
		}
		if len(resp.Cookies()) != 0 {
			t.Fatalf("unauthenticated GET %s set cookies %v, want none", p, resp.Cookies())
		}
	}

	// Browser icon fetches are served without a session and set no cookies.
	for _, p := range []string{"/favicon.ico", "/apple-touch-icon.png", "/static/icon.svg"} {
		resp, err := client.Get(ts.URL + p)
		if err != nil {
			t.Fatalf("GET %s: %v", p, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK || len(resp.Cookies()) != 0 {
			t.Fatalf("unauthenticated GET %s = %d with cookies %v, want 200 and none", p, resp.StatusCode, resp.Cookies())
		}
	}

	// 2. Concurrent GET /login from the same browser reuses a valid server-minted
	// login CSRF cookie so opening a second tab does not break the first form.
	resp1, err := client.Get(ts.URL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	body1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	csrf1 := extractCSRF(t, string(body1))
	var cookie1 *http.Cookie
	for _, c := range resp1.Cookies() {
		if c.Name == loginCSRFCookieName {
			cookie1 = c
		}
	}
	if cookie1 == nil || cookie1.Value != csrf1 {
		t.Fatalf("first GET /login cookie=%v, want value %q", cookie1, csrf1)
	}

	req2, _ := http.NewRequest(http.MethodGet, ts.URL+"/login", nil)
	req2.AddCookie(cookie1)
	resp2, err := client.Do(req2)
	if err != nil {
		t.Fatal(err)
	}
	body2, _ := io.ReadAll(resp2.Body)
	resp2.Body.Close()
	csrf2 := extractCSRF(t, string(body2))
	if csrf2 != csrf1 {
		t.Fatalf("second GET /login minted %q, want reused %q", csrf2, csrf1)
	}

	// Submitting the first form with the cookie succeeds and clears the cookie.
	reqPost, _ := http.NewRequest(http.MethodPost, ts.URL+"/login",
		strings.NewReader(url.Values{"csrf_token": {csrf1}}.Encode()))
	reqPost.AddCookie(cookie1)
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.Header.Set("Origin", ts.URL)
	respPost, err := client.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	respPost.Body.Close()
	if respPost.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /login with reused CSRF = %d, want 303", respPost.StatusCode)
	}
	cleared := false
	for _, c := range respPost.Cookies() {
		if c.Name == loginCSRFCookieName && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Fatalf("POST /login did not clear %s cookie", loginCSRFCookieName)
	}

	// 3. A forged/foreign cookie value is rejected on POST /login even when
	// echoed in the form, and replaced with a fresh token on GET /login.
	forged := &http.Cookie{Name: loginCSRFCookieName, Value: "forged-token-from-another-port"}
	reqForgedPost, _ := http.NewRequest(http.MethodPost, ts.URL+"/login",
		strings.NewReader(url.Values{"csrf_token": {forged.Value}}.Encode()))
	reqForgedPost.AddCookie(forged)
	reqForgedPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqForgedPost.Header.Set("Origin", ts.URL)
	respForgedPost, err := client.Do(reqForgedPost)
	if err != nil {
		t.Fatal(err)
	}
	respForgedPost.Body.Close()
	if respForgedPost.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /login with forged CSRF cookie = %d, want 403", respForgedPost.StatusCode)
	}

	reqForgedGet, _ := http.NewRequest(http.MethodGet, ts.URL+"/login", nil)
	reqForgedGet.AddCookie(forged)
	respForgedGet, err := client.Do(reqForgedGet)
	if err != nil {
		t.Fatal(err)
	}
	forgedBody, _ := io.ReadAll(respForgedGet.Body)
	respForgedGet.Body.Close()
	if got := extractCSRF(t, string(forgedBody)); got == forged.Value {
		t.Fatalf("GET /login reused forged cookie value %q", got)
	}

	// 4. An expired server-minted token is rejected on POST /login and rotated on GET /login.
	now = now.Add(loginStateTTL + time.Second)
	reqExpPost, _ := http.NewRequest(http.MethodPost, ts.URL+"/login",
		strings.NewReader(url.Values{"csrf_token": {csrf1}}.Encode()))
	reqExpPost.AddCookie(cookie1)
	reqExpPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqExpPost.Header.Set("Origin", ts.URL)
	respExpPost, err := client.Do(reqExpPost)
	if err != nil {
		t.Fatal(err)
	}
	respExpPost.Body.Close()
	if respExpPost.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /login with expired CSRF token = %d, want 403", respExpPost.StatusCode)
	}

	reqExpGet, _ := http.NewRequest(http.MethodGet, ts.URL+"/login", nil)
	reqExpGet.AddCookie(cookie1)
	respExpGet, err := client.Do(reqExpGet)
	if err != nil {
		t.Fatal(err)
	}
	expBody, _ := io.ReadAll(respExpGet.Body)
	respExpGet.Body.Close()
	if got := extractCSRF(t, string(expBody)); got == csrf1 {
		t.Fatalf("GET /login reused expired CSRF token")
	}
}

func TestGroupRemovalAtNextLoginInvalidatesOldUISession(t *testing.T) {
	uiAuth := &stubUIAuth{sub: "mallory", groups: []string{"gh-approvers"}}
	log := auditlog.New(&bytes.Buffer{}, 50)
	cfg := testStatusConfig()
	cfg.Access["all-github"] = &config.AccessEntry{Principals: []string{"idp:gh-approvers"}}
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))

	// 1. Mallory logs in while in gh-approvers and approves grant #1.
	oldCookie := signIn(t, client, ts.URL, uiAuth)
	r1Identity := newUIIdentity(t, svc)
	r1, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Identity: r1Identity,
		Pairs: []credservice.PairInput{{Permission: "github:contents:write", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqGet1, _ := http.NewRequest(http.MethodGet, ts.URL+"/approve/"+r1.RequestID, nil)
	reqGet1.AddCookie(oldCookie)
	resp1, _ := client.Do(reqGet1)
	b1, _ := io.ReadAll(resp1.Body)
	resp1.Body.Close()
	post1, _ := http.NewRequest(http.MethodPost, ts.URL+"/approve/"+r1.RequestID+"/continue",
		strings.NewReader(statusform.Approval(t, string(b1)).Encode()))
	post1.AddCookie(oldCookie)
	post1.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	post1.Header.Set("Origin", ts.URL)
	respPost1, _ := client.Do(post1)
	respPost1.Body.Close()
	if respPost1.StatusCode != http.StatusOK {
		t.Fatalf("initial approval = %d, want 200", respPost1.StatusCode)
	}

	// 2. IdP removes mallory from gh-approvers; mallory logs in again (403),
	//    which drops her existing UI session.
	uiAuth.mu.Lock()
	uiAuth.groups = nil
	uiAuth.mu.Unlock()

	respLogin, _ := client.Get(ts.URL + "/login")
	loginBytes, _ := io.ReadAll(respLogin.Body)
	respLogin.Body.Close()
	var loginCSRFCookie *http.Cookie
	for _, c := range respLogin.Cookies() {
		if c.Name == loginCSRFCookieName {
			loginCSRFCookie = c
		}
	}
	reqStart, _ := http.NewRequest(http.MethodPost, ts.URL+"/login",
		strings.NewReader(url.Values{"csrf_token": {extractCSRF(t, string(loginBytes))}}.Encode()))
	reqStart.AddCookie(loginCSRFCookie)
	reqStart.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqStart.Header.Set("Origin", ts.URL)
	respStart, _ := client.Do(reqStart)
	respStart.Body.Close()
	var loginTxCookie *http.Cookie
	for _, c := range respStart.Cookies() {
		if c.Name == loginTxCookieName {
			loginTxCookie = c
		}
	}
	uiAuth.mu.Lock()
	st := uiAuth.lastState
	uiAuth.mu.Unlock()
	reqCB, _ := http.NewRequest(http.MethodGet, ts.URL+"/login/callback?code=c2&state="+url.QueryEscape(st), nil)
	reqCB.AddCookie(loginTxCookie)
	respCB, _ := client.Do(reqCB)
	respCB.Body.Close()
	if respCB.StatusCode != http.StatusForbidden {
		t.Fatalf("second login after group removal = %d, want 403", respCB.StatusCode)
	}

	// 3. Mallory's OLD UI session cookie is invalidated and redirected to login.
	r2, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
		Identity: r1Identity,
		Pairs:    []credservice.PairInput{{Permission: "github:pull-requests:write", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	reqGet2, _ := http.NewRequest(http.MethodGet, ts.URL+"/approve/"+r2.RequestID, nil)
	reqGet2.AddCookie(oldCookie)
	resp2, _ := client.Do(reqGet2)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusSeeOther {
		t.Fatalf("stale UI cookie GET /approve after group removal = %d, want 303 redirect to login", resp2.StatusCode)
	}

	// 4. Grant #1 was validly approved while mallory held gh-approvers and stays live.
	if caps, err := svc.Capabilities(context.Background(), r1Identity); err != nil || len(caps.LiveGrants) != 1 {
		t.Fatalf("previously approved grant: %+v, %v, want 1 live grant", caps, err)
	}
}

func TestApprovePageShowsPerPairRealLifetimes(t *testing.T) {
	uiAuth := &stubUIAuth{sub: "approver-1"}
	log := auditlog.New(&bytes.Buffer{}, 50)
	cfg := testStatusConfig()
	cfg.Lifetimes.Idle = new(config.Lifetime(48 * time.Hour))
	noRefresh := false
	cfg.Secrets = map[string]secretpolicy.SecretConfig{
		"openai": {
			Value:        secret.New("sk-test"),
			Destinations: []string{"https://api.openai.com"},
			Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		},
	}
	cfg.CredentialGroups["all-secrets"] = []string{"token:use openai@https://api.openai.com"}
	cfg.Access["all-secrets"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}

	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))
	cookie := signIn(t, client, ts.URL, uiAuth)

	identity := newUIIdentity(t, svc)
	res, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Identity: identity,
		Pairs: []credservice.PairInput{
			{Permission: "github:contents:write", Target: "acme/infra"},
			{Permission: "token:use", Target: "https://api.openai.com", Lifetime: "30d", Refresh: &noRefresh},
			{Permission: "github:contents:read", Target: "acme/infra", Lifetime: "never"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/approve/"+res.RequestID, nil)
	req.AddCookie(cookie)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	page := string(bodyBytes)

	for _, want := range []string{
		`class="pill">2d Idle</span>`,
		"Extends on use.",
		`class="pill">30d Fixed</span>`,
		`class="pill danger">No Expiry</span>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("approve page missing %s", want)
		}
	}
	if strings.Contains(page, `class="pill warning">2d Idle</span>`) {
		t.Error("normal idle-refresh lifetime must not render with warning pill")
	}
	if strings.Count(page, "Extends on use.") != 1 {
		t.Error("expected exactly one explanation of idle renewal")
	}
	if view, err := svc.ApprovePageView(t.Context(), res.RequestID); err != nil {
		t.Fatal(err)
	} else if _, err := svc.ApproveRequest(approveCtx(t.Context(), view), res.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	req.AddCookie(cookie)
	resp, err = client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	html, _ := io.ReadAll(resp.Body)
	for _, want := range []string{"No Expiry", "2d Idle", `class="term">Expires `} {
		if !strings.Contains(string(html), want) {
			t.Errorf("sessions page missing %s", want)
		}
	}
}

func TestAutoApprovedGrantSelfRevokeHiddenAndForbiddenForPolicyNoneUser(t *testing.T) {
	uiAuth := &stubUIAuth{sub: "policy:none"}
	log := auditlog.New(&bytes.Buffer{}, 50)
	cfg := testStatusConfig()
	cfg.CredentialGroups["auto-read"] = []string{"github:read acme/infra"}
	cfg.Access["auto-read"] = &config.AccessEntry{None: true}
	cfg.Access[config.BuiltinPermSessions] = &config.AccessEntry{Principals: []string{"user:approver-1", "user:policy:none"}}

	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	identity := newUIIdentity(t, svc)
	res, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Lifetime: "default", Identity: identity,
		Pairs: []credservice.PairInput{{Permission: "github:read", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if !res.GrantedImmediately || res.GrantID == "" {
		t.Fatalf("expected immediate auto-approved grant, got %+v", res)
	}

	ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))
	cookie := signIn(t, client, ts.URL, uiAuth)

	reqPage, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
	reqPage.AddCookie(cookie)
	respPage, err := client.Do(reqPage)
	if err != nil {
		t.Fatal(err)
	}
	pageBytes, _ := io.ReadAll(respPage.Body)
	respPage.Body.Close()
	page := string(pageBytes)
	if respPage.StatusCode != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", respPage.StatusCode)
	}
	if strings.Contains(page, `action="/revoke/grant"`) {
		t.Fatalf("policy:none user must not see Revoke button for auto-approved grant:\n%s", page)
	}

	// Obtain a valid session CSRF token from the logout form and attempt POST /revoke/grant.
	csrf := extractCSRF(t, page)
	postRev, _ := http.NewRequest(http.MethodPost, ts.URL+"/revoke/grant", strings.NewReader(url.Values{
		"csrf_token":   {csrf},
		"authority_id": {res.SessionID},
		"grant_id":     {res.GrantID},
	}.Encode()))
	postRev.AddCookie(cookie)
	postRev.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postRev.Header.Set("Origin", ts.URL)
	respRev, err := client.Do(postRev)
	if err != nil {
		t.Fatal(err)
	}
	respRev.Body.Close()
	if respRev.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /revoke/grant by policy:none = %d, want 403", respRev.StatusCode)
	}
}

func TestBaseURLPinsOriginAndRedirectURI(t *testing.T) {
	uiAuth := &stubUIAuth{sub: "approver-1"}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	h := NewHandler(svc, uiAuth, log, "gw1", WithBaseURL("https://gw.example.internal"))

	// Fetch /login with a spoofed Host header; rendered page should use configured host.
	getReq := httptest.NewRequest(http.MethodGet, "https://evil.example/login", nil)
	getReq.Host = "evil.example"
	getRec := httptest.NewRecorder()
	h.ServeHTTP(getRec, getReq)
	if getRec.Code != http.StatusOK {
		t.Fatalf("GET /login = %d, want 200", getRec.Code)
	}
	csrf := extractCSRF(t, getRec.Body.String())
	var csrfCookie *http.Cookie
	for _, c := range getRec.Result().Cookies() {
		if c.Name == loginCSRFCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("missing login CSRF cookie")
	}

	// Spoofed Host matching spoofed Origin MUST be rejected when base_url is configured.
	badPost := httptest.NewRequest(http.MethodPost, "https://evil.example/login",
		strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	badPost.Host = "evil.example"
	badPost.AddCookie(csrfCookie)
	badPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badPost.Header.Set("Origin", "https://evil.example")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badPost)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("POST /login with spoofed Host+Origin = %d, want 403", badRec.Code)
	}

	// Valid configured Origin succeeds even with a spoofed Host header, and
	// redirect_uri MUST be built from the configured base URL, never r.Host.
	goodPost := httptest.NewRequest(http.MethodPost, "https://evil.example/login",
		strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	goodPost.Host = "evil.example"
	goodPost.AddCookie(csrfCookie)
	goodPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	goodPost.Header.Set("Origin", "https://gw.example.internal")
	goodRec := httptest.NewRecorder()
	h.ServeHTTP(goodRec, goodPost)
	if goodRec.Code != http.StatusSeeOther {
		t.Fatalf("POST /login with configured Origin = %d, want 303 (body=%s)", goodRec.Code, goodRec.Body.String())
	}
	uiAuth.mu.Lock()
	gotRedirect := uiAuth.lastRedirect
	uiAuth.mu.Unlock()
	if gotRedirect != "https://gw.example.internal/login/callback" {
		t.Fatalf("redirect_uri = %q, want %q", gotRedirect, "https://gw.example.internal/login/callback")
	}

	// Scoped IPv6 literal hosts must preserve %25 zone escaping in both the
	// expected Origin and the OIDC login callback URL.
	for _, tc := range []struct {
		baseURL      string
		wantOrigin   string
		wantRedirect string
		wantHost     string
	}{
		{
			baseURL:      "https://[fe80::1%25eth0]",
			wantOrigin:   "https://[fe80::1%25eth0]",
			wantRedirect: "https://[fe80::1%25eth0]/login/callback",
			wantHost:     "[fe80::1%eth0]",
		},
		{
			baseURL:      "https://[fe80::1%25eth0]:8444/",
			wantOrigin:   "https://[fe80::1%25eth0]:8444",
			wantRedirect: "https://[fe80::1%25eth0]:8444/login/callback",
			wantHost:     "[fe80::1%eth0]:8444",
		},
	} {
		t.Run("scoped_ipv6_"+tc.baseURL, func(t *testing.T) {
			scopedHandler := NewHandler(svc, uiAuth, log, "gw1", WithBaseURL(tc.baseURL))
			getScoped := httptest.NewRequest(http.MethodGet, tc.wantOrigin+"/login", nil)
			getScopedRec := httptest.NewRecorder()
			scopedHandler.ServeHTTP(getScopedRec, getScoped)
			if getScopedRec.Code != http.StatusOK {
				t.Fatalf("GET /login = %d, want 200", getScopedRec.Code)
			}
			scopedCSRF := extractCSRF(t, getScopedRec.Body.String())
			var scopedCookie *http.Cookie
			for _, c := range getScopedRec.Result().Cookies() {
				if c.Name == loginCSRFCookieName {
					scopedCookie = c
				}
			}
			if scopedCookie == nil {
				t.Fatal("missing login CSRF cookie")
			}

			postScoped := httptest.NewRequest(http.MethodPost, tc.wantOrigin+"/login",
				strings.NewReader(url.Values{"csrf_token": {scopedCSRF}}.Encode()))
			postScoped.AddCookie(scopedCookie)
			postScoped.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			postScoped.Header.Set("Origin", tc.wantOrigin)
			postScopedRec := httptest.NewRecorder()
			scopedHandler.ServeHTTP(postScopedRec, postScoped)
			if postScopedRec.Code != http.StatusSeeOther {
				t.Fatalf("POST /login = %d, want 303 (body=%s)", postScopedRec.Code, postScopedRec.Body.String())
			}

			uiAuth.mu.Lock()
			got := uiAuth.lastRedirect
			uiAuth.mu.Unlock()
			if got != tc.wantRedirect {
				t.Fatalf("redirect_uri = %q, want %q", got, tc.wantRedirect)
			}
			parsed, err := url.Parse(got)
			if err != nil {
				t.Fatalf("url.Parse(%q): %v", got, err)
			}
			if parsed.Host != tc.wantHost || parsed.Path != "/login/callback" {
				t.Fatalf("parsed redirect_uri = (host=%q path=%q), want (%q, /login/callback)", parsed.Host, parsed.Path, tc.wantHost)
			}
		})
	}

	// Non-HTTPS or non-origin WithBaseURL values must be rejected at construction.
	for _, bad := range []string{
		"",
		"http://gw.example.internal",
		"http://127.0.0.1:8444",
		"https://gw.example.internal/subpath",
		"https://gw.example.internal?x=1",
		"https://user@gw.example.internal",
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Fatalf("WithBaseURL(%q) did not panic", bad)
				}
			}()
			_ = NewHandler(svc, uiAuth, log, "gw1", WithBaseURL(bad))
		}()
	}

	// Plaintext requests (r.TLS == nil) must be rejected and never emit a login callback,
	// both with and without WithBaseURL configured.
	for _, tc := range []struct {
		name   string
		h      *Handler
		origin string
	}{
		{"pinned https base with https origin on plaintext request", NewHandler(svc, uiAuth, log, "gw1", WithBaseURL("https://gw.example.internal/")), "https://gw.example.internal"},
		{"pinned https base with http origin on plaintext request", NewHandler(svc, uiAuth, log, "gw1", WithBaseURL("https://gw.example.internal")), "http://gw.example.internal"},
		{"unpinned base with http origin on plaintext request", NewHandler(svc, uiAuth, log, "gw1"), "http://gw.example.internal"},
		{"unpinned base with https origin on plaintext request", NewHandler(svc, uiAuth, log, "gw1"), "https://gw.example.internal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			uiAuth.mu.Lock()
			uiAuth.lastRedirect = ""
			uiAuth.mu.Unlock()

			plainGet := httptest.NewRequest(http.MethodGet, "http://gw.example.internal/login", nil)
			plainGetRec := httptest.NewRecorder()
			tc.h.ServeHTTP(plainGetRec, plainGet)
			plainCSRF := extractCSRF(t, plainGetRec.Body.String())
			var plainCookie *http.Cookie
			for _, c := range plainGetRec.Result().Cookies() {
				if c.Name == loginCSRFCookieName {
					plainCookie = c
				}
			}
			plainPost := httptest.NewRequest(http.MethodPost, "http://gw.example.internal/login",
				strings.NewReader(url.Values{"csrf_token": {plainCSRF}}.Encode()))
			plainPost.AddCookie(plainCookie)
			plainPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			plainPost.Header.Set("Origin", tc.origin)
			plainPostRec := httptest.NewRecorder()
			tc.h.ServeHTTP(plainPostRec, plainPost)
			if plainPostRec.Code != http.StatusForbidden {
				t.Fatalf("POST /login on plaintext request = %d, want 403", plainPostRec.Code)
			}
			uiAuth.mu.Lock()
			got := uiAuth.lastRedirect
			uiAuth.mu.Unlock()
			if got != "" {
				t.Fatalf("plaintext request called LoginAuthorizeURL with %q", got)
			}
		})
	}
}

func TestFilterLogForUIAllowlist(t *testing.T) {
	entries := []auditlog.Entry{
		{Message: "grant_approved", Attrs: []auditlog.Attr{
			{Key: "session", Value: "sess_1"},
			{Key: "grant", Value: "gr_1"},
			{Key: "request", Value: "req_secret_id"},
		}},
		{Message: "request_created", Attrs: []auditlog.Attr{{Key: "request", Value: "req_1"}}},
		{Message: "request_declined", Attrs: []auditlog.Attr{{Key: "request", Value: "req_1"}}},
		{Message: "request_expired", Attrs: []auditlog.Attr{{Key: "request", Value: "req_1"}}},
		{Message: "approval_denied", Attrs: []auditlog.Attr{{Key: "request", Value: "req_1"}, {Key: "actor", Value: "bob"}}},
		{Message: "approval_decline_denied", Attrs: []auditlog.Attr{{Key: "request", Value: "req_1"}, {Key: "actor", Value: "bob"}}},
		{Message: "future_unlisted_event", Attrs: []auditlog.Attr{{Key: "request", Value: "req_2"}}},
		{Message: "session_created", Attrs: []auditlog.Attr{{Key: "session", Value: "sess_1"}}},
		{Message: "identity_authority_started", Attrs: []auditlog.Attr{{Key: "session", Value: "sess_1"}, {Key: "principal_id", Value: "identity-1"}}},
		{Message: "identity_authority_ended", Attrs: []auditlog.Attr{{Key: "session", Value: "sess_1"}, {Key: "principal_id", Value: "identity-1"}, {Key: "reason", Value: "released by identity"}}},
		{Message: "token_proxy_request", Attrs: []auditlog.Attr{{Key: "secret_name", Value: "openai"}}},
	}

	got := filterLogForUI(entries)
	if len(got) != 4 {
		t.Fatalf("filtered entries = %+v (len %d), want 4", got, len(got))
	}
	if got[0].Message != "grant_approved" || got[1].Message != "identity_authority_started" || got[2].Message != "identity_authority_ended" || got[3].Message != "token_proxy_request" {
		t.Fatalf("unexpected messages: %+v", got)
	}
	for _, a := range got[0].Attrs {
		if a.Key == "request" {
			t.Fatalf("grant_approved still leaked request attr: %+v", got[0].Attrs)
		}
	}
}

func TestApprovalRepositoryIdentityVisibility(t *testing.T) {
	for _, tc := range []struct {
		name       string
		repoID     int64
		canApprove bool
	}{
		{name: "verified approver", repoID: 1729, canApprove: true},
		{name: "verified unauthorized viewer", repoID: 1729},
		{name: "unverified approver", canApprove: true},
		{name: "unverified unauthorized viewer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testStatusConfig()
			cfg.CredentialGroups = map[string][]string{
				"repository": {"github:read acme/*"},
				"other":      {"github:read elsewhere/*"},
			}
			cfg.Access = map[string]*config.AccessEntry{
				"repository": {Principals: []string{"user:owner"}},
				"other":      {Principals: []string{"user:viewer"}},
			}
			user := "viewer"
			if tc.canApprove {
				user = "owner"
			}
			log := auditlog.New(io.Discard, 10)
			svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
				if tc.repoID == 0 {
					return 0, errors.New("not found")
				}
				return tc.repoID, nil
			}))
			if err != nil {
				t.Fatal(err)
			}
			defer svc.Close()

			reqIdentity := newUIIdentity(t, svc)
			req, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{Identity: reqIdentity, Pairs: []credservice.PairInput{
				{Permission: "github:contents:read", Target: "Acme/Private"},
			}})
			if tc.repoID == 0 {
				if err == nil || req != nil {
					t.Fatalf("unverified repository created an approval: %+v, %v", req, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			uiAuth := &stubUIAuth{sub: user}
			ts, client := newStatusTLSServer(t, NewHandler(svc, uiAuth, log, "gw1"))
			cookie := signIn(t, client, ts.URL, uiAuth)
			r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/approve/"+req.RequestID, nil)
			if err != nil {
				t.Fatal(err)
			}
			r.AddCookie(cookie)
			resp, err := client.Do(r)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			raw, err := io.ReadAll(resp.Body)
			wantStatus := http.StatusForbidden
			if tc.canApprove {
				wantStatus = http.StatusOK
			}
			if err != nil || resp.StatusCode != wantStatus {
				t.Fatalf("read approval page: status %d, want %d, %v", resp.StatusCode, wantStatus, err)
			}
			html := string(raw)
			for _, check := range []struct {
				text string
				want bool
			}{
				{"acme/private", false},
				{"Your account cannot review this request.", !tc.canApprove},
				{"Acme/Private", tc.canApprove},
				{"Repository ID 1729", false},
				{`type="submit">Approve</button>`, tc.canApprove && tc.repoID > 0},
				{`type="submit">Decline</button>`, tc.canApprove},
			} {
				if strings.Contains(html, check.text) != check.want {
					t.Errorf("page contains %q = %v, want %v", check.text, !check.want, check.want)
				}
			}
		})
	}
}

func TestUsernameChangeInvalidatesUISessions(t *testing.T) {
	const subject = "stable-subject"
	auth := &stubUIAuth{sub: subject, username: "old-name", groups: []string{"viewers"}}
	cfg := testStatusConfig()
	cfg.IDP.UsernameClaim = "preferred_username"
	cfg.IDP.UsernameClaimUnique = true
	cfg.Access["all-github"] = &config.AccessEntry{Principals: []string{"user:old-name"}}
	cfg.Access["gateway:sessions"] = &config.AccessEntry{Principals: []string{"idp:viewers"}}
	log := auditlog.New(io.Discard, 10)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts, client := newStatusTLSServer(t, NewHandler(svc, auth, log, "gw1"))
	oldCookies := []*http.Cookie{
		signIn(t, client, ts.URL, auth),
		signIn(t, client, ts.URL, auth),
	}
	ctx := context.Background()
	pending := func() *credservice.RequestAccessResult {
		t.Helper()
		identity := newUIIdentity(t, svc)
		res, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity,
			Pairs: []credservice.PairInput{{Permission: "github:contents:write", Target: "acme/infra"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		return res
	}()

	auth.mu.Lock()
	auth.username = "new-name"
	auth.mu.Unlock()
	newCookie := signIn(t, client, ts.URL, auth)

	getPage := func(cookie *http.Cookie) (int, string) {
		t.Helper()
		r, err := http.NewRequest(http.MethodGet, ts.URL+"/approve/"+pending.RequestID, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.AddCookie(cookie)
		resp, err := client.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp.StatusCode, string(body)
	}
	for _, cookie := range oldCookies {
		if code, _ := getPage(cookie); code != http.StatusSeeOther {
			t.Errorf("old cookie returned %d, want redirect to login", code)
		}
	}
	if code, page := getPage(newCookie); code != http.StatusForbidden || !strings.Contains(page, "Your account cannot review this request.") || strings.Contains(page, "approval_terms") {
		t.Errorf("new cookie approval page = %d, want generic 403", code)
	}
}

func TestGrantSelfRevokeFollowsOIDCSubject(t *testing.T) {
	const originalSub = "original-subject"
	const oldName = "old-name"
	auth := &stubUIAuth{sub: originalSub, username: oldName, groups: []string{"viewers"}}
	cfg := testStatusConfig()
	cfg.IDP.UsernameClaim = "preferred_username"
	cfg.IDP.UsernameClaimUnique = true
	cfg.Access["all-github"] = &config.AccessEntry{Principals: []string{"user:" + oldName, "user:new-name"}}
	cfg.Access["gateway:sessions"] = &config.AccessEntry{Principals: []string{"idp:viewers"}}
	log := auditlog.New(io.Discard, 10)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts, client := newStatusTLSServer(t, NewHandler(svc, auth, log, "gw1"))
	signIn(t, client, ts.URL, auth)
	ctx := credservice.WithActorIdentity(context.Background(), auth.Issuer(), originalSub)
	reqIdentity := newUIIdentity(t, svc)
	req, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: reqIdentity,
		Pairs: []credservice.PairInput{{Permission: "github:contents:write", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	view, err := svc.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	grant, err := svc.ApproveRequest(approveCtx(ctx, view), req.RequestID, oldName, nil)
	if err != nil {
		t.Fatal(err)
	}

	login := func(subject, username string) *http.Cookie {
		t.Helper()
		auth.mu.Lock()
		auth.sub, auth.username = subject, username
		auth.mu.Unlock()
		return signIn(t, client, ts.URL, auth)
	}
	owner := login(originalSub, "new-name")
	replacement := login("replacement-subject", oldName)

	checkRevoke := func(cookie *http.Cookie, wantForm bool, wantStatus int) {
		t.Helper()
		get, _ := http.NewRequest(http.MethodGet, ts.URL+"/", nil)
		get.AddCookie(cookie)
		page, err := client.Do(get)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(page.Body)
		page.Body.Close()
		if err != nil || page.StatusCode != http.StatusOK {
			t.Fatalf("sessions page: status=%d err=%v", page.StatusCode, err)
		}
		if hasForm := strings.Contains(string(body), `value="`+grant.GrantID+`"`); hasForm != wantForm {
			t.Fatalf("revoke form visible=%t, want %t", hasForm, wantForm)
		}

		form := url.Values{
			"csrf_token":   {extractCSRF(t, string(body))},
			"authority_id": {req.SessionID},
			"grant_id":     {grant.GrantID},
		}
		post, _ := http.NewRequest(http.MethodPost, ts.URL+"/revoke/grant", strings.NewReader(form.Encode()))
		post.AddCookie(cookie)
		post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		post.Header.Set("Origin", ts.URL)
		response, err := client.Do(post)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if response.StatusCode != wantStatus {
			t.Fatalf("revoke POST = %d, want %d", response.StatusCode, wantStatus)
		}
	}

	checkRevoke(replacement, false, http.StatusForbidden)
	snapshot, err := svc.StatusSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(snapshot.Sessions) != 1 || len(snapshot.Sessions[0].Grants) != 1 ||
		snapshot.Sessions[0].Grants[0].ApprovedBy != oldName {
		t.Fatal("grant lost its historical approver name")
	}
	checkRevoke(owner, true, http.StatusSeeOther)
}

func newUIIdentityWithSlug(t *testing.T, svc *credservice.Manager, slug string) (credservice.Identity, string) {
	t.Helper()
	req, resp := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token, slug)
	identity, err := svc.Admit(req)
	if err != nil {
		t.Fatal(err)
	}
	return identity, resp.Name
}

func newUIIdentity(t *testing.T, svc *credservice.Manager) credservice.Identity {
	t.Helper()
	identity, _ := newUIIdentityWithSlug(t, svc, "ui")
	return identity
}

func TestRawRedemptionAuditPageShowsOnlyIDs(t *testing.T) {
	log := auditlog.New(io.Discard, 10)
	log.Info("raw_redeemed", "principal_id", "identity-raw", "grant", "gr_raw",
		"value", "private-raw-canary", "secret_name", "private-secret-name")
	request := renderTestUI(t, &reviewRenderService{}, log)
	expectPage(t, request(http.MethodGet, "/log", nil), http.StatusOK,
		[]string{"Raw Secret Redeemed", "identity-raw", "gr_raw"},
		[]string{"private-raw-canary", "private-secret-name", "secret_name"})
}

func TestRevokeIdentityTransitionsThroughStatusPage(t *testing.T) {
	log := auditlog.New(io.Discard, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	uiReq := renderTestUI(t, svc, log)
	agentPost := func(peer *http.Request, path, body string, want int) string {
		t.Helper()
		req := httptest.NewRequest(http.MethodPost, enrolled.Origin+path, strings.NewReader(body))
		req.TLS = peer.TLS
		rec := httptest.NewRecorder()
		svc.AgentHandler().ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("POST %s = %d %s, want %d", path, rec.Code, rec.Body.String(), want)
		}
		return rec.Body.String()
	}
	extractPrincipalID := func(body string) string {
		t.Helper()
		const marker = `name="principal_id" value="`
		idx := strings.Index(body, marker)
		if idx < 0 {
			t.Fatalf("missing principal_id input in page:\n%s", body)
		}
		rest := body[idx+len(marker):]
		end := strings.IndexByte(rest, '"')
		if end <= 0 {
			t.Fatalf("malformed principal_id input in page:\n%s", body)
		}
		return rest[:end]
	}

	// Case 1: Session removed between page render and click.
	p1, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token, "ui-removed")
	id1, err := svc.Admit(p1)
	if err != nil {
		t.Fatal(err)
	}
	tokResp1 := agentPost(p1, "/gw/v1/tokenize", `{"value":"secret-one"}`, http.StatusOK)
	var tok1 struct {
		Ref string `json:"ref"`
	}
	if err := json.Unmarshal([]byte(tokResp1), &tok1); err != nil {
		t.Fatal(err)
	}
	ownID1 := strings.TrimPrefix(tok1.Ref, "gwref:stored/")
	if _, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: id1, Lifetime: "1h", Pairs: []credservice.PairInput{{Permission: "github:read", Target: "acme/widgets"}},
	}); err != nil {
		t.Fatal(err)
	}

	// Render page while both session and own token exist.
	page1 := uiReq(http.MethodGet, "/", nil)
	if page1.Code != http.StatusOK {
		t.Fatalf("GET / = %d", page1.Code)
	}
	csrf1 := extractCSRF(t, page1.Body.String())
	pid1 := extractPrincipalID(page1.Body.String())

	// Release ends the session before owner clicks "End current access".
	agentPost(p1, "/gw/v1/release", `{"all":true}`, http.StatusOK)

	post1 := uiReq(http.MethodPost, "/revoke/identity", url.Values{
		"csrf_token":   {csrf1},
		"principal_id": {pid1},
	})
	if post1.Code != http.StatusSeeOther {
		t.Fatalf("POST /revoke/identity (session removed) = %d %s", post1.Code, post1.Body.String())
	}
	// Ending access ends the creator's grants on its stored secret, not
	// the secret.
	agentPost(p1, "/gw/v1/raw/redeem", `{"items":[{"stored":"`+ownID1+`","max_value_bytes":64}],"available_value_bytes":64}`, http.StatusForbidden)
	requireStored := func(id string) {
		t.Helper()
		views, err := svc.StoredSecrets(t.Context())
		if err != nil || !slices.ContainsFunc(views, func(v credservice.StoredSecretView) bool { return v.Ref == "gwref:stored/"+id && len(v.Grants) == 0 }) {
			t.Fatalf("stored secret %s gone or still granted after revoke: %+v %v", id, views, err)
		}
	}
	requireStored(ownID1)

	// Case 2: Session added between page render and click.
	p2, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token, "ui-added")
	id2, err := svc.Admit(p2)
	if err != nil {
		t.Fatal(err)
	}
	tokResp2 := agentPost(p2, "/gw/v1/tokenize", `{"value":"secret-two"}`, http.StatusOK)
	var tok2 struct {
		Ref string `json:"ref"`
	}
	if err := json.Unmarshal([]byte(tokResp2), &tok2); err != nil {
		t.Fatal(err)
	}
	ownID2 := strings.TrimPrefix(tok2.Ref, "gwref:stored/")

	// Render page while identity has only its grants on the stored secret.
	page2 := uiReq(http.MethodGet, "/", nil)
	if page2.Code != http.StatusOK {
		t.Fatalf("GET / = %d", page2.Code)
	}
	csrf2 := extractCSRF(t, page2.Body.String())
	pid2 := extractPrincipalID(page2.Body.String())

	// Before owner clicks, identity acquires an active grant.
	req2, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: id2, Lifetime: "1h", Pairs: []credservice.PairInput{{Permission: "github:read", Target: "acme/widgets"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, live := svc.SessionLive(req2.SessionID); !live {
		t.Fatal("expected live session before click")
	}

	post2 := uiReq(http.MethodPost, "/revoke/identity", url.Values{
		"csrf_token":   {csrf2},
		"principal_id": {pid2},
	})
	if post2.Code != http.StatusSeeOther {
		t.Fatalf("POST /revoke/identity (session added) = %d %s", post2.Code, post2.Body.String())
	}
	if _, live := svc.SessionLive(req2.SessionID); live {
		t.Fatal("POST /revoke/identity left newly added session live")
	}
	agentPost(p2, "/gw/v1/raw/redeem", `{"items":[{"stored":"`+ownID2+`","max_value_bytes":64}],"available_value_bytes":64}`, http.StatusForbidden)
	requireStored(ownID2)
}

func TestSessionStorePerSubjectCapAndStoreFullProtection(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	cfg := testStatusConfig()
	cfg.Access[config.BuiltinPermSessions] = &config.AccessEntry{
		Principals: []string{"user:approver-1", "user:approver-2", "user:approver-3"},
	}
	svc, err := credservice.NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	auth := &stubUIAuth{sub: "approver-3"}
	h := NewHandler(svc, auth, auditlog.New(&bytes.Buffer{}, 50), "test", WithBaseURL("https://ui.example.com"))
	h.now = func() time.Time { return now }
	h.maxSessionsPerSubject = 2
	h.maxSessions = 3

	login := func(at time.Time, sub, username string) (*http.Cookie, error) {
		now = at
		rec := httptest.NewRecorder()
		err := h.createSession(rec, "https://idp.example.com", idp.User{Sub: sub, Username: username})
		if err != nil {
			return nil, err
		}
		for _, c := range rec.Result().Cookies() {
			if c.Name == sessionCookieName {
				return c, nil
			}
		}
		t.Fatal("missing session cookie")
		return nil, nil
	}
	valid := func(c *http.Cookie) bool {
		req := httptest.NewRequest(http.MethodGet, "https://ui.example.com/", nil)
		req.AddCookie(c)
		_, ok := h.authenticatedSession(req)
		return ok
	}

	// Owner 2 signs in first (oldest session overall).
	owner2C1, err := login(now, "sub-2", "approver-2")
	if err != nil {
		t.Fatalf("owner2 login: %v", err)
	}

	// Owner 1 signs in repeatedly past maxSessionsPerSubject=2.
	// Only owner 1's oldest session may be evicted; owner 2's older live session stays valid.
	owner1C1, err := login(now.Add(1*time.Minute), "sub-1", "approver-1")
	if err != nil {
		t.Fatalf("owner1 login 1: %v", err)
	}
	owner1C2, err := login(now.Add(2*time.Minute), "sub-1", "approver-1")
	if err != nil {
		t.Fatalf("owner1 login 2: %v", err)
	}
	owner1C3, err := login(now.Add(3*time.Minute), "sub-1", "approver-1")
	if err != nil {
		t.Fatalf("owner1 login 3: %v", err)
	}

	h.sessMu.Lock()
	gotLen := len(h.sessions)
	h.sessMu.Unlock()
	if gotLen != 3 {
		t.Fatalf("len(sessions) = %d, want 3", gotLen)
	}
	if valid(owner1C1) {
		t.Fatal("owner 1's oldest session was not evicted at per-subject cap")
	}
	if !valid(owner2C1) {
		t.Fatal("owner 2's older live session was evicted by owner 1")
	}
	if !valid(owner1C2) || !valid(owner1C3) {
		t.Fatal("owner 1's newest sessions should remain valid")
	}

	// Store is now full (3/3: owner 2 x1, owner 1 x2).
	// Owner 3 must be rejected with errSessionCapacity (and HTTP 503 on callback)
	// without evicting owner 1 or owner 2's live sessions.
	if _, err := login(now.Add(4*time.Minute), "sub-3", "approver-3"); !errors.Is(err, errSessionCapacity) {
		t.Fatalf("owner3 login when store full: err = %v, want errSessionCapacity", err)
	}
	// Exercise the full OIDC login callback path to verify HTTP 503 response.
	now = now.Add(5 * time.Minute)
	verifierSum := sha256.Sum256([]byte("verifier"))
	auth.lastRedirect = "https://ui.example.com/login/callback"
	auth.lastNonce = "nonce"
	auth.lastChallenge = base64.RawURLEncoding.EncodeToString(verifierSum[:])
	tx, err := h.sealLoginCookie(loginCookiePayload{
		State: "state-cap", CodeVerifier: secret.New("verifier"), Nonce: "nonce",
		RedirectURI: "https://ui.example.com/login/callback", NextPath: "/",
		ExpiresUnix: now.Add(5 * time.Minute).Unix(),
		Sequence:    h.nextLoginSequence.Add(1),
	})
	if err != nil {
		t.Fatal(err)
	}
	cbReq := httptest.NewRequest(http.MethodGet, "https://ui.example.com/login/callback?state=state-cap&code=ok", nil)
	cbReq.AddCookie(&http.Cookie{Name: loginTxCookieName, Value: tx})
	cbRec := httptest.NewRecorder()
	h.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusServiceUnavailable {
		t.Fatalf("callback at session capacity = %d, want 503", cbRec.Code)
	}
	if !valid(owner2C1) || !valid(owner1C2) || !valid(owner1C3) {
		t.Fatal("existing owners' live sessions were disrupted when store was full")
	}

	// Owner 2 (who already holds a slot) can still sign in again when global store is full
	// by replacing only their own oldest session without touching owner 1.
	owner2C2, err := login(now.Add(6*time.Minute), "sub-2", "approver-2")
	if err != nil {
		t.Fatalf("owner2 re-login when store full: %v", err)
	}
	if valid(owner2C1) {
		t.Fatal("owner 2's old session should have been replaced")
	}
	if !valid(owner2C2) || !valid(owner1C2) || !valid(owner1C3) {
		t.Fatal("expected owner 2's new session and owner 1's sessions to remain valid")
	}

	// Once existing sessions expire, owner 3 can sign in cleanly.
	owner3C1, err := login(now.Add(sessionLifetime+time.Hour), "sub-3", "approver-3")
	if err != nil {
		t.Fatalf("owner3 login after expiry: %v", err)
	}
	if !valid(owner3C1) {
		t.Fatal("owner 3 session should be valid after expired entries reclaimed")
	}
}

func TestUISessionExpiresAfterOneHour(t *testing.T) {
	svc, err := credservice.NewUnlocked(testStatusConfig(), auditlog.New(&bytes.Buffer{}, 50))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	h := NewHandler(svc, &stubUIAuth{sub: "approver-1"}, auditlog.New(&bytes.Buffer{}, 50), "test", WithBaseURL("https://ui.example.com"))
	h.now = func() time.Time { return now }

	rec := httptest.NewRecorder()
	if err := h.createSession(rec, "https://idp.example.com", idp.User{Sub: "s1", Username: "approver-1", Groups: []string{"ops"}}); err != nil {
		t.Fatalf("createSession: %v", err)
	}
	cookie := rec.Result().Cookies()[0]
	if cookie.MaxAge != int(time.Hour/time.Second) {
		t.Fatalf("session cookie MaxAge = %d, want %d", cookie.MaxAge, int(time.Hour/time.Second))
	}

	reqAt := func(at time.Time) (*uiSession, bool) {
		now = at
		r := httptest.NewRequest(http.MethodGet, "https://ui.example.com/", nil)
		r.AddCookie(cookie)
		return h.authenticatedSession(r)
	}
	if sess, ok := reqAt(now.Add(59 * time.Minute)); !ok || len(sess.groups) != 1 || sess.groups[0] != "ops" {
		t.Fatalf("session at 59m = (%+v, %v), want active with session groups", sess, ok)
	}
	if sess, ok := reqAt(now.Add(time.Hour)); ok {
		t.Fatalf("session at 1h = %+v, want expired", sess)
	}
}

func TestCompactRevokeXFormsPostExactGrant(t *testing.T) {
	cfg := testStatusConfig()
	cfg.CredentialGroups["all-github"] = []string{
		"github:contents:read acme/*",
		"github:pull-requests:read acme/*",
		"github:contents:write acme/*@*",
	}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	identity := newUIIdentity(t, svc)
	approveOne := func(perm, target string) (string, string) {
		t.Helper()
		req, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
			Identity: identity,
			Pairs:    []credservice.PairInput{{Permission: perm, Target: target}},
		})
		if err != nil {
			t.Fatalf("RequestAccess(%s %s): %v", perm, target, err)
		}
		view, err := svc.ApprovePageView(t.Context(), req.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		res, err := svc.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(t.Context(), view.Terms), view.RequestNonce), req.RequestID, "approver-1", nil)
		if err != nil {
			t.Fatal(err)
		}
		return req.SessionID, res.GrantID
	}

	authID, gRead := approveOne("github:contents:read", "acme/widgets")
	_, gPR := approveOne("github:pull-requests:read", "acme/widgets")
	branchTarget := "acme/widgets@" + identity.BranchPrefix().String() + "feature"
	_, gBranch := approveOne("github:contents:write", branchTarget)

	snap, err := svc.StatusSnapshot(t.Context())
	if err != nil || len(snap.Sessions) != 1 {
		t.Fatalf("StatusSnapshot: err=%v sessions=%d", err, len(snap.Sessions))
	}
	agentName := snap.Sessions[0].Identity.Name

	request := renderTestUI(t, svc, log)
	page := request(http.MethodGet, "/", nil)
	if page.Code != http.StatusOK {
		t.Fatalf("GET / = %d, want 200", page.Code)
	}
	body := page.Body.String()
	csrf := extractCSRF(t, body)

	// Repo-level Contents Read and Pull Requests Read share the compact badge+✕ layout; branch write uses row-end revoke-x.
	for _, want := range []string{
		`<div class="right-badge right-read has-revoke"><span>Contents Read</span><form class="revoke-form" method="post" action="/revoke/grant"><input type="hidden" name="csrf_token" value="` + csrf + `"><input type="hidden" name="authority_id" value="` + authID + `"><input type="hidden" name="grant_id" value="` + gRead + `"><button class="badge-revoke" type="submit" aria-label="Revoke GitHub Contents Read acme/widgets for ` + agentName + `" title="Revoke GitHub Contents Read acme/widgets for ` + agentName + `">`,
		`<div class="right-badge right-pr has-revoke"><span>Pull Requests Read</span><form class="revoke-form" method="post" action="/revoke/grant"><input type="hidden" name="csrf_token" value="` + csrf + `"><input type="hidden" name="authority_id" value="` + authID + `"><input type="hidden" name="grant_id" value="` + gPR + `"><button class="badge-revoke" type="submit" aria-label="Revoke GitHub Pull Requests Read acme/widgets for ` + agentName + `" title="Revoke GitHub Pull Requests Read acme/widgets for ` + agentName + `">`,
		`<form class="revoke-form" method="post" action="/revoke/grant"><input type="hidden" name="csrf_token" value="` + csrf + `"><input type="hidden" name="authority_id" value="` + authID + `"><input type="hidden" name="grant_id" value="` + gBranch + `"><button class="revoke-x" type="submit" aria-label="Revoke GitHub Contents Write ` + branchTarget + ` for ` + agentName + `" title="Revoke GitHub Contents Write ` + branchTarget + ` for ` + agentName + `">`,
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("GET / missing expected revoke form:\nwant: %s\ngot:\n%s", want, body)
		}
	}

	// Submitting the Pull Requests badge-revoke form revokes ONLY gPR.
	post := request(http.MethodPost, "/revoke/grant", url.Values{
		"csrf_token":   {csrf},
		"authority_id": {authID},
		"grant_id":     {gPR},
	})
	if post.Code != http.StatusSeeOther {
		t.Fatalf("POST /revoke/grant (gPR) = %d, want 303", post.Code)
	}
	afterPR := request(http.MethodGet, "/", nil).Body.String()
	if strings.Contains(afterPR, gPR) {
		t.Fatalf("revoked grant %s still present after badge-revoke POST", gPR)
	}
	if !strings.Contains(afterPR, gRead) || !strings.Contains(afterPR, gBranch) {
		t.Fatalf("sibling grants should remain active after revoking %s", gPR)
	}

	// Submitting the branch revoke-x form revokes ONLY gBranch, leaving gRead active.
	csrf2 := extractCSRF(t, afterPR)
	post2 := request(http.MethodPost, "/revoke/grant", url.Values{
		"csrf_token":   {csrf2},
		"authority_id": {authID},
		"grant_id":     {gBranch},
	})
	if post2.Code != http.StatusSeeOther {
		t.Fatalf("POST /revoke/grant (gBranch) = %d, want 303", post2.Code)
	}
	afterBranch := request(http.MethodGet, "/", nil).Body.String()
	if strings.Contains(afterBranch, gBranch) {
		t.Fatalf("revoked grant %s still present after revoke-x POST", gBranch)
	}
	if !strings.Contains(afterBranch, gRead) {
		t.Fatalf("read grant %s should still be active", gRead)
	}
}

func TestUILoginDeletesOtherSessionsWithDifferentGroups(t *testing.T) {
	cfg := testStatusConfig()
	cfg.Access[config.BuiltinPermSessions] = &config.AccessEntry{Principals: []string{"idp:ops", "idp:admins"}}
	svc, err := credservice.NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	h := NewHandler(svc, &stubUIAuth{sub: "alice"}, auditlog.New(&bytes.Buffer{}, 50), "test", WithBaseURL("https://ui.example.com"))
	h.now = func() time.Time { return now }

	login := func(sub, username string, groups []string) *http.Cookie {
		t.Helper()
		rec := httptest.NewRecorder()
		if err := h.createSession(rec, "https://idp.example.com", idp.User{
			Sub: sub, Username: username, Groups: groups,
		}); err != nil {
			t.Fatalf("createSession(%s, %v): %v", username, groups, err)
		}
		return rec.Result().Cookies()[0]
	}
	valid := func(c *http.Cookie) bool {
		r := httptest.NewRequest(http.MethodGet, "https://ui.example.com/", nil)
		r.AddCookie(c)
		_, ok := h.authenticatedSession(r)
		return ok
	}

	alice1 := login("sub-alice", "alice", []string{"ops", "admins"})
	bob := login("sub-bob", "bob", []string{"ops", "admins"})

	// Re-login with identical group set (different order / duplicate) keeps prior session.
	alice2 := login("sub-alice", "alice", []string{"admins", "ops", "ops"})
	if !valid(alice1) || !valid(alice2) || !valid(bob) {
		t.Fatal("re-login with unchanged group set unexpectedly deleted a live session")
	}

	// Re-login with fewer groups immediately deletes Alice's stale-group sessions,
	// while keeping Alice's new session and Bob's session intact.
	alice3 := login("sub-alice", "alice", []string{"ops"})
	if valid(alice1) || valid(alice2) {
		t.Fatal("stale-group sessions survived re-login with fewer groups")
	}
	if !valid(alice3) {
		t.Fatal("new session after group reduction is not valid")
	}
	if !valid(bob) {
		t.Fatal("another user's session was disrupted by Alice's re-login")
	}
}

type deadlineCaptureAuth struct {
	issuer        string
	startDeadline time.Time
	startOK       bool
	cbDeadline    time.Time
	cbOK          bool
}

func (a *deadlineCaptureAuth) Issuer() string { return a.issuer }

func (a *deadlineCaptureAuth) LoginAuthorizeURL(ctx context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	a.startDeadline, a.startOK = ctx.Deadline()
	return a.issuer + "/authorize?state=" + url.QueryEscape(state), nil
}

func (a *deadlineCaptureAuth) ExchangeAndVerifyUser(ctx context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.User, error) {
	a.cbDeadline, a.cbOK = ctx.Deadline()
	return idp.User{Sub: "approver-1", Username: "approver-1"}, nil
}

func TestLoginHandlersEnforceSharedAuthDeadline(t *testing.T) {
	svc, err := credservice.NewUnlocked(enrolled.Config(t, testStatusConfig(), time.Now()), auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	auth := &deadlineCaptureAuth{issuer: "https://idp.example.com"}
	h := NewHandler(svc, auth, auditlog.New(&bytes.Buffer{}, 50), "test", WithBaseURL("https://ui.example.com"))

	// GET /login -> obtain login CSRF cookie & token.
	getLogin := httptest.NewRequest(http.MethodGet, "https://ui.example.com/login", nil)
	wGet := httptest.NewRecorder()
	h.ServeHTTP(wGet, getLogin)
	if wGet.Code != http.StatusOK {
		t.Fatalf("GET /login = %d", wGet.Code)
	}
	var csrfCookie *http.Cookie
	for _, c := range wGet.Result().Cookies() {
		if c.Name == loginCSRFCookieName {
			csrfCookie = c
		}
	}
	if csrfCookie == nil {
		t.Fatal("missing login CSRF cookie")
	}

	// POST /login -> LoginAuthorizeURL must receive a deadline <= LoginAuthTimeout (< 30s WriteTimeout).
	beforeStart := time.Now()
	postLogin := httptest.NewRequest(http.MethodPost, "https://ui.example.com/login",
		strings.NewReader(url.Values{"csrf_token": {csrfCookie.Value}}.Encode()))
	postLogin.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postLogin.Header.Set("Origin", "https://ui.example.com")
	postLogin.AddCookie(csrfCookie)
	wPost := httptest.NewRecorder()
	h.ServeHTTP(wPost, postLogin)
	if wPost.Code != http.StatusSeeOther {
		t.Fatalf("POST /login = %d: %s", wPost.Code, wPost.Body.String())
	}
	if !auth.startOK {
		t.Fatal("LoginAuthorizeURL context had no deadline")
	}
	if rem := auth.startDeadline.Sub(beforeStart); rem <= 0 || rem > LoginAuthTimeout+time.Second {
		t.Fatalf("LoginAuthorizeURL deadline offset = %v, want (0, %v]", rem, LoginAuthTimeout)
	}

	var txCookie *http.Cookie
	for _, c := range wPost.Result().Cookies() {
		if c.Name == loginTxCookieName {
			txCookie = c
		}
	}
	loc, err := url.Parse(wPost.Header().Get("Location"))
	if err != nil {
		t.Fatal(err)
	}
	state := loc.Query().Get("state")

	// GET /login/callback -> ExchangeAndVerifyUser must receive one shared deadline <= LoginAuthTimeout (< 30s WriteTimeout).
	beforeCB := time.Now()
	cbReq := httptest.NewRequest(http.MethodGet, "https://ui.example.com/login/callback?code=ok&state="+url.QueryEscape(state), nil)
	cbReq.AddCookie(txCookie)
	wCB := httptest.NewRecorder()
	h.ServeHTTP(wCB, cbReq)
	if wCB.Code != http.StatusSeeOther {
		t.Fatalf("GET /login/callback = %d: %s", wCB.Code, wCB.Body.String())
	}
	if !auth.cbOK {
		t.Fatal("ExchangeAndVerifyUser context had no deadline")
	}
	if rem := auth.cbDeadline.Sub(beforeCB); rem <= 0 || rem > LoginAuthTimeout+time.Second {
		t.Fatalf("ExchangeAndVerifyUser deadline offset = %v, want (0, %v]", rem, LoginAuthTimeout)
	}
}
