package statuspage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/pocketid"
)

type stubOIDC struct {
	mu            sync.Mutex
	lastState     string
	lastChallenge string
}

func (s *stubOIDC) PushAuthorizationRequest(_ context.Context, in pocketid.PARInput) (*pocketid.PARResponse, error) {
	s.mu.Lock()
	s.lastState = in.State
	s.lastChallenge = in.CodeChallenge
	s.mu.Unlock()
	return &pocketid.PARResponse{
		RequestURI: "urn:ietf:params:oauth:request_uri:ui-par-1",
		ExpiresIn:  60,
	}, nil
}

func (s *stubOIDC) AuthorizeURL(requestURI string) string {
	return "https://auth.hall-andersen.dk/authorize?client_id=gateway-finbox&request_uri=" + url.QueryEscape(requestURI)
}

func (s *stubOIDC) ExchangeCode(_ context.Context, in pocketid.ExchangeCodeInput) (*pocketid.TokenResponse, *pocketid.IntrospectionResult, error) {
	s.mu.Lock()
	expectedChallenge := s.lastChallenge
	s.mu.Unlock()
	sum := sha256.Sum256([]byte(in.CodeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != expectedChallenge {
		return nil, nil, errors.New("pkce mismatch")
	}
	return &pocketid.TokenResponse{
		AccessToken:  "at-sp-secret-token",
		RefreshToken: "rt-sp-secret-token",
		ExpiresIn:    43200,
	}, &pocketid.IntrospectionResult{
		Active:    true,
		ClientID:  "gateway-finbox",
		Audiences: []string{"https://gateway.hall-andersen.dk"},
		Sub:       "approver-1",
		Scopes:    in.ExpectedScopes,
		ExpiresAt: time.Now().Add(12 * time.Hour),
	}, nil
}

func (s *stubOIDC) Introspect(_ context.Context, _ string, scopes []string) (*pocketid.IntrospectionResult, error) {
	return &pocketid.IntrospectionResult{Active: true, Scopes: scopes, ExpiresAt: time.Now().Add(time.Hour)}, nil
}
func (s *stubOIDC) RefreshTokenOnly(_ context.Context, _ string, _ []string) (*pocketid.TokenResponse, error) {
	return &pocketid.TokenResponse{AccessToken: "at-2", RefreshToken: "rt-2"}, nil
}
func (s *stubOIDC) InvalidateToken(string) {}

type stubUIAuth struct {
	mu            sync.Mutex
	lastState     string
	lastNonce     string
	lastChallenge string
	lastRedirect  string
	sub           string
	groups        []string
	failExchange  bool
}

func (u *stubUIAuth) LoginAuthorizeURL(redirectURI, state, nonce, codeChallenge string) string {
	u.mu.Lock()
	u.lastState = state
	u.lastNonce = nonce
	u.lastChallenge = codeChallenge
	u.lastRedirect = redirectURI
	u.mu.Unlock()
	return "https://auth.hall-andersen.dk/authorize?client_id=gateway-finbox-ui&scope=openid&state=" + url.QueryEscape(state)
}

func (u *stubUIAuth) ExchangeAndVerifyUser(_ context.Context, code, redirectURI, codeVerifier, expectedNonce string) (pocketid.UIUser, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.failExchange || code == "" {
		return pocketid.UIUser{}, pocketid.ErrIDTokenInvalid
	}
	if redirectURI != u.lastRedirect || expectedNonce != u.lastNonce {
		return pocketid.UIUser{}, pocketid.ErrIDTokenInvalid
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != u.lastChallenge {
		return pocketid.UIUser{}, pocketid.ErrIDTokenInvalid
	}
	sub := u.sub
	if sub == "" {
		sub = "approver-1"
	}
	return pocketid.UIUser{Sub: sub, Groups: append([]string(nil), u.groups...)}, nil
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
	if !strings.Contains(body, "/static/bastion-bg.jpg") || !strings.Contains(body, "Peter van de Velde") {
		t.Fatalf("login page missing embedded painting and credit")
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
	auth.mu.Unlock()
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
		Instance: "finbox",
		StatusPage: config.StatusPageConfig{
			Addr:       "127.0.0.1:8444",
			Cert:       "/tmp/status.crt",
			Key:        "/tmp/status.key",
			BaseURL:    "https://finbox.tailnet.ts.net",
			UIClientID: "gateway-finbox-ui",
		},
		PocketID: config.PocketIDConfig{
			Issuer:       "https://auth.hall-andersen.dk",
			API:          "https://gateway.hall-andersen.dk",
			ClientID:     "gateway-finbox",
			ClientSecret: "do-not-leak-client-secret",
			ApproverSub:  "approver-1",
		},
		Lifetimes: config.LifetimesConfig{
			Access:        config.Duration(12 * time.Hour),
			RefreshWindow: config.Duration(24 * time.Hour),
			SessionIdle:   config.Duration(60 * time.Minute),
		},
		GitHub: config.GitHubConfig{
			Token: "do-not-leak-github-token",
		},
		Secrets: map[string]config.SecretConfig{
			"openai": {
				Value:        "do-not-leak-openai-key",
				Destinations: []string{"https://api.openai.com"},
				Inject:       config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
				Profile:      "inference",
			},
		},
		Boxes: map[string]config.BoxConfig{
			"buildbox": {
				Host:     "buildbox.tailnet:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]config.BoxAccountConfig{"agent": {Key: "do-not-leak-box-key"}},
			},
		},
		LoadedAt: time.Now().UTC(),
	}
}

func TestUILoginApproveSessionsLogRevokeAndLogout(t *testing.T) {
	oidc := &stubOIDC{}
	uiAuth := &stubUIAuth{}
	log := auditlog.New(&bytes.Buffer{}, 50)
	cfg := testStatusConfig()
	svc, err := credservice.NewUnlocked(cfg, oidc, log)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	res, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{
			{Permission: "github:write", Target: "rot256/infra@agent/abc/work"},
			{Permission: "github:read", Target: "rot256/secrets-notes"},
			{Permission: "token:use", Target: "https://api.openai.com"},
		},
	})
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}

	ts := httptest.NewServer(NewHandler(svc, uiAuth, log, "finbox"))
	defer ts.Close()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	// 0. Embedded painting is served with CSP.
	resp, err := client.Get(ts.URL + "/static/bastion-bg.jpg")
	if err != nil {
		t.Fatal(err)
	}
	imgBytes, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || len(imgBytes) == 0 || resp.Header.Get("Content-Type") != "image/jpeg" {
		t.Fatalf("bastion-bg.jpg failed: status=%d ct=%q len=%d", resp.StatusCode, resp.Header.Get("Content-Type"), len(imgBytes))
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

	// 2. Sign in via Pocket ID public PKCE flow.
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
	if strings.Contains(sessHTML, res.RequestID[:8]) || strings.Contains(sessHTML, "Pending") {
		t.Errorf("sessions page must never list pending requests")
	}

	// 4. Approve page renders mockup (button reads "Approve") and starts PAR on POST.
	resp, apHTML := doGet("/approve/" + res.RequestID)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /approve = %d, want 200", resp.StatusCode)
	}
	if csp := resp.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("missing CSP header: %q", csp)
	}
	if strings.Contains(apHTML, "style=") || strings.Contains(apHTML, "<script") {
		t.Errorf("approve page must not contain inline styles or scripts")
	}
	for _, want := range []string{"<h1>Approval</h1>", "rot256/infra", "agent/abc/work", "private", "api.openai.com", ">Approve</button>", ">Decline</button>"} {
		if !strings.Contains(apHTML, want) {
			t.Errorf("approve page missing %q", want)
		}
	}

	apCSRF := extractCSRF(t, apHTML)
	resp, _ = doPost("/approve/"+res.RequestID+"/continue", url.Values{"csrf_token": {apCSRF}}, "https://evil.example")
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("continue with bad Origin = %d, want 403", resp.StatusCode)
	}
	resp, _ = doPost("/approve/"+res.RequestID+"/continue", url.Values{"csrf_token": {apCSRF}}, ts.URL)
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "https://auth.hall-andersen.dk/authorize?") {
		t.Fatalf("continue failed: status=%d loc=%q", resp.StatusCode, resp.Header.Get("Location"))
	}

	// 5. Approval /callback completes approval.
	oidc.mu.Lock()
	state := oidc.lastState
	oidc.mu.Unlock()
	resp, cbHTML := doGet("/callback?state=" + url.QueryEscape(state) + "&code=auth-code-ok")
	if resp.StatusCode != http.StatusOK || !strings.Contains(cbHTML, "Approved") {
		t.Fatalf("callback failed: status=%d body=%s", resp.StatusCode, cbHTML)
	}

	// 6. Log page escapes agent strings and never renders them as links.
	log.Info("agent_event", "payload", `<script>alert("xss")</script> https://evil.example`)
	resp, logHTML := doGet("/log")
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /log = %d, want 200", resp.StatusCode)
	}
	if !strings.Contains(logHTML, "&lt;script&gt;alert(&#34;xss&#34;)&lt;/script&gt;") {
		t.Errorf("log page failed to HTML-escape script payload")
	}

	// 7. Sessions page shows live grant without secrets and enforces POST+CSRF+Origin on revokes.
	resp, sessHTML = doGet("/")
	for _, secret := range []string{cfg.PocketID.ClientSecret, cfg.GitHub.Token, cfg.Secrets["openai"].Value, res.SessionKey, "at-sp-secret-token"} {
		if strings.Contains(sessHTML, secret) {
			t.Errorf("secret %q leaked into sessions page", secret)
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
	form := url.Values{"csrf_token": {csrf}, "session_id": {sid}, "grant_id": {gid}}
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
}

func (m *mockLockableService) IsLocked() bool                 { return m.locked }
func (m *mockLockableService) HasUnlock() bool                { return true }
func (m *mockLockableService) UnlockPlan() *config.UnlockPlan { return m.plan }
func (m *mockLockableService) UserRole(sub string, _ []string) credservice.UIRole {
	if sub == "approver-1" {
		return credservice.RoleOwner
	}
	return credservice.RoleNone
}
func (m *mockLockableService) CanApprovePair(string, []string, grants.Pair) bool { return false }
func (m *mockLockableService) Unlock(_ context.Context, in config.UnlockInput) error {
	m.lastUnlockInput = in
	if !m.locked {
		return credservice.ErrAlreadyUnlocked
	}
	if (in.HasPassphrase && ((m.allowEmptyPass && in.Passphrase == "") || (m.pass != "" && in.Passphrase == m.pass))) ||
		(m.ageKey != "" && in.AgeSecretKey == m.ageKey) {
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
	return &credservice.StatusSnapshot{Instance: "finbox", GeneratedAt: time.Now().UTC()}, nil
}
func (m *mockLockableService) Capabilities(context.Context, string) (*credservice.CapabilitiesResult, error) {
	return nil, credservice.ErrLocked
}
func (m *mockLockableService) RequestAccess(context.Context, credservice.RequestAccessInput) (*credservice.RequestAccessResult, error) {
	return nil, credservice.ErrLocked
}
func (m *mockLockableService) AccessStatus(context.Context, credservice.AccessStatusInput) (*credservice.AccessStatusResult, error) {
	return nil, credservice.ErrLocked
}
func (m *mockLockableService) RefreshAccess(context.Context, string) (*credservice.RefreshAccessResult, error) {
	return nil, credservice.ErrLocked
}
func (m *mockLockableService) ReleaseAccess(context.Context, string) error {
	return credservice.ErrLocked
}
func (m *mockLockableService) Authorize(context.Context, string, grants.Pair) (*credservice.AuthorizationResult, error) {
	return nil, credservice.ErrLocked
}
func (m *mockLockableService) ApprovePageView(context.Context, string) (*credservice.ApprovePageView, error) {
	return nil, credservice.ErrLocked
}
func (m *mockLockableService) StartApproval(context.Context, string, string, string, []string) (string, error) {
	return "", credservice.ErrLocked
}
func (m *mockLockableService) DeclineRequest(context.Context, string, string, []string) error {
	return credservice.ErrLocked
}
func (m *mockLockableService) CompleteApproval(context.Context, string, string, string, string) (*credservice.CompleteApprovalResult, error) {
	return nil, credservice.ErrInvalidState
}
func (m *mockLockableService) RevokeGrant(context.Context, string, string, string) error { return nil }
func (m *mockLockableService) RevokeSession(context.Context, string, string) error       { return nil }
func (m *mockLockableService) RevokeAll(context.Context, string) int                     { return 0 }
func (m *mockLockableService) Close() error                                              { return nil }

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
	ts := httptest.NewServer(NewHandler(svc, uiAuth, auditlog.New(&bytes.Buffer{}, 20), "finbox"))
	defer ts.Close()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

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
	for _, want := range []string{"Group 1", "satisfied", "Group 2", "needed", `name="passphrase"`, `name="age_key"`, `class="btn primary full"`} {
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
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(readyBody), "<h1>Sessions</h1>") {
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
		{"/approve/deadbeef0123", false, "/approve/deadbeef0123"},
		{"//evil.example", true, "/"},
		{`/\evil.example`, true, "/"},
		{"/\t/evil.example", true, "/"},
		{"/approve/abc?next=https://evil.example", true, "/"},
		{"/approve/abc#frag", true, "/"},
		{"/approve/not-hex!", true, "/"},
		{"/approve/abc/continue", true, "/"},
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

func TestCSRFBindingCallbackWithoutCookieAndAuthFailures(t *testing.T) {
	oidc := &stubOIDC{}
	uiAuth := &stubUIAuth{}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(testStatusConfig(), oidc, log)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts := httptest.NewServer(NewHandler(svc, uiAuth, log, "finbox"))
	defer ts.Close()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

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
	for _, path := range []string{"/revoke/all", "/revoke/session", "/revoke/grant", "/approve/deadbeef/continue", "/approve/deadbeef/decline", "/unlock", "/logout"} {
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

	// 4. GET /callback works WITHOUT any UI session cookie when state is valid,
	// and rejects bad/missing state.
	respBadCB, _ := client.Get(ts.URL + "/callback?state=bogus&code=abc")
	respBadCB.Body.Close()
	if respBadCB.StatusCode != http.StatusBadRequest {
		t.Fatalf("GET /callback bogus state = %d, want 400", respBadCB.StatusCode)
	}
	accReq, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{{Permission: "github:read", Target: "rot256/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartApproval(context.Background(), accReq.RequestID, ts.URL+"/callback", "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	oidc.mu.Lock()
	cbState := oidc.lastState
	oidc.mu.Unlock()
	respCB, _ := client.Get(ts.URL + "/callback?state=" + url.QueryEscape(cbState) + "&code=ok-code")
	cbBytes, _ := io.ReadAll(respCB.Body)
	respCB.Body.Close()
	if respCB.StatusCode != http.StatusOK || !strings.Contains(string(cbBytes), "Approved") {
		t.Fatalf("cookie-less /callback failed: status=%d body=%s", respCB.StatusCode, string(cbBytes))
	}

	// 5. Login callback is bound to the initiating browser's transaction cookie,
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
	cfg.UI = config.UIConfig{Owners: []string{"owner-1"}}
	cfg.Approvals = map[string]*config.ApprovalPolicy{
		"github:read": {Subjects: []string{"owner-1", "reviewer-2"}},
	}

	oidc := &stubOIDC{}
	uiAuth := &stubUIAuth{sub: "reviewer-2"}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(cfg, oidc, log)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts := httptest.NewServer(NewHandler(svc, uiAuth, log, "finbox"))
	defer ts.Close()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}

	reviewerCookie := signIn(t, client, ts.URL, uiAuth)

	// 1. Approver gets 403 "not authorized" on owner-only routes (/, /log, /revoke/*).
	for _, p := range []string{"/", "/log"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+p, nil)
		req.AddCookie(reviewerCookie)
		resp, _ := client.Do(req)
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden || !strings.Contains(string(b), "not authorized") {
			t.Fatalf("approver GET %s = %d body=%q, want 403 not authorized", p, resp.StatusCode, string(b))
		}
	}
	for _, p := range []string{"/revoke/all", "/revoke/session", "/revoke/grant"} {
		req, _ := http.NewRequest(http.MethodPost, ts.URL+p, nil)
		req.AddCookie(reviewerCookie)
		resp, _ := client.Do(req)
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("approver POST %s = %d, want 403", p, resp.StatusCode)
		}
	}

	// 2. Mixed request: reviewer-2 can approve github:read, NOT ssh:buildbox:agent.
	mixedReq, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{
			{Permission: "github:read", Target: "rot256/infra"},
			{Permission: "ssh:buildbox:agent", Target: "buildbox"},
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
	if respAp.StatusCode != http.StatusOK {
		t.Fatalf("approver GET /approve = %d, want 200", respAp.StatusCode)
	}
	if !strings.Contains(apHTML, `class="ar lack"`) {
		t.Errorf("expected disallowed row with class='ar lack':\n%s", apHTML)
	}
	if !strings.Contains(apHTML, `<span class="ar-l">not allowed</span>`) {
		t.Errorf("expected disallowed row labelled 'not allowed':\n%s", apHTML)
	}
	if strings.Contains(apHTML, "owner-1") {
		t.Errorf("approve page must NOT disclose who could approve disallowed rows:\n%s", apHTML)
	}
	if !strings.Contains(apHTML, `<button class="btn primary" type="submit" disabled>Approve</button>`) {
		t.Errorf("expected disabled Approve button when any row is not allowed:\n%s", apHTML)
	}
	if !strings.Contains(apHTML, `<button class="btn ghost" type="submit" disabled>Decline</button>`) {
		t.Errorf("expected disabled Decline button when any row is not allowed:\n%s", apHTML)
	}

	// Server-side enforcement: direct POST /continue AND POST /decline MUST return 403!
	apCSRF := extractCSRF(t, apHTML)
	reqCont, _ := http.NewRequest(http.MethodPost, ts.URL+"/approve/"+mixedReq.RequestID+"/continue",
		strings.NewReader(url.Values{"csrf_token": {apCSRF}}.Encode()))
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
		strings.NewReader(url.Values{"csrf_token": {apCSRF2}}.Encode()))
	reqDec.AddCookie(reviewerCookie)
	reqDec.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqDec.Header.Set("Origin", ts.URL)
	respDec, _ := client.Do(reqDec)
	respDec.Body.Close()
	if respDec.StatusCode != http.StatusForbidden {
		t.Fatalf("disallowed approver POST /decline = %d, want 403", respDec.StatusCode)
	}
	stAfter, err := svc.AccessStatus(context.Background(), credservice.AccessStatusInput{
		SessionKey: mixedReq.SessionKey,
		RequestID:  mixedReq.RequestID,
	})
	if err != nil || stAfter.Status != credservice.RequestPending {
		t.Fatalf("disallowed decline altered request status: status=%v err=%v", stAfter, err)
	}

	// 3. Allowed-only request renders enabled Approve button and starts PAR.
	okReq, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
		SessionKey: mixedReq.SessionKey,
		Pairs:      []credservice.PairInput{{Permission: "github:read", Target: "rot256/infra"}},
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
	if strings.Contains(okHTML, `class="ar lack"`) || strings.Contains(okHTML, `disabled>Approve`) {
		t.Errorf("allowed-only request unexpectedly marked disallowed:\n%s", okHTML)
	}
	okCSRF := extractCSRF(t, okHTML)
	reqOkCont, _ := http.NewRequest(http.MethodPost, ts.URL+"/approve/"+okReq.RequestID+"/continue",
		strings.NewReader(url.Values{"csrf_token": {okCSRF}}.Encode()))
	reqOkCont.AddCookie(reviewerCookie)
	reqOkCont.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqOkCont.Header.Set("Origin", ts.URL)
	respOkCont, _ := client.Do(reqOkCont)
	respOkCont.Body.Close()
	if respOkCont.StatusCode != http.StatusSeeOther {
		t.Fatalf("allowed approver POST /continue = %d, want 303", respOkCont.StatusCode)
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
	tsMock := httptest.NewServer(NewHandler(mockSvc, uiAuth, auditlog.New(&bytes.Buffer{}, 20), "finbox"))
	defer tsMock.Close()
	client := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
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
	if !mockSvc.lastUnlockInput.HasPassphrase || mockSvc.lastUnlockInput.Passphrase != "" {
		t.Fatalf("unexpected unlock input: %+v", mockSvc.lastUnlockInput)
	}

	// 2. Invalid /callback (missing or bogus state) MUST NOT call StatusSnapshot (#16).
	mockSvc.statusSnapshotCalls = 0
	for _, path := range []string{"/callback", "/callback?state=bogus&code=abc"} {
		respCB, _ := client.Get(tsMock.URL + path)
		respCB.Body.Close()
		if respCB.StatusCode != http.StatusBadRequest {
			t.Fatalf("GET %s = %d, want 400", path, respCB.StatusCode)
		}
	}
	if mockSvc.statusSnapshotCalls != 0 {
		t.Fatalf("invalid /callback called StatusSnapshot %d times, want 0", mockSvc.statusSnapshotCalls)
	}

	// 3. Pending request details are present in off-host audit log, NOT on browser /log (#17).
	var offHostLog bytes.Buffer
	log := auditlog.New(&offHostLog, 50)
	svc, err := credservice.NewUnlocked(testStatusConfig(), &stubOIDC{}, log)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	pendReq, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{
			{Permission: "github:read", Target: "rot256/secret-pending-repo"},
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
	tsLive := httptest.NewServer(NewHandler(svc, uiAuth2, log, "finbox"))
	defer tsLive.Close()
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
	for _, forbidden := range []string{"request_created", pendReq.RequestID, pendReq.RequestID[:12], "rot256/secret-pending-repo"} {
		if strings.Contains(logHTML, forbidden) {
			t.Errorf("browser /log leaked pending request detail %q:\n%s", forbidden, logHTML)
		}
	}
	// Non-pending events like ui_login_succeeded still appear in /log.
	if !strings.Contains(logHTML, "ui_login_succeeded") {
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
