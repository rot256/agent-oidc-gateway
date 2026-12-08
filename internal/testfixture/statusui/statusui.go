// Package statusui exercises the status page OIDC login and approval forms in E2E tests.
package statusui

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/requestid"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/statusform"
)

// Auth is an in-process statuspage.UIAuthClient fake that verifies PKCE,
// redirect URI, state, and nonce across a single interactive sign-in.
type Auth struct {
	mu            sync.Mutex
	lastState     string
	lastNonce     string
	lastChallenge string
	lastRedirect  string
	user          idp.User
}

func (u *Auth) Issuer() string {
	return "https://idp.example.com"
}

func (u *Auth) LoginAuthorizeURL(_ context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	u.mu.Lock()
	u.lastState = state
	u.lastNonce = nonce
	u.lastChallenge = codeChallenge
	u.lastRedirect = redirectURI
	u.mu.Unlock()
	return "https://idp.example.com/authorize?client_id=gateway-gw1&scope=openid&state=" + url.QueryEscape(state), nil
}

func (u *Auth) ExchangeAndVerifyUser(_ context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if code == "" || redirectURI != u.lastRedirect || expectedNonce != u.lastNonce {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != u.lastChallenge {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	user := u.user
	if user.Username == "" {
		user.Username = "approver-1"
	}
	if user.Sub == "" {
		user.Sub = user.Username
	}
	user.Groups = append([]string(nil), user.Groups...)
	return user, nil
}

// SignIn runs GET /login, POST /login, and GET /login/callback as user and
// returns the resulting gw_session cookie.
func SignIn(t testing.TB, client *http.Client, baseURL string, auth *Auth, user idp.User) *http.Cookie {
	t.Helper()
	auth.mu.Lock()
	auth.user = user
	auth.mu.Unlock()

	resp, err := client.Get(baseURL + "/login")
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login = %d", resp.StatusCode)
	}
	csrf := statusform.CSRF(t, string(bodyBytes))
	var csrfCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if strings.Contains(c.Name, "login_csrf") {
			csrfCookie = c
			break
		}
	}
	if csrfCookie == nil {
		t.Fatalf("missing login csrf cookie")
	}

	reqStart, err := http.NewRequest(http.MethodPost, baseURL+"/login", strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	reqStart.AddCookie(csrfCookie)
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
	var txCookie *http.Cookie
	for _, c := range resp.Cookies() {
		if strings.Contains(c.Name, "login_tx") {
			txCookie = c
			break
		}
	}
	if txCookie == nil {
		t.Fatalf("missing login tx cookie")
	}

	auth.mu.Lock()
	state := auth.lastState
	auth.mu.Unlock()
	reqCB, err := http.NewRequest(http.MethodGet, baseURL+"/login/callback?state="+url.QueryEscape(state)+"&code=login-code-ok", nil)
	if err != nil {
		t.Fatal(err)
	}
	reqCB.AddCookie(txCookie)
	resp, err = client.Do(reqCB)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET /login/callback = %d, want 303", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if strings.Contains(c.Name, "gw_session") {
			return c
		}
	}
	t.Fatalf("missing session cookie after login callback")
	return nil
}

// Approve loads GET /approve/<requestID> and submits POST /approve/<requestID>/continue.
func Approve(t testing.TB, client *http.Client, baseURL string, sessCookie *http.Cookie, requestID string) {
	t.Helper()
	if !requestid.Valid(requestID) {
		t.Fatalf("statusui.Approve: invalid request ID %q", requestID)
	}
	reqGet, err := http.NewRequest(http.MethodGet, baseURL+"/approve/"+requestID, nil)
	if err != nil {
		t.Fatal(err)
	}
	reqGet.AddCookie(sessCookie)
	resp, err := client.Do(reqGet)
	if err != nil {
		t.Fatal(err)
	}
	bodyBytes, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /approve/%s = %d", requestID, resp.StatusCode)
	}
	form := statusform.Approval(t, string(bodyBytes))
	reqPost, err := http.NewRequest(http.MethodPost, baseURL+"/approve/"+requestID+"/continue", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	reqPost.AddCookie(sessCookie)
	reqPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	reqPost.Header.Set("Origin", baseURL)
	resp, err = client.Do(reqPost)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /approve/%s/continue = %d, want 200", requestID, resp.StatusCode)
	}
}
