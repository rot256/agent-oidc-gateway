package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/idp"
)

type e2eUIAuth struct {
	mu            sync.Mutex
	lastState     string
	lastNonce     string
	lastChallenge string
	lastRedirect  string
	nextUser      idp.User
}

func (u *e2eUIAuth) Issuer() string {
	return "https://idp.example.com"
}

func (u *e2eUIAuth) LoginAuthorizeURL(_ context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	u.mu.Lock()
	u.lastState = state
	u.lastNonce = nonce
	u.lastChallenge = codeChallenge
	u.lastRedirect = redirectURI
	u.mu.Unlock()
	return "https://idp.example.com/authorize?client_id=gateway-gw1-ui&state=" + url.QueryEscape(state), nil
}

func (u *e2eUIAuth) ExchangeAndVerifyUser(_ context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if code == "" || redirectURI != u.lastRedirect || expectedNonce != u.lastNonce {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != u.lastChallenge {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	if u.nextUser.Username != "" {
		return u.nextUser, nil
	}
	return idp.User{Sub: "approver-1", Username: "approver-1"}, nil
}

func newStatusHTTPClient(t *testing.T, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CA PEM")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := tlsutil.GatewayClientConfig("status.internal", pool)
	return &http.Client{
		Jar: jar,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
}

func extractCSRFFromHTML(t *testing.T, htmlBody string) string {
	t.Helper()
	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := re.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("csrf_token not found in HTML:\n%s", htmlBody)
	}
	return m[1]
}

// signInStatusUI signs user in to the owner UI and returns the session
// cookie the callback set.
func signInStatusUI(t *testing.T, client *http.Client, statusBase string, uiAuth *e2eUIAuth, user idp.User) *http.Cookie {
	t.Helper()
	uiAuth.mu.Lock()
	uiAuth.nextUser = user
	uiAuth.mu.Unlock()

	resp, err := client.Get(statusBase + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login = %d", resp.StatusCode)
	}
	csrf := extractCSRFFromHTML(t, string(body))

	form := url.Values{"csrf_token": {csrf}}
	postReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, statusBase+"/login", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Origin", "https://status.internal")
	postResp, err := client.Do(postReq)
	if err != nil {
		t.Fatalf("POST /login: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, want 303", postResp.StatusCode)
	}

	uiAuth.mu.Lock()
	state := uiAuth.lastState
	uiAuth.mu.Unlock()
	cbResp, err := client.Get(statusBase + "/login/callback?code=ui-code&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatalf("GET /login/callback: %v", err)
	}
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET /login/callback = %d, want 303", cbResp.StatusCode)
	}
	for _, c := range cbResp.Cookies() {
		if c.Name == "__Host-gw_session" {
			return c
		}
	}
	t.Fatal("GET /login/callback set no session cookie")
	return nil
}
