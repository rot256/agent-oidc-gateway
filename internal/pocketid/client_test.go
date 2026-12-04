package pocketid

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type storedPAR struct {
	codeChallenge string
	redirectURI   string
	scope         string
	state         string
}

type fakePocketID struct {
	srv          *httptest.Server
	clientID     string
	clientSecret string
	api          string
	approverSub  string

	mu            sync.Mutex
	pars          map[string]storedPAR
	codes         map[string]storedPAR
	introspectFn  func(token string) (status int, body map[string]any)
	refreshCount  atomic.Int64
	introspectCnt atomic.Int64
	usedRefresh   map[string]bool
	redirectNext  bool
	lastPARForm   map[string]string
	lastAuthUser  string
	lastAuthPass  string
}

func newFakePocketID(t *testing.T) *fakePocketID {
	t.Helper()
	f := &fakePocketID{
		clientID:     "gateway-finbox",
		clientSecret: "super-secret-client-pass",
		api:          "https://gateway.hall-andersen.dk",
		approverSub:  "approver-user-1",
		pars:         make(map[string]storedPAR),
		codes:        make(map[string]storedPAR),
		usedRefresh:  make(map[string]bool),
	}

	mux := http.NewServeMux()
	mux.HandleFunc(parPath, func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		redir := f.redirectNext
		f.redirectNext = false
		f.mu.Unlock()
		if redir {
			http.Redirect(w, r, "https://evil.example/steal", http.StatusFound)
			return
		}

		user, pass, ok := r.BasicAuth()
		if !ok || user != f.clientID || pass != f.clientSecret {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		if r.Form.Get("client_id") != f.clientID {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}

		reqURI := "urn:ietf:params:oauth:request_uri:par-1"
		entry := storedPAR{
			codeChallenge: r.Form.Get("code_challenge"),
			redirectURI:   r.Form.Get("redirect_uri"),
			scope:         r.Form.Get("scope"),
			state:         r.Form.Get("state"),
		}
		f.mu.Lock()
		f.lastAuthUser = user
		f.lastAuthPass = pass
		f.lastPARForm = map[string]string{
			"client_id":             r.Form.Get("client_id"),
			"response_type":         r.Form.Get("response_type"),
			"redirect_uri":          r.Form.Get("redirect_uri"),
			"resource":              r.Form.Get("resource"),
			"scope":                 r.Form.Get("scope"),
			"prompt":                r.Form.Get("prompt"),
			"max_age":               r.Form.Get("max_age"),
			"code_challenge":        r.Form.Get("code_challenge"),
			"code_challenge_method": r.Form.Get("code_challenge_method"),
			"state":                 r.Form.Get("state"),
		}
		f.pars[reqURI] = entry
		f.codes["auth-code-1"] = entry
		f.mu.Unlock()

		writeJSON(w, http.StatusCreated, map[string]any{
			"request_uri": reqURI,
			"expires_in":  60,
		})
	})

	mux.HandleFunc(tokenPath, func(w http.ResponseWriter, r *http.Request) {
		user, pass, ok := r.BasicAuth()
		if !ok || user != f.clientID || pass != f.clientSecret {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		if r.Form.Get("client_id") != f.clientID {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		switch r.Form.Get("grant_type") {
		case "authorization_code":
			code := r.Form.Get("code")
			verifier := r.Form.Get("code_verifier")
			redir := r.Form.Get("redirect_uri")

			f.mu.Lock()
			entry, ok := f.codes[code]
			if ok {
				delete(f.codes, code)
			}
			f.mu.Unlock()
			if !ok || entry.redirectURI != redir {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
				return
			}
			sum := sha256.Sum256([]byte(verifier))
			gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
			if gotChallenge != entry.codeChallenge {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": "PKCE verification failed"})
				return
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"access_token":  "at-code-1",
				"refresh_token": "rt-code-1",
				"token_type":    "Bearer",
				"expires_in":    43200,
				"scope":         entry.scope,
			})
		case "refresh_token":
			rt := r.Form.Get("refresh_token")
			f.mu.Lock()
			if f.usedRefresh[rt] {
				f.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant", "error_description": "refresh token reused"})
				return
			}
			f.usedRefresh[rt] = true
			seq := f.refreshCount.Add(1)
			f.mu.Unlock()

			writeJSON(w, http.StatusOK, map[string]any{
				"access_token":  fmt.Sprintf("at-refreshed-%d", seq),
				"refresh_token": fmt.Sprintf("rt-refreshed-%d", seq),
				"token_type":    "Bearer",
				"expires_in":    43200,
				"scope":         "gateway:refresh github:write",
			})
		default:
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "unsupported_grant_type"})
		}
	})

	mux.HandleFunc(introspectPath, func(w http.ResponseWriter, r *http.Request) {
		f.introspectCnt.Add(1)
		user, pass, ok := r.BasicAuth()
		if !ok || user != f.clientID || pass != f.clientSecret {
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		if err := r.ParseForm(); err != nil {
			http.Error(w, `{"error":"invalid_request"}`, http.StatusBadRequest)
			return
		}
		tok := r.Form.Get("token")
		f.mu.Lock()
		fn := f.introspectFn
		f.mu.Unlock()
		if fn != nil {
			st, body := fn(tok)
			writeJSON(w, st, body)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"active":    true,
			"client_id": f.clientID,
			"aud":       []string{f.api},
			"sub":       f.approverSub,
			"scope":     "github:write gateway:refresh",
			"exp":       time.Now().Add(time.Hour).Unix(),
		})
	})

	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func writeJSON(w http.ResponseWriter, status int, body map[string]any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakePocketID) client(t *testing.T, opts ...func(*Config)) *Client {
	t.Helper()
	cfg := Config{
		Issuer:             f.srv.URL,
		API:                f.api,
		ClientID:           f.clientID,
		ClientSecret:       f.clientSecret,
		ApproverSub:        f.approverSub,
		AllowInsecureHTTP:  true,
		HTTPClient:         f.srv.Client(),
		IntrospectCacheTTL: 5 * time.Second,
	}
	for _, fn := range opts {
		fn(&cfg)
	}
	c, err := NewClient(cfg)
	if err != nil {
		t.Fatalf("NewClient failed: %v", err)
	}
	return c
}

func TestPAR_AuthParamsNoRedirectsAndCodeExchangePKCE(t *testing.T) {
	fake := newFakePocketID(t)
	c := fake.client(t)

	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatalf("GeneratePKCE: %v", err)
	}
	const redirectURI = "https://finbox.tailnet.ts.net/callback"
	const state = "state-abc-123"

	// Forbidden scopes must never be sent.
	for _, bad := range []string{"openid", "profile", "email", "groups", "offline_access"} {
		if _, err := c.PushAuthorizationRequest(context.Background(), PARInput{
			RedirectURI:   redirectURI,
			Scopes:        []string{"github:write", bad},
			State:         state,
			CodeChallenge: challenge,
		}); err == nil {
			t.Fatalf("expected forbidden scope %q to be rejected", bad)
		}
	}

	parResp, err := c.PushAuthorizationRequest(context.Background(), PARInput{
		RedirectURI:   redirectURI,
		Scopes:        []string{"github:write", "gateway:refresh"},
		State:         state,
		CodeChallenge: challenge,
	})
	if err != nil {
		t.Fatalf("PushAuthorizationRequest failed: %v", err)
	}
	if parResp.RequestURI != "urn:ietf:params:oauth:request_uri:par-1" {
		t.Fatalf("unexpected request_uri: %q", parResp.RequestURI)
	}

	fake.mu.Lock()
	form := fake.lastPARForm
	authUser := fake.lastAuthUser
	authPass := fake.lastAuthPass
	fake.mu.Unlock()

	if authUser != fake.clientID || authPass != fake.clientSecret {
		t.Errorf("Basic auth mismatch: got (%q, %q)", authUser, authPass)
	}
	wantFields := map[string]string{
		"client_id":             fake.clientID,
		"response_type":         "code",
		"redirect_uri":          redirectURI,
		"resource":              fake.api,
		"scope":                 "gateway:refresh github:write",
		"prompt":                "consent",
		"max_age":               "0",
		"code_challenge":        challenge,
		"code_challenge_method": "S256",
		"state":                 state,
	}
	for k, want := range wantFields {
		if form[k] != want {
			t.Errorf("PAR form[%q] = %q, want %q", k, form[k], want)
		}
	}

	// Verify AuthorizeURL format.
	authURL := c.AuthorizeURL(parResp.RequestURI)
	parsedAuth, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse AuthorizeURL: %v", err)
	}
	if parsedAuth.Path != authorizePath ||
		parsedAuth.Query().Get("client_id") != fake.clientID ||
		parsedAuth.Query().Get("request_uri") != parResp.RequestURI {
		t.Fatalf("unexpected AuthorizeURL: %q", authURL)
	}

	// Exchange code with wrong PKCE verifier fails.
	if _, _, err := c.ExchangeCode(context.Background(), ExchangeCodeInput{
		Code:           "auth-code-1",
		RedirectURI:    redirectURI,
		CodeVerifier:   "wrong-verifier",
		ExpectedScopes: []string{"github:write", "gateway:refresh"},
	}); err == nil {
		t.Fatalf("ExchangeCode with wrong verifier unexpectedly succeeded")
	}

	// Re-push PAR and exchange with the real PKCE verifier succeeds + introspects.
	if _, err := c.PushAuthorizationRequest(context.Background(), PARInput{
		RedirectURI:   redirectURI,
		Scopes:        []string{"github:write", "gateway:refresh"},
		State:         state,
		CodeChallenge: challenge,
	}); err != nil {
		t.Fatal(err)
	}
	tok, info, err := c.ExchangeCode(context.Background(), ExchangeCodeInput{
		Code:           "auth-code-1",
		RedirectURI:    redirectURI,
		CodeVerifier:   verifier,
		ExpectedScopes: []string{"github:write", "gateway:refresh"},
	})
	if err != nil {
		t.Fatalf("ExchangeCode failed: %v", err)
	}
	if tok.AccessToken != "at-code-1" || tok.RefreshToken != "rt-code-1" || !info.Active {
		t.Fatalf("unexpected token/info: %+v %+v", tok, info)
	}

	// Redirects MUST be refused.
	fake.mu.Lock()
	fake.redirectNext = true
	fake.mu.Unlock()
	if _, err := c.PushAuthorizationRequest(context.Background(), PARInput{
		RedirectURI:   redirectURI,
		Scopes:        []string{"github:read"},
		State:         state,
		CodeChallenge: challenge,
	}); !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrRedirectBlocked on redirect, got: %v", err)
	}
}

func TestIntrospect_ChecksAndCaching(t *testing.T) {
	fake := newFakePocketID(t)
	now := time.Date(2026, 12, 4, 15, 0, 0, 0, time.UTC)
	c := fake.client(t, func(cfg *Config) {
		cfg.Now = func() time.Time { return now }
		cfg.IntrospectCacheTTL = 5 * time.Second
	})

	expected := []string{"github:write", "gateway:refresh"}

	fake.introspectFn = func(string) (int, map[string]any) {
		return http.StatusOK, map[string]any{
			"active":    true,
			"client_id": fake.clientID,
			"aud":       []string{fake.api},
			"sub":       fake.approverSub,
			"scope":     "gateway:refresh github:write",
			"exp":       now.Add(time.Hour).Unix(),
		}
	}
	if _, err := c.Introspect(context.Background(), "tok-good", expected); err != nil {
		t.Fatalf("Introspect good token failed: %v", err)
	}
	if _, err := c.Introspect(context.Background(), "tok-good", expected); err != nil {
		t.Fatalf("Introspect cached token failed: %v", err)
	}
	if got := fake.introspectCnt.Load(); got != 1 {
		t.Errorf("expected 1 introspection call due to cache, got %d", got)
	}

	now = now.Add(6 * time.Second)
	if _, err := c.Introspect(context.Background(), "tok-good", expected); err != nil {
		t.Fatalf("Introspect after TTL failed: %v", err)
	}
	if got := fake.introspectCnt.Load(); got != 2 {
		t.Errorf("expected 2 introspection calls after TTL, got %d", got)
	}

	c.InvalidateToken("tok-good")
	if _, err := c.Introspect(context.Background(), "tok-good", expected); err != nil {
		t.Fatalf("Introspect after invalidate failed: %v", err)
	}
	if got := fake.introspectCnt.Load(); got != 3 {
		t.Errorf("expected 3 introspection calls after invalidate, got %d", got)
	}

	// Verify string `aud` is also accepted when exact match.
	fake.introspectFn = func(string) (int, map[string]any) {
		return http.StatusOK, map[string]any{
			"active":    true,
			"client_id": fake.clientID,
			"aud":       fake.api,
			"sub":       fake.approverSub,
			"scope":     "github:write gateway:refresh",
			"exp":       now.Add(time.Hour).Unix(),
		}
	}
	if _, err := c.Introspect(context.Background(), "tok-str-aud", expected); err != nil {
		t.Fatalf("Introspect string aud failed: %v", err)
	}

	failCases := []struct {
		name   string
		status int
		body   map[string]any
	}{
		{"inactive", http.StatusOK, map[string]any{"active": false}},
		{"wrong_client_id", http.StatusOK, map[string]any{
			"active": true, "client_id": "other-client", "aud": []string{fake.api},
			"sub": fake.approverSub, "scope": "github:write gateway:refresh", "exp": now.Add(time.Hour).Unix(),
		}},
		{"wrong_aud", http.StatusOK, map[string]any{
			"active": true, "client_id": fake.clientID, "aud": []string{"https://other.api"},
			"sub": fake.approverSub, "scope": "github:write gateway:refresh", "exp": now.Add(time.Hour).Unix(),
		}},
		{"extra_aud", http.StatusOK, map[string]any{
			"active": true, "client_id": fake.clientID, "aud": []string{fake.api, fake.srv.URL},
			"sub": fake.approverSub, "scope": "github:write gateway:refresh", "exp": now.Add(time.Hour).Unix(),
		}},
		{"wrong_sub", http.StatusOK, map[string]any{
			"active": true, "client_id": fake.clientID, "aud": []string{fake.api},
			"sub": "someone-else", "scope": "github:write gateway:refresh", "exp": now.Add(time.Hour).Unix(),
		}},
		{"missing_scope", http.StatusOK, map[string]any{
			"active": true, "client_id": fake.clientID, "aud": []string{fake.api},
			"sub": fake.approverSub, "scope": "github:write", "exp": now.Add(time.Hour).Unix(),
		}},
		{"extra_scope", http.StatusOK, map[string]any{
			"active": true, "client_id": fake.clientID, "aud": []string{fake.api},
			"sub": fake.approverSub, "scope": "github:write gateway:refresh openid", "exp": now.Add(time.Hour).Unix(),
		}},
		{"expired_exp", http.StatusOK, map[string]any{
			"active": true, "client_id": fake.clientID, "aud": []string{fake.api},
			"sub": fake.approverSub, "scope": "github:write gateway:refresh", "exp": now.Add(-time.Second).Unix(),
		}},
		{"http_500_fail_closed", http.StatusInternalServerError, map[string]any{"error": "server_error"}},
	}

	for _, tc := range failCases {
		t.Run(tc.name, func(t *testing.T) {
			fake.introspectFn = func(string) (int, map[string]any) {
				return tc.status, tc.body
			}
			_, err := c.Introspect(context.Background(), "tok-"+tc.name, expected)
			if !errors.Is(err, ErrIntrospectionFailed) {
				t.Fatalf("case %s: expected ErrIntrospectionFailed, got %v", tc.name, err)
			}
		})
	}
}

func TestRefreshToken_SuccessAndRotation(t *testing.T) {
	fake := newFakePocketID(t)
	c := fake.client(t)

	tok, info, err := c.RefreshToken(context.Background(), "rt-1", []string{"github:write", "gateway:refresh"})
	if err != nil {
		t.Fatalf("RefreshToken failed: %v", err)
	}
	if !strings.HasPrefix(tok.AccessToken, "at-refreshed-") || !strings.HasPrefix(tok.RefreshToken, "rt-refreshed-") {
		t.Fatalf("unexpected rotated tokens: %+v", tok)
	}
	if !info.Active {
		t.Fatalf("expected active introspected token")
	}

	if _, _, err := c.RefreshToken(context.Background(), "rt-1", []string{"github:write", "gateway:refresh"}); err == nil {
		t.Fatalf("reusing old refresh token unexpectedly succeeded")
	}
}
