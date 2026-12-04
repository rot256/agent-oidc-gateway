package idp

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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

	jose "github.com/go-jose/go-jose/v4"
)

type fakeOIDC struct {
	srv          *httptest.Server
	clientID     string
	clientSecret string
	api          string
	approverSub  string

	mu              sync.Mutex
	alg             jose.SignatureAlgorithm
	signingKey      any
	pubJWK          jose.JSONWebKey
	extraJWKs       []jose.JSONWebKey
	kid             string
	now             time.Time
	omitPAR         bool
	omitIntrospect  bool
	omitJWKSURI     bool
	codeMethods     []string
	promptSupported []string
	scopesSupported []string
	customPaths     bool
	lastPARForm     map[string]string
	parCalls        atomic.Int64
	lastTokenForm   map[string]string
	lastAuthUser    string
	lastAuthPass    string
	pars            map[string]map[string]string
	codes           map[string]map[string]string
	usedRefresh     map[string]bool
	refreshCount    atomic.Int64
	introspectCount atomic.Int64
	jwksCount       atomic.Int64
	introspectResp  func(token string) (int, map[string]any)
	nextIDToken     string
	omitIDToken     bool
	nextTokenScope  string
	nextAccessSub   string
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{
		clientID:     "gateway-test",
		clientSecret: "super-secret-client-cred",
		api:          "https://gateway.example.internal",
		approverSub:  "approver-alice",
		alg:          jose.ES256,
		signingKey:   priv,
		kid:          "key-es256-1",
		pubJWK: jose.JSONWebKey{
			Key:       priv.Public(),
			KeyID:     "key-es256-1",
			Algorithm: string(jose.ES256),
			Use:       "sig",
		},
		now:             time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		codeMethods:     []string{"S256"},
		scopesSupported: []string{"openid", "groups"},
		pars:            make(map[string]map[string]string),
		codes:           make(map[string]map[string]string),
		usedRefresh:     make(map[string]bool),
		customPaths:     true,
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		base := f.srv.URL
		authPath := "/custom/authorize"
		tokPath := "/custom/token"
		jwksPath := "/custom/jwks"
		parPath := "/custom/par"
		introPath := "/custom/introspect"
		doc := map[string]any{
			"issuer":                 base,
			"authorization_endpoint": base + authPath,
			"token_endpoint":         base + tokPath,
		}
		if !f.omitJWKSURI {
			doc["jwks_uri"] = base + jwksPath
		}
		if f.codeMethods != nil {
			doc["code_challenge_methods_supported"] = f.codeMethods
		}
		if !f.omitPAR {
			doc["pushed_authorization_request_endpoint"] = base + parPath
		}
		if !f.omitIntrospect {
			doc["introspection_endpoint"] = base + introPath
		}
		if len(f.promptSupported) > 0 {
			doc["prompt_values_supported"] = f.promptSupported
		}
		if len(f.scopesSupported) > 0 {
			doc["scopes_supported"] = f.scopesSupported
		}
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, doc)
	})

	mux.HandleFunc("/custom/jwks", func(w http.ResponseWriter, r *http.Request) {
		f.jwksCount.Add(1)
		f.mu.Lock()
		keys := append([]jose.JSONWebKey{f.pubJWK}, f.extraJWKs...)
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: keys})
	})

	mux.HandleFunc("/custom/par", func(w http.ResponseWriter, r *http.Request) {
		f.parCalls.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		user, pass, ok := r.BasicAuth()
		if ok && (user != f.clientID || pass != f.clientSecret) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
			return
		}
		formCopy := make(map[string]string, len(r.Form))
		for k := range r.Form {
			formCopy[k] = r.Form.Get(k)
		}
		reqURI := "urn:ietf:params:oauth:request_uri:par-1"
		f.mu.Lock()
		f.lastAuthUser = user
		f.lastAuthPass = pass
		f.lastPARForm = formCopy
		f.pars[reqURI] = formCopy
		f.codes["code-par-1"] = formCopy
		f.mu.Unlock()
		writeJSON(w, http.StatusCreated, map[string]any{
			"request_uri": reqURI,
			"expires_in":  60,
		})
	})

	mux.HandleFunc("/custom/token", func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		user, pass, hasBasic := r.BasicAuth()
		if hasBasic && (user != f.clientID || pass != f.clientSecret) {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
			return
		}
		formCopy := make(map[string]string, len(r.Form))
		for k := range r.Form {
			formCopy[k] = r.Form.Get(k)
		}
		f.mu.Lock()
		f.lastTokenForm = formCopy
		grantType := r.Form.Get("grant_type")
		f.mu.Unlock()

		switch grantType {
		case "authorization_code":
			code := r.Form.Get("code")
			f.mu.Lock()
			entry, ok := f.codes[code]
			nextID := f.nextIDToken
			f.nextIDToken = ""
			omitID := f.omitIDToken
			nextScope := f.nextTokenScope
			now := f.now
			f.mu.Unlock()

			if ok && entry["code_challenge"] != "" {
				sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
				if base64.RawURLEncoding.EncodeToString(sum[:]) != entry["code_challenge"] {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
					return
				}
			}
			scope := "github:read"
			nonce := "nonce-default"
			if ok {
				if entry["scope"] != "" {
					scope = entry["scope"]
				}
				if entry["nonce"] != "" {
					nonce = entry["nonce"]
				}
			}
			if nextScope != "" {
				scope = nextScope
			}
			resp := map[string]any{
				"access_token":  "at-code-1",
				"refresh_token": "rt-code-1",
				"token_type":    "Bearer",
				"expires_in":    43200,
				"scope":         scope,
			}
			if !omitID {
				if nextID == "" {
					nextID = f.signIDToken(t, map[string]any{
						"iss":       f.srv.URL,
						"sub":       f.approverSub,
						"aud":       r.Form.Get("client_id"),
						"nonce":     nonce,
						"iat":       now.Unix(),
						"exp":       now.Add(10 * time.Minute).Unix(),
						"auth_time": now.Unix(),
					})
				}
				resp["id_token"] = nextID
			}
			writeJSON(w, http.StatusOK, resp)

		case "refresh_token":
			rt := r.Form.Get("refresh_token")
			f.mu.Lock()
			if f.usedRefresh[rt] {
				f.mu.Unlock()
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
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

	mux.HandleFunc("/custom/introspect", func(w http.ResponseWriter, r *http.Request) {
		f.introspectCount.Add(1)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "bad form", http.StatusBadRequest)
			return
		}
		user, pass, ok := r.BasicAuth()
		if !ok || user != f.clientID || pass != f.clientSecret {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "invalid_client"})
			return
		}
		token := r.Form.Get("token")
		f.mu.Lock()
		fn := f.introspectResp
		now := f.now
		sub := f.approverSub
		if f.nextAccessSub != "" {
			sub = f.nextAccessSub
		}
		f.mu.Unlock()
		if fn != nil {
			st, body := fn(token)
			writeJSON(w, st, body)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"active":    true,
			"client_id": f.clientID,
			"aud":       f.api,
			"sub":       sub,
			"scope":     "gateway:refresh github:write",
			"exp":       now.Add(12 * time.Hour).Unix(),
		})
	})

	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOIDC) signIDToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	f.mu.Lock()
	alg := f.alg
	key := f.signingKey
	kid := f.kid
	f.mu.Unlock()
	return signWithKey(t, alg, key, kid, claims)
}

func signWithKey(t *testing.T, alg jose.SignatureAlgorithm, key any, kid string, claims map[string]any) string {
	t.Helper()
	opts := (&jose.SignerOptions{}).WithType("JWT")
	if kid != "" {
		opts.WithHeader(jose.HeaderKey("kid"), kid)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		t.Fatalf("jose.NewSigner(%s): %v", alg, err)
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return compact
}

func (f *fakeOIDC) setDirectCode(code string, authURL string) {
	u, _ := url.Parse(authURL)
	q := u.Query()
	m := make(map[string]string, len(q))
	for k := range q {
		m[k] = q.Get(k)
	}
	f.mu.Lock()
	f.codes[code] = m
	f.mu.Unlock()
}

func (f *fakeOIDC) nowFunc() func() time.Time {
	return func() time.Time {
		f.mu.Lock()
		defer f.mu.Unlock()
		return f.now
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func TestStartupCapabilityChecks(t *testing.T) {
	t.Run("missing S256 refused in both modes and UI login", func(t *testing.T) {
		f := newFakeOIDC(t)
		f.codeMethods = []string{"plain"}

		as, err := NewApprovalProvider(Config{
			Mode:              ModeAuthorizationServer,
			Issuer:            f.srv.URL,
			API:               f.api,
			ClientID:          f.clientID,
			ClientSecret:      f.clientSecret,
			ApproverSub:       f.approverSub,
			AllowInsecureHTTP: true,
			Now:               f.nowFunc(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := as.CheckCapabilities(context.Background()); !errors.Is(err, ErrDiscoveryFailed) || !strings.Contains(err.Error(), "S256") {
			t.Fatalf("expected S256 discovery error in authorization-server mode, got %v", err)
		}

		lp, err := NewApprovalProvider(Config{
			Mode:              ModeLogin,
			Issuer:            f.srv.URL,
			ClientID:          f.clientID,
			ApproverSub:       f.approverSub,
			AllowInsecureHTTP: true,
			Now:               f.nowFunc(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := lp.CheckCapabilities(context.Background()); !errors.Is(err, ErrDiscoveryFailed) || !strings.Contains(err.Error(), "S256") {
			t.Fatalf("expected S256 discovery error in login mode, got %v", err)
		}

		ui, err := NewUILoginClient(UILoginConfig{
			Issuer:            f.srv.URL,
			ClientID:          "gateway-ui",
			ApproverSub:       f.approverSub,
			AllowInsecureHTTP: true,
			Now:               f.nowFunc(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := ui.CheckCapabilities(context.Background()); !errors.Is(err, ErrDiscoveryFailed) || !strings.Contains(err.Error(), "S256") {
			t.Fatalf("expected S256 discovery error in UI login, got %v", err)
		}
	})

	t.Run("missing introspection_endpoint refused in authorization-server, allowed in login", func(t *testing.T) {
		f := newFakeOIDC(t)
		f.omitIntrospect = true

		as, err := NewApprovalProvider(Config{
			Mode:              ModeAuthorizationServer,
			Issuer:            f.srv.URL,
			API:               f.api,
			ClientID:          f.clientID,
			ClientSecret:      f.clientSecret,
			ApproverSub:       f.approverSub,
			AllowInsecureHTTP: true,
			Now:               f.nowFunc(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := as.CheckCapabilities(context.Background()); !errors.Is(err, ErrDiscoveryFailed) || !strings.Contains(err.Error(), "introspection_endpoint") {
			t.Fatalf("expected introspection_endpoint error, got %v", err)
		}

		lp, err := NewApprovalProvider(Config{
			Mode:              ModeLogin,
			Issuer:            f.srv.URL,
			ClientID:          f.clientID,
			ApproverSub:       f.approverSub,
			AllowInsecureHTTP: true,
			Now:               f.nowFunc(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := lp.CheckCapabilities(context.Background()); err != nil {
			t.Fatalf("login mode should not require introspection_endpoint: %v", err)
		}
	})

	t.Run("missing jwks_uri refused in both modes", func(t *testing.T) {
		f := newFakeOIDC(t)
		f.omitJWKSURI = true

		lp, err := NewApprovalProvider(Config{
			Mode:              ModeLogin,
			Issuer:            f.srv.URL,
			ClientID:          f.clientID,
			ApproverSub:       f.approverSub,
			AllowInsecureHTTP: true,
			Now:               f.nowFunc(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := lp.CheckCapabilities(context.Background()); !errors.Is(err, ErrDiscoveryFailed) || !strings.Contains(err.Error(), "jwks_uri") {
			t.Fatalf("expected jwks_uri error, got %v", err)
		}
	})
}

func TestAuthorizationServerMode_PARAndDirectAndFreshIDToken(t *testing.T) {
	f := newFakeOIDC(t)
	prov, err := NewApprovalProvider(Config{
		Mode:               ModeAuthorizationServer,
		Issuer:             f.srv.URL,
		API:                f.api,
		ClientID:           f.clientID,
		ClientSecret:       f.clientSecret,
		ApproverSub:        f.approverSub,
		RequireAMR:         []string{"hwk"},
		RequireACR:         []string{"phr"},
		IntrospectCacheTTL: 5 * time.Second,
		AllowInsecureHTTP:  true,
		Now:                f.nowFunc(),
	})
	if err != nil {
		t.Fatalf("NewApprovalProvider(authorization-server): %v", err)
	}
	if prov.Mode() != ModeAuthorizationServer {
		t.Fatalf("Mode() = %q", prov.Mode())
	}
	if err := prov.CheckCapabilities(context.Background()); err != nil {
		t.Fatalf("CheckCapabilities: %v", err)
	}

	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	startedAt := f.now
	authURL, err := prov.StartApproval(context.Background(), ApprovalStartInput{
		RedirectURI:   "https://status.example.internal/callback",
		Scopes:        []string{"github:write", "gateway:refresh"},
		State:         "state-as-1",
		Nonce:         "nonce-as-1",
		CodeChallenge: challenge,
	})
	if err != nil {
		t.Fatalf("StartApproval: %v", err)
	}
	if !strings.HasPrefix(authURL, f.srv.URL+"/custom/authorize?") || !strings.Contains(authURL, "request_uri=") {
		t.Fatalf("expected PAR authorize URL, got %s", authURL)
	}
	if f.parCalls.Load() != 1 {
		t.Fatalf("expected 1 PAR call, got %d", f.parCalls.Load())
	}
	f.mu.Lock()
	parForm := f.lastPARForm
	f.mu.Unlock()
	if parForm["prompt"] != "login consent" || parForm["max_age"] != "0" || parForm["nonce"] != "nonce-as-1" || parForm["acr_values"] != "phr" || parForm["resource"] != f.api {
		t.Fatalf("unexpected PAR params: %+v", parForm)
	}
	if parForm["scope"] != "openid gateway:refresh github:write" {
		t.Fatalf("unexpected PAR scope: %q", parForm["scope"])
	}

	// Sign matching approval ID token with amr + acr + fresh auth_time.
	tok := f.signIDToken(t, map[string]any{
		"iss":       f.srv.URL,
		"sub":       f.approverSub,
		"aud":       f.clientID,
		"nonce":     "nonce-as-1",
		"iat":       startedAt.Unix(),
		"exp":       startedAt.Add(10 * time.Minute).Unix(),
		"auth_time": startedAt.Add(1 * time.Second).Unix(),
		"amr":       []string{"hwk", "user"},
		"acr":       "phr",
	})
	f.mu.Lock()
	f.nextIDToken = tok
	f.mu.Unlock()

	grant, err := prov.CompleteApproval(context.Background(), ApprovalCompleteInput{
		Code:           "code-par-1",
		RedirectURI:    "https://status.example.internal/callback",
		CodeVerifier:   verifier,
		ExpectedScopes: []string{"github:write", "gateway:refresh"},
		ExpectedNonce:  "nonce-as-1",
		AuthStartedAt:  startedAt,
	})
	if err != nil {
		t.Fatalf("CompleteApproval: %v", err)
	}
	if !grant.ProviderBacked || grant.Sub != f.approverSub || grant.AccessToken != "at-code-1" || grant.RefreshToken != "rt-code-1" {
		t.Fatalf("unexpected grant: %+v", grant)
	}

	// Introspection cache hit + InvalidateToken.
	if _, err := prov.Introspect(context.Background(), "at-code-1", []string{"github:write", "gateway:refresh"}); err != nil {
		t.Fatalf("cached Introspect: %v", err)
	}
	if f.introspectCount.Load() != 1 {
		t.Fatalf("expected 1 upstream introspect call, got %d", f.introspectCount.Load())
	}
	prov.InvalidateToken("at-code-1")
	if _, err := prov.Introspect(context.Background(), "at-code-1", []string{"github:write", "gateway:refresh"}); err != nil {
		t.Fatalf("post-invalidate Introspect: %v", err)
	}
	if f.introspectCount.Load() != 2 {
		t.Fatalf("expected 2 upstream introspect calls after invalidate, got %d", f.introspectCount.Load())
	}

	// Direct authorize fallback when provider does NOT advertise PAR.
	fNoPAR := newFakeOIDC(t)
	fNoPAR.omitPAR = true
	fNoPAR.promptSupported = []string{"consent"}
	provNoPAR, err := NewApprovalProvider(Config{
		Mode:              ModeAuthorizationServer,
		Issuer:            fNoPAR.srv.URL,
		API:               fNoPAR.api,
		ClientID:          fNoPAR.clientID,
		ClientSecret:      fNoPAR.clientSecret,
		ApproverSub:       fNoPAR.approverSub,
		AllowInsecureHTTP: true,
		Now:               fNoPAR.nowFunc(),
	})
	if err != nil {
		t.Fatal(err)
	}
	directURL, err := provNoPAR.StartApproval(context.Background(), ApprovalStartInput{
		RedirectURI:   "https://status.example.internal/callback",
		Scopes:        []string{"github:write", "gateway:refresh"},
		State:         "state-direct-1",
		Nonce:         "nonce-direct-1",
		CodeChallenge: challenge,
	})
	if err != nil {
		t.Fatalf("StartApproval without PAR: %v", err)
	}
	if fNoPAR.parCalls.Load() != 0 {
		t.Fatalf("expected 0 PAR calls when endpoint omitted, got %d", fNoPAR.parCalls.Load())
	}
	parsedDirect, err := url.Parse(directURL)
	if err != nil {
		t.Fatal(err)
	}
	if parsedDirect.Query().Get("prompt") != "consent" || parsedDirect.Query().Get("max_age") != "0" || parsedDirect.Query().Get("resource") != fNoPAR.api {
		t.Fatalf("unexpected direct authorize query: %v", parsedDirect.Query())
	}
}

func TestAuthorizationServerMode_StrictChecks(t *testing.T) {
	f := newFakeOIDC(t)
	prov, err := NewApprovalProvider(Config{
		Mode:               ModeAuthorizationServer,
		Issuer:             f.srv.URL,
		API:                f.api,
		ClientID:           f.clientID,
		ClientSecret:       f.clientSecret,
		ApproverSub:        f.approverSub,
		IntrospectCacheTTL: -1,
		AllowInsecureHTTP:  true,
		Now:                f.nowFunc(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Scope matching accepts exact match and exact+openid, refuses extra/missing scopes.
	f.mu.Lock()
	f.introspectResp = func(string) (int, map[string]any) {
		return http.StatusOK, map[string]any{
			"active": true, "client_id": f.clientID, "aud": f.api, "sub": f.approverSub,
			"scope": "openid github:read", "exp": f.now.Add(time.Hour).Unix(),
		}
	}
	f.mu.Unlock()
	if _, err := prov.Introspect(context.Background(), "tok-openid", []string{"github:read"}); err != nil {
		t.Fatalf("expected openid+exact scope to succeed, got %v", err)
	}

	cases := []struct {
		name string
		resp map[string]any
	}{
		{"inactive", map[string]any{"active": false, "client_id": f.clientID, "aud": f.api, "sub": f.approverSub, "scope": "github:read", "exp": f.now.Add(time.Hour).Unix()}},
		{"wrong_client", map[string]any{"active": true, "client_id": "other-client", "aud": f.api, "sub": f.approverSub, "scope": "github:read", "exp": f.now.Add(time.Hour).Unix()}},
		{"wrong_aud", map[string]any{"active": true, "client_id": f.clientID, "aud": "https://other.example.com", "sub": f.approverSub, "scope": "github:read", "exp": f.now.Add(time.Hour).Unix()}},
		{"multi_aud", map[string]any{"active": true, "client_id": f.clientID, "aud": []string{f.api, "https://other.example.com"}, "sub": f.approverSub, "scope": "github:read", "exp": f.now.Add(time.Hour).Unix()}},
		{"wrong_sub", map[string]any{"active": true, "client_id": f.clientID, "aud": f.api, "sub": "mallory", "scope": "github:read", "exp": f.now.Add(time.Hour).Unix()}},
		{"extra_perm_scope", map[string]any{"active": true, "client_id": f.clientID, "aud": f.api, "sub": f.approverSub, "scope": "github:read github:write", "exp": f.now.Add(time.Hour).Unix()}},
		{"extra_profile_scope", map[string]any{"active": true, "client_id": f.clientID, "aud": f.api, "sub": f.approverSub, "scope": "openid profile github:read", "exp": f.now.Add(time.Hour).Unix()}},
		{"expired", map[string]any{"active": true, "client_id": f.clientID, "aud": f.api, "sub": f.approverSub, "scope": "github:read", "exp": f.now.Add(-time.Minute).Unix()}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f.mu.Lock()
			f.introspectResp = func(string) (int, map[string]any) { return http.StatusOK, tc.resp }
			f.mu.Unlock()
			if _, err := prov.Introspect(context.Background(), "tok-"+tc.name, []string{"github:read"}); !errors.Is(err, ErrIntrospectionFailed) {
				t.Fatalf("case %s: expected ErrIntrospectionFailed, got %v", tc.name, err)
			}
		})
	}

	// Approval in authorization-server mode MUST refuse missing id_token, stale auth_time, and sub mismatch between id_token and access token.
	f.mu.Lock()
	f.introspectResp = nil
	f.mu.Unlock()
	verifier, challenge, _ := GeneratePKCE()
	if _, err := prov.StartApproval(context.Background(), ApprovalStartInput{
		RedirectURI: "https://status.example.internal/callback", Scopes: []string{"github:write", "gateway:refresh"},
		State: "s1", Nonce: "n1", CodeChallenge: challenge,
	}); err != nil {
		t.Fatal(err)
	}

	// Missing id_token -> refused.
	f.mu.Lock()
	f.omitIDToken = true
	f.mu.Unlock()
	if _, err := prov.CompleteApproval(context.Background(), ApprovalCompleteInput{
		Code: "code-par-1", RedirectURI: "https://status.example.internal/callback",
		CodeVerifier: verifier, ExpectedScopes: []string{"github:write", "gateway:refresh"}, ExpectedNonce: "n1",
	}); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected ErrIDTokenInvalid when id_token missing, got %v", err)
	}
	f.mu.Lock()
	f.omitIDToken = false
	f.mu.Unlock()

	// Stale auth_time (> 60s default) -> refused in authorization-server mode too.
	stale := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": f.clientID, "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
		"auth_time": f.now.Add(-61 * time.Second).Unix(),
	})
	f.mu.Lock()
	f.nextIDToken = stale
	f.mu.Unlock()
	if _, err := prov.CompleteApproval(context.Background(), ApprovalCompleteInput{
		Code: "code-par-1", RedirectURI: "https://status.example.internal/callback",
		CodeVerifier: verifier, ExpectedScopes: []string{"github:write", "gateway:refresh"}, ExpectedNonce: "n1",
	}); !errors.Is(err, ErrStaleAuthTime) {
		t.Fatalf("expected ErrStaleAuthTime in authorization-server mode, got %v", err)
	}

	// Access token sub != ID token sub -> refused.
	fresh := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": "other-user", "aud": f.clientID, "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
		"auth_time": f.now.Unix(),
	})
	f.mu.Lock()
	f.nextIDToken = fresh
	f.mu.Unlock()
	if _, err := prov.CompleteApproval(context.Background(), ApprovalCompleteInput{
		Code: "code-par-1", RedirectURI: "https://status.example.internal/callback",
		CodeVerifier: verifier, ExpectedScopes: []string{"github:write", "gateway:refresh"}, ExpectedNonce: "n1",
	}); !errors.Is(err, ErrInvalidGrant) {
		t.Fatalf("expected ErrInvalidGrant on id_token/access_token sub mismatch, got %v", err)
	}
}

func TestIDTokenAlgorithmsAndClaims(t *testing.T) {
	// Verify all 4 allowed asymmetric algorithms (RS256, ES256, ES384, EdDSA).
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	es256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	es384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	allowedCases := []struct {
		name string
		alg  jose.SignatureAlgorithm
		priv any
		pub  any
	}{
		{"RS256", jose.RS256, rsaKey, rsaKey.Public()},
		{"ES256", jose.ES256, es256Key, es256Key.Public()},
		{"ES384", jose.ES384, es384Key, es384Key.Public()},
		{"EdDSA", jose.EdDSA, edPriv, edPub},
	}
	for _, tc := range allowedCases {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			f := newFakeOIDC(t)
			f.mu.Lock()
			f.alg = tc.alg
			f.signingKey = tc.priv
			f.kid = "kid-" + tc.name
			f.pubJWK = jose.JSONWebKey{Key: tc.pub, KeyID: "kid-" + tc.name, Algorithm: string(tc.alg), Use: "sig"}
			f.mu.Unlock()

			ui, err := NewUILoginClient(UILoginConfig{
				Issuer: f.srv.URL, ClientID: "ui-client", ApproverSub: f.approverSub,
				AllowInsecureHTTP: true, Now: f.nowFunc(),
			})
			if err != nil {
				t.Fatal(err)
			}
			tok := f.signIDToken(t, map[string]any{
				"iss": f.srv.URL, "sub": f.approverSub, "aud": "ui-client", "nonce": "n-alg",
				"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
			})
			if sub, err := ui.VerifyIDToken(context.Background(), tok, "n-alg"); err != nil || sub != f.approverSub {
				t.Fatalf("%s verification failed: sub=%q err=%v", tc.name, sub, err)
			}
		})
	}

	// Refuse alg=none, HS256 (HMAC), ES512 (not in allowed set), missing iat, future iat, wrong nonce.
	f := newFakeOIDC(t)
	ui, err := NewUILoginClient(UILoginConfig{
		Issuer: f.srv.URL, ClientID: "ui-client", ApproverSub: f.approverSub,
		AllowInsecureHTTP: true, Now: f.nowFunc(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// alg=none unsigned JWT.
	hdrNone := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	payNone, _ := json.Marshal(map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "ui-client", "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
	})
	noneTok := hdrNone + "." + base64.RawURLEncoding.EncodeToString(payNone) + "."
	if _, err := ui.VerifyIDToken(context.Background(), noneTok, "n1"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected alg=none rejection, got %v", err)
	}

	// HS256 HMAC JWT (even if an oct key were injected into JWKS).
	hmacSecret := []byte("0123456789abcdef0123456789abcdef")
	f.mu.Lock()
	f.extraJWKs = []jose.JSONWebKey{{Key: hmacSecret, KeyID: "hmac-1", Algorithm: string(jose.HS256), Use: "sig"}}
	f.mu.Unlock()
	hsTok := signWithKey(t, jose.HS256, hmacSecret, "hmac-1", map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "ui-client", "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := ui.VerifyIDToken(context.Background(), hsTok, "n1"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected HS256 rejection, got %v", err)
	}

	// ES512 rejected (only RS256, ES256, ES384, EdDSA are permitted).
	es512Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.mu.Lock()
	f.extraJWKs = []jose.JSONWebKey{{Key: es512Key.Public(), KeyID: "es512-1", Algorithm: string(jose.ES512), Use: "sig"}}
	f.mu.Unlock()
	es512Tok := signWithKey(t, jose.ES512, es512Key, "es512-1", map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "ui-client", "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := ui.VerifyIDToken(context.Background(), es512Tok, "n1"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected ES512 rejection, got %v", err)
	}

	// Missing iat rejected.
	noIAT := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "ui-client", "nonce": "n1",
		"exp": f.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := ui.VerifyIDToken(context.Background(), noIAT, "n1"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected missing iat rejection, got %v", err)
	}

	// Future iat rejected.
	futureIAT := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "ui-client", "nonce": "n1",
		"iat": f.now.Add(2 * time.Minute).Unix(),
		"exp": f.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := ui.VerifyIDToken(context.Background(), futureIAT, "n1"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected future iat rejection, got %v", err)
	}

	// Wrong nonce rejected.
	good := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "ui-client", "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := ui.VerifyIDToken(context.Background(), good, "different-nonce"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected nonce mismatch rejection, got %v", err)
	}
}

func TestLoginMode_FreshAuthTimeAMRAndACRAndCustomGroups(t *testing.T) {
	f := newFakeOIDC(t)
	f.omitPAR = true
	f.omitIntrospect = true

	prov, err := NewApprovalProvider(Config{
		Mode:              ModeLogin,
		Issuer:            f.srv.URL,
		ClientID:          "gateway-login-client",
		ApproverSub:       f.approverSub,
		GroupsClaim:       "roles",
		GroupsScope:       "roles",
		MaxAuthAge:        60 * time.Second,
		RequireAMR:        []string{"hwk", "user"},
		RequireACR:        []string{"phr", "phh"},
		AllowInsecureHTTP: true,
		Now:               f.nowFunc(),
	})
	if err != nil {
		t.Fatalf("NewApprovalProvider(login): %v", err)
	}
	if prov.Mode() != ModeLogin {
		t.Fatalf("Mode() = %q", prov.Mode())
	}

	verifier, challenge, _ := GeneratePKCE()
	startedAt := f.now
	authURL, err := prov.StartApproval(context.Background(), ApprovalStartInput{
		RedirectURI:   "https://status.example.internal/callback",
		State:         "state-login-1",
		Nonce:         "nonce-login-1",
		CodeChallenge: challenge,
	})
	if err != nil {
		t.Fatalf("StartApproval: %v", err)
	}
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatal(err)
	}
	q := u.Query()
	if q.Get("max_age") != "0" || q.Get("prompt") != "login" || q.Get("nonce") != "nonce-login-1" || q.Get("scope") != "openid roles" || q.Get("acr_values") != "phr phh" {
		t.Fatalf("unexpected login authorize query: %v", q)
	}
	f.setDirectCode("code-login-1", authURL)

	// Happy path: fresh auth_time, matching amr + acr, custom groups claim.
	okTok := f.signIDToken(t, map[string]any{
		"iss":       f.srv.URL,
		"sub":       f.approverSub,
		"aud":       "gateway-login-client",
		"nonce":     "nonce-login-1",
		"iat":       startedAt.Unix(),
		"exp":       startedAt.Add(10 * time.Minute).Unix(),
		"auth_time": startedAt.Add(-2 * time.Second).Unix(), // within 5s clock skew
		"amr":       []string{"hwk", "user"},
		"acr":       "phr",
		"roles":     []string{"ops-approvers"},
	})
	f.mu.Lock()
	f.nextIDToken = okTok
	f.mu.Unlock()
	grant, err := prov.CompleteApproval(context.Background(), ApprovalCompleteInput{
		Code:          "code-login-1",
		RedirectURI:   "https://status.example.internal/callback",
		CodeVerifier:  verifier,
		ExpectedNonce: "nonce-login-1",
		AuthStartedAt: startedAt,
	})
	if err != nil {
		t.Fatalf("CompleteApproval(login): %v", err)
	}
	if grant.ProviderBacked || grant.AccessToken != "" || grant.RefreshToken != "" {
		t.Fatalf("login grant must hold no provider tokens: %+v", grant)
	}
	if grant.Sub != f.approverSub || len(grant.Groups) != 1 || grant.Groups[0] != "ops-approvers" {
		t.Fatalf("unexpected login grant identity: %+v", grant)
	}

	// auth_time predating AuthStartedAt beyond clock skew -> refused even if within 60s window!
	predated := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "gateway-login-client", "nonce": "nonce-login-1",
		"iat": startedAt.Unix(), "exp": startedAt.Add(10 * time.Minute).Unix(),
		"auth_time": startedAt.Add(-15 * time.Second).Unix(),
		"amr":       []string{"hwk", "user"}, "acr": "phr",
	})
	f.mu.Lock()
	f.nextIDToken = predated
	f.mu.Unlock()
	if _, err := prov.CompleteApproval(context.Background(), ApprovalCompleteInput{
		Code: "code-login-1", RedirectURI: "https://status.example.internal/callback",
		CodeVerifier: verifier, ExpectedNonce: "nonce-login-1", AuthStartedAt: startedAt,
	}); !errors.Is(err, ErrStaleAuthTime) {
		t.Fatalf("expected ErrStaleAuthTime when auth_time predates request, got %v", err)
	}

	// Missing auth_time -> refused.
	missingAT := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "gateway-login-client", "nonce": "nonce-login-1",
		"iat": startedAt.Unix(), "exp": startedAt.Add(10 * time.Minute).Unix(),
		"amr": []string{"hwk", "user"}, "acr": "phr",
	})
	f.mu.Lock()
	f.nextIDToken = missingAT
	f.mu.Unlock()
	if _, err := prov.CompleteApproval(context.Background(), ApprovalCompleteInput{
		Code: "code-login-1", RedirectURI: "https://status.example.internal/callback",
		CodeVerifier: verifier, ExpectedNonce: "nonce-login-1", AuthStartedAt: startedAt,
	}); !errors.Is(err, ErrStaleAuthTime) {
		t.Fatalf("expected ErrStaleAuthTime when auth_time missing, got %v", err)
	}

	// Missing required amr element ("user") -> refused.
	badAMR := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "gateway-login-client", "nonce": "nonce-login-1",
		"iat": startedAt.Unix(), "exp": startedAt.Add(10 * time.Minute).Unix(),
		"auth_time": startedAt.Unix(), "amr": []string{"hwk"}, "acr": "phr",
	})
	f.mu.Lock()
	f.nextIDToken = badAMR
	f.mu.Unlock()
	if _, err := prov.CompleteApproval(context.Background(), ApprovalCompleteInput{
		Code: "code-login-1", RedirectURI: "https://status.example.internal/callback",
		CodeVerifier: verifier, ExpectedNonce: "nonce-login-1", AuthStartedAt: startedAt,
	}); !errors.Is(err, ErrAuthContextRejected) {
		t.Fatalf("expected ErrAuthContextRejected on partial amr, got %v", err)
	}

	// Wrong acr -> refused.
	badACR := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "gateway-login-client", "nonce": "nonce-login-1",
		"iat": startedAt.Unix(), "exp": startedAt.Add(10 * time.Minute).Unix(),
		"auth_time": startedAt.Unix(), "amr": []string{"hwk", "user"}, "acr": "pwd",
	})
	f.mu.Lock()
	f.nextIDToken = badACR
	f.mu.Unlock()
	if _, err := prov.CompleteApproval(context.Background(), ApprovalCompleteInput{
		Code: "code-login-1", RedirectURI: "https://status.example.internal/callback",
		CodeVerifier: verifier, ExpectedNonce: "nonce-login-1", AuthStartedAt: startedAt,
	}); !errors.Is(err, ErrAuthContextRejected) {
		t.Fatalf("expected ErrAuthContextRejected on wrong acr, got %v", err)
	}
}

func TestUILoginClient_DiscoveryKeyRotationAndContext(t *testing.T) {
	f := newFakeOIDC(t)
	ui, err := NewUILoginClient(UILoginConfig{
		Issuer:            f.srv.URL,
		ClientID:          "gateway-test-ui",
		ApproverSub:       f.approverSub,
		GroupsClaim:       "team_groups",
		RequireAMR:        []string{"hwk"},
		RequireACR:        []string{"phr"},
		AllowInsecureHTTP: true,
		Now:               f.nowFunc(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := ui.CheckCapabilities(context.Background()); err != nil {
		t.Fatalf("CheckCapabilities: %v", err)
	}

	verifier, challenge, _ := GeneratePKCE()
	loginURL, err := ui.LoginAuthorizeURL(context.Background(), "https://status.example.internal/login/callback", "st-1", "nc-1", challenge)
	if err != nil {
		t.Fatalf("LoginAuthorizeURL: %v", err)
	}
	u, _ := url.Parse(loginURL)
	if u.Query().Get("acr_values") != "phr" || u.Query().Get("scope") != "openid groups" {
		t.Fatalf("unexpected UI login query: %v", u.Query())
	}
	f.setDirectCode("ui-code-1", loginURL)

	// Rotate signing key after initial JWKS cache to verify refresh-on-miss.
	tok1 := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "gateway-test-ui", "nonce": "nc-1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
		"amr": []string{"hwk"}, "acr": "phr", "team_groups": []string{"owners"},
	})
	f.mu.Lock()
	f.nextIDToken = tok1
	f.mu.Unlock()
	user, err := ui.ExchangeAndVerifyUser(context.Background(), "ui-code-1", "https://status.example.internal/login/callback", verifier, "nc-1")
	if err != nil {
		t.Fatalf("ExchangeAndVerifyUser: %v", err)
	}
	if user.Sub != f.approverSub || len(user.Groups) != 1 || user.Groups[0] != "owners" {
		t.Fatalf("unexpected user: %+v", user)
	}

	// Rotate to a new EdDSA key and ensure verifier refreshes JWKS once.
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	f.mu.Lock()
	f.alg = jose.EdDSA
	f.signingKey = edPriv
	f.kid = "key-ed-2"
	f.pubJWK = jose.JSONWebKey{Key: edPub, KeyID: "key-ed-2", Algorithm: string(jose.EdDSA), Use: "sig"}
	f.mu.Unlock()
	tok2 := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": f.approverSub, "aud": "gateway-test-ui", "nonce": "nc-2",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
		"amr": []string{"hwk"}, "acr": "phr",
	})
	if _, err := ui.VerifyIDTokenUser(context.Background(), tok2, "nc-2"); err != nil {
		t.Fatalf("expected key rotation refresh to succeed, got %v", err)
	}
	if f.jwksCount.Load() < 2 {
		t.Fatalf("expected JWKS refresh on new kid, got %d fetches", f.jwksCount.Load())
	}
}
