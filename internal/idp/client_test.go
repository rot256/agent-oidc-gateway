package idp

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

type fakeOIDC struct {
	srv *httptest.Server

	mu              sync.Mutex
	alg             jose.SignatureAlgorithm
	signingKey      any
	pubJWK          jose.JSONWebKey
	extraJWKs       []jose.JSONWebKey
	kid             string
	issuerOverride  string
	now             time.Time
	omitJWKSURI     bool
	codeMethods     []string
	scopesSupported []string
	codes           map[string]map[string]string
	lastAuthUser    string
	lastAuthPass    string
	hasBasicAuth    bool
	nextIDToken     string
	discoveryCount  atomic.Int64
	jwksCount       atomic.Int64
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeOIDC{
		alg:        jose.ES256,
		signingKey: priv,
		kid:        "k-es256-1",
		pubJWK: jose.JSONWebKey{
			Key:       priv.Public(),
			KeyID:     "k-es256-1",
			Algorithm: string(jose.ES256),
			Use:       "sig",
		},
		now:             time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		codeMethods:     []string{"S256"},
		scopesSupported: []string{"openid", "groups"},
		codes:           make(map[string]map[string]string),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		f.discoveryCount.Add(1)
		f.mu.Lock()
		iss := f.srv.URL
		if f.issuerOverride != "" {
			iss = f.issuerOverride
		}
		doc := map[string]any{
			"issuer":                 iss,
			"authorization_endpoint": f.srv.URL + "/idp/authorize",
			"token_endpoint":         f.srv.URL + "/idp/token",
		}
		if !f.omitJWKSURI {
			doc["jwks_uri"] = f.srv.URL + "/idp/jwks"
		}
		if f.codeMethods != nil {
			doc["code_challenge_methods_supported"] = f.codeMethods
		}
		if len(f.scopesSupported) > 0 {
			doc["scopes_supported"] = f.scopesSupported
		}
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, doc)
	})

	mux.HandleFunc("/idp/jwks", func(w http.ResponseWriter, r *http.Request) {
		f.jwksCount.Add(1)
		f.mu.Lock()
		keys := append([]jose.JSONWebKey{f.pubJWK}, f.extraJWKs...)
		f.mu.Unlock()
		writeJSON(w, http.StatusOK, jose.JSONWebKeySet{Keys: keys})
	})

	mux.HandleFunc("/idp/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		user, pass, ok := r.BasicAuth()
		code := r.Form.Get("code")
		f.mu.Lock()
		f.lastAuthUser = user
		f.lastAuthPass = pass
		f.hasBasicAuth = ok
		entry, exists := f.codes[code]
		nextID := f.nextIDToken
		f.nextIDToken = ""
		f.mu.Unlock()

		if !exists {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
			return
		}
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != entry["code_challenge"] {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "invalid_grant"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"id_token":   nextID,
			"token_type": "Bearer",
			"expires_in": 3600,
		})
	})

	f.srv = httptest.NewTLSServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeOIDC) signIDToken(t *testing.T, claims map[string]any) string {
	t.Helper()
	f.mu.Lock()
	alg, key, kid := f.alg, f.signingKey, f.kid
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
		t.Fatalf("NewSigner(%s): %v", alg, err)
	}
	payload, _ := json.Marshal(claims)
	obj, err := signer.Sign(payload)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := obj.CompactSerialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (f *fakeOIDC) registerCode(code, authURL string) {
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

func TestCheckCapabilities(t *testing.T) {
	t.Run("http issuer refused", func(t *testing.T) {
		if _, err := NewClient(Config{Issuer: "http://idp.example.com", ClientID: "gw-ui"}); err == nil || !strings.Contains(err.Error(), "https://") {
			t.Fatalf("expected https:// issuer requirement, got %v", err)
		}
	})

	t.Run("http discovery endpoints refused", func(t *testing.T) {
		for _, field := range []string{"authorization_endpoint", "token_endpoint", "jwks_uri"} {
			var srv *httptest.Server
			srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				doc := map[string]any{
					"issuer":                           srv.URL,
					"authorization_endpoint":           srv.URL + "/idp/authorize",
					"token_endpoint":                   srv.URL + "/idp/token",
					"jwks_uri":                         srv.URL + "/idp/jwks",
					"code_challenge_methods_supported": []string{"S256"},
				}
				doc[field] = strings.Replace(doc[field].(string), "https://", "http://", 1)
				writeJSON(w, http.StatusOK, doc)
			}))
			t.Cleanup(srv.Close)
			c, err := NewClient(Config{Issuer: srv.URL, ClientID: "gw-ui", HTTPClient: srv.Client()})
			if err != nil {
				t.Fatal(err)
			}
			if err := c.CheckCapabilities(context.Background()); !errors.Is(err, ErrDiscoveryFailed) || !strings.Contains(err.Error(), field) {
				t.Fatalf("field %s: expected ErrDiscoveryFailed, got %v", field, err)
			}
		}
	})

	t.Run("missing S256 refused", func(t *testing.T) {
		f := newFakeOIDC(t)
		f.codeMethods = []string{"plain"}
		c, err := NewClient(Config{Issuer: f.srv.URL, ClientID: "gw-ui", HTTPClient: f.srv.Client(), Now: f.nowFunc()})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.CheckCapabilities(context.Background()); !errors.Is(err, ErrDiscoveryFailed) || !strings.Contains(err.Error(), "S256") {
			t.Fatalf("expected S256 refusal, got %v", err)
		}
	})

	t.Run("missing jwks_uri refused", func(t *testing.T) {
		f := newFakeOIDC(t)
		f.omitJWKSURI = true
		c, err := NewClient(Config{Issuer: f.srv.URL, ClientID: "gw-ui", HTTPClient: f.srv.Client(), Now: f.nowFunc()})
		if err != nil {
			t.Fatal(err)
		}
		if err := c.CheckCapabilities(context.Background()); !errors.Is(err, ErrDiscoveryFailed) || !strings.Contains(err.Error(), "jwks_uri") {
			t.Fatalf("expected jwks_uri refusal, got %v", err)
		}
	})
}

func verifyTestIDToken(ctx context.Context, c *Client, rawIDToken, expectedNonce string) (User, error) {
	meta, err := c.disc.discover(ctx)
	if err != nil {
		return User{}, err
	}
	return c.verifyIDTokenUser(ctx, meta.JWKSURI, rawIDToken, expectedNonce)
}

func TestIDTokenAlgorithmsAndClaims(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	es256Key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	es384Key, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)

	for _, tc := range []struct {
		name string
		alg  jose.SignatureAlgorithm
		priv any
		pub  any
	}{
		{"RS256", jose.RS256, rsaKey, rsaKey.Public()},
		{"ES256", jose.ES256, es256Key, es256Key.Public()},
		{"ES384", jose.ES384, es384Key, es384Key.Public()},
		{"EdDSA", jose.EdDSA, edPriv, edPub},
	} {
		t.Run("allow_"+tc.name, func(t *testing.T) {
			f := newFakeOIDC(t)
			f.mu.Lock()
			f.alg = tc.alg
			f.signingKey = tc.priv
			f.kid = "kid-" + tc.name
			f.pubJWK = jose.JSONWebKey{Key: tc.pub, KeyID: "kid-" + tc.name, Algorithm: string(tc.alg), Use: "sig"}
			f.mu.Unlock()

			c, err := NewClient(Config{Issuer: f.srv.URL, ClientID: "gw-ui", HTTPClient: f.srv.Client(), Now: f.nowFunc()})
			if err != nil {
				t.Fatal(err)
			}
			tok := f.signIDToken(t, map[string]any{
				"iss": f.srv.URL, "sub": "user-1", "aud": "gw-ui", "nonce": "n1",
				"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
			})
			u, err := verifyTestIDToken(context.Background(), c, tok, "n1")
			if err != nil || u.Sub != "user-1" || u.Username != "user-1" {
				t.Fatalf("%s failed: user=%+v err=%v", tc.name, u, err)
			}
		})
	}

	f := newFakeOIDC(t)
	c, err := NewClient(Config{Issuer: f.srv.URL, ClientID: "gw-ui", HTTPClient: f.srv.Client(), Now: f.nowFunc()})
	if err != nil {
		t.Fatal(err)
	}

	// alg=none rejected.
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	pay, _ := json.Marshal(map[string]any{
		"iss": f.srv.URL, "sub": "u1", "aud": "gw-ui", "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := verifyTestIDToken(context.Background(), c, hdr+"."+base64.RawURLEncoding.EncodeToString(pay)+".", "n1"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected alg=none rejection, got %v", err)
	}

	// HS256 rejected.
	secret := []byte("0123456789abcdef0123456789abcdef")
	f.mu.Lock()
	f.extraJWKs = []jose.JSONWebKey{{Key: secret, KeyID: "hmac", Algorithm: string(jose.HS256), Use: "sig"}}
	f.mu.Unlock()
	hsTok := signWithKey(t, jose.HS256, secret, "hmac", map[string]any{
		"iss": f.srv.URL, "sub": "u1", "aud": "gw-ui", "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := verifyTestIDToken(context.Background(), c, hsTok, "n1"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected HS256 rejection, got %v", err)
	}

	// Missing iat rejected.
	noIAT := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": "u1", "aud": "gw-ui", "nonce": "n1",
		"exp": f.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := verifyTestIDToken(context.Background(), c, noIAT, "n1"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected missing iat rejection, got %v", err)
	}

	// Nonce mismatch rejected.
	valid := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": "u1", "aud": "gw-ui", "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := verifyTestIDToken(context.Background(), c, valid, "other"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("expected nonce mismatch rejection, got %v", err)
	}
}

func TestUsernameClaimSafetyAndExchange(t *testing.T) {
	f := newFakeOIDC(t)
	if _, err := NewClient(Config{
		Issuer: f.srv.URL, ClientID: "gw-ui", UsernameClaim: "preferred_username", HTTPClient: f.srv.Client(),
	}); err == nil {
		t.Fatalf("expected error when username_claim != sub without username_claim_unique")
	}

	c, err := NewClient(Config{
		Issuer:              f.srv.URL,
		ClientID:            "gw-ui",
		ClientSecret:        secret.New("opt-secret"),
		GroupsClaim:         "roles",
		GroupsScope:         "roles",
		UsernameClaim:       "preferred_username",
		UsernameClaimUnique: true,
		HTTPClient:          f.srv.Client(),
		Now:                 f.nowFunc(),
	})
	if err != nil {
		t.Fatal(err)
	}

	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	authURL, err := c.LoginAuthorizeURL(context.Background(), "https://ui.example.internal/login/callback", "st1", "nc1", challenge)
	if err != nil {
		t.Fatal(err)
	}
	f.registerCode("code-1", authURL)
	tok := f.signIDToken(t, map[string]any{
		"iss":                f.srv.URL,
		"sub":                "sub-123",
		"preferred_username": "alice",
		"aud":                "gw-ui",
		"nonce":              "nc1",
		"iat":                f.now.Unix(),
		"exp":                f.now.Add(10 * time.Minute).Unix(),
		"roles":              []string{"ops"},
	})
	f.mu.Lock()
	f.nextIDToken = tok
	f.mu.Unlock()

	user, err := c.ExchangeAndVerifyUser(context.Background(), "code-1", "https://ui.example.internal/login/callback", verifier, "nc1")
	if err != nil {
		t.Fatalf("ExchangeAndVerifyUser: %v", err)
	}
	if user.Sub != "sub-123" || user.Username != "alice" || user.DisplayName != "alice" || len(user.Groups) != 1 || user.Groups[0] != "ops" {
		t.Fatalf("unexpected user: %+v", user)
	}
	f.mu.Lock()
	hasBasic, u, p := f.hasBasicAuth, f.lastAuthUser, f.lastAuthPass
	f.mu.Unlock()
	if !hasBasic || u != "gw-ui" || p != "opt-secret" {
		t.Fatalf("expected HTTP Basic auth for confidential client, got hasBasic=%v user=%q", hasBasic, u)
	}

	// Key rotation refreshes JWKS.
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	f.mu.Lock()
	f.alg = jose.EdDSA
	f.signingKey = edPriv
	f.kid = "k-ed-2"
	f.pubJWK = jose.JSONWebKey{Key: edPub, KeyID: "k-ed-2", Algorithm: string(jose.EdDSA), Use: "sig"}
	f.mu.Unlock()
	tok2 := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": "sub-123", "preferred_username": "alice", "aud": "gw-ui", "nonce": "nc2",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := verifyTestIDToken(context.Background(), c, tok2, "nc2"); err != nil {
		t.Fatalf("expected key rotation to succeed, got %v", err)
	}
	if f.jwksCount.Load() < 2 {
		t.Fatalf("expected JWKS refresh, got %d", f.jwksCount.Load())
	}
}

func TestDiscoveryAndJWKSFetchedPerLogin(t *testing.T) {
	f := newFakeOIDC(t)
	c, err := NewClient(Config{
		Issuer:     f.srv.URL,
		ClientID:   "gw-ui",
		HTTPClient: f.srv.Client(),
		Now:        f.nowFunc(),
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := c.CheckCapabilities(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := c.LoginAuthorizeURL(t.Context(), "https://ui.example/cb", "s1", "n1", "ch1"); err != nil {
		t.Fatal(err)
	}
	if got := f.discoveryCount.Load(); got != 2 {
		t.Fatalf("discoveryCount after 2 calls = %d, want 2 (no cache)", got)
	}

	tok := f.signIDToken(t, map[string]any{
		"iss": f.srv.URL, "sub": "alice", "aud": "gw-ui", "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := verifyTestIDToken(t.Context(), c, tok, "n1"); err != nil {
		t.Fatal(err)
	}
	if _, err := verifyTestIDToken(t.Context(), c, tok, "n1"); err != nil {
		t.Fatal(err)
	}
	if got := f.jwksCount.Load(); got != 2 {
		t.Fatalf("jwksCount after 2 verifications = %d, want 2 (no cache)", got)
	}

	// An unknown signing key must fail without a redundant second JWKS fetch.
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	badTok := signWithKey(t, jose.ES256, otherKey, "unknown-kid", map[string]any{
		"iss": f.srv.URL, "sub": "alice", "aud": "gw-ui", "nonce": "n1",
		"iat": f.now.Unix(), "exp": f.now.Add(10 * time.Minute).Unix(),
	})
	before := f.jwksCount.Load()
	if _, err := verifyTestIDToken(t.Context(), c, badTok, "n1"); !errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("unknown kid error = %v, want ErrIDTokenInvalid", err)
	}
	if got := f.jwksCount.Load() - before; got != 1 {
		t.Fatalf("jwks fetches on unknown kid = %d, want 1", got)
	}

	// Discovery failure returns typed ErrDiscoveryFailed, distinct from ErrIDTokenInvalid.
	f.srv.Close()
	_, err = c.ExchangeAndVerifyUser(t.Context(), "code-1", "https://ui.example/cb", "verifier-1", "n1")
	if !errors.Is(err, ErrDiscoveryFailed) || errors.Is(err, ErrIDTokenInvalid) {
		t.Fatalf("discovery failure err = %v, want ErrDiscoveryFailed (and not ErrIDTokenInvalid)", err)
	}
}

func TestResolveLoginScopeForUsernameClaim(t *testing.T) {
	cases := []struct {
		name          string
		supported     []string
		groupsScope   string
		usernameClaim string
		want          string
	}{
		{
			name:          "default sub and groups",
			supported:     []string{"openid", "profile", "email", "groups"},
			groupsScope:   "",
			usernameClaim: "sub",
			want:          "openid profile groups",
		},
		{
			name:          "preferred_username requests profile scope",
			supported:     []string{"openid", "profile", "email", "groups"},
			groupsScope:   "groups",
			usernameClaim: "preferred_username",
			want:          "openid profile groups",
		},
		{
			name:          "email requests email scope",
			supported:     []string{"openid", "profile", "email"},
			groupsScope:   "",
			usernameClaim: "email",
			want:          "openid email profile",
		},
		{
			name:          "deduplicates profile when already in groups_scope",
			supported:     []string{"openid", "profile", "groups"},
			groupsScope:   "profile groups",
			usernameClaim: "preferred_username",
			want:          "openid profile groups",
		},
		{
			name:          "omits unsupported profile scope when scopes_supported excludes it",
			supported:     []string{"openid", "groups"},
			groupsScope:   "groups",
			usernameClaim: "preferred_username",
			want:          "openid groups",
		},
		{
			name:          "sub omits profile when not advertised",
			supported:     []string{"openid", "groups"},
			usernameClaim: "sub",
			want:          "openid groups",
		},
		{
			name:          "sub omits profile when scopes_supported is empty",
			usernameClaim: "sub",
			want:          "openid groups",
		},
		{
			name:          "empty scopes_supported includes profile and groups",
			supported:     nil,
			groupsScope:   "",
			usernameClaim: "preferred_username",
			want:          "openid profile groups",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolveLoginScope(DiscoveryMetadata{ScopesSupported: tc.supported}, tc.groupsScope, tc.usernameClaim)
			if got != tc.want {
				t.Fatalf("resolveLoginScope() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestIDTokenProbes_ExactIssuerAndVerbatimClaims(t *testing.T) {
	f := newFakeOIDC(t)
	c, err := NewClient(Config{Issuer: f.srv.URL, ClientID: "gw-ui", HTTPClient: f.srv.Client(), Now: f.nowFunc()})
	if err != nil {
		t.Fatal(err)
	}
	base := func() map[string]any {
		return map[string]any{
			"iss":   f.srv.URL,
			"sub":   "u1",
			"aud":   "gw-ui",
			"nonce": "n1",
			"iat":   f.now.Unix(),
			"exp":   f.now.Add(10 * time.Minute).Unix(),
		}
	}
	with := func(k string, v any) map[string]any { m := base(); m[k] = v; return m }
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pubDER, _ := x509.MarshalPKIXPublicKey(f.signingKey.(*ecdsa.PrivateKey).Public())

	cases := []struct {
		name   string
		tok    string
		accept bool
	}{
		{"valid", f.signIDToken(t, base()), true},
		{"iss trailing slash rejected", f.signIDToken(t, with("iss", f.srv.URL+"/")), false},
		{"iss other", f.signIDToken(t, with("iss", "https://evil.example")), false},
		{"aud other", f.signIDToken(t, with("aud", "other-client")), false},
		{"aud multi no azp", f.signIDToken(t, with("aud", []string{"gw-ui", "x"})), false},
		{"azp other", f.signIDToken(t, with("azp", "x")), false},
		{"expired", f.signIDToken(t, with("exp", f.now.Add(-time.Minute).Unix())), false},
		{"iat future", f.signIDToken(t, with("iat", f.now.Add(5*time.Minute).Unix())), false},
		{"nbf future", f.signIDToken(t, with("nbf", f.now.Add(5*time.Minute).Unix())), false},
		{"empty sub", f.signIDToken(t, with("sub", "")), false},
		{"wrong key same kid", signWithKey(t, jose.ES256, other, f.kid, base()), false},
		{"wrong key no kid", signWithKey(t, jose.ES256, other, "", base()), false},
		{"HS256 keyed with public key DER", signWithKey(t, jose.HS256, pubDER, f.kid, base()), false},
	}
	for _, tc := range cases {
		_, err := verifyTestIDToken(context.Background(), c, tc.tok, "n1")
		if (err == nil) != tc.accept {
			t.Errorf("%s: accepted=%v want %v (err=%v)", tc.name, err == nil, tc.accept, err)
		}
	}

	// Whitespace-padded sub and username claims are preserved verbatim without trimming,
	// so distinct provider values never collide with an unpadded principal.
	uSub, err := verifyTestIDToken(context.Background(), c, f.signIDToken(t, with("sub", " alice ")), "n1")
	if err != nil {
		t.Fatalf("padded sub unexpectedly rejected: %v", err)
	}
	if uSub.Sub != " alice " || uSub.Username != " alice " {
		t.Fatalf("padded sub was trimmed: got sub=%q username=%q", uSub.Sub, uSub.Username)
	}

	cUser, err := NewClient(Config{
		Issuer:              f.srv.URL,
		ClientID:            "gw-ui",
		UsernameClaim:       "preferred_username",
		UsernameClaimUnique: true,
		HTTPClient:          f.srv.Client(),
		Now:                 f.nowFunc(),
	})
	if err != nil {
		t.Fatal(err)
	}
	claims := base()
	claims["preferred_username"] = " alice "
	uName, err := verifyTestIDToken(context.Background(), cUser, f.signIDToken(t, claims), "n1")
	if err != nil {
		t.Fatalf("padded username_claim unexpectedly rejected: %v", err)
	}
	if uName.Username != " alice " {
		t.Fatalf("padded username_claim was trimmed: got %q", uName.Username)
	}

	// Trailing-slash configured issuer builds discovery URL without double slash and compares verbatim.
	fSlash := newFakeOIDC(t)
	fSlash.mu.Lock()
	fSlash.issuerOverride = fSlash.srv.URL + "/"
	fSlash.mu.Unlock()
	cSlash, err := NewClient(Config{Issuer: fSlash.srv.URL + "/", ClientID: "gw-ui", HTTPClient: fSlash.srv.Client(), Now: fSlash.nowFunc()})
	if err != nil {
		t.Fatal(err)
	}
	if err := cSlash.CheckCapabilities(context.Background()); err != nil {
		t.Fatalf("CheckCapabilities with trailing-slash issuer failed: %v", err)
	}
	tokSlash := fSlash.signIDToken(t, map[string]any{
		"iss": fSlash.srv.URL + "/", "sub": "u1", "aud": "gw-ui", "nonce": "n1",
		"iat": fSlash.now.Unix(), "exp": fSlash.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := verifyTestIDToken(context.Background(), cSlash, tokSlash, "n1"); err != nil {
		t.Fatalf("verifyTestIDToken with exact trailing-slash issuer failed: %v", err)
	}
	tokNoSlash := fSlash.signIDToken(t, map[string]any{
		"iss": fSlash.srv.URL, "sub": "u1", "aud": "gw-ui", "nonce": "n1",
		"iat": fSlash.now.Unix(), "exp": fSlash.now.Add(10 * time.Minute).Unix(),
	})
	if _, err := verifyTestIDToken(context.Background(), cSlash, tokNoSlash, "n1"); err == nil {
		t.Fatalf("verifyTestIDToken accepted issuer without trailing slash when configured with trailing slash")
	}
}

func TestDisplayNameClaim(t *testing.T) {
	cases := []struct {
		claims map[string]any
		want   string
	}{
		{map[string]any{"preferred_username": "alice", "name": "Alice A"}, "alice"},
		{map[string]any{"preferred_username": " ", "name": "Alice A"}, "Alice A"},
		{map[string]any{"preferred_username": 7, "name": "Alice A"}, "Alice A"},
		{map[string]any{"preferred_username": "al\u202eice", "name": "Alice\nA"}, ""},
		{map[string]any{"name": strings.Repeat("a", 65)}, ""},
		{map[string]any{}, ""},
	}
	for _, tc := range cases {
		if got := displayNameClaim(tc.claims); got != tc.want {
			t.Errorf("displayNameClaim(%v) = %q, want %q", tc.claims, got, tc.want)
		}
	}
}

func TestDiscoveryErrorsUseFixedCategories(t *testing.T) {
	const canary = "canary-secret-upstream-text"
	var srv *httptest.Server
	mode := "issuer_mismatch"
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch mode {
		case "issuer_mismatch":
			writeJSON(w, http.StatusOK, map[string]any{
				"issuer":                           "https://evil.example/" + canary,
				"authorization_endpoint":           srv.URL + "/a",
				"token_endpoint":                   srv.URL + "/t",
				"jwks_uri":                         srv.URL + "/j",
				"code_challenge_methods_supported": []string{"S256"},
			})
		case "bad_json":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("not-json-" + canary))
		case "bad_endpoint":
			writeJSON(w, http.StatusOK, map[string]any{
				"issuer":                           srv.URL,
				"authorization_endpoint":           "http://evil.example/" + canary,
				"token_endpoint":                   srv.URL + "/t",
				"jwks_uri":                         srv.URL + "/j",
				"code_challenge_methods_supported": []string{"S256"},
			})
		}
	}))
	t.Cleanup(srv.Close)

	for _, tc := range []struct {
		mode      string
		wantClass DiscoveryFailureClass
		want      string
	}{
		{"issuer_mismatch", DiscoveryFailureIssuerMismatch, "issuer mismatch"},
		{"bad_json", DiscoveryFailureInvalidDocument, "invalid metadata JSON"},
		{"bad_endpoint", DiscoveryFailureInvalidDocument, "invalid authorization_endpoint"},
	} {
		mode = tc.mode
		c, err := NewClient(Config{Issuer: srv.URL, ClientID: "gw-ui", HTTPClient: srv.Client()})
		if err != nil {
			t.Fatal(err)
		}
		err = c.CheckCapabilities(context.Background())
		if !errors.Is(err, ErrDiscoveryFailed) {
			t.Fatalf("%s: expected ErrDiscoveryFailed, got %v", tc.mode, err)
		}
		var discErr *DiscoveryError
		if !errors.As(err, &discErr) || discErr.Class != tc.wantClass {
			t.Fatalf("%s: class = %+v, want %s", tc.mode, discErr, tc.wantClass)
		}
		if !strings.Contains(err.Error(), tc.want) {
			t.Fatalf("%s: error %q missing %q", tc.mode, err.Error(), tc.want)
		}
		if strings.Contains(err.Error(), canary) {
			t.Fatalf("%s: error leaked upstream text: %q", tc.mode, err.Error())
		}
	}
}

func TestDiscoverCoalescesConcurrentFetchesWithoutCaching(t *testing.T) {
	var hits atomic.Int32
	firstEntered := make(chan struct{})
	releaseFirst := make(chan struct{})

	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != discoveryWellKnownPath {
			http.NotFound(w, r)
			return
		}
		n := hits.Add(1)
		if n == 1 {
			close(firstEntered)
			<-releaseFirst
		}
		_ = json.NewEncoder(w).Encode(DiscoveryMetadata{
			Issuer:                        srv.URL,
			AuthorizationEndpoint:         srv.URL + "/authorize",
			TokenEndpoint:                 srv.URL + "/token",
			JWKSURI:                       srv.URL + "/jwks",
			CodeChallengeMethodsSupported: []string{"S256"},
		})
	}))
	t.Cleanup(srv.Close)

	c, err := NewClient(Config{
		Issuer:     srv.URL,
		ClientID:   "gw-ui",
		HTTPClient: srv.Client(),
	})
	if err != nil {
		t.Fatal(err)
	}

	const workers = 8
	errs := make(chan error, workers)
	// Start the first caller and wait until its HTTP request is in flight.
	go func() {
		errs <- c.CheckCapabilities(context.Background())
	}()
	<-firstEntered

	// Start the remaining concurrent callers while the first fetch is still in flight.
	var joined sync.WaitGroup
	for i := 1; i < workers; i++ {
		joined.Add(1)
		go func() {
			joined.Done()
			errs <- c.CheckCapabilities(context.Background())
		}()
	}
	joined.Wait()
	// Give the newly spawned goroutines a moment to enter discover() before releasing.
	time.Sleep(25 * time.Millisecond)
	close(releaseFirst)

	for i := 0; i < workers; i++ {
		if err := <-errs; err != nil {
			t.Fatalf("concurrent CheckCapabilities[%d]: %v", i, err)
		}
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("concurrent discovery hits = %d, want 1", got)
	}

	// A subsequent call after the flight completes must fetch fresh metadata (no caching).
	if err := c.CheckCapabilities(context.Background()); err != nil {
		t.Fatalf("second sequential CheckCapabilities: %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("total discovery hits after second call = %d, want 2", got)
	}
}

func TestExchangeAndVerifyUserSharesSingleDeadline(t *testing.T) {
	f := newFakeOIDC(t)
	perHopDelay := 120 * time.Millisecond
	var delayEnabled atomic.Bool
	httpClient := f.srv.Client()
	// Each individual hop (120ms) fits within 250ms, but all three hops (360ms)
	// exceed the shared 250ms deadline.
	httpClient.Timeout = 250 * time.Millisecond

	slowTransport := httpClient.Transport
	httpClient.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if delayEnabled.Load() {
			select {
			case <-time.After(perHopDelay):
			case <-req.Context().Done():
				return nil, req.Context().Err()
			}
		}
		return slowTransport.RoundTrip(req)
	})

	c, err := NewClient(Config{
		Issuer:     f.srv.URL,
		ClientID:   "gw-ui",
		HTTPClient: httpClient,
		Now:        f.nowFunc(),
	})
	if err != nil {
		t.Fatal(err)
	}

	verifier, challenge, err := GeneratePKCE()
	if err != nil {
		t.Fatal(err)
	}
	redirectURI := "https://ui.example.com/login/callback"
	authURL, err := c.LoginAuthorizeURL(context.Background(), redirectURI, "state-1", "nonce-1", challenge)
	if err != nil {
		t.Fatalf("LoginAuthorizeURL: %v", err)
	}
	f.registerCode("good-code", authURL)
	idTok := f.signIDToken(t, map[string]any{
		"iss":   f.srv.URL,
		"sub":   "user-1",
		"aud":   "gw-ui",
		"nonce": "nonce-1",
		"iat":   f.now.Unix(),
		"exp":   f.now.Add(10 * time.Minute).Unix(),
	})
	f.mu.Lock()
	f.nextIDToken = idTok
	f.mu.Unlock()

	delayEnabled.Store(true)
	_, err = c.ExchangeAndVerifyUser(context.Background(), "good-code", redirectURI, verifier, "nonce-1")
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("ExchangeAndVerifyUser across 3 slow hops = %v, want context.DeadlineExceeded", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestDiscoveryFailureTransportAndStatusClasses(t *testing.T) {
	const canary = "raw-network-secret-canary"

	cases := []struct {
		name      string
		rt        roundTripFunc
		wantClass DiscoveryFailureClass
	}{
		{
			name: "dns",
			rt: func(*http.Request) (*http.Response, error) {
				return nil, &net.DNSError{Err: canary, Name: "idp.example"}
			},
			wantClass: DiscoveryFailureDNS,
		},
		{
			name: "refused",
			rt: func(*http.Request) (*http.Response, error) {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNREFUSED}
			},
			wantClass: DiscoveryFailureRefused,
		},
		{
			name: "timeout",
			rt: func(*http.Request) (*http.Response, error) {
				return nil, context.DeadlineExceeded
			},
			wantClass: DiscoveryFailureTimeout,
		},
		{
			name: "tls_unknown_authority",
			rt: func(*http.Request) (*http.Response, error) {
				return nil, &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}
			},
			wantClass: DiscoveryFailureTLS,
		},
		{
			name: "http_status",
			rt: func(*http.Request) (*http.Response, error) {
				return &http.Response{
					StatusCode: http.StatusBadGateway,
					Body:       http.NoBody,
				}, nil
			},
			wantClass: DiscoveryFailureHTTPStatus,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, err := NewClient(Config{
				Issuer:     "https://idp.example.com",
				ClientID:   "gw-ui",
				HTTPClient: &http.Client{Transport: tc.rt},
			})
			if err != nil {
				t.Fatal(err)
			}
			err = c.CheckCapabilities(context.Background())
			if !errors.Is(err, ErrDiscoveryFailed) {
				t.Fatalf("expected ErrDiscoveryFailed, got %v", err)
			}
			var discErr *DiscoveryError
			if !errors.As(err, &discErr) || discErr.Class != tc.wantClass {
				t.Fatalf("DiscoveryError = %+v, want class %s (err=%v)", discErr, tc.wantClass, err)
			}
			if !strings.Contains(err.Error(), "("+string(tc.wantClass)+")") {
				t.Fatalf("error %q missing class (%s)", err.Error(), tc.wantClass)
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("error leaked raw transport detail: %q", err.Error())
			}
		})
	}
}

func TestDiscoveryRedirectRefusedDoesNotLeakLocationURL(t *testing.T) {
	const locationCanary = "https://evil.example/redirect-canary?secret=token-999"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", locationCanary)
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(srv.Close)

	c, err := NewClient(Config{Issuer: srv.URL, ClientID: "gw-ui", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	err = c.CheckCapabilities(context.Background())
	if !errors.Is(err, ErrDiscoveryFailed) || !errors.Is(err, ErrRedirectBlocked) {
		t.Fatalf("expected ErrDiscoveryFailed + ErrRedirectBlocked, got %v", err)
	}
	var discErr *DiscoveryError
	if !errors.As(err, &discErr) || discErr.Class != DiscoveryFailureRedirect {
		t.Fatalf("DiscoveryError = %+v, want class %s (err=%v)", discErr, DiscoveryFailureRedirect, err)
	}
	if strings.Contains(err.Error(), "evil.example") || strings.Contains(err.Error(), "redirect-canary") || strings.Contains(err.Error(), "token-999") {
		t.Fatalf("redirect error leaked Location URL: %q", err.Error())
	}
}

func TestDiscoveryTLSProtocolVersionFailureClassifiedAsTLS(t *testing.T) {
	for _, tc := range []struct {
		name      string
		serverMin uint16
		serverMax uint16
		clientMin uint16
		clientMax uint16
	}{
		{
			name:      "server_tls12_client_tls13",
			serverMin: tls.VersionTLS12,
			serverMax: tls.VersionTLS12,
			clientMin: tls.VersionTLS13,
			clientMax: tls.VersionTLS13,
		},
		{
			name:      "server_tls13_client_tls12",
			serverMin: tls.VersionTLS13,
			serverMax: tls.VersionTLS13,
			clientMin: tls.VersionTLS12,
			clientMax: tls.VersionTLS12,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
			}))
			srv.TLS = &tls.Config{
				MinVersion: tc.serverMin,
				MaxVersion: tc.serverMax,
			}
			srv.StartTLS()
			t.Cleanup(srv.Close)

			hc := srv.Client()
			tr := hc.Transport.(*http.Transport).Clone()
			tr.TLSClientConfig = tr.TLSClientConfig.Clone()
			tr.TLSClientConfig.MinVersion = tc.clientMin
			tr.TLSClientConfig.MaxVersion = tc.clientMax
			hc.Transport = tr

			c, err := NewClient(Config{Issuer: srv.URL, ClientID: "gw-ui", HTTPClient: hc})
			if err != nil {
				t.Fatal(err)
			}
			err = c.CheckCapabilities(context.Background())
			if !errors.Is(err, ErrDiscoveryFailed) {
				t.Fatalf("expected ErrDiscoveryFailed, got %v", err)
			}
			var discErr *DiscoveryError
			if !errors.As(err, &discErr) || discErr.Class != DiscoveryFailureTLS {
				t.Fatalf("DiscoveryError = %+v, want class %s (err=%v)", discErr, DiscoveryFailureTLS, err)
			}
		})
	}
}

func TestValidateIssuerURLTypedErrors(t *testing.T) {
	const canary = "canary-secret-issuer"
	cases := []struct {
		name   string
		issuer string
	}{
		{name: "empty", issuer: ""},
		{name: "malformed_scheme", issuer: "://" + canary},
		{name: "control_byte_in_url", issuer: "https://idp.example/\x7f" + canary},
		{name: "http_scheme", issuer: "http://idp.example/" + canary},
		{name: "missing_host", issuer: "https:///path/" + canary},
		{name: "userinfo", issuer: "https://user:" + canary + "@idp.example"},
		{name: "query", issuer: "https://idp.example?token=" + canary},
		{name: "fragment", issuer: "https://idp.example#" + canary},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := NewClient(Config{Issuer: tc.issuer, ClientID: "gw-ui"})
			if !errors.Is(err, ErrInvalidIssuerURL) {
				t.Fatalf("NewClient(%s) = %v, want ErrInvalidIssuerURL", tc.name, err)
			}
			if strings.Contains(err.Error(), canary) {
				t.Fatalf("NewClient(%s) leaked issuer text: %q", tc.name, err.Error())
			}
		})
	}

	_, err1 := NewClient(Config{Issuer: "://bad-a", ClientID: "gw-ui"})
	_, err2 := NewClient(Config{Issuer: "://bad-b", ClientID: "gw-ui"})
	if !errors.Is(err1, err2) {
		t.Fatalf("parse failures returned distinct untyped errors: %v vs %v", err1, err2)
	}
}
