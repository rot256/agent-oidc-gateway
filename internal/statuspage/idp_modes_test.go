package statuspage

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
)

type e2eOIDCProvider struct {
	srv          *httptest.Server
	clientID     string
	clientSecret string
	uiClientID   string
	api          string

	pub  ed25519.PublicKey
	priv ed25519.PrivateKey

	mu              sync.Mutex
	now             time.Time
	advertisePAR    bool
	groupsClaim     string
	nextSub         string
	nextGroups      []string
	nextAuthTime    *time.Time // nil => now; zero value => omit auth_time
	nextAMR         []string
	nextACR         string
	pars            map[string]map[string]string
	codes           map[string]map[string]string
	codeSeq         int
	introspectCalls atomic.Int64
	parCalls        atomic.Int64
}

func newE2EOIDCProvider(t *testing.T, advertisePAR bool, groupsClaim string) *e2eOIDCProvider {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if groupsClaim == "" {
		groupsClaim = "groups"
	}
	p := &e2eOIDCProvider{
		clientID:     "gateway-e2e",
		clientSecret: "e2e-client-secret",
		uiClientID:   "gateway-e2e-ui",
		api:          "https://gateway.example.internal",
		pub:          pub,
		priv:         priv,
		now:          time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC),
		advertisePAR: advertisePAR,
		groupsClaim:  groupsClaim,
		nextSub:      "user-alice",
		nextAMR:      []string{"hwk"},
		nextACR:      "phr",
		pars:         make(map[string]map[string]string),
		codes:        make(map[string]map[string]string),
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		doc := map[string]any{
			"issuer":                           p.srv.URL,
			"authorization_endpoint":           p.srv.URL + "/idp/authorize",
			"token_endpoint":                   p.srv.URL + "/idp/token",
			"jwks_uri":                         p.srv.URL + "/idp/jwks",
			"introspection_endpoint":           p.srv.URL + "/idp/introspect",
			"code_challenge_methods_supported": []string{"S256"},
			"scopes_supported":                 []string{"openid", "groups", "team_roles"},
		}
		if p.advertisePAR {
			doc["pushed_authorization_request_endpoint"] = p.srv.URL + "/idp/par"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	})

	mux.HandleFunc("/idp/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{
			Keys: []jose.JSONWebKey{{
				Key:       p.pub,
				KeyID:     "e2e-ed25519",
				Algorithm: string(jose.EdDSA),
				Use:       "sig",
			}},
		})
	})

	mux.HandleFunc("/idp/par", func(w http.ResponseWriter, r *http.Request) {
		p.parCalls.Add(1)
		_ = r.ParseForm()
		params := make(map[string]string, len(r.Form))
		for k := range r.Form {
			params[k] = r.Form.Get(k)
		}
		p.mu.Lock()
		p.codeSeq++
		reqURI := fmt.Sprintf("urn:ietf:params:oauth:request_uri:e2e-%d", p.codeSeq)
		p.pars[reqURI] = params
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"request_uri": reqURI, "expires_in": 60})
	})

	mux.HandleFunc("/idp/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		code := r.Form.Get("code")
		p.mu.Lock()
		req, ok := p.codes[code]
		if ok {
			delete(p.codes, code)
		}
		now := p.now
		sub := p.nextSub
		groups := append([]string(nil), p.nextGroups...)
		authTimePtr := p.nextAuthTime
		amr := append([]string(nil), p.nextAMR...)
		acr := p.nextACR
		gc := p.groupsClaim
		p.mu.Unlock()

		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
			return
		}
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if base64.RawURLEncoding.EncodeToString(sum[:]) != req["code_challenge"] {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(map[string]any{"error": "invalid_grant"})
			return
		}
		claims := map[string]any{
			"iss":   p.srv.URL,
			"sub":   sub,
			"aud":   req["client_id"],
			"nonce": req["nonce"],
			"iat":   now.Unix(),
			"exp":   now.Add(10 * time.Minute).Unix(),
		}
		if len(amr) > 0 {
			claims["amr"] = amr
		}
		if acr != "" {
			claims["acr"] = acr
		}
		if groups != nil {
			claims[gc] = groups
		}
		if authTimePtr == nil {
			claims["auth_time"] = now.Unix()
		} else if !authTimePtr.IsZero() {
			claims["auth_time"] = authTimePtr.Unix()
		}

		signer, err := jose.NewSigner(
			jose.SigningKey{Algorithm: jose.EdDSA, Key: p.priv},
			(&jose.SignerOptions{}).WithType("JWT").WithHeader(jose.HeaderKey("kid"), "e2e-ed25519"),
		)
		if err != nil {
			t.Fatal(err)
		}
		payload, _ := json.Marshal(claims)
		jws, err := signer.Sign(payload)
		if err != nil {
			t.Fatal(err)
		}
		idToken, err := jws.CompactSerialize()
		if err != nil {
			t.Fatal(err)
		}

		resp := map[string]any{
			"id_token":   idToken,
			"token_type": "Bearer",
			"expires_in": 3600,
			"scope":      req["scope"],
		}
		if req["client_id"] == p.clientID {
			resp["access_token"] = "at-e2e-" + code
			resp["refresh_token"] = "rt-e2e-" + code
		}
		// Remember granted scope & sub for introspection.
		p.mu.Lock()
		p.pars["tok:at-e2e-"+code] = map[string]string{"sub": sub, "scope": req["scope"]}
		p.mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})

	mux.HandleFunc("/idp/introspect", func(w http.ResponseWriter, r *http.Request) {
		p.introspectCalls.Add(1)
		_ = r.ParseForm()
		tok := r.Form.Get("token")
		p.mu.Lock()
		rec, ok := p.pars["tok:"+tok]
		now := p.now
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if !ok {
			_ = json.NewEncoder(w).Encode(map[string]any{"active": false})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"active":    true,
			"client_id": p.clientID,
			"aud":       p.api,
			"sub":       rec["sub"],
			"scope":     rec["scope"],
			"exp":       now.Add(12 * time.Hour).Unix(),
		})
	})

	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	return p
}

// issueCodeForAuthorizeURL simulates the browser completing authentication at
// the provider's authorize URL and returns (state, code) for the callback.
func (p *e2eOIDCProvider) issueCodeForAuthorizeURL(t *testing.T, authURL string) (state, code string) {
	t.Helper()
	u, err := url.Parse(authURL)
	if err != nil {
		t.Fatalf("parse authorize URL %q: %v", authURL, err)
	}
	q := u.Query()
	var params map[string]string
	p.mu.Lock()
	if reqURI := q.Get("request_uri"); reqURI != "" {
		orig, ok := p.pars[reqURI]
		if !ok {
			p.mu.Unlock()
			t.Fatalf("unknown PAR request_uri %q", reqURI)
		}
		params = make(map[string]string, len(orig))
		for k, v := range orig {
			params[k] = v
		}
	} else {
		params = make(map[string]string, len(q))
		for k := range q {
			params[k] = q.Get(k)
		}
	}
	p.codeSeq++
	code = fmt.Sprintf("code-%d", p.codeSeq)
	p.codes[code] = params
	p.mu.Unlock()
	return params["state"], code
}

func (p *e2eOIDCProvider) nowFunc() func() time.Time {
	return func() time.Time {
		p.mu.Lock()
		defer p.mu.Unlock()
		return p.now
	}
}

func TestBothIDPModes_EndToEndThroughApprovePage(t *testing.T) {
	for _, mode := range []string{config.IDPModeAuthorizationServer, config.IDPModeLogin} {
		t.Run(mode, func(t *testing.T) {
			advertisePAR := mode == config.IDPModeAuthorizationServer
			oidcSrv := newE2EOIDCProvider(t, advertisePAR, "team_roles")

			cfg := testStatusConfig()
			cfg.IDP = config.IDPConfig{
				Mode:        mode,
				Issuer:      oidcSrv.srv.URL,
				ClientID:    oidcSrv.clientID,
				ApproverSub: "user-alice",
				GroupsClaim: "team_roles",
				GroupsScope: "team_roles",
				MaxAuthAge:  config.Duration(60 * time.Second),
				RequireAMR:  config.StringOrSlice{"hwk"},
				RequireACR:  config.StringOrSlice{"phr"},
			}
			if mode == config.IDPModeAuthorizationServer {
				cfg.IDP.API = oidcSrv.api
				cfg.IDP.ClientSecret = oidcSrv.clientSecret
			}
			cfg.UI = config.UIConfig{Owners: []string{"user-alice"}}
			cfg.Approvals = map[string]*config.ApprovalPolicy{
				"github:read": {Group: "reviewers"},
			}
			cfg.StatusPage.UIClientID = oidcSrv.uiClientID
			cfg.Lifetimes.Access = config.Duration(2 * time.Hour)

			provider, err := idp.NewApprovalProvider(idp.Config{
				Mode:              cfg.IDP.Mode,
				Issuer:            cfg.IDP.Issuer,
				API:               cfg.IDP.API,
				ClientID:          cfg.IDP.ClientID,
				ClientSecret:      cfg.IDP.ClientSecret,
				ApproverSub:       cfg.IDP.ApproverSub,
				GroupsClaim:       cfg.IDP.EffectiveGroupsClaim(),
				GroupsScope:       cfg.IDP.GroupsScope,
				MaxAuthAge:        cfg.IDP.MaxAuthAge.Std(),
				RequireAMR:        cfg.IDP.RequireAMR,
				RequireACR:        cfg.IDP.RequireACR,
				AllowApprover:     func(sub string, groups []string) bool { return sub != "" },
				HTTPClient:        oidcSrv.srv.Client(),
				AllowInsecureHTTP: true,
				Now:               oidcSrv.nowFunc(),
			})
			if err != nil {
				t.Fatalf("NewApprovalProvider(%s): %v", mode, err)
			}
			if err := provider.CheckCapabilities(context.Background()); err != nil {
				t.Fatalf("CheckCapabilities(%s): %v", mode, err)
			}

			uiAuth, err := idp.NewUILoginClient(idp.UILoginConfig{
				Issuer:            cfg.IDP.Issuer,
				ClientID:          cfg.StatusPage.UIClientID,
				ApproverSub:       cfg.IDP.ApproverSub,
				GroupsClaim:       cfg.IDP.EffectiveGroupsClaim(),
				GroupsScope:       cfg.IDP.GroupsScope,
				RequireAMR:        cfg.IDP.RequireAMR,
				RequireACR:        cfg.IDP.RequireACR,
				AllowAnySubject:   true,
				HTTPClient:        oidcSrv.srv.Client(),
				AllowInsecureHTTP: true,
				Now:               oidcSrv.nowFunc(),
			})
			if err != nil {
				t.Fatalf("NewUILoginClient: %v", err)
			}
			if err := uiAuth.CheckCapabilities(context.Background()); err != nil {
				t.Fatalf("UI CheckCapabilities: %v", err)
			}

			log := auditlog.New(&bytes.Buffer{}, 200)
			svc, err := credservice.NewUnlocked(cfg, provider, log, credservice.WithClock(oidcSrv.nowFunc()))
			if err != nil {
				t.Fatalf("NewUnlocked: %v", err)
			}
			defer svc.Close()

			h := NewHandler(svc, uiAuth, log, "gw1")
			h.now = oidcSrv.nowFunc()
			ts := httptest.NewTLSServer(h)
			defer ts.Close()
			client := ts.Client()
			client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

			jar := map[string]*http.Cookie{}
			saveCookies := func(resp *http.Response) {
				for _, c := range resp.Cookies() {
					if c.MaxAge < 0 {
						delete(jar, c.Name)
					} else {
						jar[c.Name] = c
					}
				}
			}
			addCookies := func(req *http.Request) {
				for _, c := range jar {
					req.AddCookie(c)
				}
			}
			doGet := func(path string) (*http.Response, string) {
				req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
				addCookies(req)
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("GET %s: %v", path, err)
				}
				saveCookies(resp)
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				return resp, string(b)
			}
			doPost := func(path string, form url.Values) (*http.Response, string) {
				req, _ := http.NewRequest(http.MethodPost, ts.URL+path, strings.NewReader(form.Encode()))
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
				req.Header.Set("Origin", ts.URL)
				addCookies(req)
				resp, err := client.Do(req)
				if err != nil {
					t.Fatalf("POST %s: %v", path, err)
				}
				saveCookies(resp)
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				return resp, string(b)
			}

			// 1. Sign in to owner UI via real OIDC flow as group approver "user-bob" in team_roles=["reviewers"].
			oidcSrv.mu.Lock()
			oidcSrv.nextSub = "user-bob"
			oidcSrv.nextGroups = []string{"reviewers"}
			oidcSrv.mu.Unlock()

			_, loginHTML := doGet("/login")
			loginCSRF := extractCSRF(t, loginHTML)
			resp, _ := doPost("/login", url.Values{"csrf_token": {loginCSRF}})
			if resp.StatusCode != http.StatusSeeOther {
				t.Fatalf("POST /login = %d, want 303", resp.StatusCode)
			}
			loginState, loginCode := oidcSrv.issueCodeForAuthorizeURL(t, resp.Header.Get("Location"))
			resp, _ = doGet("/login/callback?state=" + url.QueryEscape(loginState) + "&code=" + url.QueryEscape(loginCode))
			if resp.StatusCode != http.StatusSeeOther {
				t.Fatalf("GET /login/callback = %d, want 303", resp.StatusCode)
			}

			// Helper to request access and drive POST /approve/<id>.
			startApprove := func(lifetime string) (*credservice.RequestAccessResult, string, string) {
				reqRes, err := svc.RequestAccess(context.Background(), credservice.RequestAccessInput{
					Pairs:    []credservice.PairInput{{Permission: "github:read", Target: "acme/service"}},
					Lifetime: lifetime,
				})
				if err != nil {
					t.Fatalf("RequestAccess: %v", err)
				}
				resp, body := doGet("/approve/" + reqRes.RequestID)
				if resp.StatusCode != http.StatusOK {
					t.Fatalf("GET /approve/%s = %d", reqRes.RequestID, resp.StatusCode)
				}
				csrf := extractCSRF(t, body)
				resp, _ = doPost("/approve/"+reqRes.RequestID+"/continue", url.Values{"csrf_token": {csrf}})
				if resp.StatusCode != http.StatusSeeOther {
					t.Fatalf("POST /approve/%s/continue = %d", reqRes.RequestID, resp.StatusCode)
				}
				st, code := oidcSrv.issueCodeForAuthorizeURL(t, resp.Header.Get("Location"))
				return reqRes, st, code
			}

			// 2. Happy path approval through the approve page.
			req1, st1, code1 := startApprove("default")
			resp, body := doGet("/callback?state=" + url.QueryEscape(st1) + "&code=" + url.QueryEscape(code1))
			if resp.StatusCode != http.StatusOK || !strings.Contains(body, "Approved") {
				t.Fatalf("happy callback failed: status=%d body=%s", resp.StatusCode, body)
			}
			pairRead, _ := grants.ParsePair("github:read", "acme/service", nil)
			if _, err := svc.Authorize(context.Background(), req1.SessionKey, pairRead); err != nil {
				t.Fatalf("Authorize after approval failed: %v", err)
			}

			// 3. Replayed state must be refused!
			resp, _ = doGet("/callback?state=" + url.QueryEscape(st1) + "&code=" + url.QueryEscape(code1))
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("replayed state expected 400, got %d", resp.StatusCode)
			}

			// 4. Mode-specific grant behavior.
			if mode == config.IDPModeLogin {
				if oidcSrv.introspectCalls.Load() != 0 {
					t.Fatalf("login mode must never call introspection, got %d", oidcSrv.introspectCalls.Load())
				}
				// Gateway-managed refresh extends expiry without provider tokens.
				oidcSrv.mu.Lock()
				oidcSrv.now = oidcSrv.now.Add(3 * time.Hour)
				oidcSrv.mu.Unlock()
				if _, err := svc.Authorize(context.Background(), req1.SessionKey, pairRead); err == nil {
					t.Fatalf("expected expired login-mode grant before refresh")
				}
				if _, err := svc.RefreshAccess(context.Background(), req1.SessionKey); err != nil {
					t.Fatalf("login-mode RefreshAccess failed: %v", err)
				}
				if _, err := svc.Authorize(context.Background(), req1.SessionKey, pairRead); err != nil {
					t.Fatalf("Authorize after login-mode refresh failed: %v", err)
				}
				// Gateway-managed revocation immediately ends the grant.
				snap, _ := svc.StatusSnapshot(context.Background())
				if err := svc.RevokeGrant(context.Background(), snap.Sessions[0].ID, snap.Sessions[0].Grants[0].ID, "user-alice"); err != nil {
					t.Fatalf("RevokeGrant: %v", err)
				}
				if _, err := svc.Authorize(context.Background(), req1.SessionKey, pairRead); err == nil {
					t.Fatalf("expected Authorize to fail after RevokeGrant")
				}
			} else {
				if oidcSrv.parCalls.Load() == 0 {
					t.Fatalf("authorization-server mode should use PAR when advertised")
				}
				if oidcSrv.introspectCalls.Load() == 0 {
					t.Fatalf("authorization-server mode must introspect tokens")
				}
			}

			// 5. Wrong approver (callback sub != UI user who clicked Approve) -> refused!
			req2, st2, code2 := startApprove("default")
			oidcSrv.mu.Lock()
			oidcSrv.nextSub = "user-mallory"
			oidcSrv.mu.Unlock()
			resp, _ = doGet("/callback?state=" + url.QueryEscape(st2) + "&code=" + url.QueryEscape(code2))
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("wrong approver expected 403, got %d", resp.StatusCode)
			}
			if _, err := svc.Authorize(context.Background(), req2.SessionKey, pairRead); err == nil {
				t.Fatalf("wrong approver must not create a grant")
			}

			// 6. Stale auth_time -> refused in BOTH modes!
			oidcSrv.mu.Lock()
			oidcSrv.nextSub = "user-bob"
			stale := oidcSrv.now.Add(-90 * time.Second)
			oidcSrv.nextAuthTime = &stale
			oidcSrv.mu.Unlock()
			req3, st3, code3 := startApprove("default")
			resp, _ = doGet("/callback?state=" + url.QueryEscape(st3) + "&code=" + url.QueryEscape(code3))
			if resp.StatusCode == http.StatusOK {
				t.Fatalf("stale auth_time must be refused, got 200")
			}
			if _, err := svc.Authorize(context.Background(), req3.SessionKey, pairRead); err == nil {
				t.Fatalf("stale auth_time must not create a grant")
			}

			// 7. Wrong amr -> refused in BOTH modes!
			oidcSrv.mu.Lock()
			oidcSrv.nextAuthTime = nil
			oidcSrv.nextAMR = []string{"pwd"}
			oidcSrv.mu.Unlock()
			req4, st4, code4 := startApprove("default")
			resp, _ = doGet("/callback?state=" + url.QueryEscape(st4) + "&code=" + url.QueryEscape(code4))
			if resp.StatusCode == http.StatusOK {
				t.Fatalf("non-matching amr must be refused, got 200")
			}
			if _, err := svc.Authorize(context.Background(), req4.SessionKey, pairRead); err == nil {
				t.Fatalf("non-matching amr must not create a grant")
			}
		})
	}
}
