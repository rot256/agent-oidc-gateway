//go:build e2e

package e2e_test

import (
	"crypto/tls"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agenthttp"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	testForwardSecret = "forward-fixture-secret"
	testProjectSecret = "project-fixture-secret"
	bearerRoute       = "/gw/v1/bearers"
)

type bearerFixture struct {
	gateway  lifecycle
	owner    *http.Client
	plain    *http.Client
	service  *credservice.Manager
	log      *syncBuffer
	upstream *httptest.Server
	cf       *cffake.Fake
	calls    atomic.Int32
	stream   chan struct{}
}

func newBearerFixture(t *testing.T, ttl time.Duration) *bearerFixture {
	t.Helper()
	f := &bearerFixture{log: &syncBuffer{}, stream: make(chan struct{})}
	f.upstream = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		switch r.URL.Path {
		case "/echo", "/stream":
			if r.Header.Get("Authorization") != "Bearer "+testForwardSecret {
				t.Error("forwarding upstream received unexpected authorization")
				http.Error(w, "unexpected auth", http.StatusUnauthorized)
				return
			}
			if r.URL.Path == "/stream" {
				defer close(f.stream)
				_, _ = io.WriteString(w, strings.Repeat("x", 256))
				_ = http.NewResponseController(w).Flush()
				<-r.Context().Done()
				return
			}
			w.Header().Set("X-Echo", testForwardSecret)
			_, _ = io.WriteString(w, testForwardSecret)
		case "/cloud/v1/servers", "/storage/v1/storage_boxes":
			if r.Header.Get("Authorization") != "Bearer "+testProjectSecret {
				t.Error("Hetzner upstream received unexpected authorization")
				http.Error(w, "unexpected auth", http.StatusUnauthorized)
				return
			}
			if strings.Contains(r.URL.Path, "/cloud/") {
				_, _ = io.WriteString(w, `{"servers":[{"id":10,"name":"fixture"}]}`)
			} else {
				_, _ = io.WriteString(w, `{"storage_boxes":[{"id":20,"name":"fixture"}]}`)
			}
		default:
			t.Errorf("unexpected provider request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(f.upstream.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.upstream.Certificate().Raw}))
	f.cf = cffake.New(t, true)
	derivedTTL := config.Duration(ttl)
	cfg := enrolled.Config(t, &config.Config{
		Instance:  "bearer-test",
		Lifetimes: config.LifetimesConfig{Access: config.Duration(time.Hour), DerivedTTL: &derivedTTL},
		CredentialGroups: map[string][]string{
			"forwarding": {"token:use fixture"},
			"cloudflare": {"cloudflare:dns *", "cloudflare:workers account"},
			"hetzner":    {"hcloud:read *", "hetzner:storage:read *"},
		},
		Access: map[string]*config.AccessEntry{
			"forwarding": {None: true}, "cloudflare": {None: true}, "hetzner": {None: true},
			config.BuiltinPermRevoke: {Principals: []string{"user:approver"}},
		},
		Secrets: map[string]secretpolicy.SecretConfig{"fixture": {
			Value: testForwardSecret, UpstreamCA: ca, Destinations: []string{f.upstream.URL},
			Inject: secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		}},
		Cloudflare: &cloudflare.Config{
			AccountID: cffake.AccountID, APIToken: cffake.AdminToken, EgressIPs: []string{"127.0.0.1/32"},
			Scopes: map[string]cloudflare.Scope{
				"dns":     {PermissionGroups: []string{cffake.DNSWriteID}},
				"workers": {PermissionGroups: []string{cffake.WorkersID}},
			},
		},
		Hetzner: hetznerpolicy.HetznerConfig{Projects: map[string]hetznerpolicy.HetznerProjectConfig{
			"fixture": {Token: testProjectSecret}, "other": {Token: "other-project-secret"},
		}},
	}, time.Now())
	log := auditlog.New(f.log, 1000)
	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithCloudflareOptions(
		cloudflare.WithBaseURL(f.cf.BaseURL()), cloudflare.WithUpstreamCA(f.cf.CAPEM),
	))
	if err != nil {
		t.Fatal(err)
	}
	f.service = svc
	h := agenthttp.New(svc, log, hcloudproxy.WithCloudBaseURL(f.upstream.URL+"/cloud/v1"),
		hcloudproxy.WithHetznerBaseURL(f.upstream.URL+"/storage/v1"), hcloudproxy.WithUpstreamCA(ca))
	t.Cleanup(func() {
		_ = svc.Close()
		h.CloseIdleConnections()
	})
	pki := newE2EPKI(t, t.TempDir())
	cert, err := tls.LoadX509KeyPair(pki.leafCertFn, pki.leafKeyFn)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := tlsutil.ListenAgent("127.0.0.1:0", cert, svc.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	server := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
	t.Cleanup(func() { _ = server.Close() })
	go func() { _ = server.Serve(ln) }()
	f.gateway = lifecycle{pki: pki, agentOrigin: "https://" + ln.Addr().String()}
	f.plain = f.gateway.agent(t, nil)
	_, leaf := f.gateway.enroll(t, f.plain, enrolled.Token)
	f.owner = f.gateway.agent(t, leaf)
	return f
}

type issuedBearer struct {
	ID        string    `json:"id"`
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (f *bearerFixture) grant(t *testing.T, perm, target string) string {
	t.Helper()
	var result struct {
		Pairs []credservice.RequestPairResult `json:"pairs"`
	}
	f.gateway.expect(t, f.owner, "/gw/v1/requests", "", map[string]any{
		"pairs": []map[string]string{{"permission": perm, "target": target}},
	}, http.StatusOK, &result)
	if len(result.Pairs) != 1 || result.Pairs[0].GrantID == "" {
		t.Fatal("request did not return a live grant")
	}
	return result.Pairs[0].GrantID
}

func (f *bearerFixture) issue(t *testing.T, audience, grant string) issuedBearer {
	t.Helper()
	var result issuedBearer
	f.gateway.expect(t, f.owner, bearerRoute, "", map[string]string{"audience": audience, "grant_id": grant}, http.StatusOK, &result)
	if result.ID == "" || result.ExpiresAt.IsZero() {
		t.Fatal("bearer result is missing its ID or expiry")
	}
	if len(result.Token) != 47 && len(result.Token) != 64 {
		t.Fatalf("unexpected bearer size %d", len(result.Token))
	}
	return result
}

func (f *bearerFixture) request(t *testing.T, client *http.Client, method, path, token string, want int) (*http.Response, string) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, f.gateway.agentOrigin+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != want || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("%s %s returned status %d, cache policy %q, read error %v; want %d", method, strings.SplitN(path, "?", 2)[0], resp.StatusCode, resp.Header.Get("Cache-Control"), err, want)
	}
	assertResponseDoesNotLeak(t, resp, body, []string{token, testForwardSecret, testProjectSecret, cffake.AdminToken})
	return resp, string(body)
}

func forwardRoute(origin string) string {
	return "/fwd/https/" + strings.TrimPrefix(origin, "https://")
}

func TestIntegrationBearers(t *testing.T) {
	t.Run("forwarding lifecycle and quota", func(t *testing.T) {
		f := newBearerFixture(t, time.Hour)
		audience := "token/fixture@" + f.upstream.URL
		route := forwardRoute(f.upstream.URL)
		f.gateway.expect(t, f.plain, bearerRoute, "", map[string]string{"audience": audience}, http.StatusUnauthorized, nil)
		f.gateway.expect(t, f.owner, bearerRoute, "", map[string]string{"audience": audience}, http.StatusForbidden, nil)
		grant := f.grant(t, "token:use", "fixture@"+f.upstream.URL)
		b := f.issue(t, audience, grant)
		if len(b.Token) != 47 || !strings.HasPrefix(b.Token, "gwd_") {
			t.Fatal("wrong forwarding bearer format")
		}
		_, body := f.request(t, f.plain, http.MethodGet, route+"/echo", b.Token, http.StatusOK)
		if body != "[REDACTED]" {
			t.Fatal("forwarding response did not redact the upstream credential")
		}
		f.request(t, f.plain, http.MethodGet, "/fwd/https/example.com/echo", b.Token, http.StatusForbidden)
		f.request(t, f.plain, http.MethodGet, route+"/echo?leak="+b.Token, b.Token, http.StatusForbidden)

		otherIP := f.gateway.agent(t, nil)
		otherIP.Transport.(*http.Transport).DialContext = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: net.IPv4(127, 0, 0, 2)}}).DialContext
		f.request(t, otherIP, http.MethodGet, route+"/echo", b.Token, http.StatusUnauthorized)
		_, otherLeaf := f.gateway.enroll(t, f.plain, enrolled.Token)
		otherIdentity := f.gateway.agent(t, otherLeaf)
		f.request(t, otherIdentity, http.MethodDelete, bearerRoute+"/"+b.ID, "", http.StatusNotFound)
		f.request(t, f.owner, http.MethodDelete, bearerRoute+"/"+b.Token, "", http.StatusNotFound)

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.gateway.agentOrigin+route+"/stream", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+b.Token)
		streamClient := f.gateway.agent(t, nil)
		streamClient.Timeout = 15 * time.Second
		stream, err := streamClient.Do(req)
		if err != nil || stream.StatusCode != http.StatusOK {
			t.Fatalf("start forwarding stream: %v", err)
		}
		defer stream.Body.Close()
		var first [1]byte
		if _, err := io.ReadFull(stream.Body, first[:]); err != nil {
			t.Fatal(err)
		}
		var last issuedBearer
		for i := 1; i < 64; i++ {
			last = f.issue(t, audience, grant)
		}
		res := f.gateway.expect(t, f.owner, bearerRoute, "", map[string]string{"audience": audience}, http.StatusTooManyRequests, nil)
		if res.Header.Get("Retry-After") == "" {
			t.Fatal("capacity response did not supply Retry-After")
		}
		f.request(t, f.plain, http.MethodGet, route+"/echo", b.Token, http.StatusOK)
		f.request(t, f.owner, http.MethodDelete, bearerRoute+"/"+last.ID, "", http.StatusNoContent)
		f.request(t, f.plain, http.MethodGet, route+"/echo", last.Token, http.StatusUnauthorized)
		last = f.issue(t, audience, grant)

		f.gateway.expect(t, f.owner, "/gw/v1/release", "", map[string]any{"grant_ids": []string{grant}}, http.StatusOK, nil)
		if _, err := io.Copy(io.Discard, stream.Body); err == nil {
			t.Fatal("release ended the stream without a transport interruption")
		}
		select {
		case <-f.stream:
		case <-time.After(3 * time.Second):
			t.Fatal("release did not cancel the forwarded upstream request")
		}
		f.request(t, f.plain, http.MethodGet, route+"/echo", last.Token, http.StatusUnauthorized)
		f.grant(t, "token:use", "fixture@"+f.upstream.URL)
		f.request(t, f.plain, http.MethodGet, route+"/echo", b.Token, http.StatusUnauthorized)
		logs := f.log.String()
		if strings.Contains(logs, b.Token) || strings.Contains(logs, last.Token) || strings.Contains(logs, testForwardSecret) {
			t.Fatal("bearer or provider secret in audit")
		}
		for _, event := range []string{"bearer_issued", "bearer_deleted", "bearer_used", b.ID} {
			if !strings.Contains(logs, event) {
				t.Errorf("missing audit evidence for %q", event)
			}
		}
	})

	t.Run("Hetzner cloud and storage scopes", func(t *testing.T) {
		f := newBearerFixture(t, time.Hour)
		cloud := f.grant(t, "hcloud:read", "fixture")
		b := f.issue(t, "hetzner/fixture", "")
		if len(b.Token) != 64 || !strings.HasPrefix(b.Token, "gwh_") {
			t.Fatal("wrong Hetzner bearer format")
		}
		storage := f.grant(t, "hetzner:storage:read", "fixture")
		f.gateway.expect(t, f.owner, bearerRoute, "", map[string]string{"audience": "hetzner/fixture"}, http.StatusConflict, nil)
		s := f.issue(t, "hetzner/fixture", storage)
		cloudPath, storagePath := "/hcloud/fixture/v1/servers", "/hetzner/fixture/v1/storage_boxes"
		f.request(t, f.plain, http.MethodGet, cloudPath, b.Token, http.StatusOK)
		f.request(t, f.plain, http.MethodGet, storagePath, s.Token, http.StatusOK)
		before := f.calls.Load()
		f.request(t, f.plain, http.MethodGet, storagePath, b.Token, http.StatusForbidden)
		f.request(t, f.plain, http.MethodGet, cloudPath, s.Token, http.StatusForbidden)
		f.request(t, f.plain, http.MethodGet, "/hcloud/other/v1/servers", b.Token, http.StatusForbidden)
		f.request(t, f.plain, http.MethodGet, forwardRoute(f.upstream.URL)+"/echo", b.Token, http.StatusUnauthorized)
		if f.calls.Load() != before {
			t.Fatal("cross-audience use reached a provider")
		}
		view, err := f.service.StatusSnapshot(t.Context())
		if err != nil || len(view.Sessions) != 1 {
			t.Fatalf("expected one active Hetzner identity: %v", err)
		}
		if err := f.service.RevokeGrant(t.Context(), view.Sessions[0].ID, cloud, "approver", nil); err != nil {
			t.Fatal(err)
		}
		f.request(t, f.plain, http.MethodGet, cloudPath, b.Token, http.StatusUnauthorized)
		f.request(t, f.plain, http.MethodGet, storagePath, s.Token, http.StatusOK)
		if _, err := f.service.RevokeAll(t.Context(), "approver", nil); err != nil {
			t.Fatal(err)
		}
		f.request(t, f.plain, http.MethodGet, storagePath, s.Token, http.StatusUnauthorized)
	})

	t.Run("Cloudflare canonical resources", func(t *testing.T) {
		f := newBearerFixture(t, time.Hour)
		f.grant(t, "cloudflare:dns", "example.com")
		b := f.issue(t, "cloudflare/dns@EXAMPLE.COM.", "")
		f.grant(t, "cloudflare:workers", "account")
		account := f.issue(t, "cloudflare/workers@account", "")
		if len(f.cf.Snapshot()) != 0 {
			t.Fatal("gateway issuance acquired a Cloudflare credential")
		}
		base := forwardRoute(f.cf.Server.URL) + "/client/v4"
		zone := base + "/zones/" + f.cf.ZoneID("example.com") + "/dns_records"
		workers := base + "/accounts/" + cffake.AccountID + "/workers/scripts"
		f.request(t, f.plain, http.MethodGet, zone+"?copied="+b.Token, b.Token, http.StatusForbidden)
		if len(f.cf.Snapshot()) != 0 {
			t.Fatal("misplaced forward bearer acquired a provider credential")
		}
		_, body := f.request(t, f.plain, http.MethodGet, zone+"?echo=gzip", b.Token, http.StatusOK)
		if !strings.Contains(body, "[REDACTED]") || f.cf.GzipEchoes() != 1 {
			t.Fatal("Cloudflare response did not redact its gzip-encoded provider credential")
		}
		f.request(t, f.plain, http.MethodGet, workers, account.Token, http.StatusOK)
		f.request(t, f.plain, http.MethodGet, workers, b.Token, http.StatusForbidden)
		f.request(t, f.plain, http.MethodGet, base+"/zones/"+f.cf.ZoneID("example.org")+"/dns_records", b.Token, http.StatusForbidden)
		f.request(t, f.plain, http.MethodGet, forwardRoute(f.upstream.URL)+"/echo", b.Token, http.StatusForbidden)
		before := len(f.cf.SeenProtectedAuth())
		f.cf.SetZone("example.com", f.cf.ZoneID("example.org"))
		f.request(t, f.plain, http.MethodGet, zone, b.Token, http.StatusForbidden)
		if len(f.cf.SeenProtectedAuth()) != before {
			t.Fatal("Cloudflare request reached the provider after the approved zone binding changed")
		}
		for _, token := range f.cf.Snapshot() {
			if strings.Contains(body, token.Value) || strings.Contains(f.log.String(), token.Value) {
				t.Fatal("a Cloudflare credential reached the caller or audit log")
			}
		}
	})

	t.Run("fixed TTL", func(t *testing.T) {
		f := newBearerFixture(t, 600*time.Millisecond)
		f.grant(t, "hcloud:read", "fixture")
		b := f.issue(t, "hetzner/fixture", "")
		time.Sleep(time.Until(b.ExpiresAt) + 10*time.Millisecond)
		f.request(t, f.plain, http.MethodGet, "/hcloud/fixture/v1/servers", b.Token, http.StatusUnauthorized)
		fresh := f.issue(t, "hetzner/fixture", "")
		f.request(t, f.plain, http.MethodGet, "/hcloud/fixture/v1/servers", fresh.Token, http.StatusOK)
	})
}
