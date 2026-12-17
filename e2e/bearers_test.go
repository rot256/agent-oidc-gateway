//go:build e2e

package e2e_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/quictest"

	"github.com/rot256/agent-oidc-gateway/internal/agenthttp"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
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
	server   *tlsutil.AgentQUIC
	gateway  lifecycle
	owner    *http.Client
	plain    *http.Client
	service  *credservice.Manager
	log      *syncBuffer
	upstream *httptest.Server
	cf       *cffake.Fake
	calls    atomic.Int32
	stream   chan struct{}
	// held receives a servers list request with held=1, which waits for
	// release to be closed; heldCalls counts them.
	held      chan struct{}
	release   chan struct{}
	heldCalls atomic.Int32
}

func newBearerFixture(t *testing.T, ttl time.Duration, prepare ...func(http.Handler) http.Handler) *bearerFixture {
	t.Helper()
	return newConfiguredBearerFixture(t, ttl, nil, prepare...)
}

func newConfiguredBearerFixture(t *testing.T, ttl time.Duration, configure func(*config.Config), prepare ...func(http.Handler) http.Handler) *bearerFixture {
	t.Helper()
	return newBearerFixtureWithOptions(t, ttl, configure, nil, prepare...)
}

func newBearerFixtureWithOptions(t *testing.T, ttl time.Duration, configure func(*config.Config), opts []credservice.ManagerOption, prepare ...func(http.Handler) http.Handler) *bearerFixture {
	t.Helper()
	f := &bearerFixture{log: &syncBuffer{}, stream: make(chan struct{}), held: make(chan struct{}, 1), release: make(chan struct{})}
	var gzPayload bytes.Buffer
	zw := gzip.NewWriter(&gzPayload)
	_, _ = io.WriteString(zw, `{"compressed":"gzip"}`)
	_ = zw.Close()
	brPayload, err := base64.StdEncoding.DecodeString("G24AwIzTFfOihHUPFFtTvn7JPZBTQJg6LH06OT8ofTvejm1JQBhHeYydL4m48mNn8KPSoF8N+RfH3tZxX76gap/j3EoBUB1zP0CTaz/Sup1qZbK6sb4GpK+W7bieH4SRYQ==")
	if err != nil {
		t.Fatal(err)
	}
	f.upstream = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.calls.Add(1)
		switch r.URL.Path {
		case "/echo", "/stream", "/upload", "/delayed", "/gzip", "/br", "/range":
			if r.Header.Get("Authorization") != "Bearer "+testForwardSecret {
				t.Error("forwarding upstream received unexpected authorization")
				http.Error(w, "unexpected auth", http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/upload":
				_, _ = io.Copy(w, r.Body)
				return
			case "/delayed":
				time.Sleep(400 * time.Millisecond)
				_, _ = io.WriteString(w, "delayed response")
				return
			case "/gzip":
				w.Header().Set("X-Got-Accept-Encoding", r.Header.Get("Accept-Encoding"))
				w.Header().Set("Content-Encoding", "gzip")
				w.Header().Set("Content-Length", strconv.Itoa(gzPayload.Len()))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(gzPayload.Bytes())
				return
			case "/br":
				w.Header().Set("X-Got-Accept-Encoding", r.Header.Get("Accept-Encoding"))
				w.Header().Set("Content-Encoding", "br")
				w.Header().Set("Content-Length", strconv.Itoa(len(brPayload)))
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(brPayload)
				return
			case "/range":
				w.Header().Set("X-Got-Range", r.Header.Get("Range"))
				w.Header().Set("X-Got-If-Range", r.Header.Get("If-Range"))
				w.Header().Set("Content-Range", "bytes 2-7/16")
				w.Header().Set("Content-Length", "6")
				w.WriteHeader(http.StatusPartialContent)
				_, _ = io.WriteString(w, "234567")
				return
			}
			if r.URL.Path == "/stream" {
				defer close(f.stream)
				_, _ = io.WriteString(w, strings.Repeat("x", 256))
				_ = http.NewResponseController(w).Flush()
				<-r.Context().Done()
				return
			}
			w.Header().Set("X-Upstream", "ok")
			_, _ = io.WriteString(w, "upstream-ok")
		case "/cloud/v1/servers", "/storage/v1/storage_boxes", "/cloud/v1/zones", "/cloud/v1/certificates", "/cloud/v1/networks":
			if r.Header.Get("Authorization") != "Bearer "+testProjectSecret {
				t.Error("Hetzner upstream received unexpected authorization")
				http.Error(w, "unexpected auth", http.StatusUnauthorized)
				return
			}
			switch r.URL.Path {
			case "/cloud/v1/servers":
				if r.URL.Query().Get("delayed") == "1" {
					time.Sleep(400 * time.Millisecond)
				}
				if r.URL.Query().Get("held") == "1" {
					f.heldCalls.Add(1)
					f.held <- struct{}{}
					select {
					case <-f.release:
					case <-r.Context().Done():
						return
					}
				}
				_, _ = io.WriteString(w, `{"servers":[{"id":10,"name":"fixture"}]}`)
			case "/storage/v1/storage_boxes":
				_, _ = io.WriteString(w, `{"storage_boxes":[{"id":20,"name":"fixture"}]}`)
			case "/cloud/v1/zones":
				_, _ = io.WriteString(w, `{"zones":[{"id":"123","name":"example.com"}],"meta":{"pagination":{"page":1,"next_page":null,"last_page":1}}}`)
			case "/cloud/v1/certificates", "/cloud/v1/networks":
				var created struct {
					Name string `json:"name"`
				}
				if r.Method == http.MethodPost && json.NewDecoder(r.Body).Decode(&created) == nil && created.Name == largeResponseName {
					w.Header().Set("Content-Length", strconv.Itoa(largeResponseSize))
					w.WriteHeader(http.StatusCreated)
					// Send the body in one write, as one TLS record, after the
					// headers. (WriteString would copy it through net/http's
					// buffers in pieces.)
					_ = http.NewResponseController(w).Flush()
					_, _ = w.Write(bytes.Repeat([]byte("x"), largeResponseSize))
					return
				}
				w.WriteHeader(http.StatusCreated)
				_, _ = io.WriteString(w, `{}`)
			}
		default:
			t.Errorf("unexpected provider request %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	// Full-size TLS records let the proxy read a large response in one piece.
	f.upstream.TLS = &tls.Config{DynamicRecordSizingDisabled: true}
	f.upstream.StartTLS()
	t.Cleanup(f.upstream.Close)
	ca := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.upstream.Certificate().Raw}))
	f.cf = cffake.New(t, true)
	derivedTTL := config.Duration(ttl)
	cfg := enrolled.Config(t, &config.Config{
		Instance:  "bearer-test",
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}, DerivedTTL: &derivedTTL},
		CredentialGroups: map[string][]string{
			"forwarding": {"token:use fixture"},
			"cloudflare": {"cloudflare:dns *", "cloudflare:workers account"},
			"hetzner":    {"hcloud:read *", "hetzner:storage:read *", "hcloud:write *", "hcloud:dangerous *", "hcloud:dns fixture/example.com"},
		},
		// Approved grants, not standing access: these tests cover grants
		// from request to revocation.
		Access: map[string]*config.AccessEntry{
			"forwarding":             {Principals: []string{"user:approver"}},
			"cloudflare":             {Principals: []string{"user:approver"}},
			"hetzner":                {Principals: []string{"user:approver"}},
			config.BuiltinPermRevoke: {Principals: []string{"user:approver"}},
		},
		Secrets: map[string]secretpolicy.SecretConfig{"fixture": {
			Value: secret.New(testForwardSecret), UpstreamCA: ca, Destinations: []string{f.upstream.URL},
			Inject: secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		}},
		Cloudflare: &cloudflare.Config{
			AccountID: cffake.AccountID, APIToken: secret.New(cffake.AdminToken), EgressIPs: []string{"127.0.0.1/32"},
			Scopes: map[string]cloudflare.Scope{
				"dns":     {PermissionGroups: []string{cffake.DNSWriteID}},
				"workers": {PermissionGroups: []string{cffake.WorkersID}},
			},
		},
		Hetzner: hetznerpolicy.HetznerConfig{Projects: map[string]hetznerpolicy.HetznerProjectConfig{
			"fixture": {Token: secret.New(testProjectSecret)}, "other": {Token: secret.New("other-project-secret")},
		}},
	}, time.Now())
	if configure != nil {
		configure(cfg)
	}
	log := auditlog.New(f.log, 1000)
	opts = append(opts, credservice.WithCloudflareOptions(
		cloudflare.WithBaseURL(f.cf.BaseURL()), cloudflare.WithUpstreamCA(f.cf.CAPEM),
	))
	svc, err := credservice.NewUnlocked(cfg, log, opts...)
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
	ln := quictest.Listen(t)
	tlsCfg, err := tlsutil.AgentServerConfig(cert, svc.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	var handler http.Handler = h
	for _, apply := range prepare {
		handler = apply(handler)
	}
	f.server = quictest.Serve(t, ln, tlsCfg, handler, nil)
	f.gateway = lifecycle{pki: pki, agentOrigin: "https://" + ln.LocalAddr().String()}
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
	return f.grantWithOptions(t, map[string]string{"permission": perm, "target": target})
}

func (f *bearerFixture) grantWithOptions(t *testing.T, pair map[string]string) string {
	t.Helper()
	var result struct {
		RequestID string                          `json:"request_id"`
		Pairs     []credservice.RequestPairResult `json:"pairs"`
	}
	f.gateway.expect(t, f.owner, "/gw/v1/requests", "", map[string]any{
		"pairs": []map[string]string{pair},
	}, http.StatusOK, &result)
	if len(result.Pairs) == 1 && result.Pairs[0].GrantID != "" {
		return result.Pairs[0].GrantID
	}
	if len(result.Pairs) != 1 || result.RequestID == "" {
		t.Fatal("request was neither granted nor pending")
	}
	grants := f.approve(t, result.RequestID)
	if len(grants) != 1 {
		t.Fatalf("approve %s: %d grants, want one", result.RequestID, len(grants))
	}
	return grants[0]
}

// approve approves the pending request as the fixture's approver and
// returns its grants.
func (f *bearerFixture) approve(t *testing.T, requestID string) []string {
	t.Helper()
	view, err := f.service.ApprovePageView(t.Context(), requestID)
	if err != nil {
		t.Fatal(err)
	}
	ctx := credservice.WithApprovalTerms(credservice.WithRequestNonce(t.Context(), view.RequestNonce), view.Terms)
	approved, err := f.service.ApproveRequest(ctx, requestID, "approver", nil)
	if err != nil || (len(approved.GrantIDs) == 0 && approved.IntentID == "") {
		t.Fatalf("approve %s: %+v, %v", requestID, approved, err)
	}
	return approved.GrantIDs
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
	return f.requestBody(t, client, method, path, token, nil, want)
}

func openBearerRequest(client *http.Client, r *http.Request) (*http.Response, error) {
	resp, err := client.Do(r)
	if err != nil {
		return nil, err
	}
	return resp, nil
}

func (f *bearerFixture) requestBody(t *testing.T, client *http.Client, method, path, token string, input io.Reader, want int) (*http.Response, string) {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, f.gateway.agentOrigin+path, input)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		r.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := openBearerRequest(client, r)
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

func (f *bearerFixture) sessionID(t *testing.T) string {
	t.Helper()
	snapshot, err := f.service.StatusSnapshot(t.Context())
	if err != nil || len(snapshot.Sessions) != 1 {
		t.Fatalf("expected one active identity: %v", err)
	}
	return snapshot.Sessions[0].ID
}

func (f *bearerFixture) revoke(t *testing.T, grant string) {
	t.Helper()
	if err := f.service.RevokeGrant(t.Context(), f.sessionID(t), grant, "approver", nil); err != nil {
		t.Fatal(err)
	}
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
		var missing struct {
			Error struct {
				Code string
				Need []struct{ Permission, Target string }
			}
		}
		f.gateway.expect(t, f.owner, bearerRoute, "", map[string]string{"audience": audience}, http.StatusForbidden, &missing)
		need := missing.Error.Need
		if missing.Error.Code != "grant_missing" || len(need) != 1 || need[0].Permission != "token:use" || need[0].Target != "fixture@"+f.upstream.URL {
			t.Fatal("grant_missing did not identify the exact forwarding permission and target")
		}
		grant := f.grant(t, "token:use", "fixture@"+f.upstream.URL)
		b := f.issue(t, audience, grant)
		if len(b.Token) != 47 || !strings.HasPrefix(b.Token, "gwd_") {
			t.Fatal("wrong forwarding bearer format")
		}
		_, body := f.request(t, f.owner, http.MethodGet, route+"/echo", b.Token, http.StatusOK)
		if body != "upstream-ok" {
			t.Fatalf("forwarding response = %q, want upstream-ok", body)
		}
		f.request(t, f.owner, http.MethodGet, "/fwd/https/example.com/echo", b.Token, http.StatusForbidden)
		if logs := f.log.String(); strings.Contains(logs, b.Token) || strings.Contains(logs, testForwardSecret) {
			t.Fatal("bearer or provider secret in audit")
		}

		f.request(t, f.plain, http.MethodGet, route+"/echo", b.Token, http.StatusUnauthorized)
		_, otherLeaf := f.gateway.enroll(t, f.plain, enrolled.Token)
		otherIdentity := f.gateway.agent(t, otherLeaf)
		f.request(t, otherIdentity, http.MethodGet, route+"/echo", b.Token, http.StatusUnauthorized)
		statusPath := bearerRoute + "/" + b.ID + "?" + url.Values{"audience": {audience}}.Encode()
		_, status := f.request(t, f.owner, http.MethodGet, statusPath, "", http.StatusOK)
		if strings.Contains(status, b.Token) || strings.Contains(status, `"token"`) {
			t.Fatal("ordinary bearer status included the value")
		}
		valuePath := statusPath + "&include=value"
		f.request(t, f.plain, http.MethodGet, valuePath, "", http.StatusUnauthorized)
		f.request(t, otherIdentity, http.MethodGet, valuePath, "", http.StatusNotFound)
		// Keep the same enrollment while changing only the UDP source IP.
		socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 2)})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = socket.Close() })
		tr := &quic.Transport{Conn: socket}
		t.Cleanup(func() { _ = tr.Close() })
		otherOwnerPeer := &http.Client{Timeout: 5 * time.Second, Transport: &http3.Transport{
			TLSClientConfig: f.owner.Transport.(*http3.Transport).TLSClientConfig.Clone(),
			Dial: func(ctx context.Context, addr string, cfg *tls.Config, qcfg *quic.Config) (*quic.Conn, error) {
				remote, err := net.ResolveUDPAddr("udp4", addr)
				if err != nil {
					return nil, err
				}
				return tr.Dial(ctx, remote, cfg, qcfg)
			},
		}}
		t.Cleanup(otherOwnerPeer.CloseIdleConnections)
		f.request(t, otherOwnerPeer, http.MethodGet, route+"/echo", b.Token, http.StatusUnauthorized)
		f.request(t, otherOwnerPeer, http.MethodGet, valuePath, "", http.StatusNotFound)
		f.request(t, f.owner, http.MethodGet, bearerRoute+"/"+b.ID+"?audience=hetzner%2Ffixture&include=value", "", http.StatusNotFound)

		valueReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.gateway.agentOrigin+valuePath, nil)
		if err != nil {
			t.Fatal(err)
		}
		valueResponse, err := f.owner.Do(valueReq)
		if err != nil {
			t.Fatal("could not retrieve the bearer value from the issuing peer")
		}
		var recovered issuedBearer
		decodeErr := json.NewDecoder(valueResponse.Body).Decode(&recovered)
		_ = valueResponse.Body.Close()
		if valueResponse.StatusCode != http.StatusOK || valueResponse.Header.Get("Cache-Control") != "no-store" ||
			decodeErr != nil || recovered.Token != b.Token || !recovered.ExpiresAt.Equal(b.ExpiresAt) {
			t.Fatal("owner retrieval did not return the original bearer and expiry")
		}

		f.request(t, otherIdentity, http.MethodDelete, bearerRoute+"/"+b.ID, "", http.StatusNotFound)
		f.request(t, f.owner, http.MethodDelete, bearerRoute+"/"+b.Token, "", http.StatusNotFound)

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.gateway.agentOrigin+route+"/stream", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+b.Token)
		streamClient := &http.Client{Transport: f.owner.Transport, Timeout: 15 * time.Second}
		stream, err := openBearerRequest(streamClient, req)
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
		f.request(t, f.owner, http.MethodGet, route+"/echo", b.Token, http.StatusOK)
		f.request(t, f.owner, http.MethodDelete, bearerRoute+"/"+last.ID, "", http.StatusNoContent)
		f.request(t, f.owner, http.MethodGet, route+"/echo", last.Token, http.StatusUnauthorized)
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
		f.request(t, f.owner, http.MethodGet, route+"/echo", last.Token, http.StatusUnauthorized)
		f.grant(t, "token:use", "fixture@"+f.upstream.URL)
		f.request(t, f.owner, http.MethodGet, route+"/echo", b.Token, http.StatusUnauthorized)
		logs := f.log.String()
		if strings.Contains(logs, b.Token) || strings.Contains(logs, last.Token) || strings.Contains(logs, testForwardSecret) {
			t.Fatal("bearer or provider secret in audit")
		}
		for _, event := range []string{"bearer_issued", "bearer_deleted", "bearer_used", "bearer_peer_mismatch", b.ID} {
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
		s := f.issue(t, "hetzner/fixture", storage)
		both := f.issue(t, "hetzner/fixture", "")
		cloudPath, storagePath := "/hcloud/fixture/v1/servers", "/hetzner/fixture/v1/storage_boxes"
		f.request(t, f.owner, http.MethodGet, cloudPath, both.Token, http.StatusOK)
		f.request(t, f.owner, http.MethodGet, storagePath, both.Token, http.StatusOK)
		// New grants are available while a project bearer has live backing.
		f.request(t, f.owner, http.MethodGet, storagePath, b.Token, http.StatusOK)
		before := f.calls.Load()
		f.request(t, f.owner, http.MethodGet, cloudPath, s.Token, http.StatusForbidden)
		f.request(t, f.owner, http.MethodGet, "/hcloud/other/v1/servers", b.Token, http.StatusForbidden)
		f.request(t, f.owner, http.MethodGet, forwardRoute(f.upstream.URL)+"/echo", b.Token, http.StatusUnauthorized)
		if f.calls.Load() != before {
			t.Fatal("cross-audience use reached a provider")
		}
		f.revoke(t, cloud)
		f.request(t, f.owner, http.MethodGet, cloudPath, b.Token, http.StatusForbidden)
		f.request(t, f.owner, http.MethodGet, storagePath, b.Token, http.StatusOK)
		f.revoke(t, storage)
		f.request(t, f.owner, http.MethodGet, storagePath, s.Token, http.StatusUnauthorized)
		f.request(t, f.owner, http.MethodGet, storagePath, b.Token, http.StatusUnauthorized)
		f.grant(t, "hetzner:storage:read", "fixture")
		f.request(t, f.owner, http.MethodGet, storagePath, b.Token, http.StatusUnauthorized)
		fresh := f.issue(t, "hetzner/fixture", "")
		if err := f.service.RevokeSession(t.Context(), f.sessionID(t), "approver", nil); err != nil {
			t.Fatal(err)
		}
		f.request(t, f.owner, http.MethodGet, storagePath, fresh.Token, http.StatusUnauthorized)
	})

	t.Run("Hetzner combined policy and live grants", func(t *testing.T) {
		f := newBearerFixture(t, time.Hour)
		write := f.grant(t, "hcloud:write", "fixture")
		dns := f.grant(t, "hcloud:dns", "fixture/example.com")
		danger := f.grant(t, "hcloud:dangerous", "fixture")
		b := f.issue(t, "hetzner/fixture", "")
		pinned := f.issue(t, "hetzner/fixture", write)
		for _, test := range []struct {
			path, body, secondGrant string
		}{
			{"/certificates", `{"name":"managed","type":"managed","domain_names":["example.com"]}`, dns},
			{"/networks", `{"name":"fixture","ip_range":"10.0.0.0/8","subnets":[{"type":"vswitch","ip_range":"10.1.0.0/24","network_zone":"eu-central","vswitch_id":4711}],"expose_routes_to_vswitch":true}`, danger},
		} {
			path := "/hcloud/fixture/v1" + test.path
			call := func(token string, status int) {
				f.requestBody(t, f.owner, http.MethodPost, path, token, strings.NewReader(test.body), status)
			}
			call(pinned.Token, http.StatusForbidden)
			call(b.Token, http.StatusCreated)
			f.revoke(t, test.secondGrant)
			call(b.Token, http.StatusForbidden)
		}
		f.gateway.expect(t, f.owner, "/gw/v1/release", "", map[string]any{"grant_ids": []string{write}}, http.StatusOK, nil)
		f.request(t, f.owner, http.MethodGet, "/hcloud/fixture/v1/servers", b.Token, http.StatusUnauthorized)
	})

	t.Run("Cloudflare canonical resources", func(t *testing.T) {
		f := newBearerFixture(t, time.Hour)
		f.grant(t, "cloudflare:dns", "example.com")
		b := f.issue(t, "cloudflare/dns@EXAMPLE.COM.", "")
		f.grant(t, "cloudflare:workers", "account")
		account := f.issue(t, "cloudflare/workers@account", "")
		if len(f.cf.Snapshot()) != 0 {
			t.Fatal("Baxter issuance acquired a Cloudflare credential")
		}
		base := forwardRoute(f.cf.Server.URL) + "/client/v4"
		zone := base + "/zones/" + f.cf.ZoneID("example.com") + "/dns_records"
		workers := base + "/accounts/" + cffake.AccountID + "/workers/scripts"
		_, body := f.request(t, f.owner, http.MethodGet, zone+"?echo=gzip", b.Token, http.StatusOK)
		if !strings.Contains(body, `"id":"rec1"`) || f.cf.GzipEchoes() != 1 {
			t.Fatalf("Cloudflare gzip response did not pass through: %q (echoes=%d)", body, f.cf.GzipEchoes())
		}
		f.request(t, f.owner, http.MethodGet, workers, account.Token, http.StatusOK)
		f.request(t, f.owner, http.MethodGet, workers, b.Token, http.StatusForbidden)
		f.request(t, f.owner, http.MethodGet, base+"/zones/"+f.cf.ZoneID("example.org")+"/dns_records", b.Token, http.StatusForbidden)
		f.request(t, f.owner, http.MethodGet, forwardRoute(f.upstream.URL)+"/echo", b.Token, http.StatusForbidden)
		before := len(f.cf.SeenProtectedAuth())
		f.cf.SetZone("example.com", f.cf.ZoneID("example.org"))
		f.request(t, f.owner, http.MethodGet, zone, b.Token, http.StatusForbidden)
		if len(f.cf.SeenProtectedAuth()) != before {
			t.Fatal("Cloudflare request reached the provider after the approved zone binding changed")
		}
		f.cf.SetZoneLookupUnavailable(true)
		f.request(t, f.owner, http.MethodGet, zone, b.Token, http.StatusBadGateway)
		for _, event := range []string{"cloudflare_resource_mismatch", "credential_denied", "credential_unavailable"} {
			if !strings.Contains(f.log.String(), event) {
				t.Errorf("missing Cloudflare denial audit %s", event)
			}
		}
		for _, token := range f.cf.Snapshot() {
			if strings.Contains(body, token.Value) || strings.Contains(f.log.String(), token.Value) {
				t.Fatal("a Cloudflare credential reached the caller or audit log")
			}
		}
	})

	t.Run("forwarding preserves encodings and byte ranges", func(t *testing.T) {
		f := newBearerFixture(t, time.Hour)
		f.grant(t, "token:use", "fixture@"+f.upstream.URL)
		b := f.issue(t, "token/fixture@"+f.upstream.URL, "")
		route := forwardRoute(f.upstream.URL)

		rawTr := &http3.Transport{TLSClientConfig: f.owner.Transport.(*http3.Transport).TLSClientConfig.Clone(), DisableCompression: true}
		rawClient := &http.Client{Transport: rawTr}
		t.Cleanup(rawClient.CloseIdleConnections)

		var wantGz bytes.Buffer
		zw := gzip.NewWriter(&wantGz)
		_, _ = io.WriteString(zw, `{"compressed":"gzip"}`)
		_ = zw.Close()
		wantBr, err := base64.StdEncoding.DecodeString("G24AwIzTFfOihHUPFFtTvn7JPZBTQJg6LH06OT8ofTvejm1JQBhHeYydL4m48mNn8KPSoF8N+RfH3tZxX76gap/j3EoBUB1zP0CTaz/Sup1qZbK6sb4GpK+W7bieH4SRYQ==")
		if err != nil {
			t.Fatal(err)
		}

		doRaw := func(path string, hdrs map[string]string) (*http.Response, []byte) {
			t.Helper()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.gateway.agentOrigin+route+path, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+b.Token)
			for k, v := range hdrs {
				req.Header.Set(k, v)
			}
			resp, err := rawClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if err != nil {
				t.Fatal(err)
			}
			return resp, body
		}

		respGz, bodyGz := doRaw("/gzip", map[string]string{"Accept-Encoding": "gzip"})
		if respGz.StatusCode != http.StatusOK || respGz.Header.Get("X-Got-Accept-Encoding") != "gzip" ||
			respGz.Header.Get("Content-Encoding") != "gzip" || respGz.Header.Get("Content-Length") != strconv.Itoa(wantGz.Len()) ||
			!bytes.Equal(bodyGz, wantGz.Bytes()) {
			t.Fatalf("gzip passthrough mismatch: status=%d ae=%q ce=%q cl=%q len=%d",
				respGz.StatusCode, respGz.Header.Get("X-Got-Accept-Encoding"), respGz.Header.Get("Content-Encoding"), respGz.Header.Get("Content-Length"), len(bodyGz))
		}

		respBr, bodyBr := doRaw("/br", map[string]string{"Accept-Encoding": "br, gzip"})
		if respBr.StatusCode != http.StatusOK || respBr.Header.Get("X-Got-Accept-Encoding") != "br, gzip" ||
			respBr.Header.Get("Content-Encoding") != "br" || respBr.Header.Get("Content-Length") != strconv.Itoa(len(wantBr)) ||
			!bytes.Equal(bodyBr, wantBr) {
			t.Fatalf("br passthrough mismatch: status=%d ae=%q ce=%q cl=%q len=%d",
				respBr.StatusCode, respBr.Header.Get("X-Got-Accept-Encoding"), respBr.Header.Get("Content-Encoding"), respBr.Header.Get("Content-Length"), len(bodyBr))
		}

		respRange, bodyRange := doRaw("/range", map[string]string{"Range": "bytes=2-7", "If-Range": `"etag-v1"`})
		if respRange.StatusCode != http.StatusPartialContent || respRange.Header.Get("X-Got-Range") != "bytes=2-7" ||
			respRange.Header.Get("X-Got-If-Range") != `"etag-v1"` || respRange.Header.Get("Content-Range") != "bytes 2-7/16" ||
			respRange.Header.Get("Content-Length") != "6" || string(bodyRange) != "234567" {
			t.Fatalf("range passthrough mismatch: status=%d range=%q if-range=%q cr=%q cl=%q body=%q",
				respRange.StatusCode, respRange.Header.Get("X-Got-Range"), respRange.Header.Get("X-Got-If-Range"),
				respRange.Header.Get("Content-Range"), respRange.Header.Get("Content-Length"), string(bodyRange))
		}
	})

	t.Run("forwarding outlasts control deadlines", func(t *testing.T) {
		f := newBearerFixture(t, time.Hour, func(next http.Handler) http.Handler {
			// Simulate the short control budget on the data requests only.
			// Enrollment must be free to commit its durable state under the
			// server's normal timeout before the forwarding checks begin.
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if strings.HasPrefix(r.URL.Path, "/fwd/") || strings.HasPrefix(r.URL.Path, "/hcloud/") {
					deadline := time.Now().Add(200 * time.Millisecond)
					rc := http.NewResponseController(w)
					if err := errors.Join(rc.SetReadDeadline(deadline), rc.SetWriteDeadline(deadline)); err != nil {
						t.Errorf("set forwarding deadlines: %v", err)
						http.Error(w, "could not set test deadlines", http.StatusInternalServerError)
						return
					}
				}
				next.ServeHTTP(w, r)
			})
		})
		f.grant(t, "token:use", "fixture@"+f.upstream.URL)
		b := f.issue(t, "token/fixture@"+f.upstream.URL, "")
		base := forwardRoute(f.upstream.URL)
		if _, body := f.request(t, f.owner, http.MethodGet, base+"/delayed", b.Token, http.StatusOK); body != "delayed response" {
			t.Fatal("Baxter truncated a valid download")
		}
		reader, writer := io.Pipe()
		defer reader.Close()
		go func() {
			defer writer.Close()
			_, _ = io.WriteString(writer, "first/")
			time.Sleep(400 * time.Millisecond)
			_, _ = io.WriteString(writer, "last")
		}()
		if _, body := f.requestBody(t, f.owner, http.MethodPost, base+"/upload", b.Token, reader, http.StatusOK); body != "first/last" {
			t.Fatal("Baxter truncated a valid upload")
		}
		f.grant(t, "hcloud:read", "fixture")
		hetzner := f.issue(t, "hetzner/fixture", "")
		f.request(t, f.owner, http.MethodGet, "/hcloud/fixture/v1/servers?delayed=1", hetzner.Token, http.StatusOK)
	})

	t.Run("Cloudflare denied use leaves sliding grant unchanged", func(t *testing.T) {
		f := newBearerFixture(t, time.Hour)
		grant := f.grantWithOptions(t, map[string]string{"permission": "cloudflare:dns", "target": "example.com", "lifetime": "15m"})
		b := f.issue(t, "cloudflare/dns@example.com", grant)
		base := forwardRoute(f.cf.Server.URL) + "/client/v4/zones/"
		readGrant := func() credservice.GrantView {
			snapshot, err := f.service.StatusSnapshot(t.Context())
			if err != nil || len(snapshot.Sessions) != 1 || len(snapshot.Sessions[0].Grants) != 1 {
				t.Fatalf("missing Cloudflare grant: %v", err)
			}
			return snapshot.Sessions[0].Grants[0]
		}
		before := readGrant()
		if !before.Refreshable {
			t.Fatal("fixture requires a sliding grant")
		}
		f.request(t, f.owner, http.MethodGet, base+f.cf.ZoneID("example.org")+"/dns_records", b.Token, http.StatusForbidden)
		denied := readGrant()
		if denied.LastUsedAt != before.LastUsedAt || denied.ExpiresAt != before.ExpiresAt || strings.Contains(f.log.String(), "bearer_used") {
			t.Fatal("Cloudflare denial recorded activity")
		}
		f.request(t, f.owner, http.MethodGet, base+f.cf.ZoneID("example.com")+"/dns_records", b.Token, http.StatusOK)
		used := readGrant()
		if !used.LastUsedAt.After(before.LastUsedAt) || !used.ExpiresAt.After(before.ExpiresAt) {
			t.Fatal("Cloudflare success did not extend the sliding grant")
		}
	})

	t.Run("Cloudflare provider credential lifetime", func(t *testing.T) {
		f := newBearerFixture(t, 2*time.Second)
		grant := f.grant(t, "cloudflare:dns", "example.com")
		audience := "cloudflare/dns@example.com"
		zone := forwardRoute(f.cf.Server.URL) + "/client/v4/zones/" + f.cf.ZoneID("example.com") + "/dns_records"
		first := f.issue(t, audience, grant)
		sibling := f.issue(t, audience, grant)
		f.request(t, f.owner, http.MethodGet, zone, first.Token, http.StatusOK)
		f.request(t, f.owner, http.MethodGet, zone, sibling.Token, http.StatusOK)
		live := f.cf.Snapshot()
		if len(live) != 1 || live[0].ExpiresOn.After(sibling.ExpiresAt) {
			t.Fatal("provider credential was not shared or outlasted Baxter bearers")
		}
		f.request(t, f.owner, http.MethodDelete, bearerRoute+"/"+first.ID, "", http.StatusNoContent)
		f.request(t, f.owner, http.MethodGet, zone, sibling.Token, http.StatusOK)
		if got := f.cf.Snapshot(); len(got) != 1 || got[0].ID != live[0].ID {
			t.Fatal("deletion retired the credential of a live sibling")
		}
		waitForProviderCleanup(t, f.cf)
		// An expired bearer on the Cloudflare route gets a Cloudflare API error.
		if _, body := f.request(t, f.owner, http.MethodGet, zone, sibling.Token, http.StatusForbidden); !strings.Contains(body, `"code":10000`) {
			t.Fatalf("expired bearer: %q", body)
		}

		last := f.issue(t, audience, grant)
		f.request(t, f.owner, http.MethodGet, zone, last.Token, http.StatusOK)
		next := f.cf.Snapshot()
		if len(next) != 1 || next[0].ID == live[0].ID {
			t.Fatal("fresh bearer did not acquire a fresh provider credential")
		}
		f.request(t, f.owner, http.MethodDelete, bearerRoute+"/"+last.ID, "", http.StatusNoContent)
		waitForProviderCleanup(t, f.cf)
		// After a restart a credential left behind under the same name is orphaned.
		cfg := f.service.Config()
		if err := f.service.Close(); err != nil {
			t.Fatal(err)
		}
		f.cf.Seed(next[0].Name, "active")
		restarted, err := credservice.NewUnlocked(cfg, auditlog.New(f.log, 1000), credservice.WithCloudflareOptions(
			cloudflare.WithBaseURL(f.cf.BaseURL()), cloudflare.WithUpstreamCA(f.cf.CAPEM),
		))
		if err != nil {
			t.Fatal(err)
		}
		defer restarted.Close()
		waitForProviderCleanup(t, f.cf)
	})

	t.Run("Cloudflare deletion during mint", func(t *testing.T) {
		f := newBearerFixture(t, time.Hour)
		grant := f.grant(t, "cloudflare:dns", "example.com")
		b := f.issue(t, "cloudflare/dns@example.com", grant)
		zone := f.cf.ZoneID("example.com")
		started, release := f.cf.GateCreate(zone)
		defer release()
		path := forwardRoute(f.cf.Server.URL) + "/client/v4/zones/" + zone + "/dns_records"
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.gateway.agentOrigin+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+b.Token)
		done := make(chan error, 1)
		go func() {
			resp, err := openBearerRequest(f.owner, req)
			if err == nil {
				_ = resp.Body.Close()
				if resp.StatusCode != http.StatusForbidden {
					err = fmt.Errorf("in-flight request returned %d after deletion", resp.StatusCode)
				}
			}
			done <- err
		}()
		select {
		case <-started:
		case <-time.After(4 * time.Second):
			t.Fatal("provider mint did not start")
		}
		f.request(t, f.owner, http.MethodDelete, bearerRoute+"/"+b.ID, "", http.StatusNoContent)
		release()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		waitForProviderCleanup(t, f.cf)
		deletes, _ := f.cf.Counts()
		if deletes != 1 || len(f.cf.SeenProtectedAuth()) != 0 {
			t.Fatal("mint racing deletion left a usable provider credential")
		}
		if !strings.Contains(f.log.String(), "grant_ended") {
			t.Fatal("missing audit for revoked use during credential acquisition")
		}
	})

	t.Run("fixed TTL", func(t *testing.T) {
		f := newBearerFixture(t, 600*time.Millisecond)
		f.grant(t, "hcloud:read", "fixture")
		b := f.issue(t, "hetzner/fixture", "")
		time.Sleep(time.Until(b.ExpiresAt) + 10*time.Millisecond)
		f.request(t, f.owner, http.MethodGet, "/hcloud/fixture/v1/servers", b.Token, http.StatusUnauthorized)
		fresh := f.issue(t, "hetzner/fixture", "")
		f.request(t, f.owner, http.MethodGet, "/hcloud/fixture/v1/servers", fresh.Token, http.StatusOK)
	})
}

func waitForProviderCleanup(t *testing.T, f *cffake.Fake) {
	t.Helper()
	deadline := time.Now().Add(4 * time.Second)
	for len(f.Snapshot()) != 0 {
		if time.Now().After(deadline) {
			t.Fatal("Cloudflare credential was not cleaned up")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// pauseAfterBodyFlush holds the handler after net/http has sent the complete
// fixed-length response, so the client can revoke its grant in that interval.
type pauseAfterBodyFlush struct {
	http.ResponseWriter
	bodyWritten bool
	pause       func()
}

func (w *pauseAfterBodyFlush) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *pauseAfterBodyFlush) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.bodyWritten = w.bodyWritten || n > 0
	return n, err
}

func (w *pauseAfterBodyFlush) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if err == nil && w.bodyWritten {
		w.pause()
	}
	return err
}

// An in-flight Hetzner request must follow a bearer deadline that explicit
// reuse extended, instead of failing at the deadline it started with.
func TestHetznerInflightFollowsExplicitReuse(t *testing.T) {
	f := newBearerFixture(t, 1500*time.Millisecond)
	f.grant(t, "hcloud:read", "fixture")
	const audience = "hetzner/fixture"
	b := f.issue(t, audience, "")
	release := sync.OnceFunc(func() { close(f.release) })
	defer release()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.gateway.agentOrigin+"/hcloud/fixture/v1/servers?held=1", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+b.Token)
	done := make(chan error, 1)
	go func() {
		resp, err := f.owner.Do(req)
		if err == nil {
			_, err = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if err == nil && resp.StatusCode != http.StatusOK {
				err = fmt.Errorf("status %d, want %d", resp.StatusCode, http.StatusOK)
			}
		}
		done <- err
	}()
	select {
	case <-f.held:
	case <-time.After(time.Until(b.ExpiresAt)):
		t.Fatal("request did not reach upstream before the bearer expired")
	}

	time.Sleep(time.Until(b.ExpiresAt.Add(-700 * time.Millisecond)))
	var next issuedBearer
	f.gateway.expect(t, f.owner, bearerRoute, "", map[string]any{"audience": audience, "reuse": true}, http.StatusOK, &next)
	if next.ID != b.ID || next.ExpiresAt.Sub(b.ExpiresAt) < 500*time.Millisecond {
		t.Fatalf("reuse returned bearer %s expiring %v, want %s expiring after %v", next.ID, next.ExpiresAt, b.ID, b.ExpiresAt)
	}

	// Release the upstream response after the original deadline.
	time.Sleep(time.Until(b.ExpiresAt.Add(100 * time.Millisecond)))
	release()
	if err := <-done; err != nil {
		t.Fatalf("in-flight request after explicit reuse: %v", err)
	}
	// The client transport retries an idempotent request whose connection
	// broke, so a single upstream call shows the first attempt succeeded.
	if calls := f.heldCalls.Load(); calls != 1 {
		t.Fatalf("upstream saw %d attempts of the in-flight request, want 1", calls)
	}
	f.request(t, f.owner, http.MethodGet, "/hcloud/fixture/v1/servers", b.Token, http.StatusOK)
}

// largeResponseSize exceeds net/http's response buffers, so the proxy's
// Write puts the whole body on the wire before any flush.
const largeResponseSize = 12 << 10

// largeResponseName selects the large response from the fixture upstream.
const largeResponseName = "large-response"

// pauseAfterBodyWrite holds the handler after the write that completes a
// fixed-length response body and before the proxy's final flush.
type pauseAfterBodyWrite struct {
	http.ResponseWriter
	written int
	pause   func()
}

func (w *pauseAfterBodyWrite) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *pauseAfterBodyWrite) Write(p []byte) (int, error) {
	n, err := w.ResponseWriter.Write(p)
	w.written += n
	if err == nil && n > 0 && w.written == largeResponseSize {
		w.pause()
	}
	return n, err
}

func TestHetznerPostRevocationOnMultiplexedConnection(t *testing.T) {
	const path = "/hcloud/fixture/v1/certificates"
	for _, tc := range []struct {
		name, postName, response string
		wrap                     func(http.ResponseWriter, func()) http.ResponseWriter
	}{
		{"written", largeResponseName, strings.Repeat("x", largeResponseSize), func(w http.ResponseWriter, pause func()) http.ResponseWriter {
			return &pauseAfterBodyWrite{ResponseWriter: w, pause: pause}
		}},
		{"flushed", "managed", "{}", func(w http.ResponseWriter, pause func()) http.ResponseWriter {
			return &pauseAfterBodyFlush{ResponseWriter: w, pause: pause}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := `{"name":"` + tc.postName + `","type":"managed","domain_names":["example.com"]}`
			paused, resume := make(chan struct{}), make(chan struct{})
			var first atomic.Bool
			peers := make(chan string, 2)
			f := newBearerFixture(t, time.Hour, func(base http.Handler) http.Handler {
				return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == path {
						peers <- r.RemoteAddr
						if first.CompareAndSwap(false, true) {
							w = tc.wrap(w, func() {
								close(paused)
								<-resume
							})
						}
					}
					base.ServeHTTP(w, r)
				})
			})
			write := f.grant(t, "hcloud:write", "fixture")
			dns := f.grant(t, "hcloud:dns", "fixture/example.com")
			b := f.issue(t, "hetzner/fixture", "")
			unpause := sync.OnceFunc(func() { close(resume) })
			defer unpause()

			// QUIC finishes a response with a stream FIN. Keep the first
			// stream open while authorizing a second one on the same connection.
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, f.gateway.agentOrigin+path, strings.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+b.Token)
			result := make(chan error, 1)
			go func() {
				resp, err := f.owner.Do(req)
				if err == nil {
					var got []byte
					got, err = io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if err == nil && (resp.StatusCode != http.StatusCreated || resp.ContentLength != int64(len(tc.response)) || string(got) != tc.response) {
						err = fmt.Errorf("response status %d, length %d, got %d bytes", resp.StatusCode, resp.ContentLength, len(got))
					}
				}
				result <- err
			}()
			select {
			case <-paused:
			case err := <-result:
				t.Fatalf("first request ended before pause: %v", err)
			case <-time.After(5 * time.Second):
				t.Fatal("first request did not reach pause")
			}
			f.revoke(t, dns)
			f.requestBody(t, f.owner, http.MethodPost, path, b.Token, strings.NewReader(body), http.StatusForbidden)
			if a, b := <-peers, <-peers; a != b {
				t.Fatal("follow-up POST used a new connection")
			}
			unpause()
			if err := <-result; err != nil {
				t.Fatalf("revocation interrupted the completed response: %v", err)
			}
			f.revoke(t, write)
		})
	}
}
