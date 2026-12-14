package tokenproxy

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const tokenPrefix = "gwd_"

func TestIsPublicIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"1.1.1.1", true},
		{"8.8.8.8", true},
		{"93.184.216.34", true},
		{"2606:2800:220:1:248:1893:25c8:1946", true},

		{"127.0.0.1", false},
		{"127.255.255.254", false},
		{"::1", false},
		{"10.0.0.1", false},
		{"172.16.0.1", false},
		{"172.31.255.254", false},
		{"192.168.1.1", false},
		{"100.64.0.1", false},
		{"100.127.255.254", false},
		{"169.254.169.254", false},
		{"fe80::1", false},
		{"fe80::1%eth0", false},
		{"fc00::1", false},
		{"fd12:3456:789a::1", false},
		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"::", false},
		{"255.255.255.255", false},
		{"224.0.0.1", false},
		{"ff02::1", false},
		{"::ffff:127.0.0.1", false},
		{"::ffff:10.0.0.1", false},
		{"::ffff:100.64.0.1", false},
		{"::ffff:169.254.169.254", false},
		{"64:ff9b::127.0.0.1", false},
		{"2001:db8::1", false},
	}
	for _, tc := range cases {
		addr, err := netip.ParseAddr(tc.ip)
		if err != nil {
			t.Fatalf("ParseAddr(%q): %v", tc.ip, err)
		}
		if got := isPublicIP(addr); got != tc.want {
			t.Errorf("isPublicIP(%q) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

type staticAuth struct {
	mu      sync.Mutex
	locked  bool
	headers []bearer.HeaderTemplate
	tokens  map[string]*credservice.TokenAuthResult
	// cfOrigin is the configured Cloudflare API origin, if any.
	cfOrigin string
}

func (a *staticAuth) IsLocked() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.locked
}

func (a *staticAuth) CloudflareOrigin() string { return a.cfOrigin }

func (a *staticAuth) InjectionHeaders() []bearer.HeaderTemplate {
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.headers) > 0 {
		return a.headers
	}
	seen := make(map[bearer.HeaderTemplate]struct{})
	for _, res := range a.tokens {
		if tmpl, err := secretpolicy.ParseHeaderTemplate(res.Inject.Header); err == nil {
			seen[tmpl] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return []bearer.HeaderTemplate{{Header: "Authorization", Prefix: "Bearer "}}
	}
	out := make([]bearer.HeaderTemplate, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	secretpolicy.SortHeaderTemplates(out)
	return out
}

func (a *staticAuth) AuthorizeToken(_ context.Context, rawToken, requestedDest string, _ *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked {
		return nil, credservice.ErrLocked
	}
	res, ok := a.tokens[rawToken]
	if !ok {
		return nil, credservice.ErrInvalidToken
	}
	if res.Destination != requestedDest {
		return &credservice.TokenAuthResult{
			SessionID:   res.SessionID,
			GrantID:     res.GrantID,
			SecretName:  res.SecretName,
			Destination: res.Destination,
		}, credservice.ErrDestinationMismatch
	}
	cp := *res
	return &cp, nil
}

type staticResolver struct {
	hosts map[string][]net.IPAddr
}

func (r staticResolver) LookupIPAddr(_ context.Context, host string) ([]net.IPAddr, error) {
	if ips, ok := r.hosts[host]; ok {
		return ips, nil
	}
	return nil, errors.New("host not found")
}

func startTLSServerWithCA(t *testing.T, handler http.Handler) (srv *httptest.Server, origin string, caPEM string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-upstream-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost", "api.example.com"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}

	srv = httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv, srv.URL, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

func TestHandler_HeaderInjection_LargeStreamingBody_AndNoSecretLogOnError(t *testing.T) {
	const (
		tok        = "gwd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		realSecret = "super-real-header-secret-999"
	)

	var (
		mu             sync.Mutex
		gotQuery       string
		gotAuthHeader  string
		gotCookie      string
		gotAPIKey      string
		gotBodyBytes   int
		returnRedirect bool
	)

	upstream, origin, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		redir := returnRedirect
		mu.Unlock()
		if redir {
			http.Redirect(w, r, "https://other.example.com/steal", http.StatusFound)
			return
		}
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		gotQuery = r.URL.RawQuery
		gotAuthHeader = r.Header.Get("Authorization")
		gotCookie = r.Header.Get("Cookie")
		gotAPIKey = r.Header.Get("X-Api-Key")
		gotBodyBytes = len(b)
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))

	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 100)
	auth := &staticAuth{
		tokens: map[string]*credservice.TokenAuthResult{
			tok: {
				SessionID:   "sess-1",
				GrantID:     "gr-1",
				SecretName:  "header-api",
				Destination: origin,
				SecretValue: secret.New(realSecret),
				Inject:      secretpolicy.InjectConfig{Header: "x-api-key: {}"},
				UpstreamCA:  caPEM,
			},
		},
	}

	proxy := NewHandler(auth, log)
	defer proxy.CloseIdleConnections()
	gw := httptest.NewServer(enrolled.WithTLSPeer(proxy))
	defer gw.Close()

	hostPort := strings.TrimPrefix(origin, "https://")

	// 1. Valid header-injected request with a 256 KiB streaming body; other agent headers pass through unchanged.
	payload := bytes.Repeat([]byte("x"), 256<<10)
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(payload)
		_ = pw.Close()
	}()
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/fwd/https/"+hostPort+"/v1/upload?q=hello", pr)
	req.Header.Set("X-Api-Key", tok)
	req.Header.Set("Authorization", "Bearer agent")
	req.Header.Set("Cookie", "sid=agent")
	resp, err := gw.Client().Do(req)
	if err != nil {
		t.Fatalf("Do header-inject: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	mu.Lock()
	if gotQuery != "q=hello" {
		t.Errorf("unexpected upstream query: %q", gotQuery)
	}
	if gotAPIKey != realSecret {
		t.Errorf("upstream X-Api-Key = %q, want %q", gotAPIKey, realSecret)
	}
	if gotAuthHeader != "Bearer agent" || gotCookie != "sid=agent" {
		t.Errorf("agent headers not passed through: auth=%q cookie=%q", gotAuthHeader, gotCookie)
	}
	if gotBodyBytes != len(payload) {
		t.Errorf("upstream body bytes=%d want %d", gotBodyBytes, len(payload))
	}
	mu.Unlock()

	// 1b. Request without bearer in headers (only in query) is refused with 401.
	reqQuery, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+hostPort+"/v1/upload?api_key="+tok, nil)
	respQuery, err := gw.Client().Do(reqQuery)
	if err != nil {
		t.Fatalf("Do query-only request: %v", err)
	}
	respQuery.Body.Close()
	if respQuery.StatusCode != http.StatusUnauthorized {
		t.Fatalf("query-only status = %d, want 401", respQuery.StatusCode)
	}

	// 2. Redirect is returned as-is without following.
	mu.Lock()
	returnRedirect = true
	mu.Unlock()
	noRedirClient := &http.Client{
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	reqRedir, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+hostPort+"/v1/redir", nil)
	reqRedir.Header.Set("X-Api-Key", tok)
	respRedir, err := noRedirClient.Do(reqRedir)
	if err != nil {
		t.Fatalf("Do redirect: %v", err)
	}
	respRedir.Body.Close()
	if respRedir.StatusCode != http.StatusFound || respRedir.Header.Get("Location") != "https://other.example.com/steal" {
		t.Fatalf("redirect status=%d location=%q", respRedir.StatusCode, respRedir.Header.Get("Location"))
	}

	// 4. Close upstream so RoundTrip fails; verify secret is NOT leaked in HTTP error or audit log.
	upstream.Close()
	reqFail, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+hostPort+"/v1/fail", nil)
	reqFail.Header.Set("X-Api-Key", tok)
	respFail, err := gw.Client().Do(reqFail)
	if err != nil {
		t.Fatalf("Do upstream fail: %v", err)
	}
	failBody, _ := io.ReadAll(respFail.Body)
	respFail.Body.Close()
	if respFail.StatusCode != http.StatusBadGateway {
		t.Fatalf("upstream fail status = %d, want 502", respFail.StatusCode)
	}
	if strings.Contains(string(failBody), realSecret) || strings.Contains(string(failBody), tok) {
		t.Fatalf("upstream error response leaked secret or token: %q", string(failBody))
	}
	logOut := logBuf.String()
	if strings.Contains(logOut, realSecret) || strings.Contains(logOut, tok) {
		t.Fatalf("audit log leaked secret or token:\n%s", logOut)
	}
	if !strings.Contains(logOut, `"secret_name":"header-api"`) {
		t.Fatalf("audit log missing secret_name:\n%s", logOut)
	}
}

func TestHandler_RefusesPrivateAndRebindingAddressesWithoutCA(t *testing.T) {
	const tok = "gwd_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
	_, origin, _ := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		t.Errorf("upstream should never be reached for unlisted private address")
		w.WriteHeader(http.StatusOK)
	}))
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(origin, "https://"))

	// Hostname resolving to loopback, configured WITHOUT a CA.
	rebindOrigin := "https://rebind.example.com:" + port
	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 50)
	auth := &staticAuth{
		tokens: map[string]*credservice.TokenAuthResult{
			tok: {
				SessionID:   "sess-2",
				GrantID:     "gr-2",
				SecretName:  "public-api",
				Destination: rebindOrigin,
				SecretValue: secret.New("sk-should-not-connect"),
				Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
				UpstreamCA:  "", // no CA => must be public IP
			},
		},
	}

	proxy := NewHandler(auth, log, WithResolver(staticResolver{
		hosts: map[string][]net.IPAddr{
			"rebind.example.com": {{IP: net.ParseIP("127.0.0.1")}},
		},
	}))
	defer proxy.CloseIdleConnections()
	gw := httptest.NewServer(enrolled.WithTLSPeer(proxy))
	defer gw.Close()

	req, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/rebind.example.com:"+port+"/v1/models", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := gw.Client().Do(req)
	if err != nil {
		t.Fatalf("Do rebind: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("rebind to loopback status = %d, want 403", resp.StatusCode)
	}
	if !strings.Contains(logBuf.String(), `"reason":"private_address"`) {
		t.Fatalf("expected private_address audit log, got:\n%s", logBuf.String())
	}

	// Plain HTTP scheme is rejected.
	reqHTTP, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/http/rebind.example.com:"+port+"/v1/models", nil)
	reqHTTP.Header.Set("Authorization", "Bearer "+tok)
	respHTTP, err := gw.Client().Do(reqHTTP)
	if err != nil {
		t.Fatalf("Do http: %v", err)
	}
	respHTTP.Body.Close()
	if respHTTP.StatusCode != http.StatusBadRequest {
		t.Fatalf("http scheme status = %d, want 400", respHTTP.StatusCode)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type callbackAuth struct {
	fn func(ctx context.Context, rawToken, requestedDest string, selected *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error)
}

func (a callbackAuth) IsLocked() bool { return false }

func (callbackAuth) CloudflareOrigin() string { return "" }

func (a callbackAuth) InjectionHeaders() []bearer.HeaderTemplate {
	return []bearer.HeaderTemplate{{Header: "Authorization", Prefix: "Bearer "}}
}

func (a callbackAuth) AuthorizeToken(ctx context.Context, rawToken, requestedDest string, selected *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
	return a.fn(ctx, rawToken, requestedDest, selected)
}

func TestHandler_PreHeaderDenialsPreserveAuditAndResponses(t *testing.T) {
	const (
		tok        = "gwd_DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
		sessionID  = "sess-deny"
		grantID    = "gr-deny"
		secretName = "deny-secret"
	)

	_, origin, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		switch r.URL.Path {
		case "/unexpected-upgrade":
			w.WriteHeader(http.StatusSwitchingProtocols)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	hostPort := strings.TrimPrefix(origin, "https://")

	closedSrv, closedOrigin, closedCA := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	closedSrv.Close()
	closedHostPort := strings.TrimPrefix(closedOrigin, "https://")

	privateResolver := staticResolver{
		hosts: map[string][]net.IPAddr{"private.example.com": {{IP: net.ParseIP("127.0.0.1")}}},
	}

	cases := []struct {
		name              string
		method            string
		dest              string
		target            string
		headers           map[string]string
		body              string
		proto2            bool
		resolver          IPResolver
		mutate            func(*credservice.TokenAuthResult)
		recheckMutate     func(*credservice.TokenAuthResult)
		recheckErr        error
		recheckID         string
		roundTrip         func(*http.Request, func()) (*http.Response, error)
		closeDoneOnStatus bool
		wantSecret        string
		wantReason        string
		wantStatus        int
		wantBody          string
	}{
		{
			name: "invalid_inject_format", mutate: func(r *credservice.TokenAuthResult) { r.Inject.Header = "X-Api-Key" },
			wantReason: "invalid_inject_format", wantStatus: http.StatusForbidden, wantBody: "token placement rejected\n",
		},
		{
			name: "token_misplaced", mutate: func(r *credservice.TokenAuthResult) { r.Inject.Header = "X-Api-Key: {}" },
			wantReason: "token_misplaced", wantStatus: http.StatusForbidden, wantBody: "token placement rejected\n",
		},
		{
			name:       "upgrade_not_allowed",
			headers:    map[string]string{"Connection": "Upgrade", "Upgrade": "websocket"},
			wantReason: "upgrade_not_allowed", wantStatus: http.StatusForbidden, wantBody: "upgrade not permitted\n",
		},
		{
			name:       "invalid_upgrade",
			mutate:     func(r *credservice.TokenAuthResult) { r.Upgrade = true },
			headers:    map[string]string{"Connection": "Upgrade", "Upgrade": "h2c"},
			wantReason: "invalid_upgrade", wantStatus: http.StatusBadRequest, wantBody: "only WebSocket upgrades are supported\n",
		},
		{
			name:   "upgrade_requires_http1",
			mutate: func(r *credservice.TokenAuthResult) { r.Upgrade = true },
			proto2: true,
			headers: map[string]string{
				"Connection": "Upgrade", "Upgrade": "websocket",
				"Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
			},
			wantReason: "upgrade_requires_http1", wantStatus: http.StatusHTTPVersionNotSupported, wantBody: "upgrade requires HTTP/1.1\n",
		},
		{
			name:   "upgrade_with_body",
			mutate: func(r *credservice.TokenAuthResult) { r.Upgrade = true },
			headers: map[string]string{
				"Connection": "Upgrade", "Upgrade": "websocket",
				"Sec-WebSocket-Version": "13", "Sec-WebSocket-Key": "dGhlIHNhbXBsZSBub25jZQ==",
			},
			body:       "upload",
			wantReason: "upgrade_with_body", wantStatus: http.StatusBadRequest, wantBody: "upgrade request must not have a body\n",
		},
		{
			name: "recheck_invalid_token", recheckErr: credservice.ErrInvalidToken,
			wantReason: "invalid_token", wantStatus: http.StatusUnauthorized, wantBody: "invalid token\n",
		},
		{
			name: "recheck_grant_ended_error", recheckErr: credservice.ErrAccessDenied,
			wantReason: "grant_ended", wantStatus: http.StatusForbidden, wantBody: "access denied\n",
		},
		{
			name: "recheck_backing_changed", recheckID: "gr-other",
			wantReason: "grant_ended", wantStatus: http.StatusForbidden, wantBody: "access denied\n",
		},
		{
			name: "recheck_token_misplaced",
			recheckMutate: func(r *credservice.TokenAuthResult) {
				r.SecretName = "recheck-secret"
				r.Inject.Header = "X-Api-Key: {}"
			},
			wantSecret: "recheck-secret",
			wantReason: "token_misplaced", wantStatus: http.StatusForbidden, wantBody: "token placement rejected\n",
		},
		{
			name: "invalid_request", method: "BAD METHOD",
			wantReason: "invalid_request", wantStatus: http.StatusBadRequest, wantBody: "invalid upstream request\n",
		},
		{
			name: "invalid_upstream_ca", mutate: func(r *credservice.TokenAuthResult) { r.UpstreamCA = "not-a-valid-pem" },
			wantReason: "invalid_upstream_ca", wantStatus: http.StatusInternalServerError, wantBody: "upstream configuration error\n",
		},
		{
			name: "private_address", dest: "https://private.example.com", target: "/fwd/https/private.example.com/v1/test",
			resolver:   privateResolver,
			mutate:     func(r *credservice.TokenAuthResult) { r.Destination = "https://private.example.com"; r.UpstreamCA = "" },
			wantReason: "private_address", wantStatus: http.StatusForbidden, wantBody: "destination address is not public\n",
		},
		{
			name: "roundtrip_grant_ended",
			roundTrip: func(_ *http.Request, closeDone func()) (*http.Response, error) {
				closeDone()
				return nil, context.Canceled
			},
			wantReason: "grant_ended", wantStatus: http.StatusForbidden, wantBody: "access denied\n",
		},
		{
			name: "upstream_error", dest: closedOrigin, target: "/fwd/https/" + closedHostPort + "/v1/test",
			mutate:     func(r *credservice.TokenAuthResult) { r.Destination = closedOrigin; r.UpstreamCA = closedCA },
			wantReason: "upstream_error", wantStatus: http.StatusBadGateway, wantBody: "upstream request failed\n",
		},
		{
			name: "post_roundtrip_grant_ended", closeDoneOnStatus: true,
			wantReason: "grant_ended", wantStatus: http.StatusForbidden, wantBody: "access denied\n",
		},
		{
			name: "unexpected_upgrade", target: "/fwd/https/" + hostPort + "/unexpected-upgrade",
			wantReason: "unexpected_upgrade", wantStatus: http.StatusBadGateway, wantBody: "unexpected protocol upgrade from upstream\n",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			method := tc.method
			if method == "" {
				method = http.MethodGet
			}
			dest := tc.dest
			if dest == "" {
				dest = origin
			}
			target := tc.target
			if target == "" {
				target = "/fwd/https/" + hostPort + "/v1/test"
			}
			wantSecret := tc.wantSecret
			if wantSecret == "" {
				wantSecret = secretName
			}

			doneCh := make(chan struct{})
			var closeOnce sync.Once
			closeDone := func() { closeOnce.Do(func() { close(doneCh) }) }

			makeRes := func() *credservice.TokenAuthResult {
				res := &credservice.TokenAuthResult{
					SessionID:   sessionID,
					GrantID:     grantID,
					SecretName:  secretName,
					Destination: origin,
					SecretValue: secret.New("real-secret-value-12345"),
					Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
					UpstreamCA:  caPEM,
					Done:        doneCh,
				}
				if tc.closeDoneOnStatus {
					res.OnUpstreamStatus = func(int) { closeDone() }
				}
				if tc.mutate != nil {
					tc.mutate(res)
				}
				return res
			}
			auth := callbackAuth{fn: func(_ context.Context, _ string, _ string, selected *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
				if selected != nil && tc.recheckErr != nil {
					return nil, tc.recheckErr
				}
				res := makeRes()
				if selected != nil {
					if tc.recheckID != "" {
						res.GrantID = tc.recheckID
					}
					if tc.recheckMutate != nil {
						tc.recheckMutate(res)
					}
				}
				return res, nil
			}}

			log := auditlog.New(io.Discard, 16)
			var opts []Option
			if tc.resolver != nil {
				opts = append(opts, WithResolver(tc.resolver))
			}
			proxy := NewHandler(auth, log, opts...)
			defer proxy.CloseIdleConnections()
			if tc.roundTrip != nil {
				tr, err := proxy.transportForCA(caPEM, false)
				if err != nil {
					t.Fatal(err)
				}
				tr.RegisterProtocol("https", roundTripFunc(func(r *http.Request) (*http.Response, error) {
					return tc.roundTrip(r, closeDone)
				}))
			}

			var reqBody io.Reader
			if tc.body != "" {
				reqBody = strings.NewReader(tc.body)
			}
			req := httptest.NewRequest(http.MethodGet, target, reqBody)
			req.Method = method
			if tc.proto2 {
				req.Proto, req.ProtoMajor, req.ProtoMinor = "HTTP/2.0", 2, 0
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}

			rec := httptest.NewRecorder()
			enrolled.WithTLSPeer(proxy).ServeHTTP(rec, req)

			if rec.Code != tc.wantStatus || rec.Body.String() != tc.wantBody {
				t.Fatalf("got (%d, %q), want (%d, %q)", rec.Code, rec.Body.String(), tc.wantStatus, tc.wantBody)
			}
			entries := log.Tail()
			if len(entries) != 1 {
				t.Fatalf("audit entries = %d, want 1: %+v", len(entries), entries)
			}
			entry := entries[0]
			if entry.Level != "WARN" || entry.Message != "token_proxy_denied" {
				t.Fatalf("audit entry = (%s, %q), want (WARN, token_proxy_denied)", entry.Level, entry.Message)
			}
			wantAttrs := []auditlog.Attr{
				{Key: "reason", Value: tc.wantReason},
				{Key: "session", Value: sessionID},
				{Key: "grant", Value: grantID},
				{Key: "secret_name", Value: wantSecret},
				{Key: "destination", Value: dest},
				{Key: "method", Value: auditlog.HTTPMethod(method)},
				{Key: "status", Value: strconv.Itoa(tc.wantStatus)},
			}
			if !slices.Equal(entry.Attrs, wantAttrs) {
				t.Fatalf("audit attrs = %+v, want %+v", entry.Attrs, wantAttrs)
			}
		})
	}
}

func TestUnrelatedTokenShapedHeaderPassesThroughUntouched(t *testing.T) {
	var (
		mu             sync.Mutex
		gotAuth        string
		gotRequestID   string
		upstreamCalled int
	)
	_, origin, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamCalled++
		gotAuth = r.Header.Get("Authorization")
		gotRequestID = r.Header.Get("X-Request-Id")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	hostPort := strings.TrimPrefix(origin, "https://")

	tok := tokenPrefix + strings.Repeat("a", 43)
	fakeRequestID := tokenPrefix + strings.Repeat("z", 43)
	const realSecret = "real-upstream-secret"

	auth := &staticAuth{
		headers: []bearer.HeaderTemplate{
			{Header: "Authorization", Prefix: "Bearer "},
			{Header: "X-Api-Key"},
		},
		tokens: map[string]*credservice.TokenAuthResult{
			tok: {
				SessionID:   "sess-hdr",
				GrantID:     "grant-hdr",
				SecretName:  "api",
				Destination: origin,
				SecretValue: secret.New(realSecret),
				Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
				UpstreamCA:  caPEM,
			},
		},
	}

	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 50)
	proxy := NewHandler(auth, log)
	defer proxy.CloseIdleConnections()

	gw := httptest.NewServer(enrolled.WithTLSPeer(proxy))
	defer gw.Close()

	// 1. An unrelated header (X-Request-Id) with a forward-token-shaped value
	// must not be inspected or rejected, and must pass through untouched.
	req, err := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+hostPort+"/v1/items", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("X-Request-Id", fakeRequestID)
	resp, err := gw.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("unrelated token-shaped header: status=%d body=%q, want 200 ok", resp.StatusCode, string(body))
	}
	mu.Lock()
	if gotAuth != "Bearer "+realSecret {
		t.Errorf("upstream Authorization = %q, want %q", gotAuth, "Bearer "+realSecret)
	}
	if gotRequestID != fakeRequestID {
		t.Errorf("upstream X-Request-Id = %q, want %q", gotRequestID, fakeRequestID)
	}
	if upstreamCalled != 1 {
		t.Errorf("upstreamCalled = %d, want 1", upstreamCalled)
	}
	mu.Unlock()

	// 2. When a second configured injection header (X-Api-Key) also carries a
	// forward token, the request is ambiguous and rejected with 403 multiple_tokens.
	reqAmb, err := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+hostPort+"/v1/items", nil)
	if err != nil {
		t.Fatalf("NewRequest ambiguous: %v", err)
	}
	reqAmb.Header.Set("Authorization", "Bearer "+tok)
	reqAmb.Header.Set("X-Api-Key", fakeRequestID)
	respAmb, err := gw.Client().Do(reqAmb)
	if err != nil {
		t.Fatalf("Do ambiguous: %v", err)
	}
	respAmb.Body.Close()
	if respAmb.StatusCode != http.StatusForbidden {
		t.Fatalf("ambiguous configured headers status = %d, want 403", respAmb.StatusCode)
	}
	if !strings.Contains(logBuf.String(), `"reason":"multiple_tokens"`) {
		t.Fatalf("expected multiple_tokens audit reason, got:\n%s", logBuf.String())
	}
	mu.Lock()
	if upstreamCalled != 1 {
		t.Errorf("ambiguous request reached upstream (calls=%d)", upstreamCalled)
	}
	mu.Unlock()
}

// TestInjectTemplateExactMatching verifies that:
//  1. a configured template containing a token-shaped literal plus one {}
//     placeholder accepts its own exact value and substitutes the secret;
//  2. a non-matching value on another configured header (even containing a
//     token-shaped substring) is ignored, while repeated matching values on
//     one configured field are rejected as multiple_tokens (403).
func TestInjectTemplateExactMatching(t *testing.T) {
	var (
		mu             sync.Mutex
		gotKey         string
		upstreamCalled int
	)
	_, origin, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		upstreamCalled++
		gotKey = r.Header.Get("X-Api-Key")
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	hostPort := strings.TrimPrefix(origin, "https://")

	literalTok := tokenPrefix + strings.Repeat("l", 43)
	tok := tokenPrefix + strings.Repeat("a", 43)
	otherTok := tokenPrefix + strings.Repeat("b", 43)
	const realSecret = "real-template-secret"
	injectHeader := "X-Api-Key: " + literalTok + ":{}"

	auth := &staticAuth{
		headers: []bearer.HeaderTemplate{
			{Header: "Authorization", Prefix: "Bearer "},
			{Header: "X-Api-Key", Prefix: literalTok + ":"},
		},
		tokens: map[string]*credservice.TokenAuthResult{
			tok: {
				SessionID:   "sess-tmpl",
				GrantID:     "grant-tmpl",
				SecretName:  "tmpl-api",
				Destination: origin,
				SecretValue: secret.New(realSecret),
				Inject:      secretpolicy.InjectConfig{Header: injectHeader},
				UpstreamCA:  caPEM,
			},
		},
	}

	var logBuf bytes.Buffer
	proxy := NewHandler(auth, auditlog.New(&logBuf, 50))
	defer proxy.CloseIdleConnections()
	gw := httptest.NewServer(enrolled.WithTLSPeer(proxy))
	defer gw.Close()

	// 1. Exact value for a template with a token-shaped literal plus {} must succeed,
	// even when another configured header carries a non-matching token-shaped value.
	req, err := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+hostPort+"/v1/check", nil)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("X-Api-Key", literalTok+":"+tok)
	req.Header.Set("Authorization", "Basic "+otherTok)
	resp, err := gw.Client().Do(req)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("literal-template request = (%d, %q), want (200, ok); log:\n%s", resp.StatusCode, string(body), logBuf.String())
	}
	mu.Lock()
	if gotKey != literalTok+":"+realSecret {
		t.Errorf("upstream X-Api-Key = %q, want %q", gotKey, literalTok+":"+realSecret)
	}
	mu.Unlock()

	// 2. Repeated matching values on the configured field fail closed as multiple_tokens.
	reqDup, err := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+hostPort+"/v1/check", nil)
	if err != nil {
		t.Fatalf("NewRequest dup: %v", err)
	}
	reqDup.Header.Add("X-Api-Key", literalTok+":"+tok)
	reqDup.Header.Add("X-Api-Key", literalTok+":"+otherTok)
	respDup, err := gw.Client().Do(reqDup)
	if err != nil {
		t.Fatalf("Do dup: %v", err)
	}
	respDup.Body.Close()
	if respDup.StatusCode != http.StatusForbidden {
		t.Fatalf("repeated configured field status = %d, want 403", respDup.StatusCode)
	}
	if !strings.Contains(logBuf.String(), `"reason":"multiple_tokens"`) {
		t.Fatalf("expected multiple_tokens audit reason, got:\n%s", logBuf.String())
	}
	mu.Lock()
	if upstreamCalled != 1 {
		t.Errorf("repeated configured field reached upstream (calls=%d)", upstreamCalled)
	}
	mu.Unlock()
}

func TestForwardDenialsOmitUnconfirmedDestination(t *testing.T) {
	const token = "gwd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	const host = "unconfirmed-destination.example.com"
	const approved = "https://approved-destination.example.com"
	auth := &staticAuth{tokens: map[string]*credservice.TokenAuthResult{
		token: {Destination: approved},
	}}

	for _, tc := range []struct {
		name, query, token, reason string
		status                     int
	}{
		{name: "invalid query", query: "?bad=%zz", reason: "invalid_query", status: http.StatusBadRequest},
		{name: "missing token", reason: "missing_token", status: http.StatusUnauthorized},
		{name: "invalid token", token: "gwd_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", reason: "invalid_token", status: http.StatusUnauthorized},
		{name: "mismatch", token: token, reason: "destination_mismatch", status: http.StatusForbidden},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			h := NewHandler(auth, auditlog.New(&out, 10))
			req := httptest.NewRequest(http.MethodGet, "/fwd/https/"+host+"/v1/check"+tc.query, nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rec := httptest.NewRecorder()
			enrolled.WithTLSPeer(h).ServeHTTP(rec, req)
			got := out.String()
			if rec.Code != tc.status || strings.Contains(got, host) || !strings.Contains(got, `"reason":"`+tc.reason+`"`) {
				t.Fatalf("forward denial status=%d audit=%s", rec.Code, got)
			}
			if tc.name == "mismatch" && !strings.Contains(got, `"approved_destination":"`+approved+`"`) {
				t.Fatalf("mismatch lost the approved destination: %s", got)
			}
		})
	}
}

// TestCloudflareRouteAnswersWithoutGrant checks that a request on the
// Cloudflare route without a live bearer (bx cf's placeholder token, or an
// unknown or expired bearer) gets a Cloudflare API error saying how to get a
// grant, which cf prints, while other routes keep their plain refusals.
func TestCloudflareRouteAnswersWithoutGrant(t *testing.T) {
	auth := &staticAuth{cfOrigin: "https://api.cloudflare.example"}
	for _, tc := range []struct {
		name, host, token, reason string
		cloudflare                bool
	}{
		{name: "placeholder", host: "api.cloudflare.example", token: "bx-no-cloudflare-grant", reason: "missing_token", cloudflare: true},
		{name: "no token", host: "api.cloudflare.example", reason: "missing_token", cloudflare: true},
		{name: "unknown bearer", host: "api.cloudflare.example", token: "gwd_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", reason: "invalid_token", cloudflare: true},
		{name: "other route placeholder", host: "api.other.example", token: "bx-no-cloudflare-grant", reason: "missing_token"},
		{name: "other route unknown bearer", host: "api.other.example", token: "gwd_BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB", reason: "invalid_token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			h := NewHandler(auth, auditlog.New(&out, 10))
			req := httptest.NewRequest(http.MethodGet, "/fwd/https/"+tc.host+"/client/v4/zones", nil)
			if tc.token != "" {
				req.Header.Set("Authorization", "Bearer "+tc.token)
			}
			rec := httptest.NewRecorder()
			enrolled.WithTLSPeer(h).ServeHTTP(rec, req)
			if !strings.Contains(out.String(), `"reason":"`+tc.reason+`"`) {
				t.Fatalf("audit = %s", out.String())
			}
			if !tc.cloudflare {
				if rec.Code != http.StatusUnauthorized || rec.Header().Get("Content-Type") == "application/json" {
					t.Fatalf("status=%d body=%q", rec.Code, rec.Body)
				}
				return
			}
			var body struct {
				Success *bool `json:"success"`
				Errors  []struct {
					Code    int    `json:"code"`
					Message string `json:"message"`
				} `json:"errors"`
			}
			if rec.Code != http.StatusForbidden || rec.Header().Get("Content-Type") != "application/json" {
				t.Fatalf("status=%d content type=%q", rec.Code, rec.Header().Get("Content-Type"))
			}
			if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil || body.Success == nil || *body.Success || len(body.Errors) != 1 || body.Errors[0].Code != 10000 {
				t.Fatalf("body %q: %v", rec.Body, err)
			}
			for _, want := range []string{`"bx caps --full"`, `"bx add cloudflare:<scope>=<zone>"`, `"bx add" prints "standing"`, "BX_CLOUDFLARE_GRANT=<scope>@<zone>"} {
				if !strings.Contains(body.Errors[0].Message, want) {
					t.Errorf("message %q lacks %q", body.Errors[0].Message, want)
				}
			}
		})
	}
}

func TestResetTransportsPrunesCachedTransports(t *testing.T) {
	proxy := NewHandler(nil, auditlog.New(io.Discard, 8))
	defer proxy.CloseIdleConnections()

	tr1, err := proxy.transportForCA("", false)
	if err != nil {
		t.Fatal(err)
	}
	tr2, err := proxy.transportForCA("", true)
	if err != nil {
		t.Fatal(err)
	}
	proxy.mu.Lock()
	nBefore := len(proxy.transports)
	proxy.mu.Unlock()
	if nBefore != 2 {
		t.Fatalf("cached transports before reset = %d, want 2", nBefore)
	}

	proxy.ResetTransports()
	proxy.mu.Lock()
	nAfter := len(proxy.transports)
	proxy.mu.Unlock()
	if nAfter != 0 {
		t.Fatalf("cached transports after reset = %d, want 0", nAfter)
	}

	tr1Next, err := proxy.transportForCA("", false)
	if err != nil {
		t.Fatal(err)
	}
	if tr1Next == tr1 || tr1Next == tr2 {
		t.Fatal("transportForCA returned a stale transport after ResetTransports")
	}
}

type reloadRaceAuthorizer struct {
	mu      sync.Mutex
	calls   int
	res     *credservice.TokenAuthResult
	onCheck func()
}

func (a *reloadRaceAuthorizer) IsLocked() bool { return false }

func (*reloadRaceAuthorizer) CloudflareOrigin() string { return "" }

func (a *reloadRaceAuthorizer) InjectionHeaders() []bearer.HeaderTemplate {
	tmpl, err := secretpolicy.ParseHeaderTemplate(a.res.Inject.Header)
	if err != nil {
		return nil
	}
	return []bearer.HeaderTemplate{tmpl}
}

func (a *reloadRaceAuthorizer) AuthorizeToken(_ context.Context, _ string, _ string, _ *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
	a.mu.Lock()
	a.calls++
	n := a.calls
	fn := a.onCheck
	a.mu.Unlock()
	if n == 2 && fn != nil {
		fn()
	}
	cp := *a.res
	return &cp, nil
}

func TestPreReloadRequestDoesNotReinsertRetiredCATransport(t *testing.T) {
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	caPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: upstream.Certificate().Raw,
	}))
	u, err := url.Parse(upstream.URL)
	if err != nil {
		t.Fatal(err)
	}

	rawToken := tokenPrefix + strings.Repeat("a", 43)
	auth := &reloadRaceAuthorizer{
		res: &credservice.TokenAuthResult{
			SessionID:   "sess-1",
			GrantID:     "gr-1",
			Client:      "test-client",
			SecretName:  "api",
			SecretValue: secret.New("real-secret-value"),
			Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			UpstreamCA:  caPEM,
			ExpiresAt:   time.Now().Add(time.Hour),
		},
	}
	proxy := NewHandler(auth, auditlog.New(io.Discard, 16))
	defer proxy.CloseIdleConnections()
	// Simulate a config reload calling ResetTransports immediately after the
	// request's AuthorizeToken recheck read the pre-reload UpstreamCA.
	auth.onCheck = proxy.ResetTransports

	req := httptest.NewRequest(http.MethodGet, "https://gateway.internal/fwd/https/"+u.Host+"/hello", nil)
	req.Header.Set("Authorization", "Bearer "+rawToken)
	w := httptest.NewRecorder()
	proxy.ServeHTTP(w, req)

	if w.Code != http.StatusOK {
		t.Fatalf("ServeHTTP status = %d %q, want 200", w.Code, w.Body.String())
	}
	proxy.mu.Lock()
	cached := len(proxy.transports)
	proxy.mu.Unlock()
	if cached != 0 {
		t.Fatalf("post-reset cached transports = %d, want 0 (retired CA transport must not be reinserted)", cached)
	}
}

// eofOnRevokeBody yields one chunk, then ends the grant from inside the
// blocked Read and reports a clean io.EOF once the proxy closes it. This is
// what an HTTP/1.1 upstream body can return when revocation closes it.
type eofOnRevokeBody struct {
	reads     int
	closeDone func()
	closed    chan struct{}
	closeOnce sync.Once
}

func (b *eofOnRevokeBody) Read(p []byte) (int, error) {
	b.reads++
	if b.reads == 1 {
		return copy(p, "before-revoke\n"), nil
	}
	b.closeDone()
	select {
	case <-b.closed:
	case <-time.After(5 * time.Second):
	}
	return 0, io.EOF
}

func (b *eofOnRevokeBody) Close() error {
	b.closeOnce.Do(func() { close(b.closed) })
	return nil
}

// TestRevokedStreamCleanEOFIsAborted pins that a clean upstream EOF observed
// after the grant ended is treated as an abort: the front stream is cut, not
// ended cleanly, and token_proxy_stream_aborted is logged.
func TestRevokedStreamCleanEOFIsAborted(t *testing.T) {
	const (
		tok        = "gwd_EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
		sessionID  = "sess-eof"
		grantID    = "gr-eof"
		secretName = "eof-secret"
	)
	_, origin, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	hostPort := strings.TrimPrefix(origin, "https://")

	doneCh := make(chan struct{})
	var closeOnce sync.Once
	closeDone := func() { closeOnce.Do(func() { close(doneCh) }) }
	auth := callbackAuth{fn: func(context.Context, string, string, *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
		return &credservice.TokenAuthResult{
			SessionID:   sessionID,
			GrantID:     grantID,
			SecretName:  secretName,
			Destination: origin,
			SecretValue: secret.New("real-secret-value-12345"),
			Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			UpstreamCA:  caPEM,
			Done:        doneCh,
		}, nil
	}}

	log := auditlog.New(io.Discard, 16)
	proxy := NewHandler(auth, log)
	defer proxy.CloseIdleConnections()
	tr, err := proxy.transportForCA(caPEM, false)
	if err != nil {
		t.Fatal(err)
	}
	tr.RegisterProtocol("https", roundTripFunc(func(r *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode:    http.StatusOK,
			Proto:         "HTTP/1.1",
			ProtoMajor:    1,
			ProtoMinor:    1,
			Header:        http.Header{"Content-Type": {"text/plain"}},
			ContentLength: -1,
			Body:          &eofOnRevokeBody{closeDone: closeDone, closed: make(chan struct{})},
			Request:       r,
		}, nil
	}))

	front := httptest.NewServer(enrolled.WithTLSPeer(proxy))
	defer front.Close()
	req, _ := http.NewRequest(http.MethodGet, front.URL+"/fwd/https/"+hostPort+"/watch", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := front.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, readErr := io.ReadAll(resp.Body)
	if string(body) != "before-revoke\n" {
		t.Fatalf("body = %q, want only the pre-revocation chunk", body)
	}
	if !errors.Is(readErr, io.ErrUnexpectedEOF) {
		t.Fatalf("front read error = %v, want %v (stream aborted, not ended cleanly)", readErr, io.ErrUnexpectedEOF)
	}

	var aborted bool
	for _, e := range log.Tail() {
		if e.Message != "token_proxy_stream_aborted" {
			continue
		}
		aborted = true
		wantAttrs := []auditlog.Attr{
			{Key: "reason", Value: "grant_ended"},
			{Key: "session", Value: sessionID},
			{Key: "grant", Value: grantID},
			{Key: "secret_name", Value: secretName},
			{Key: "destination", Value: origin},
			{Key: "method", Value: auditlog.HTTPMethod(http.MethodGet)},
		}
		if e.Level != "WARN" || !slices.Equal(e.Attrs, wantAttrs) {
			t.Fatalf("stream_aborted entry = (%s, %+v), want (WARN, %+v)", e.Level, e.Attrs, wantAttrs)
		}
	}
	if !aborted {
		t.Fatalf("missing token_proxy_stream_aborted audit entry: %+v", log.Tail())
	}
}
