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
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const tokenPrefix = "gwd_"
const tokenLength = 47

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

type oneByteReader struct {
	data []byte
	pos  int
}

func (r *oneByteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	p[0] = r.data[r.pos]
	r.pos++
	return 1, nil
}

func (r *oneByteReader) Close() error { return nil }

func TestTokenScanReader_StreamingBoundaryAndLargeBody(t *testing.T) {
	tok := "gwd_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
	if len(tok) != tokenLength {
		t.Fatalf("test token len = %d, want %d", len(tok), tokenLength)
	}

	// 1. Clean 256 KiB stream read in tiny 7-byte chunks reproduces exact payload.
	clean := bytes.Repeat([]byte("abcdefghij"), 26*1024)
	sr := newTokenScanReader(io.NopCloser(bytes.NewReader(clean)), len(tok), func(b []byte) bool { return bytes.Contains(b, []byte(tok)) }, nil)
	if err := sr.PreScan(preScanLimit); err != nil {
		t.Fatalf("PreScan clean: %v", err)
	}
	var out bytes.Buffer
	buf := make([]byte, 7)
	for {
		n, err := sr.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("Read clean: %v", err)
		}
	}
	if !bytes.Equal(out.Bytes(), clean) {
		t.Fatalf("clean stream mismatch: got %d bytes, want %d", out.Len(), len(clean))
	}

	// 2. Token straddling the preScan boundary (byte preScanLimit-10) is caught
	//    without emitting a single byte of the token.
	var straddle bytes.Buffer
	straddle.Write(bytes.Repeat([]byte("A"), preScanLimit-10))
	straddle.WriteString(tok)
	straddle.Write(bytes.Repeat([]byte("B"), 1024))

	cancelled := false
	sr2 := newTokenScanReader(&oneByteReader{data: straddle.Bytes()}, len(tok), func(b []byte) bool { return bytes.Contains(b, []byte(tok)) }, func() { cancelled = true })
	if err := sr2.PreScan(preScanLimit); err != nil {
		t.Fatalf("PreScan should not fail before token completes: %v", err)
	}
	var emitted bytes.Buffer
	var readErr error
	chunk := make([]byte, 4096)
	for {
		n, err := sr2.Read(chunk)
		if n > 0 {
			emitted.Write(chunk[:n])
		}
		if err != nil {
			readErr = err
			break
		}
	}
	if !errors.Is(readErr, errTokenInBody) || !sr2.Found() || !cancelled {
		t.Fatalf("expected errTokenInBody + Found + cancelled; got err=%v found=%v cancelled=%v", readErr, sr2.Found(), cancelled)
	}
	if emitted.Len() > preScanLimit-10 {
		t.Fatalf("emitted %d bytes, which could include token bytes starting at %d", emitted.Len(), preScanLimit-10)
	}
	if strings.Contains(emitted.String(), "gwd_") {
		t.Fatalf("emitted output leaked token prefix")
	}
}

type staticAuth struct {
	mu     sync.Mutex
	locked bool
	tokens map[string]*credservice.TokenAuthResult
}

func (a *staticAuth) IsLocked() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.locked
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
		gotBodyHasTok  bool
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
		gotBodyHasTok = bytes.Contains(b, []byte(tok))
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

	// 1. Valid header-injected request with a 256 KiB streaming body + extra credential headers stripped.
	payload := bytes.Repeat([]byte("x"), 256<<10)
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(payload)
		_ = pw.Close()
	}()
	req, _ := http.NewRequest(http.MethodPost, gw.URL+"/fwd/https/"+hostPort+"/v1/upload?q=hello", pr)
	req.Header.Set("X-Api-Key", tok)
	req.Header.Set("Authorization", "Bearer attacker")
	req.Header.Set("Cookie", "sid=attacker")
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
	if gotAuthHeader != "" || gotCookie != "" {
		t.Errorf("credential headers were not stripped: auth=%q cookie=%q", gotAuthHeader, gotCookie)
	}
	if gotBodyBytes != len(payload) || gotBodyHasTok {
		t.Errorf("upstream body bytes=%d want %d, hasTok=%v", gotBodyBytes, len(payload), gotBodyHasTok)
	}
	mu.Unlock()

	// 1b. Token placed in query parameter instead of declared header is refused with 403.
	reqQuery, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+hostPort+"/v1/upload?api_key="+tok, nil)
	respQuery, err := gw.Client().Do(reqQuery)
	if err != nil {
		t.Fatalf("Do misplaced query token: %v", err)
	}
	respQuery.Body.Close()
	if respQuery.StatusCode != http.StatusForbidden {
		t.Fatalf("query token status = %d, want 403", respQuery.StatusCode)
	}

	// 2. Large streaming body with token past 128 KiB is aborted mid-stream; upstream never receives token.
	prBad, pwBad := io.Pipe()
	go func() {
		_, _ = pwBad.Write(bytes.Repeat([]byte("y"), 128<<10))
		_, _ = pwBad.Write([]byte(tok))
		_, _ = pwBad.Write(bytes.Repeat([]byte("z"), 64<<10))
		_ = pwBad.Close()
	}()
	reqBad, _ := http.NewRequest(http.MethodPost, gw.URL+"/fwd/https/"+hostPort+"/v1/upload", prBad)
	reqBad.Header.Set("X-Api-Key", tok)
	respBad, err := gw.Client().Do(reqBad)
	if err != nil {
		t.Fatalf("Do large bad body: %v", err)
	}
	respBad.Body.Close()
	if respBad.StatusCode != http.StatusForbidden {
		t.Fatalf("large body with token status = %d, want 403", respBad.StatusCode)
	}
	mu.Lock()
	if gotBodyHasTok {
		t.Fatalf("upstream received token bytes from aborted streaming body")
	}
	mu.Unlock()

	// 3. Redirect is returned as-is without following.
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

func TestHandlerDisallowsByteRanges(t *testing.T) {
	const tok = "gwd_AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	for _, tc := range []struct {
		name       string
		status     int
		header     string
		value      string
		wantStatus int
	}{
		{"ordinary response", 200, "Content-Type", "application/json", 200},
		{"partial status", 206, "Content-Type", "application/json", 502},
		{"content range", 200, "Content-Range", "bytes 0-1/4", 502},
		{"empty content range", 200, "Content-Range", "", 502},
		{"multipart", 200, "Content-Type", "Multipart/ByteRanges; boundary=example", 502},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, origin, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if len(r.Header.Values("Range")) != 0 || len(r.Header.Values("If-Range")) != 0 {
					t.Error("range headers reached upstream")
				}
				w.Header().Set("X-Upstream", "example")
				w.Header().Set(tc.header, tc.value)
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, `{"ok":true}`)
			}))
			auth := &staticAuth{tokens: map[string]*credservice.TokenAuthResult{
				tok: {
					Destination: origin,
					SecretValue: secret.New("example-credential"),
					Inject:      secretpolicy.InjectConfig{Header: "X-Api-Key: {}"},
					UpstreamCA:  caPEM,
				},
			}}
			proxy := NewHandler(auth, nil)
			defer proxy.CloseIdleConnections()

			req := httptest.NewRequest(http.MethodGet, "/fwd/https/"+strings.TrimPrefix(origin, "https://")+"/v1/check", nil)
			req.Header.Set("X-Api-Key", tok)
			req.Header.Set("Range", "bytes=0-1")
			req.Header.Set("If-Range", `"example"`)
			rec := httptest.NewRecorder()
			enrolled.WithTLSPeer(proxy).ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if rec.Code == http.StatusBadGateway && (rec.Header().Get("X-Upstream") != "" || rec.Body.String() != "upstream partial response not allowed\n") {
				t.Fatalf("unexpected error response: %v %q", rec.Header(), rec.Body.String())
			}
		})
	}
}

type errBodyReader struct{}

func (errBodyReader) Read([]byte) (int, error) { return 0, errors.New("read failed") }
func (errBodyReader) Close() error             { return nil }

type revokeOnReadBody struct{ closeDone func() }

func (b revokeOnReadBody) Read([]byte) (int, error) {
	b.closeDone()
	return 0, errors.New("read aborted")
}
func (revokeOnReadBody) Close() error { return nil }

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type callbackAuth struct {
	fn func(ctx context.Context, rawToken, requestedDest string, selected *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error)
}

func (a callbackAuth) IsLocked() bool { return false }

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
		case "/partial":
			w.Header().Set("Content-Range", "bytes 0-1/4")
			w.WriteHeader(http.StatusPartialContent)
		case "/encoding":
			w.Header().Set("Content-Encoding", "br")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("compressed"))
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
	streamTokenBody := append(bytes.Repeat([]byte("a"), preScanLimit+1024), []byte(tok)...)

	cases := []struct {
		name              string
		method            string
		dest              string
		target            string
		body              io.Reader
		revokeOnBodyRead  bool
		contentLen        int64
		headers           map[string]string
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
			name: "prescan_token_in_body", method: http.MethodPost, body: strings.NewReader("payload " + tok),
			wantReason: "token_in_body", wantStatus: http.StatusForbidden, wantBody: "token not allowed in request body\n",
		},
		{
			name: "prescan_grant_ended", method: http.MethodPost, revokeOnBodyRead: true, contentLen: 16,
			wantReason: "grant_ended", wantStatus: http.StatusForbidden, wantBody: "access denied\n",
		},
		{
			name: "prescan_body_read_error", method: http.MethodPost, body: errBodyReader{}, contentLen: 16,
			wantReason: "body_read_error", wantStatus: http.StatusBadRequest, wantBody: "failed to read request body\n",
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
			name: "roundtrip_token_in_body", method: http.MethodPost, body: bytes.NewReader(streamTokenBody),
			wantReason: "token_in_body", wantStatus: http.StatusForbidden, wantBody: "token not allowed in request body\n",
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
			name: "post_roundtrip_token_in_body", method: http.MethodPost, body: bytes.NewReader(streamTokenBody),
			roundTrip: func(r *http.Request, _ func()) (*http.Response, error) {
				_, _ = io.Copy(io.Discard, r.Body)
				return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: http.NoBody}, nil
			},
			wantReason: "token_in_body", wantStatus: http.StatusForbidden, wantBody: "token not allowed in request body\n",
		},
		{
			name: "partial_response", target: "/fwd/https/" + hostPort + "/partial",
			wantReason: "partial_response", wantStatus: http.StatusBadGateway, wantBody: "upstream partial response not allowed\n",
		},
		{
			name: "unsupported_content_encoding", target: "/fwd/https/" + hostPort + "/encoding",
			wantReason: "unsupported_content_encoding", wantStatus: http.StatusBadGateway, wantBody: "unsupported upstream content encoding\n",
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

			var body io.Reader
			if tc.revokeOnBodyRead {
				body = revokeOnReadBody{closeDone: closeDone}
			} else if tc.body != nil {
				if br, ok := tc.body.(*bytes.Reader); ok {
					_, _ = br.Seek(0, io.SeekStart)
				}
				body = tc.body
			}
			req := httptest.NewRequest(http.MethodGet, target, body)
			req.Method = method
			if tc.contentLen > 0 {
				req.ContentLength = tc.contentLen
			}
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
				{Key: "method", Value: safeLogMethod(method)},
				{Key: "status", Value: strconv.Itoa(tc.wantStatus)},
			}
			if !slices.Equal(entry.Attrs, wantAttrs) {
				t.Fatalf("audit attrs = %+v, want %+v", entry.Attrs, wantAttrs)
			}
		})
	}
}
