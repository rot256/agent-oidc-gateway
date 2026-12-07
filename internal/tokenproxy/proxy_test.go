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
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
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
				SecretValue: realSecret,
				Inject:      secretpolicy.InjectConfig{Header: "x-api-key: {}"},
				UpstreamCA:  caPEM,
			},
		},
	}

	proxy := NewHandler(auth, log)
	defer proxy.CloseIdleConnections()
	gw := httptest.NewServer(withTestTLSPeer(proxy))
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
				SecretValue: "sk-should-not-connect",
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
	gw := httptest.NewServer(withTestTLSPeer(proxy))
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
					SecretValue: "example-credential",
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
			withTestTLSPeer(proxy).ServeHTTP(rec, req)
			if rec.Code != tc.wantStatus {
				t.Fatalf("status = %d, want %d", rec.Code, tc.wantStatus)
			}
			if rec.Code == http.StatusBadGateway && (rec.Header().Get("X-Upstream") != "" || rec.Body.String() != "upstream partial response not allowed\n") {
				t.Fatalf("unexpected error response: %v %q", rec.Header(), rec.Body.String())
			}
		})
	}
}
