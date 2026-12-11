package tokenproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha1"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/tcptest"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const wsAcceptGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func computeWebSocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + wsAcceptGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func indentLines(s, prefix string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i := range lines {
		lines[i] = prefix + lines[i]
	}
	return strings.Join(lines, "\n")
}

func testSSHKeyPEM(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	blk, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(blk))
}

// certReloader writes cert to a temporary directory and loads it the way the
// gateway loads its served certificates.
func certReloader(t *testing.T, cert tls.Certificate) *tlsutil.CertReloader {
	t.Helper()
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	reloader, err := tlsutil.NewCertReloader(certPath, keyPath)
	if err != nil {
		t.Fatalf("NewCertReloader: %v", err)
	}
	return reloader
}

func issueGatewayTLS(t *testing.T, dnsName string) (leaf tls.Certificate, caPool *x509.CertPool) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "test-gateway-ca"},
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
		SerialNumber:          big.NewInt(101),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{dnsName},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}

	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	return tls.Certificate{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafKey,
	}, pool
}

func startUpgradeUpstreamTLS(t *testing.T, handler http.Handler) (srv *httptest.Server, origin string, caPEM string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(200),
		Subject:               pkix.Name{CommonName: "test-cluster-ca"},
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
		SerialNumber:          big.NewInt(201),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost", "cluster.example.internal"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}

	srv = httptest.NewUnstartedServer(handler)
	// Enable HTTP/2 on the upstream server (like a real kube-apiserver) to prove
	// the token proxy forces HTTP/1.1 when forwarding Upgrade requests.
	srv.EnableHTTP2 = true
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}},
		NextProtos: []string{"h2", "http/1.1"},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv, srv.URL, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

func dialRawUpgrade(t *testing.T, addr string, tlsCfg *tls.Config, rawReq string) (net.Conn, *bufio.Reader, *http.Response) {
	t.Helper()
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, tlsCfg)
	if err != nil {
		t.Fatalf("tls.Dial(%s): %v", addr, err)
	}
	if _, err := io.WriteString(conn, rawReq); err != nil {
		_ = conn.Close()
		t.Fatalf("write raw upgrade request: %v", err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		_ = conn.Close()
		t.Fatalf("read upgrade response: %v", err)
	}
	return conn, br, resp
}

func TestUpgrade_EndToEnd(t *testing.T) {
	const realSecret = "k8s-real-cluster-bearer-secret-xyz"

	var (
		upstreamHits        atomic.Int32
		observedHeaders     = make(chan http.Header, 16)
		upstreamClosedCh    = make(chan struct{}, 8)
		upstreamHijackCount atomic.Int32
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/namespaces/default/pods/demo/exec", func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+realSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		for k, vals := range r.Header {
			for _, v := range vals {
				if strings.Contains(v, "gwd_") {
					http.Error(w, "upstream saw gwd_ token in "+k, http.StatusInternalServerError)
					return
				}
			}
		}
		observedHeaders <- r.Header.Clone()

		proto := r.Header.Get("Upgrade")
		switch {
		case strings.EqualFold(proto, "websocket"):
			key := r.Header.Get("Sec-WebSocket-Key")
			rc := http.NewResponseController(w)
			conn, brw, err := rc.Hijack()
			if err != nil {
				http.Error(w, "hijack failed", http.StatusInternalServerError)
				return
			}
			upstreamHijackCount.Add(1)
			defer func() {
				_ = conn.Close()
				upstreamClosedCh <- struct{}{}
			}()

			hdr := http.Header{}
			hdr.Set("Connection", "Upgrade")
			hdr.Set("Upgrade", "websocket")
			if key != "" {
				hdr.Set("Sec-WebSocket-Accept", computeWebSocketAccept(key))
			}
			if sp := r.Header.Get("Sec-WebSocket-Protocol"); sp != "" {
				hdr.Set("Sec-WebSocket-Protocol", sp)
			}
			if ext := r.Header.Get("Sec-WebSocket-Extensions"); ext != "" {
				hdr.Set("Sec-WebSocket-Extensions", ext)
			}
			resp := &http.Response{
				StatusCode: http.StatusSwitchingProtocols,
				ProtoMajor: 1,
				ProtoMinor: 1,
				Header:     hdr,
			}
			if err := resp.Write(brw); err != nil {
				return
			}
			if err := brw.Flush(); err != nil {
				return
			}
			for {
				payload, err := readTestMaskedFrame(brw.Reader)
				if err != nil {
					return
				}
				if string(payload) == "fragmented" {
					_, _ = writeTestWebSocketFrame(conn, 2, false, []byte("part-one:"))
					_, _ = writeTestWebSocketFrame(conn, 0, true, []byte("part-two"))
				} else if _, err := writeTestWebSocketFrame(conn, 2, true, payload); err != nil {
					return
				}
			}

		default:
			http.Error(w, "unsupported upgrade", http.StatusBadRequest)
		}
	})
	mux.HandleFunc("/api/v1/no-upgrade", func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		if r.Header.Get("Authorization") != "Bearer "+realSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"kind":"Status","status":"Success"}`))
	})

	_, upstreamOrigin, upstreamCAPEM := startUpgradeUpstreamTLS(t, mux)
	upstreamHostPort := strings.TrimPrefix(upstreamOrigin, "https://")

	sshKey := testSSHKeyPEM(t)
	cfgYAML := []byte(fmt.Sprintf(`instance: gw1
listen:
  addr: 127.0.0.1:0
  cert: /tmp/agent.crt
  key: /tmp/agent.key
status_page:
  addr: 127.0.0.1:0
  cert: /tmp/status.crt
  key: /tmp/status.key
  base_url: https://status.internal
idp:
  issuer: https://idp.example.com
  client_id: gateway-gw1-ui
clients:
  test-agent:
    token_hash: "%s"
credential_groups:
  cluster-access:
    - "token:use cluster-api"
    - "token:use plain-api"
    - "token:use short-cluster-api"
access:
  "gateway:sessions": ["user:approver-1"]
  "gateway:revoke": ["user:approver-1"]
  cluster-access: ["user:approver-1"]
lifetimes:
  access: 12h
github:
  token: ghp_test
  ssh_key: |
%s
  host_keys: ["ssh-ed25519 AAAA"]
  identity: { name: Owner, email: owner@example.com }
secrets:
  cluster-api:
    value: %s
    destinations:
      - origin: %s
        ca: |
%s
    inject:
      header: "Authorization: Bearer {}"
    upgrade: true
  plain-api:
    value: %s
    destinations:
      - origin: %s
        ca: |
%s
    inject:
      header: "Authorization: Bearer {}"
  short-cluster-api:
    value: %s
    destinations:
      - origin: %s
        ca: |
%s
    inject:
      header: "Authorization: Bearer {}"
    upgrade: true
`,
		config.HashClientToken("gwc_upgrade_test_client_token"),
		indentLines(sshKey, "    "),
		realSecret, upstreamOrigin, indentLines(upstreamCAPEM, "          "),
		realSecret, upstreamOrigin, indentLines(upstreamCAPEM, "          "),
		realSecret, upstreamOrigin, indentLines(upstreamCAPEM, "          "),
	))

	cfg, err := config.ParseStrict(cfgYAML)
	if err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}

	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 200)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	auth := &fixtureAuthority{svc: svc}
	proxy := NewHandler(auth, log)
	defer proxy.CloseIdleConnections()

	agentCert, agentCA := issueGatewayTLS(t, "gateway.internal")
	agentLn, err := tlsutil.WrapWithReloaderLimit(tcptest.Listen(t), certReloader(t, agentCert), 0)
	if err != nil {
		t.Fatalf("tlsutil.WrapWithReloaderLimit: %v", err)
	}
	muxGW := http.NewServeMux()
	muxGW.Handle("/fwd/", proxy)
	agentSrv := &http.Server{
		Handler:           muxGW,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      16 * time.Minute,
	}
	go func() { _ = agentSrv.Serve(agentLn) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = agentSrv.Shutdown(ctx)
	})

	gwAddr := agentLn.Addr().String()
	clientTLS := tlsutil.GatewayClientConfig("gateway.internal", agentCA)
	ctx := context.Background()

	// Helper: Bind a fixture credential to an approved enrollment.
	mintToken := func(secretName string) (identity credservice.Identity, sessionID, grantID, token string) {
		t.Helper()
		lifetime := ""
		noRefresh := false
		if secretName == "short-cluster-api" {
			lifetime = "250ms"
		}
		identity = auth.admit(t)
		reqRes, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity,

			Lifetime: lifetime, Refresh: &noRefresh,
			Pairs: []credservice.PairInput{
				{Permission: "token:use", Target: secretName + "@" + upstreamOrigin},
			},
		})
		if err != nil {
			t.Fatalf("RequestAccess(%s): %v", secretName, err)
		}
		view, err := svc.ApprovePageView(ctx, reqRes.RequestID)
		if err != nil {
			t.Fatalf("ApprovePageView(%s): %v", secretName, err)
		}
		approveRes, err := svc.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), reqRes.RequestID, "approver-1", nil)
		if err != nil {
			t.Fatalf("ApproveRequest(%s): %v", secretName, err)
		}
		return identity, reqRes.SessionID, approveRes.GrantID, auth.bind(identity, secretName, upstreamOrigin)
	}

	// Verify capabilities() reports upgrade=true only for upgrade-enabled secrets.
	caps, err := svc.Capabilities(ctx, auth.admit(t))
	if err != nil {
		t.Fatalf("Capabilities: %v", err)
	}
	upgradeBySecret := make(map[string]bool, len(caps.Secrets))
	for _, s := range caps.Secrets {
		upgradeBySecret[s.Name] = s.Upgrade
	}
	if !upgradeBySecret["cluster-api"] || upgradeBySecret["plain-api"] {
		t.Fatalf("unexpected capabilities upgrade flags: %+v", upgradeBySecret)
	}

	// 1. WebSocket-style Upgrade (101 Switching Protocols): bytes flow both ways,
	//    upstream sees real secret (never gwd_), other headers pass through, pipelined bytes preserved.
	_, sessID1, grantID1, clusterTok := mintToken("cluster-api")
	wsKey := "dGhlIHNhbXBsZSBub25jZQ=="
	rawWSReq := fmt.Sprintf(
		"GET /fwd/https/%s/api/v1/namespaces/default/pods/demo/exec?command=id HTTP/1.1\r\n"+
			"Host: gateway.internal\r\n"+
			"Authorization: Bearer %s\r\n"+
			"Connection: keep-alive, Upgrade\r\n"+
			"Upgrade: websocket\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Sec-WebSocket-Key: %s\r\n"+
			"Sec-WebSocket-Protocol: v5.channel.k8s.io\r\n"+
			"Sec-WebSocket-Extensions: permessage-deflate\r\n"+
			"Cookie: sid=agent\r\n"+
			"X-Api-Key: agent-key\r\n"+
			"\r\n%s",
		upstreamHostPort, clusterTok, wsKey, testMaskedFrame("pipelined-hello|"),
	)
	conn1, br1, resp1 := dialRawUpgrade(t, gwAddr, clientTLS, rawWSReq)
	if resp1.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("ws upgrade status = %d, want 101", resp1.StatusCode)
	}
	if !strings.EqualFold(resp1.Header.Get("Upgrade"), "websocket") ||
		!strings.EqualFold(resp1.Header.Get("Connection"), "Upgrade") ||
		resp1.Header.Get("Sec-WebSocket-Accept") != computeWebSocketAccept(wsKey) ||
		resp1.Header.Get("Sec-WebSocket-Protocol") != "v5.channel.k8s.io" {
		t.Fatalf("unexpected 101 headers: %+v", resp1.Header)
	}

	gotHdr := <-observedHeaders
	if gotHdr.Get("Authorization") != "Bearer "+realSecret {
		t.Fatalf("upstream Authorization = %q, want Bearer <realSecret>", gotHdr.Get("Authorization"))
	}
	if gotHdr.Get("Cookie") != "sid=agent" || gotHdr.Get("X-Api-Key") != "agent-key" {
		t.Fatalf("agent headers not passed through: cookie=%q x-api-key=%q", gotHdr.Get("Cookie"), gotHdr.Get("X-Api-Key"))
	}
	if n := len(gotHdr.Values("Authorization")); n != 1 {
		t.Fatalf("upstream Authorization values = %d, want only the injected one", n)
	}

	if gotHdr.Get("Sec-WebSocket-Extensions") != "permessage-deflate" {
		t.Fatalf("upstream Sec-WebSocket-Extensions = %q, want permessage-deflate", gotHdr.Get("Sec-WebSocket-Extensions"))
	}
	if resp1.Header.Get("Sec-WebSocket-Extensions") != "permessage-deflate" {
		t.Fatalf("101 Sec-WebSocket-Extensions = %q, want permessage-deflate", resp1.Header.Get("Sec-WebSocket-Extensions"))
	}

	// Read back pipelined payload first, then exchange additional bidirectional messages.
	if got := readTestWebSocketMessage(t, br1); got != "pipelined-hello|" {
		t.Fatalf("pipelined echo = %q", got)
	}
	for _, msg := range []string{"frame-one-from-agent", "frame-two-from-agent"} {
		if _, err := io.WriteString(conn1, testMaskedFrame(msg)); err != nil {
			t.Fatalf("write %q: %v", msg, err)
		}
		if got := readTestWebSocketMessage(t, br1); got != msg {
			t.Fatalf("echo = %q, want %q", got, msg)
		}
	}
	if _, err := io.WriteString(conn1, testMaskedFrame("fragmented")); err != nil {
		t.Fatal(err)
	}
	if got := readTestWebSocketMessage(t, br1); got != "part-one:part-two" {
		t.Fatalf("fragmented message = %q, want part-one:part-two", got)
	}
	_ = conn1.Close()
	select {
	case <-upstreamClosedCh:
	case <-time.After(2 * time.Second):
		t.Fatalf("upstream upgraded connection did not close after client closed")
	}

	// 2. Non-WebSocket offers, including a mixed offer, never reach upstream.
	for _, offer := range []string{"SPDY/3.1", "h2c", "custom", "websocket, h2c", "webſocket"} {
		before := upstreamHits.Load()
		req := strings.Replace(rawWSReq, "Upgrade: websocket", "Upgrade: "+offer, 1)
		c, _, resp := dialRawUpgrade(t, gwAddr, clientTLS, req)
		_ = resp.Body.Close()
		_ = c.Close()
		if resp.StatusCode != http.StatusBadRequest || upstreamHits.Load() != before {
			t.Fatalf("offer %q status = %d or reached upstream", offer, resp.StatusCode)
		}
	}

	// 3. With upgrade: false, upgrade request is refused with 403 before reaching upstream.
	_, _, _, plainTok := mintToken("plain-api")
	hitsBefore := upstreamHits.Load()
	rawDeniedReq := fmt.Sprintf(
		"GET /fwd/https/%s/api/v1/namespaces/default/pods/demo/exec HTTP/1.1\r\n"+
			"Host: gateway.internal\r\n"+
			"Authorization: Bearer %s\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: websocket\r\n"+
			"\r\n",
		upstreamHostPort, plainTok,
	)
	connDenied, _, respDenied := dialRawUpgrade(t, gwAddr, clientTLS, rawDeniedReq)
	respDenied.Body.Close()
	_ = connDenied.Close()
	if respDenied.StatusCode != http.StatusForbidden {
		t.Fatalf("upgrade:false status = %d, want 403", respDenied.StatusCode)
	}
	if upstreamHits.Load() != hitsBefore {
		t.Fatalf("upstream should not be dialed when upgrade is false")
	}

	// 4. Token in the wrong place is refused before any upgrade (no upstream hit).
	misplacedCases := []struct {
		name       string
		raw        string
		wantStatus int
	}{
		{
			name: "unconfigured header",
			raw: fmt.Sprintf(
				"GET /fwd/https/%s/api/v1/namespaces/default/pods/demo/exec HTTP/1.1\r\n"+
					"Host: gateway.internal\r\n"+
					"X-Custom-Token: Bearer %s\r\n"+
					"Connection: Upgrade\r\n"+
					"Upgrade: websocket\r\n"+
					"\r\n",
				upstreamHostPort, clusterTok,
			),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "wrong format in configured header",
			raw: fmt.Sprintf(
				"GET /fwd/https/%s/api/v1/namespaces/default/pods/demo/exec HTTP/1.1\r\n"+
					"Host: gateway.internal\r\n"+
					"Authorization: Token %s\r\n"+
					"Connection: Upgrade\r\n"+
					"Upgrade: websocket\r\n"+
					"\r\n",
				upstreamHostPort, clusterTok,
			),
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "duplicated configured header",
			raw: fmt.Sprintf(
				"GET /fwd/https/%s/api/v1/namespaces/default/pods/demo/exec HTTP/1.1\r\n"+
					"Host: gateway.internal\r\n"+
					"Authorization: Bearer %s\r\n"+
					"Authorization: Bearer %s\r\n"+
					"Connection: Upgrade\r\n"+
					"Upgrade: websocket\r\n"+
					"\r\n",
				upstreamHostPort, clusterTok, clusterTok,
			),
			wantStatus: http.StatusForbidden,
		},
	}
	hitsBefore = upstreamHits.Load()
	for _, tc := range misplacedCases {
		c, _, r := dialRawUpgrade(t, gwAddr, clientTLS, tc.raw)
		r.Body.Close()
		_ = c.Close()
		if r.StatusCode != tc.wantStatus {
			t.Fatalf("misplaced token (%s) status = %d, want %d", tc.name, r.StatusCode, tc.wantStatus)
		}
	}
	if upstreamHits.Load() != hitsBefore {
		t.Fatalf("upstream should never be reached for misplaced tokens during upgrade")
	}

	// 5. Upstream answering 200 instead of 101 is passed back without splicing.
	hijacksBefore := upstreamHijackCount.Load()
	raw200Req := fmt.Sprintf(
		"GET /fwd/https/%s/api/v1/no-upgrade HTTP/1.1\r\n"+
			"Host: gateway.internal\r\n"+
			"Authorization: Bearer %s\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: websocket\r\n"+
			"\r\n",
		upstreamHostPort, clusterTok,
	)
	conn200, _, resp200 := dialRawUpgrade(t, gwAddr, clientTLS, raw200Req)
	body200, err := io.ReadAll(resp200.Body)
	resp200.Body.Close()
	_ = conn200.Close()
	if err != nil {
		t.Fatalf("read 200 body: %v", err)
	}
	if resp200.StatusCode != http.StatusOK {
		t.Fatalf("non-101 upstream status = %d, want 200", resp200.StatusCode)
	}
	if string(body200) != `{"kind":"Status","status":"Success"}` {
		t.Fatalf("non-101 upstream body = %q", string(body200))
	}
	if resp200.Header.Get("Upgrade") != "" {
		t.Fatalf("non-101 response should not carry Upgrade header: %q", resp200.Header.Get("Upgrade"))
	}
	if upstreamHijackCount.Load() != hijacksBefore {
		t.Fatalf("non-101 response unexpectedly hijacked")
	}

	// 6. Revoking the grant closes a live spliced connection promptly.
	rawRevokeReq := fmt.Sprintf(
		"GET /fwd/https/%s/api/v1/namespaces/default/pods/demo/exec HTTP/1.1\r\n"+
			"Host: gateway.internal\r\n"+
			"Authorization: Bearer %s\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: websocket\r\n"+
			"Sec-WebSocket-Version: 13\r\n"+
			"Sec-WebSocket-Key: %s\r\n"+
			"\r\n",
		upstreamHostPort, clusterTok, wsKey,
	)

	connRev, brRev, respRev := dialRawUpgrade(t, gwAddr, clientTLS, rawRevokeReq)
	defer connRev.Close()
	if respRev.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("revoke test upgrade status = %d, want 101", respRev.StatusCode)
	}
	<-observedHeaders
	if _, err := io.WriteString(connRev, testMaskedFrame("ping")); err != nil {
		t.Fatalf("write ping: %v", err)
	}
	if got := readTestWebSocketMessage(t, brRev); got != "ping" {
		t.Fatalf("read pong: got=%q", got)
	}

	// Revoke the grant while the spliced connection is live and idle.
	revokeDone := make(chan error, 1)
	go func() {
		var tmp [16]byte
		_, rerr := brRev.Read(tmp[:])
		revokeDone <- rerr
	}()
	if err := svc.RevokeGrant(ctx, sessID1, grantID1, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	select {
	case rerr := <-revokeDone:
		if rerr == nil {
			t.Fatalf("expected error/EOF on revoked spliced connection")
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("revoking grant did not close live spliced connection promptly")
	}
	select {
	case <-upstreamClosedCh:
	case <-time.After(1 * time.Second):
		t.Fatalf("revoking grant did not close upstream spliced connection promptly")
	}

	// 7. Ending the session (ReleaseAccess) closes a live spliced connection promptly.
	identity2, _, _, tok2 := mintToken("cluster-api")
	rawReleaseReq := fmt.Sprintf(
		"GET /fwd/https/%s/api/v1/namespaces/default/pods/demo/exec HTTP/1.1\r\n"+
			"Host: gateway.internal\r\n"+
			"Authorization: Bearer %s\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: websocket\r\n"+
			"Sec-WebSocket-Key: %s\r\n"+
			"\r\n",
		upstreamHostPort, tok2, wsKey,
	)
	connRel, brRel, respRel := dialRawUpgrade(t, gwAddr, clientTLS, rawReleaseReq)
	defer connRel.Close()
	if respRel.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("release test upgrade status = %d, want 101", respRel.StatusCode)
	}
	<-observedHeaders
	releaseDone := make(chan error, 1)
	go func() {
		var tmp [16]byte
		_, rerr := brRel.Read(tmp[:])
		releaseDone <- rerr
	}()
	if err := svc.ReleaseAccess(ctx, identity2); err != nil {
		t.Fatalf("ReleaseAccess: %v", err)
	}
	select {
	case rerr := <-releaseDone:
		if rerr == nil {
			t.Fatalf("expected error/EOF on released session spliced connection")
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("ending session did not close live spliced connection promptly")
	}
	select {
	case <-upstreamClosedCh:
	case <-time.After(1 * time.Second):
		t.Fatalf("ending session did not close upstream spliced connection promptly")
	}

	// 8. Grant expiry closes a live spliced connection promptly.
	_, _, _, shortTok := mintToken("short-cluster-api")
	rawExpReq := fmt.Sprintf(
		"GET /fwd/https/%s/api/v1/namespaces/default/pods/demo/exec HTTP/1.1\r\n"+
			"Host: gateway.internal\r\n"+
			"Authorization: Bearer %s\r\n"+
			"Connection: Upgrade\r\n"+
			"Upgrade: websocket\r\n"+
			"Sec-WebSocket-Key: %s\r\n"+
			"\r\n",
		upstreamHostPort, shortTok, wsKey,
	)
	connExp, brExp, respExp := dialRawUpgrade(t, gwAddr, clientTLS, rawExpReq)
	defer connExp.Close()
	if respExp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expiry test upgrade status = %d, want 101", respExp.StatusCode)
	}
	<-observedHeaders
	expDone := make(chan error, 1)
	go func() {
		var tmp [16]byte
		_, rerr := brExp.Read(tmp[:])
		expDone <- rerr
	}()
	select {
	case rerr := <-expDone:
		if rerr == nil {
			t.Fatalf("expected error/EOF on expired grant spliced connection")
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("grant expiry did not close live spliced connection promptly")
	}
	select {
	case <-upstreamClosedCh:
	case <-time.After(1 * time.Second):
		t.Fatalf("grant expiry did not close upstream spliced connection promptly")
	}

	// 9. Verify audit logs record protocol, duration, bytes, and NEVER leak tokens or secrets.
	// Wait briefly for the final upgrade-closed log line to flush.
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(logBuf.String(), `"close_reason":"grant_expired"`) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	logs := logBuf.String()
	for _, want := range []string{
		`"msg":"token_proxy_upgrade"`,
		`"msg":"token_proxy_upgrade_closed"`,
		`"protocol":"websocket"`,
		`"duration_ms":`,
		`"bytes_in":`,
		`"bytes_out":`,
		`"bytes":`,
		`"reason":"upgrade_not_allowed"`,
		`"close_reason":"grant_ended"`,
		`"close_reason":"grant_expired"`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("audit log missing %s:\n%s", want, logs)
		}
	}
	for _, secret := range []string{realSecret, clusterTok, plainTok, tok2, shortTok} {
		if strings.Contains(logs, secret) {
			t.Fatalf("audit log leaked token or secret %q:\n%s", secret, logs)
		}
	}
}

func TestUpgrade_SecurityEdgeCases(t *testing.T) {
	const (
		tokNoCA     = "gwd_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
		tokMismatch = "gwd_DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD"
		tokBadProto = "gwd_EEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEEE"
		tokWrongCA  = "gwd_FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF"
	)

	var (
		mu              sync.Mutex
		badUpstreamHits int
	)
	_, origin, goodCAPEM := startUpgradeUpstreamTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad-proto" {
			rc := http.NewResponseController(w)
			conn, brw, err := rc.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = io.WriteString(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: different-proto\r\n\r\n")
			_ = brw.Flush()
			return
		}
		mu.Lock()
		badUpstreamHits++
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(origin, "https://"))
	rebindOrigin := "https://private-rebind.example.com:" + port
	hostPort := strings.TrimPrefix(origin, "https://")

	// Generate an unrelated CA PEM that will NOT verify the upstream server.
	_, _, wrongCAPEM := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))

	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 100)
	auth := &staticAuth{
		tokens: map[string]*credservice.TokenAuthResult{
			tokNoCA: {
				SessionID:   "s1",
				GrantID:     "g1",
				SecretName:  "pub-ws",
				Destination: rebindOrigin,
				SecretValue: secret.New("sec-1"),
				Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
				Upgrade:     true,
				UpstreamCA:  "", // no CA => must enforce public IP
			},
			tokMismatch: {
				SessionID:   "s2",
				GrantID:     "g2",
				SecretName:  "other-ws",
				Destination: "https://other.example.com",
				SecretValue: secret.New("sec-2"),
				Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
				Upgrade:     true,
				UpstreamCA:  goodCAPEM,
			},
			tokBadProto: {
				SessionID:   "s3",
				GrantID:     "g3",
				SecretName:  "badproto-ws",
				Destination: origin,
				SecretValue: secret.New("sec-3"),
				Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
				Upgrade:     true,
				UpstreamCA:  goodCAPEM,
			},
			tokWrongCA: {
				SessionID:   "s4",
				GrantID:     "g4",
				SecretName:  "wrongca-ws",
				Destination: origin,
				SecretValue: secret.New("sec-4"),
				Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
				Upgrade:     true,
				UpstreamCA:  wrongCAPEM,
			},
		},
	}

	proxy := NewHandler(auth, log, WithResolver(staticResolver{
		hosts: map[string][]net.IPAddr{
			"private-rebind.example.com": {{IP: net.ParseIP("127.0.0.1")}},
		},
	}))
	defer proxy.CloseIdleConnections()

	gw := httptest.NewServer(enrolled.WithTLSPeer(proxy))
	defer gw.Close()
	gwAddr := strings.TrimPrefix(gw.URL, "http://")

	sendRawHTTP := func(raw string) *http.Response {
		t.Helper()
		c, err := net.DialTimeout("tcp", gwAddr, 5*time.Second)
		if err != nil {
			t.Fatalf("dial %s: %v", gwAddr, err)
		}
		defer c.Close()
		if _, err := io.WriteString(c, raw); err != nil {
			t.Fatalf("write: %v", err)
		}
		resp, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			t.Fatalf("read response: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		resp.Body.Close()
		return resp
	}

	// 1. Private address without CA is refused with 403 even with upgrade: true.
	r1 := sendRawHTTP(fmt.Sprintf(
		"GET /fwd/https/private-rebind.example.com:%s/ws HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		port, tokNoCA,
	))
	if r1.StatusCode != http.StatusForbidden {
		t.Fatalf("private IP upgrade without CA = %d, want 403", r1.StatusCode)
	}

	// 2. Destination mismatch on upgrade is refused with 403 and alerts.
	r2 := sendRawHTTP(fmt.Sprintf(
		"GET /fwd/https/%s/ws HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		hostPort, tokMismatch,
	))
	if r2.StatusCode != http.StatusForbidden {
		t.Fatalf("destination mismatch upgrade = %d, want 403", r2.StatusCode)
	}

	// 3. Wrong pinned CA fails TLS verification with 502.
	r3 := sendRawHTTP(fmt.Sprintf(
		"GET /fwd/https/%s/ws HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		hostPort, tokWrongCA,
	))
	if r3.StatusCode != http.StatusBadGateway {
		t.Fatalf("wrong pinned CA upgrade = %d, want 502", r3.StatusCode)
	}

	// 4. Upstream answering 101 with a different protocol than requested is refused with 502.
	r4 := sendRawHTTP(fmt.Sprintf(
		"GET /fwd/https/%s/bad-proto HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		hostPort, tokBadProto,
	))
	if r4.StatusCode != http.StatusBadGateway {
		t.Fatalf("mismatched 101 protocol = %d, want 502", r4.StatusCode)
	}

	// 5. Malformed Upgrade header (missing or invalid token) is refused with 400.
	r5 := sendRawHTTP(fmt.Sprintf(
		"GET /fwd/https/%s/ws HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: bad proto\r\n\r\n",
		hostPort, tokBadProto,
	))
	if r5.StatusCode != http.StatusBadRequest {
		t.Fatalf("malformed Upgrade header = %d, want 400", r5.StatusCode)
	}

	mu.Lock()
	hits := badUpstreamHits
	mu.Unlock()
	if hits != 0 {
		t.Fatalf("upstream received %d unexpected hits", hits)
	}
	logs := logBuf.String()
	for _, want := range []string{
		`"reason":"private_address"`,
		`"msg":"token_destination_mismatch"`,
		`"reason":"invalid_upstream_upgrade"`,
		`"reason":"invalid_upgrade"`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("audit log missing %s:\n%s", want, logs)
		}
	}
}

func TestIsWebSocketUpgrade(t *testing.T) {
	for _, tc := range []struct {
		values []string
		ok     bool
	}{
		{[]string{"WebSocket"}, true},
		{[]string{" \tWeBsOcKeT \t"}, true},
		{[]string{"websocKet"}, false},
		{[]string{"webſocket"}, false},
		{[]string{"\u00a0websocket"}, false},
		{[]string{"websocket, h2c"}, false},
		{[]string{"websocket", "h2c"}, false},
		{[]string{"websocket/13"}, false},
		{[]string{"h2c"}, false},
		{nil, false},
	} {
		h := http.Header{"Connection": {"Upgrade"}, "Upgrade": tc.values}
		if got := isWebSocketUpgrade(h); got != tc.ok {
			t.Errorf("Upgrade %q: got %t, want %t", tc.values, got, tc.ok)
		}
	}
}

func TestUpgrade_FakeClockRecheckExpiry(t *testing.T) {
	const tok = "gwd_GGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG"

	_, origin, caPEM := startUpgradeUpstreamTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		conn, brw, err := rc.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(conn, conn)
	}))
	hostPort := strings.TrimPrefix(origin, "https://")

	var (
		mu      sync.Mutex
		now     = time.Now()
		expired bool
	)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	auth := &expiringAuth{
		res: &credservice.TokenAuthResult{
			SessionID:   "s-exp",
			GrantID:     "g-exp",
			SecretName:  "k8s",
			Destination: origin,
			SecretValue: secret.New("real-secret"),
			Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			UpstreamCA:  caPEM,
			Upgrade:     true,
			ExpiresAt:   now.Add(1 * time.Hour),
		},
		isExpired: func() bool {
			mu.Lock()
			defer mu.Unlock()
			return expired
		},
	}

	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 50)
	proxy := NewHandler(auth, log, WithClock(clock), WithRecheckInterval(25*time.Millisecond))
	defer proxy.CloseIdleConnections()

	gw := httptest.NewServer(enrolled.WithTLSPeer(proxy))
	defer gw.Close()
	gwAddr := strings.TrimPrefix(gw.URL, "http://")

	c, err := net.DialTimeout("tcp", gwAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = fmt.Fprintf(c, "GET /fwd/https/%s/exec HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", hostPort, tok)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade failed: err=%v resp=%+v", err, resp)
	}

	// Simulate clock/expiry change caught by periodic recheck.
	mu.Lock()
	expired = true
	mu.Unlock()

	done := make(chan error, 1)
	go func() {
		var b [8]byte
		_, rerr := br.Read(b[:])
		done <- rerr
	}()
	select {
	case rerr := <-done:
		if rerr == nil {
			t.Fatalf("expected EOF/error after expiry recheck")
		}
	case <-time.After(1 * time.Second):
		t.Fatalf("recheck did not close expired upgraded connection")
	}
}

type expiringAuth struct {
	res       *credservice.TokenAuthResult
	isExpired func() bool
}

func (a *expiringAuth) IsLocked() bool { return false }

func (*expiringAuth) CloudflareOrigin() string { return "" }

func (a *expiringAuth) InjectionHeaders() []bearer.HeaderTemplate {
	return []bearer.HeaderTemplate{{Header: "Authorization", Prefix: "Bearer "}}
}

func (a *expiringAuth) AuthorizeToken(_ context.Context, _, _ string, _ *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
	if a.isExpired() {
		return nil, errors.New("expired")
	}
	cp := *a.res
	return &cp, nil
}

func testMaskedFrame(payload string) string {
	frame := []byte{0x82, 0x80 | byte(len(payload)), 0x12, 0x34, 0x56, 0x78}
	for i := range len(payload) {
		frame = append(frame, payload[i]^frame[2+i%4])
	}
	return string(frame)
}

func readTestMaskedFrame(r io.Reader) ([]byte, error) {
	var hdr [6]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x82 || hdr[1] < 128 || hdr[1] >= 254 {
		return nil, errors.New("unexpected test frame")
	}
	payload := make([]byte, hdr[1]&127)
	if _, err := io.ReadFull(r, payload); err != nil {
		return nil, err
	}
	for i := range payload {
		payload[i] ^= hdr[2+i%4]
	}
	return payload, nil
}

func readTestBinaryFrame(r io.Reader) ([]byte, error) {
	var hdr [2]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[0] != 0x82 || hdr[1] > 125 {
		return nil, errors.New("unexpected test frame")
	}
	payload := make([]byte, hdr[1])
	_, err := io.ReadFull(r, payload)
	return payload, err
}

func writeTestWebSocketFrame(dst io.Writer, op byte, final bool, payload []byte) (int64, error) {
	hdr := [2]byte{op, byte(len(payload))}
	if final {
		hdr[0] |= 0x80
	}
	n, err := dst.Write(hdr[:])
	if err != nil {
		return int64(n), err
	}
	m, err := dst.Write(payload)
	return int64(n + m), err
}

func readTestWebSocketMessage(t *testing.T, src io.Reader) string {
	t.Helper()
	var message strings.Builder
	for first := true; ; first = false {
		var hdr [2]byte
		if _, err := io.ReadFull(src, hdr[:]); err != nil {
			t.Fatal(err)
		}
		op, final, size := hdr[0]&0xf, hdr[0]&0x80 != 0, int64(hdr[1]&0x7f)
		if (first && op != 2) || (!first && op != 0) {
			t.Fatalf("unexpected opcode %d", op)
		}
		if _, err := io.CopyN(&message, src, size); err != nil {
			t.Fatal(err)
		}
		if final {
			return message.String()
		}
	}
}

// A WebSocket that outlives its handshake deadline through explicit bearer
// reuse and then closes normally must not be reported as expired.
func TestUpgrade_ReusedBearerCloseReason(t *testing.T) {
	const tok = "gwd_RRRRGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGGG"

	_, origin, caPEM := startUpgradeUpstreamTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		conn, brw, err := rc.Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(conn, conn)
	}))
	hostPort := strings.TrimPrefix(origin, "https://")

	var (
		mu  sync.Mutex
		now = time.Now()
	)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}

	authResult := &credservice.TokenAuthResult{
		SessionID:   "s-exp",
		GrantID:     "g-exp",
		SecretName:  "k8s",
		Destination: origin,
		SecretValue: secret.New("real-secret"),
		Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		UpstreamCA:  caPEM,
		Upgrade:     true,
		ExpiresAt:   now.Add(1 * time.Hour),
	}
	auth := forwardingAuth(func(_ context.Context, _, _ string, _ *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
		mu.Lock()
		defer mu.Unlock()
		res := *authResult
		return &res, nil
	})

	var logBuf syncBuffer
	log := auditlog.New(&logBuf, 50)
	proxy := NewHandler(auth, log, WithClock(clock), WithRecheckInterval(25*time.Millisecond))
	defer proxy.CloseIdleConnections()

	gw := httptest.NewServer(enrolled.WithTLSPeer(proxy))
	defer gw.Close()
	gwAddr := strings.TrimPrefix(gw.URL, "http://")

	c, err := net.DialTimeout("tcp", gwAddr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = fmt.Fprintf(c, "GET /fwd/https/%s/exec HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", hostPort, tok)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("upgrade failed: err=%v resp=%+v", err, resp)
	}

	mu.Lock()
	now = authResult.ExpiresAt.Add(time.Minute)
	authResult.ExpiresAt = now.Add(time.Hour)
	mu.Unlock()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := io.WriteString(c, "OK"); err != nil {
		t.Fatal(err)
	}
	var probe [2]byte
	if _, err := io.ReadFull(br, probe[:]); err != nil || string(probe[:]) != "OK" {
		t.Fatalf("bridge unavailable after reuse: %v", err)
	}
	c.Close()
	until := time.Now().Add(time.Second)
	for !strings.Contains(logBuf.String(), "token_proxy_upgrade_closed") && time.Now().Before(until) {
		time.Sleep(time.Millisecond)
	}
	logs := logBuf.String()
	if !strings.Contains(logs, "token_proxy_upgrade_closed") || strings.Contains(logs, `"close_reason":"grant_expired"`) {
		t.Fatalf("audit after ordinary close: %s", logs)
	}
}
