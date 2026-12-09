package gwclient

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func makeMapGetenv(m map[string]string) GetenvFunc {
	return func(k string) string {
		return m[k]
	}
}

func writeTestServerCertPEM(t *testing.T, dir, filename string, isCA bool) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  isCA,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	} else {
		tmpl.KeyUsage = x509.KeyUsageDigitalSignature
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	p := filepath.Join(dir, filename)
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatalf("write cert: %v", err)
	}
	return p
}

func TestLoadEndpointConfig(t *testing.T) {
	dir := t.TempDir()
	leafPath := writeTestServerCertPEM(t, dir, "server.pem", false)
	caPath := writeTestServerCertPEM(t, dir, "ca.pem", true)

	cfg, err := LoadEndpointConfig(makeMapGetenv(map[string]string{
		EnvOrigin:     "https://GW.Example.COM.:443",
		EnvServerCert: leafPath,
	}))
	if err != nil {
		t.Fatalf("LoadEndpointConfig valid: %v", err)
	}
	if cfg.Origin.Canonical != "https://gw.example.com" {
		t.Fatalf("unexpected canonical origin: %q", cfg.Origin.Canonical)
	}
	if len(cfg.ServerPins) != 1 {
		t.Fatalf("expected 1 pin, got %d", len(cfg.ServerPins))
	}

	// Reject relative pin path.
	if _, err := LoadEndpointConfig(makeMapGetenv(map[string]string{
		EnvOrigin:     "https://gw.example.com",
		EnvServerCert: "relative/server.pem",
	})); err == nil {
		t.Fatal("expected error for relative GW_SERVER_CERT")
	}

	// Reject CA cert as pin.
	if _, err := LoadEndpointConfig(makeMapGetenv(map[string]string{
		EnvOrigin:     "https://gw.example.com",
		EnvServerCert: caPath,
	})); err == nil {
		t.Fatal("expected error for CA cert in GW_SERVER_CERT")
	}

	// Reject origin with credentials without echoing secret in error.
	_, err = LoadEndpointConfig(makeMapGetenv(map[string]string{
		EnvOrigin:     "https://user:supersecret@gw.example.com",
		EnvServerCert: leafPath,
	}))
	if err == nil {
		t.Fatal("expected error for origin with credentials")
	}
	if strings.Contains(err.Error(), "supersecret") {
		t.Fatalf("error echoed rejected credentials: %v", err)
	}

	// Reject malformed non-bypassed HTTPS_PROXY eagerly without echoing its value.
	for _, badProxy := range []string{
		"http://user:s3cr3t-proxy-pass@bad host:8080",
		"proxy.example:3128",
		"socks5://user:s3cr3t-proxy-pass@127.0.0.1:1080",
		"http://127.0.0.1:65536",
		"http://127.0.0.1:0",
		"http://user:s3cr3t-proxy-pass@127.0.0.1:65536",
	} {
		_, err := LoadEndpointConfig(makeMapGetenv(map[string]string{
			EnvOrigin:     "https://gw.example.com",
			EnvServerCert: leafPath,
			"HTTPS_PROXY": badProxy,
		}))
		if !errors.Is(err, tlsutil.ErrInvalidProxyURL) {
			t.Fatalf("LoadEndpointConfig(HTTPS_PROXY=%q) err = %v, want ErrInvalidProxyURL", badProxy, err)
		}
		formatted := FormatClientError(err)
		if !strings.Contains(formatted, "HTTPS_PROXY") ||
			strings.Contains(formatted, "s3cr3t-proxy-pass") ||
			strings.Contains(formatted, "proxy.example") ||
			strings.Contains(formatted, "bad host") {
			t.Fatalf("FormatClientError(%q) = %q", badProxy, formatted)
		}
	}

	// Reject unreadable GW_PROXY_CA_FILE for a non-bypassed https:// proxy without leaking the path.
	missingCA := filepath.Join(dir, "missing-proxy-ca-canary.pem")
	_, err = LoadEndpointConfig(makeMapGetenv(map[string]string{
		EnvOrigin:      "https://gw.example.com",
		EnvServerCert:  leafPath,
		"HTTPS_PROXY":  "https://proxy.example:8443",
		EnvProxyCAFile: missingCA,
	}))
	if !errors.Is(err, tlsutil.ErrInvalidProxyCAFile) {
		t.Fatalf("LoadEndpointConfig(missing GW_PROXY_CA_FILE) err = %v, want ErrInvalidProxyCAFile", err)
	}
	if formatted := FormatClientError(err); !strings.Contains(formatted, EnvProxyCAFile) || strings.Contains(formatted, "missing-proxy-ca-canary.pem") {
		t.Fatalf("FormatClientError(missing GW_PROXY_CA_FILE) = %q", formatted)
	}

	// Per-destination NO_PROXY routing and lazy HTTPS_PROXY validation:
	// 1. With NO_PROXY=gw.example.com:443 and a bare/unsupported proxy, loading the
	// endpoint succeeds, :443 bypasses the proxy, and SSH/git on :2222 fails lazy
	// proxy validation naming supported http:// and https:// forms.
	for _, badProxy := range []string{
		"proxy.example:3128",
		"127.0.0.1:3128",
		"socks5://127.0.0.1:1080",
		"socks5h://127.0.0.1:1080",
	} {
		epCfg, err := LoadEndpointConfig(makeMapGetenv(map[string]string{
			EnvOrigin:      "https://gw.example.com",
			EnvServerCert:  leafPath,
			"HTTPS_PROXY":  badProxy,
			"NO_PROXY":     "gw.example.com:443,.invalid,198.51.100.0/24,203.0.113.10",
			EnvProxyCAFile: filepath.Join(dir, "missing-ca.pem"),
		}))
		if err != nil {
			t.Fatalf("LoadEndpointConfig(%q) failed eagerly: %v", badProxy, err)
		}
		for _, directTarget := range []string{"gw.example.com:443", "foo.invalid:443", "198.51.100.7:443", "203.0.113.10:2222"} {
			if epCfg.ProxyDialer.UsesProxy(directTarget) {
				t.Fatalf("HTTPS_PROXY=%q: expected %s to bypass proxy", badProxy, directTarget)
			}
		}
		for _, proxiedTarget := range []string{"gw.example.com:2222", "other.example.com:443", "198.51.101.7:443"} {
			if !epCfg.ProxyDialer.UsesProxy(proxiedTarget) {
				t.Fatalf("HTTPS_PROXY=%q: expected %s to use proxy", badProxy, proxiedTarget)
			}
			if _, err := epCfg.ProxyDialer.DialContext(t.Context(), "tcp", proxiedTarget); err == nil ||
				!strings.Contains(err.Error(), "http://host[:port]") || !strings.Contains(err.Error(), "https://host[:port]") {
				t.Fatalf("HTTPS_PROXY=%q dial %s: err=%v, want supported-forms error", badProxy, proxiedTarget, err)
			}
		}
	}

	// 2. With a valid HTTP proxy and NO_PROXY=gw.example.com:443,gw.example.com:22,.invalid,
	// :443 and :22 bypass while SSH/git on :2222 tunnels through the CONNECT proxy.
	sshTargetLn, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer sshTargetLn.Close()
	go func() {
		for {
			c, err := sshTargetLn.Accept()
			if err != nil {
				return
			}
			_, _ = io.WriteString(c, "SSH-2.0-gw\r\n")
			_ = c.Close()
		}
	}()
	proxyAddr, proxyConnects := startTestConnectProxyServer(t, "tcp4", "127.0.0.1:0", nil, map[string]string{
		"gw.example.com:2222": sshTargetLn.Addr().String(),
	}, false)
	validEp, err := LoadEndpointConfig(makeMapGetenv(map[string]string{
		EnvOrigin:     "https://gw.example.com",
		EnvServerCert: leafPath,
		"HTTPS_PROXY": "http://" + proxyAddr,
		"NO_PROXY":    "gw.example.com:443,gw.example.com:22,.invalid",
	}))
	if err != nil {
		t.Fatalf("LoadEndpointConfig valid proxy: %v", err)
	}
	if validEp.ProxyDialer.UsesProxy("gw.example.com:443") || validEp.ProxyDialer.UsesProxy("gw.example.com:22") {
		t.Fatal("expected :443 and :22 to bypass proxy")
	}
	if !validEp.ProxyDialer.UsesProxy("gw.example.com:2222") {
		t.Fatal("expected :2222 to route through proxy")
	}
	conn, err := validEp.ProxyDialer.DialContext(t.Context(), "tcp", "gw.example.com:2222")
	if err != nil {
		t.Fatalf("DialContext gw.example.com:2222 through proxy: %v", err)
	}
	banner, err := io.ReadAll(conn)
	_ = conn.Close()
	if err != nil || string(banner) != "SSH-2.0-gw\r\n" || proxyConnects.Load() != 1 {
		t.Fatalf("SSH :2222 via proxy banner=%q err=%v connects=%d", string(banner), err, proxyConnects.Load())
	}
}

func TestLoadBootstrapToken(t *testing.T) {
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	secret := "gwc_test_token_value_1234567890_______________A"
	if err := os.WriteFile(tokFile, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatalf("write token file: %v", err)
	}

	// Inline only.
	got, err := LoadBootstrapToken(makeMapGetenv(map[string]string{
		EnvClientToken: secret,
	}))
	if err != nil || got != secret {
		t.Fatalf("inline token: got (%q, %v), want %q", got, err, secret)
	}

	// File only (strips trailing newline).
	got, err = LoadBootstrapToken(makeMapGetenv(map[string]string{
		EnvClientTokenFile: tokFile,
	}))
	if err != nil || got != secret {
		t.Fatalf("file token: got (%q, %v), want %q", got, err, secret)
	}

	// Both set -> refused.
	if _, err := LoadBootstrapToken(makeMapGetenv(map[string]string{
		EnvClientToken:     secret,
		EnvClientTokenFile: tokFile,
	})); err == nil {
		t.Fatal("expected error when both token sources are set")
	}

	// Neither set -> refused.
	if _, err := LoadBootstrapToken(makeMapGetenv(nil)); err == nil {
		t.Fatal("expected error when no token source is set")
	}

	// Bad prefix -> refused without echoing token.
	badTok := "notgwc_supersecret_99999"
	_, err = LoadBootstrapToken(makeMapGetenv(map[string]string{
		EnvClientToken: badTok,
	}))
	if err == nil {
		t.Fatal("expected error for non-gwc_ token")
	}
	if strings.Contains(err.Error(), badTok) {
		t.Fatalf("error leaked rejected token: %v", err)
	}

	// Whitespace inside token -> refused without echoing token.
	_, err = LoadBootstrapToken(makeMapGetenv(map[string]string{
		EnvClientToken: "gwc_has space_secret",
	}))
	if err == nil {
		t.Fatal("expected error for whitespace in token")
	}
	if strings.Contains(err.Error(), "space_secret") {
		t.Fatalf("error leaked rejected token: %v", err)
	}

	// FIFO as GW_CLIENT_TOKEN_FILE must be rejected immediately without blocking.
	fifoPath := filepath.Join(dir, "token.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		_, e := LoadBootstrapToken(makeMapGetenv(map[string]string{
			EnvClientTokenFile: fifoPath,
		}))
		done <- e
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("expected error for FIFO token file")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("LoadBootstrapToken hung on FIFO")
	}
}

func TestStripBootstrapEnv(t *testing.T) {
	in := []string{
		"PATH=/usr/bin",
		"GW_ORIGIN=https://gw.example.com",
		"GW_CLIENT_TOKEN=gwc_secret_123456",
		"GW_CLIENT_TOKEN_FILE=/run/secrets/token",
		"GATEWAY_MCP_TOKEN=gwc_secret_789012",
		"KEEP=1",
	}
	out := StripBootstrapEnv(in)
	joined := strings.Join(out, "\n")
	for _, forbidden := range []string{"GW_CLIENT_TOKEN=", "GW_CLIENT_TOKEN_FILE=", "GATEWAY_MCP_TOKEN="} {
		if strings.Contains(joined, forbidden) {
			t.Fatalf("StripBootstrapEnv left %s in output: %v", forbidden, out)
		}
	}
	if !strings.Contains(joined, "PATH=/usr/bin") || !strings.Contains(joined, "KEEP=1") {
		t.Fatalf("StripBootstrapEnv dropped unrelated vars: %v", out)
	}
	awsEnv := strings.Join((AWSWiring{configPath: "/cfg", home: "/home"}).Environ(in), "\n")
	hcloudEnv := strings.Join((HCloudWiring{token: secret.New("gwh_test"), cloudEndpoint: "https://gw/hcloud", storageEndpoint: "https://gw/hetzner"}).Environ(in), "\n")
	for _, name := range scrubbedBootstrapEnv {
		if strings.Contains(awsEnv, name+"=") || strings.Contains(hcloudEnv, name+"=") {
			t.Fatalf("provider child environment retained %s", name)
		}
	}
}
