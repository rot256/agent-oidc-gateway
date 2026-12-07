package gwclient

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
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

func TestStripBootstrapEnvAndScrubSecrets(t *testing.T) {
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
	var awsShell strings.Builder
	if err := (AWSWiring{configPath: "/cfg", home: "/home"}).WriteShell(&awsShell); err != nil {
		t.Fatalf("AWSWiring.WriteShell: %v", err)
	}
	hcloudShell := string((HCloudWiring{token: "gwh_test", cloudEndpoint: "https://gw/hcloud", storageEndpoint: "https://gw/hetzner"}).shellScript())
	for _, name := range scrubbedBootstrapEnv {
		if !strings.Contains(awsShell.String(), " "+name) || !strings.Contains(hcloudShell, " "+name) {
			t.Fatalf("shell export missing unset for %s", name)
		}
	}

	raw := "failed with gwc_abcdef1234 and gwd_9876543210 and gwh_xyz1234567 and -----BEGIN PRIVATE KEY-----\nSECRETKEY\n-----END PRIVATE KEY-----"
	scrubbed := ScrubSecrets(raw)
	for _, leak := range []string{"gwc_abcdef1234", "gwd_9876543210", "gwh_xyz1234567", "SECRETKEY"} {
		if strings.Contains(scrubbed, leak) {
			t.Fatalf("ScrubSecrets leaked %q in %q", leak, scrubbed)
		}
	}
}
