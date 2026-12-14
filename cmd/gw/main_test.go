package main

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
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/tcptest"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func TestOfflineHelpVersionAndUsage(t *testing.T) {
	emptyEnv := func(string) string { return "" }

	// --help, -h, help, help init, init --help, --version are all offline with exit 0.
	offlineOK := [][]string{
		{"--help"},
		{"-h"},
		{"help"},
		{"help", "init"},
		{"help", "git"},
		{"init", "--help"},
		{"--version"},
	}
	for _, argv := range offlineOK {
		var out, errOut bytes.Buffer
		code := run(context.Background(), argv, t.TempDir(), emptyEnv, &out, &errOut, time.Now)
		if code != exitOK {
			t.Fatalf("gw %v: exit=%d, want 0 (stderr=%q)", argv, code, errOut.String())
		}
		if out.Len() == 0 {
			t.Fatalf("gw %v: expected stdout output", argv)
		}
		if errOut.Len() != 0 {
			t.Fatalf("gw %v: expected empty stderr, got %q", argv, errOut.String())
		}
	}

	// No args, unknown command, disallowed env-override flags, empty --name=,
	// and invalid --name exit 2 offline without echoing raw user arguments.
	usageCases := [][]string{
		{},
		{"unknown-verb-RAW_SENTINEL"},
		{"init", "--origin", "https://gw.example.com"},
		{"init", "--server-cert", "/tmp/pin.pem"},
		{"init", "--dir", "/tmp/gw"},
		{"init", "--token=RAW_SENTINEL"},
		{"init", "--name=RAW_SENTINEL"},
		{"init", "--replace=RAW_SENTINEL"},
		{"init", "extra-positional-RAW_SENTINEL"},
		{"--help", "RAW_SENTINEL"},
		{"--version", "RAW_SENTINEL"},
		{"clone", "octo/widgets"},
		{"wire", "RAW_SENTINEL"},
	}
	for _, argv := range usageCases {
		var out, errOut bytes.Buffer
		code := run(context.Background(), argv, t.TempDir(), emptyEnv, &out, &errOut, time.Now)
		if code != exitUsage {
			t.Fatalf("gw %v: exit=%d, want 2 (stdout=%q stderr=%q)", argv, code, out.String(), errOut.String())
		}
		if out.Len() != 0 {
			t.Fatalf("gw %v: expected empty stdout on usage error, got %q", argv, out.String())
		}
		if errOut.Len() == 0 {
			t.Fatalf("gw %v: expected stderr usage diagnostic", argv)
		}
		if strings.Contains(errOut.String(), "RAW_SENTINEL") {
			t.Fatalf("gw %v: stderr echoed raw argument: %q", argv, errOut.String())
		}
	}

	// Agents never choose a name: gw init has no --name flag.
	for _, args := range [][]string{{"init", "--name=api"}, {"init", "--name", "api"}} {
		var out, errOut bytes.Buffer
		if code := run(context.Background(), args, t.TempDir(), emptyEnv, &out, &errOut, time.Now); code != exitUsage {
			t.Fatalf("gw %v: exit=%d, want %d", args, code, exitUsage)
		}
	}
}

// initOutputName returns the name gw init reported.
func initOutputName(t *testing.T, out string) string {
	t.Helper()
	for line := range strings.SplitSeq(out, "\n") {
		if name, ok := strings.CutPrefix(line, "name: "); ok && name != "" {
			return name
		}
	}
	t.Fatalf("gw init output names no agent:\n%s", out)
	return ""
}

func TestCLIInitEndToEndAndOutputHygiene(t *testing.T) {
	baseNow := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	nsDir := filepath.Join(dir, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatalf("namestore.Init: %v", err)
	}
	ca, err := agentpki.GenerateCA("cli-test CA", baseNow, 365*24*time.Hour)
	if err != nil {
		t.Fatalf("GenerateCA: %v", err)
	}

	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             baseNow.Add(-time.Hour),
		NotAfter:              baseNow.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "pin.pem")
	if err := os.WriteFile(pinFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	curNow := baseNow
	nowFn := func() time.Time { return curNow }
	token := "gwc_cli_e2e_super_secret_token_999____________A"
	svc := enroll.NewService(enroll.WithClock(nowFn), enroll.WithNamePicker(func() (string, error) { return "demo-app", nil }))
	ln, err := tlsutil.WrapAgent(tcptest.Listen(t), tls.Certificate{
		Certificate: [][]byte{srvDER},
		PrivateKey:  srvKey,
	}, tlsutil.AgentTLSOptions{
		ClientCAs: svc.ClientCAPool,
		Time:      nowFn,
	})
	if err != nil {
		t.Fatalf("ListenAgent: %v", err)
	}
	origin := "https://" + ln.Addr().String()
	if err := svc.Unlock(enroll.RuntimeConfig{
		AdvertisedOrigin: origin,
		Clients: map[string]config.ClientConfig{
			"dev": {TokenHash: config.HashClientToken(token)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir: nsDir,
			NamespaceID:  rep.NamespaceID,
			CACert:       string(ca.CertPEM),
			CAKey:        string(ca.KeyPEM),
		},
	}); err != nil {
		t.Fatalf("svc.Unlock: %v", err)
	}
	srv := &http.Server{Handler: svc.Handler()}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = svc.Close()
	})

	workDir := filepath.Join(dir, "workspace")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{
		gwclient.EnvOrigin:      origin,
		gwclient.EnvServerCert:  pinFile,
		gwclient.EnvClientToken: token,
	}
	// gw init names its workspace's state directory: it otherwise reuses
	// any .gw above the test's directory.
	getenvIn := func(ws string) gwclient.GetenvFunc {
		return func(k string) string {
			if k == gwclient.EnvDir {
				return filepath.Join(ws, ".gw")
			}
			return env[k]
		}
	}

	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"init"}, workDir, getenvIn(workDir), &stdout, &stderr, func() time.Time { return baseNow })
	if code != exitOK {
		t.Fatalf("gw init exit=%d, want 0 (stderr=%q)", code, stderr.String())
	}
	if stderr.Len() != 0 {
		t.Fatalf("expected empty stderr on init success, got %q", stderr.String())
	}
	outStr := stdout.String()
	assertNoSecrets := func(step, out, errOut string) {
		t.Helper()
		for _, forbidden := range []string{token, "PRIVATE KEY"} {
			if strings.Contains(out, forbidden) || strings.Contains(errOut, forbidden) {
				t.Fatalf("%s: CLI output leaked %q", step, forbidden)
			}
		}
	}
	assertNoSecrets("first gw init", outStr, stderr.String())
	for _, want := range []string{"status: enrolled\n", "name: demo-app\n", "client: dev", "origin: " + origin, "enrollment_expires_at:"} {
		if !strings.Contains(outStr, want) {
			t.Fatalf("stdout missing %q:\n%s", want, outStr)
		}
	}
	// A second workspace gets its own name; the gateway proposes the same
	// slug, so it gets demo-app-2.
	workDir2 := filepath.Join(dir, "workspace2")
	if err := os.Mkdir(workDir2, 0o755); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	curNow = baseNow.Add(time.Second)
	code = run(context.Background(), []string{"init"}, workDir2, getenvIn(workDir2), &stdout, &stderr, nowFn)
	if code != exitOK || !strings.Contains(stdout.String(), "name: demo-app-2\n") {
		t.Fatalf("second gw init: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	assertNoSecrets("second gw init", stdout.String(), stderr.String())

	// Once the certificates expire, gw init in a subdirectory leaves the
	// parent's enrollment alone, --replace replaces it there, and gw init
	// in the directory that holds .gw replaces its own without the flag.
	sub := filepath.Join(workDir, "sub")
	if err := os.Mkdir(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	env[gwclient.EnvCeilingDirs] = filepath.Dir(workDir)
	getenv := func(k string) string { return env[k] }
	curNow = baseNow.Add(8 * 24 * time.Hour)
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"init"}, sub, getenv, &stdout, &stderr, nowFn)
	if code != exitError || stdout.Len() != 0 || !strings.Contains(stderr.String(), "gw init --replace") || !strings.Contains(stderr.String(), filepath.Join(workDir, ".gw")) {
		t.Fatalf("gw init over a rejected parent enrollment: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"init", "--replace"}, sub, getenv, &stdout, &stderr, nowFn)
	if code != exitOK || !strings.HasPrefix(stdout.String(), "status: replaced\nname: demo-app-3\n") ||
		!strings.Contains(stdout.String(), "workspace: "+filepath.Join(workDir, ".gw")+"\n") ||
		stderr.String() != "gw: the gateway no longer accepts demo-app (its certificate expired); enrolled as demo-app-3\n" {
		t.Fatalf("gw init --replace: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}
	curNow = curNow.Add(time.Second)
	stdout.Reset()
	stderr.Reset()
	code = run(context.Background(), []string{"init"}, workDir2, getenvIn(workDir2), &stdout, &stderr, nowFn)
	if code != exitOK || !strings.HasPrefix(stdout.String(), "status: replaced\nname: demo-app-4\n") ||
		stderr.String() != "gw: the gateway no longer accepts demo-app-2 (its certificate expired); enrolled as demo-app-4\n" {
		t.Fatalf("gw init over an expired enrollment: code=%d stdout=%q stderr=%q", code, stdout.String(), stderr.String())
	}

	// Init must not write a capabilities.json cache, and help always shows all wrappers.
	genIDBytes, err := os.ReadFile(filepath.Join(workDir, ".gw", "current"))
	if err != nil {
		t.Fatal(err)
	}
	capsCache := filepath.Join(workDir, ".gw", "gens", strings.TrimSpace(string(genIDBytes)), "capabilities.json")
	if _, err := os.Stat(capsCache); !os.IsNotExist(err) {
		t.Fatalf("gw init unexpectedly wrote capabilities.json: err=%v", err)
	}
	var helpOut, helpErr bytes.Buffer
	if code := run(context.Background(), []string{"--help"}, workDir, func(string) string { return "" }, &helpOut, &helpErr, func() time.Time { return baseNow }); code != exitOK || helpErr.Len() != 0 {
		t.Fatalf("gw --help: code=%d err=%q", code, helpErr.String())
	}
	for _, want := range []string{"  aws [", "  ssh [", "  hcloud [", "  git [", "  gh ["} {
		if !strings.Contains(helpOut.String(), want) {
			t.Fatalf("help missing wrapper %q:\n%s", want, helpOut.String())
		}
	}
}

func TestCLIInitMissingBootstrapTokenGuidance(t *testing.T) {
	dir := t.TempDir()
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "pin.pem")
	if err := os.WriteFile(pinFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(dir, "workspace")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name string
		env  map[string]string
		want string
	}{
		{
			name: "both_unset",
			env: map[string]string{
				gwclient.EnvOrigin:     "https://127.0.0.1:8443",
				gwclient.EnvServerCert: pinFile,
			},
			want: "gw init: no bootstrap token; set GW_CLIENT_TOKEN or GW_CLIENT_TOKEN_FILE to enroll",
		},
		{
			name: "both_set",
			env: map[string]string{
				gwclient.EnvOrigin:          "https://127.0.0.1:8443",
				gwclient.EnvServerCert:      pinFile,
				gwclient.EnvClientToken:     "gwc_x",
				gwclient.EnvClientTokenFile: "/tmp/token",
			},
			want: "gw init: set only one of GW_CLIENT_TOKEN or GW_CLIENT_TOKEN_FILE, not both",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), []string{"init"}, workDir, func(k string) string { return tc.env[k] }, &stdout, &stderr, time.Now)
			if code != exitError {
				t.Fatalf("gw init exit=%d, want %d (stderr=%q)", code, exitError, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.want)
			}
		})
	}
}

func TestCLIInitInvalidProxyGuidance(t *testing.T) {
	dir := t.TempDir()
	srvKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	srvTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(12),
		Subject:               pkix.Name{CommonName: "gw.example.com"},
		DNSNames:              []string{"gw.example.com"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	srvDER, err := x509.CreateCertificate(rand.Reader, srvTmpl, srvTmpl, srvKey.Public(), srvKey)
	if err != nil {
		t.Fatal(err)
	}
	pinFile := filepath.Join(dir, "pin.pem")
	if err := os.WriteFile(pinFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srvDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	workDir := filepath.Join(dir, "workspace")
	if err := os.Mkdir(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	token := "gwc_cli_proxy_test_token_1234567890____________A"

	for _, tc := range []struct {
		name   string
		env    map[string]string
		want   string
		forbid []string
	}{
		{
			name: "malformed_url_with_credentials",
			env: map[string]string{
				gwclient.EnvOrigin:      "https://gw.example.com",
				gwclient.EnvServerCert:  pinFile,
				gwclient.EnvClientToken: token,
				"HTTPS_PROXY":           "http://user:proxy-secret-canary@bad host:8080",
			},
			want:   "gw init: invalid HTTPS_PROXY (use http://host[:port] or https://host[:port])",
			forbid: []string{"could not reach gateway", "proxy-secret-canary", "bad host"},
		},
		{
			name: "bare_host_port",
			env: map[string]string{
				gwclient.EnvOrigin:      "https://gw.example.com",
				gwclient.EnvServerCert:  pinFile,
				gwclient.EnvClientToken: token,
				"HTTPS_PROXY":           "proxy.internal:3128",
			},
			want:   "gw init: invalid HTTPS_PROXY (use http://host[:port] or https://host[:port])",
			forbid: []string{"could not reach gateway", "proxy.internal"},
		},
		{
			name: "unsupported_scheme",
			env: map[string]string{
				gwclient.EnvOrigin:      "https://gw.example.com",
				gwclient.EnvServerCert:  pinFile,
				gwclient.EnvClientToken: token,
				"HTTPS_PROXY":           "socks5://user:proxy-secret-canary@127.0.0.1:1080",
			},
			want:   "gw init: invalid HTTPS_PROXY (use http://host[:port] or https://host[:port])",
			forbid: []string{"could not reach gateway", "proxy-secret-canary", "socks5"},
		},
		{
			name: "out_of_range_port",
			env: map[string]string{
				gwclient.EnvOrigin:      "https://gw.example.com",
				gwclient.EnvServerCert:  pinFile,
				gwclient.EnvClientToken: token,
				"HTTPS_PROXY":           "http://127.0.0.1:65536",
			},
			want:   "gw init: invalid HTTPS_PROXY (use http://host[:port] or https://host[:port])",
			forbid: []string{"could not reach gateway", "65536"},
		},
		{
			name: "missing_proxy_ca_file",
			env: map[string]string{
				gwclient.EnvOrigin:      "https://gw.example.com",
				gwclient.EnvServerCert:  pinFile,
				gwclient.EnvClientToken: token,
				"HTTPS_PROXY":           "https://proxy.internal:8443",
				gwclient.EnvProxyCAFile: filepath.Join(dir, "missing-ca-canary.pem"),
			},
			want:   "gw init: invalid or unreadable GW_PROXY_CA_FILE",
			forbid: []string{"could not reach gateway", "missing-ca-canary.pem"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(context.Background(), []string{"init"}, workDir, func(k string) string { return tc.env[k] }, &stdout, &stderr, time.Now)
			if code != exitError {
				t.Fatalf("gw init exit=%d, want %d (stderr=%q)", code, exitError, stderr.String())
			}
			if !strings.Contains(stderr.String(), tc.want) {
				t.Fatalf("stderr = %q, want substring %q", stderr.String(), tc.want)
			}
			for _, f := range tc.forbid {
				if strings.Contains(stderr.String(), f) {
					t.Fatalf("stderr leaked or misclassified %q: %q", f, stderr.String())
				}
			}
		})
	}
}
