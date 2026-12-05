//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/cdproto/webauthn"
	"github.com/chromedp/chromedp"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rot256/age-plugin-sym/sym"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const testSymRecipient = "age1sym1qy6222k6y8g2"

type e2ePKI struct {
	caCert     *x509.Certificate
	caKey      *ecdsa.PrivateKey
	caPEM      []byte
	caFile     string
	leafCert   tls.Certificate
	leafCertFn string
	leafKeyFn  string
	leafSPKI   string // base64 SHA-256 of leaf SubjectPublicKeyInfo for Chrome
}

func newE2EPKI(t *testing.T, dir string) *e2ePKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "gateway-e2e-ca"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caParsed, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: "localhost"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "gateway.internal", "ui.internal"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caParsed, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafParsed, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	spkiSum := sha256.Sum256(leafParsed.RawSubjectPublicKeyInfo)
	leafSPKI := base64.StdEncoding.EncodeToString(spkiSum[:])

	leafKeyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCertPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	leafKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: leafKeyDER})
	leafCertFn := filepath.Join(dir, "leaf.pem")
	leafKeyFn := filepath.Join(dir, "leaf-key.pem")
	if err := os.WriteFile(leafCertFn, leafCertPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(leafKeyFn, leafKeyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pair, err := tls.X509KeyPair(leafCertPEM, leafKeyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return &e2ePKI{
		caCert:     caParsed,
		caKey:      caKey,
		caPEM:      caPEM,
		caFile:     caFile,
		leafCert:   pair,
		leafCertFn: leafCertFn,
		leafKeyFn:  leafKeyFn,
		leafSPKI:   leafSPKI,
	}
}

func (p *e2ePKI) certPool(t *testing.T) *x509.CertPool {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(p.caPEM) {
		t.Fatal("failed to append test CA PEM")
	}
	return pool
}

func (p *e2ePKI) httpClient(t *testing.T, serverName string) *http.Client {
	t.Helper()
	return &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS13,
				ServerName: serverName,
				RootCAs:    p.certPool(t),
			},
		},
		Timeout: 20 * time.Second,
	}
}

// startTLSProxy serves HTTPS on listenAddr forwarding to backendHTTPURL, setting
// X-Forwarded-Proto=https so containerized IdPs emit HTTPS discovery URLs.
func startTLSProxy(t *testing.T, pki *e2ePKI, listenAddr, backendHTTPURL string) string {
	t.Helper()
	target, err := url.Parse(backendHTTPURL)
	if err != nil {
		t.Fatalf("parse backend URL %q: %v", backendHTTPURL, err)
	}
	rp := &httputil.ReverseProxy{Rewrite: func(r *httputil.ProxyRequest) {
		r.SetURL(target)
		r.Out.Host = r.In.Host
		r.SetXForwarded()
	}}
	ln, err := tls.Listen("tcp", listenAddr, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pki.leafCert},
	})
	if err != nil {
		t.Fatalf("listen TLS proxy %s: %v", listenAddr, err)
	}
	srv := &http.Server{Handler: rp, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	})
	_, port, _ := net.SplitHostPort(ln.Addr().String())
	return "https://localhost:" + port
}

func TestTLSProxyPreservesForwardedOrigin(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "%s %s %s", r.Host, r.Header.Get("X-Forwarded-Proto"), r.Header.Get("X-Forwarded-Host"))
	}))
	defer backend.Close()

	pki := newE2EPKI(t, t.TempDir())
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		startTLSProxy(t, pki, "127.0.0.1:0", backend.URL), nil)
	if err != nil {
		t.Fatal(err)
	}
	// The proxy strips hop-by-hop fields before setting its own origin headers.
	req.Header.Set("Connection", "X-Forwarded-Proto, X-Forwarded-Host")
	resp, err := pki.httpClient(t, "localhost").Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	want := req.URL.Host + " https " + req.URL.Host
	if resp.StatusCode != http.StatusOK || string(body) != want {
		t.Fatalf("backend response = %d %q, want 200 %q", resp.StatusCode, body, want)
	}
}

func reserveTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func buildGatewayBinary(t *testing.T, buildFlags ...string) string {
	t.Helper()
	binPath := filepath.Join(t.TempDir(), "gateway")
	args := append([]string{"build", "-race", "-o", binPath}, buildFlags...)
	cmd := exec.Command("go", append(args, "../cmd/gateway")...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build gateway binary: %v\n%s", err, string(out))
	}
	return binPath
}

type symEncryptKS struct {
	keyservice.Server
	symPass map[string]string
}

func (s *symEncryptKS) Encrypt(ctx context.Context, req *keyservice.EncryptRequest) (*keyservice.EncryptResponse, error) {
	if ak, ok := req.Key.KeyType.(*keyservice.Key_AgeKey); ok {
		if pass, found := s.symPass[ak.AgeKey.Recipient]; found {
			p := sym.NewPassphrase([]byte(pass))
			defer p.Wipe()
			var buf bytes.Buffer
			aw := armor.NewWriter(&buf)
			w, err := age.Encrypt(aw, sym.NewRecipient(p))
			if err != nil {
				return nil, err
			}
			_, _ = w.Write(req.Plaintext)
			_ = w.Close()
			_ = aw.Close()
			return &keyservice.EncryptResponse{Ciphertext: buf.Bytes()}, nil
		}
	}
	return s.Server.Encrypt(ctx, req)
}

func encryptSOPSConfig(t *testing.T, plainYAML []byte, recipients []string, symPass map[string]string) []byte {
	t.Helper()
	return encryptSOPSFields(t, plainYAML, recipients, symPass, "^(client_secret|token|ssh_key|value)$")
}

func encryptSOPSFields(t *testing.T, plainYAML []byte, recipients []string, symPass map[string]string, fields string) []byte {
	t.Helper()
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatalf("sops LoadPlainFile: %v", err)
	}
	var kg sops.KeyGroup
	for _, rec := range recipients {
		if _, ok := symPass[rec]; ok {
			kg = append(kg, &sopsage.MasterKey{Recipient: rec})
			continue
		}
		mk, err := sopsage.MasterKeyFromRecipient(rec)
		if err != nil {
			t.Fatalf("sops MasterKeyFromRecipient: %v", err)
		}
		kg = append(kg, mk)
	}
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:      []sops.KeyGroup{kg},
			EncryptedRegex: fields,
			LastModified:   time.Now().UTC(),
			Version:        "3.13.3",
		},
	}
	ks := keyservice.NewCustomLocalClient(&symEncryptKS{symPass: symPass})
	dk, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{ks})
	if len(errs) > 0 {
		t.Fatalf("sops GenerateDataKey: %v", errs)
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dk, cipher)
	if err != nil {
		t.Fatalf("sops Encrypt: %v", err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		t.Fatalf("sops MAC: %v", err)
	}
	enc, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatalf("sops EmitEncryptedFile: %v", err)
	}
	return enc
}

func testSSHKeyIndent(t *testing.T) string {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(strings.TrimRight(string(pem.EncodeToMemory(block)), "\n"), "\n", "\n    ")
}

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

var (
	reTokenGWC = regexp.MustCompile(`gwc_[A-Za-z0-9_-]{8,}`)
	reTokenGWS = regexp.MustCompile(`gws_[A-Za-z0-9_-]{8,}`)
	reTokenGWT = regexp.MustCompile(`gwt_[A-Za-z0-9_-]{8,}`)
	reTokenCF  = regexp.MustCompile(`cfat_[A-Za-z0-9_-]{8,}`)
	reAgeKey   = regexp.MustCompile(`AGE-SECRET-KEY-[A-Z0-9]+`)
	rePEMBlock = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]+PRIVATE KEY-----.*?-----END [A-Z ]+PRIVATE KEY-----`)
)

func scrubSecrets(raw string, extras ...string) string {
	out := reTokenGWC.ReplaceAllString(raw, "gwc_[REDACTED]")
	out = reTokenGWS.ReplaceAllString(out, "gws_[REDACTED]")
	out = reTokenGWT.ReplaceAllString(out, "gwt_[REDACTED]")
	out = reTokenCF.ReplaceAllString(out, "cfat_[REDACTED]")
	out = reAgeKey.ReplaceAllString(out, "AGE-SECRET-KEY-[REDACTED]")
	out = rePEMBlock.ReplaceAllString(out, "[REDACTED PRIVATE KEY]")
	for _, secret := range extras {
		for _, line := range strings.Split(strings.TrimSpace(secret), "\n") {
			if line != "" {
				out = strings.ReplaceAll(out, line, "[REDACTED]")
			}
		}
	}
	return out
}

func writeScrubbedLogOnFailure(t *testing.T, name string, raw string, secrets ...string) {
	t.Helper()
	if !t.Failed() {
		return
	}
	logDir := os.Getenv("E2E_LOG_DIR")
	if logDir == "" {
		return
	}
	_ = os.MkdirAll(logDir, 0o755)
	scrubbed := scrubSecrets(raw, secrets...)
	_ = os.WriteFile(filepath.Join(logDir, name+".log"), []byte(scrubbed), 0o644)
}

type gatewayProc struct {
	logs *syncBuffer
	stop func()
}

func startGatewayProcess(t *testing.T, binPath string, pki *e2ePKI, cfgPath string, allowedRecips []string, ageKeyFile string, extraSecrets ...string) *gatewayProc {
	t.Helper()
	args := []string{
		"-config", cfgPath,
		"-allowed-key-types", "age",
		"-allowed-recipients", strings.Join(allowedRecips, ","),
	}
	if ageKeyFile != "" {
		args = append(args, "-age-key-file", ageKeyFile)
	}
	return runGatewayProcess(t, binPath, pki, args, extraSecrets, strings.ReplaceAll(t.Name(), "/", "_"))
}

func runGatewayProcess(t *testing.T, binPath string, pki *e2ePKI, args, secrets []string, logName string) *gatewayProc {
	t.Helper()
	logs := &syncBuffer{}
	cmd := exec.Command(binPath, args...)
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+pki.caFile, "GORACE=halt_on_error=1 exitcode=66", "SOPS_AGE_KEY=", "SOPS_AGE_KEY_FILE=")
	cmd.Stdout = logs
	cmd.Stderr = logs
	if err := cmd.Start(); err != nil {
		t.Fatalf("start gateway: %v", err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	stop := sync.OnceFunc(func() {
		_ = cmd.Process.Signal(os.Interrupt)
		select {
		case err := <-done:
			if err != nil {
				t.Errorf("gateway exited unsuccessfully: %v", err)
			}
		case <-time.After(15 * time.Second):
			_ = cmd.Process.Kill()
			<-done
			t.Error("gateway did not shut down after SIGINT")
		}
		if strings.Contains(logs.String(), "WARNING: DATA RACE") {
			t.Error("gateway reported a data race")
		}
	})
	t.Cleanup(func() {
		stop()
		writeScrubbedLogOnFailure(t, logName, logs.String(), secrets...)
	})
	return &gatewayProc{logs: logs, stop: stop}
}

func waitForTLSListener(t *testing.T, pki *e2ePKI, addr, serverName string) {
	t.Helper()
	tlsCfg := tlsutil.GatewayClientConfig(serverName, pki.certPool(t))
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 500 * time.Millisecond}, "tcp", addr, tlsCfg)
		if err == nil {
			_ = conn.Close()
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("gateway listener %s did not become ready in time", addr)
}

type bearerRT struct {
	base  http.RoundTripper
	token string
}

func (b bearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	if b.token != "" {
		clone.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.base.RoundTrip(clone)
}

func newMCPHTTPClient(t *testing.T, pki *e2ePKI, token string) *http.Client {
	t.Helper()
	tlsCfg := tlsutil.GatewayClientConfig("gateway.internal", pki.certPool(t))
	return &http.Client{
		Transport: bearerRT{
			base:  &http.Transport{TLSClientConfig: tlsCfg},
			token: token,
		},
		Timeout: 30 * time.Second,
	}
}

func connectMCPClient(t *testing.T, ctx context.Context, pki *e2ePKI, agentAddr, token string) *mcp.ClientSession {
	t.Helper()
	return connectMCPTransport(t, ctx, mcpTransport(t, pki, agentAddr, token))
}

func mcpTransport(t *testing.T, pki *e2ePKI, agentAddr, token string) *mcp.StreamableClientTransport {
	t.Helper()
	return &mcp.StreamableClientTransport{
		Endpoint:             "https://" + agentAddr + "/mcp",
		HTTPClient:           newMCPHTTPClient(t, pki, token),
		DisableStandaloneSSE: true,
	}
}

func connectMCPTransport(t *testing.T, ctx context.Context, transport mcp.Transport) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-mcp-client", Version: "1.0.0"}, nil)
	sess, err := client.Connect(ctx, transport, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	return sess
}

func newHeadlessBrowser(t *testing.T, pki *e2ePKI) (context.Context, context.CancelFunc) {
	t.Helper()
	allocOpts := []chromedp.ExecAllocatorOption{
		chromedp.NoFirstRun,
		chromedp.NoDefaultBrowserCheck,
		chromedp.Headless,
		chromedp.DisableGPU,
		chromedp.NoSandbox,
		chromedp.Flag("ignore-certificate-errors-spki-list", pki.leafSPKI),
		chromedp.Flag("disable-dev-shm-usage", true),
	}
	if chromeBin := os.Getenv("E2E_CHROME_BIN"); chromeBin != "" {
		allocOpts = append(allocOpts, chromedp.ExecPath(chromeBin))
	}
	allocCtx, cancelAlloc := chromedp.NewExecAllocator(context.Background(), allocOpts...)
	ctx, cancelTab := chromedp.NewContext(allocCtx)
	if _, err := chromedp.Call(ctx, webauthn.Enable, webauthn.EnableParams{}); err != nil {
		cancelTab()
		cancelAlloc()
		t.Fatalf("CDP WebAuthn.enable failed: %v", err)
	}
	if _, err := chromedp.Call(ctx, webauthn.AddVirtualAuthenticator, webauthn.AddVirtualAuthenticatorParams{
		Options: &webauthn.VirtualAuthenticatorOptions{
			Protocol:                    webauthn.AuthenticatorProtocolCtap2,
			Transport:                   webauthn.AuthenticatorTransportInternal,
			HasResidentKey:              true,
			HasUserVerification:         true,
			AutomaticPresenceSimulation: true,
			IsUserVerified:              true,
		},
	}); err != nil {
		cancelTab()
		cancelAlloc()
		t.Fatalf("CDP WebAuthn.addVirtualAuthenticator failed: %v", err)
	}
	cleanup := func() {
		cancelTab()
		cancelAlloc()
	}
	t.Cleanup(cleanup)
	return ctx, cleanup
}

func clearBrowserCookies(t *testing.T, ctx context.Context) {
	t.Helper()
	if _, err := chromedp.Call(ctx, network.ClearBrowserCookies, cdp.Empty{}); err != nil {
		t.Fatalf("clear browser cookies: %v", err)
	}
}

func waitForURLContains(t *testing.T, ctx context.Context, substr string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		loc, err := chromedp.Run(ctx, chromedp.Location())
		if err == nil {
			last = loc
			if strings.Contains(loc, substr) {
				return loc
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	body, _ := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("body")))
	t.Fatalf("timed out waiting for URL containing %q (last=%q)\nbody snippet: %.800s", substr, last, body)
	return ""
}

func clickButtonByText(ctx context.Context, label string) error {
	js := fmt.Sprintf(`(() => {
		const want = %q.toLowerCase();
		const els = Array.from(document.querySelectorAll('button, a[role="button"], input[type="submit"]'));
		for (const el of els) {
			const txt = (el.innerText || el.value || el.textContent || '').trim().toLowerCase();
			if (txt === want || txt.includes(want)) {
				if (el.disabled) return 'disabled';
				el.click();
				return 'clicked';
			}
		}
		return 'not_found';
	})()`, label)
	res, err := chromedp.Run(ctx, chromedp.Evaluate[string](js))
	if err != nil {
		return err
	}
	if res != "clicked" {
		return fmt.Errorf("button %q: %s", label, res)
	}
	return nil
}

func waitAndClickButton(t *testing.T, ctx context.Context, label string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var lastErr error
	for time.Now().Before(deadline) {
		if err := clickButtonByText(ctx, label); err == nil {
			return
		} else {
			lastErr = err
		}
		time.Sleep(200 * time.Millisecond)
	}
	loc, _ := chromedp.Run(ctx, chromedp.Location())
	body, _ := chromedp.Run(ctx, chromedp.OuterHTML(chromedp.CSS("body")))
	t.Fatalf("failed clicking button %q at %s: %v\nbody snippet: %.800s", label, loc, lastErr, body)
}

func waitForBodyText(t *testing.T, ctx context.Context, want string, timeout time.Duration) string {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		txt, err := chromedp.Run(ctx, chromedp.Text(chromedp.CSS("body")))
		if err == nil {
			last = txt
			if strings.Contains(txt, want) {
				return txt
			}
		}
		time.Sleep(150 * time.Millisecond)
	}
	loc, _ := chromedp.Run(ctx, chromedp.Location())
	t.Fatalf("timed out waiting for text %q at %s; got: %.800s", want, loc, last)
	return ""
}

func httpJSON(t *testing.T, client *http.Client, method, endpoint string, headers map[string]string, body io.Reader) (int, []byte) {
	t.Helper()
	req, err := http.NewRequest(method, endpoint, body)
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("%s %s: %v", method, endpoint, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, data
}
