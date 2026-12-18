// Package enrolled provisions a durable enrollment for in-process tests.
package enrolled

import (
	"bytes"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const Client = "test-agent"
const Token = "gwc_test_enrollment_fixture_0123456789________A"
const Origin = "https://gateway.internal"

// TokenizeKey is a deterministic fixture for tests that enable bx tokenize.
var TokenizeKey = secret.New("synthetic tokenize key for tests")

func Namespace(t testing.TB, now time.Time) *config.AgentIdentityConfig {
	t.Helper()
	ca, err := agentpki.GenerateCA("Test Client CA", now.AddDate(-1, 0, 0), 5*365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "namespace")
	report, err := namestore.Init(dir)
	if err != nil {
		t.Fatal(err)
	}
	return &config.AgentIdentityConfig{
		CACert: string(ca.CertPEM), CAKey: string(ca.KeyPEM),
		NameStateDir: dir, NamespaceID: report.NamespaceID, EnrollRateLimit: 10000,
	}
}

func Config(t testing.TB, cfg *config.Config, now time.Time) *config.Config {
	t.Helper()
	cfg.AgentIdentity = Namespace(t, now)
	// Grant lifetime tests advance the clock by several days without running bx.
	cfg.AgentIdentity.CertLifetime = config.Duration(7 * 24 * time.Hour)
	cfg.Clients = map[string]config.ClientConfig{
		Client: {TokenHash: config.HashClientToken(Token), MaxSessions: 10000},
	}
	return cfg
}

func YAML(cfg *config.AgentIdentityConfig) string {
	indent := func(value string) string {
		return "    " + strings.ReplaceAll(strings.TrimSuffix(value, "\n"), "\n", "\n    ")
	}
	yaml := fmt.Sprintf("\nagent-identity:\n  name-state-dir: %q\n  namespace-id: %q\n  # baxter-bootstrap\n  ca-cert: |\n%s\n  ca-key: |\n%s\n",
		cfg.NameStateDir, cfg.NamespaceID, indent(cfg.CACert), indent(cfg.CAKey))
	if cfg.CertLifetime != 0 {
		yaml += fmt.Sprintf("  cert-lifetime: %s\n", cfg.CertLifetime.Std())
	}
	if cfg.MaxIdentityAge != 0 {
		yaml += fmt.Sprintf("  max-identity-age: %s\n", cfg.MaxIdentityAge.Std())
	}
	if cfg.EnrollRateLimit != 0 {
		yaml += fmt.Sprintf("  enroll-rate-limit: %d\n", cfg.EnrollRateLimit)
	}
	return yaml
}

func CSR(t testing.TB) (*mldsa.PrivateKey, string) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := agentpki.CreateCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, string(csr)
}

func Certificate(t testing.TB, certificate string) *x509.Certificate {
	t.Helper()
	block, _ := pem.Decode([]byte(certificate))
	if block == nil {
		t.Fatal("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func Request(t testing.TB, h http.Handler, origin, token string) (*http.Request, enrollproto.EnrollResponse) {
	t.Helper()
	req, response, _ := ClientCertificate(t, h, origin, token)
	return req, response
}

// ClientCertificate also returns the matching key for an actual mTLS handshake.
func ClientCertificate(t testing.TB, h http.Handler, origin, token string) (*http.Request, enrollproto.EnrollResponse, tls.Certificate) {
	t.Helper()
	key, csr := CSR(t)
	body, err := json.Marshal(enrollproto.EnrollRequest{Origin: origin, CSR: csr})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, origin+enroll.RouteEnroll, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("enrollment failed with status %d: %s", rec.Code, rec.Body)
	}
	var result enrollproto.EnrollResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	leaf, issuer := Certificate(t, result.Certificate), Certificate(t, result.IssuerCert)
	roots := x509.NewCertPool()
	roots.AddCert(issuer)
	now, err := time.Parse(time.RFC3339Nano, result.EnrolledAt)
	if err != nil {
		t.Fatal(err)
	}
	chains, err := leaf.Verify(x509.VerifyOptions{Roots: roots, CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodGet, origin, nil)
	request.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}, VerifiedChains: chains}
	return request, result, tls.Certificate{Certificate: [][]byte{leaf.Raw}, Leaf: leaf, PrivateKey: key}
}

// BranchPrefix derives a test namespace through the same certificate verification as enrollment.
func BranchPrefix(t testing.TB, name string) agentpki.BranchPrefix {
	t.Helper()
	now := time.Now().UTC()
	ca, err := agentpki.GenerateCA("Test Client CA", now.Add(-time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := CSR(t)
	_, leaf, err := agentpki.IssueLeaf(ca, agentpki.LeafParams{
		Name: name, PublicKey: key.PublicKey(), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := agentpki.RandomNonce()
	if err != nil {
		t.Fatal(err)
	}
	principal, err := agentpki.VerifyLeafIdentity(leaf, ca.Cert, agentpki.IdentityClaims{
		Name: name, Client: Client, Nonce: nonce, EnrolledAtUnixNano: now.UnixNano(),
		LeafSPKIDigest: agentpki.SPKIDigest(leaf.RawSubjectPublicKeyInfo), IssuerSPKIDigest: ca.SPKIDigest,
	}, now)
	if err != nil {
		t.Fatal(err)
	}
	return principal.BranchPrefix()
}

// WritePrivateFile stores config material used by subprocess fixtures.
func WritePrivateFile(t testing.TB, path string, contents []byte) {
	t.Helper()
	if err := os.WriteFile(path, contents, 0600); err != nil {
		t.Fatal(err)
	}
}

// WithTLSPeer supplies inbound TLS metadata in tests that exercise a handler
// over a recorder or use raw HTTP to control the transport.
func WithTLSPeer(next http.Handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil {
			r.TLS = &tls.ConnectionState{}
		}
		if r.RemoteAddr == "" {
			r.RemoteAddr = "127.0.0.1:12345"
		}
		next.ServeHTTP(w, r)
	}
}
