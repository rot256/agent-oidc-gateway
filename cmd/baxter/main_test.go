package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/rot256/age-plugin-sym/sym"
	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

type testSymEncryptKS struct {
	keyservice.Server
	symPass map[string]string
}

func (s *testSymEncryptKS) Encrypt(ctx context.Context, req *keyservice.EncryptRequest) (*keyservice.EncryptResponse, error) {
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

type testCA struct {
	cert    *x509.Certificate
	key     *ecdsa.PrivateKey
	certPEM []byte
}

func newTestCA(t *testing.T) *testCA {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:                big.NewInt(1),
		Subject:                     pkix.Name{CommonName: "test-gateway-ca"},
		NotBefore:                   now.Add(-5 * time.Minute),
		NotAfter:                    now.Add(24 * time.Hour),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{"internal"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &testCA{
		cert:    parsed,
		key:     priv,
		certPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}
}

func (ca *testCA) issueLeaf(t *testing.T, dnsName string) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: dnsName},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{dnsName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, priv.Public(), ca.key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
}

func newTestOIDCDiscoveryServer(t *testing.T, codeChallengeMethods []string) *httptest.Server {
	t.Helper()
	var issuer string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer":                           issuer,
			"authorization_endpoint":           issuer + "/authorize",
			"token_endpoint":                   issuer + "/token",
			"jwks_uri":                         issuer + "/jwks",
			"code_challenge_methods_supported": codeChallengeMethods,
		})
	}))
	issuer = srv.URL
	t.Cleanup(srv.Close)
	return srv
}

const testBootstrapToken = "gwc_gateway_test_token_0123456789abcdef0123456A"

type testBearerRT struct {
	base  http.RoundTripper
	token string
}

func (t testBearerRT) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	if clone.Header.Get("Authorization") == "" && clone.URL.Path == enroll.RouteEnrollCheck {
		clone.Header.Set("Authorization", "Bearer "+t.token)
	}
	return t.base.RoundTrip(clone)
}

func makeGatewayFixture(t *testing.T, issuerURL string, groups [][]string, threshold int, symPass map[string]string, edits ...func([]byte) []byte) (encYAML []byte, caPEM []byte) {
	t.Helper()
	dir := t.TempDir()

	ca := newTestCA(t)
	agentCert, agentKey := ca.issueLeaf(t, "gateway.internal")
	statusCert, statusKey := ca.issueLeaf(t, "status.internal")

	agentCertPath := filepath.Join(dir, "agent.pem")
	agentKeyPath := filepath.Join(dir, "agent-key.pem")
	statusCertPath := filepath.Join(dir, "status.pem")
	statusKeyPath := filepath.Join(dir, "status-key.pem")
	for _, f := range []struct {
		p string
		b []byte
	}{
		{agentCertPath, agentCert},
		{agentKeyPath, agentKey},
		{statusCertPath, statusCert},
		{statusKeyPath, statusKey},
	} {
		if err := os.WriteFile(f.p, f.b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	privPEM, hostKey, _ := testSSHKeyPair(t)
	sshIndent := strings.ReplaceAll(strings.TrimRight(privPEM, "\n"), "\n", "\n    ")

	plainYAML := []byte(fmt.Sprintf(`# baxter-bootstrap
instance: gw1
# baxter-bootstrap
listen:
  addr: 127.0.0.1:0
  cert: %s
  key: %s
# baxter-bootstrap
status-page:
  addr: 127.0.0.1:0
  cert: %s
  key: %s
  base-url: https://status.internal
idp:
  # baxter-bootstrap
  issuer: %s
  # baxter-bootstrap
  client-id: gateway-gw1
  client-secret: test-client-secret
clients:
  test-agent:
    token-hash: %s
# baxter-bootstrap
unlock:
  - "user:approver-1"
credential-groups:
  all-github: ["github:* *"]
access:
  "gateway:sessions": ["user:approver-1"]
  "gateway:revoke": ["user:approver-1"]
  all-github: ["user:approver-1"]
lifetimes:
  idle: 12h
github:
  token: ghp_test
  ssh-key: |
    %s
  host-keys: ["%s"]
  identity: { name: Owner, email: owner@example.com }
signing:
  key: |
    %s
`, agentCertPath, agentKeyPath, statusCertPath, statusKeyPath, issuerURL, config.HashClientToken(testBootstrapToken), sshIndent, hostKey, sshIndent))

	plainYAML = append(plainYAML, enrolled.YAML(enrolled.Namespace(t, time.Now()))...)

	for _, edit := range edits {
		plainYAML = edit(plainYAML)
	}
	return encryptGatewayFixture(t, plainYAML, groups, threshold, symPass), ca.certPEM
}

const testBootstrapCommentRegex = `^\s*baxter-bootstrap\s*$`

func encryptGatewayFixture(t *testing.T, plainYAML []byte, groups [][]string, threshold int, symPass map[string]string, encryptedFields ...string) []byte {
	t.Helper()
	fields := ""
	if len(encryptedFields) > 0 {
		fields = encryptedFields[0]
	}
	keyGroups := make([]sops.KeyGroup, 0, len(groups))
	for _, g := range groups {
		var kg sops.KeyGroup
		for _, rec := range g {
			if _, ok := symPass[rec]; ok {
				kg = append(kg, &sopsage.MasterKey{Recipient: rec})
				continue
			}
			mk, err := sopsage.MasterKeyFromRecipient(rec)
			if err != nil {
				t.Fatal(err)
			}
			kg = append(kg, mk)
		}
		keyGroups = append(keyGroups, kg)
	}
	return encryptGatewayFixtureWithKeys(t, plainYAML, keyGroups, threshold, symPass, fields)
}

func encryptGatewayFixtureWithKeys(t *testing.T, plainYAML []byte, keyGroups []sops.KeyGroup, threshold int, symPass map[string]string, fields string) []byte {
	t.Helper()
	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatal(err)
	}
	meta := sops.Metadata{
		KeyGroups:       keyGroups,
		ShamirThreshold: threshold,
		LastModified:    time.Now().UTC(),
		Version:         "3.13.3",
	}
	if fields != "" {
		meta.EncryptedRegex = fields
	} else {
		meta.UnencryptedCommentRegex = testBootstrapCommentRegex
	}
	tree := sops.Tree{
		Branches: branches,
		Metadata: meta,
	}
	ks := keyservice.NewCustomLocalClient(&testSymEncryptKS{symPass: symPass})
	dk, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{ks})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dk, cipher)
	if err != nil {
		t.Fatal(err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	enc, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatal(err)
	}
	return enc
}

func newAgentHTTPClient(t *testing.T, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CA PEM")
	}
	tlsCfg := tlsutil.GatewayClientConfig("gateway.internal", pool)
	return &http.Client{
		Transport: testBearerRT{
			base:  &http3.Transport{TLSClientConfig: tlsCfg},
			token: testBootstrapToken,
		},
		Timeout: 5 * time.Second,
	}
}

func TestGatewayStartup_UnlockedEndToEnd(t *testing.T) {
	ageID := agekey.NewX25519(t)
	keyPath := filepath.Join(t.TempDir(), "instance.age")
	if err := os.WriteFile(keyPath, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	encYAML, caPEM := makeGatewayFixture(t, idpSrv.URL, [][]string{{ageID.Recipient().String()}}, 0, nil)

	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{ageID.Recipient().String()},
		ageKeyFiles:       []string{keyPath},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 50),
	})
	if err != nil {
		t.Fatalf("startGateway unlocked failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gw.shutdown(ctx)
	}()

	if gw.svc.IsLocked() {
		t.Fatalf("expected Baxter to start unlocked")
	}
	if gw.svc.HasUnlock() {
		t.Fatalf("expected HasUnlock() == false when no interactive unlock key is configured")
	}

	checkEnrollment(t, gw, caPEM, http.StatusOK)
}

func TestGatewayStartup_LockedThenUnlockEndToEnd(t *testing.T) {
	symRecip := testSymRecipient
	const passphrase = "gateway-unlock-passphrase"

	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	encYAML, caPEM := makeGatewayFixture(t, idpSrv.URL, [][]string{{symRecip}}, 0, map[string]string{symRecip: passphrase})

	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{symRecip},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 50),
	})
	if err != nil {
		t.Fatalf("startGateway locked failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gw.shutdown(ctx)
	}()

	if !gw.svc.IsLocked() || !gw.svc.HasUnlock() {
		t.Fatalf("expected locked=true hasUnlock=true, got locked=%v hasUnlock=%v", gw.svc.IsLocked(), gw.svc.HasUnlock())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	checkEnrollment(t, gw, caPEM, http.StatusServiceUnavailable)

	// Wrong passphrase keeps Baxter locked.
	if err := gw.svc.Unlock(ctx, config.UnlockInput{Passphrase: secret.New("wrong-passphrase")}); err == nil {
		t.Fatalf("wrong passphrase unexpectedly unlocked Baxter")
	}
	if !gw.svc.IsLocked() {
		t.Fatalf("Baxter should remain locked after wrong passphrase")
	}

	if err := gw.svc.Unlock(ctx, config.UnlockInput{HasPassphrase: true, Passphrase: secret.New(passphrase)}); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	checkEnrollment(t, gw, caPEM, http.StatusOK)
}

func TestGatewayStartup_EmptyPassphraseUnlockEndToEnd(t *testing.T) {
	symRecip := testSymRecipient
	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	encYAML, caPEM := makeGatewayFixture(t, idpSrv.URL, [][]string{{symRecip}}, 0, map[string]string{symRecip: ""})

	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{symRecip},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 50),
	})
	if err != nil {
		t.Fatalf("startGateway empty-passphrase locked failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gw.shutdown(ctx)
	}()

	if !gw.svc.IsLocked() || !gw.svc.HasUnlock() {
		t.Fatalf("expected locked=true hasUnlock=true, got locked=%v hasUnlock=%v", gw.svc.IsLocked(), gw.svc.HasUnlock())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	// Submitting an explicit empty passphrase (HasPassphrase: true, Passphrase: "")
	// unlocks the production sym-encrypted fixture.
	if err := gw.svc.Unlock(ctx, config.UnlockInput{HasPassphrase: true, Passphrase: secret.New("")}); err != nil {
		t.Fatalf("empty passphrase Unlock failed: %v", err)
	}

	checkEnrollment(t, gw, caPEM, http.StatusOK)
}

func TestGatewayStartup_InlineEncryptedListenKeyAndNoKeyLeak(t *testing.T) {
	ageID := agekey.NewX25519(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "instance.age")
	if err := os.WriteFile(keyPath, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ca := newTestCA(t)
	agentCert, agentKey := ca.issueLeaf(t, "gateway.internal")
	statusCert, statusKey := ca.issueLeaf(t, "status.internal")

	agentCertPath := filepath.Join(dir, "agent.pem")
	statusCertPath := filepath.Join(dir, "status.pem")
	statusKeyPath := filepath.Join(dir, "status-key.pem")
	for _, f := range []struct {
		p string
		b []byte
	}{
		{agentCertPath, agentCert},
		{statusCertPath, statusCert},
		{statusKeyPath, statusKey},
	} {
		if err := os.WriteFile(f.p, f.b, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	privPEM, hostKey, _ := testSSHKeyPair(t)
	sshIndent := strings.ReplaceAll(strings.TrimRight(privPEM, "\n"), "\n", "\n    ")
	agentKeyIndent := strings.ReplaceAll(strings.TrimRight(string(agentKey), "\n"), "\n", "\n    ")

	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	plainYAML := []byte(fmt.Sprintf(`# baxter-bootstrap
instance: gw1
listen:
  # baxter-bootstrap
  addr: 127.0.0.1:0
  # baxter-bootstrap
  cert: %s
  key: |
    %s
status-page:
  # baxter-bootstrap
  addr: 127.0.0.1:0
  # baxter-bootstrap
  cert: %s
  key: %s
  # baxter-bootstrap
  base-url: https://status.internal
idp:
  # baxter-bootstrap
  issuer: %s
  # baxter-bootstrap
  client-id: gateway-gw1
  client-secret: test-client-secret
clients:
  test-agent:
    token-hash: %s
unlock:
  - "user:approver-1"
credential-groups:
  all-github: ["github:* *"]
access:
  "gateway:sessions": ["user:approver-1"]
  "gateway:revoke": ["user:approver-1"]
  all-github: ["user:approver-1"]
lifetimes:
  idle: 12h
github:
  token: ghp_test
  ssh-key: |
    %s
  host-keys: ["%s"]
  identity: { name: Owner, email: owner@example.com }
signing:
  key: |
    %s
`, agentCertPath, agentKeyIndent, statusCertPath, statusKeyPath, idpSrv.URL, config.HashClientToken(testBootstrapToken), sshIndent, hostKey, sshIndent))

	plainYAML = append(plainYAML, enrolled.YAML(enrolled.Namespace(t, time.Now()))...)

	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatal(err)
	}
	mk, err := sopsage.MasterKeyFromRecipient(ageID.Recipient().String())
	if err != nil {
		t.Fatal(err)
	}
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:               []sops.KeyGroup{{mk}},
			UnencryptedCommentRegex: testBootstrapCommentRegex,
			LastModified:            time.Now().UTC(),
			Version:                 "3.13.3",
		},
	}
	ks := keyservice.NewLocalClient()
	dk, errs := tree.GenerateDataKeyWithKeyServices([]keyservice.KeyServiceClient{ks})
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	cipher := aes.NewCipher()
	mac, err := tree.Encrypt(dk, cipher)
	if err != nil {
		t.Fatal(err)
	}
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
	encYAML, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatal(err)
	}

	// Start with encrypted inline listen.key and status-page.key override.
	gw, err := startGateway(gatewayOptions{
		rawYAML:            encYAML,
		allowedTypes:       []string{"age"},
		allowedRecipients:  []string{ageID.Recipient().String()},
		ageKeyFiles:        []string{keyPath},
		statusAddrOverride: "127.0.0.1:0",
		statusCertOverride: statusCertPath,
		statusKeyOverride:  statusKeyPath,
		oidcHTTPClient:     idpSrv.Client(),
		githubHTTPClient:   stubGitHubHTTPClient(t),
		log:                auditlog.New(&bytes.Buffer{}, 50),
	})
	if err != nil {
		t.Fatalf("startGateway with encrypted inline listen.key failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gw.shutdown(ctx)
	}()

	checkEnrollment(t, gw, ca.certPEM, http.StatusOK)

	// Passing an inline PEM private key as statusKeyOverride must fail WITHOUT leaking key text.
	const marker = "SUPER-SECRET-INLINE-KEY-MARKER"
	badPEM := "-----BEGIN PRIVATE KEY-----\n" + marker + "\n-----END PRIVATE KEY-----\n"
	_, err = startGateway(gatewayOptions{
		rawYAML:            encYAML,
		allowedTypes:       []string{"age"},
		allowedRecipients:  []string{ageID.Recipient().String()},
		ageKeyFiles:        []string{keyPath},
		statusAddrOverride: "127.0.0.1:0",
		statusCertOverride: statusCertPath,
		statusKeyOverride:  badPEM,
		oidcHTTPClient:     idpSrv.Client(),
		githubHTTPClient:   stubGitHubHTTPClient(t),
		log:                auditlog.New(&bytes.Buffer{}, 50),
	})
	if err == nil {
		t.Fatalf("expected error for inline statusKeyOverride")
	}
	if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "BEGIN PRIVATE KEY") {
		t.Fatalf("startup error leaked inline private key material: %v", err)
	}
}

func TestGatewayStartup_UnlockOverrideHonoredWhileLocked(t *testing.T) {
	symRecip := testSymRecipient
	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	encYAML, _ := makeGatewayFixture(t, idpSrv.URL, [][]string{{symRecip}}, 0, map[string]string{symRecip: "pw"})

	gw, err := startGateway(gatewayOptions{
		rawYAML:                  encYAML,
		allowedTypes:             []string{"age"},
		allowedRecipients:        []string{symRecip},
		unlockPrincipalsOverride: []string{"user:pinned-owner", "idp:gateway-ops"},
		oidcHTTPClient:           idpSrv.Client(),
		githubHTTPClient:         stubGitHubHTTPClient(t),
		log:                      auditlog.New(&bytes.Buffer{}, 50),
	})
	if err != nil {
		t.Fatalf("startGateway with unlockPrincipalsOverride failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gw.shutdown(ctx)
	}()

	if !gw.svc.IsLocked() {
		t.Fatalf("expected locked Baxter")
	}
	if !gw.svc.CanUnlock("pinned-owner", nil) || !gw.svc.CanAccessUI("pinned-owner", nil) {
		t.Fatalf("pinned-owner should be permitted to unlock")
	}
	if !gw.svc.CanUnlock("ops-member", []string{"gateway-ops"}) {
		t.Fatalf("idp:gateway-ops member should be permitted to unlock")
	}
	if gw.svc.CanUnlock("gateway-ops", nil) {
		t.Fatalf("bare username gateway-ops must NOT match idp:gateway-ops")
	}
	if gw.svc.CanUnlock("approver-1", nil) {
		t.Fatalf("cleartext file principal user:approver-1 should not unlock when -unlock override is set")
	}
}

func TestGatewayStartup_FailsWhenOIDCLacksS256(t *testing.T) {
	ageID := agekey.NewX25519(t)
	keyPath := filepath.Join(t.TempDir(), "instance.age")
	if err := os.WriteFile(keyPath, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	idpSrv := newTestOIDCDiscoveryServer(t, []string{"plain"})
	encYAML, _ := makeGatewayFixture(t, idpSrv.URL, [][]string{{ageID.Recipient().String()}}, 0, nil)

	_, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{ageID.Recipient().String()},
		ageKeyFiles:       []string{keyPath},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 50),
	})
	if err == nil || !strings.Contains(err.Error(), "S256") {
		t.Fatalf("expected startup failure mentioning S256, got %v", err)
	}
}

func TestGatewayStartup_StatusBaseURLRequiresHTTPSAndHTTPSLoginCallback(t *testing.T) {
	symRecip := testSymRecipient
	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})

	httpBaseEdit := func(b []byte) []byte {
		return bytes.ReplaceAll(b, []byte("base-url: https://status.internal"), []byte("base-url: http://status.internal"))
	}

	// 1. Locked startup must reject an http:// status-page.base-url during bootstrap.
	lockedHTTPYAML, _ := makeGatewayFixture(t, idpSrv.URL, [][]string{{symRecip}}, 0, map[string]string{symRecip: "pw"}, httpBaseEdit)
	if gw, err := startGateway(gatewayOptions{
		rawYAML:           lockedHTTPYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{symRecip},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 20),
	}); err == nil || !strings.Contains(err.Error(), "status-page.base-url") || !strings.Contains(err.Error(), "https://") {
		if gw != nil {
			gw.shutdown(context.Background())
		}
		t.Fatalf("locked startup with http status-page.base-url: err = %v, want https:// validation error", err)
	}

	// 2. Unlocked startup must also reject an http:// status-page.base-url.
	ageID := agekey.NewX25519(t)
	keyPath := filepath.Join(t.TempDir(), "instance.age")
	if err := os.WriteFile(keyPath, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	unlockedHTTPYAML, _ := makeGatewayFixture(t, idpSrv.URL, [][]string{{ageID.Recipient().String()}}, 0, nil, httpBaseEdit)
	if gw, err := startGateway(gatewayOptions{
		rawYAML:           unlockedHTTPYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{ageID.Recipient().String()},
		ageKeyFiles:       []string{keyPath},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 20),
	}); err == nil || !strings.Contains(err.Error(), "status-page.base-url") || !strings.Contains(err.Error(), "https://") {
		if gw != nil {
			gw.shutdown(context.Background())
		}
		t.Fatalf("unlocked startup with http status-page.base-url: err = %v, want https:// validation error", err)
	}

	// 3. Locked startup with https:// status-page.base-url and with omitted base-url
	// both produce an https:// OIDC login callback URL.
	for _, tc := range []struct {
		name     string
		edit     func([]byte) []byte
		wantHost string // empty means bound gw.statusAddr
	}{
		{
			name:     "configured https base-url",
			wantHost: "status.internal",
		},
		{
			name: "omitted base-url defaults to https bound listener",
			edit: func(b []byte) []byte {
				return bytes.ReplaceAll(b, []byte("  base-url: https://status.internal\n"), nil)
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var edits []func([]byte) []byte
			if tc.edit != nil {
				edits = append(edits, tc.edit)
			}
			encYAML, caPEM := makeGatewayFixture(t, idpSrv.URL, [][]string{{symRecip}}, 0, map[string]string{symRecip: "pw"}, edits...)
			uiAuth := &e2eUIAuth{}
			gw, err := startGateway(gatewayOptions{
				rawYAML:           encYAML,
				allowedTypes:      []string{"age"},
				allowedRecipients: []string{symRecip},
				uiAuthOverride:    uiAuth,
				githubHTTPClient:  stubGitHubHTTPClient(t),
				log:               auditlog.New(&bytes.Buffer{}, 20),
			})
			if err != nil {
				t.Fatalf("startGateway failed: %v", err)
			}
			defer func() {
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				gw.shutdown(ctx)
			}()

			statusBase := "https://" + gw.statusAddr
			wantOrigin := "https://" + gw.statusAddr
			if tc.wantHost != "" {
				wantOrigin = "https://" + tc.wantHost
			}

			client := newStatusHTTPClient(t, caPEM)
			defer client.CloseIdleConnections()
			resp, err := client.Get(statusBase + "/login")
			if err != nil {
				t.Fatalf("GET /login: %v", err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil || resp.StatusCode != http.StatusOK {
				t.Fatalf("GET /login = %d, err = %v", resp.StatusCode, err)
			}
			csrf := extractCSRFFromHTML(t, string(body))

			form := url.Values{"csrf_token": {csrf}}
			postReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, statusBase+"/login", strings.NewReader(form.Encode()))
			if err != nil {
				t.Fatal(err)
			}
			postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			postReq.Header.Set("Origin", wantOrigin)
			postResp, err := client.Do(postReq)
			if err != nil {
				t.Fatalf("POST /login: %v", err)
			}
			postResp.Body.Close()
			if postResp.StatusCode != http.StatusSeeOther {
				t.Fatalf("POST /login = %d, want 303", postResp.StatusCode)
			}

			uiAuth.mu.Lock()
			gotRedirect := uiAuth.lastRedirect
			uiAuth.mu.Unlock()
			wantRedirect := wantOrigin + "/login/callback"
			if gotRedirect != wantRedirect || !strings.HasPrefix(gotRedirect, "https://") {
				t.Fatalf("login callback redirect_uri = %q, want %q", gotRedirect, wantRedirect)
			}
		})
	}
}

func checkEnrollment(t *testing.T, gw *runningGateway, caPEM []byte, want int) {
	t.Helper()
	client := newAgentHTTPClient(t, caPEM)
	defer client.CloseIdleConnections()
	origin := "https://gateway.internal"
	response, err := client.Post("https://"+gw.agentAddr+enroll.RouteEnrollCheck, "application/json",
		strings.NewReader(`{"origin":"`+origin+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	if response.StatusCode != want || response.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("enrollment check status=%d, cache policy=%q", response.StatusCode, response.Header.Get("Cache-Control"))
	}
}

func TestStartGatewayDisablesCoreDumps(t *testing.T) {
	orig := disableCoreDumps
	t.Cleanup(func() { disableCoreDumps = orig })

	wantErr := errors.New("prctl denied")
	disableCoreDumps = func() error { return wantErr }
	if _, err := startGateway(gatewayOptions{}); !errors.Is(err, wantErr) {
		t.Fatalf("startGateway error = %v, want %v", err, wantErr)
	}
}

func TestGatewayListenerConnectionCaps(t *testing.T) {
	ageID := agekey.NewX25519(t)
	keyFile := filepath.Join(t.TempDir(), "instance.age")
	if err := os.WriteFile(keyFile, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	encYAML, caPEM := makeGatewayFixture(t, idpSrv.URL, [][]string{{ageID.Recipient().String()}}, 0, nil)

	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{ageID.Recipient().String()},
		ageKeyFiles:       []string{keyFile},
		maxStatusConns:    2,
		maxAgentConns:     2,
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 20),
	})
	if err != nil {
		t.Fatalf("startGateway: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gw.shutdown(ctx)
	}()

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		t.Fatal("append CA")
	}

	t.Run("agent", func(t *testing.T) {
		newClient := func() *http.Client {
			tr := &http3.Transport{TLSClientConfig: tlsutil.GatewayClientConfig("gateway.internal", roots)}
			t.Cleanup(func() { _ = tr.Close() })
			return &http.Client{Transport: tr, Timeout: 2 * time.Second}
		}
		probe := func(c *http.Client) error {
			resp, err := c.Get("https://" + gw.agentAddr + "/")
			if err != nil {
				return err
			}
			resp.Body.Close()
			return nil
		}
		first, second := newClient(), newClient()
		if err := probe(first); err != nil {
			t.Fatal(err)
		}
		if err := probe(second); err != nil {
			t.Fatal(err)
		}
		if err := probe(newClient()); err == nil {
			t.Fatal("agent served a third connection past cap=2")
		}
		first.CloseIdleConnections()
		deadline := time.Now().Add(2 * time.Second)
		for {
			if err := probe(newClient()); err == nil {
				break
			} else if time.Now().After(deadline) {
				t.Fatalf("agent failed to release first slot: %v", err)
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	for _, tc := range []struct {
		name       string
		addr       string
		serverName string
	}{
		{name: "status", addr: gw.statusAddr, serverName: "status.internal"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dial := func(timeout time.Duration) (*tls.Conn, error) {
				d := &net.Dialer{Timeout: timeout}
				return tls.DialWithDialer(d, "tcp", tc.addr, tlsutil.GatewayClientConfig(tc.serverName, roots))
			}
			c1, err := dial(2 * time.Second)
			if err != nil {
				t.Fatalf("dial c1: %v", err)
			}
			defer c1.Close()
			c2, err := dial(2 * time.Second)
			if err != nil {
				t.Fatalf("dial c2: %v", err)
			}
			defer c2.Close()

			if c3, err := dial(250 * time.Millisecond); err == nil {
				_ = c3.Close()
				t.Fatalf("%s listener accepted 3rd connection past cap=2", tc.name)
			}
			_ = c1.Close()
			c3, err := dial(2 * time.Second)
			if err != nil {
				t.Fatalf("%s listener did not accept after slot released: %v", tc.name, err)
			}
			_ = c3.Close()
		})
	}
}

type failingWriter struct {
	err error
}

func (w failingWriter) Write([]byte) (int, error) {
	return 0, w.err
}

func TestGatewayShutdownReturnsAuditDeliveryError(t *testing.T) {
	ageID := agekey.NewX25519(t)
	keyFile := filepath.Join(t.TempDir(), "instance.age")
	if err := os.WriteFile(keyFile, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	encYAML, _ := makeGatewayFixture(t, idpSrv.URL, [][]string{{ageID.Recipient().String()}}, 0, nil)

	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{ageID.Recipient().String()},
		ageKeyFiles:       []string{keyFile},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(failingWriter{err: errors.New("stderr broken")}, 20),
	})
	if err != nil {
		t.Fatalf("startGateway: %v", err)
	}
	// Trigger an audited manager action so the failing sink records a write error.
	_, _ = gw.svc.RevokeAll(t.Context(), "unauthorized", nil)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	shutdownErr := gw.shutdown(ctx)
	if shutdownErr == nil {
		t.Fatal("gw.shutdown on failing audit sink = nil, want delivery error")
	}
	if !strings.Contains(shutdownErr.Error(), "stderr broken") {
		t.Fatalf("gw.shutdown error = %q, want stderr broken", shutdownErr.Error())
	}
}

func TestLockedStartupMTLSAllRoutesUnlockAndRelock(t *testing.T) {
	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	const pass = "locked-mtls-passphrase"
	symPass := map[string]string{testSymRecipient: pass}

	var plainCopy []byte
	encYAML, srvCAPEM := makeGatewayFixture(t, idpSrv.URL, [][]string{{testSymRecipient}}, 0, symPass, func(plain []byte) []byte {
		plainCopy = append([]byte(nil), plain...)
		return plain
	})

	// 1. Locked startup MUST fail clearly when agent-identity.ca-cert is
	// encrypted or missing. A cleartext agent-identity (ca-key included) is
	// the operator's choice: Baxter does not force encryption.
	misplacedAI := strings.Replace(string(plainCopy), "\nagent-identity:\n", "\n# baxter-bootstrap\nagent-identity:\n", 1)
	if misplacedAI == string(plainCopy) {
		t.Fatal("fixture missing agent-identity section")
	}
	encWithCleartextCAKey := encryptGatewayFixture(t, []byte(misplacedAI), [][]string{{testSymRecipient}}, 0, symPass)
	gwCleartext, err := startGateway(gatewayOptions{
		rawYAML:           encWithCleartextCAKey,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{testSymRecipient},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 50),
	})
	if err != nil {
		t.Fatalf("locked startup with a cleartext agent-identity: %v", err)
	}
	_ = gwCleartext.shutdown(context.Background())

	withoutCAMarker := strings.Replace(string(plainCopy), "  # baxter-bootstrap\n  ca-cert:", "  ca-cert:", 1)
	if withoutCAMarker == string(plainCopy) {
		t.Fatal("fixture missing # baxter-bootstrap above ca-cert")
	}
	encWithEncryptedCA := encryptGatewayFixture(t, []byte(withoutCAMarker), [][]string{{testSymRecipient}}, 0, symPass)
	if gw, err := startGateway(gatewayOptions{
		rawYAML:           encWithEncryptedCA,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{testSymRecipient},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 50),
	}); err == nil {
		_ = gw.shutdown(context.Background())
		t.Fatal("locked startup succeeded with encrypted agent-identity.ca-cert")
	} else if !errors.Is(err, config.ErrBootstrapCACertEncrypted) || !strings.Contains(err.Error(), "# baxter-bootstrap") {
		t.Fatalf("locked startup with encrypted ca-cert = %v, want ErrBootstrapCACertEncrypted with # baxter-bootstrap guidance", err)
	}

	withoutCACert := string(plainCopy[:bytes.Index(plainCopy, []byte("\nagent-identity:"))]) + "\nagent-identity:\n  name-state-dir: /tmp/unused\n  namespace-id: ns_0123456789abcdef0123456789abcdef\n"
	encMissingCA := encryptGatewayFixture(t, []byte(withoutCACert), [][]string{{testSymRecipient}}, 0, symPass)
	if gw, err := startGateway(gatewayOptions{
		rawYAML:           encMissingCA,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{testSymRecipient},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 50),
	}); err == nil {
		_ = gw.shutdown(context.Background())
		t.Fatal("locked startup succeeded without agent-identity.ca-cert")
	} else if !errors.Is(err, config.ErrBootstrapCACertMissing) || !strings.Contains(err.Error(), "# baxter-bootstrap") {
		t.Fatalf("locked startup without ca-cert = %v, want ErrBootstrapCACertMissing with # baxter-bootstrap guidance", err)
	}

	// 2. Start locked with cleartext agent-identity.ca-cert.
	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{testSymRecipient},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 200),
	})
	if err != nil {
		t.Fatalf("startGateway locked failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = gw.shutdown(ctx)
	}()
	if !gw.svc.IsLocked() {
		t.Fatal("expected Baxter to start locked")
	}

	// Parse the test CA from plaintext to issue a valid leaf, a bad-profile leaf (with DNS SAN),
	// and a leaf from an untrusted CA.
	parsedPlain, err := config.ParseStrict(plainCopy)
	if err != nil {
		t.Fatalf("ParseStrict fixture: %v", err)
	}
	clientCA, err := parsedPlain.AgentIdentity.ValidateAndParseCA()
	if err != nil {
		t.Fatalf("ValidateAndParseCA: %v", err)
	}
	now := time.Now().UTC()

	validKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	validPEM, validCert, err := agentpki.IssueLeaf(clientCA, agentpki.LeafParams{
		Name: "locked-agent-2", PublicKey: validKey.PublicKey(),
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	validBlock, _ := pem.Decode(validPEM)
	validTLSCert := tls.Certificate{Certificate: [][]byte{validBlock.Bytes}, PrivateKey: validKey, Leaf: validCert}

	// Leaf signed by the trusted CA but violating the SAN-less leaf profile.
	sanKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	sanTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(777),
		Subject:      pkix.Name{CommonName: "san-agent-2"},
		NotBefore:    now.Add(-time.Minute),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		DNSNames:     []string{"forbidden.example.internal"},
	}
	sanDER, err := x509.CreateCertificate(rand.Reader, sanTmpl, clientCA.Cert, sanKey.PublicKey(), clientCA.Key)
	if err != nil {
		t.Fatal(err)
	}
	sanTLSCert := tls.Certificate{Certificate: [][]byte{sanDER}, PrivateKey: sanKey}

	otherCA, err := agentpki.GenerateCA("untrusted CA", now.Add(-time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	otherPEM, _, err := agentpki.IssueLeaf(otherCA, agentpki.LeafParams{
		Name: "other-2", PublicKey: otherKey.PublicKey(),
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	otherBlock, _ := pem.Decode(otherPEM)
	otherTLSCert := tls.Certificate{Certificate: [][]byte{otherBlock.Bytes}, PrivateKey: otherKey}

	newMTLSClient := func(cc tls.Certificate, forceSend bool) *http.Client {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(srvCAPEM) {
			t.Fatal("failed to parse server CA PEM")
		}
		cfg := tlsutil.GatewayClientConfig("gateway.internal", pool)
		if forceSend {
			certCopy := cc
			cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
				return &certCopy, nil
			}
		} else {
			cfg.Certificates = []tls.Certificate{cc}
		}
		return &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http3.Transport{TLSClientConfig: cfg},
		}
	}

	allRoutes := []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodPost, enroll.RouteEnroll, `{}`},
		{http.MethodPost, enroll.RouteEnrollCheck, `{}`},
		{http.MethodPost, enroll.RouteRenew, `{}`},
		{http.MethodGet, "/gw/v1/capabilities", ""},
		{http.MethodGet, "/gw/v1/docs/overview", ""},
		{http.MethodGet, "/gw/v1/requests", ""},
		{http.MethodPost, "/gw/v1/requests", `{}`},
		{http.MethodGet, "/gw/v1/requests/req_00000000000000000000000000000000", ""},
		{http.MethodPost, "/gw/v1/release", `{}`},
		{http.MethodPost, "/gw/v1/raw/redeem", `{}`},
		{http.MethodPost, "/gw/v1/tokenize", `{}`},
		{http.MethodGet, "/gw/v1/tokenize", ""},
		{http.MethodDelete, "/gw/v1/tokenize", ""},
		{http.MethodDelete, "/gw/v1/tokenize/ref_00000000000000000000000000000000", ""},
		{http.MethodPost, "/gw/v1/bearers", `{}`},
		{http.MethodGet, "/gw/v1/bearers/br_00000000000000000000000000000000", ""},
		{http.MethodDelete, "/gw/v1/bearers/br_00000000000000000000000000000000", ""},
		{http.MethodGet, "/gw/v1/aws/relay/s3/us-east-1/example-bucket/object", ""},
		{http.MethodPost, "/gw/v1/sign/commit", ""},
		{http.MethodPost, "/gw/v1/sign/tag", ""},
		{http.MethodPost, "/gw/v1/github/pr-list", `{}`},
		{http.MethodPost, "/gw/v1/github/repo-view", `{}`},
		{http.MethodGet, "/fwd/https/api.example.com/v1/test", ""},
		{http.MethodGet, "/hcloud/staging/v1/servers", ""},
		{http.MethodGet, "/hetzner/staging/v1/storage_boxes", ""},
	}

	assertAll503Code := func(stage string, cli *http.Client, wantCode string) {
		t.Helper()
		for _, tc := range allRoutes {
			var body io.Reader
			if tc.body != "" {
				body = strings.NewReader(tc.body)
			}
			req, err := http.NewRequest(tc.method, "https://"+gw.agentAddr+tc.path, body)
			if err != nil {
				t.Fatalf("%s build %s %s: %v", stage, tc.method, tc.path, err)
			}
			resp, err := cli.Do(req)
			if err != nil {
				t.Fatalf("%s %s %s failed: %v", stage, tc.method, tc.path, err)
			}
			raw, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusServiceUnavailable {
				t.Fatalf("%s %s %s = HTTP %d body=%q, want 503", stage, tc.method, tc.path, resp.StatusCode, string(raw))
			}
			var env struct {
				Error struct {
					Code string `json:"code"`
				} `json:"error"`
			}
			if err := json.Unmarshal(raw, &env); err != nil || env.Error.Code != wantCode {
				t.Fatalf("%s %s %s body=%q, want JSON error.code=%s (err=%v)", stage, tc.method, tc.path, string(raw), wantCode, err)
			}
		}
	}

	validCli := newMTLSClient(validTLSCert, false)
	defer validCli.CloseIdleConnections()
	assertAll503Code("locked-startup", validCli, "locked")

	// /gw/v1/state was removed and returns 404; wrong method returns 405.
	stateResp, err := validCli.Get("https://" + gw.agentAddr + "/gw/v1/state")
	if err != nil {
		t.Fatalf("GET /gw/v1/state: %v", err)
	}
	_ = stateResp.Body.Close()
	if stateResp.TLS == nil {
		t.Fatal("authenticated agent response is missing TLS state")
	}
	if stateResp.ProtoMajor != 3 || stateResp.TLS.NegotiatedProtocol != "h3" {
		t.Fatalf("authenticated agent response used %s with ALPN %q, want h3", stateResp.Proto, stateResp.TLS.NegotiatedProtocol)
	}
	if stateResp.StatusCode != http.StatusNotFound {
		t.Fatalf("GET /gw/v1/state = %d, want 404", stateResp.StatusCode)
	}
	methodResp, err := validCli.Post("https://"+gw.agentAddr+"/gw/v1/capabilities", "application/json", strings.NewReader(`{}`))
	if err != nil {
		t.Fatalf("POST /gw/v1/capabilities: %v", err)
	}
	_ = methodResp.Body.Close()
	if methodResp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("POST /gw/v1/capabilities = %d, want 405", methodResp.StatusCode)
	}

	// Untrusted CA cert and bad-profile cert are still rejected at the TLS handshake while locked.
	for name, badCert := range map[string]tls.Certificate{
		"untrusted-ca": otherTLSCert,
		"bad-profile":  sanTLSCert,
	} {
		badCli := newMTLSClient(badCert, true)
		if resp, err := badCli.Get("https://" + gw.agentAddr + "/gw/v1/capabilities"); err == nil {
			_ = resp.Body.Close()
			badCli.CloseIdleConnections()
			t.Fatalf("%s cert completed TLS handshake while locked", name)
		}
		badCli.CloseIdleConnections()
	}

	// Unauthenticated client (no client cert) gets 401 on mTLS routes even while locked.
	unauthCli := newAgentHTTPClient(t, srvCAPEM)
	defer unauthCli.CloseIdleConnections()
	if resp, err := unauthCli.Get("https://" + gw.agentAddr + "/gw/v1/capabilities"); err != nil {
		t.Fatalf("unauthenticated GET capabilities while locked: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("unauthenticated GET capabilities while locked = %d, want 401", resp.StatusCode)
		}
	}

	// 3. Unlock -> normal enrollment and capabilities work.
	if err := gw.svc.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(pass)}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	anonCli := newAgentHTTPClient(t, srvCAPEM)
	defer anonCli.CloseIdleConnections()
	eKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csrPEM, _ := agentpki.CreateCSR(eKey)
	enrollReqBody, _ := json.Marshal(enrollproto.EnrollRequest{Origin: "https://gateway.internal", CSR: string(csrPEM)})
	enrollReq, _ := http.NewRequest(http.MethodPost, "https://"+gw.agentAddr+enroll.RouteEnroll, bytes.NewReader(enrollReqBody))
	enrollReq.Header.Set("Authorization", "Bearer "+testBootstrapToken)
	enrollResp, err := anonCli.Do(enrollReq)
	if err != nil {
		t.Fatalf("unlocked enroll: %v", err)
	}
	enrollRaw, _ := io.ReadAll(enrollResp.Body)
	_ = enrollResp.Body.Close()
	if enrollResp.StatusCode != http.StatusOK {
		t.Fatalf("unlocked enroll = %d %s", enrollResp.StatusCode, string(enrollRaw))
	}
	var er enrollproto.EnrollResponse
	if err := json.Unmarshal(enrollRaw, &er); err != nil {
		t.Fatal(err)
	}
	leafBlock, _ := pem.Decode([]byte(er.Certificate))
	enrolledCli := newMTLSClient(tls.Certificate{Certificate: [][]byte{leafBlock.Bytes}, PrivateKey: eKey}, false)
	defer enrolledCli.CloseIdleConnections()

	capsResp, err := enrolledCli.Get("https://" + gw.agentAddr + "/gw/v1/capabilities")
	if err != nil {
		t.Fatalf("unlocked capabilities: %v", err)
	}
	_ = capsResp.Body.Close()
	if capsResp.StatusCode != http.StatusOK {
		t.Fatalf("unlocked capabilities = %d, want 200", capsResp.StatusCode)
	}

	// 4. Fence enrollment via a fenced namespace write on reload: fresh mTLS
	// handshakes with the enrolled cert still complete and every route answers
	// 503 store_fenced (not "locked"), while untrusted certs are still rejected
	// in the TLS handshake.
	nsDir := parsedPlain.AgentIdentity.NameStateDir
	if err := os.WriteFile(filepath.Join(nsDir, namestore.FencedFilename), []byte("dirty\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	withCutoff := strings.Replace(string(plainCopy), "  test-agent:\n", "  test-agent:\n    identities-not-before: "+now.Add(time.Hour).Format(time.RFC3339)+"\n", 1)
	if err := gw.svc.Reload(encryptGatewayFixture(t, []byte(withCutoff), [][]string{{testSymRecipient}}, 0, symPass)); !errors.Is(err, namestore.ErrFenced) {
		t.Fatalf("expected fenced reload to fail with ErrFenced, got: %v", err)
	}
	enrolledCli.CloseIdleConnections()
	assertAll503Code("fenced", enrolledCli, "store_fenced")

	badCli := newMTLSClient(otherTLSCert, true)
	defer badCli.CloseIdleConnections()
	if resp, err := badCli.Get("https://" + gw.agentAddr + "/gw/v1/capabilities"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("untrusted cert completed TLS handshake after re-lock")
	}

	// 5. After manager Close(), direct handler calls return 503 shutting_down (not locked).
	if err := gw.svc.Close(); err != nil {
		t.Fatalf("svc.Close: %v", err)
	}
	for _, tc := range []struct{ method, path string }{
		{http.MethodPost, enroll.RouteEnroll},
		{http.MethodGet, "/gw/v1/capabilities"},
		{http.MethodGet, "/fwd/https/api.example.com/v1/test"},
		{http.MethodGet, "/hcloud/staging/v1/servers"},
	} {
		req := httptest.NewRequest(tc.method, "https://gateway.internal"+tc.path, strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		gw.agentHandler.ServeHTTP(rec, req)
		var env struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		if rec.Code != http.StatusServiceUnavailable || json.Unmarshal(rec.Body.Bytes(), &env) != nil || env.Error.Code != "shutting_down" {
			t.Fatalf("closed %s %s = %d %s, want 503 shutting_down", tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestLockedStartupWithoutAgentIdentityUsesEmptyPool(t *testing.T) {
	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	const pass = "locked-no-ai-passphrase"
	symPass := map[string]string{testSymRecipient: pass}

	encYAML, srvCAPEM := makeGatewayFixture(t, idpSrv.URL, [][]string{{testSymRecipient}}, 0, symPass, func(plain []byte) []byte {
		s := string(plain)
		if idx := strings.Index(s, "\nagent-identity:"); idx >= 0 {
			s = s[:idx] + "\n"
		}
		// Clients require agent-identity on unlock; remove clients so the config
		// models a Baxter instance with no agent identity configured.
		start := strings.Index(s, "\nclients:\n")
		end := strings.Index(s, "\n# baxter-bootstrap\nunlock:\n")
		if start < 0 || end < 0 || end <= start {
			t.Fatal("fixture missing clients/unlock markers")
		}
		s = s[:start] + s[end:]
		return []byte(s)
	})

	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{testSymRecipient},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 100),
	})
	if err != nil {
		t.Fatalf("locked startup without agent-identity failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = gw.shutdown(ctx)
	}()
	if !gw.svc.IsLocked() {
		t.Fatal("expected Baxter to start locked")
	}

	// Empty client CA pool: any client certificate is rejected during TLS handshake.
	now := time.Now().UTC()
	anyCA, err := agentpki.GenerateCA("untrusted CA", now.Add(-time.Hour), 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	anyKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	anyPEM, _, err := agentpki.IssueLeaf(anyCA, agentpki.LeafParams{
		Name: "any-2", PublicKey: anyKey.PublicKey(),
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
	})
	if err != nil {
		t.Fatal(err)
	}
	anyBlock, _ := pem.Decode(anyPEM)
	anyCert := tls.Certificate{Certificate: [][]byte{anyBlock.Bytes}, PrivateKey: anyKey}

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(srvCAPEM) {
		t.Fatal("append server CA")
	}
	mtlsCfg := tlsutil.GatewayClientConfig("gateway.internal", pool)
	mtlsCfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return &anyCert, nil
	}
	mtlsCli := &http.Client{Timeout: 5 * time.Second, Transport: &http3.Transport{TLSClientConfig: mtlsCfg}}
	defer mtlsCli.CloseIdleConnections()
	if resp, err := mtlsCli.Get("https://" + gw.agentAddr + "/gw/v1/capabilities"); err == nil {
		_ = resp.Body.Close()
		t.Fatal("client cert completed TLS handshake against empty locked pool")
	}

	// Only enrollment accepts anonymous clients. Forwarding requires mTLS
	// just like the control routes, even when the gateway is locked.
	anonCli := newAgentHTTPClient(t, srvCAPEM)
	defer anonCli.CloseIdleConnections()
	if resp, err := anonCli.Get("https://" + gw.agentAddr + "/gw/v1/capabilities"); err != nil {
		t.Fatalf("anon GET capabilities: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("anon GET capabilities = %d, want 401", resp.StatusCode)
		}
	}
	checkEnrollment(t, gw, srvCAPEM, http.StatusServiceUnavailable)
	if resp, err := anonCli.Get("https://" + gw.agentAddr + "/fwd/https/api.example.com/v1/test"); err != nil {
		t.Fatalf("anon GET /fwd/: %v", err)
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("anon GET /fwd/ = %d, want 401", resp.StatusCode)
		}
	}

	if err := gw.svc.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(pass)}); err != nil {
		t.Fatalf("Unlock without agent-identity: %v", err)
	}
	if gw.svc.IsLocked() || gw.svc.Config().AgentIdentity != nil {
		t.Fatalf("unexpected post-unlock state: locked=%v agent-identity=%v", gw.svc.IsLocked(), gw.svc.Config().AgentIdentity)
	}
}

func TestKeepAliveConnectionAcrossUnlockRefusesDisabledAndCutoff(t *testing.T) {
	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	const (
		pass        = "keepalive-unlock-passphrase"
		activeTok   = "gwc_keepalive_active_0123456789abcdef012345678A"
		disabledTok = "gwc_keepalive_disabled_0123456789abcdef0123456A"
		cutoffTok   = "gwc_keepalive_cutoff_0123456789abcdef012345678A"
	)
	symPass := map[string]string{testSymRecipient: pass}

	var plainBase string
	encInitial, srvCAPEM := makeGatewayFixture(t, idpSrv.URL, [][]string{{testSymRecipient}}, 0, symPass, func(plain []byte) []byte {
		s := strings.Replace(string(plain),
			"clients:\n  test-agent:\n    token-hash: "+config.HashClientToken(testBootstrapToken),
			fmt.Sprintf("clients:\n  active-client:\n    token-hash: %s\n  disabled-client:\n    token-hash: %s\n  cutoff-client:\n    token-hash: %s",
				config.HashClientToken(activeTok),
				config.HashClientToken(disabledTok),
				config.HashClientToken(cutoffTok)),
			1)
		if s == string(plain) {
			t.Fatal("failed to replace clients block")
		}
		plainBase = s
		return []byte(s)
	})

	// Phase 1: Start first Baxter, unlock it, and enroll all three clients.
	gw1, err := startGateway(gatewayOptions{
		rawYAML:           encInitial,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{testSymRecipient},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 100),
	})
	if err != nil {
		t.Fatalf("start gw1: %v", err)
	}
	if err := gw1.svc.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(pass)}); err != nil {
		_ = gw1.shutdown(context.Background())
		t.Fatalf("unlock gw1: %v", err)
	}

	srvPool := x509.NewCertPool()
	if !srvPool.AppendCertsFromPEM(srvCAPEM) {
		t.Fatal("append server CA")
	}
	enrollClient := func(tok, slug string) (tls.Certificate, string) {
		t.Helper()
		// Enrollment durably writes the namespace. This keep-alive test
		// waits for the response independently of that setup cost.
		anonCli := &http.Client{
			Transport: &http3.Transport{TLSClientConfig: tlsutil.GatewayClientConfig("gateway.internal", srvPool)},
		}
		defer anonCli.CloseIdleConnections()
		key, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		csr, err := agentpki.CreateCSR(key)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := json.Marshal(enrollproto.EnrollRequest{Origin: "https://gateway.internal", CSR: string(csr)})
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+gw1.agentAddr+enroll.RouteEnroll, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := anonCli.Do(req)
		if err != nil {
			t.Fatalf("enroll %s: %v", slug, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("enroll %s = %d %s", slug, resp.StatusCode, string(raw))
		}
		var er enrollproto.EnrollResponse
		if err := json.Unmarshal(raw, &er); err != nil {
			t.Fatal(err)
		}
		blk, _ := pem.Decode([]byte(er.Certificate))
		return tls.Certificate{Certificate: [][]byte{blk.Bytes}, PrivateKey: key}, er.EnrolledAt
	}

	activeCert, _ := enrollClient(activeTok, "active")
	disabledCert, _ := enrollClient(disabledTok, "disabled")
	cutoffCert, cutoffEnrolledAt := enrollClient(cutoffTok, "cutoff")

	// Shut down gw1 cleanly so the namespace writer flock is released.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := gw1.shutdown(shutdownCtx); err != nil {
		t.Fatalf("shutdown gw1: %v", err)
	}

	// Phase 2: Build updated config where disabled-client is removed and
	// cutoff-client has identities-not-before at its enrollment timestamp,
	// then start gw2 locked against the same namespace.
	updatedPlain := strings.Replace(plainBase,
		fmt.Sprintf("  disabled-client:\n    token-hash: %s\n", config.HashClientToken(disabledTok)),
		"",
		1)
	updatedPlain = strings.Replace(updatedPlain,
		fmt.Sprintf("  cutoff-client:\n    token-hash: %s\n", config.HashClientToken(cutoffTok)),
		fmt.Sprintf("  cutoff-client:\n    token-hash: %s\n    identities-not-before: %q\n", config.HashClientToken(cutoffTok), cutoffEnrolledAt),
		1)
	encUpdated := encryptGatewayFixture(t, []byte(updatedPlain), [][]string{{testSymRecipient}}, 0, symPass)

	gw2, err := startGateway(gatewayOptions{
		rawYAML:           encUpdated,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{testSymRecipient},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 200),
	})
	if err != nil {
		t.Fatalf("start gw2 locked: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = gw2.shutdown(ctx)
	}()
	if !gw2.svc.IsLocked() {
		t.Fatal("expected gw2 to start locked")
	}

	newKeepAliveClient := func(cc tls.Certificate) *http.Client {
		cfg := tlsutil.GatewayClientConfig("gateway.internal", srvPool)
		cfg.Certificates = []tls.Certificate{cc}
		return &http.Client{
			Timeout:   5 * time.Second,
			Transport: &http3.Transport{TLSClientConfig: cfg},
		}
	}

	activeCli := newKeepAliveClient(activeCert)
	defer activeCli.CloseIdleConnections()
	disabledCli := newKeepAliveClient(disabledCert)
	defer disabledCli.CloseIdleConnections()
	cutoffCli := newKeepAliveClient(cutoffCert)
	defer cutoffCli.CloseIdleConnections()

	doReq := func(cli *http.Client, method, path, body string) (int, string, bool) {
		t.Helper()
		var reused bool
		trace := &httptrace.ClientTrace{
			GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
		}
		var bodyReader io.Reader
		if body != "" {
			bodyReader = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(httptrace.WithClientTrace(context.Background(), trace), method, "https://"+gw2.agentAddr+path, bodyReader)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := cli.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		raw, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		var env struct {
			Error struct {
				Code string `json:"code"`
			} `json:"error"`
		}
		_ = json.Unmarshal(raw, &env)
		return resp.StatusCode, env.Error.Code, reused
	}

	// Open keep-alive mTLS connections while gw2 is locked; all three receive 503 locked.
	for name, cli := range map[string]*http.Client{
		"active":   activeCli,
		"disabled": disabledCli,
		"cutoff":   cutoffCli,
	} {
		status, code, _ := doReq(cli, http.MethodGet, "/gw/v1/capabilities", "")
		if status != http.StatusServiceUnavailable || code != "locked" {
			t.Fatalf("locked %s capabilities = (%d, %q), want (503, locked)", name, status, code)
		}
	}

	// Phase 3: Unlock gw2 without closing the existing TLS connections.
	if err := gw2.svc.Unlock(context.Background(), config.UnlockInput{Passphrase: secret.New(pass)}); err != nil {
		t.Fatalf("unlock gw2: %v", err)
	}

	// On the SAME reused TLS connections: disabled and cut-off identities must
	// be refused on both control and renew routes, while active succeeds.
	for name, cli := range map[string]*http.Client{
		"disabled": disabledCli,
		"cutoff":   cutoffCli,
	} {
		status, code, reused := doReq(cli, http.MethodGet, "/gw/v1/capabilities", "")
		if !reused {
			t.Fatalf("post-unlock %s capabilities did not reuse the locked keep-alive connection", name)
		}
		if status != http.StatusForbidden || code != "client_disabled" {
			t.Fatalf("post-unlock %s capabilities = (%d, %q), want (403, client_disabled)", name, status, code)
		}
		rStatus, rCode, rReused := doReq(cli, http.MethodPost, enroll.RouteRenew, `{}`)
		if !rReused {
			t.Fatalf("post-unlock %s renew did not reuse the keep-alive connection", name)
		}
		if rStatus != http.StatusForbidden || rCode != "client_disabled" {
			t.Fatalf("post-unlock %s renew = (%d, %q), want (403, client_disabled)", name, rStatus, rCode)
		}
	}

	status, _, reused := doReq(activeCli, http.MethodGet, "/gw/v1/capabilities", "")
	if !reused {
		t.Fatal("post-unlock active capabilities did not reuse the locked keep-alive connection")
	}
	if status != http.StatusOK {
		t.Fatalf("post-unlock active capabilities = %d, want 200", status)
	}
}

func TestGatewayStartup_OIDCRedirectDoesNotLeakLocationURL(t *testing.T) {
	const locationCanary = "https://evil.example/secret-location?token=abc123"
	ageID := agekey.NewX25519(t)
	keyPath := filepath.Join(t.TempDir(), "instance.age")
	if err := os.WriteFile(keyPath, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	redirectSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", locationCanary)
		w.WriteHeader(http.StatusFound)
	}))
	t.Cleanup(redirectSrv.Close)

	encYAML, _ := makeGatewayFixture(t, redirectSrv.URL, [][]string{{ageID.Recipient().String()}}, 0, nil)
	_, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{ageID.Recipient().String()},
		ageKeyFiles:       []string{keyPath},
		oidcHTTPClient:    redirectSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		log:               auditlog.New(&bytes.Buffer{}, 50),
	})
	if err == nil {
		t.Fatal("expected startGateway to fail on OIDC discovery redirect")
	}
	var discErr *idp.DiscoveryError
	if !errors.As(err, &discErr) || discErr.Class != idp.DiscoveryFailureRedirect {
		t.Fatalf("DiscoveryError = %+v, want class %s (err=%v)", discErr, idp.DiscoveryFailureRedirect, err)
	}
	diag := cfgval.Diagnostic(err, "Baxter startup failed").Error()
	if strings.Contains(diag, "evil.example") || strings.Contains(diag, "secret-location") || strings.Contains(diag, "abc123") {
		t.Fatalf("startup diagnostic leaked redirect Location URL: %q", diag)
	}
	if !strings.Contains(diag, "(redirect)") {
		t.Fatalf("startup diagnostic missing redirect class: %q", diag)
	}
}
