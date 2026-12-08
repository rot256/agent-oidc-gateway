package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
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
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"filippo.io/age/armor"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/rot256/age-plugin-sym/sym"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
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

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshIndent := strings.ReplaceAll(strings.TrimRight(string(pem.EncodeToMemory(sshBlock)), "\n"), "\n", "\n    ")

	plainYAML := []byte(fmt.Sprintf(`instance: gw1
listen:
  addr: 127.0.0.1:0
  cert: %s
  key: %s
status_page:
  addr: 127.0.0.1:0
  cert: %s
  key: %s
  base_url: https://status.internal
idp:
  issuer: %s
  client_id: gateway-gw1
  client_secret: test-client-secret
clients:
  test-agent:
    token_hash: %s
unlock:
  - "user:approver-1"
credential_groups:
  all-github: ["github:* *"]
access:
  "gateway:sessions": ["user:approver-1"]
  "gateway:revoke": ["user:approver-1"]
  all-github: ["user:approver-1"]
lifetimes:
  access: 12h
github:
  token: ghp_test
  ssh_key: |
    %s
  host_keys: ["ssh-ed25519 AAAA"]
  identity: { name: Owner, email: owner@example.com }
  push: { force_own_prefix: false, deny_github_dir: true }
signing:
  key: |
    %s
`, agentCertPath, agentKeyPath, statusCertPath, statusKeyPath, issuerURL, config.HashClientToken(testBootstrapToken), sshIndent, sshIndent))

	plainYAML = append(plainYAML, enrolled.YAML(enrolled.Namespace(t, time.Now()))...)

	for _, edit := range edits {
		plainYAML = edit(plainYAML)
	}
	return encryptGatewayFixture(t, plainYAML, groups, threshold, symPass), ca.certPEM
}

func encryptGatewayFixture(t *testing.T, plainYAML []byte, groups [][]string, threshold int, symPass map[string]string, encryptedFields ...string) []byte {
	t.Helper()
	fields := "^(client_secret|token|ssh_key|value|ca_key|ca_cert)$"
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
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:       keyGroups,
			ShamirThreshold: threshold,
			EncryptedRegex:  fields,
			LastModified:    time.Now().UTC(),
			Version:         "3.13.3",
		},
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
			base:  &http.Transport{TLSClientConfig: tlsCfg},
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
		t.Fatalf("expected gateway to start unlocked")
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

	// Wrong passphrase keeps the gateway locked.
	if err := gw.svc.Unlock(ctx, config.UnlockInput{Passphrase: "wrong-passphrase"}); err == nil {
		t.Fatalf("wrong passphrase unexpectedly unlocked gateway")
	}
	if !gw.svc.IsLocked() {
		t.Fatalf("gateway should remain locked after wrong passphrase")
	}

	if err := gw.svc.Unlock(ctx, config.UnlockInput{HasPassphrase: true, Passphrase: passphrase}); err != nil {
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
	if err := gw.svc.Unlock(ctx, config.UnlockInput{HasPassphrase: true, Passphrase: ""}); err != nil {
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

	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshBlock, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshIndent := strings.ReplaceAll(strings.TrimRight(string(pem.EncodeToMemory(sshBlock)), "\n"), "\n", "\n    ")
	agentKeyIndent := strings.ReplaceAll(strings.TrimRight(string(agentKey), "\n"), "\n", "\n    ")

	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	plainYAML := []byte(fmt.Sprintf(`instance: gw1
listen:
  addr: 127.0.0.1:0
  cert: %s
  key: |
    %s
status_page:
  addr: 127.0.0.1:0
  cert: %s
  key: %s
  base_url: https://status.internal
idp:
  issuer: %s
  client_id: gateway-gw1
  client_secret: test-client-secret
clients:
  test-agent:
    token_hash: %s
unlock:
  - "user:approver-1"
credential_groups:
  all-github: ["github:* *"]
access:
  "gateway:sessions": ["user:approver-1"]
  "gateway:revoke": ["user:approver-1"]
  all-github: ["user:approver-1"]
lifetimes:
  access: 12h
github:
  token: ghp_test
  ssh_key: |
    %s
  host_keys: ["ssh-ed25519 AAAA"]
  identity: { name: Owner, email: owner@example.com }
  push: { force_own_prefix: false, deny_github_dir: true }
signing:
  key: |
    %s
`, agentCertPath, agentKeyIndent, statusCertPath, statusKeyPath, idpSrv.URL, config.HashClientToken(testBootstrapToken), sshIndent, sshIndent))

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
			KeyGroups:      []sops.KeyGroup{{mk}},
			EncryptedRegex: "^(client_secret|token|ssh_key|key|ca_key|ca_cert)$",
			LastModified:   time.Now().UTC(),
			Version:        "3.13.3",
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

	// Start with encrypted inline listen.key and status_page.key override.
	gw, err := startGateway(gatewayOptions{
		rawYAML:            encYAML,
		allowedTypes:       []string{"age"},
		allowedRecipients:  []string{ageID.Recipient().String()},
		ageKeyFiles:        []string{keyPath},
		statusAddrOverride: "127.0.0.1:0",
		statusCertOverride: statusCertPath,
		statusKeyOverride:  statusKeyPath,
		oidcHTTPClient:     idpSrv.Client(),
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
		t.Fatalf("expected locked gateway")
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
		return bytes.ReplaceAll(b, []byte("base_url: https://status.internal"), []byte("base_url: http://status.internal"))
	}

	// 1. Locked startup must reject an http:// status_page.base_url during bootstrap.
	lockedHTTPYAML, _ := makeGatewayFixture(t, idpSrv.URL, [][]string{{symRecip}}, 0, map[string]string{symRecip: "pw"}, httpBaseEdit)
	if gw, err := startGateway(gatewayOptions{
		rawYAML:           lockedHTTPYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{symRecip},
		oidcHTTPClient:    idpSrv.Client(),
		log:               auditlog.New(&bytes.Buffer{}, 20),
	}); err == nil || !strings.Contains(err.Error(), "status_page.base_url") || !strings.Contains(err.Error(), "https://") {
		if gw != nil {
			gw.shutdown(context.Background())
		}
		t.Fatalf("locked startup with http status_page.base_url: err = %v, want https:// validation error", err)
	}

	// 2. Unlocked startup must also reject an http:// status_page.base_url.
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
		log:               auditlog.New(&bytes.Buffer{}, 20),
	}); err == nil || !strings.Contains(err.Error(), "status_page.base_url") || !strings.Contains(err.Error(), "https://") {
		if gw != nil {
			gw.shutdown(context.Background())
		}
		t.Fatalf("unlocked startup with http status_page.base_url: err = %v, want https:// validation error", err)
	}

	// 3. Locked startup with https:// status_page.base_url and with omitted base_url
	// both produce an https:// OIDC login callback URL.
	for _, tc := range []struct {
		name     string
		edit     func([]byte) []byte
		wantHost string // empty means bound gw.statusAddr
	}{
		{
			name:     "configured https base_url",
			wantHost: "status.internal",
		},
		{
			name: "omitted base_url defaults to https bound listener",
			edit: func(b []byte) []byte {
				return bytes.ReplaceAll(b, []byte("  base_url: https://status.internal\n"), nil)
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

	for _, tc := range []struct {
		name       string
		addr       string
		serverName string
	}{
		{name: "status", addr: gw.statusAddr, serverName: "status.internal"},
		{name: "agent", addr: gw.agentAddr, serverName: "gateway.internal"},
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
