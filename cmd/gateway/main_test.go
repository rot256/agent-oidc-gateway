package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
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

	"filippo.io/age"
	"filippo.io/age/armor"
	"filippo.io/age/plugin"
	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/rot256/age-plugin-sym/sym"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func startFakeDiscoveryTLS(t *testing.T, codeMethods []string, withIntrospect bool) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		doc := map[string]any{
			"issuer":                           srv.URL,
			"authorization_endpoint":           srv.URL + "/oidc/authorize",
			"token_endpoint":                   srv.URL + "/oidc/token",
			"jwks_uri":                         srv.URL + "/oidc/jwks",
			"code_challenge_methods_supported": codeMethods,
		}
		if withIntrospect {
			doc["introspection_endpoint"] = srv.URL + "/oidc/introspect"
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testOIDCFactoryForServer(srv *httptest.Server) credservice.ManagerOption {
	return credservice.WithOIDCFactory(func(cfg *config.Config) (credservice.OIDCClient, error) {
		return idp.NewApprovalProvider(idp.Config{
			Mode:         cfg.IDP.EffectiveMode(),
			Issuer:       cfg.IDP.Issuer,
			API:          cfg.IDP.API,
			ClientID:     cfg.IDP.ClientID,
			ClientSecret: cfg.IDP.ClientSecret,
			ApproverSub:  cfg.IDP.ApproverSub,
			GroupsClaim:  cfg.IDP.EffectiveGroupsClaim(),
			GroupsScope:  cfg.IDP.GroupsScope,
			MaxAuthAge:   cfg.IDP.MaxAuthAge.Std(),
			RequireAMR:   cfg.IDP.RequireAMR,
			RequireACR:   cfg.IDP.RequireACR,
			HTTPClient:   srv.Client(),
		})
	})
}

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

func makeGatewayFixture(t *testing.T, issuerURL string, groups [][]string, threshold int, symPass map[string]string) (encYAML []byte, caPEM []byte) {
	t.Helper()
	dir := t.TempDir()

	ca, err := tlsutil.GeneratePrivateCA(tlsutil.CAOptions{
		CommonName:          "test-gateway-ca",
		PermittedDNSDomains: []string{"internal"},
		Validity:            24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	agentCert, agentKey, err := ca.IssueLeafCert(tlsutil.LeafOptions{
		DNSNames: []string{"gateway.internal"},
		Validity: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	statusCert, statusKey, err := ca.IssueLeafCert(tlsutil.LeafOptions{
		DNSNames: []string{"status.internal"},
		Validity: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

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
  ui_client_id: gateway-gw1-ui
idp:
  mode: authorization-server
  issuer: %s
  api: https://gateway.example.internal
  client_id: gateway-gw1
  client_secret: test-client-secret
  approver_sub: approver-1
lifetimes:
  access: 12h
  refresh_window: 24h
  session_idle: 60m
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
limits:
  mirror_disk: 50GiB
`, agentCertPath, agentKeyPath, statusCertPath, statusKeyPath, issuerURL, sshIndent, sshIndent))

	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatal(err)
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
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:       keyGroups,
			ShamirThreshold: threshold,
			EncryptedRegex:  "^(client_secret|token|ssh_key)$",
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
	return enc, ca.CertPEM
}

func newAgentHTTPClient(t *testing.T, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CA PEM")
	}
	tlsCfg := tlsutil.GatewayClientConfig("gateway.internal", pool)
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsCfg},
		Timeout:   5 * time.Second,
	}
}

func TestGatewayStartup_UnlockedEndToEnd(t *testing.T) {
	ageID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "instance.age")
	if err := os.WriteFile(keyPath, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	oidcSrv := startFakeDiscoveryTLS(t, []string{"S256"}, true)
	encYAML, caPEM := makeGatewayFixture(t, oidcSrv.URL, [][]string{{ageID.Recipient().String()}}, 0, nil)

	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{ageID.Recipient().String()},
		ageKeyFiles:       []string{keyPath},
		oidcHTTPClient:    oidcSrv.Client(),
		managerOpts:       []credservice.ManagerOption{testOIDCFactoryForServer(oidcSrv)},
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

	// Real MCP call over TLS to /mcp must succeed without panicking on nil svc!
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "https://" + gw.agentAddr + "/mcp",
		HTTPClient:           newAgentHTTPClient(t, caPEM),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect failed: %v", err)
	}
	defer session.Close()

	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("capabilities over TLS failed: err=%v res=%+v", err, res)
	}
}

func TestGatewayStartup_LockedThenUnlockEndToEnd(t *testing.T) {
	symRecip := plugin.EncodeRecipient(sym.PluginName, []byte(sym.RecipientData))
	const passphrase = "gateway-unlock-passphrase"

	oidcSrv := startFakeDiscoveryTLS(t, []string{"S256"}, true)
	encYAML, caPEM := makeGatewayFixture(t, oidcSrv.URL, [][]string{{symRecip}}, 0, map[string]string{symRecip: passphrase})

	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{symRecip},
		oidcHTTPClient:    oidcSrv.Client(),
		managerOpts:       []credservice.ManagerOption{testOIDCFactoryForServer(oidcSrv)},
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
	httpClient := newAgentHTTPClient(t, caPEM)
	defer httpClient.CloseIdleConnections()
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "https://" + gw.agentAddr + "/mcp",
		HTTPClient:           httpClient,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect while locked failed: %v", err)
	}
	defer session.Close()

	// While locked, /mcp is bound and returns the fixed "locked" error!
	lockedRes, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
	if err != nil {
		t.Fatalf("capabilities while locked transport error: %v", err)
	}
	if !lockedRes.IsError || lockedRes.Content[0].(*mcp.TextContent).Text != "locked" {
		t.Fatalf("expected fixed 'locked' error while locked, got res=%+v", lockedRes)
	}

	// Wrong passphrase keeps the gateway locked.
	if err := gw.svc.Unlock(ctx, config.UnlockInput{Passphrase: "wrong-passphrase"}); err == nil {
		t.Fatalf("wrong passphrase unexpectedly unlocked gateway")
	}
	if !gw.svc.IsLocked() {
		t.Fatalf("gateway should remain locked after wrong passphrase")
	}

	// Unlock with the right passphrase -> same /mcp listener immediately becomes ready!
	if err := gw.svc.Unlock(ctx, config.UnlockInput{HasPassphrase: true, Passphrase: passphrase}); err != nil {
		t.Fatalf("Unlock failed: %v", err)
	}
	readyRes, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
	if err != nil || readyRes.IsError {
		t.Fatalf("capabilities after unlock failed: err=%v res=%+v", err, readyRes)
	}
}

func TestGatewayStartup_EmptyPassphraseUnlockEndToEnd(t *testing.T) {
	symRecip := plugin.EncodeRecipient(sym.PluginName, []byte(sym.RecipientData))
	oidcSrv := startFakeDiscoveryTLS(t, []string{"S256"}, true)
	encYAML, caPEM := makeGatewayFixture(t, oidcSrv.URL, [][]string{{symRecip}}, 0, map[string]string{symRecip: ""})

	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{symRecip},
		oidcHTTPClient:    oidcSrv.Client(),
		managerOpts:       []credservice.ManagerOption{testOIDCFactoryForServer(oidcSrv)},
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

	httpClient := newAgentHTTPClient(t, caPEM)
	defer httpClient.CloseIdleConnections()
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "https://" + gw.agentAddr + "/mcp",
		HTTPClient:           httpClient,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect failed: %v", err)
	}
	defer session.Close()

	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("capabilities after empty-passphrase unlock failed: err=%v res=%+v", err, res)
	}
}

func TestGatewayStartup_InlineEncryptedListenKeyAndNoKeyLeak(t *testing.T) {
	ageID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "instance.age")
	if err := os.WriteFile(keyPath, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	ca, err := tlsutil.GeneratePrivateCA(tlsutil.CAOptions{
		CommonName:          "test-inline-ca",
		PermittedDNSDomains: []string{"internal"},
		Validity:            24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	agentCert, agentKey, err := ca.IssueLeafCert(tlsutil.LeafOptions{
		DNSNames: []string{"gateway.internal"},
		Validity: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	statusCert, statusKey, err := ca.IssueLeafCert(tlsutil.LeafOptions{
		DNSNames: []string{"status.internal"},
		Validity: 24 * time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}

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

	oidcSrv := startFakeDiscoveryTLS(t, []string{"S256"}, true)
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
  ui_client_id: gateway-gw1-ui
idp:
  mode: authorization-server
  issuer: %s
  api: https://gateway.example.internal
  client_id: gateway-gw1
  client_secret: test-client-secret
  approver_sub: approver-1
lifetimes:
  access: 12h
  refresh_window: 24h
  session_idle: 60m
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
limits:
  mirror_disk: 50GiB
`, agentCertPath, agentKeyIndent, statusCertPath, statusKeyPath, oidcSrv.URL, sshIndent, sshIndent))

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
			EncryptedRegex: "^(client_secret|token|ssh_key|key)$",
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
		oidcHTTPClient:     oidcSrv.Client(),
		managerOpts:        []credservice.ManagerOption{testOIDCFactoryForServer(oidcSrv)},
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

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "e2e-inline", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "https://" + gw.agentAddr + "/mcp",
		HTTPClient:           newAgentHTTPClient(t, ca.CertPEM),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect with inline listen.key failed: %v", err)
	}
	defer session.Close()

	res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("capabilities with inline listen.key failed: err=%v res=%+v", err, res)
	}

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
		oidcHTTPClient:     oidcSrv.Client(),
		managerOpts:        []credservice.ManagerOption{testOIDCFactoryForServer(oidcSrv)},
		log:                auditlog.New(&bytes.Buffer{}, 50),
	})
	if err == nil {
		t.Fatalf("expected error for inline statusKeyOverride")
	}
	if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "BEGIN PRIVATE KEY") {
		t.Fatalf("startup error leaked inline private key material: %v", err)
	}
}

func TestGatewayStartup_ApproverSubOverrideHonoredWhileLocked(t *testing.T) {
	oidcSrv := startFakeDiscoveryTLS(t, []string{"S256"}, true)
	symRecip := plugin.EncodeRecipient(sym.PluginName, []byte(sym.RecipientData))
	encYAML, _ := makeGatewayFixture(t, oidcSrv.URL, [][]string{{symRecip}}, 0, map[string]string{symRecip: "pw"})

	gw, err := startGateway(gatewayOptions{
		rawYAML:             encYAML,
		allowedTypes:        []string{"age"},
		allowedRecipients:   []string{symRecip},
		approverSubOverride: "pinned-owner",
		oidcHTTPClient:      oidcSrv.Client(),
		managerOpts:         []credservice.ManagerOption{testOIDCFactoryForServer(oidcSrv)},
		log:                 auditlog.New(&bytes.Buffer{}, 50),
	})
	if err != nil {
		t.Fatalf("startGateway with approverSubOverride failed: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gw.shutdown(ctx)
	}()

	if !gw.svc.IsLocked() {
		t.Fatalf("expected locked gateway")
	}
	if got := gw.svc.UserRole("pinned-owner", nil); got != credservice.RoleOwner {
		t.Fatalf("UserRole(pinned-owner) while locked = %v, want RoleOwner", got)
	}
	if got := gw.svc.UserRole("approver-1", nil); got != credservice.RoleNone {
		t.Fatalf("cleartext file subject approver-1 should not be owner when -approver-sub is set; got %v", got)
	}
}

func TestGatewayStartup_RefusesMissingProviderCapabilities(t *testing.T) {
	ageID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
	keyPath := filepath.Join(t.TempDir(), "instance.age")
	if err := os.WriteFile(keyPath, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Run("missing S256", func(t *testing.T) {
		oidcSrv := startFakeDiscoveryTLS(t, []string{"plain"}, true)
		encYAML, _ := makeGatewayFixture(t, oidcSrv.URL, [][]string{{ageID.Recipient().String()}}, 0, nil)
		_, err := startGateway(gatewayOptions{
			rawYAML:           encYAML,
			allowedTypes:      []string{"age"},
			allowedRecipients: []string{ageID.Recipient().String()},
			ageKeyFiles:       []string{keyPath},
			oidcHTTPClient:    oidcSrv.Client(),
			managerOpts:       []credservice.ManagerOption{testOIDCFactoryForServer(oidcSrv)},
			log:               auditlog.New(&bytes.Buffer{}, 50),
		})
		if err == nil || !strings.Contains(err.Error(), "S256") {
			t.Fatalf("expected startup refusal for missing S256, got %v", err)
		}
	})

	t.Run("missing introspection_endpoint in authorization-server mode", func(t *testing.T) {
		oidcSrv := startFakeDiscoveryTLS(t, []string{"S256"}, false)
		encYAML, _ := makeGatewayFixture(t, oidcSrv.URL, [][]string{{ageID.Recipient().String()}}, 0, nil)
		_, err := startGateway(gatewayOptions{
			rawYAML:           encYAML,
			allowedTypes:      []string{"age"},
			allowedRecipients: []string{ageID.Recipient().String()},
			ageKeyFiles:       []string{keyPath},
			oidcHTTPClient:    oidcSrv.Client(),
			managerOpts:       []credservice.ManagerOption{testOIDCFactoryForServer(oidcSrv)},
			log:               auditlog.New(&bytes.Buffer{}, 50),
		})
		if err == nil || !strings.Contains(err.Error(), "introspection_endpoint") {
			t.Fatalf("expected startup refusal for missing introspection_endpoint, got %v", err)
		}
	})
}
