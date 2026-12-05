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
	"testing"
	"time"

	"github.com/getsops/sops/v3"
	"github.com/getsops/sops/v3/aes"
	sopsage "github.com/getsops/sops/v3/age"
	sopsconfig "github.com/getsops/sops/v3/config"
	"github.com/getsops/sops/v3/keyservice"
	sopsyaml "github.com/getsops/sops/v3/stores/yaml"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
)

func TestHCloudPolicyProxyE2E(t *testing.T) {
	const (
		stagingToken = "hc-policy-staging-secret-token"
		prodToken    = "hc-policy-prod-secret-token"
	)

	// Start a minimal TLS Hetzner Cloud upstream holding labeled/unlabeled servers.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(200),
		Subject:               pkix.Name{CommonName: "fake-hcloud-policy-ca"},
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
	caCert, _ := x509.ParseCertificate(caDER)
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(201),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	upstreamCAPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))

	var mu sync.Mutex
	var createdLabels map[string]any
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/servers", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+stagingToken {
			http.Error(w, `{"error":{"code":"unauthorized"}}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodPost {
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			mu.Lock()
			createdLabels, _ = body["labels"].(map[string]any)
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"server":{"id":42,"name":"created","labels":{"env":"dev"}}}`))
			return
		}
		_, _ = w.Write([]byte(`{"servers":[{"id":10,"name":"dev-box","labels":{"env":"dev"}}]}`))
	})
	mux.HandleFunc("/v1/servers/10", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+stagingToken {
			http.Error(w, `{"error":{"code":"unauthorized"}}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server":{"id":10,"name":"dev-box","labels":{"env":"dev"}}}`))
	})
	mux.HandleFunc("/v1/servers/11", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+stagingToken {
			http.Error(w, `{"error":{"code":"unauthorized"}}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"server":{"id":11,"name":"prod-box","labels":{}}}`))
	})
	upstream := httptest.NewUnstartedServer(mux)
	upstream.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}},
	}
	upstream.StartTLS()
	defer upstream.Close()

	ageID := agekey.NewX25519(t)
	dir := t.TempDir()
	keyPath := filepath.Join(dir, "instance.age")
	_ = os.WriteFile(keyPath, []byte(ageID.String()+"\n"), 0o600)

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
		_ = os.WriteFile(f.p, f.b, 0o600)
	}

	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshBlock, _ := ssh.MarshalPrivateKey(priv, "")
	sshIndent := strings.ReplaceAll(strings.TrimRight(string(pem.EncodeToMemory(sshBlock)), "\n"), "\n", "\n    ")

	plainYAML := []byte(fmt.Sprintf(`instance: gw-hcloud-policy
listen:
  addr: 127.0.0.1:0
  cert: %s
  key: %s
status_page:
  addr: 127.0.0.1:0
  cert: %s
  key: %s
  base_url: https://status.internal
  ui_client_id: gateway-hcloud-ui
idp:
  issuer: https://idp.example.com
  client_id: gateway-hcloud-ui
clients:
  e2e-agent:
    token_hash: "%s"
credential_groups:
  hcloud-staging-dev: ["hcloud:write staging[env=dev]"]
access:
  "gateway:sessions": ["user:approver-1"]
  "gateway:revoke": ["user:approver-1"]
  hcloud-staging-dev: ["user:approver-1"]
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
hetzner:
  projects:
    staging:
      token: %s
      description: Staging infrastructure project
      scope_label_keys: [env]
    prod:
      token: %s
      description: Production infrastructure project
limits:
  mirror_disk: 50GiB
`,
		agentCertPath, agentKeyPath,
		statusCertPath, statusKeyPath,
		config.HashClientToken(testMCPClientToken),
		sshIndent,
		stagingToken, prodToken,
	))

	store := sopsyaml.NewStore(&sopsconfig.YAMLStoreConfig{})
	branches, err := store.LoadPlainFile(plainYAML)
	if err != nil {
		t.Fatal(err)
	}
	mk, _ := sopsage.MasterKeyFromRecipient(ageID.Recipient().String())
	tree := sops.Tree{
		Branches: branches,
		Metadata: sops.Metadata{
			KeyGroups:        []sops.KeyGroup{{mk}},
			UnencryptedRegex: "^(instance|listen|status_page|idp|unlock)$",
			LastModified:     time.Now().UTC(),
			Version:          "3.13.3",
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
	tree.Metadata.MessageAuthenticationCode, _ = cipher.Encrypt(mac, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	encYAML, err := store.EmitEncryptedFile(tree)
	if err != nil {
		t.Fatal(err)
	}

	uiAuth := &e2eUIAuth{}
	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 200)

	gw, err := startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{ageID.Recipient().String()},
		ageKeyFiles:       []string{keyPath},
		log:               log,
		uiAuthOverride:    uiAuth,
		hcloudProxyOpts: []hcloudproxy.Option{
			hcloudproxy.WithCloudBaseURL(upstream.URL + "/v1"),
			hcloudproxy.WithUpstreamCA(upstreamCAPEM),
		},
	})
	if err != nil {
		t.Fatalf("startGateway: %v", err)
	}
	defer func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		gw.shutdown(ctx)
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	agentHTTP := newAgentHTTPClient(t, ca.certPEM)
	defer agentHTTP.CloseIdleConnections()

	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "hcloud-policy-agent", Version: "1.0.0"}, nil)
	mcpSession, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "https://" + gw.agentAddr + "/mcp",
		HTTPClient:           agentHTTP,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	defer mcpSession.Close()

	// 1. capabilities() lists configured Hetzner projects with descriptions (never tokens).
	capRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
	if err != nil || capRes.IsError {
		t.Fatalf("capabilities failed: err=%v res=%+v", err, capRes)
	}
	capRaw, _ := json.Marshal(capRes.StructuredContent)
	if !strings.Contains(string(capRaw), "Staging infrastructure project") || strings.Contains(string(capRaw), stagingToken) {
		t.Fatalf("capabilities output unexpected: %s", string(capRaw))
	}

	// 2. Request hcloud:write staging[env=dev] and approve via status UI.
	reqRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{{"permission": "hcloud:write", "target": "staging[env=dev]"}},
		},
	})
	if err != nil || reqRes.IsError {
		t.Fatalf("request_access failed: err=%v res=%+v", err, reqRes)
	}
	var reqOut mcpserver.RequestAccessOutput
	rawReq, _ := json.Marshal(reqRes.StructuredContent)
	_ = json.Unmarshal(rawReq, &reqOut)
	if reqOut.Status != "pending" || reqOut.RequestID == "" {
		t.Fatalf("expected pending request, got %+v", reqOut)
	}

	statusHTTP := newStatusHTTPClient(t, ca.certPEM)
	defer statusHTTP.CloseIdleConnections()
	statusBase := "https://" + gw.statusAddr
	signInStatusUI(t, statusHTTP, statusBase, uiAuth, idp.User{Sub: "approver-1", Username: "approver-1"})
	approveViaStatusUI(t, statusHTTP, statusBase, reqOut.RequestID)

	stRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "access_status",
		Arguments: map[string]any{
			"session_key":  reqOut.SessionKey,
			"request":      reqOut.RequestID,
			"wait_seconds": 0,
		},
	})
	if err != nil || stRes.IsError {
		t.Fatalf("access_status failed: err=%v res=%+v", err, stRes)
	}
	var stOut mcpserver.AccessStatusOutput
	rawSt, _ := json.Marshal(stRes.StructuredContent)
	_ = json.Unmarshal(rawSt, &stOut)
	if stOut.Status != "approved" || len(stOut.Tokens) != 1 {
		t.Fatalf("expected approved with 1 token, got %+v", stOut)
	}
	gwTok := stOut.Tokens[0].Token

	call := func(method, path, body string) int {
		t.Helper()
		var r io.Reader
		if body != "" {
			r = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, "https://"+gw.agentAddr+path, r)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+gwTok)
		resp, err := agentHTTP.Do(req)
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer resp.Body.Close()
		_, _ = io.ReadAll(resp.Body)
		return resp.StatusCode
	}

	// 3. Create server injects env=dev label.
	if code := call(http.MethodPost, "/hcloud/staging/v1/servers", `{"name":"web-1"}`); code != http.StatusCreated {
		t.Fatalf("POST /servers = %d, want 201", code)
	}
	mu.Lock()
	gotLbl := createdLabels["env"]
	mu.Unlock()
	if gotLbl != "dev" {
		t.Fatalf("upstream created server labels = %v, want env=dev", createdLabels)
	}

	// 4. Unlabeled server PUT refused; dangerous action refused; prod project refused.
	if code := call(http.MethodPut, "/hcloud/staging/v1/servers/11", `{"name":"x"}`); code != http.StatusForbidden {
		t.Fatalf("PUT unlabeled server = %d, want 403", code)
	}
	if code := call(http.MethodPost, "/hcloud/staging/v1/servers/10/actions/reset_password", ""); code != http.StatusForbidden {
		t.Fatalf("dangerous reset_password = %d, want 403", code)
	}
	if code := call(http.MethodGet, "/hcloud/prod/v1/servers", ""); code != http.StatusForbidden {
		t.Fatalf("cross-project GET prod = %d, want 403", code)
	}

	// 5. Verify no tokens leaked in audit logs.
	logs := logBuf.String()
	for _, secret := range []string{gwTok, stagingToken, prodToken} {
		if strings.Contains(logs, secret) {
			t.Errorf("audit log leaked secret %q", secret)
		}
	}
}
