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
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
)

func startFakeHCloudUpstream(t *testing.T, stagingSecret, prodSecret string) (srv *httptest.Server, caPEM string, observedAuth func() []string) {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "fake-hcloud-ca"},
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
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost", "api.hetzner.cloud"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu   sync.Mutex
		seen []string
	)
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/servers", func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		mu.Lock()
		seen = append(seen, auth)
		mu.Unlock()

		w.Header().Set("Content-Type", "application/json")
		switch auth {
		case "Bearer " + stagingSecret:
			_, _ = w.Write([]byte(`{"project":"staging","servers":[{"name":"staging-web-1"}]}`))
		case "Bearer " + prodSecret:
			_, _ = w.Write([]byte(`{"project":"prod","servers":[{"name":"prod-db-1"}]}`))
		default:
			http.Error(w, `{"error":{"code":"unauthorized"}}`, http.StatusUnauthorized)
		}
	})

	srv = httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	observedAuth = func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
	return srv, caPEM, observedAuth
}

func TestHCloudTwoProjectsIsolation(t *testing.T) {
	const (
		stagingSecret = "hc-staging-project-a-secret-do-not-leak"
		prodSecret    = "hc-prod-project-b-secret-do-not-leak"
	)

	upstream, upstreamCAPEM, observedAuth := startFakeHCloudUpstream(t, stagingSecret, prodSecret)
	upstreamOrigin := upstream.URL
	upstreamHostPort := strings.TrimPrefix(upstreamOrigin, "https://")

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
	caIndent := strings.ReplaceAll(strings.TrimRight(upstreamCAPEM, "\n"), "\n", "\n          ")

	plainYAML := []byte(fmt.Sprintf(`instance: gw-hcloud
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
  hcloud-staging: ["token:use hcloud-staging@%s"]
  hcloud-prod: ["token:use hcloud-prod@%s"]
access:
  "gateway:sessions": ["user:approver-1"]
  "gateway:revoke": ["user:approver-1"]
  hcloud-staging: none
  hcloud-prod: ["user:approver-1"]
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
secrets:
  hcloud-staging:
    value: %s
    destinations:
      - origin: %s
        ca: |
          %s
    inject:
      header: "Authorization: Bearer {}"
  hcloud-prod:
    value: %s
    destinations:
      - origin: %s
        ca: |
          %s
    inject:
      header: "Authorization: Bearer {}"
limits:
  mirror_disk: 50GiB
`,
		agentCertPath, agentKeyPath,
		statusCertPath, statusKeyPath,
		config.HashClientToken(testMCPClientToken),
		upstreamOrigin, upstreamOrigin,
		sshIndent, sshIndent,
		stagingSecret, upstreamOrigin, caIndent,
		prodSecret, upstreamOrigin, caIndent,
	))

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
	tree.Metadata.MessageAuthenticationCode, err = cipher.Encrypt(mac, dk, tree.Metadata.LastModified.Format(time.RFC3339))
	if err != nil {
		t.Fatal(err)
	}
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
	agentHTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer agentHTTP.CloseIdleConnections()

	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "hcloud-agent", Version: "1.0.0"}, nil)
	mcpSession, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "https://" + gw.agentAddr + "/mcp",
		HTTPClient:           agentHTTP,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	defer mcpSession.Close()

	statusHTTP := newStatusHTTPClient(t, ca.certPEM)
	defer statusHTTP.CloseIdleConnections()
	statusBase := "https://" + gw.statusAddr
	signInStatusUI(t, statusHTTP, statusBase, uiAuth, idp.User{Sub: "approver-1", Username: "approver-1"})

	fwdServersURL := "https://" + gw.agentAddr + "/fwd/https/" + upstreamHostPort + "/v1/servers"
	callServers := func(token string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, fwdServersURL, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := agentHTTP.Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", fwdServersURL, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	// 1. Project A (hcloud-staging) is auto-approved (access: none).
	stagingTarget := "hcloud-staging@" + upstreamOrigin
	resA, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{{"permission": "token:use", "target": stagingTarget}},
		},
	})
	if err != nil || resA.IsError {
		t.Fatalf("request_access(hcloud-staging) failed: err=%v res=%+v", err, resA)
	}
	rawA, _ := json.Marshal(resA.StructuredContent)
	var outA mcpserver.RequestAccessOutput
	_ = json.Unmarshal(rawA, &outA)
	if outA.Status != "approved" || outA.SessionKey == "" || len(outA.Tokens) != 1 {
		t.Fatalf("expected immediate approval with 1 token for hcloud-staging, got: %+v", outA)
	}
	sessionKey := outA.SessionKey
	stagingToken := outA.Tokens[0].Token

	// Calling the shared destination with project A's token injects ONLY project A's key.
	code, body := callServers(stagingToken)
	if code != http.StatusOK || !strings.Contains(body, `"project":"staging"`) {
		t.Fatalf("staging call = (%d, %q), want 200 with staging project", code, body)
	}
	if auths := observedAuth(); len(auths) != 1 || auths[0] != "Bearer "+stagingSecret {
		t.Fatalf("upstream auth headers = %v, want [Bearer <stagingSecret>]", auths)
	}

	// 2. Project B (hcloud-prod) shares the exact same destination, yet MUST require approval.
	prodTarget := "hcloud-prod@" + upstreamOrigin
	resB, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"session_key": sessionKey,
			"pairs":       []map[string]any{{"permission": "token:use", "target": prodTarget}},
		},
	})
	if err != nil || resB.IsError {
		t.Fatalf("request_access(hcloud-prod) failed: err=%v res=%+v", err, resB)
	}
	rawB, _ := json.Marshal(resB.StructuredContent)
	var outB mcpserver.RequestAccessOutput
	_ = json.Unmarshal(rawB, &outB)
	if outB.Status != "pending" || outB.RequestID == "" || len(outB.Tokens) != 0 {
		t.Fatalf("expected pending approval for hcloud-prod, got: %+v", outB)
	}

	// While prod is still pending, stagingToken still injects only stagingSecret.
	code, body = callServers(stagingToken)
	if code != http.StatusOK || !strings.Contains(body, `"project":"staging"`) {
		t.Fatalf("staging call while prod pending = (%d, %q)", code, body)
	}

	// 3. Approve project B via the status UI and retrieve its separate gwt_ token.
	approveViaStatusUI(t, statusHTTP, statusBase, outB.RequestID)
	stRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "access_status",
		Arguments: map[string]any{
			"session_key":  sessionKey,
			"request":      outB.RequestID,
			"wait_seconds": 0,
		},
	})
	if err != nil || stRes.IsError {
		t.Fatalf("access_status(hcloud-prod) failed: err=%v res=%+v", err, stRes)
	}
	stRaw, _ := json.Marshal(stRes.StructuredContent)
	var stOut mcpserver.AccessStatusOutput
	_ = json.Unmarshal(stRaw, &stOut)
	if stOut.Status != "approved" || len(stOut.Tokens) != 1 {
		t.Fatalf("expected approved hcloud-prod with 1 token, got: %+v", stOut)
	}
	prodToken := stOut.Tokens[0].Token
	if prodToken == stagingToken {
		t.Fatalf("staging and prod tokens must be distinct")
	}

	// 4. Both projects live on the same session and destination: each token injects only its own key.
	code, body = callServers(stagingToken)
	if code != http.StatusOK || !strings.Contains(body, `"project":"staging"`) {
		t.Fatalf("staging call with both grants active = (%d, %q)", code, body)
	}
	code, body = callServers(prodToken)
	if code != http.StatusOK || !strings.Contains(body, `"project":"prod"`) {
		t.Fatalf("prod call with both grants active = (%d, %q)", code, body)
	}

	auths := observedAuth()
	wantAuths := []string{
		"Bearer " + stagingSecret,
		"Bearer " + stagingSecret,
		"Bearer " + stagingSecret,
		"Bearer " + prodSecret,
	}
	if len(auths) != len(wantAuths) {
		t.Fatalf("observed %d upstream calls (%v), want %d", len(auths), auths, len(wantAuths))
	}
	for i := range wantAuths {
		if auths[i] != wantAuths[i] {
			t.Fatalf("upstream call %d Authorization = %q, want %q", i, auths[i], wantAuths[i])
		}
	}

	// 5. Presenting both tokens in the same request is rejected without reaching the upstream.
	mixReq, err := http.NewRequestWithContext(ctx, http.MethodGet, fwdServersURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	mixReq.Header.Set("Authorization", "Bearer "+stagingToken)
	mixReq.Header.Set("X-Other-Token", prodToken)
	mixResp, err := agentHTTP.Do(mixReq)
	if err != nil {
		t.Fatalf("mixed-token request: %v", err)
	}
	mixResp.Body.Close()
	if mixResp.StatusCode != http.StatusForbidden {
		t.Fatalf("mixed-token status = %d, want 403", mixResp.StatusCode)
	}
	if len(observedAuth()) != len(wantAuths) {
		t.Fatalf("mixed-token request must not reach upstream")
	}

	// 6. Revoking project B's grant invalidates prodToken while stagingToken stays scoped to project A.
	snap, err := gw.svc.StatusSnapshot(ctx)
	if err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	var sessID, prodGrantID string
	for _, s := range snap.Sessions {
		for _, g := range s.Grants {
			for _, p := range g.Pairs {
				if p.Target.Secret == "hcloud-prod" {
					sessID = s.ID
					prodGrantID = g.ID
				}
			}
		}
	}
	if sessID == "" || prodGrantID == "" {
		t.Fatalf("expected active hcloud-prod grant in StatusSnapshot, got %+v", snap.Sessions)
	}
	if err := gw.svc.RevokeGrant(ctx, sessID, prodGrantID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant(hcloud-prod): %v", err)
	}

	code, _ = callServers(prodToken)
	if code != http.StatusUnauthorized && code != http.StatusForbidden {
		t.Fatalf("revoked prodToken status = %d, want 401 or 403", code)
	}
	code, body = callServers(stagingToken)
	if code != http.StatusOK || !strings.Contains(body, `"project":"staging"`) {
		t.Fatalf("stagingToken after prod revoke = (%d, %q), want 200 staging", code, body)
	}

	// 7. No upstream secret or gwt_ token may appear in audit logs.
	logs := logBuf.String()
	for _, sensitive := range []string{stagingSecret, prodSecret, stagingToken, prodToken} {
		if strings.Contains(logs, sensitive) {
			t.Errorf("audit log leaked sensitive value %q", sensitive)
		}
	}
}
