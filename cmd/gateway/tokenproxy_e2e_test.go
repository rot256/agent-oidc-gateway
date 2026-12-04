package main

import (
	"bufio"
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
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"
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
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy"
)

type e2eUIAuth struct {
	mu            sync.Mutex
	lastState     string
	lastNonce     string
	lastChallenge string
	lastRedirect  string
	nextUser      idp.User
}

func (u *e2eUIAuth) Issuer() string {
	return "https://idp.example.com"
}

func (u *e2eUIAuth) LoginAuthorizeURL(_ context.Context, redirectURI, state, nonce, codeChallenge string) (string, error) {
	u.mu.Lock()
	u.lastState = state
	u.lastNonce = nonce
	u.lastChallenge = codeChallenge
	u.lastRedirect = redirectURI
	u.mu.Unlock()
	return "https://idp.example.com/authorize?client_id=gateway-gw1-ui&state=" + url.QueryEscape(state), nil
}

func (u *e2eUIAuth) ExchangeAndVerifyUser(_ context.Context, code, redirectURI, codeVerifier, expectedNonce string) (idp.User, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if code == "" || redirectURI != u.lastRedirect || expectedNonce != u.lastNonce {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	sum := sha256.Sum256([]byte(codeVerifier))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != u.lastChallenge {
		return idp.User{}, idp.ErrIDTokenInvalid
	}
	if u.nextUser.Username != "" {
		return u.nextUser, nil
	}
	return idp.User{Sub: "approver-1", Username: "approver-1"}, nil
}

type e2eResolver struct {
	overrides map[string][]net.IPAddr
}

func (r e2eResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if ips, ok := r.overrides[host]; ok {
		return ips, nil
	}
	return net.DefaultResolver.LookupIPAddr(ctx, host)
}

func startFakeOpenAIUpstream(t *testing.T, realSecret string, sseChunk1Ack <-chan struct{}, observedCh chan<- http.Header, redirectTargetHit *atomic.Int32) (srv *httptest.Server, caPEM string) {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(10),
		Subject:               pkix.Name{CommonName: "example-api-ca"},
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
		SerialNumber:          big.NewInt(11),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:              []string{"localhost", "api.example.com"},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/v1/models", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+realSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if observedCh != nil {
			observedCh <- r.Header.Clone()
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"object":"list","data":[{"id":"example-model-1","object":"model"}]}`))
	})
	mux.HandleFunc("/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+realSecret {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte("gwt_")) {
			http.Error(w, "upstream unexpectedly saw gwt_ token in body", http.StatusInternalServerError)
			return
		}
		var req struct {
			Model  string `json:"model"`
			Stream bool   `json:"stream"`
		}
		_ = json.Unmarshal(body, &req)
		if observedCh != nil {
			observedCh <- r.Header.Clone()
		}
		if !req.Stream {
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"id":"chatcmpl-1","object":"chat.completion","choices":[{"index":0,"message":{"role":"assistant","content":"hello from stand-in"}}]}`))
			return
		}

		// SSE streaming response: flush chunk 1, wait for client to prove it
		// received chunk 1 before emitting chunk 2 (proves zero whole-body buffering).
		w.Header().Set("Content-Type", "text/event-stream")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		flusher, ok := w.(http.Flusher)
		if !ok {
			return
		}
		_, _ = fmt.Fprint(w, "data: {\"id\":\"chatcmpl-sse\",\"choices\":[{\"delta\":{\"content\":\"chunk-1\"}}]}\n\n")
		flusher.Flush()

		select {
		case <-sseChunk1Ack:
		case <-r.Context().Done():
			return
		case <-time.After(5 * time.Second):
			return
		}

		_, _ = fmt.Fprint(w, "data: {\"id\":\"chatcmpl-sse\",\"choices\":[{\"delta\":{\"content\":\"chunk-2\"}}]}\n\n")
		_, _ = fmt.Fprint(w, "data: [DONE]\n\n")
		flusher.Flush()
	})
	mux.HandleFunc("/v1/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/v1/redirect-target", http.StatusFound)
	})
	mux.HandleFunc("/v1/redirect-target", func(w http.ResponseWriter, _ *http.Request) {
		if redirectTargetHit != nil {
			redirectTargetHit.Add(1)
		}
		w.WriteHeader(http.StatusOK)
	})

	srv = httptest.NewUnstartedServer(mux)
	srv.TLS = &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{leafDER},
			PrivateKey:  leafKey,
		}},
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	return srv, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
}

func newStatusHTTPClient(t *testing.T, caPEM []byte) *http.Client {
	t.Helper()
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to parse CA PEM")
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	tlsCfg := tlsutil.GatewayClientConfig("status.internal", pool)
	return &http.Client{
		Jar: jar,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Timeout:       10 * time.Second,
	}
}

func extractCSRFFromHTML(t *testing.T, htmlBody string) string {
	t.Helper()
	re := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)
	m := re.FindStringSubmatch(htmlBody)
	if len(m) != 2 {
		t.Fatalf("csrf_token not found in HTML:\n%s", htmlBody)
	}
	return m[1]
}

func signInStatusUI(t *testing.T, client *http.Client, statusBase string, uiAuth *e2eUIAuth, user idp.User) {
	t.Helper()
	uiAuth.mu.Lock()
	uiAuth.nextUser = user
	uiAuth.mu.Unlock()

	resp, err := client.Get(statusBase + "/login")
	if err != nil {
		t.Fatalf("GET /login: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("GET /login = %d", resp.StatusCode)
	}
	csrf := extractCSRFFromHTML(t, string(body))

	form := url.Values{"csrf_token": {csrf}}
	postReq, _ := http.NewRequest(http.MethodPost, statusBase+"/login", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Origin", "https://status.internal")
	postResp, err := client.Do(postReq)
	if err != nil {
		t.Fatalf("POST /login: %v", err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("POST /login = %d, want 303", postResp.StatusCode)
	}

	uiAuth.mu.Lock()
	state := uiAuth.lastState
	uiAuth.mu.Unlock()
	cbResp, err := client.Get(statusBase + "/login/callback?code=ui-code&state=" + url.QueryEscape(state))
	if err != nil {
		t.Fatalf("GET /login/callback: %v", err)
	}
	cbResp.Body.Close()
	if cbResp.StatusCode != http.StatusSeeOther {
		t.Fatalf("GET /login/callback = %d, want 303", cbResp.StatusCode)
	}
}

func approveViaStatusUI(t *testing.T, client *http.Client, statusBase, requestID string) {
	t.Helper()
	getResp, err := client.Get(statusBase + "/approve/" + requestID)
	if err != nil {
		t.Fatalf("GET /approve/%s: %v", requestID, err)
	}
	body, _ := io.ReadAll(getResp.Body)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /approve/%s = %d", requestID, getResp.StatusCode)
	}
	csrf := extractCSRFFromHTML(t, string(body))

	form := url.Values{"csrf_token": {csrf}}
	postReq, _ := http.NewRequest(http.MethodPost, statusBase+"/approve/"+requestID+"/continue", strings.NewReader(form.Encode()))
	postReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postReq.Header.Set("Origin", "https://status.internal")
	postResp, err := client.Do(postReq)
	if err != nil {
		t.Fatalf("POST /approve/%s/continue: %v", requestID, err)
	}
	postResp.Body.Close()
	if postResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /approve/%s/continue = %d, want 200", requestID, postResp.StatusCode)
	}
}

func TestTokenizedSecrets_EndToEnd(t *testing.T) {
	const realSecret = "sk-e2e-real-openai-secret-do-not-leak"

	sseChunk1Ack := make(chan struct{})
	observedHeaders := make(chan http.Header, 16)
	var redirectTargetHit atomic.Int32

	upstream, upstreamCAPEM := startFakeOpenAIUpstream(t, realSecret, sseChunk1Ack, observedHeaders, &redirectTargetHit)
	upstreamOrigin := upstream.URL
	upstreamHostPort := strings.TrimPrefix(upstreamOrigin, "https://")
	_, upstreamPort, err := net.SplitHostPort(upstreamHostPort)
	if err != nil {
		t.Fatal(err)
	}

	// Build a SOPS-encrypted config using the access list (§5.7):
	// - example-api: requires approval by user:approver-1, listed with per-destination CA
	// - auto-api: access: none (approval-free), listed with per-destination CA
	// - private-noca: loopback IP, localhost, and a hostname resolving to loopback,
	//   all WITHOUT a CA so dial-time public-IP enforcement must refuse them.
	ageID, err := age.GenerateX25519Identity()
	if err != nil {
		t.Fatal(err)
	}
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

	loopbackHostOrigin := "https://loopback-alias.example.com:" + upstreamPort
	localhostOrigin := "https://localhost:" + upstreamPort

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
  issuer: https://idp.example.com
  client_id: gateway-gw1-ui
clients:
  e2e-agent:
    token_hash: "%s"
credential_groups:
  example-apis: ["token:use example-api", "token:use private-noca"]
  auto-apis: ["token:use auto-api"]
access:
  "gateway:sessions": ["user:approver-1", "user:viewer-only"]
  "gateway:revoke": ["user:approver-1"]
  example-apis: ["user:approver-1"]
  auto-apis: none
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
  example-api:
    value: %s
    destinations:
      - origin: %s
        ca: |
          %s
      - https://other.example.com
    inject:
      header: Authorization
      format: "Bearer {}"
  auto-api:
    value: %s
    destinations:
      - origin: %s
        ca: |
          %s
    inject:
      header: Authorization
      format: "Bearer {}"
  private-noca:
    value: sk-private-noca-secret
    destinations:
      - %s
      - %s
      - %s
    inject:
      header: Authorization
      format: "Bearer {}"
limits:
  mirror_disk: 50GiB
`, agentCertPath, agentKeyPath, statusCertPath, statusKeyPath, config.HashClientToken(testMCPClientToken), sshIndent, sshIndent, realSecret, upstreamOrigin, caIndent, realSecret, upstreamOrigin, caIndent, upstreamOrigin, localhostOrigin, loopbackHostOrigin))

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
			EncryptedRegex: "^(client_secret|token|ssh_key|value)$",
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

	var (
		clockMu sync.Mutex
		now     = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	)
	clock := func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return now
	}
	advanceClock := func(d time.Duration) {
		clockMu.Lock()
		now = now.Add(d)
		clockMu.Unlock()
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
		managerOpts: []credservice.ManagerOption{
			credservice.WithClock(clock),
		},
		tokenProxyOpts: []tokenproxy.Option{
			tokenproxy.WithResolver(e2eResolver{
				overrides: map[string][]net.IPAddr{
					"loopback-alias.example.com": {{IP: net.ParseIP("127.0.0.1")}},
				},
			}),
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

	// Connect real MCP client over TLS 1.3 + X25519MLKEM768 to the agent listener.
	agentHTTP := newAgentHTTPClient(t, ca.certPEM)
	agentHTTP.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	defer agentHTTP.CloseIdleConnections()

	mcpClient := mcp.NewClient(&mcp.Implementation{Name: "e2e-agent", Version: "1.0.0"}, nil)
	mcpSession, err := mcpClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             "https://" + gw.agentAddr + "/mcp",
		HTTPClient:           agentHTTP,
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	defer mcpSession.Close()

	// Sign in to the real statuspage UI listener as approver-1 and viewer-only.
	statusHTTP := newStatusHTTPClient(t, ca.certPEM)
	defer statusHTTP.CloseIdleConnections()
	statusBase := "https://" + gw.statusAddr
	signInStatusUI(t, statusHTTP, statusBase, uiAuth, idp.User{Sub: "approver-1", Username: "approver-1"})

	viewerHTTP := newStatusHTTPClient(t, ca.certPEM)
	defer viewerHTTP.CloseIdleConnections()
	signInStatusUI(t, viewerHTTP, statusBase, uiAuth, idp.User{Sub: "viewer-only", Username: "viewer-only"})

	requestAndApproveToken := func(sessionKey, target string) (sessKey, reqID, token string) {
		t.Helper()
		args := map[string]any{
			"pairs": []map[string]any{{"permission": "token:use", "target": target}},
		}
		if sessionKey != "" {
			args["session_key"] = sessionKey
		}
		reqRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
			Name:      "request_access",
			Arguments: args,
		})
		if err != nil || reqRes.IsError {
			t.Fatalf("request_access(%s) failed: err=%v res=%+v", target, err, reqRes)
		}
		raw, _ := json.Marshal(reqRes.StructuredContent)
		var out mcpserver.RequestAccessOutput
		_ = json.Unmarshal(raw, &out)
		if out.Status != "pending" || out.RequestID == "" {
			t.Fatalf("unexpected request_access output: %+v", out)
		}
		if sessionKey == "" {
			sessionKey = out.SessionKey
		}

		// Approve through the real statuspage HTTP approval handler.
		approveViaStatusUI(t, statusHTTP, statusBase, out.RequestID)

		stRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
			Name: "access_status",
			Arguments: map[string]any{
				"session_key":  sessionKey,
				"request":      out.RequestID,
				"wait_seconds": 0,
			},
		})
		if err != nil || stRes.IsError {
			t.Fatalf("access_status(%s) failed: err=%v res=%+v", out.RequestID, err, stRes)
		}
		stRaw, _ := json.Marshal(stRes.StructuredContent)
		var stOut mcpserver.AccessStatusOutput
		_ = json.Unmarshal(stRaw, &stOut)
		if stOut.Status != "approved" || len(stOut.Tokens) != 1 {
			t.Fatalf("unexpected access_status output: %+v", stOut)
		}
		return sessionKey, out.RequestID, stOut.Tokens[0].Token
	}

	// Base URL in OpenAI SDK form: https://<gateway>/fwd/https/<host[:port]>/v1
	fwdBase := "https://" + gw.agentAddr + "/fwd/https/" + upstreamHostPort + "/v1"

	// 0a. Access list `none` grants auto-api immediately with a gwt_ token and works via /fwd/.
	autoRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{{"permission": "token:use", "target": "auto-api@" + upstreamOrigin}},
		},
	})
	if err != nil || autoRes.IsError {
		t.Fatalf("auto-api request_access failed: err=%v res=%+v", err, autoRes)
	}
	autoRaw, _ := json.Marshal(autoRes.StructuredContent)
	var autoOut mcpserver.RequestAccessOutput
	_ = json.Unmarshal(autoRaw, &autoOut)
	if !autoOut.GrantedImmediately || len(autoOut.Tokens) != 1 {
		t.Fatalf("expected immediate grant + 1 token for access:none secret, got %+v", autoOut)
	}
	autoTok := autoOut.Tokens[0].Token
	autoReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, fwdBase+"/models", nil)
	autoReq.Header.Set("Authorization", "Bearer "+autoTok)
	autoResp, err := agentHTTP.Do(autoReq)
	if err != nil {
		t.Fatalf("GET /v1/models with access:none token: %v", err)
	}
	autoResp.Body.Close()
	if autoResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /v1/models with access:none token = %d, want 200", autoResp.StatusCode)
	}
	<-observedHeaders
	// Release auto session so it does not interfere with later session checks.
	_, _ = mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "release_access",
		Arguments: map[string]any{"session_key": autoOut.SessionKey},
	})

	// 0b. Unauthorized UI user (viewer-only, not in access.example-apis) cannot approve example-api.
	reqCheckRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{{"permission": "token:use", "target": "example-api@" + upstreamOrigin}},
		},
	})
	if err != nil || reqCheckRes.IsError {
		t.Fatalf("request_access A failed: err=%v res=%+v", err, reqCheckRes)
	}
	reqCheckRaw, _ := json.Marshal(reqCheckRes.StructuredContent)
	var reqCheckOut mcpserver.RequestAccessOutput
	_ = json.Unmarshal(reqCheckRaw, &reqCheckOut)
	sessionKeyA := reqCheckOut.SessionKey
	reqIDA := reqCheckOut.RequestID

	getDenyResp, err := viewerHTTP.Get(statusBase + "/approve/" + reqIDA)
	if err != nil {
		t.Fatalf("viewer GET /approve: %v", err)
	}
	viewerHTML, _ := io.ReadAll(getDenyResp.Body)
	getDenyResp.Body.Close()
	viewerCSRF := extractCSRFFromHTML(t, string(viewerHTML))
	denyPost, _ := http.NewRequest(http.MethodPost, statusBase+"/approve/"+reqIDA+"/continue", strings.NewReader(url.Values{"csrf_token": {viewerCSRF}}.Encode()))
	denyPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	denyPost.Header.Set("Origin", statusBase)
	denyResp, err := viewerHTTP.Do(denyPost)
	if err != nil {
		t.Fatalf("viewer POST /approve/continue: %v", err)
	}
	denyResp.Body.Close()
	if denyResp.StatusCode != http.StatusForbidden {
		t.Fatalf("unauthorized approver status = %d, want 403", denyResp.StatusCode)
	}

	// 1. Authorized approver (approver-1) approves Session A's request -> agent gets gwt_ token.
	approveViaStatusUI(t, statusHTTP, statusBase, reqIDA)
	stARes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "access_status",
		Arguments: map[string]any{
			"session_key":  sessionKeyA,
			"request":      reqIDA,
			"wait_seconds": 0,
		},
	})
	if err != nil || stARes.IsError {
		t.Fatalf("access_status A failed: err=%v res=%+v", err, stARes)
	}
	stARaw, _ := json.Marshal(stARes.StructuredContent)
	var stAOut mcpserver.AccessStatusOutput
	_ = json.Unmarshal(stARaw, &stAOut)
	if stAOut.Status != "approved" || len(stAOut.Tokens) != 1 {
		t.Fatalf("unexpected access_status A: %+v", stAOut)
	}
	tokA := stAOut.Tokens[0].Token
	if !strings.HasPrefix(tokA, "gwt_") {
		t.Fatalf("expected gwt_ token, got %q", tokA)
	}

	// 2. GET /v1/models: upstream sees real secret ONLY in Authorization, never gwt_ or stripped headers.
	modelsReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, fwdBase+"/models", nil)
	modelsReq.Header.Set("Authorization", "Bearer "+tokA)
	modelsReq.Header.Set("Cookie", "session=leaked-cookie")
	modelsReq.Header.Set("Proxy-Authorization", "Basic secret")
	modelsReq.Header.Set("X-Api-Key", "attacker-extra-key")
	modelsReq.Header.Set("X-Auth-Token", "attacker-auth-token")
	modelsReq.Header.Set("OpenAI-Beta", "assistants=v2")
	modelsResp, err := agentHTTP.Do(modelsReq)
	if err != nil {
		t.Fatalf("GET /v1/models via /fwd: %v", err)
	}
	modelsBody, _ := io.ReadAll(modelsResp.Body)
	modelsResp.Body.Close()
	if modelsResp.StatusCode != http.StatusOK || !strings.Contains(string(modelsBody), "example-model-1") {
		t.Fatalf("GET /v1/models = %d body=%s", modelsResp.StatusCode, string(modelsBody))
	}
	gotHdr := <-observedHeaders
	if gotHdr.Get("Authorization") != "Bearer "+realSecret {
		t.Fatalf("upstream Authorization = %q, want Bearer <realSecret>", gotHdr.Get("Authorization"))
	}
	if gotHdr.Get("OpenAI-Beta") != "assistants=v2" {
		t.Errorf("non-credential header OpenAI-Beta was dropped")
	}
	for _, stripped := range []string{"Cookie", "Proxy-Authorization", "X-Api-Key", "X-Auth-Token"} {
		if gotHdr.Get(stripped) != "" {
			t.Errorf("credential header %s was not stripped: %q", stripped, gotHdr.Get(stripped))
		}
	}
	for k, vals := range gotHdr {
		for _, v := range vals {
			if strings.Contains(v, tokA) {
				t.Errorf("upstream saw gwt_ token in header %s", k)
			}
			if k != "Authorization" && strings.Contains(v, realSecret) {
				t.Errorf("upstream saw real secret outside inject header in %s", k)
			}
		}
	}

	// 3. POST /v1/chat/completions (non-streaming JSON).
	chatReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, fwdBase+"/chat/completions", strings.NewReader(`{"model":"example-model-1","stream":false,"messages":[{"role":"user","content":"hi"}]}`))
	chatReq.Header.Set("Authorization", "Bearer "+tokA)
	chatReq.Header.Set("Content-Type", "application/json")
	chatResp, err := agentHTTP.Do(chatReq)
	if err != nil {
		t.Fatalf("POST /v1/chat/completions JSON: %v", err)
	}
	chatBody, _ := io.ReadAll(chatResp.Body)
	chatResp.Body.Close()
	if chatResp.StatusCode != http.StatusOK || !strings.Contains(string(chatBody), "hello from stand-in") {
		t.Fatalf("chat completions JSON = %d body=%s", chatResp.StatusCode, string(chatBody))
	}
	<-observedHeaders

	// 4. POST /v1/chat/completions (SSE streaming): prove chunk-1 arrives BEFORE upstream sends chunk-2.
	sseReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, fwdBase+"/chat/completions", strings.NewReader(`{"model":"example-model-1","stream":true,"messages":[{"role":"user","content":"stream"}]}`))
	sseReq.Header.Set("Authorization", "Bearer "+tokA)
	sseReq.Header.Set("Content-Type", "application/json")
	sseResp, err := agentHTTP.Do(sseReq)
	if err != nil {
		t.Fatalf("POST /v1/chat/completions SSE: %v", err)
	}
	if sseResp.StatusCode != http.StatusOK || !strings.HasPrefix(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		sseResp.Body.Close()
		t.Fatalf("SSE status=%d content-type=%q", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}
	<-observedHeaders

	scanner := bufio.NewScanner(sseResp.Body)
	var sseLines []string
	gotChunk1 := false
	for scanner.Scan() {
		line := scanner.Text()
		if line == "" {
			continue
		}
		sseLines = append(sseLines, line)
		if !gotChunk1 && strings.Contains(line, "chunk-1") {
			gotChunk1 = true
			close(sseChunk1Ack) // Unblock upstream to send chunk-2 ONLY after client received chunk-1!
		}
	}
	sseResp.Body.Close()
	if err := scanner.Err(); err != nil {
		t.Fatalf("SSE read error: %v", err)
	}
	joinedSSE := strings.Join(sseLines, "\n")
	if !gotChunk1 || !strings.Contains(joinedSSE, "chunk-2") || !strings.Contains(joinedSSE, "[DONE]") {
		t.Fatalf("SSE stream incomplete:\n%s", joinedSSE)
	}

	// 5. Wrong destination is refused and logged as an alert.
	wrongDestReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+gw.agentAddr+"/fwd/https/other.example.com/v1/models", nil)
	wrongDestReq.Header.Set("Authorization", "Bearer "+tokA)
	wrongDestResp, err := agentHTTP.Do(wrongDestReq)
	if err != nil {
		t.Fatalf("wrong destination Do: %v", err)
	}
	wrongDestResp.Body.Close()
	if wrongDestResp.StatusCode != http.StatusForbidden {
		t.Fatalf("wrong destination status = %d, want 403", wrongDestResp.StatusCode)
	}
	if !strings.Contains(logBuf.String(), `"msg":"token_destination_mismatch"`) || !strings.Contains(logBuf.String(), `"alert":true`) {
		t.Fatalf("expected destination mismatch alert in audit log:\n%s", logBuf.String())
	}

	// 6. Token in another header, in the query, or in the body is refused.
	leakCases := []struct {
		name string
		req  func() *http.Request
	}{
		{
			name: "token in another header",
			req: func() *http.Request {
				r, _ := http.NewRequestWithContext(ctx, http.MethodGet, fwdBase+"/models", nil)
				r.Header.Set("Authorization", "Bearer "+tokA)
				r.Header.Set("X-Leak", tokA)
				return r
			},
		},
		{
			name: "token in query",
			req: func() *http.Request {
				r, _ := http.NewRequestWithContext(ctx, http.MethodGet, fwdBase+"/models?leak="+tokA, nil)
				r.Header.Set("Authorization", "Bearer "+tokA)
				return r
			},
		},
		{
			name: "token in body",
			req: func() *http.Request {
				r, _ := http.NewRequestWithContext(ctx, http.MethodPost, fwdBase+"/chat/completions", strings.NewReader(`{"model":"example-model-1","messages":[{"role":"user","content":"echo `+tokA+`"}]}`))
				r.Header.Set("Authorization", "Bearer "+tokA)
				r.Header.Set("Content-Type", "application/json")
				return r
			},
		},
	}
	for _, tc := range leakCases {
		resp, err := agentHTTP.Do(tc.req())
		if err != nil {
			t.Fatalf("%s Do: %v", tc.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s status = %d, want 403", tc.name, resp.StatusCode)
		}
	}

	// 7. Redirect is NOT followed and passed back as-is without secret.
	redirReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, fwdBase+"/redirect", nil)
	redirReq.Header.Set("Authorization", "Bearer "+tokA)
	redirResp, err := agentHTTP.Do(redirReq)
	if err != nil {
		t.Fatalf("redirect Do: %v", err)
	}
	redirBody, _ := io.ReadAll(redirResp.Body)
	redirResp.Body.Close()
	if redirResp.StatusCode != http.StatusFound || redirResp.Header.Get("Location") != "/v1/redirect-target" {
		t.Fatalf("redirect status=%d location=%q", redirResp.StatusCode, redirResp.Header.Get("Location"))
	}
	if redirectTargetHit.Load() != 0 {
		t.Fatalf("proxy followed redirect (%d hits)", redirectTargetHit.Load())
	}
	if strings.Contains(string(redirBody), realSecret) || strings.Contains(redirResp.Header.Get("Location"), realSecret) {
		t.Fatalf("redirect response leaked secret")
	}

	// 8. Another session's token, expired grant, and revoked grant are each refused.
	//    Session B gets its own token for the same secret+destination.
	sessionKeyB, _, tokB := requestAndApproveToken("", "example-api@"+upstreamOrigin)
	// Session B cannot read Session A's request via access_status.
	stealRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name: "access_status",
		Arguments: map[string]any{
			"session_key":  sessionKeyB,
			"request":      reqIDA,
			"wait_seconds": 0,
		},
	})
	if err != nil || !stealRes.IsError {
		t.Fatalf("expected Session B access_status on Session A's request to fail, got err=%v res=%+v", err, stealRes)
	}

	// End Session A via release_access -> tokA must stop working even while Session B still holds a live grant!
	relRes, err := mcpSession.CallTool(ctx, &mcp.CallToolParams{
		Name:      "release_access",
		Arguments: map[string]any{"session_key": sessionKeyA},
	})
	if err != nil || relRes.IsError {
		t.Fatalf("release_access A failed: err=%v res=%+v", err, relRes)
	}
	endedReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, fwdBase+"/models", nil)
	endedReq.Header.Set("Authorization", "Bearer "+tokA)
	endedResp, err := agentHTTP.Do(endedReq)
	if err != nil {
		t.Fatalf("ended session tokA Do: %v", err)
	}
	endedResp.Body.Close()
	if endedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("ended session tokA status = %d, want 401", endedResp.StatusCode)
	}

	// Session B's token still works until revoked.
	okBReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, fwdBase+"/models", nil)
	okBReq.Header.Set("Authorization", "Bearer "+tokB)
	okBResp, err := agentHTTP.Do(okBReq)
	if err != nil {
		t.Fatalf("tokB Do: %v", err)
	}
	okBResp.Body.Close()
	if okBResp.StatusCode != http.StatusOK {
		t.Fatalf("tokB status = %d, want 200", okBResp.StatusCode)
	}
	<-observedHeaders

	// Revoke Session B's grant -> tokB must be refused immediately.
	snap, err := gw.svc.StatusSnapshot(ctx)
	if err != nil {
		t.Fatalf("StatusSnapshot before revoke: %v", err)
	}
	var sessBID, grantBID string
	for _, s := range snap.Sessions {
		if len(s.Grants) > 0 {
			sessBID = s.ID
			grantBID = s.Grants[0].ID
			break
		}
	}
	if sessBID == "" || grantBID == "" {
		t.Fatalf("expected active grant for Session B in StatusSnapshot, got %+v", snap.Sessions)
	}
	if err := gw.svc.RevokeGrant(ctx, sessBID, grantBID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant B: %v", err)
	}
	revokedReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, fwdBase+"/models", nil)
	revokedReq.Header.Set("Authorization", "Bearer "+tokB)
	revokedResp, err := agentHTTP.Do(revokedReq)
	if err != nil {
		t.Fatalf("revoked tokB Do: %v", err)
	}
	revokedResp.Body.Close()
	if revokedResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked tokB status = %d, want 401", revokedResp.StatusCode)
	}

	// Session C gets a grant, then clock advances past expiry -> tokC must be refused.
	sessionKeyC, _, tokC := requestAndApproveToken("", "example-api@"+upstreamOrigin)
	advanceClock(13 * time.Hour)
	expReq, _ := http.NewRequestWithContext(ctx, http.MethodGet, fwdBase+"/models", nil)
	expReq.Header.Set("Authorization", "Bearer "+tokC)
	expResp, err := agentHTTP.Do(expReq)
	if err != nil {
		t.Fatalf("expired tokC Do: %v", err)
	}
	expResp.Body.Close()
	if expResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expired tokC status = %d, want 403", expResp.StatusCode)
	}

	// 9. Unlisted private / loopback addresses (without a CA) are refused at dial time,
	//    including both direct loopback IP and hostnames resolving to loopback.
	for _, tc := range []struct {
		name   string
		origin string
	}{
		{"direct loopback without CA", upstreamOrigin},
		{"localhost resolving to loopback without CA", localhostOrigin},
		{"custom hostname resolving to loopback without CA", loopbackHostOrigin},
	} {
		_, _, privTok := requestAndApproveToken("", "private-noca@"+tc.origin)
		hp := strings.TrimPrefix(tc.origin, "https://")
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+gw.agentAddr+"/fwd/https/"+hp+"/v1/models", nil)
		req.Header.Set("Authorization", "Bearer "+privTok)
		resp, err := agentHTTP.Do(req)
		if err != nil {
			t.Fatalf("%s Do: %v", tc.name, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s status = %d, want 403", tc.name, resp.StatusCode)
		}
		// Never leak any of these tokens in logs either.
		if strings.Contains(logBuf.String(), privTok) {
			t.Fatalf("log leaked token for %s", tc.name)
		}
	}

	// 10. Audit log contains required fields and ZERO secret values, tokens, or session keys.
	logText := logBuf.String()
	for _, want := range []string{
		`"msg":"token_proxy_request"`,
		`"secret_name":"example-api"`,
		`"destination":"` + upstreamOrigin + `"`,
		`"method":"GET"`,
		`"path":"/v1/models"`,
		`"status":200`,
		`"reason":"private_address"`,
	} {
		if !strings.Contains(logText, want) {
			t.Errorf("audit log missing %s:\n%s", want, logText)
		}
	}
	for _, forbidden := range []string{
		realSecret,
		"sk-private-noca-secret",
		autoTok,
		tokA,
		tokB,
		tokC,
		autoOut.SessionKey,
		sessionKeyA,
		sessionKeyB,
		sessionKeyC,
		"leaked-cookie",
		"attacker-extra-key",
	} {
		if strings.Contains(logText, forbidden) {
			t.Errorf("audit log leaked forbidden value %q:\n%s", forbidden, logText)
		}
	}
}
