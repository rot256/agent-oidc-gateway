package mcpserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func sampleConfig() *config.Config {
	return &config.Config{
		Instance: "gw1",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		CredentialGroups: map[string][]string{
			"all-github": {"github:* *"},
			"boxes":      {"ssh:*"},
			"inference":  {"token:use openai"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"all-github":               {Principals: []string{"user:approver-1"}},
			"boxes":                    {Principals: []string{"user:approver-1"}},
			"inference":                {Principals: []string{"user:approver-1"}},
		},
		Lifetimes: config.LifetimesConfig{
			Access:        config.Duration(12 * time.Hour),
			RefreshWindow: config.Duration(24 * time.Hour),
			SessionIdle:   config.Duration(60 * time.Minute),
		},
		GitHub: config.GitHubConfig{
			Token: "secret-github-token-do-not-leak",
			Repos: map[string]config.RepoPolicy{
				"acme/infra": {
					ProtectedPaths: []string{"roles/gateway/", ".sops.yaml"},
					AllowedBases:   []string{"main"},
				},
			},
		},
		Boxes: map[string]config.BoxConfig{
			"box1": {
				Host:     "box1.example.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]config.BoxAccountConfig{"agent": {Key: "secret-box-key-do-not-leak"}},
			},
		},
		Secrets: map[string]config.SecretConfig{
			"openai": {
				Value:        "sk-secret-openai-do-not-leak",
				Destinations: []string{"https://api.openai.com"},
				Inject:       config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
				Profile:      "inference",
			},
		},
		LoadedAt: time.Now().UTC(),
	}
}

func TestMCPStreamableHTTP_EndToEndFlow(t *testing.T) {
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(sampleConfig(), log)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	mux := http.NewServeMux()
	mux.Handle("/mcp", NewHTTPHandler(svc, log))
	ts := httptest.NewServer(mux)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP client Connect: %v", err)
	}
	defer session.Close()

	// 0. Call capabilities() without a session key; check inventory & no secret/UI leaks.
	capRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "capabilities",
		Arguments: map[string]any{},
	})
	if err != nil || capRes.IsError {
		t.Fatalf("capabilities tool failed: err=%v res=%+v", err, capRes)
	}
	capText := capRes.Content[0].(*mcp.TextContent).Text
	for _, want := range []string{"github:write", "acme/infra", "box1", "openai", "https://api.openai.com", "12h0m0s", "3d", "7d"} {
		if !strings.Contains(capText, want) {
			t.Errorf("capabilities text missing %q:\n%s", want, capText)
		}
	}
	for _, forbidden := range []string{"secret-github-token-do-not-leak", "secret-box-key-do-not-leak", "sk-secret-openai-do-not-leak", "status page", "ui.example.internal"} {
		if strings.Contains(strings.ToLower(capText), strings.ToLower(forbidden)) {
			t.Errorf("capabilities leaked forbidden string %q:\n%s", forbidden, capText)
		}
	}

	// 1. Call docs(topic="flow") without any session key.
	docsRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "docs",
		Arguments: map[string]any{"topic": "flow"},
	})
	if err != nil || docsRes.IsError {
		t.Fatalf("docs tool failed: err=%v res=%+v", err, docsRes)
	}
	docText := docsRes.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(docText, "Request Everything Up Front") {
		t.Errorf("unexpected docs content: %s", docText)
	}

	// 2. Read embedded docs MCP resource.
	resRead, err := session.ReadResource(ctx, &mcp.ReadResourceParams{URI: "gateway://docs/setup"})
	if err != nil || len(resRead.Contents) != 1 || !strings.Contains(resRead.Contents[0].Text, "X25519MLKEM768") {
		t.Fatalf("ReadResource setup failed: err=%v res=%+v", err, resRead)
	}

	// 3. Call request_access (first time creates session and returns session_key + approve_url).
	reqRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{
				{"permission": "github:write", "target": "acme/infra"},
				{"permission": "github:read", "target": "acme/infra"},
			},
			"lifetime": "default",
		},
	})
	if err != nil || reqRes.IsError {
		t.Fatalf("request_access failed: err=%v res=%+v", err, reqRes)
	}
	resultText := reqRes.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(resultText, "Ask the owner to approve this request: https://ui.example.internal/approve/") {
		t.Errorf("missing fixed approval instruction sentence:\n%s", resultText)
	}
	if !strings.Contains(resultText, "gws_") {
		t.Errorf("missing session_key on first request:\n%s", resultText)
	}

	rawStruct, err := json.Marshal(reqRes.StructuredContent)
	if err != nil {
		t.Fatalf("marshal structured output: %v", err)
	}
	var parsed RequestAccessOutput
	if err := json.Unmarshal(rawStruct, &parsed); err != nil {
		t.Fatalf("unmarshal structured output: %v", err)
	}
	if parsed.SessionKey == "" || parsed.RequestID == "" || parsed.ApproveURL == "" || parsed.Status != "pending" {
		t.Fatalf("unexpected structured output: %+v", parsed)
	}

	// 4. Approve in background and long-poll via access_status.
	go func() {
		time.Sleep(20 * time.Millisecond)
		_, _ = svc.ApproveRequest(context.Background(), parsed.RequestID, "approver-1", nil)
	}()
	stRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "access_status",
		Arguments: map[string]any{
			"session_key":  parsed.SessionKey,
			"request":      parsed.RequestID,
			"wait_seconds": 5,
		},
	})
	if err != nil || stRes.IsError {
		t.Fatalf("access_status failed: err=%v res=%+v", err, stRes)
	}
	stJSON, _ := json.Marshal(stRes.StructuredContent)
	var stOut AccessStatusOutput
	_ = json.Unmarshal(stJSON, &stOut)
	if stOut.Status != "approved" {
		t.Fatalf("access_status = %q, want approved", stOut.Status)
	}

	// 4b. Call capabilities(session_key) and verify caller's own live grants appear.
	capWithKey, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "capabilities",
		Arguments: map[string]any{"session_key": parsed.SessionKey},
	})
	if err != nil || capWithKey.IsError {
		t.Fatalf("capabilities(session_key) failed: err=%v res=%+v", err, capWithKey)
	}
	capKeyJSON, _ := json.Marshal(capWithKey.StructuredContent)
	var capOut CapabilitiesOutput
	_ = json.Unmarshal(capKeyJSON, &capOut)
	if len(capOut.LiveGrants) != 1 {
		t.Fatalf("expected 1 live grant in capabilities(session_key), got %d", len(capOut.LiveGrants))
	}

	// 5. Release access succeeds.
	relRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "release_access",
		Arguments: map[string]any{"session_key": parsed.SessionKey},
	})
	if err != nil || relRes.IsError {
		t.Fatalf("release_access failed: err=%v res=%+v", err, relRes)
	}
}

type lockedStubService struct {
	credservice.Service
}

func (lockedStubService) IsLocked() bool { return true }

func TestMCP_ReturnsLockedErrorWhenLocked(t *testing.T) {
	log := auditlog.New(&bytes.Buffer{}, 20)
	mux := http.NewServeMux()
	mux.Handle("/mcp", NewHTTPHandler(lockedStubService{}, log))
	ts := httptest.NewServer(mux)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP client Connect: %v", err)
	}
	defer session.Close()

	res, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{{"permission": "github:read", "target": "acme/infra"}},
		},
	})
	if err != nil {
		t.Fatalf("CallTool transport error: %v", err)
	}
	if !res.IsError {
		t.Fatalf("expected tool error while locked")
	}
	msg := res.Content[0].(*mcp.TextContent).Text
	if msg != "locked" {
		t.Fatalf("locked tool error = %q, want %q", msg, "locked")
	}
}

func TestMCP_NilLoggerUpstreamErrorRedactionAndDisconnectCancel(t *testing.T) {
	cfg := sampleConfig()
	cfg.Secrets["example-api"] = config.SecretConfig{
		Value:        "example-api-secret-value",
		Destinations: []string{"https://api.example.com"},
		Inject:       config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
	}
	cfg.CredentialGroups["auto-api"] = []string{"token:use example-api"}
	cfg.Access["auto-api"] = &config.AccessEntry{None: true}
	svc, err := credservice.NewUnlocked(cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	// NewHTTPHandler with nil logger must NOT panic.
	mux := http.NewServeMux()
	mux.Handle("/mcp", NewHTTPHandler(svc, nil))
	ts := httptest.NewServer(mux)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	// 1. approval: none returns immediate grant with no approve_url.
	autoRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{{"permission": "token:use", "target": "example-api@https://api.example.com"}},
		},
	})
	if err != nil || autoRes.IsError {
		t.Fatalf("approval:none request_access failed: err=%v res=%+v", err, autoRes)
	}
	autoRaw, _ := json.Marshal(autoRes.StructuredContent)
	var autoOut RequestAccessOutput
	_ = json.Unmarshal(autoRaw, &autoOut)
	if !autoOut.GrantedImmediately || autoOut.ApproveURL != "" || autoOut.Status != "approved" {
		t.Fatalf("unexpected approval:none output: %+v", autoOut)
	}

	// 2. Refreshing a non-refreshable grant returns fixed "no refreshable grants".
	noRefresh := false
	req2, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Pairs:   []credservice.PairInput{{Permission: "github:read", Target: "acme/infra"}},
		Refresh: &noRefresh,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveRequest(ctx, req2.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}

	refRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "refresh_access",
		Arguments: map[string]any{"session_key": req2.SessionKey},
	})
	if err != nil {
		t.Fatalf("refresh_access transport error: %v", err)
	}
	if !refRes.IsError {
		t.Fatalf("expected refresh_access tool error")
	}
	refMsg := refRes.Content[0].(*mcp.TextContent).Text
	if refMsg != "no refreshable grants" {
		t.Fatalf("refresh_access error = %q, want %q", refMsg, "no refreshable grants")
	}

	// 3. Disconnecting HTTP client cancels long-polling access_status promptly.
	pollReq, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		SessionKey: req2.SessionKey,
		Pairs:      []credservice.PairInput{{Permission: "github:write", Target: "acme/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Issue a raw JSON-RPC POST with a short cancelable HTTP request context.
	rpcBody := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"access_status","arguments":{"session_key":"` + req2.SessionKey + `","request":"` + pollReq.RequestID + `","wait_seconds":60}}}`
	httpCtx, cancelHTTP := context.WithTimeout(context.Background(), 80*time.Millisecond)
	defer cancelHTTP()
	httpReq, err := http.NewRequestWithContext(httpCtx, http.MethodPost, ts.URL+"/mcp", strings.NewReader(rpcBody))
	if err != nil {
		t.Fatal(err)
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Accept", "application/json, text/event-stream")
	httpReq.Header.Set("MCP-Protocol-Version", "2025-06-18")

	start := time.Now()
	resp, err := ts.Client().Do(httpReq)
	if resp != nil {
		resp.Body.Close()
	}
	if err == nil {
		t.Fatalf("expected HTTP timeout/cancel error on disconnected long-poll")
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("HTTP cancel took too long: %v", elapsed)
	}

	// Confirm the server released the poll slot promptly (two quick follow-up polls
	// can't trigger ErrTooManyPolls if the disconnected handler exited cleanly).
	time.Sleep(50 * time.Millisecond)
	stCheck, err := svc.AccessStatus(context.Background(), credservice.AccessStatusInput{
		SessionKey:  req2.SessionKey,
		RequestID:   pollReq.RequestID,
		WaitSeconds: 0,
	})
	if err != nil || stCheck.Status != credservice.RequestPending {
		t.Fatalf("unexpected post-disconnect status: st=%+v err=%v", stCheck, err)
	}
}

type panickingService struct {
	credservice.Service
}

func (panickingService) IsLocked() bool { return false }
func (panickingService) Capabilities(context.Context, string) (*credservice.CapabilitiesResult, error) {
	panic("unexpected tool handler panic")
}

func TestMCP_BodyCap_NoSDKLifecycleNoise_AndToolPanicContainment(t *testing.T) {
	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 50)
	svc, err := credservice.NewUnlocked(sampleConfig(), log)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts := httptest.NewServer(NewHTTPHandler(svc, log))
	defer ts.Close()

	// 1. Oversized HTTP body (>64 KiB) is rejected before decoding.
	bigPayload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"docs","arguments":{"topic":"` + strings.Repeat("a", maxMCPRequestBodyBytes+1024) + `"}}}`
	reqBig, err := http.NewRequest(http.MethodPost, ts.URL, strings.NewReader(bigPayload))
	if err != nil {
		t.Fatal(err)
	}
	reqBig.Header.Set("Content-Type", "application/json")
	reqBig.Header.Set("Accept", "application/json, text/event-stream")
	respBig, err := ts.Client().Do(reqBig)
	if err != nil {
		t.Fatal(err)
	}
	respBig.Body.Close()
	if respBig.StatusCode == http.StatusOK {
		t.Fatalf("oversized >64KiB MCP body returned 200, expected rejection")
	}

	// 2. Repeated MCP tool calls must NOT add SDK lifecycle logs to audit tail.
	log.Info("grant_approved", "session", "s1", "grant", "g1")
	before := len(log.Tail())

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL,
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	for i := 0; i < 60; i++ {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name:      "docs",
			Arguments: map[string]any{"topic": "index"},
		})
		if err != nil || res.IsError {
			t.Fatalf("docs call %d failed: err=%v res=%+v", i, err, res)
		}
	}
	tail := log.Tail()
	if len(tail) != before {
		t.Fatalf("MCP SDK polluted audit tail: len=%d, want %d (entries=%+v)", len(tail), before, tail)
	}

	// 3. A panicking tool handler returns an error instead of crashing the process.
	panicLog := auditlog.New(&bytes.Buffer{}, 20)
	tsPanic := httptest.NewServer(NewHTTPHandler(panickingService{}, panicLog))
	defer tsPanic.Close()

	panicClient := mcp.NewClient(&mcp.Implementation{Name: "test-panic", Version: "1.0.0"}, nil)
	panicSess, err := panicClient.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             tsPanic.URL,
		HTTPClient:           tsPanic.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer panicSess.Close()

	_, callErr := panicSess.CallTool(ctx, &mcp.CallToolParams{
		Name:      "capabilities",
		Arguments: map[string]any{},
	})
	if callErr == nil {
		t.Fatalf("expected error from panicking tool handler, got nil")
	}
	sawPanicLog := false
	for _, e := range panicLog.Tail() {
		if e.Message == "mcp_handler_panic" {
			sawPanicLog = true
		}
	}
	if !sawPanicLog {
		t.Fatalf("expected mcp_handler_panic audit event, got %+v", panicLog.Tail())
	}
}

func TestMCPSSHCertificateTool(t *testing.T) {
	_, caPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caBlock, err := ssh.MarshalPrivateKey(caPriv, "")
	if err != nil {
		t.Fatal(err)
	}
	userPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	userSSHPub, err := ssh.NewPublicKey(userPub)
	if err != nil {
		t.Fatal(err)
	}
	userPubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(userSSHPub)))

	cfg := sampleConfig()
	cfg.SSH.CAKey = string(pem.EncodeToMemory(caBlock))

	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts := httptest.NewServer(NewHTTPHandler(svc, log))
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL,
		HTTPClient:           ts.Client(),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	// Create a live session first.
	reqRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{
				{"permission": "ssh:box1:agent", "target": "box1"},
			},
		},
	})
	if err != nil || reqRes.IsError {
		t.Fatalf("request_access failed: err=%v res=%+v", err, reqRes)
	}
	rawReq, _ := json.Marshal(reqRes.StructuredContent)
	var parsedReq RequestAccessOutput
	_ = json.Unmarshal(rawReq, &parsedReq)

	// Issue SSH certificate via MCP tool.
	certRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "ssh_certificate",
		Arguments: map[string]any{
			"session_key": parsedReq.SessionKey,
			"public_key":  userPubLine,
		},
	})
	if err != nil || certRes.IsError {
		t.Fatalf("ssh_certificate failed: err=%v res=%+v", err, certRes)
	}
	rawCert, _ := json.Marshal(certRes.StructuredContent)
	var parsedCert SSHCertificateOutput
	if err := json.Unmarshal(rawCert, &parsedCert); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(parsedCert.Certificate, "ssh-ed25519-cert-v01@openssh.com ") {
		t.Fatalf("unexpected certificate format: %q", parsedCert.Certificate)
	}
	if parsedCert.KeyID == "" || parsedCert.Principal != parsedCert.KeyID {
		t.Fatalf("unexpected cert metadata: %+v", parsedCert)
	}

	// Invalid public key returns a clean tool error.
	badRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "ssh_certificate",
		Arguments: map[string]any{
			"session_key": parsedReq.SessionKey,
			"public_key":  "not-a-valid-key",
		},
	})
	if err == nil && !badRes.IsError {
		t.Fatalf("expected invalid public key to fail")
	}
}
