package mcpserver

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	testClientAToken = "gwc_client_a_0123456789abcdef0123456789abcdef"
	testClientBToken = "gwc_client_b_fedcba9876543210fedcba9876543210"
)

type bearerTransport struct {
	base  http.RoundTripper
	token string
}

func (b bearerTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	clone := r.Clone(r.Context())
	if b.token != "" {
		clone.Header.Set("Authorization", "Bearer "+b.token)
	}
	return b.base.RoundTrip(clone)
}

func clientWithToken(base *http.Client, token string) *http.Client {
	rt := base.Transport
	if rt == nil {
		rt = http.DefaultTransport
	}
	cp := *base
	cp.Transport = bearerTransport{base: rt, token: token}
	return &cp
}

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
		Clients: map[string]config.ClientConfig{
			"claude": {TokenHash: config.HashClientToken(testClientAToken)},
			"codex":  {TokenHash: config.HashClientToken(testClientBToken)},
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
			Access:      config.Duration(12 * time.Hour),
			SessionIdle: config.Duration(60 * time.Minute),
		},
		GitHub: githubpolicy.GitHubConfig{
			Token: "secret-github-token-do-not-leak",
			Repos: map[string]githubpolicy.RepoPolicy{
				"acme/infra": {
					ProtectedPaths: []string{"roles/gateway/", ".sops.yaml"},
					AllowedBases:   []string{"main"},
				},
			},
		},
		Boxes: map[string]sshpolicy.BoxConfig{
			"box1": {
				Host:     "box1.example.internal:22",
				HostKey:  "ssh-ed25519 AAAA",
				Accounts: map[string]sshpolicy.BoxAccountConfig{"agent": {Key: "secret-box-key-do-not-leak"}},
			},
		},
		Secrets: map[string]secretpolicy.SecretConfig{
			"openai": {
				Value:        "sk-secret-openai-do-not-leak",
				Destinations: []string{"https://api.openai.com"},
				Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			},
		},
		LoadedAt: time.Now().UTC(),
	}
}

func TestMCPStreamableHTTP_EndToEndFlow(t *testing.T) {
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(sampleConfig(), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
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
		HTTPClient:           clientWithToken(ts.Client(), testClientAToken),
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
	for _, want := range []string{"github:write", "acme/infra", "box1", "openai", "https://api.openai.com", "12h0m0s", "365d", "never"} {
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
				{"permission": "github:write", "target": "acme/infra", "lifetime": "never", "refresh": true},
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
		if view, err := svc.ApprovePageView(context.Background(), parsed.RequestID); err == nil {
			_, _ = svc.ApproveRequest(credservice.WithApprovalTerms(context.Background(), view.Terms), parsed.RequestID, "approver-1", nil)
		}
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
	if len(capOut.LiveGrants) != 2 {
		t.Fatalf("expected 2 live grants in capabilities(session_key), got %d", len(capOut.LiveGrants))
	}

	if got := capOut.LiveGrants[1]; got.Lifetime != "never" || got.ExpiresAt != "never" || got.Refreshable {
		t.Fatalf("never grant did not survive the MCP schema and status conversion: %+v", got)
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
	authCalled bool
}

func (lockedStubService) IsLocked() bool { return true }
func (s *lockedStubService) AuthenticateClient(string) (string, error) {
	s.authCalled = true
	return "", credservice.ErrLocked
}

func TestMCP_ReturnsLockedErrorWhenLocked(t *testing.T) {
	log := auditlog.New(&bytes.Buffer{}, 20)
	stub := &lockedStubService{}
	mux := http.NewServeMux()
	mux.Handle("/mcp", NewHTTPHandler(stub, log))
	ts := httptest.NewServer(mux)
	defer ts.Close()

	rpcCall := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"capabilities","arguments":{}}}`

	// Missing or non-gwc_ Authorization headers return 401 while locked.
	for _, tc := range []struct {
		name string
		hdr  string
	}{
		{"missing header", ""},
		{"basic scheme", "Basic dXNlcjpwYXNz"},
		{"non-gwc bearer", "Bearer not-a-client-token"},
		{"empty bearer", "Bearer "},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(rpcCall))
			req.Header.Set("Content-Type", "application/json")
			if tc.hdr != "" {
				req.Header.Set("Authorization", tc.hdr)
			}
			resp, err := ts.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("status = %d, want 401", resp.StatusCode)
			}
		})
	}

	// Bearer gwc_... returns 503 "locked" without authenticating against bootstrap config.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(rpcCall))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+testClientAToken)
	resp, err := ts.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("status with Bearer gwc_ while locked = %d, want 503", resp.StatusCode)
	}
	if strings.TrimSpace(string(body)) != "locked" {
		t.Fatalf("body while locked = %q, want %q", string(body), "locked")
	}
	if stub.authCalled {
		t.Fatalf("AuthenticateClient must not be called while locked")
	}
}

func TestMCP_NilLoggerUpstreamErrorRedactionAndDisconnectCancel(t *testing.T) {
	cfg := sampleConfig()
	cfg.Secrets["example-api"] = secretpolicy.SecretConfig{
		Value:        "example-api-secret-value",
		Destinations: []string{"https://api.example.com"},
		Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
	}
	cfg.CredentialGroups["auto-api"] = []string{"token:use example-api"}
	cfg.Access["auto-api"] = &config.AccessEntry{None: true}
	svc, err := credservice.NewUnlocked(cfg, nil, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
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
		HTTPClient:           clientWithToken(ts.Client(), testClientAToken),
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

	tools, err := session.ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if tool.Name == "refresh_access" {
			t.Fatal("obsolete keep-alive tool is still exposed")
		}
	}
	rotation, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "rotate_token", Arguments: map[string]any{
			"session_key": autoOut.SessionKey, "permission": "token:use", "target": "example-api@https://api.example.com",
		},
	})
	if err != nil || rotation.IsError {
		t.Fatalf("rotate_token: %v, %v", err, rotation)
	}
	var nextToken IssuedTokenOutput
	rawRotation, _ := json.Marshal(rotation.StructuredContent)
	if err := json.Unmarshal(rawRotation, &nextToken); err != nil || len(autoOut.Tokens) != 1 || nextToken.Token == "" {
		t.Fatal("rotate_token did not return a replacement")
	}
	if _, err := svc.AuthorizeToken(ctx, autoOut.Tokens[0].Token, nextToken.Destination); !errors.Is(err, credservice.ErrInvalidToken) {
		t.Fatalf("old token: %v", err)
	}
	if _, err := svc.AuthorizeToken(ctx, nextToken.Token, nextToken.Destination); err != nil {
		t.Fatalf("replacement token: %v", err)
	}

	// 2. Set up another session for polling.
	noRefresh := false
	req2, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Client:  "claude",
		Pairs:   []credservice.PairInput{{Permission: "github:read", Target: "acme/infra"}},
		Refresh: &noRefresh,
	})
	if err != nil {
		t.Fatal(err)
	}
	view2, err := svc.ApprovePageView(ctx, req2.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveRequest(credservice.WithApprovalTerms(ctx, view2.Terms), req2.RequestID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}

	// 3. Disconnecting HTTP client cancels long-polling access_status promptly.
	pollReq, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Client:     "claude",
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
	httpReq.Header.Set("Authorization", "Bearer "+testClientAToken)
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
		Client:      "claude",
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

func (panickingService) IsLocked() bool                            { return false }
func (panickingService) AuthenticateClient(string) (string, error) { return "claude", nil }
func (panickingService) Capabilities(context.Context, string, string) (*credservice.CapabilitiesResult, error) {
	panic("unexpected tool handler panic")
}

func TestMCP_BodyCap_NoSDKLifecycleNoise_AndToolPanicContainment(t *testing.T) {
	// This test checks responses and audit events, not how long the HTTP
	// round trips take. Let the test runner bound the whole sequence.
	ctx := t.Context()
	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 50)
	svc, err := credservice.NewUnlocked(sampleConfig(), log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ts := httptest.NewServer(NewHTTPHandler(svc, log))
	defer ts.Close()

	// 1. Oversized HTTP body (>64 KiB) is rejected before decoding.
	bigPayload := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"docs","arguments":{"topic":"` + strings.Repeat("a", maxMCPRequestBodyBytes+1024) + `"}}}`
	reqBig, err := http.NewRequestWithContext(ctx, http.MethodPost, ts.URL, strings.NewReader(bigPayload))
	if err != nil {
		t.Fatal(err)
	}
	reqBig.Header.Set("Authorization", "Bearer "+testClientAToken)
	reqBig.Header.Set("Content-Type", "application/json")
	reqBig.Header.Set("Accept", "application/json, text/event-stream")
	respBig, err := ts.Client().Do(reqBig)
	if err != nil {
		t.Fatal(err)
	}
	respBig.Body.Close()
	if respBig.StatusCode == http.StatusOK || respBig.StatusCode == http.StatusUnauthorized {
		t.Fatalf("oversized >64KiB MCP body returned %d, expected body rejection", respBig.StatusCode)
	}

	// 2. Repeated MCP tool calls must NOT add SDK lifecycle logs to audit tail.
	log.Info("grant_approved", "session", "s1", "grant", "g1")
	before := len(log.Tail())

	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL,
		HTTPClient:           clientWithToken(ts.Client(), testClientAToken),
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
		HTTPClient:           clientWithToken(tsPanic.Client(), testClientAToken),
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
	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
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
		HTTPClient:           clientWithToken(ts.Client(), testClientAToken),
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
	var parsedCert sshpolicy.SSHCertificateOutput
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

func TestMCPClientAuth_MissingUnknownRightAndCrossClientSession(t *testing.T) {
	svc, err := credservice.NewUnlocked(sampleConfig(), auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	mux := http.NewServeMux()
	mux.Handle("/mcp", NewHTTPHandler(svc, nil))
	ts := httptest.NewServer(mux)
	defer ts.Close()

	rpcCall := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"docs","arguments":{"topic":"index"}}}`

	// 1. Missing token -> 401 before any tool runs.
	reqNoAuth, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(rpcCall))
	reqNoAuth.Header.Set("Content-Type", "application/json")
	reqNoAuth.Header.Set("Accept", "application/json, text/event-stream")
	respNoAuth, err := ts.Client().Do(reqNoAuth)
	if err != nil {
		t.Fatal(err)
	}
	respNoAuth.Body.Close()
	if respNoAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("missing bearer token = %d, want 401", respNoAuth.StatusCode)
	}

	// 2. Unknown token -> 401 before any tool runs.
	reqBadAuth, _ := http.NewRequest(http.MethodPost, ts.URL+"/mcp", strings.NewReader(rpcCall))
	reqBadAuth.Header.Set("Authorization", "Bearer gwc_unknown_token_00000000000000000000")
	reqBadAuth.Header.Set("Content-Type", "application/json")
	reqBadAuth.Header.Set("Accept", "application/json, text/event-stream")
	respBadAuth, err := ts.Client().Do(reqBadAuth)
	if err != nil {
		t.Fatal(err)
	}
	respBadAuth.Body.Close()
	if respBadAuth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unknown bearer token = %d, want 401", respBadAuth.StatusCode)
	}

	// 3. Right token ("claude") succeeds and creates a session bound to "claude".
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	clientA := mcp.NewClient(&mcp.Implementation{Name: "claude", Version: "1.0.0"}, nil)
	sessA, err := clientA.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           clientWithToken(ts.Client(), testClientAToken),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("claude Connect: %v", err)
	}
	defer sessA.Close()

	reqRes, err := sessA.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{{"permission": "github:read", "target": "acme/infra"}},
		},
	})
	if err != nil || reqRes.IsError {
		t.Fatalf("claude request_access: err=%v res=%+v", err, reqRes)
	}
	raw, _ := json.Marshal(reqRes.StructuredContent)
	var outA RequestAccessOutput
	_ = json.Unmarshal(raw, &outA)
	if outA.SessionKey == "" || outA.RequestID == "" {
		t.Fatalf("unexpected request_access output: %+v", outA)
	}

	// 4. Another valid client ("codex") presenting "claude"'s session_key MUST be refused!
	clientB := mcp.NewClient(&mcp.Implementation{Name: "codex", Version: "1.0.0"}, nil)
	sessB, err := clientB.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           clientWithToken(ts.Client(), testClientBToken),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("codex Connect: %v", err)
	}
	defer sessB.Close()

	for _, tc := range []struct {
		name string
		args map[string]any
	}{
		{"capabilities", map[string]any{"session_key": outA.SessionKey}},
		{"access_status", map[string]any{"session_key": outA.SessionKey, "request": outA.RequestID}},
		{"release_access", map[string]any{"session_key": outA.SessionKey}},
	} {
		res, err := sessB.CallTool(ctx, &mcp.CallToolParams{Name: tc.name, Arguments: tc.args})
		if err != nil {
			t.Fatalf("codex %s transport error: %v", tc.name, err)
		}
		if !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "invalid or expired session key") {
			t.Fatalf("codex %s with claude's session key should fail with invalid session, got %+v", tc.name, res)
		}
	}
}

func TestMCP_CredentialDescriptionsAndDocsTopics(t *testing.T) {
	yamlCfg := []byte(`instance: gw1
listen:
  addr: 127.0.0.1:8443
  cert: /tmp/listen.crt
  key: /tmp/listen.key
status_page:
  addr: 127.0.0.1:8444
  cert: /tmp/status.crt
  key: /tmp/status.key
  base_url: https://ui.example.internal
idp:
  issuer: https://idp.example.com
  client_id: gateway-gw1
clients:
  claude:
    token_hash: "` + config.HashClientToken(testClientAToken) + `"
credential_groups:
  all: ["github:* *", "ssh:*", "token:use *"]
access:
  "gateway:sessions": ["user:approver-1"]
  "gateway:revoke": ["user:approver-1"]
  all: ["user:approver-1"]
lifetimes:
  access: 12h
  session_idle: 60m
github:
  token: secret-github-token-do-not-leak
  ssh_key: test-github-ssh-key
  identity:
    name: Test Owner
    email: owner@example.com
boxes:
  buildbox:
    host: buildbox.example.internal:22
    host_key: "ssh-ed25519 AAAA"
    description: |
      Shared build host for Linux packages.
      Use account "agent" with sftp/exec.
    accounts:
      agent:
        key: secret-buildbox-key-do-not-leak
  barebox:
    host: barebox.example.internal:22
    host_key: "ssh-ed25519 AAAA"
    accounts:
      agent:
        key: secret-barebox-key-do-not-leak
secrets:
  example-api:
    value: sk-secret-example-api-do-not-leak
    description: |
      Example REST API credential.
      Set EXAMPLE_BASE_URL=https://gateway.internal/fwd/https/api.example.com/v1
    destinations: [https://api.example.com]
    inject:
      header: "Authorization: Bearer {}"
  bare-api:
    value: sk-secret-bare-api-do-not-leak
    destinations: [https://bare.example.com]
    inject:
      header: "X-Api-Key: {}"
`)

	cfg, err := config.ParseStrict(yamlCfg)
	if err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	svc, err := credservice.NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	mux := http.NewServeMux()
	mux.Handle("/mcp", NewHTTPHandler(svc, nil))
	ts := httptest.NewServer(mux)
	defer ts.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             ts.URL + "/mcp",
		HTTPClient:           clientWithToken(ts.Client(), testClientAToken),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("Connect: %v", err)
	}
	defer session.Close()

	// 1. capabilities() without a grant returns descriptions and omits missing ones.
	capRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "capabilities",
		Arguments: map[string]any{},
	})
	if err != nil || capRes.IsError {
		t.Fatalf("capabilities failed: err=%v res=%+v", err, capRes)
	}
	capText := capRes.Content[0].(*mcp.TextContent).Text
	for _, want := range []string{
		"Shared build host for Linux packages.",
		`Use account "agent" with sftp/exec.`,
		"Example REST API credential.",
		"Set EXAMPLE_BASE_URL=https://gateway.internal/fwd/https/api.example.com/v1",
	} {
		if !strings.Contains(capText, want) {
			t.Errorf("capabilities text missing %q:\n%s", want, capText)
		}
	}
	for _, forbidden := range []string{"secret-buildbox-key-do-not-leak", "sk-secret-example-api-do-not-leak", "sk-secret-bare-api-do-not-leak"} {
		if strings.Contains(capText, forbidden) {
			t.Errorf("capabilities text leaked %q", forbidden)
		}
	}

	rawCaps, err := json.Marshal(capRes.StructuredContent)
	if err != nil {
		t.Fatalf("marshal capabilities: %v", err)
	}
	var rawMap map[string]any
	if err := json.Unmarshal(rawCaps, &rawMap); err != nil {
		t.Fatalf("unmarshal capabilities map: %v", err)
	}
	for _, item := range rawMap["boxes"].([]any) {
		m := item.(map[string]any)
		switch m["name"] {
		case "buildbox":
			if got := m["description"]; got != cfg.Boxes["buildbox"].Description {
				t.Errorf("capabilities buildbox description = %q, want %q", got, cfg.Boxes["buildbox"].Description)
			}
			if got := m["host"]; got != "buildbox.example.internal:22" {
				t.Errorf("capabilities buildbox host = %q, want buildbox.example.internal:22", got)
			}
		case "barebox":
			if _, exists := m["description"]; exists {
				t.Errorf("capabilities barebox should omit description, got %v", m["description"])
			}
		}
	}
	for _, item := range rawMap["secrets"].([]any) {
		m := item.(map[string]any)
		switch m["name"] {
		case "example-api":
			if got := m["description"]; got != cfg.Secrets["example-api"].Description {
				t.Errorf("capabilities example-api description = %q, want %q", got, cfg.Secrets["example-api"].Description)
			}
		case "bare-api":
			if _, exists := m["description"]; exists {
				t.Errorf("capabilities bare-api should omit description, got %v", m["description"])
			}
		}
	}

	// 2. docs index lists all secret:<name> and box:<name> topics.
	idxRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "docs",
		Arguments: map[string]any{},
	})
	if err != nil || idxRes.IsError {
		t.Fatalf("docs index failed: err=%v res=%+v", err, idxRes)
	}
	idxText := idxRes.Content[0].(*mcp.TextContent).Text
	for _, want := range []string{"secret:example-api", "secret:bare-api", "box:buildbox", "box:barebox"} {
		if !strings.Contains(idxText, want) {
			t.Errorf("docs index missing %q:\n%s", want, idxText)
		}
	}

	// 3. docs(topic="secret:<name>") and docs(topic="box:<name>") round-trip descriptions.
	secRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "docs",
		Arguments: map[string]any{"topic": "secret:example-api"},
	})
	if err != nil || secRes.IsError {
		t.Fatalf("docs secret:example-api failed: err=%v res=%+v", err, secRes)
	}
	secText := secRes.Content[0].(*mcp.TextContent).Text
	for _, want := range []string{
		"example-api",
		"https://api.example.com",
		"token:use",
		"example-api@https://api.example.com",
		"Example REST API credential.",
		"Set EXAMPLE_BASE_URL=https://gateway.internal/fwd/https/api.example.com/v1",
	} {
		if !strings.Contains(secText, want) {
			t.Errorf("docs secret:example-api missing %q:\n%s", want, secText)
		}
	}

	boxRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name:      "docs",
		Arguments: map[string]any{"topic": "box:buildbox"},
	})
	if err != nil || boxRes.IsError {
		t.Fatalf("docs box:buildbox failed: err=%v res=%+v", err, boxRes)
	}
	boxText := boxRes.Content[0].(*mcp.TextContent).Text
	for _, want := range []string{
		"buildbox",
		"buildbox.example.internal:22",
		"ssh:buildbox:<account>",
		"Shared build host for Linux packages.",
		`Use account "agent" with sftp/exec.`,
	} {
		if !strings.Contains(boxText, want) {
			t.Errorf("docs box:buildbox missing %q:\n%s", want, boxText)
		}
	}

	// 4. Missing descriptions are omitted cleanly.
	for _, topic := range []string{"secret:bare-api", "box:barebox"} {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name:      "docs",
			Arguments: map[string]any{"topic": topic},
		})
		if err != nil || res.IsError {
			t.Fatalf("docs %s failed: err=%v res=%+v", topic, err, res)
		}
		txt := res.Content[0].(*mcp.TextContent).Text
		if strings.Contains(txt, "## Description") {
			t.Errorf("docs %s should omit Description section:\n%s", topic, txt)
		}
	}

	// 5. Unknown topics return a clear error.
	for _, bad := range []string{"secret:unknown", "box:unknown", "unknown-topic"} {
		res, err := session.CallTool(ctx, &mcp.CallToolParams{
			Name:      "docs",
			Arguments: map[string]any{"topic": bad},
		})
		if err != nil {
			t.Fatalf("docs %s transport error: %v", bad, err)
		}
		if !res.IsError {
			t.Fatalf("docs %s should fail with error, got %+v", bad, res)
		}
		errMsg := res.Content[0].(*mcp.TextContent).Text
		if !strings.Contains(errMsg, "unknown docs topic") {
			t.Errorf("docs %s error = %q, want unknown docs topic message", bad, errMsg)
		}
	}
}

func TestMCPReturnsToolErrorAfterServiceClose(t *testing.T) {
	log := auditlog.New(io.Discard, 50)
	mgr, err := credservice.NewUnlocked(sampleConfig(), log)
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	clientT, serverT := mcp.NewInMemoryTransports()
	ss, err := NewServer(mgr, log).Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	cs, err := client.Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	// Keep the MCP connection open while the credential service shuts down.
	if err := mgr.Close(); err != nil {
		t.Fatal(err)
	}
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
	if got := toolResultErr(res, err); got != "gateway is shutting down" {
		t.Fatalf("capabilities error = %q, want %q", got, "gateway is shutting down")
	}
}

func TestCapabilitiesReportsApprovalFreeWithoutLeakingPolicyActors(t *testing.T) {
	cfg := sampleConfig()
	cfg.CredentialGroups["secret-group-name"] = []string{"github:read acme/*", "token:use openai"}
	cfg.Access["secret-group-name"] = &config.AccessEntry{None: true}
	cfg.CredentialGroups["human-group-name"] = []string{"github:write acme/app"}
	cfg.Access["human-group-name"] = &config.AccessEntry{Principals: []string{"user:secret-approver", "idp:secret-idp-group"}}

	mgr, err := credservice.NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	clientT, serverT := mcp.NewInMemoryTransports()
	srv := NewServer(mgr, auditlog.New(&bytes.Buffer{}, 50))
	ss, err := srv.Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()

	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	cs, err := client.Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	res, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
	if err != nil || res.IsError {
		t.Fatalf("capabilities: err=%v res=%+v", err, res)
	}
	raw, _ := json.Marshal(res.StructuredContent)
	var out CapabilitiesOutput
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	want := []string{"github:read acme/*", "token:use openai"}
	if len(out.ApprovalFree) != len(want) || out.ApprovalFree[0] != want[0] || out.ApprovalFree[1] != want[1] {
		t.Fatalf("ApprovalFree = %v, want %v", out.ApprovalFree, want)
	}

	text := res.Content[0].(*mcp.TextContent).Text
	combined := text + "\n" + string(raw)
	for _, mustInclude := range []string{"github:read acme/*", "token:use openai", "Wildcards are not allowed"} {
		if !strings.Contains(combined, mustInclude) {
			t.Errorf("capabilities output missing %q:\n%s", mustInclude, text)
		}
	}
	for _, mustHide := range []string{"secret-group-name", "human-group-name", "secret-approver", "secret-idp-group"} {
		if strings.Contains(combined, mustHide) {
			t.Errorf("capabilities output leaked %q:\n%s", mustHide, combined)
		}
	}
}

type reusedStatusService struct {
	credservice.Service
	result *credservice.AccessStatusResult
}

func (reusedStatusService) IsLocked() bool { return false }

func (s reusedStatusService) AccessStatus(context.Context, credservice.AccessStatusInput) (*credservice.AccessStatusResult, error) {
	return s.result, nil
}

func TestAccessStatusTextIncludesApprovalAndFailuresWithReusedToken(t *testing.T) {
	expiry := time.Date(2026, 12, 4, 17, 0, 0, 0, time.UTC)
	svc := reusedStatusService{result: &credservice.AccessStatusResult{
		RequestID:    "req-example",
		Status:       credservice.RequestApproved,
		ExpiresAt:    expiry,
		ReusedTokens: []credservice.IssuedToken{{Secret: "example", Destination: "https://example.com"}},
		Failures:     []credservice.PairFailure{{Pair: grants.Pair{Permission: "cloudflare:workers"}, Reason: "upstream unavailable"}},
	}}
	ctx := t.Context()
	clientT, serverT := mcp.NewInMemoryTransports()
	ss, err := NewServer(svc, auditlog.New(io.Discard, 50)).Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent"}, nil)
	cs, err := client.Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()
	res, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "access_status",
		Arguments: map[string]any{"session_key": "gws_example", "request": "req-example"},
	})
	if err != nil || res.IsError {
		t.Fatalf("access_status: %v, %+v", err, res)
	}
	got := res.Content[0].(*mcp.TextContent).Text
	for _, want := range []string{"remains valid", "req-example", "approved", expiry.Format(time.RFC3339), "failed_pairs", "cloudflare:workers", "upstream unavailable"} {
		if !strings.Contains(got, want) {
			t.Errorf("access_status text missing %q in %s", want, got)
		}
	}
}

func TestMCPAWSSourceIPCapabilitiesAndRequest(t *testing.T) {
	cfg := &config.Config{
		Instance: "test",
		Lifetimes: config.LifetimesConfig{
			Access:      config.Duration(time.Hour),
			SessionIdle: config.Duration(time.Hour),
		},
		AWS: aws.Config{
			Region: "us-east-1",
			Templates: map[string]aws.Template{
				"locked": {
					RoleARN:           "arn:aws:iam::123456789012:role/locked",
					SessionPolicy:     `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`,
					SourceIPs:         []string{"93.184.216.0/24"},
					SourceIPFromAgent: true,
				},
			},
		},
		CredentialGroups: map[string][]string{"aws": {"aws:assume locked"}},
		Access:           map[string]*config.AccessEntry{"aws": {Principals: []string{"user:alice"}}},
	}
	svc, err := credservice.NewUnlocked(cfg, auditlog.New(io.Discard, 50))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	ctx := t.Context()
	clientT, serverT := mcp.NewInMemoryTransports()
	ss, err := NewServer(svc, auditlog.New(io.Discard, 50)).Connect(ctx, serverT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer ss.Close()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent"}, nil)
	cs, err := client.Connect(ctx, clientT, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer cs.Close()

	capsRes, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
	if err != nil || capsRes.IsError {
		t.Fatalf("capabilities: %v, %+v", err, capsRes)
	}
	text := capsRes.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(text, "ip-locked, requires source_ip within 93.184.216.0/24") {
		t.Fatalf("capabilities text missing IP lock summary:\n%s", text)
	}

	// Missing source_ip must fail.
	badRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name:      "request_access",
		Arguments: map[string]any{"pairs": []map[string]any{{"permission": "aws:assume", "target": "locked"}}},
	})
	if err == nil && !badRes.IsError {
		t.Fatal("request_access without required source_ip succeeded")
	}

	// Valid source_ip inside ceiling must succeed and show up in ApprovePageView.
	okRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{{"permission": "aws:assume", "target": "locked", "source_ip": "93.184.216.34"}},
		},
	})
	if err != nil || okRes.IsError {
		t.Fatalf("request_access with valid source_ip failed: %v, %+v", err, okRes)
	}
	raw, _ := json.Marshal(okRes.StructuredContent)
	var out RequestAccessOutput
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	view, err := svc.ApprovePageView(ctx, out.RequestID)
	if err != nil || len(view.PairViews) != 1 || view.PairViews[0].AWSSourceIP != "93.184.216.34" || !view.PairViews[0].AWSIPLocked {
		t.Fatalf("ApprovePageView = %+v, %v", view, err)
	}

	// Approve first IP, request & approve a second IP in the same session, then test MCP rotate_token ambiguity and selection.
	if _, err := svc.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), out.RequestID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	st1, err := svc.AccessStatus(ctx, credservice.AccessStatusInput{SessionKey: out.SessionKey, RequestID: out.RequestID})
	if err != nil || len(st1.Tokens) != 1 {
		t.Fatalf("access_status 1: %+v, %v", st1, err)
	}

	okRes2, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"session_key": out.SessionKey,
			"pairs":       []map[string]any{{"permission": "aws:assume", "target": "locked", "source_ip": "93.184.216.35"}},
		},
	})
	if err != nil || okRes2.IsError {
		t.Fatalf("request_access ip2 failed: %v, %+v", err, okRes2)
	}
	raw2, _ := json.Marshal(okRes2.StructuredContent)
	var out2 RequestAccessOutput
	if err := json.Unmarshal(raw2, &out2); err != nil {
		t.Fatal(err)
	}
	if out2.AlreadyGranted || out2.RequestID == "" {
		t.Fatalf("second IP should require a new approval request: %+v", out2)
	}
	view2, err := svc.ApprovePageView(ctx, out2.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.ApproveRequest(credservice.WithApprovalTerms(ctx, view2.Terms), out2.RequestID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.AccessStatus(ctx, credservice.AccessStatusInput{SessionKey: out.SessionKey, RequestID: out2.RequestID}); err != nil {
		t.Fatal(err)
	}

	// Ambiguous rotate_token without source_ip must fail.
	ambigRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "rotate_token",
		Arguments: map[string]any{
			"session_key": out.SessionKey,
			"permission":  "aws:assume",
			"target":      "locked",
		},
	})
	if err == nil && !ambigRes.IsError {
		t.Fatal("ambiguous rotate_token without source_ip succeeded")
	}

	// Selected rotate_token with source_ip must succeed and return a replacement token.
	rotRes, err := cs.CallTool(ctx, &mcp.CallToolParams{
		Name: "rotate_token",
		Arguments: map[string]any{
			"session_key": out.SessionKey,
			"permission":  "aws:assume",
			"target":      "locked",
			"source_ip":   "93.184.216.34",
		},
	})
	if err != nil || rotRes.IsError {
		t.Fatalf("selected rotate_token failed: %v, %+v", err, rotRes)
	}
	rotRaw, _ := json.Marshal(rotRes.StructuredContent)
	var rotOut IssuedTokenOutput
	if err := json.Unmarshal(rotRaw, &rotOut); err != nil {
		t.Fatal(err)
	}
	if rotOut.Token == "" || rotOut.Token == st1.Tokens[0].Token || rotOut.SourceIP != "93.184.216.34" {
		t.Fatalf("rotate_token did not issue a new token with source_ip: %+v", rotOut)
	}
	if st1.Tokens[0].SourceIP != "93.184.216.34" {
		t.Fatalf("access_status token missing source_ip: %+v", st1.Tokens[0])
	}

	// Capabilities with session_key exposes the bound source_ip on live grants.
	liveCaps, err := cs.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{"session_key": out.SessionKey}})
	if err != nil || liveCaps.IsError {
		t.Fatalf("capabilities(session_key): %v, %+v", err, liveCaps)
	}
	liveText := liveCaps.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(liveText, "(source_ip 93.184.216.34)") || !strings.Contains(liveText, "(source_ip 93.184.216.35)") {
		t.Fatalf("live grants text missing bound source_ip:\n%s", liveText)
	}
}
