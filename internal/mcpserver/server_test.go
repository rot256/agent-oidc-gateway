package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/pocketid"
)

type fakeOIDC struct {
	mu         sync.Mutex
	lastState  string
	refreshErr error
}

func (f *fakeOIDC) PushAuthorizationRequest(_ context.Context, in pocketid.PARInput) (*pocketid.PARResponse, error) {
	f.mu.Lock()
	f.lastState = in.State
	f.mu.Unlock()
	return &pocketid.PARResponse{
		RequestURI: "urn:ietf:params:oauth:request_uri:mcp-par",
		ExpiresIn:  60,
	}, nil
}

func (f *fakeOIDC) AuthorizeURL(requestURI string) string {
	return "https://auth.hall-andersen.dk/authorize?client_id=gateway-finbox&request_uri=" + url.QueryEscape(requestURI)
}

func (f *fakeOIDC) ExchangeCode(_ context.Context, in pocketid.ExchangeCodeInput) (*pocketid.TokenResponse, *pocketid.IntrospectionResult, error) {
	return &pocketid.TokenResponse{
		AccessToken:  "at-mcp-1",
		RefreshToken: "rt-mcp-1",
		TokenType:    "Bearer",
		ExpiresIn:    43200,
		Scope:        strings.Join(in.ExpectedScopes, " "),
	}, &pocketid.IntrospectionResult{
		Active:    true,
		ClientID:  "gateway-finbox",
		Audiences: []string{"https://gateway.hall-andersen.dk"},
		Sub:       "approver-1",
		Scopes:    in.ExpectedScopes,
		ExpiresAt: time.Now().Add(12 * time.Hour),
	}, nil
}

func (f *fakeOIDC) Introspect(_ context.Context, _ string, expectedScopes []string) (*pocketid.IntrospectionResult, error) {
	return &pocketid.IntrospectionResult{
		Active:    true,
		ClientID:  "gateway-finbox",
		Audiences: []string{"https://gateway.hall-andersen.dk"},
		Sub:       "approver-1",
		Scopes:    expectedScopes,
		ExpiresAt: time.Now().Add(12 * time.Hour),
	}, nil
}

func (f *fakeOIDC) RefreshTokenOnly(_ context.Context, _ string, expectedScopes []string) (*pocketid.TokenResponse, error) {
	f.mu.Lock()
	err := f.refreshErr
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &pocketid.TokenResponse{
		AccessToken:  "at-mcp-2",
		RefreshToken: "rt-mcp-2",
		TokenType:    "Bearer",
		ExpiresIn:    43200,
		Scope:        strings.Join(expectedScopes, " "),
	}, nil
}

func (f *fakeOIDC) InvalidateToken(string) {}

func sampleConfig() *config.Config {
	return &config.Config{
		Instance: "finbox",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://finbox.tailnet.ts.net",
		},
		PocketID: config.PocketIDConfig{
			Issuer:       "https://auth.hall-andersen.dk",
			API:          "https://gateway.hall-andersen.dk",
			ClientID:     "gateway-finbox",
			ClientSecret: "secret",
			ApproverSub:  "approver-1",
		},
		Lifetimes: config.LifetimesConfig{
			Access:        config.Duration(12 * time.Hour),
			RefreshWindow: config.Duration(24 * time.Hour),
			SessionIdle:   config.Duration(60 * time.Minute),
		},
		GitHub: config.GitHubConfig{
			Token: "secret-github-token-do-not-leak",
			Repos: map[string]config.RepoPolicy{
				"rot256/infra": {
					ProtectedPaths: []string{"roles/gateway/", ".sops.yaml"},
					AllowedBases:   []string{"main"},
				},
			},
		},
		Boxes: map[string]config.BoxConfig{
			"buildbox": {
				Host:     "buildbox.tailnet:22",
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
	oidc := &fakeOIDC{}
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(sampleConfig(), oidc, log)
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
	for _, want := range []string{"github:write", "rot256/infra", "buildbox", "openai", "https://api.openai.com", "12h0m0s", "3d", "7d"} {
		if !strings.Contains(capText, want) {
			t.Errorf("capabilities text missing %q:\n%s", want, capText)
		}
	}
	for _, forbidden := range []string{"secret-github-token-do-not-leak", "secret-box-key-do-not-leak", "sk-secret-openai-do-not-leak", "status page", "finbox.tailnet.ts.net"} {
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
	if err != nil || len(resRead.Contents) != 1 || !strings.Contains(resRead.Contents[0].Text, "gw-connect") {
		t.Fatalf("ReadResource setup failed: err=%v res=%+v", err, resRead)
	}

	// 3. Call request_access (first time creates session and returns session_key + approve_url).
	reqRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"pairs": []map[string]any{
				{"permission": "github:write", "target": "rot256/infra"},
				{"permission": "github:read", "target": "rot256/infra"},
			},
			"lifetime": "default",
		},
	})
	if err != nil || reqRes.IsError {
		t.Fatalf("request_access failed: err=%v res=%+v", err, reqRes)
	}
	resultText := reqRes.Content[0].(*mcp.TextContent).Text
	if !strings.Contains(resultText, "Ask the owner to approve this request: https://finbox.tailnet.ts.net/approve/") {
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

	// 4. Approve via PAR + callback in background and long-poll via access_status.
	go func() {
		time.Sleep(20 * time.Millisecond)
		if _, err := svc.StartApproval(context.Background(), parsed.RequestID, "https://finbox.tailnet.ts.net/callback", "approver-1", nil); err != nil {
			return
		}
		oidc.mu.Lock()
		st := oidc.lastState
		oidc.mu.Unlock()
		_, _ = svc.CompleteApproval(context.Background(), st, "auth-code-1", "", "")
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
			"pairs": []map[string]any{{"permission": "github:read", "target": "rot256/infra"}},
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
	oidc := &fakeOIDC{}
	cfg := sampleConfig()
	cfg.Secrets["boat"] = config.SecretConfig{
		Value:        "boat-secret-value",
		Destinations: []string{"https://boat.example"},
		Inject:       config.InjectConfig{Header: "Authorization", Format: "Bearer {}"},
		Approval:     &config.ApprovalPolicy{None: true},
	}
	svc, err := credservice.NewUnlocked(cfg, oidc, nil)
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
			"pairs": []map[string]any{{"permission": "token:use", "target": "boat@https://boat.example"}},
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

	// 2. Upstream refresh error must map to fixed "refresh_failed" without leaking Pocket ID URL/body.
	reqRes, err := session.CallTool(ctx, &mcp.CallToolParams{
		Name: "request_access",
		Arguments: map[string]any{
			"session_key": autoOut.SessionKey,
			"pairs":       []map[string]any{{"permission": "github:read", "target": "rot256/infra"}},
		},
	})
	if err != nil || reqRes.IsError {
		t.Fatalf("request_access: err=%v res=%+v", err, reqRes)
	}
	reqRaw, _ := json.Marshal(reqRes.StructuredContent)
	var reqOut RequestAccessOutput
	_ = json.Unmarshal(reqRaw, &reqOut)

	if _, err := svc.StartApproval(ctx, reqOut.RequestID, "https://finbox.tailnet.ts.net/callback", "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	oidc.mu.Lock()
	st := oidc.lastState
	oidc.mu.Unlock()
	if _, err := svc.CompleteApproval(ctx, st, "code-1", "", ""); err != nil {
		t.Fatal(err)
	}

	oidc.mu.Lock()
	oidc.refreshErr = &url.Error{Op: "Post", URL: "https://internal-pocketid.secret/api/oidc/token", Err: context.DeadlineExceeded}
	oidc.mu.Unlock()
	// Release auto-granted boat grant first? Keep only Pocket ID grant by requesting refresh in new session.
	req2, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{{Permission: "github:read", Target: "rot256/infra"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := svc.StartApproval(ctx, req2.RequestID, "https://finbox.tailnet.ts.net/callback", "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	oidc.mu.Lock()
	st2 := oidc.lastState
	oidc.mu.Unlock()
	if _, err := svc.CompleteApproval(ctx, st2, "code-2", "", ""); err != nil {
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
	if refMsg != "refresh_failed" {
		t.Fatalf("refresh_access error = %q, want %q", refMsg, "refresh_failed")
	}
	if strings.Contains(refMsg, "internal-pocketid.secret") {
		t.Fatalf("upstream URL leaked in MCP error: %q", refMsg)
	}

	// 3. Disconnecting HTTP client cancels long-polling access_status promptly.
	pollReq, err := svc.RequestAccess(ctx, credservice.RequestAccessInput{
		SessionKey: req2.SessionKey,
		Pairs:      []credservice.PairInput{{Permission: "github:write", Target: "rot256/infra"}},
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
	svc, err := credservice.NewUnlocked(sampleConfig(), &fakeOIDC{}, log)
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
