//go:build e2e

package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
)

const (
	integrationRepo = "example/widgets"
	clientOne       = "gwc_integration_one_0123456789abcdef"
	clientTwo       = "gwc_integration_two_0123456789abcdef"
)

type integration struct {
	ctx              context.Context
	pki              *e2ePKI
	pocket           *pocketIDSetup
	agentAddr, uiURL string
	proxy            *integrationProxy
	ssh              *integrationSSH
	git              *integrationGit
	private, logOnly []string
	scenarios        []integrationScenario
	responses        syncBuffer
}

type integrationSession struct {
	client  *mcp.ClientSession
	key, id string
	token   string
	ssh     *agentSSH
}

// A backend supplies its operator configuration, the permissions to exercise
// in the mixed request, and the same probe for live and revoked grants.
type integrationScenario struct {
	config              map[string]any
	automatic, approval []mcpserver.PairArg
	probe               func(*testing.T, *integrationSession, bool)
	browserApproval     []mcpserver.PairArg
	exercise            func(*testing.T, *mcp.ClientSession, *mcp.ClientSession)
	whileRestartLocked  func(*testing.T)
	afterRestartUnlock  func(*testing.T)
}

var integrationScenarios = []func(*testing.T, *integration) integrationScenario{
	configureIntegrationProxy,
	configureIntegrationSSH,
	configureIntegrationGitHub,
	configureIntegrationAWS,
	configureIntegrationCloudflare,
	configureIntegrationHetzner,
}

func TestIntegration(t *testing.T) {
	if os.Getenv("GATEWAY_INTEGRATION") != "1" {
		t.Skip("set GATEWAY_INTEGRATION=1 with the integration job's fixtures")
	}
	workDir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Minute)
	defer cancel()
	f := &integration{
		ctx: ctx, pki: newE2EPKI(t, workDir),
		agentAddr: fmtPort(reserveTCPPort(t)),
		uiURL:     fmt.Sprintf("https://localhost:%d", reserveTCPPort(t)),
	}
	uiAddr := "127.0.0.1:" + strings.TrimPrefix(f.uiURL, "https://localhost:")
	apiKey := integrationEnv(t, "E2E_POCKETID_API_KEY")
	passphrase := "integration-unlock-passphrase-0123456789"
	identity := agekey.NewHybrid(t)
	tlsKey, err := os.ReadFile(f.pki.leafKeyFn)
	if err != nil {
		t.Fatal(err)
	}
	f.private = []string{apiKey, passphrase, identity.String(), string(tlsKey), clientOne, clientTwo}
	for _, configure := range integrationScenarios {
		f.scenarios = append(f.scenarios, configure(t, f))
	}

	bin := buildGatewayBinary(t, "-tags", "gateway_integration")
	f.pocket = provisionPocketID(t, f.pki, integrationEnv(t, "E2E_POCKETID_URL"),
		"127.0.0.1:"+integrationEnv(t, "E2E_POCKETID_PROXY_PORT"), apiKey, []string{f.uiURL + "/login/callback"})

	cfg := map[string]any{
		"instance":    "integration",
		"listen":      config.ListenConfig{Addr: f.agentAddr, Cert: f.pki.leafCertFn, Key: f.pki.leafKeyFn},
		"status_page": config.StatusPageConfig{Addr: uiAddr, BaseURL: f.uiURL, Cert: f.pki.leafCertFn, Key: f.pki.leafKeyFn},
		"idp": config.IDPConfig{
			Issuer: f.pocket.issuerURL, ClientID: f.pocket.clientID,
			GroupsClaim: "groups", GroupsScope: "groups",
			UsernameClaim: "preferred_username", UsernameClaimUnique: true,
		},
		"clients": map[string]config.ClientConfig{
			"first":  {TokenHash: config.HashClientToken(clientOne)},
			"second": {TokenHash: config.HashClientToken(clientTwo)},
		},
		"unlock":       []string{"idp:ops"},
		"age_identity": agekey.ArmorWithPassphrase(t, identity.String(), passphrase),
		"access": map[string]any{
			"gateway:sessions": []string{"user:alice", "user:bob"},
			"gateway:revoke":   []string{"user:alice"},
			"automatic":        "none", "secondary": "none", "interactive": []string{"idp:ops"},
		},
		"lifetimes": map[string]string{"access": "90s", "session_idle": "5m"},
	}
	automatic, approval := f.pairs()
	groups := map[string][]string{
		"automatic":   integrationRules(automatic),
		"interactive": integrationRules(approval),
		"secondary":   {"token:use secondary"},
	}
	for _, scenario := range f.scenarios {
		groups["interactive"] = append(groups["interactive"], integrationRules(scenario.browserApproval)...)
		for key, value := range scenario.config {
			cfg[key] = value
		}
	}
	cfg["credential_groups"] = groups
	recipients := []string{identity.Recipient().String()}
	encrypt := func(t *testing.T) []byte {
		t.Helper()
		plain, err := yaml.Marshal(cfg)
		if err != nil {
			t.Fatalf("marshal integration configuration: %v", err)
		}
		return encryptSOPSFields(t, plain, recipients, nil,
			"^(clients|ssh|github|signing|boxes|secrets|aws|cloudflare|hetzner)$")
	}
	cfgPath := filepath.Join(workDir, "gateway.sops.yaml")
	writeIntegrationFile(t, cfgPath, encrypt(t))
	args := []string{"-config", cfgPath, "-allowed-recipients", strings.Join(recipients, ","),
		"-data-dir", filepath.Join(workDir, "state")}
	logSecrets := append(append([]string{}, f.private...), f.logOnly...)
	start := func(name string) *gatewayProc {
		proc := runGatewayProcess(t, bin, f.pki, args, logSecrets, name)
		t.Cleanup(func() {
			proc.stop()
			f.checkLeaks(t, "gateway "+name, proc.logs.String(), f.private)
			f.checkLeaks(t, "gateway "+name, proc.logs.String(), f.logOnly)
		})
		waitForTLSListener(t, f.pki, uiAddr, "localhost")
		waitForTLSListener(t, f.pki, f.agentAddr, "gateway.internal")
		return proc
	}
	t.Cleanup(func() { f.checkLeaks(t, "agent responses", f.responses.String(), f.private) })
	proc := start("gateway-initial")
	f.checkLocked(t)
	f.unlock(t, passphrase)

	first := f.connect(t, clientOne)
	second := f.connect(t, clientTwo)
	t.Run("reload a secret after UI passphrase unlock", func(t *testing.T) {
		grant := integrationTool[mcpserver.RequestAccessOutput](t, f, first, "request_access", mcpserver.RequestAccessArgs{
			Pairs: []mcpserver.PairArg{f.proxy.pair("secondary")},
		})
		if !grant.GrantedImmediately || len(grant.Tokens) != 1 {
			t.Fatal("expected an auto-approved forwarding token")
		}
		session := &integrationSession{client: first, key: grant.SessionKey, token: grant.Tokens[0].Token}
		before := f.proxy.forward(t, f, "secondary", session.token, http.MethodGet, "/v1/models")
		if body := f.readResponse(t, before); before.StatusCode != http.StatusOK || !strings.Contains(body, "fixture-model") {
			t.Fatalf("forward before rotation returned HTTP %d", before.StatusCode)
		}
		replacement := f.proxy.secrets["secondary"]
		replacement.Value = rotatedSecondarySecret
		f.proxy.secrets["secondary"] = replacement
		next := cfgPath + ".next"
		writeIntegrationFile(t, next, encrypt(t))
		if err := os.Rename(next, cfgPath); err != nil {
			t.Fatal(err)
		}
		f.proxy.rotated.Store(true)
		deadline := time.Now().Add(5 * time.Second)
		for {
			resp := f.proxy.forward(t, f, "secondary", session.token, http.MethodGet, "/v1/models")
			body := f.readResponse(t, resp)
			if resp.StatusCode == http.StatusOK && strings.Contains(body, "fixture-model") {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("existing grant did not forward with the new secret, last HTTP status %d", resp.StatusCode)
			}
			time.Sleep(50 * time.Millisecond)
		}
		f.release(t, session)
	})
	for _, scenario := range f.scenarios {
		if scenario.exercise != nil {
			scenario.exercise(t, first, second)
		}
	}

	s := f.requestMixed(t, first)
	f.checkRepository(t, s.integrationSession, true)
	f.git.check(t, f, s.integrationSession, true)
	f.ssh.checkSigning(t, f, s.integrationSession, true)
	f.git.pushSignedCommit(t, f, s.integrationSession)
	f.ssh.checkBox(t, f, s.integrationSession, false)
	f.proxy.check(t, f, "", false)

	f.denyApproval(t, s.request)
	f.approve(t, s.request)
	s.integrationSession.token = f.approvedToken(t, s)
	f.useAll(t, s.integrationSession, true)

	t.Run("client and session isolation", func(t *testing.T) {
		f.checkIsolation(t, s, second)
	})

	t.Run("revoke one grant with active connections", func(t *testing.T) {
		stopShell := f.ssh.openShell(t, f, s.integrationSession.ssh)
		f.clickRevokeGrant(t, s.integrationSession.id, f.ssh.pair().Permission)
		stopShell()
		f.proxy.check(t, f, s.integrationSession.token, true)
		stopStream := f.proxy.openStream(t, f, s.integrationSession.token)
		f.clickRevokeGrant(t, s.integrationSession.id, "token:use")
		stopStream()
		f.proxy.check(t, f, s.integrationSession.token, false)
		f.ssh.checkBox(t, f, s.integrationSession, false)
		f.checkRepository(t, s.integrationSession, true)
		f.git.check(t, f, s.integrationSession, true)
		f.ssh.checkSigning(t, f, s.integrationSession, true)
	})

	f.revokeAll(t)
	f.useAll(t, s.integrationSession, false)

	t.Run("refresh and release", func(t *testing.T) {
		current := f.approvedSession(t, first)
		before := f.capabilities(t, current).LiveGrants
		// Expiry timestamps have one-second precision on the wire.
		time.Sleep(time.Second)
		refreshed := integrationTool[mcpserver.RefreshAccessOutput](t, f, first, "refresh_access", sessionArgs(current))
		after := f.capabilities(t, current).LiveGrants
		automatic, approval := f.pairs()
		if len(before) != len(automatic)+len(approval) || len(after) != len(before) || refreshed.Refreshed != len(before) {
			t.Fatalf("refresh changed the grant count: %d before, %d refreshed, %d after", len(before), refreshed.Refreshed, len(after))
		}
		for i := range before {
			if after[i].ExpiresAt <= before[i].ExpiresAt {
				t.Error("refresh did not extend a grant")
			}
		}
		f.useAll(t, current, true)
		f.release(t, current)
		f.useAll(t, current, false)
	})

	t.Run("concurrent grant mutations", func(t *testing.T) {
		f.checkConcurrency(t, first, second)
	})

	restart := f.approvedSession(t, first)
	f.useAll(t, restart, true)
	_ = first.Close()
	_ = second.Close()
	proc.stop()
	start("gateway-restarted")
	f.checkLocked(t)
	for _, scenario := range f.scenarios {
		if scenario.whileRestartLocked != nil {
			scenario.whileRestartLocked(t)
		}
	}
	f.unlock(t, passphrase)
	for _, scenario := range f.scenarios {
		if scenario.afterRestartUnlock != nil {
			scenario.afterRestartUnlock(t)
		}
	}
	restartedClient := f.connect(t, clientOne)
	restart.client = restartedClient
	f.expectToolError(t, restartedClient, "capabilities", sessionArgs(restart))
	f.useAll(t, restart, false)
}

func (f *integration) connect(t *testing.T, token string) *mcp.ClientSession {
	t.Helper()
	return connectMCPTransport(t, f.ctx, &mcp.LoggingTransport{
		Transport: mcpTransport(t, f.pki, f.agentAddr, token),
		Writer:    &f.responses,
	})
}

type mixedRequest struct {
	*integrationSession
	request mcpserver.RequestAccessOutput
}

func (f *integration) pairs() (automatic, approval []mcpserver.PairArg) {
	for _, scenario := range f.scenarios {
		automatic = append(automatic, scenario.automatic...)
		approval = append(approval, scenario.approval...)
	}
	return automatic, approval
}

func integrationRules(pairs []mcpserver.PairArg) []string {
	var rules []string
	for _, pair := range pairs {
		rule := pair.Permission
		if pair.Target != "" && !strings.HasPrefix(rule, "ssh:") {
			rule += " " + pair.Target
		}
		rules = append(rules, rule)
	}
	return rules
}

func (f *integration) requestMixed(t *testing.T, client *mcp.ClientSession) mixedRequest {
	t.Helper()
	automatic, approval := f.pairs()
	pairs := append(automatic, approval...)
	req := integrationTool[mcpserver.RequestAccessOutput](t, f, client, "request_access", mcpserver.RequestAccessArgs{Pairs: pairs})
	if req.Status != "pending" || req.RequestID == "" || req.SessionKey == "" ||
		len(req.AutoGrantedPairs) != len(automatic) || len(req.Pairs) != len(approval) {
		t.Fatal("mixed request did not split into live and pending pairs")
	}
	for _, token := range req.Tokens {
		if token.Secret == "inference" {
			t.Fatal("mixed request issued an inference token before approval")
		}
	}
	s := &integrationSession{client: client, key: req.SessionKey, id: strings.TrimSuffix(strings.TrimPrefix(req.BranchPrefix, "agent/"), "/")}
	s.ssh = f.ssh.issue(t, f, s)
	return mixedRequest{integrationSession: s, request: req}
}

func (f *integration) approvedToken(t *testing.T, req mixedRequest) string {
	t.Helper()
	out := integrationTool[mcpserver.AccessStatusOutput](t, f, req.client, "access_status", mcpserver.AccessStatusArgs{
		SessionKey: req.key, Request: req.request.RequestID,
	})
	if out.Status != "approved" || len(out.Tokens) != 1 || out.Tokens[0].Secret != "inference" || out.Tokens[0].Token == "" {
		t.Fatal("approved request did not return an inference token")
	}
	return out.Tokens[0].Token
}

func (f *integration) approvedSession(t *testing.T, client *mcp.ClientSession) *integrationSession {
	t.Helper()
	req := f.requestMixed(t, client)
	f.approve(t, req.request)
	req.token = f.approvedToken(t, req)
	return req.integrationSession
}

func (f *integration) useAll(t *testing.T, s *integrationSession, allowed bool) {
	t.Helper()
	for _, scenario := range f.scenarios {
		if scenario.probe != nil {
			scenario.probe(t, s, allowed)
		}
	}
}

func (f *integration) checkLocked(t *testing.T) {
	t.Helper()
	for _, check := range []struct {
		token  string
		status int
	}{
		{"", http.StatusUnauthorized}, {clientOne, http.StatusServiceUnavailable},
	} {
		hc := newMCPHTTPClient(t, f.pki, check.token)
		req, err := http.NewRequestWithContext(f.ctx, http.MethodPost, "https://"+f.agentAddr+"/mcp", strings.NewReader("{}"))
		if err != nil {
			t.Fatal(err)
		}
		resp, err := hc.Do(req)
		if err != nil {
			t.Fatalf("probe locked gateway: %v", err)
		}
		body := f.readResponse(t, resp)
		if resp.StatusCode != check.status || (check.token != "" && strings.TrimSpace(body) != "locked") {
			t.Errorf("locked MCP status = %d, want %d", resp.StatusCode, check.status)
		}
	}
	conn, err := net.DialTimeout("tcp", f.ssh.addr, time.Second)
	if err == nil {
		_ = conn.Close()
		t.Error("SSH listener started before unlock")
	}
}

func (f *integration) unlock(t *testing.T, passphrase string) {
	t.Helper()
	clearBrowserCookies(t, f.pocket.aliceCtx)
	signInViaPocketID(t, f.pocket.aliceCtx, f.uiURL+"/", f.uiURL)
	waitForBodyText(t, f.pocket.aliceCtx, "Unlock", 15*time.Second)
	if err := chromedp.Do(f.pocket.aliceCtx,
		chromedp.SendKeys(chromedp.CSS(`input[name="passphrase"]`), passphrase),
		chromedp.Click(chromedp.CSS(`button[type="submit"].primary`)),
	); err != nil {
		t.Fatal(err)
	}
	waitForBodyText(t, f.pocket.aliceCtx, "No active sessions", 15*time.Second)
	f.ssh.waitForListener(t)
}

func sessionArgs(s *integrationSession) mcpserver.SessionKeyArgs {
	return mcpserver.SessionKeyArgs{SessionKey: s.key}
}

func (f *integration) capabilities(t *testing.T, s *integrationSession) mcpserver.CapabilitiesOutput {
	t.Helper()
	return integrationTool[mcpserver.CapabilitiesOutput](t, f, s.client, "capabilities", sessionArgs(s))
}

func (f *integration) release(t *testing.T, s *integrationSession) {
	t.Helper()
	out := integrationTool[mcpserver.ReleaseAccessOutput](t, f, s.client, "release_access", sessionArgs(s))
	if !out.Released {
		t.Error("release_access did not confirm release")
	}
}

func integrationTool[T any](t *testing.T, f *integration, client *mcp.ClientSession, name string, args any) T {
	t.Helper()
	res := f.call(t, client, name, args)
	var out T
	if res.IsError {
		t.Fatalf("%s returned a tool error: %s", name, scrubSecrets(integrationResult(res), f.private...))
	}
	b, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("%s structured content: %v", name, err)
	}
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatalf("%s structured content has the wrong type: %T", name, err)
	}
	return out
}

func (f *integration) call(t *testing.T, client *mcp.ClientSession, name string, args any) *mcp.CallToolResult {
	t.Helper()
	res, err := client.CallTool(f.ctx, &mcp.CallToolParams{Name: name, Arguments: args})
	if err != nil {
		t.Fatalf("%s transport failed: %s", name, scrubSecrets(err.Error(), f.private...))
	}
	f.record(integrationResult(res))
	return res
}

func (f *integration) expectToolError(t *testing.T, client *mcp.ClientSession, name string, args any) {
	t.Helper()
	if !f.call(t, client, name, args).IsError {
		t.Errorf("%s unexpectedly succeeded", name)
	}
}

func integrationResult(res *mcp.CallToolResult) string {
	var text strings.Builder
	data, _ := json.Marshal(res)
	text.Write(data)
	for _, item := range res.Content {
		if item, ok := item.(*mcp.TextContent); ok {
			text.WriteByte('\n')
			text.WriteString(item.Text)
		}
	}
	return text.String()
}

func (f *integration) record(response string) {
	_, _ = f.responses.Write([]byte(response + "\n"))
}

func (f *integration) readResponse(t *testing.T, resp *http.Response) string {
	t.Helper()
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	f.record(fmt.Sprint(resp.Header, string(body), resp.Trailer))
	if err != nil {
		t.Fatalf("read HTTP response: %s", scrubSecrets(err.Error(), f.private...))
	}
	return string(body)
}

func (f *integration) checkLeaks(t *testing.T, source, output string, private []string) {
	t.Helper()
	for _, secret := range private {
		secret = strings.TrimSpace(secret)
		// Check the complete value and its JSON string representation. An
		// individual line of an OpenSSH key can contain public key material
		// that legitimately appears in an issued certificate.
		encoded, _ := json.Marshal(secret)
		if secret != "" && (strings.Contains(output, secret) || strings.Contains(output, string(encoded[1:len(encoded)-1]))) {
			t.Errorf("%s exposed a fixture credential", source)
			return
		}
	}
	if strings.Contains(output, "-----BEGIN OPENSSH PRIVATE KEY-----") || strings.Contains(output, "-----BEGIN PRIVATE KEY-----") {
		t.Errorf("%s exposed private key material", source)
	}
}

func integrationEnv(t *testing.T, key string) string {
	t.Helper()
	value := os.Getenv(key)
	if value == "" {
		t.Fatalf("%s is required for integration", key)
	}
	return value
}

func writeIntegrationFile(t *testing.T, path string, body []byte) {
	t.Helper()
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
}
