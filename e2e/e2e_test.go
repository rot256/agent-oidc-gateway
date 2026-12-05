//go:build e2e

package e2e_test

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/chromedp/chromedp"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func envOrSkip(t *testing.T, key string) string {
	t.Helper()
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		t.Skipf("%s not set; skipping container e2e test", key)
	}
	return v
}

func TestE2E_PocketID_And_Keycloak(t *testing.T) {
	pocketBackend := envOrSkip(t, "E2E_POCKETID_URL")
	pocketAPIKey := envOrSkip(t, "E2E_POCKETID_API_KEY")
	pocketProxyPort := envOrSkip(t, "E2E_POCKETID_PROXY_PORT")
	kcBackend := envOrSkip(t, "E2E_KEYCLOAK_URL")
	kcAdminUser := envOrSkip(t, "E2E_KEYCLOAK_ADMIN_USER")
	kcAdminPass := envOrSkip(t, "E2E_KEYCLOAK_ADMIN_PASS")
	kcProxyPort := envOrSkip(t, "E2E_KEYCLOAK_PROXY_PORT")

	workDir := t.TempDir()
	pki := newE2EPKI(t, workDir)
	gitHubOrigin := integrationTLS(t, &integration{pki: pki}, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method + " " + r.URL.Path {
		case "GET /repos/acme/infra":
			_, _ = io.WriteString(w, `{"id":100,"full_name":"acme/infra"}`)
		case "GET /repos/acme/bob-repo":
			_, _ = io.WriteString(w, `{"id":101,"full_name":"acme/bob-repo"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	gwBin := buildGatewayBinary(t)

	// Reserve fixed ports for our 3 gateway test runs so callback URLs are registered up front.
	uiPort1 := reserveTCPPort(t)
	agentPort1 := reserveTCPPort(t)
	uiPort2 := reserveTCPPort(t)
	agentPort2 := reserveTCPPort(t)
	uiPort3 := reserveTCPPort(t)
	agentPort3 := reserveTCPPort(t)

	uiURL1 := fmt.Sprintf("https://localhost:%d", uiPort1)
	uiURL2 := fmt.Sprintf("https://localhost:%d", uiPort2)
	uiURL3 := fmt.Sprintf("https://localhost:%d", uiPort3)

	pocket := provisionPocketID(t, pki, pocketBackend, "127.0.0.1:"+pocketProxyPort, pocketAPIKey, []string{
		uiURL1 + "/login/callback",
		uiURL2 + "/login/callback",
	})
	kc := provisionKeycloak(t, pki, kcBackend, "127.0.0.1:"+kcProxyPort, kcAdminUser, kcAdminPass, []string{
		uiURL3 + "/login/callback",
	})

	const (
		claudeToken = "gwc_e2e_claude_0123456789abcdef0123456789abcdef"
		codexToken  = "gwc_e2e_codex_fedcba9876543210fedcba9876543210"
		symPass     = "e2e-sym-unlock-passphrase-2026"
	)

	// -------------------------------------------------------------------------
	// Suite 1: Pocket ID full lifecycle (TLS 1.3 ML-KEM, MCP client auth, ACL,
	// auto-grant none, approval, decline, short-lifetime refresh & lease
	// renewal, self-revoke vs gateway:revoke buttons).
	// -------------------------------------------------------------------------
	t.Run("PocketID_FullLifecycle", func(t *testing.T) {
		ageID := agekey.NewX25519(t)
		keyFile := filepath.Join(workDir, "s1.age")
		if err := os.WriteFile(keyFile, []byte(ageID.String()+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		sshKey := testSSHKeyIndent(t)
		plainYAML := fmt.Sprintf(`instance: e2e1
listen:
  addr: %s
  cert: %s
  key: %s
status_page:
  addr: %s
  cert: %s
  key: %s
  base_url: %s
idp:
  issuer: %s
  client_id: %s
  groups_claim: groups
  groups_scope: groups
  username_claim: preferred_username
  username_claim_unique: true
clients:
  claude:
    token_hash: "%s"
  codex:
    token_hash: "%s"
credential_groups:
  github-read:  ["github:read acme/*"]
  github-write: ["github:write acme/*"]
  boxes:        ["ssh:box1:agent"]
  automation:   ["token:use k3s"]
access:
  "gateway:sessions": ["user:alice", "user:bob"]
  "gateway:revoke":   ["user:alice"]
  github-read:        ["user:alice", "user:bob"]
  github-write:       ["user:alice"]
  boxes:              ["idp:ops"]
  automation:         none
lifetimes:
  access: 3s
  session_idle: 5m
github:
  token: ghp_e2e_secret_do_not_leak
  api_base_url: %s
  ssh_key: |
    %s
  host_keys: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"]
  identity: { name: E2E Owner, email: e2e@example.com }
  push: { force_own_prefix: false, deny_github_dir: true }
signing:
  key: |
    %s
boxes:
  box1:
    host: box1.example.internal:22
    host_key: "ssh-ed25519 AAAA"
    accounts:
      agent: { key: e2e-box1-secret }
secrets:
  k3s:
    value: e2e-k3s-secret-token
    destinations: ["https://k3s.example.internal:6443"]
    inject:
      header: "Authorization: Bearer {}"
`,
			fmtPort(agentPort1), pki.leafCertFn, pki.leafKeyFn,
			fmtPort(uiPort1), pki.leafCertFn, pki.leafKeyFn, uiURL1,
			pocket.issuerURL, pocket.clientID,
			config.HashClientToken(claudeToken), config.HashClientToken(codexToken),
			gitHubOrigin, sshKey, sshKey,
		)
		enc := encryptSOPSConfig(t, []byte(plainYAML), []string{ageID.Recipient().String()}, nil)
		cfgFile := filepath.Join(workDir, "s1.sops.yaml")
		if err := os.WriteFile(cfgFile, enc, 0o600); err != nil {
			t.Fatal(err)
		}

		startGatewayProcess(t, gwBin, pki, cfgFile, []string{ageID.Recipient().String()}, keyFile,
			claudeToken, codexToken, pocketAPIKey, "ghp_e2e_secret_do_not_leak", "e2e-k3s-secret-token")
		waitForTLSListener(t, pki, fmtPort(agentPort1), "gateway.internal")
		waitForTLSListener(t, pki, fmtPort(uiPort1), "localhost")
		runUnauthenticatedProbes(t, pki, fmtPort(agentPort1), uiURL1, claudeToken,
			[]string{pocketAPIKey, "ghp_e2e_secret_do_not_leak", "e2e-k3s-secret-token", claudeToken})

		// 1. Verify TLS 1.3 + X25519MLKEM768 is required on both listeners.
		for _, target := range []struct{ addr, sni string }{
			{fmtPort(agentPort1), "gateway.internal"},
			{fmtPort(uiPort1), "localhost"},
		} {
			conn, err := tls.Dial("tcp", target.addr, tlsutil.GatewayClientConfig(target.sni, pki.certPool(t)))
			if err != nil {
				t.Fatalf("TLS 1.3 ML-KEM dial %s failed: %v", target.addr, err)
			}
			st := conn.ConnectionState()
			_ = conn.Close()
			if st.Version != tls.VersionTLS13 || st.CurveID != tls.X25519MLKEM768 {
				t.Fatalf("TLS %s negotiated version=0x%x curve=%v, want TLS1.3 + X25519MLKEM768", target.addr, st.Version, st.CurveID)
			}
			// Classical-only client must be rejected.
			badConn, badErr := tls.Dial("tcp", target.addr, &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519},
				ServerName:       target.sni,
				RootCAs:          pki.certPool(t),
			})
			if badErr == nil {
				_ = badConn.Close()
				t.Fatalf("classical-only X25519 TLS handshake unexpectedly succeeded against %s", target.addr)
			}
		}

		// 2. MCP client auth: missing and unknown bearer tokens return 401.
		rawRPC := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"docs","arguments":{"topic":"index"}}}`
		for _, tok := range []string{"", "gwc_invalid_token_000000000000000000000000"} {
			hc := newMCPHTTPClient(t, pki, tok)
			req, _ := http.NewRequest(http.MethodPost, "https://"+fmtPort(agentPort1)+"/mcp", strings.NewReader(rawRPC))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatalf("MCP unauth probe (tok=%q): %v", tok, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("MCP probe (tok=%q) status = %d, want 401", tok, resp.StatusCode)
			}
		}

		// 3. Connect official MCP Go SDK clients for claude and codex.
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		claudeSess := connectMCPClient(t, ctx, pki, fmtPort(agentPort1), claudeToken)
		codexSess := connectMCPClient(t, ctx, pki, fmtPort(agentPort1), codexToken)

		capRes, err := claudeSess.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
		if err != nil || capRes.IsError {
			t.Fatalf("capabilities failed: err=%v res=%+v", err, capRes)
		}

		// 4. access: none ("automation": token:use k3s) grants immediately without browser!
		autoRes, err := claudeSess.CallTool(ctx, &mcp.CallToolParams{
			Name: "request_access",
			Arguments: map[string]any{
				"pairs": []map[string]any{{"permission": "token:use", "target": "k3s@https://k3s.example.internal:6443"}},
			},
		})
		if err != nil || autoRes.IsError {
			t.Fatalf("auto-grant request_access failed: err=%v res=%+v", err, autoRes)
		}
		autoOut := decodeToolJSON(t, autoRes)
		if autoOut["granted_immediately"] != true || autoOut["session_key"] == "" {
			t.Fatalf("expected granted_immediately=true + session_key, got %+v", autoOut)
		}
		sessionKey := autoOut["session_key"].(string)

		// Cross-client session key binding: codex presenting claude's session_key is refused!
		crossRes, err := codexSess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "capabilities",
			Arguments: map[string]any{"session_key": sessionKey},
		})
		if err != nil || !crossRes.IsError {
			t.Fatalf("codex presenting claude's session key should fail, got err=%v res=%+v", err, crossRes)
		}

		// 5. Request github:write + github:read -> bob sees "not allowed" + disabled buttons + 403 server-side!
		reqWriteRes, err := claudeSess.CallTool(ctx, &mcp.CallToolParams{
			Name: "request_access",
			Arguments: map[string]any{
				"session_key": sessionKey,
				"pairs": []map[string]any{
					{"permission": "github:write", "target": "acme/infra"},
					{"permission": "github:read", "target": "acme/infra"},
				},
			},
		})
		if err != nil || reqWriteRes.IsError {
			t.Fatalf("request_access write+read: err=%v res=%+v", err, reqWriteRes)
		}
		writeOut := decodeToolJSON(t, reqWriteRes)
		writeApproveURL := writeOut["approve_url"].(string)
		writeReqID := writeOut["request_id"].(string)

		signInViaPocketID(t, pocket.bobCtx, writeApproveURL, uiURL1)
		waitForBodyText(t, pocket.bobCtx, "not allowed", 10*time.Second)
		bobHTML, err := chromedp.Run(pocket.bobCtx, chromedp.OuterHTML(chromedp.CSS("html")))
		if err != nil {
			t.Fatal(err)
		}
		approveDisabled, err := chromedp.Run(pocket.bobCtx, chromedp.Evaluate[bool](`(() => {
			const btn = document.querySelector('form[action$="/continue"] button[type="submit"]');
			return Boolean(btn && btn.disabled);
		})()`))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(bobHTML, `class="ar lack"`) || !approveDisabled {
			t.Fatalf("expected disallowed row and disabled Approve button for bob:\n%s", bobHTML)
		}
		// Server-side enforcement: direct form POST to /approve/<id>/continue as bob returns 403!
		postStatus, err := chromedp.Run(pocket.bobCtx, chromedp.Evaluate[int](fmt.Sprintf(`(async () => {
			const csrf = document.querySelector('input[name="csrf_token"]').value;
			const resp = await fetch(%q, {
				method: 'POST',
				headers: {'Content-Type': 'application/x-www-form-urlencoded'},
				body: 'csrf_token=' + encodeURIComponent(csrf)
			});
			return resp.status;
		})()`, "/approve/"+writeReqID+"/continue"), chromedp.EvalAwaitPromise))
		if err != nil || postStatus != http.StatusForbidden {
			t.Fatalf("bob server-side POST /continue = (%d, %v), want 403", postStatus, err)
		}

		// 6. Alice signs in with her Pocket ID passkey and approves write+read!
		signInViaPocketID(t, pocket.aliceCtx, writeApproveURL, uiURL1)
		waitAndClickButton(t, pocket.aliceCtx, "Approve", 10*time.Second)
		waitForBodyText(t, pocket.aliceCtx, "approved", 10*time.Second)

		stRes, err := claudeSess.CallTool(ctx, &mcp.CallToolParams{
			Name: "access_status",
			Arguments: map[string]any{
				"session_key":  sessionKey,
				"request":      writeReqID,
				"wait_seconds": 2,
			},
		})
		if err != nil || stRes.IsError {
			t.Fatalf("access_status after approve: err=%v res=%+v", err, stRes)
		}
		if stOut := decodeToolJSON(t, stRes); stOut["status"] != "approved" {
			t.Fatalf("access_status = %+v, want approved", stOut)
		}

		// 7. Decline flow: request ssh:box1:agent (requires idp:ops, which alice has) -> alice clicks Decline.
		reqDeclineRes, err := claudeSess.CallTool(ctx, &mcp.CallToolParams{
			Name: "request_access",
			Arguments: map[string]any{
				"session_key": sessionKey,
				"pairs":       []map[string]any{{"permission": "ssh:box1:agent", "target": "box1"}},
			},
		})
		if err != nil || reqDeclineRes.IsError {
			t.Fatalf("request_access decline: err=%v res=%+v", err, reqDeclineRes)
		}
		decOut := decodeToolJSON(t, reqDeclineRes)
		if err := chromedp.Do(pocket.aliceCtx, chromedp.Navigate(decOut["approve_url"].(string))); err != nil {
			t.Fatal(err)
		}
		waitAndClickButton(t, pocket.aliceCtx, "Decline", 10*time.Second)
		waitForBodyText(t, pocket.aliceCtx, "declined", 10*time.Second)
		decStatusRes, err := claudeSess.CallTool(ctx, &mcp.CallToolParams{
			Name: "access_status",
			Arguments: map[string]any{
				"session_key": sessionKey,
				"request":     decOut["request_id"].(string),
			},
		})
		if err != nil || decStatusRes.IsError {
			t.Fatalf("access_status after decline: err=%v res=%+v", err, decStatusRes)
		}
		if out := decodeToolJSON(t, decStatusRes); out["status"] != "declined" {
			t.Fatalf("decline status = %+v, want declined", out)
		}

		// 8. Approve a never grant and let the short grants expire.
		noRefresh := false
		reqNeverRes, err := claudeSess.CallTool(ctx, &mcp.CallToolParams{
			Name: "request_access",
			Arguments: map[string]any{
				"session_key": sessionKey,
				"pairs":       []map[string]any{{"permission": "ssh:box1:agent", "target": "box1", "lifetime": "never", "refresh": noRefresh}},
			},
		})
		if err != nil || reqNeverRes.IsError {
			t.Fatalf("request_access never: err=%v res=%+v", err, reqNeverRes)
		}
		neverOut := decodeToolJSON(t, reqNeverRes)
		if err := chromedp.Do(pocket.aliceCtx, chromedp.Navigate(neverOut["approve_url"].(string))); err != nil {
			t.Fatal(err)
		}
		lifetime, err := chromedp.Run(pocket.aliceCtx, chromedp.OuterHTML(chromedp.CSS(".pill.never")))
		if err != nil || !strings.Contains(lifetime, `title="Never expires"`) {
			t.Fatalf("never lifetime pill: %q, %v", lifetime, err)
		}
		waitAndClickButton(t, pocket.aliceCtx, "Approve", 10*time.Second)
		waitForBodyText(t, pocket.aliceCtx, "approved", 10*time.Second)

		// Allow the 3s grants to expire. Keep-alive must not recreate them.
		time.Sleep(3500 * time.Millisecond)
		refRes, err := claudeSess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "refresh_access",
			Arguments: map[string]any{"session_key": sessionKey},
		})
		if err != nil || refRes.IsError || decodeToolJSON(t, refRes)["refreshed"] != float64(0) {
			t.Fatalf("keep-alive with only a never grant: err=%v res=%+v", err, refRes)
		}
		capLiveRes, err := claudeSess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "capabilities",
			Arguments: map[string]any{"session_key": sessionKey},
		})
		if err != nil || capLiveRes.IsError {
			t.Fatalf("capabilities(session_key) after finite grant expiry failed: err=%v res=%+v", err, capLiveRes)
		}
		capLiveOut := decodeToolJSON(t, capLiveRes)
		liveJSON, _ := json.Marshal(capLiveOut["live_grants"])
		if !strings.Contains(string(liveJSON), "ssh:box1:agent") || !strings.Contains(string(liveJSON), `"expires_at":"never"`) {
			t.Fatalf("expected never grant ssh:box1:agent in live_grants: %s", string(liveJSON))
		}
		if strings.Contains(string(liveJSON), "github:write") {
			t.Fatalf("idle github:write grant remained live: %s", string(liveJSON))
		}

		// 9. Self-revoke (bob without gateway:revoke) and full revoke buttons (alice with gateway:revoke).
		reqBobRes, err := claudeSess.CallTool(ctx, &mcp.CallToolParams{
			Name: "request_access",
			Arguments: map[string]any{
				"session_key": sessionKey,
				"pairs":       []map[string]any{{"permission": "github:read", "target": "acme/bob-repo", "lifetime": "5m"}},
			},
		})
		if err != nil || reqBobRes.IsError {
			t.Fatalf("request_access bob-repo: err=%v res=%+v", err, reqBobRes)
		}
		bobOut := decodeToolJSON(t, reqBobRes)
		if err := chromedp.Do(pocket.bobCtx, chromedp.Navigate(bobOut["approve_url"].(string))); err != nil {
			t.Fatal(err)
		}
		waitAndClickButton(t, pocket.bobCtx, "Approve", 10*time.Second)
		waitForBodyText(t, pocket.bobCtx, "approved", 10*time.Second)

		// Bob opens / -> has gateway:sessions, NOT gateway:revoke: no "Revoke all", sees Revoke on his own grant.
		if err := chromedp.Do(pocket.bobCtx, chromedp.Navigate(uiURL1+"/")); err != nil {
			t.Fatal(err)
		}
		waitForBodyText(t, pocket.bobCtx, "Sessions", 10*time.Second)
		bobSessHTML, _ := chromedp.Run(pocket.bobCtx, chromedp.OuterHTML(chromedp.CSS("body")))
		if strings.Contains(bobSessHTML, "/revoke/all") || strings.Contains(bobSessHTML, "/revoke/session") {
			t.Fatalf("bob without gateway:revoke should not see Revoke all/session:\n%s", bobSessHTML)
		}
		waitAndClickButton(t, pocket.bobCtx, "Revoke", 10*time.Second)
		waitForBodyText(t, pocket.bobCtx, "Sessions", 10*time.Second)

		// Alice opens / and clicks "Revoke all" -> ends session immediately.
		if err := chromedp.Do(pocket.aliceCtx, chromedp.Navigate(uiURL1+"/")); err != nil {
			t.Fatal(err)
		}
		waitForBodyText(t, pocket.aliceCtx, "Revoke all", 10*time.Second)
		waitAndClickButton(t, pocket.aliceCtx, "Revoke all", 10*time.Second)
		waitForBodyText(t, pocket.aliceCtx, "No active sessions", 10*time.Second)

		afterRevoke, err := claudeSess.CallTool(ctx, &mcp.CallToolParams{
			Name:      "capabilities",
			Arguments: map[string]any{"session_key": sessionKey},
		})
		if err != nil || !afterRevoke.IsError {
			t.Fatalf("expected invalid session after Revoke all, got err=%v res=%+v", err, afterRevoke)
		}
	})

	// -------------------------------------------------------------------------
	// Suite 2: Locked startup + age-plugin-sym passphrase unlock via Chrome UI.
	// -------------------------------------------------------------------------
	t.Run("LockedStartup_AgePluginSymUnlock", func(t *testing.T) {
		sshKey := testSSHKeyIndent(t)
		plainYAML := fmt.Sprintf(`instance: e2e2
listen:
  addr: %s
  cert: %s
  key: %s
status_page:
  addr: %s
  cert: %s
  key: %s
  base_url: %s
idp:
  issuer: %s
  client_id: %s
  groups_claim: groups
  groups_scope: groups
  username_claim: preferred_username
  username_claim_unique: true
clients:
  claude:
    token_hash: "%s"
unlock:
  - "idp:ops"
credential_groups:
  github-read: ["github:read acme/*"]
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke":   ["idp:ops"]
  github-read:        ["idp:ops"]
lifetimes:
  access: 12h
  session_idle: 60m
github:
  token: ghp_e2e_locked_secret
  ssh_key: |
    %s
  host_keys: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"]
  identity: { name: E2E Owner, email: e2e@example.com }
  push: { force_own_prefix: false, deny_github_dir: true }
signing:
  key: |
    %s
`,
			fmtPort(agentPort2), pki.leafCertFn, pki.leafKeyFn,
			fmtPort(uiPort2), pki.leafCertFn, pki.leafKeyFn, uiURL2,
			pocket.issuerURL, pocket.clientID,
			config.HashClientToken(claudeToken),
			sshKey, sshKey,
		)
		enc := encryptSOPSConfig(t, []byte(plainYAML), []string{testSymRecipient}, map[string]string{testSymRecipient: symPass})
		cfgFile := filepath.Join(workDir, "s2.sops.yaml")
		if err := os.WriteFile(cfgFile, enc, 0o600); err != nil {
			t.Fatal(err)
		}

		startGatewayProcess(t, gwBin, pki, cfgFile, []string{testSymRecipient}, "",
			claudeToken, symPass, pocketAPIKey, "ghp_e2e_locked_secret")
		waitForTLSListener(t, pki, fmtPort(agentPort2), "gateway.internal")
		waitForTLSListener(t, pki, fmtPort(uiPort2), "localhost")

		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()

		// While locked, /mcp returns 401 for missing or non-gwc_ Authorization headers
		// and 503 "locked" for Bearer gwc_... without consulting bootstrap config.
		for _, tok := range []string{"", "not-gwc"} {
			hc := newMCPHTTPClient(t, pki, tok)
			req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+fmtPort(agentPort2)+"/mcp", strings.NewReader(`{}`))
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatalf("locked /mcp probe (tok=%q): %v", tok, err)
			}
			resp.Body.Close()
			if resp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("locked /mcp (tok=%q) = %d, want 401", tok, resp.StatusCode)
			}
		}
		lockedHC := newMCPHTTPClient(t, pki, claudeToken)
		lockedReq, _ := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+fmtPort(agentPort2)+"/mcp", strings.NewReader(`{}`))
		lockedResp, err := lockedHC.Do(lockedReq)
		if err != nil {
			t.Fatalf("locked /mcp Bearer gwc_ probe: %v", err)
		}
		lockedBody, _ := io.ReadAll(lockedResp.Body)
		lockedResp.Body.Close()
		if lockedResp.StatusCode != http.StatusServiceUnavailable || strings.TrimSpace(string(lockedBody)) != "locked" {
			t.Fatalf("locked /mcp Bearer gwc_ = (%d, %q), want (503, \"locked\")", lockedResp.StatusCode, string(lockedBody))
		}

		// Clear cookies so Alice performs a fresh WebAuthn passkey sign-in against the locked gateway.
		clearBrowserCookies(t, pocket.aliceCtx)
		signInViaPocketID(t, pocket.aliceCtx, uiURL2+"/", uiURL2)
		waitForBodyText(t, pocket.aliceCtx, "Unlock", 15*time.Second)

		// Wrong passphrase stays locked and displays "Unlock failed".
		if err := chromedp.Do(pocket.aliceCtx,
			chromedp.SendKeys(chromedp.CSS(`input[name="passphrase"]`), "wrong-passphrase"),
			chromedp.Click(chromedp.CSS(`button[type="submit"].primary`)),
		); err != nil {
			t.Fatal(err)
		}
		waitForBodyText(t, pocket.aliceCtx, "Unlock failed", 10*time.Second)

		// Correct passphrase unlocks!
		if err := chromedp.Do(pocket.aliceCtx,
			chromedp.SendKeys(chromedp.CSS(`input[name="passphrase"]`), symPass),
			chromedp.Click(chromedp.CSS(`button[type="submit"].primary`)),
		); err != nil {
			t.Fatal(err)
		}
		waitForBodyText(t, pocket.aliceCtx, "Sessions", 15*time.Second)

		// MCP client immediately connects and succeeds after unlock!
		sess := connectMCPClient(t, ctx, pki, fmtPort(agentPort2), claudeToken)
		readyRes, err := sess.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{}})
		if err != nil || readyRes.IsError {
			t.Fatalf("capabilities after unlock failed: err=%v res=%+v", err, readyRes)
		}
	})

	// -------------------------------------------------------------------------
	// Suite 3: Keycloak 26.8 login + group membership + approval.
	// -------------------------------------------------------------------------
	t.Run("Keycloak_LoginAndApproval", func(t *testing.T) {
		ageID := agekey.NewX25519(t)
		keyFile := filepath.Join(workDir, "s3.age")
		if err := os.WriteFile(keyFile, []byte(ageID.String()+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		sshKey := testSSHKeyIndent(t)
		plainYAML := fmt.Sprintf(`instance: e2e3
listen:
  addr: %s
  cert: %s
  key: %s
status_page:
  addr: %s
  cert: %s
  key: %s
  base_url: %s
idp:
  issuer: %s
  client_id: %s
  groups_claim: groups
  username_claim: preferred_username
  username_claim_unique: true
clients:
  claude:
    token_hash: "%s"
credential_groups:
  boxes: ["ssh:box1:agent"]
access:
  "gateway:sessions": ["idp:ops"]
  "gateway:revoke":   ["idp:ops"]
  boxes:              ["idp:ops"]
lifetimes:
  access: 12h
  session_idle: 60m
github:
  token: ghp_e2e_kc_secret
  ssh_key: |
    %s
  host_keys: ["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"]
  identity: { name: E2E Owner, email: e2e@example.com }
  push: { force_own_prefix: false, deny_github_dir: true }
signing:
  key: |
    %s
boxes:
  box1:
    host: box1.example.internal:22
    host_key: "ssh-ed25519 AAAA"
    accounts:
      agent: { key: e2e-box1-secret }
`,
			fmtPort(agentPort3), pki.leafCertFn, pki.leafKeyFn,
			fmtPort(uiPort3), pki.leafCertFn, pki.leafKeyFn, uiURL3,
			kc.issuerURL, kc.clientID,
			config.HashClientToken(claudeToken),
			sshKey, sshKey,
		)
		enc := encryptSOPSConfig(t, []byte(plainYAML), []string{ageID.Recipient().String()}, nil)
		cfgFile := filepath.Join(workDir, "s3.sops.yaml")
		if err := os.WriteFile(cfgFile, enc, 0o600); err != nil {
			t.Fatal(err)
		}

		startGatewayProcess(t, gwBin, pki, cfgFile, []string{ageID.Recipient().String()}, keyFile,
			claudeToken, kcAdminPass, kc.password, "ghp_e2e_kc_secret")
		waitForTLSListener(t, pki, fmtPort(agentPort3), "gateway.internal")
		waitForTLSListener(t, pki, fmtPort(uiPort3), "localhost")

		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		sess := connectMCPClient(t, ctx, pki, fmtPort(agentPort3), claudeToken)

		reqRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name: "request_access",
			Arguments: map[string]any{
				"pairs": []map[string]any{{"permission": "ssh:box1:agent", "target": "box1"}},
			},
		})
		if err != nil || reqRes.IsError {
			t.Fatalf("Keycloak request_access: err=%v res=%+v", err, reqRes)
		}
		out := decodeToolJSON(t, reqRes)
		approveURL := out["approve_url"].(string)
		if _, err := url.Parse(approveURL); err != nil {
			t.Fatalf("invalid approve_url %q: %v", approveURL, err)
		}

		kcBrowser, _ := newHeadlessBrowser(t, pki)
		signInViaKeycloak(t, kcBrowser, approveURL, uiURL3, kc.username, kc.password)
		waitAndClickButton(t, kcBrowser, "Approve", 15*time.Second)
		waitForBodyText(t, kcBrowser, "approved", 15*time.Second)

		stRes, err := sess.CallTool(ctx, &mcp.CallToolParams{
			Name: "access_status",
			Arguments: map[string]any{
				"session_key": out["session_key"].(string),
				"request":     out["request_id"].(string),
			},
		})
		if err != nil || stRes.IsError {
			t.Fatalf("Keycloak access_status: err=%v res=%+v", err, stRes)
		}
		if stOut := decodeToolJSON(t, stRes); stOut["status"] != "approved" {
			t.Fatalf("Keycloak access_status = %+v, want approved", stOut)
		}
	})
}

func decodeToolJSON(t *testing.T, res *mcp.CallToolResult) map[string]any {
	t.Helper()
	raw, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatalf("marshal structured content: %v", err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("unmarshal structured content: %v raw=%s", err, string(raw))
	}
	return out
}
