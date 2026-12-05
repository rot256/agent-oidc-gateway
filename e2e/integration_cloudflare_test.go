//go:build e2e

package e2e_test

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
)

func configureIntegrationCloudflare(t *testing.T, f *integration) integrationScenario {
	t.Helper()
	fake := cffake.New(t, true)
	t.Setenv("GATEWAY_TEST_CLOUDFLARE_URL", fake.BaseURL())
	t.Setenv("GATEWAY_TEST_CLOUDFLARE_CA", fake.CAPEM)
	f.private = append(f.private, cffake.AdminToken)
	dns := mcpserver.PairArg{Permission: "cloudflare:dns-edit", Target: "example.com"}
	admin := mcpserver.PairArg{Permission: "cloudflare:admin", Target: "account"}
	const survivor = "gateway-other-gr_" + "0000000000000000000000000000000000000000000000000000000000000003"

	return integrationScenario{
		config: map[string]any{"cloudflare": cloudflare.Config{
			AccountID: cffake.AccountID, APIToken: cffake.AdminToken,
			EgressIPs: []string{"127.0.0.1", "::1"},
			Scopes: map[string]cloudflare.Scope{
				"dns-edit": {PermissionGroups: []string{"DNS Write"}},
				// IDs resolve through the API. Even an ACL allowing this
				// scope must not grant token administration.
				"admin": {PermissionGroups: []string{cffake.AccountTokensWriteID}},
			},
		}},
		browserApproval: []mcpserver.PairArg{dns, admin},
		exercise: func(t *testing.T, first, _ *mcp.ClientSession) {
			t.Run("Cloudflare token minting", func(t *testing.T) {
				checkIntegrationCloudflare(t, f, fake, first, dns, admin)
			})
		},
		whileRestartLocked: func(t *testing.T) {
			if len(fake.Snapshot()) != 0 {
				t.Fatal("Cloudflare tokens remained after the first gateway shut down")
			}
			// Simulate active and expired tokens left behind by a previous
			// process. The restarted gateway has yet to decrypt its config.
			fake.Seed(fmt.Sprintf("gateway-integration-gr_%064x", 1), "active")
			fake.Seed(fmt.Sprintf("gateway-integration-gr_%064x", 2), "expired")
			fake.Seed(survivor, "active")
			for _, token := range fake.Snapshot() {
				f.private = append(f.private, token.Value)
			}
		},
		afterRestartUnlock: func(t *testing.T) {
			waitCloudflareTokens(t, fake, []string{survivor})
		},
	}
}

func checkIntegrationCloudflare(t *testing.T, f *integration, fake *cffake.Fake, client *mcp.ClientSession, dns, admin mcpserver.PairArg) {
	t.Helper()
	refused := f.call(t, client, "request_access", mcpserver.RequestAccessArgs{Pairs: []mcpserver.PairArg{admin}})
	if !refused.IsError || !strings.Contains(integrationResult(refused), "forbidden") {
		t.Fatal("Cloudflare accepted a scope with token administration permissions")
	}
	if len(fake.Snapshot()) != 0 {
		t.Fatal("Cloudflare minted a token for the refused scope")
	}

	req := integrationTool[mcpserver.RequestAccessOutput](t, f, client, "request_access", mcpserver.RequestAccessArgs{
		Pairs: []mcpserver.PairArg{dns},
	})
	if req.Status != "pending" || req.RequestID == "" || req.SessionKey == "" || len(req.Tokens) != 0 {
		t.Fatal("Cloudflare request did not wait for browser approval")
	}
	f.approve(t, req)
	out := integrationTool[mcpserver.AccessStatusOutput](t, f, client, "access_status", mcpserver.AccessStatusArgs{
		SessionKey: req.SessionKey, Request: req.RequestID,
	})
	if out.Status != "approved" || len(out.Tokens) != 1 || out.Tokens[0].Secret != dns.Permission+" "+dns.Target ||
		out.Tokens[0].Destination != fake.Server.URL || !strings.HasPrefix(out.Tokens[0].Token, "gwt_") {
		t.Fatal("Cloudflare approval did not deliver the expected forwarding handle")
	}
	gwt := out.Tokens[0].Token
	f.logOnly = append(f.logOnly, gwt)
	tokens := fake.Snapshot()
	for _, token := range tokens {
		f.private = append(f.private, token.Value)
	}
	if len(tokens) != 1 {
		t.Fatalf("minted %d Cloudflare tokens, want one", len(tokens))
	}
	minted := tokens[0]
	session := &integrationSession{client: client, key: req.SessionKey, id: strings.TrimSuffix(strings.TrimPrefix(req.BranchPrefix, "agent/"), "/")}
	caps := f.capabilities(t, session)
	if len(caps.LiveGrants) != 1 {
		t.Fatal("expected one live Cloudflare grant")
	}
	zone := fake.ZoneID(dns.Target)
	checkCloudflarePolicy(t, minted, zone, caps.LiveGrants[0].ExpiresAt)

	path := "/client/v4/zones/" + zone + "/dns_records"
	for _, query := range []string{"", "?echo=gzip"} {
		status, body := forwardCloudflare(t, f, fake, gwt, path+query)
		if status != http.StatusOK || !strings.Contains(body, "rec1") || !strings.Contains(body, "[REDACTED]") {
			t.Errorf("Cloudflare forwarding did not return the redacted DNS result (HTTP %d)", status)
		}
	}
	if got := fake.SeenProtectedAuth(); !slices.Equal(got, []string{minted.Value, minted.Value}) || fake.GzipEchoes() != 1 {
		t.Fatal("Cloudflare upstream did not receive the minted token for both plain and gzip echoes")
	}

	f.clickRevokeGrant(t, session.id, dns.Permission)
	if status, _ := forwardCloudflare(t, f, fake, gwt, path); status != http.StatusUnauthorized {
		t.Errorf("Cloudflare forwarding after revocation returned HTTP %d, want 401", status)
	}
	waitCloudflareTokens(t, fake, nil)
	f.release(t, session)
}

func checkCloudflarePolicy(t *testing.T, token cffake.Token, zone, grantExpiry string) {
	t.Helper()
	resource := "com.cloudflare.api.account.zone." + zone
	if len(token.Policies) != 1 {
		t.Fatal("Cloudflare token did not have exactly one policy")
	}
	policy := token.Policies[0]
	if policy.Effect != "allow" || len(policy.Resources) != 1 || policy.Resources[resource] != "*" ||
		!slices.Equal(policy.PermissionGroups, []cffake.GroupRef{{ID: cffake.DNSWriteID}}) {
		t.Error("Cloudflare token policy did not grant exactly DNS Write in the requested zone")
	}
	if token.Condition == nil || !slices.Equal(token.Condition.RequestIP.In, []string{"127.0.0.1/32", "::1/128"}) ||
		len(token.Condition.RequestIP.NotIn) != 0 {
		t.Error("Cloudflare token IP condition differed from the configured egress IPs")
	}
	expires, err := time.Parse(time.RFC3339, grantExpiry)
	if err != nil || !token.ExpiresOn.Equal(expires) || !token.ExpiresOn.After(time.Now()) {
		t.Error("Cloudflare token did not expire at the grant deadline")
	}
}

func forwardCloudflare(t *testing.T, f *integration, fake *cffake.Fake, token, path string) (int, string) {
	t.Helper()
	upstream := strings.TrimPrefix(fake.Server.URL, "https://")
	req, err := http.NewRequestWithContext(f.ctx, http.MethodGet, "https://"+f.agentAddr+"/fwd/https/"+upstream+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	client := f.pki.httpClient(t, "gateway.internal")
	client.Transport.(*http.Transport).DisableCompression = true
	defer client.CloseIdleConnections()
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("Cloudflare forwarding request: %s", scrubSecrets(err.Error(), f.private...))
	}
	body := f.readResponse(t, resp)
	if resp.Header.Get("Content-Encoding") != "" {
		t.Error("Cloudflare response reached the agent with content encoding")
	}
	return resp.StatusCode, body
}

func waitCloudflareTokens(t *testing.T, fake *cffake.Fake, want []string) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if slices.Equal(fake.Names(), want) {
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("Cloudflare token cleanup left %d records, want %d", len(fake.Snapshot()), len(want))
}
