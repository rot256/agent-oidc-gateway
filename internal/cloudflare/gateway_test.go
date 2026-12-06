package cloudflare_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy"
)

const agentClient = "agent"

func gatewayConfig(t *testing.T, access string) *config.Config {
	t.Helper()
	yml := fmt.Sprintf(`instance: test
listen: {addr: "127.0.0.1:1", cert: a.pem, key: a.key}
status_page: {addr: "127.0.0.1:2", cert: b.pem, key: b.key}
idp: {issuer: "https://idp.example.com", client_id: gw}
credential_groups:
  cf-auto: ["cloudflare:dns-edit auto.example.com", "cloudflare:dns-edit missing.example.net"]
  cf-dns: ["cloudflare:dns-edit example.com"]
  cf-workers: ["cloudflare:* account"]
  signing: ["sign:commit"]
  plain-auto: ["token:use plain-api"]
access:
  "gateway:revoke": ["user:alice"]
  cf-auto: none
  cf-dns: ["user:alice"]
  cf-workers: ["user:alice"]
  signing: ["user:alice"]
  plain-auto: none
lifetimes: {access: %s}
github:
  token: ghp_test
  ssh_key: unused
  identity: {name: Owner, email: owner@example.com}
cloudflare:
  account_id: "%s"
  api_token: "%s"
  egress_ips: ["127.0.0.0/8", "::1"]
  scopes:
    dns-edit:
      permission_groups: ["DNS Write"]
      description: Edit DNS records in one zone
    workers:
      permission_groups: ["%s"]
secrets:
  plain-api:
    value: plain-secret-value
    destinations: ["https://api.example.net"]
    inject: {header: "Authorization: Bearer {}"}
`, access, testAccountID, testAdminToken, workersID)
	cfg, err := config.ParseStrict([]byte(yml))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

type gateway struct {
	t     *testing.T
	f     *fakeCloudflare
	svc   *credservice.Manager
	proxy *httptest.Server
	log   *syncBuffer
}

func newGateway(t *testing.T, f *fakeCloudflare, access string, opts ...credservice.ManagerOption) *gateway {
	t.Helper()
	logBuf := &syncBuffer{}
	log := auditlog.New(logBuf, 500)
	opts = append(opts, credservice.WithCloudflareOptions(
		cloudflare.WithBaseURL(f.BaseURL()),
		cloudflare.WithUpstreamCA(f.CAPEM),
		cloudflare.WithRetry(5*time.Millisecond, 4),
	))
	svc, err := credservice.NewUnlocked(gatewayConfig(t, access), log, opts...)
	if err != nil {
		t.Fatal(err)
	}
	h := tokenproxy.NewHandler(svc, log)
	proxy := httptest.NewServer(h)
	t.Cleanup(func() {
		proxy.Close()
		h.CloseIdleConnections()
		_ = svc.Close()
	})
	return &gateway{t: t, f: f, svc: svc, proxy: proxy, log: logBuf}
}

// fwd calls the fake API through the gateway's /fwd path with the agent token.
func (g *gateway) fwd(gwt, apiPath string) (int, string) {
	g.t.Helper()
	host := strings.TrimPrefix(g.f.Server.URL, "https://")
	req, err := http.NewRequest(http.MethodGet, g.proxy.URL+"/fwd/https/"+host+"/client/v4"+apiPath, nil)
	if err != nil {
		g.t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+gwt)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// direct calls the fake API with a raw Cloudflare token, bypassing the gateway.
func (g *gateway) direct(value, apiPath string) int {
	g.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, g.f.BaseURL()+apiPath, nil)
	req.Header.Set("Authorization", "Bearer "+value)
	resp, err := g.f.Server.Client().Do(req)
	if err != nil {
		g.t.Fatal(err)
	}
	resp.Body.Close()
	return resp.StatusCode
}

func (g *gateway) approveWithTerms(ctx context.Context, reqID, actor string, groups []string) (*credservice.ApproveRequestResult, error) {
	if view, err := g.svc.ApprovePageView(ctx, reqID); err == nil {
		ctx = credservice.WithApprovalTerms(ctx, view.Terms)
	}
	return g.svc.ApproveRequest(ctx, reqID, actor, groups)
}

// approve requests pairs, has alice approve them and collects the gwt_ tokens.
func (g *gateway) approve(pairs ...credservice.PairInput) (sessionKey, sessionID string, toks []credservice.IssuedToken) {
	g.t.Helper()
	ctx := context.Background()
	res, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, Pairs: pairs})
	if err != nil {
		g.t.Fatal(err)
	}
	if _, err := g.approveWithTerms(ctx, res.RequestID, "alice", nil); err != nil {
		g.t.Fatal(err)
	}
	st, err := g.svc.AccessStatus(ctx, credservice.AccessStatusInput{Client: agentClient, SessionKey: res.SessionKey, RequestID: res.RequestID})
	if err != nil {
		g.t.Fatal(err)
	}
	return res.SessionKey, res.SessionID, st.Tokens
}

func dnsPair(zone string) credservice.PairInput {
	return credservice.PairInput{Permission: "cloudflare:dns-edit", Target: zone}
}

func (g *gateway) grantID(sessionKey string) string {
	g.t.Helper()
	caps, err := g.svc.Capabilities(context.Background(), agentClient, sessionKey)
	if err != nil || len(caps.LiveGrants) == 0 {
		g.t.Fatalf("no live grant: %v", err)
	}
	return caps.LiveGrants[0].ID
}

func TestForwardInjectsMintedToken(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	_, _, toks := g.approve(dnsPair("Example.com"))
	if len(toks) != 1 || !strings.HasPrefix(toks[0].Token, "gwt_") {
		t.Fatalf("tokens = %+v", toks)
	}
	if toks[0].Secret != "cloudflare:dns-edit example.com" || toks[0].Destination != strings.TrimSuffix(f.Server.URL, "/") {
		t.Fatalf("issued token metadata = %+v", toks[0])
	}
	minted := f.Snapshot()
	if len(minted) != 1 {
		t.Fatalf("want one minted token, got %d", len(minted))
	}
	value := minted[0].Value

	status, body := g.fwd(toks[0].Token, "/zones/"+f.ZoneID("example.com")+"/dns_records")
	if status != 200 {
		t.Fatalf("forward status %d: %s", status, body)
	}
	if strings.Contains(body, value) {
		t.Fatal("response exposes the minted Cloudflare token to the agent")
	}
	if seen := f.SeenProtectedAuth(); len(seen) != 1 || seen[0] != value {
		t.Fatalf("upstream saw %v, want the minted token", seen)
	}

	// A zone outside the grant is refused by Cloudflare's policy check.
	status, _ = g.fwd(toks[0].Token, "/zones/"+f.ZoneID("example.org")+"/dns_records")
	if status != http.StatusForbidden {
		t.Fatalf("other zone status = %d, want 403", status)
	}
	// So is the account.
	status, _ = g.fwd(toks[0].Token, "/accounts/"+testAccountID+"/workers/scripts")
	if status != http.StatusForbidden {
		t.Fatalf("account status = %d, want 403", status)
	}
	// The fake runs on loopback, inside the egress ranges; check the condition.
	if c := minted[0].Condition; c == nil || strings.Join(c.RequestIP.In, ",") != "127.0.0.0/8,::1/128" {
		t.Fatalf("ip condition = %+v", c)
	}
	if len(minted[0].Policies) != 1 || minted[0].Policies[0].PermissionGroups[0].ID != dnsWriteID {
		t.Fatalf("policy = %+v", minted[0].Policies)
	}
}

func TestAccountScopeForward(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	_, _, toks := g.approve(credservice.PairInput{Permission: "cloudflare:workers", Target: "account"})
	if len(toks) != 1 {
		t.Fatalf("tokens = %+v", toks)
	}
	if status, body := g.fwd(toks[0].Token, "/accounts/"+testAccountID+"/workers/scripts"); status != 200 {
		t.Fatalf("status %d: %s", status, body)
	}
	if status, _ := g.fwd(toks[0].Token, "/zones/"+f.ZoneID("example.com")+"/dns_records"); status != http.StatusForbidden {
		t.Fatalf("zone through account token = %d, want 403", status)
	}
	p := f.Snapshot()[0].Policies[0]
	if len(p.Resources) != 1 || p.Resources["com.cloudflare.api.account."+testAccountID] != "*" {
		t.Fatalf("resources = %v", p.Resources)
	}
}

func TestZoneOutsideACLIsRefused(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	ctx := context.Background()
	res, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{dnsPair("example.org")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.svc.ApproveRequest(ctx, res.RequestID, "alice", nil); !errors.Is(err, credservice.ErrNotAuthorized) {
		t.Fatalf("approve example.org: %v, want not authorized", err)
	}
	for _, bad := range []credservice.PairInput{dnsPair("*"), dnsPair("*.example.com"), {Permission: "cloudflare:nope", Target: "example.com"}} {
		if _, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{bad}}); err == nil {
			t.Errorf("request %+v accepted", bad)
		}
	}
	if n := len(f.Snapshot()); n != 0 {
		t.Fatalf("%d tokens minted for refused requests", n)
	}
}

func TestRevokeDeletesToken(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	key, sid, toks := g.approve(dnsPair("example.com"))
	value := f.Snapshot()[0].Value
	path := "/zones/" + f.ZoneID("example.com") + "/dns_records"
	if g.direct(value, path) != 200 {
		t.Fatal("minted token should work before revocation")
	}
	if err := g.svc.RevokeGrant(context.Background(), sid, g.grantID(key), "alice", nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "token deletion", func() bool { return len(f.Snapshot()) == 0 })
	if got := g.direct(value, path); got != http.StatusUnauthorized {
		t.Fatalf("revoked token status = %d, want 401", got)
	}
	if status, _ := g.fwd(toks[0].Token, path); status != http.StatusUnauthorized {
		t.Fatalf("gwt after revoke = %d, want 401", status)
	}
}

func TestExpiryDeletesToken(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1500ms")
	_, _, toks := g.approve(dnsPair("example.com"))
	tok := f.Snapshot()[0]
	if d := time.Until(tok.ExpiresOn); d > 3*time.Second || d < 0 {
		t.Fatalf("expires_on %v is not the grant expiry", tok.ExpiresOn)
	}
	waitFor(t, "deletion at expiry", func() bool { return len(f.Snapshot()) == 0 })
	path := "/zones/" + f.ZoneID("example.com") + "/dns_records"
	if got := g.direct(tok.Value, path); got != http.StatusUnauthorized {
		t.Fatalf("expired token status = %d", got)
	}
	if status, _ := g.fwd(toks[0].Token, path); status == 200 {
		t.Fatal("gwt works after expiry")
	}
}

func TestSessionEndDeletesTokens(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	ctx := context.Background()

	key, _, _ := g.approve(dnsPair("example.com"), credservice.PairInput{Permission: "cloudflare:workers", Target: "account"})
	if n := len(f.Snapshot()); n != 2 {
		t.Fatalf("minted %d tokens, want 2", n)
	}
	if err := g.svc.ReleaseAccess(ctx, agentClient, key); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "release deletes", func() bool { return len(f.Snapshot()) == 0 })

	_, sid, _ := g.approve(dnsPair("example.com"))
	if err := g.svc.RevokeSession(ctx, sid, "alice", nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "session revoke deletes", func() bool { return len(f.Snapshot()) == 0 })

	g.approve(dnsPair("example.com"))
	if err := g.svc.Close(); err != nil {
		t.Fatal(err)
	}
	if n := len(f.Snapshot()); n != 0 {
		t.Fatalf("%d tokens left after shutdown", n)
	}
}

func TestAuthorizedUseExtendsCloudflareToken(t *testing.T) {
	f := newFakeCloudflare(t)
	var mu sync.Mutex
	now := time.Now()
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	g := newGateway(t, f, "1h", credservice.WithClock(clock), credservice.WithCloudflareOptions(cloudflare.WithClock(clock)))
	_, _, toks := g.approve(dnsPair("example.com"))
	before := f.Snapshot()[0]

	mu.Lock()
	now = now.Add(56 * time.Minute)
	mu.Unlock()
	if status, body := g.fwd(toks[0].Token, "/zones/"+f.ZoneID("example.com")+"/dns_records"); status != 200 {
		t.Fatalf("after authorized use: %d %s", status, body)
	}
	waitFor(t, "expiry extension", func() bool {
		s := f.Snapshot()
		return len(s) == 1 && s[0].ExpiresOn.Sub(before.ExpiresOn) >= 55*time.Minute
	})
	after := f.Snapshot()[0]
	if after.ID != before.ID || after.Value != before.Value {
		t.Fatal("refresh should extend the existing token")
	}
	if status, body := g.fwd(toks[0].Token, "/zones/"+f.ZoneID("example.com")+"/dns_records"); status != 200 {
		t.Fatalf("after refresh: %d %s", status, body)
	}
}

func TestMintFailureIsGrantError(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	ctx := context.Background()

	// Approval-free pair for a zone Cloudflare does not know.
	_, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{dnsPair("missing.example.net")}})
	if !errors.Is(err, cloudflare.ErrCloudflareMint) || !strings.Contains(err.Error(), `cloudflare:dns-edit missing.example.net: zone "missing.example.net" is not in the Cloudflare account`) {
		t.Fatalf("err = %v", err)
	}

	// Approved pair whose create call fails.
	res, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{dnsPair("example.com")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.approveWithTerms(ctx, res.RequestID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	f.SetCreateFailure("Maximum number of API tokens reached")
	_, err = g.svc.AccessStatus(ctx, credservice.AccessStatusInput{Client: agentClient, SessionKey: res.SessionKey, RequestID: res.RequestID})
	if !errors.Is(err, cloudflare.ErrCloudflareMint) || !strings.Contains(err.Error(), "Cloudflare API refused to create the token (HTTP 400, code 1001)") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "Maximum number") {
		t.Fatalf("Cloudflare's own text reached the agent: %v", err)
	}
	caps, err := g.svc.Capabilities(ctx, agentClient, res.SessionKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(caps.LiveGrants) != 0 {
		t.Fatalf("failed grant still live: %+v", caps.LiveGrants)
	}
	if n := len(f.Snapshot()); n != 0 {
		t.Fatalf("%d tokens exist after failures", n)
	}
}

func TestApprovalFreeGrantMintsImmediately(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	res, err := g.svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{dnsPair("auto.example.com")}})
	if err != nil {
		t.Fatal(err)
	}
	if !res.GrantedImmediately || len(res.Tokens) != 1 {
		t.Fatalf("res = %+v", res)
	}
	if status, body := g.fwd(res.Tokens[0].Token, "/zones/"+f.ZoneID("auto.example.com")+"/dns_records"); status != 200 {
		t.Fatalf("%d %s", status, body)
	}
}

func TestOrphansDeletedAtGatewayStart(t *testing.T) {
	f := newFakeCloudflare(t)
	f.Seed(orphanName("test", 1), "active")
	f.Seed(orphanName("test", 2), "expired")
	f.Seed(orphanName("staging", 3), "active") // another gateway's token
	f.Seed("minting-token", "active")
	newGateway(t, f, "1h")
	waitFor(t, "startup sweep", func() bool { return len(f.Snapshot()) == 2 })
	if got := strings.Join(f.Names(), ","); got != orphanName("staging", 3)+",minting-token" {
		t.Fatalf("wrong tokens survived: %v", got)
	}
}

func TestCapabilitiesListScopes(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	caps, err := g.svc.Capabilities(context.Background(), agentClient, "")
	if err != nil {
		t.Fatal(err)
	}
	if caps.Cloudflare == nil || len(caps.Cloudflare.Scopes) != 2 || caps.Cloudflare.Scopes[0].Description != "Edit DNS records in one zone" {
		t.Fatalf("cloudflare caps = %+v", caps.Cloudflare)
	}
	found := false
	for _, p := range caps.Permissions {
		found = found || p.Permission == "cloudflare:dns-edit"
	}
	if !found {
		t.Fatal("cloudflare:dns-edit missing from permissions")
	}
}

func TestNoSecretsInLog(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	key, sid, toks := g.approve(dnsPair("example.com"))
	value := f.Snapshot()[0].Value
	g.fwd(toks[0].Token, "/zones/"+f.ZoneID("example.com")+"/dns_records")
	if err := g.svc.RevokeGrant(context.Background(), sid, g.grantID(key), "alice", nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "delete logged", func() bool { return strings.Contains(g.log.String(), "cloudflare_token_deleted") })
	logs := g.log.String()
	for name, secret := range map[string]string{"minted token": value, "minting token": testAdminToken, "gwt token": toks[0].Token, "session key": key} {
		if strings.Contains(logs, secret) {
			t.Errorf("log contains the %s", name)
		}
	}
	for _, want := range []string{"cloudflare_token_minted", "cloudflare_token_deleted", "cloudflare_id"} {
		if !strings.Contains(logs, want) {
			t.Errorf("log missing %q", want)
		}
	}
}

func TestTokenIDLogged(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	g.approve(dnsPair("example.com"))
	tok := f.Snapshot()[0]
	logs := g.log.String()
	for _, want := range []string{`"cloudflare_id":"` + tok.ID + `"`, `"scope":"dns-edit"`, `"target":"example.com"`, `"grant":"gr_`} {
		if !strings.Contains(logs, want) {
			t.Errorf("log missing %s:\n%s", want, logs)
		}
	}
}

func TestConcurrentIssueAndRevoke(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	ctx := context.Background()
	const n = 12
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{dnsPair("auto.example.com")}})
			if err != nil {
				return // a concurrent RevokeAll may end the session first
			}
			if len(res.Tokens) == 1 {
				g.fwd(res.Tokens[0].Token, "/zones/"+f.ZoneID("auto.example.com")+"/dns_records")
			}
			switch i % 3 {
			case 0:
				_ = g.svc.ReleaseAccess(ctx, agentClient, res.SessionKey)
			case 1:
				_ = g.svc.RevokeSession(ctx, res.SessionID, "alice", nil)
			default:
				_, _ = g.svc.RevokeAll(ctx, "alice", nil)
			}
		}()
	}
	wg.Wait()
	if _, err := g.svc.RevokeAll(ctx, "alice", nil); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "every token deleted", func() bool { return len(f.Snapshot()) == 0 })
}

func TestZoneScopeOnAccountRefusedAtRequest(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	ctx := context.Background()
	// The ACL allows cloudflare:* on the account, but dns-edit is zone-level.
	_, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{dnsPair("account")}})
	if !errors.Is(err, cloudflare.ErrScope) || !strings.Contains(err.Error(), "needs a zone target") {
		t.Fatalf("err = %v", err)
	}
	_, err = g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{{Permission: "cloudflare:workers", Target: "example.com"}}})
	if !errors.Is(err, cloudflare.ErrScope) {
		t.Fatalf("account scope on a zone: %v", err)
	}
	if n := len(f.Snapshot()); n != 0 {
		t.Fatalf("%d tokens minted", n)
	}
}

func TestFailedMintKeepsOtherPairs(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	ctx := context.Background()
	res, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{
		dnsPair("example.com"), {Permission: "sign:commit"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.approveWithTerms(ctx, res.RequestID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	f.SetCreateFailure("Maximum number of API tokens reached")
	st, err := g.svc.AccessStatus(ctx, credservice.AccessStatusInput{Client: agentClient, SessionKey: res.SessionKey, RequestID: res.RequestID})
	if err != nil {
		t.Fatalf("access_status failed although sign:commit was granted: %v", err)
	}
	if len(st.Tokens) != 0 || len(st.Failures) != 1 || st.Failures[0].Pair.String() != "cloudflare:dns-edit example.com" {
		t.Fatalf("status = %+v", st)
	}
	if strings.Contains(st.Failures[0].Reason, "Maximum number") {
		t.Fatalf("Cloudflare's text reached the agent: %s", st.Failures[0].Reason)
	}
	caps, err := g.svc.Capabilities(ctx, agentClient, res.SessionKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(caps.LiveGrants) != 1 || len(caps.LiveGrants[0].Pairs) != 1 || caps.LiveGrants[0].Pairs[0].Permission != "sign:commit" {
		t.Fatalf("live grants = %+v", caps.LiveGrants)
	}

	// The dropped pair can be requested again and works once Cloudflare does.
	f.SetCreateFailure("")
	res2, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, SessionKey: res.SessionKey, Pairs: []credservice.PairInput{dnsPair("example.com")}})
	if err != nil || res2.AlreadyGranted {
		t.Fatalf("re-request: %+v, %v", res2, err)
	}
}

func TestTransientMintFailureRetried(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	f.SetCreateFailures(2) // two 503s, then success
	_, _, toks := g.approve(dnsPair("example.com"))
	if len(toks) != 1 || len(f.Snapshot()) != 1 {
		t.Fatalf("tokens = %+v", toks)
	}
	if !strings.Contains(g.log.String(), "cloudflare_api_retry") {
		t.Error("retries are not logged")
	}
}

func TestAdminErrorsNotExposed(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	const marker = "CONFIDENTIAL-7731"
	f.SetCreateFailure("quota exceeded for bearer " + testAdminToken + " " + marker)
	_, err := g.svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{dnsPair("auto.example.com")}})
	if err == nil {
		t.Fatal("mint succeeded")
	}
	if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), testAdminToken) {
		t.Fatalf("agent error carries Cloudflare's text: %v", err)
	}
	if !strings.Contains(err.Error(), "cloudflare:dns-edit auto.example.com") {
		t.Fatalf("error does not name the pair: %v", err)
	}
	logs := g.log.String()
	if strings.Contains(logs, testAdminToken) || strings.Contains(logs, marker) || strings.Contains(logs, "quota exceeded") {
		t.Fatal("log contains Cloudflare's own text")
	}
	if !strings.Contains(logs, "HTTP 400, code 1001") {
		t.Fatalf("log lacks the status and code:\n%s", logs)
	}
}

func TestDeletedTokenRemintedThroughForward(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	_, _, toks := g.approve(dnsPair("example.com"))
	path := "/zones/" + f.ZoneID("example.com") + "/dns_records"
	first := f.Snapshot()[0]
	f.Remove(first.ID) // deleted behind the gateway's back
	if status, _ := g.fwd(toks[0].Token, path); status != http.StatusUnauthorized {
		t.Fatalf("status %d, want 401 from Cloudflare", status)
	}
	waitFor(t, "a new token", func() bool {
		status, _ := g.fwd(toks[0].Token, path)
		return status == 200
	})
	if s := f.Snapshot(); len(s) != 1 || s[0].ID == first.ID {
		t.Fatalf("tokens = %+v", s)
	}
}

func TestForbiddenRequestsDoNotChurnTokens(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	_, _, toks := g.approve(dnsPair("example.com"))
	id := f.Snapshot()[0].ID
	for range 5 {
		if status, _ := g.fwd(toks[0].Token, "/zones/"+f.ZoneID("example.org")+"/dns_records"); status != http.StatusForbidden {
			t.Fatalf("status %d", status)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if s := f.Snapshot(); len(s) != 1 || s[0].ID != id {
		t.Fatalf("a forbidden request replaced the token: %+v", s)
	}
}

func TestNeverGrantMintsBoundedCloudflareToken(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	ctx := context.Background()
	res, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{dnsPair("example.com")}, Lifetime: "never"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.approveWithTerms(ctx, res.RequestID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := g.svc.AccessStatus(ctx, credservice.AccessStatusInput{Client: agentClient, SessionKey: res.SessionKey, RequestID: res.RequestID}); err != nil {
		t.Fatal(err)
	}
	if d := time.Until(f.Snapshot()[0].ExpiresOn); d > 12*time.Hour || d < 10*time.Hour {
		t.Fatalf("expires_on is %v away, want a bounded expiry of about 12h", d)
	}
}

// When the first approval-free grant loses all its pairs, the reported grant
// is the surviving one, not the revoked one.
func TestImmediateGrantReportsSurvivingGrant(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	res, err := g.svc.RequestAccess(context.Background(), credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{
		dnsPair("missing.example.net"), {Permission: "token:use", Target: "plain-api@https://api.example.net", Lifetime: "30m"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Failures) != 1 || len(res.Tokens) != 1 || res.Tokens[0].Secret != "plain-api" {
		t.Fatalf("res = %+v", res)
	}
	caps, err := g.svc.Capabilities(context.Background(), agentClient, res.SessionKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(caps.LiveGrants) != 1 || caps.LiveGrants[0].ID != res.GrantID {
		t.Fatalf("reported grant %s, live grants %+v", res.GrantID, caps.LiveGrants)
	}
	if res.Lifetime != "30m" || !res.ExpiresAt.Equal(caps.LiveGrants[0].ExpiresAt) {
		t.Fatalf("lifetime %q expires %v, want the surviving grant's", res.Lifetime, res.ExpiresAt)
	}
	if len(res.Pairs) != 1 || res.Pairs[0].Permission != "token:use" {
		t.Fatalf("pairs = %v", res.Pairs)
	}
}

// Later polls keep reporting a failed pair and never list it as granted.
func TestFailuresPersistAcrossPolls(t *testing.T) {
	f := newFakeCloudflare(t)
	g := newGateway(t, f, "1h")
	ctx := context.Background()
	res, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: agentClient, Pairs: []credservice.PairInput{
		dnsPair("example.com"), {Permission: "sign:commit"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.approveWithTerms(ctx, res.RequestID, "alice", nil); err != nil {
		t.Fatal(err)
	}
	f.SetCreateFailure("Maximum number of API tokens reached")
	for poll := range 2 {
		st, err := g.svc.AccessStatus(ctx, credservice.AccessStatusInput{Client: agentClient, SessionKey: res.SessionKey, RequestID: res.RequestID})
		if err != nil {
			t.Fatalf("poll %d: %v", poll, err)
		}
		if len(st.Failures) != 1 || st.Failures[0].Pair.String() != "cloudflare:dns-edit example.com" {
			t.Fatalf("poll %d failures = %+v", poll, st.Failures)
		}
		if len(st.Pairs) != 1 || st.Pairs[0].Permission != "sign:commit" {
			t.Fatalf("poll %d pairs = %v", poll, st.Pairs)
		}
	}
}
