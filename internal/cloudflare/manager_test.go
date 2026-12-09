package cloudflare_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func testConfig() *cloudflare.Config {
	cfg := &cloudflare.Config{
		AccountID: testAccountID,
		APIToken:  secret.New(testAdminToken),
		EgressIPs: []string{"127.0.0.1", "2001:db8::/32"},
		Scopes: map[string]cloudflare.Scope{
			"dns-edit": {PermissionGroups: []string{"DNS Write", zoneReadID}, Description: "Edit DNS records"},
			"workers":  {PermissionGroups: []string{workersID}},
		},
	}
	if err := cfg.Validate(); err != nil {
		panic(err)
	}
	return cfg
}

func newTestManager(t *testing.T, f *fakeCloudflare, log *auditlog.Logger, opts ...cloudflare.Option) *cloudflare.Manager {
	t.Helper()
	opts = append([]cloudflare.Option{
		cloudflare.WithBaseURL(f.BaseURL()),
		cloudflare.WithUpstreamCA(f.CAPEM),
		cloudflare.WithRetry(5*time.Millisecond, 4),
	}, opts...)
	m, err := cloudflare.New(testConfig(), log, opts...)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	return m
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestMintZoneTokenPolicy(t *testing.T) {
	f := newFakeCloudflare(t)
	now := time.Date(2026, 12, 4, 10, 0, 0, 500, time.UTC)
	m := newTestManager(t, f, nil, cloudflare.WithClock(func() time.Time { return now }))
	grantCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	end := now.Add(4*time.Hour + 300*time.Millisecond)
	val, err := m.Token(context.Background(), grantCtx, "gr_abc", "dns-edit", "example.com", end)
	if err != nil {
		t.Fatal(err)
	}
	toks := f.Snapshot()
	if len(toks) != 1 {
		t.Fatalf("want 1 token, got %d", len(toks))
	}
	tok := toks[0]
	if tok.Value != val || tok.Name != "gateway-default-gr_abc" {
		t.Fatalf("token name/value mismatch: %+v", tok)
	}
	if len(tok.Policies) != 1 {
		t.Fatalf("want one policy, got %+v", tok.Policies)
	}
	p := tok.Policies[0]
	if p.Effect != "allow" || len(p.PermissionGroups) != 2 || p.PermissionGroups[0].ID != dnsWriteID || p.PermissionGroups[1].ID != zoneReadID {
		t.Fatalf("unexpected policy groups: %+v", p)
	}
	wantRes := map[string]string{"com.cloudflare.api.account.zone." + f.ZoneID("example.com"): "*"}
	if len(p.Resources) != 1 || p.Resources["com.cloudflare.api.account.zone."+f.ZoneID("example.com")] != "*" {
		t.Fatalf("resources = %v, want %v", p.Resources, wantRes)
	}
	if tok.Condition == nil || strings.Join(tok.Condition.RequestIP.In, ",") != "127.0.0.1/32,2001:db8::/32" {
		t.Fatalf("condition = %+v", tok.Condition)
	}
	if !tok.NotBefore.Equal(now.Truncate(time.Second)) {
		t.Fatalf("not_before = %v, want %v", tok.NotBefore, now.Truncate(time.Second))
	}
	// Rounded down: Cloudflare never accepts the token past the grant's end.
	if want := end.Truncate(time.Second); !tok.ExpiresOn.Equal(want) {
		t.Fatalf("expires_on = %v, want %v", tok.ExpiresOn, want)
	}

	// A second call reuses the token.
	again, err := m.Token(context.Background(), grantCtx, "gr_abc", "dns-edit", "example.com", end)
	if err != nil || again != val || len(f.Snapshot()) != 1 {
		t.Fatalf("token not reused: err=%v", err)
	}
}

func TestMintAccountTokenPolicy(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	grantCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if _, err := m.Token(context.Background(), grantCtx, "gr_acct", "workers", "account", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	p := f.Snapshot()[0].Policies[0]
	if len(p.PermissionGroups) != 1 || p.PermissionGroups[0].ID != workersID {
		t.Fatalf("groups = %+v", p.PermissionGroups)
	}
	if len(p.Resources) != 1 || p.Resources["com.cloudflare.api.account."+testAccountID] != "*" {
		t.Fatalf("resources = %v", p.Resources)
	}
}

func TestGrantEndDeletesToken(t *testing.T) {
	f := newFakeCloudflare(t)
	var logBuf syncBuffer
	m := newTestManager(t, f, auditlog.New(&logBuf, 200))
	grantCtx, cancel := context.WithCancel(context.Background())
	if _, err := m.Token(context.Background(), grantCtx, "gr_end", "dns-edit", "example.com", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.SetDeleteFailures(2)
	cancel()
	waitFor(t, "token deletion", func() bool { return len(f.Snapshot()) == 0 })
	waitFor(t, "delete log", func() bool { return strings.Contains(logBuf.String(), "cloudflare_token_deleted") })
	logs := logBuf.String()
	if strings.Count(logs, "cloudflare_token_delete_failed") != 2 {
		t.Fatalf("want two logged failed attempts, logs:\n%s", logs)
	}
	if _, err := m.Token(context.Background(), grantCtx, "gr_end", "dns-edit", "example.com", time.Now().Add(time.Hour)); err == nil {
		t.Fatal("ended grant must not get a token")
	}
}

func TestTokenReusedUntilExpiryNoBackgroundRenewal(t *testing.T) {
	f := newFakeCloudflare(t)
	start := time.Now().Truncate(time.Second)
	var offset atomic.Int64
	m := newTestManager(t, f, nil, cloudflare.WithClock(func() time.Time { return start.Add(time.Duration(offset.Load())) }))
	grantCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	end := start.Add(time.Hour)
	val, err := m.Token(t.Context(), grantCtx, "gr_ext", "dns-edit", "example.com", end)
	if err != nil {
		t.Fatal(err)
	}
	later := end.Add(time.Hour)
	for range 10 {
		got, err := m.Token(t.Context(), grantCtx, "gr_ext", "dns-edit", "example.com", later)
		if err != nil || got != val {
			t.Fatalf("cached token: %v", err)
		}
	}
	// Even near expiry (outside the 5s early-expiry skew), the token is reused
	// with no background renewal.
	offset.Store(int64(56 * time.Minute))
	for range 10 {
		if got, err := m.Token(t.Context(), grantCtx, "gr_ext", "dns-edit", "example.com", later); err != nil || got != val {
			t.Fatalf("near-expiry token: %v", err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if _, n := f.Counts(); n != 0 {
		t.Fatalf("unexpected background updates before expiry: %d", n)
	}
	// Within the 5s early-expiry window, an on-demand request extends the still-live token.
	offset.Store(int64(time.Hour - 3*time.Second))
	got, err := m.Token(t.Context(), grantCtx, "gr_ext", "dns-edit", "example.com", later)
	if err != nil || got != val {
		t.Fatalf("early-expiry extension: got=%q want=%q err=%v", got, val, err)
	}
	if s := f.Snapshot(); len(s) != 1 || !s[0].ExpiresOn.Equal(later) {
		t.Fatalf("snapshot after extension = %+v, want expires_on=%v", s, later)
	}
	if _, n := f.Counts(); n != 1 {
		t.Fatalf("updates=%d, want 1", n)
	}

	// Once a token is past its actual expiry, an on-demand request mints a fresh
	// token instead of trying to extend the expired one.
	evenLater := later.Add(time.Hour)
	offset.Store(int64(2 * time.Hour))
	fresh, err := m.Token(t.Context(), grantCtx, "gr_ext", "dns-edit", "example.com", evenLater)
	if err != nil || fresh == val {
		t.Fatalf("post-expiry mint: got=%q old=%q err=%v", fresh, val, err)
	}
	if _, n := f.Counts(); n != 1 {
		t.Fatalf("updates=%d after post-expiry mint, want 1 (no extend on expired token)", n)
	}
	waitFor(t, "replaced expired token deletion", func() bool {
		s := f.Snapshot()
		return len(s) == 1 && s[0].Value == fresh && s[0].ExpiresOn.Equal(evenLater)
	})
}

func TestExtendRecordsScrubExpiryBeforeUpdate(t *testing.T) {
	f := newFakeCloudflare(t)
	start := time.Now().Truncate(time.Second)
	var offset atomic.Int64
	var logBuf syncBuffer
	m := newTestManager(t, f, auditlog.New(&logBuf, 200),
		cloudflare.WithClock(func() time.Time { return start.Add(time.Duration(offset.Load())) }))
	grantCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	end := start.Add(time.Hour)
	val, err := m.Token(t.Context(), grantCtx, "gr_scrub", "dns-edit", "example.com", end)
	if err != nil {
		t.Fatal(err)
	}
	// Make updateToken fail while still leaking val in the error path, and make
	// delete fail so val stays in the scrub map only until its recorded expiry.
	f.SetUpdateFailure("upstream " + val)
	f.SetDeleteFailures(10)
	later := end.Add(time.Hour)
	offset.Store(int64(time.Hour - 2*time.Second))
	fresh, err := m.Token(t.Context(), grantCtx, "gr_scrub", "dns-edit", "example.com", later)
	if err != nil || fresh == val {
		t.Fatalf("fallback mint after update failure: fresh=%q err=%v", fresh, err)
	}
	waitFor(t, "abandoned delete of old token", func() bool {
		return strings.Contains(logBuf.String(), "cloudflare_token_delete_abandoned")
	})
	if strings.Contains(logBuf.String(), val) {
		t.Fatal("failed updateToken leaked token value into audit log")
	}
	// Advance past the old expiry (end) but before the prospective extended expiry (later):
	// val must remain scrubbed because the prospective expiry was recorded before updateToken.
	offset.Store(int64(time.Hour + time.Minute))
	f.SetCreateFailure("echo " + val)
	_, _ = m.Token(t.Context(), grantCtx, "gr_scrub2", "dns-edit", "example.com", later.Add(time.Hour))
	if strings.Contains(logBuf.String(), val) {
		t.Fatal("token value was pruned from scrub map before prospective extended expiry")
	}
}

func TestStartValidatesScopesOnce(t *testing.T) {
	f := newFakeCloudflare(t)
	cfg := testConfig()
	cfg.Scopes["bad-scope"] = cloudflare.Scope{PermissionGroups: []string{"No Such Group"}}
	var logBuf syncBuffer
	m, err := cloudflare.New(cfg, auditlog.New(&logBuf, 200),
		cloudflare.WithBaseURL(f.BaseURL()),
		cloudflare.WithUpstreamCA(f.CAPEM),
		cloudflare.WithSweepInterval(20*time.Millisecond),
	)
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	m.Start()
	waitFor(t, "startup scope validation error", func() bool {
		return strings.Contains(logBuf.String(), "cloudflare_scope_refused")
	})
	// Wait through several sweep ticks to confirm startup validation logs only once.
	time.Sleep(80 * time.Millisecond)
	logs := logBuf.String()
	if got := strings.Count(logs, "cloudflare_scope_refused"); got != 1 {
		t.Fatalf("cloudflare_scope_refused logged %d times, want 1:\n%s", got, logs)
	}
	if !strings.Contains(logs, `"level":"ERROR"`) {
		t.Fatalf("expected startup cloudflare_scope_refused at ERROR level:\n%s", logs)
	}
}

func TestMintFailures(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	ctx := context.Background()
	if _, err := m.Token(ctx, ctx, "gr_x", "dns-edit", "missing.example.net", time.Now().Add(time.Hour)); err == nil || err.Error() != `zone "missing.example.net" is not in the Cloudflare account` {
		t.Fatalf("missing zone error = %v", err)
	}
	f.SetCreateFailure("Maximum number of API tokens reached")
	_, err := m.Token(ctx, ctx, "gr_x", "dns-edit", "example.com", time.Now().Add(time.Hour))
	if err == nil || err.Error() != "Cloudflare API refused to create the token (HTTP 400, code 1001)" {
		t.Fatalf("create failure error = %v", err)
	}
	if !errors.Is(err, cloudflare.ErrMint) {
		t.Fatalf("error kind = %v", err)
	}
}

func TestOrphanCleanupAtStartup(t *testing.T) {
	f := newFakeCloudflare(t)
	f.Seed(orphanName("default", 1), "active")
	f.Seed(orphanName("default", 2), "expired")
	f.Seed("gateway-minter", "active") // the operator's own token: never touched
	f.Seed("ci-deploy", "active")
	var logBuf syncBuffer
	m := newTestManager(t, f, auditlog.New(&logBuf, 200), cloudflare.WithSweepInterval(20*time.Millisecond))
	grantCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start()
	waitFor(t, "orphan cleanup", func() bool { return len(f.Snapshot()) == 2 })
	if got := strings.Join(f.Names(), ","); got != "ci-deploy,gateway-minter" {
		t.Fatalf("remaining tokens = %s", got)
	}
	if !strings.Contains(logBuf.String(), "cloudflare_orphan_deleted") {
		t.Fatal("orphan deletion not logged")
	}

	// Periodic sweeps keep live tokens.
	live := liveGrantID(7)
	if _, err := m.Token(context.Background(), grantCtx, live, "dns-edit", "example.com", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.Seed(orphanName("default", 3), "active")
	waitFor(t, "periodic sweep", func() bool { return len(f.Snapshot()) == 3 })
	time.Sleep(60 * time.Millisecond)
	if got := strings.Join(f.Names(), ","); got != "ci-deploy,gateway-default-"+live+",gateway-minter" {
		t.Fatalf("remaining tokens = %s", got)
	}
}

func TestCloseDeletesLiveTokens(t *testing.T) {
	f := newFakeCloudflare(t)
	m, err := cloudflare.New(testConfig(), nil,
		cloudflare.WithBaseURL(f.BaseURL()), cloudflare.WithUpstreamCA(f.CAPEM))
	if err != nil {
		t.Fatal(err)
	}
	grantCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	for _, zone := range []string{"example.com", "example.org"} {
		if _, err := m.Token(context.Background(), grantCtx, "gr_c", "dns-edit", zone, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	m.Close()
	if n := len(f.Snapshot()); n != 0 {
		t.Fatalf("%d tokens left after Close", n)
	}
}

func TestRefusedScopes(t *testing.T) {
	f := newFakeCloudflare(t)
	cfg := testConfig()
	cfg.Scopes["unknown"] = cloudflare.Scope{PermissionGroups: []string{"No Such Group"}}
	// IDs pass config validation; the API names reveal what they are.
	cfg.Scopes["tokens"] = cloudflare.Scope{PermissionGroups: []string{acctTokensWriteID}}
	cfg.Scopes["members"] = cloudflare.Scope{PermissionGroups: []string{acctSettingsWriteID}}
	cfg.Scopes["scim"] = cloudflare.Scope{PermissionGroups: []string{scimProvisioningID}}
	cfg.Scopes["user"] = cloudflare.Scope{PermissionGroups: []string{userDetailsReadID}}
	cfg.Scopes["mixed"] = cloudflare.Scope{PermissionGroups: []string{dnsWriteID, workersID}}
	var logBuf syncBuffer
	m, err := cloudflare.New(cfg, auditlog.New(&logBuf, 200), cloudflare.WithBaseURL(f.BaseURL()), cloudflare.WithUpstreamCA(f.CAPEM))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	ctx := context.Background()
	for scope, want := range map[string]string{
		"unknown": `unknown permission group "No Such Group"`,
		"tokens":  `"Account API Tokens Write" is forbidden`,
		"members": `"Account Settings Write" is forbidden`,
		"scim":    `"SCIM Provisioning" is forbidden`,
		"user":    `applies to com.cloudflare.api.user`,
		"mixed":   "mixes zone-level and account-level",
	} {
		for _, target := range []string{"example.com", "account"} {
			err := m.CheckTarget(ctx, scope, target)
			if err == nil || !strings.Contains(err.Error(), want) || !errors.Is(err, cloudflare.ErrScope) {
				t.Errorf("CheckTarget(%s, %s) = %v, want %q", scope, target, err, want)
			}
			if _, err := m.Token(ctx, ctx, "gr_g", scope, target, time.Now().Add(time.Hour)); err == nil {
				t.Errorf("Token(%s, %s) minted", scope, target)
			}
		}
	}
	if n := len(f.Snapshot()); n != 0 {
		t.Fatalf("%d tokens minted for refused scopes", n)
	}
	if !strings.Contains(logBuf.String(), "cloudflare_scope_refused") {
		t.Error("refused scopes are not logged")
	}
	// The good scopes keep working.
	if _, err := m.Token(ctx, ctx, "gr_g", "dns-edit", "example.com", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
}

// The fake enforces token management from the caller's own policy: a minted
// DNS token cannot create tokens, a token that held the management group could.
// This is what TestRefusedScopes keeps from ever being minted.
func TestFakeEnforcesTokenManagementByPolicy(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	ctx := context.Background()
	dnsValue, err := m.Token(ctx, ctx, "gr_p", "dns-edit", "example.com", time.Now().Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	body := `{"name":"escape","policies":[{"effect":"allow","permission_groups":[{"id":"` + dnsWriteID + `"}],"resources":{"` + "com.cloudflare.api.account." + testAccountID + `":"*"}}]}`
	create := func(bearer string) int {
		req, _ := http.NewRequest(http.MethodPost, f.BaseURL()+"/accounts/"+testAccountID+"/tokens", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+bearer)
		resp, err := f.Server.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp.StatusCode
	}
	if got := create(dnsValue); got != http.StatusForbidden {
		t.Fatalf("DNS token creating a token: status %d, want 403", got)
	}
	f.AddToken(fakeToken{
		ID: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", Name: "escaped", Value: "cfat_escaped", Status: "active",
		Policies: []fakePolicy{{Effect: "allow", PermissionGroups: []fakeGroupRef{{ID: acctTokensWriteID}}, Resources: map[string]string{accountResource: "*"}}},
	})
	if got := create("cfat_escaped"); got != http.StatusOK {
		t.Fatalf("token-management token creating a token: status %d, want 200", got)
	}
}

// liveGrantID is a well-formed grant ID (gr_ + 64 hex digits).
func liveGrantID(n int) string { return fmt.Sprintf("gr_%064x", n) }

// orphanName is the token name an earlier run of instance left behind.
func orphanName(instance string, n int) string {
	return "gateway-" + instance + "-" + liveGrantID(1000+n)
}

func TestReplacedTokenStopsWaiterGoroutine(t *testing.T) {
	f := newFakeCloudflare(t)
	var mu sync.Mutex
	now := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}
	advance := func(d time.Duration) {
		mu.Lock()
		now = now.Add(d)
		mu.Unlock()
	}

	m := newTestManager(t, f, nil, cloudflare.WithClock(clock))
	grantCtx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Warm up the first token and HTTP transport goroutines before sampling the baseline.
	if _, err := m.Token(context.Background(), grantCtx, "gr_abc", "dns-edit", "example.com", clock().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	baseGoroutines := runtime.NumGoroutine()

	const replacements = 40
	for i := 0; i < replacements; i++ {
		advance(2 * time.Hour)
		if _, err := m.Token(context.Background(), grantCtx, "gr_abc", "dns-edit", "example.com", clock().Add(time.Hour)); err != nil {
			t.Fatalf("replacement %d: %v", i, err)
		}
	}

	// Wait for all replaced tokens to finish async deletion.
	waitFor(t, "replaced tokens deleted", func() bool {
		return len(f.Snapshot()) == 1
	})

	// Wait briefly for exited waiter goroutines to be reaped; with the leak,
	// 40 waiters remain blocked on grantCtx.Done() until the lease ends.
	deadline := time.Now().Add(2 * time.Second)
	for {
		cur := runtime.NumGoroutine()
		if cur <= baseGoroutines+8 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutine count = %d (baseline %d after %d token replacements); replaced token waiters leaked", cur, baseGoroutines, replacements)
		}
		time.Sleep(10 * time.Millisecond)
	}
}
