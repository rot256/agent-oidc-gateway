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
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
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

	end := now.Add(4*time.Minute + 300*time.Millisecond)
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
	for range 10 {
		got, err := m.Token(t.Context(), grantCtx, "gr_ext", "dns-edit", "example.com", end)
		if err != nil || got != val {
			t.Fatalf("cached token: %v", err)
		}
	}
	// Before the half-lifetime threshold (5m left for the 10m default), the
	// token is reused with no background renewal.
	offset.Store(int64(4 * time.Minute))
	for range 10 {
		if got, err := m.Token(t.Context(), grantCtx, "gr_ext", "dns-edit", "example.com", end); err != nil || got != val {
			t.Fatalf("pre-threshold token: %v", err)
		}
	}
	time.Sleep(50 * time.Millisecond)
	if _, n := f.Counts(); n != 0 {
		t.Fatalf("unexpected background updates before extension threshold: %d", n)
	}
	// Once less than half the lifetime remains (5m for 10m default), an
	// on-demand request extends the still-live token to now + token_lifetime.
	offset.Store(int64(6 * time.Minute))
	got, err := m.Token(t.Context(), grantCtx, "gr_ext", "dns-edit", "example.com", end)
	if err != nil || got != val {
		t.Fatalf("threshold extension: got=%q want=%q err=%v", got, val, err)
	}
	wantExt := start.Add(16 * time.Minute)
	if s := f.Snapshot(); len(s) != 1 || !s[0].ExpiresOn.Equal(wantExt) {
		t.Fatalf("snapshot after extension = %+v, want expires_on=%v", s, wantExt)
	}
	if _, n := f.Counts(); n != 1 {
		t.Fatalf("updates=%d, want 1", n)
	}

	// Once a token is past its actual expiry, an on-demand request mints a fresh
	// token instead of trying to extend the expired one.
	offset.Store(int64(17 * time.Minute))
	fresh, err := m.Token(t.Context(), grantCtx, "gr_ext", "dns-edit", "example.com", end)
	if err != nil || fresh == val {
		t.Fatalf("post-expiry mint: got=%q old=%q err=%v", fresh, val, err)
	}
	if _, n := f.Counts(); n != 1 {
		t.Fatalf("updates=%d after post-expiry mint, want 1 (no extend on expired token)", n)
	}
	wantFresh := start.Add(27 * time.Minute)
	waitFor(t, "replaced expired token deletion", func() bool {
		s := f.Snapshot()
		return len(s) == 1 && s[0].Value == fresh && s[0].ExpiresOn.Equal(wantFresh)
	})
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

func TestMintAuditOmitsUnconfirmedScopeAndZone(t *testing.T) {
	for _, tc := range []struct {
		name, scope, zone string
		malformedZoneID   bool
		wantErr           error
	}{
		{name: "unknown scope", scope: "unconfirmed-scope", zone: "example.com", wantErr: cloudflare.ErrScope},
		{name: "unknown zone", scope: "dns-edit", zone: "unconfirmed-zone.example.com", wantErr: cloudflare.ErrMint},
		{name: "malformed zone ID", scope: "dns-edit", zone: "unconfirmed-malformed.example.com", malformedZoneID: true, wantErr: cloudflare.ErrMint},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out syncBuffer
			f := newFakeCloudflare(t)
			if tc.malformedZoneID {
				f.SetZone(tc.zone, "malformed-id")
			}
			m := newTestManager(t, f, auditlog.New(&out, 10))
			_, err := m.Token(t.Context(), t.Context(), liveGrantID(1), tc.scope, tc.zone, time.Now().Add(time.Hour))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("mint error = %v, want %v", err, tc.wantErr)
			}
			got := out.String()
			if strings.Contains(got, "unconfirmed-") || !strings.Contains(got, `"msg":"cloudflare_token_mint_failed"`) {
				t.Fatalf("mint refusal audit = %s", got)
			}
		})
	}
}

func TestTokenLifetimeDefaultCap(t *testing.T) {
	f := newFakeCloudflare(t)
	now := time.Date(2026, 12, 4, 10, 15, 30, 750_000_000, time.UTC)
	m := newTestManager(t, f, nil, cloudflare.WithClock(func() time.Time { return now }))
	grantCtx, cancel := context.WithCancel(t.Context())
	defer cancel()

	// Grant lasting 2h is capped at the 10m default, rounded down to whole seconds.
	if _, err := m.Token(t.Context(), grantCtx, "gr_long", "dns-edit", "example.com", now.Add(2*time.Hour)); err != nil {
		t.Fatal(err)
	}
	toks := f.Snapshot()
	if len(toks) != 1 {
		t.Fatalf("want 1 token, got %d", len(toks))
	}
	wantCap := now.Add(cloudflare.DefaultTokenLifetime).Truncate(time.Second)
	if !toks[0].ExpiresOn.Equal(wantCap) {
		t.Fatalf("long grant expires_on = %v, want %v (default 10m cap)", toks[0].ExpiresOn, wantCap)
	}

	// Open-ended (zero end) grant is also capped at the 10m default.
	if _, err := m.Token(t.Context(), grantCtx, "gr_zero", "dns-edit", "example.org", time.Time{}); err != nil {
		t.Fatal(err)
	}
	toks = f.Snapshot()
	if len(toks) != 2 || !toks[1].ExpiresOn.Equal(wantCap) {
		t.Fatalf("zero-end grant expires_on = %+v, want %v", toks, wantCap)
	}

	// Grant ending sooner than 10m keeps the grant's own deadline (rounded down).
	shortEnd := now.Add(3*time.Minute + 600*time.Millisecond)
	if _, err := m.Token(t.Context(), grantCtx, "gr_short", "workers", "account", shortEnd); err != nil {
		t.Fatal(err)
	}
	toks = f.Snapshot()
	wantShort := shortEnd.Truncate(time.Second)
	if len(toks) != 3 || !toks[2].ExpiresOn.Equal(wantShort) {
		t.Fatalf("short grant expires_on = %+v, want %v", toks, wantShort)
	}
}

func TestTokenLifetimeConfiguredValue(t *testing.T) {
	now := time.Date(2026, 12, 4, 10, 0, 0, 400_000_000, time.UTC)
	for _, lifetime := range []time.Duration{
		cloudflare.MinTokenLifetime,
		30 * time.Minute,
		cloudflare.MaxTokenLifetime,
	} {
		t.Run(lifetime.String(), func(t *testing.T) {
			f := newFakeCloudflare(t)
			cfg := testConfig()
			d := cfgval.Duration(lifetime)
			cfg.TokenLifetime = &d
			if err := cfg.Validate(); err != nil {
				t.Fatalf("Validate(%s): %v", lifetime, err)
			}
			m, err := cloudflare.New(cfg, nil,
				cloudflare.WithBaseURL(f.BaseURL()),
				cloudflare.WithUpstreamCA(f.CAPEM),
				cloudflare.WithClock(func() time.Time { return now }),
			)
			if err != nil {
				t.Fatal(err)
			}
			defer m.Close()

			if _, err := m.Token(t.Context(), t.Context(), "gr_cfg", "dns-edit", "example.com", now.Add(24*time.Hour)); err != nil {
				t.Fatal(err)
			}
			toks := f.Snapshot()
			want := now.Add(lifetime).Truncate(time.Second)
			if len(toks) != 1 || !toks[0].ExpiresOn.Equal(want) {
				t.Fatalf("expires_on = %+v, want %v", toks, want)
			}
		})
	}

	// Out-of-range configured lifetimes are rejected with ErrInvalidTokenLifetime.
	for _, bad := range []time.Duration{0, -time.Minute, time.Minute, 12*time.Hour + time.Second} {
		cfg := testConfig()
		d := cfgval.Duration(bad)
		cfg.TokenLifetime = &d
		if err := cfg.Validate(); !errors.Is(err, cloudflare.ErrInvalidTokenLifetime) {
			t.Fatalf("Validate(%s) = %v, want ErrInvalidTokenLifetime", bad, err)
		}
		if _, err := cloudflare.New(cfg, nil); !errors.Is(err, cloudflare.ErrInvalidTokenLifetime) {
			t.Fatalf("New(%s) = %v, want ErrInvalidTokenLifetime", bad, err)
		}
	}
}

func TestTokenExtensionActiveUseWithoutGaps(t *testing.T) {
	f := newFakeCloudflare(t)
	start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	var offset atomic.Int64
	clock := func() time.Time { return start.Add(time.Duration(offset.Load())) }
	f.SetClock(clock)

	m := newTestManager(t, f, nil, cloudflare.WithClock(clock))
	grantCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	grantEnd := start.Add(2 * time.Hour)
	zoneID := f.ZoneID("example.com")

	var firstVal string
	for step := 0; step <= 18; step++ {
		offset.Store(int64(time.Duration(step) * 2 * time.Minute))
		now := clock()
		val, err := m.Token(t.Context(), grantCtx, "gr_active", "dns-edit", "example.com", grantEnd)
		if err != nil {
			t.Fatalf("step %d (%v): Token failed: %v", step, now.Sub(start), err)
		}
		if firstVal == "" {
			firstVal = val
		} else if val != firstVal {
			t.Fatalf("step %d (%v): minted a new token during active use instead of extending", step, now.Sub(start))
		}

		// Verify the token is accepted by the protected endpoint against the
		// same fake clock with no expiry gap, and stays capped at now + 10m.
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.BaseURL()+"/zones/"+zoneID+"/dns_records", nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+val)
		resp, err := f.Server.Client().Do(req)
		if err != nil {
			t.Fatalf("step %d: protected request failed: %v", step, err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("step %d (%v): protected request status = %d, want 200 (gap in token validity)", step, now.Sub(start), resp.StatusCode)
		}

		toks := f.Snapshot()
		if len(toks) != 1 {
			t.Fatalf("step %d: want 1 live token, got %d", step, len(toks))
		}
		if toks[0].ExpiresOn.After(now.Add(cloudflare.DefaultTokenLifetime)) {
			t.Fatalf("step %d (%v): expires_on %v exceeds cap %v", step, now.Sub(start), toks[0].ExpiresOn, now.Add(cloudflare.DefaultTokenLifetime))
		}
		if !toks[0].ExpiresOn.After(now) {
			t.Fatalf("step %d (%v): expires_on %v is not after now %v", step, now.Sub(start), toks[0].ExpiresOn, now)
		}
	}
	if got := f.Creates(); got != 1 {
		t.Fatalf("creates = %d, want 1", got)
	}
	if _, updates := f.Counts(); updates < 5 {
		t.Fatalf("updates = %d across 36m of active use with 10m lifetime, want >= 5", updates)
	}
}

func TestTokenExtensionRateBoundedUnderSteadyUse(t *testing.T) {
	t.Run("long grant", func(t *testing.T) {
		f := newFakeCloudflare(t)
		start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
		var offset atomic.Int64
		clock := func() time.Time { return start.Add(time.Duration(offset.Load())) }
		m := newTestManager(t, f, nil, cloudflare.WithClock(clock))
		grantCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		grantEnd := start.Add(2 * time.Hour)

		// 180 steady requests spaced 10s apart over 30m under the 10m default.
		var firstVal string
		for i := range 180 {
			offset.Store(int64(time.Duration(i) * 10 * time.Second))
			val, err := m.Token(t.Context(), grantCtx, "gr_steady", "dns-edit", "example.com", grantEnd)
			if err != nil {
				t.Fatalf("req %d: %v", i, err)
			}
			if firstVal == "" {
				firstVal = val
			} else if val != firstVal {
				t.Fatalf("req %d: unexpected remint during steady use", i)
			}
		}
		if got := f.Creates(); got != 1 {
			t.Fatalf("creates = %d, want 1", got)
		}
		_, updates := f.Counts()
		// With half-life threshold (5m), 30m triggers extensions at 5m, 10m, 15m, 20m, 25m (5 updates).
		if updates < 3 || updates > 6 {
			t.Fatalf("updates = %d for 180 requests over 30m (10m lifetime), want between 3 and 6", updates)
		}
	})

	t.Run("short refreshing grant", func(t *testing.T) {
		f := newFakeCloudflare(t)
		start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
		var offset atomic.Int64
		clock := func() time.Time { return start.Add(time.Duration(offset.Load())) }
		m := newTestManager(t, f, nil, cloudflare.WithClock(clock))
		grantCtx, cancel := context.WithCancel(t.Context())
		defer cancel()

		// Grant idle timeout (3m) is shorter than half of token_lifetime (5m)
		// and restarts on every request. Extensions must still be bounded by
		// half the token's granted span (90s), not triggered on every request.
		for i := range 60 {
			offset.Store(int64(time.Duration(i) * 10 * time.Second))
			if _, err := m.Token(t.Context(), grantCtx, "gr_short_idle", "dns-edit", "example.com", clock().Add(3*time.Minute)); err != nil {
				t.Fatalf("req %d: %v", i, err)
			}
		}
		if got := f.Creates(); got != 1 {
			t.Fatalf("creates = %d, want 1", got)
		}
		_, updates := f.Counts()
		if updates < 4 || updates > 7 {
			t.Fatalf("updates = %d for 60 requests over 10m (3m refreshing grant), want between 4 and 7", updates)
		}
	})
}

func TestNewMintAfterExpiryDeletesOldToken(t *testing.T) {
	t.Run("expired while idle", func(t *testing.T) {
		f := newFakeCloudflare(t)
		start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
		var offset atomic.Int64
		clock := func() time.Time { return start.Add(time.Duration(offset.Load())) }
		m := newTestManager(t, f, nil, cloudflare.WithClock(clock))
		grantCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		grantEnd := start.Add(2 * time.Hour)

		v1, err := m.Token(t.Context(), grantCtx, "gr_exp", "dns-edit", "example.com", grantEnd)
		if err != nil {
			t.Fatal(err)
		}
		id1 := f.Snapshot()[0].ID

		// Advance past the 10m cap without any intermediate requests.
		offset.Store(int64(11 * time.Minute))
		v2, err := m.Token(t.Context(), grantCtx, "gr_exp", "dns-edit", "example.com", grantEnd)
		if err != nil {
			t.Fatal(err)
		}
		if v2 == v1 {
			t.Fatal("expected a fresh token after expiry, got the expired token")
		}
		if _, updates := f.Counts(); updates != 0 {
			t.Fatalf("updates = %d, want 0 (must not try to extend an expired token)", updates)
		}
		if got := f.Creates(); got != 2 {
			t.Fatalf("creates = %d, want 2", got)
		}
		wantExp := start.Add(21 * time.Minute)
		waitFor(t, "expired token deleted", func() bool {
			s := f.Snapshot()
			return len(s) == 1 && s[0].ID != id1 && s[0].Value == v2 && s[0].ExpiresOn.Equal(wantExp)
		})
		if deletes, _ := f.Counts(); deletes != 1 {
			t.Fatalf("deletes = %d, want 1", deletes)
		}
	})

	t.Run("extend failure keeps live token and retries until recovery or expiry", func(t *testing.T) {
		f := newFakeCloudflare(t)
		start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
		var offset atomic.Int64
		clock := func() time.Time { return start.Add(time.Duration(offset.Load())) }
		f.SetClock(clock)
		m := newTestManager(t, f, nil, cloudflare.WithClock(clock))
		grantCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		grantEnd := start.Add(2 * time.Hour)

		v1, err := m.Token(t.Context(), grantCtx, "gr_extfail", "dns-edit", "example.com", grantEnd)
		if err != nil {
			t.Fatal(err)
		}
		id1 := f.Snapshot()[0].ID

		// At minute 6 (4m remaining), update fails: keep serving the live token.
		offset.Store(int64(6 * time.Minute))
		f.SetUpdateFailure("cannot update token")
		got, err := m.Token(t.Context(), grantCtx, "gr_extfail", "dns-edit", "example.com", grantEnd)
		if err != nil || got != v1 {
			t.Fatalf("failed extend while live: got=%q want=%q err=%v", got, v1, err)
		}
		if f.Creates() != 1 || len(f.Snapshot()) != 1 {
			t.Fatalf("failed extend replaced live token: creates=%d snapshot=%+v", f.Creates(), f.Snapshot())
		}

		// Recovery at minute 7 retries the extension and succeeds in place.
		offset.Store(int64(7 * time.Minute))
		f.SetUpdateFailure("")
		got, err = m.Token(t.Context(), grantCtx, "gr_extfail", "dns-edit", "example.com", grantEnd)
		if err != nil || got != v1 {
			t.Fatalf("recovered extend: got=%q want=%q err=%v", got, v1, err)
		}
		wantExt := start.Add(17 * time.Minute)
		if s := f.Snapshot(); len(s) != 1 || s[0].ID != id1 || !s[0].ExpiresOn.Equal(wantExt) {
			t.Fatalf("snapshot after recovered extend = %+v, want id=%s expires_on=%v", s, id1, wantExt)
		}

		// Persistent update failures keep serving v1 until actual expiry, then mint a fresh token.
		f.SetUpdateFailure("update persistently failing")
		offset.Store(int64(13 * time.Minute))
		got, err = m.Token(t.Context(), grantCtx, "gr_extfail", "dns-edit", "example.com", grantEnd)
		if err != nil || got != v1 || f.Creates() != 1 {
			t.Fatalf("persistent update failure before expiry: got=%q creates=%d err=%v", got, f.Creates(), err)
		}

		// At actual expiry (minute 17), mint a fresh token and delete the expired one.
		offset.Store(int64(17 * time.Minute))
		v2, err := m.Token(t.Context(), grantCtx, "gr_extfail", "dns-edit", "example.com", grantEnd)
		if err != nil || v2 == v1 {
			t.Fatalf("mint at actual expiry: got=%q old=%q err=%v", v2, v1, err)
		}
		waitFor(t, "expired token deleted after persistent extend failures", func() bool {
			s := f.Snapshot()
			return len(s) == 1 && s[0].ID != id1 && s[0].Value == v2 && s[0].ExpiresOn.Equal(start.Add(27*time.Minute))
		})
	})

	t.Run("extend 404 replaces missing token", func(t *testing.T) {
		f := newFakeCloudflare(t)
		start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
		var offset atomic.Int64
		clock := func() time.Time { return start.Add(time.Duration(offset.Load())) }
		f.SetClock(clock)
		m := newTestManager(t, f, nil, cloudflare.WithClock(clock))
		grantCtx, cancel := context.WithCancel(t.Context())
		defer cancel()
		grantEnd := start.Add(2 * time.Hour)

		v1, err := m.Token(t.Context(), grantCtx, "gr_gone", "dns-edit", "example.com", grantEnd)
		if err != nil {
			t.Fatal(err)
		}
		id1 := f.Snapshot()[0].ID

		// Delete the token out of band; at minute 6 PUT returns 404 so a fresh token is minted.
		f.Remove(id1)
		offset.Store(int64(6 * time.Minute))
		v2, err := m.Token(t.Context(), grantCtx, "gr_gone", "dns-edit", "example.com", grantEnd)
		if err != nil || v2 == v1 {
			t.Fatalf("404 extend replacement: got=%q old=%q err=%v", v2, v1, err)
		}
		if s := f.Snapshot(); len(s) != 1 || s[0].Value != v2 || !s[0].ExpiresOn.Equal(start.Add(16*time.Minute)) {
			t.Fatalf("snapshot after 404 replacement = %+v", s)
		}
	})
}

func TestSetTokenLifetimeAppliesToNextMintAndExtension(t *testing.T) {
	f := newFakeCloudflare(t)
	start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
	var offset atomic.Int64
	clock := func() time.Time { return start.Add(time.Duration(offset.Load())) }
	m := newTestManager(t, f, nil, cloudflare.WithClock(clock))
	grantCtx, cancel := context.WithCancel(t.Context())
	defer cancel()
	grantEnd := start.Add(2 * time.Hour)

	vA, err := m.Token(t.Context(), grantCtx, "gr_a", "dns-edit", "example.com", grantEnd)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.SetTokenLifetime(time.Minute); !errors.Is(err, cloudflare.ErrInvalidTokenLifetime) {
		t.Fatalf("SetTokenLifetime(1m) = %v, want ErrInvalidTokenLifetime", err)
	}
	if err := m.SetTokenLifetime(4 * time.Minute); err != nil {
		t.Fatal(err)
	}

	// Next mint uses the new 4m cap.
	if _, err := m.Token(t.Context(), grantCtx, "gr_b", "dns-edit", "example.org", grantEnd); err != nil {
		t.Fatal(err)
	}
	toks := f.Snapshot()
	if len(toks) != 2 || !toks[1].ExpiresOn.Equal(start.Add(4*time.Minute)) {
		t.Fatalf("next mint after SetTokenLifetime(4m): %+v, want expires_on=%v", toks, start.Add(4*time.Minute))
	}

	// Existing token A extends using the new 4m cap once within 2m of expiry.
	offset.Store(int64(8 * time.Minute))
	gotA, err := m.Token(t.Context(), grantCtx, "gr_a", "dns-edit", "example.com", grantEnd)
	if err != nil || gotA != vA {
		t.Fatalf("extend grant A after lowering lifetime: got=%q err=%v", gotA, err)
	}
	if s := f.Snapshot(); !s[0].ExpiresOn.Equal(start.Add(12 * time.Minute)) {
		t.Fatalf("extended grant A expires_on = %v, want %v", s[0].ExpiresOn, start.Add(12*time.Minute))
	}

	// Raising lifetime to 20m applies on the next extension of grant A.
	if err := m.SetTokenLifetime(20 * time.Minute); err != nil {
		t.Fatal(err)
	}
	offset.Store(int64(10 * time.Minute))
	gotA, err = m.Token(t.Context(), grantCtx, "gr_a", "dns-edit", "example.com", grantEnd)
	if err != nil || gotA != vA {
		t.Fatalf("extend grant A after raising lifetime: got=%q err=%v", gotA, err)
	}
	if s := f.Snapshot(); !s[0].ExpiresOn.Equal(start.Add(30 * time.Minute)) {
		t.Fatalf("extended grant A expires_on = %v, want %v", s[0].ExpiresOn, start.Add(30*time.Minute))
	}
}

func TestReviewExpiryOnly(t *testing.T) {
	for _, tc := range []struct {
		name     string
		failPost bool
	}{{"update_failure", false}, {"update_and_create_failure", true}} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeCloudflare(t)
			start := time.Date(2026, 12, 4, 10, 0, 0, 0, time.UTC)
			var offset atomic.Int64
			clock := func() time.Time { return start.Add(time.Duration(offset.Load())) }
			f.SetClock(clock)
			m := newTestManager(t, f, nil, cloudflare.WithClock(clock))
			request := func() (string, error) {
				return m.Token(t.Context(), t.Context(), "gr_live", "dns-edit", "example.com", start.Add(2*time.Hour))
			}
			first, err := request()
			if err != nil {
				t.Fatal(err)
			}
			expiry := f.Snapshot()[0].ExpiresOn
			offset.Store(int64(6 * time.Minute))
			f.SetUpdateFailure("update unavailable")
			if tc.failPost {
				f.SetCreateFailure("create unavailable")
			}
			next, err := request()
			if next != first || err != nil || f.Creates() != 1 {
				t.Fatalf("remaining at request=%s, creates=%d, original reused=%t, err=%v", expiry.Sub(clock()), f.Creates(), first == next, err)
			}
		})
	}
}
