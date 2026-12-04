package cloudflare_test

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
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
		APIToken:  testAdminToken,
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
		cloudflare.WithBaseURL(f.baseURL()),
		cloudflare.WithUpstreamCA(f.caPEM),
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
	toks := f.snapshot()
	if len(toks) != 1 {
		t.Fatalf("want 1 token, got %d", len(toks))
	}
	tok := toks[0]
	if tok.Value != val || tok.Name != "gateway-gr_abc" {
		t.Fatalf("token name/value mismatch: %+v", tok)
	}
	if len(tok.Policies) != 1 {
		t.Fatalf("want one policy, got %+v", tok.Policies)
	}
	p := tok.Policies[0]
	if p.Effect != "allow" || len(p.PermissionGroups) != 2 || p.PermissionGroups[0].ID != dnsWriteID || p.PermissionGroups[1].ID != zoneReadID {
		t.Fatalf("unexpected policy groups: %+v", p)
	}
	wantRes := map[string]string{"com.cloudflare.api.account.zone." + f.zoneID("example.com"): "*"}
	if len(p.Resources) != 1 || p.Resources["com.cloudflare.api.account.zone."+f.zoneID("example.com")] != "*" {
		t.Fatalf("resources = %v, want %v", p.Resources, wantRes)
	}
	if tok.Condition == nil || strings.Join(tok.Condition.RequestIP.In, ",") != "127.0.0.1/32,2001:db8::/32" {
		t.Fatalf("condition = %+v", tok.Condition)
	}
	if !tok.NotBefore.Equal(now.Truncate(time.Second)) {
		t.Fatalf("not_before = %v, want %v", tok.NotBefore, now.Truncate(time.Second))
	}
	if want := end.Truncate(time.Second).Add(time.Second); !tok.ExpiresOn.Equal(want) {
		t.Fatalf("expires_on = %v, want %v", tok.ExpiresOn, want)
	}

	// A second call reuses the token.
	again, err := m.Token(context.Background(), grantCtx, "gr_abc", "dns-edit", "example.com", end)
	if err != nil || again != val || len(f.snapshot()) != 1 {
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
	p := f.snapshot()[0].Policies[0]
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
	f.setDeleteFailures(2)
	cancel()
	waitFor(t, "token deletion", func() bool { return len(f.snapshot()) == 0 })
	waitFor(t, "delete log", func() bool { return strings.Contains(logBuf.String(), "cloudflare_token_deleted") })
	logs := logBuf.String()
	if strings.Count(logs, "cloudflare_token_delete_failed") != 2 {
		t.Fatalf("want two logged failed attempts, logs:\n%s", logs)
	}
	if _, err := m.Token(context.Background(), grantCtx, "gr_end", "dns-edit", "example.com", time.Now().Add(time.Hour)); err == nil {
		t.Fatal("ended grant must not get a token")
	}
}

func TestExtendUpdatesExpiry(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	grantCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	end := time.Now().Add(time.Hour)
	val, err := m.Token(context.Background(), grantCtx, "gr_ext", "dns-edit", "example.com", end)
	if err != nil {
		t.Fatal(err)
	}
	id := f.snapshot()[0].ID
	later := end.Add(2 * time.Hour)
	m.Extend("gr_ext", later)
	waitFor(t, "expiry update", func() bool {
		s := f.snapshot()
		return len(s) == 1 && !s[0].ExpiresOn.Before(later.Truncate(time.Second))
	})
	if s := f.snapshot(); s[0].ID != id || s[0].Value != val {
		t.Fatal("extension must keep the same token")
	}
	// Token() with a later end extends synchronously too.
	evenLater := later.Add(time.Hour)
	if v, err := m.Token(context.Background(), grantCtx, "gr_ext", "dns-edit", "example.com", evenLater); err != nil || v != val {
		t.Fatalf("Token extend: %v", err)
	}
	if _, updates := f.counts(); updates != 2 {
		t.Fatalf("updates = %d, want 2", updates)
	}
}

func TestMintFailures(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	ctx := context.Background()
	if _, err := m.Token(ctx, ctx, "gr_x", "dns-edit", "missing.example.net", time.Now().Add(time.Hour)); err == nil || !strings.Contains(err.Error(), `zone "missing.example.net" not found`) {
		t.Fatalf("missing zone error = %v", err)
	}
	f.setCreateFailure("Maximum number of API tokens reached")
	_, err := m.Token(ctx, ctx, "gr_x", "dns-edit", "example.com", time.Now().Add(time.Hour))
	if err == nil || !strings.Contains(err.Error(), "Maximum number of API tokens reached") {
		t.Fatalf("create failure error = %v", err)
	}
	if strings.Contains(err.Error(), testAdminToken) {
		t.Fatal("error leaks the minting token")
	}
}

func TestOrphanCleanupAtStartup(t *testing.T) {
	f := newFakeCloudflare(t)
	f.seed("gateway-gr_left-over", "active")
	f.seed("gateway-gr_old", "expired")
	f.seed("gateway-minter", "active") // the operator's own token: never touched
	f.seed("ci-deploy", "active")
	var logBuf syncBuffer
	m := newTestManager(t, f, auditlog.New(&logBuf, 200), cloudflare.WithSweepInterval(20*time.Millisecond))
	grantCtx, cancel := context.WithCancel(context.Background())
	defer cancel()
	m.Start()
	waitFor(t, "orphan cleanup", func() bool { return len(f.snapshot()) == 2 })
	if got := strings.Join(f.names(), ","); got != "ci-deploy,gateway-minter" {
		t.Fatalf("remaining tokens = %s", got)
	}
	if !strings.Contains(logBuf.String(), "cloudflare_orphan_deleted") {
		t.Fatal("orphan deletion not logged")
	}

	// Periodic sweeps keep live tokens.
	if _, err := m.Token(context.Background(), grantCtx, "gr_live", "dns-edit", "example.com", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	f.seed("gateway-gr_crashed", "active")
	waitFor(t, "periodic sweep", func() bool { return len(f.snapshot()) == 3 })
	time.Sleep(60 * time.Millisecond)
	if got := strings.Join(f.names(), ","); got != "ci-deploy,gateway-gr_live,gateway-minter" {
		t.Fatalf("remaining tokens = %s", got)
	}
}

func TestCloseDeletesLiveTokens(t *testing.T) {
	f := newFakeCloudflare(t)
	m, err := cloudflare.New(testConfig(), nil,
		cloudflare.WithBaseURL(f.baseURL()), cloudflare.WithUpstreamCA(f.caPEM))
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
	if n := len(f.snapshot()); n != 0 {
		t.Fatalf("%d tokens left after Close", n)
	}
}

func TestUnknownPermissionGroupName(t *testing.T) {
	f := newFakeCloudflare(t)
	cfg := testConfig()
	cfg.Scopes["bad"] = cloudflare.Scope{PermissionGroups: []string{"No Such Group"}}
	m, err := cloudflare.New(cfg, nil, cloudflare.WithBaseURL(f.baseURL()), cloudflare.WithUpstreamCA(f.caPEM))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	_, err = m.Token(context.Background(), context.Background(), "gr_g", "dns-edit", "example.com", time.Now().Add(time.Hour))
	if err == nil || !strings.Contains(err.Error(), `unknown permission group "No Such Group"`) {
		t.Fatalf("err = %v", err)
	}
}
