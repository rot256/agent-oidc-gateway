package credservice

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestParseGrantSpec(t *testing.T) {
	for _, tc := range []struct {
		input string
		want  time.Duration
		valid bool
	}{
		{"", 12 * time.Hour, true}, {"default", 12 * time.Hour, true},
		{"1h30m", 90 * time.Minute, true}, {"3d", 72 * time.Hour, true},
		{"1.5d", 36 * time.Hour, true}, {"365d", config.MaxGrantDuration, true},
		{"never", 0, true}, {"366d", 0, false}, {"8761h", 0, false},
		{"0s", 0, false}, {"-1h", 0, false}, {"3days", 0, false},
		{"9999999999999999999d", 0, false},
	} {
		t.Run(tc.input, func(t *testing.T) {
			spec, err := parseGrantSpec(tc.input, nil, 12*time.Hour)
			if (err == nil) != tc.valid || spec.accessDur != tc.want {
				t.Fatalf("parse = %+v, %v", spec, err)
			}
			if tc.valid && spec.refresh != (tc.input != "never") {
				t.Fatalf("normalized refresh = %v", spec.refresh)
			}
		})
	}
}

func TestTimingPerPairGrantActivityAndExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.Lifetimes.SessionIdle = config.Duration(time.Minute)
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		ctx := t.Context()
		hard, sliding := false, true
		pairs := []PairInput{
			{Permission: "github:read", Target: "acme/hard", Lifetime: "1m"},
			{Permission: "github:read", Target: "acme/sliding", Refresh: &sliding},
			{Permission: "github:read", Target: "acme/never", Lifetime: "never"},
			{Permission: "github:read", Target: "acme/never-refresh", Lifetime: "never", Refresh: &sliding},
		}
		r, err := mgr.RequestAccess(ctx, RequestAccessInput{Pairs: pairs, Lifetime: "1m", Refresh: &hard})
		if err != nil {
			t.Fatal(err)
		}
		approveRequest(t, mgr, r.RequestID)
		start := time.Now()

		auth := func(index int, ctx context.Context) *AuthorizationResult {
			t.Helper()
			pair, err := grants.ParsePair(pairs[index].Permission, pairs[index].Target, nil)
			if err != nil {
				t.Fatal(err)
			}
			res, err := mgr.Authorize(ctx, "", r.SessionKey, pair)
			if err != nil {
				t.Fatal(err)
			}
			return res
		}

		sleepUntil(t, start.Add(30*time.Second))
		hardAuth := auth(0, ctx)
		slidingAuth := auth(1, ctx)
		if !hardAuth.ExpiresAt.Equal(start.Add(time.Minute)) || !slidingAuth.ExpiresAt.Equal(start.Add(90*time.Second)) {
			t.Fatalf("hard expiry %v, sliding expiry %v", hardAuth.ExpiresAt, slidingAuth.ExpiresAt)
		}
		sleepUntil(t, start.Add(time.Minute))
		if !isClosed(hardAuth.Done) || isClosed(slidingAuth.Done) {
			t.Fatal("the hard grant must end while the sliding grant stays live")
		}
		passive := auth(1, WithoutGrantActivity(ctx))
		if !passive.ExpiresAt.Equal(slidingAuth.ExpiresAt) {
			t.Fatal("passive authorization extended a sliding grant")
		}
		sleepUntil(t, start.Add(3*time.Minute))
		if !isClosed(slidingAuth.Done) {
			t.Fatal("idle sliding grant remains live")
		}
		// Check the session after the idle timeout and before performing another use.
		if _, ok := mgr.SessionLive(r.SessionID); !ok {
			t.Fatal("session idled out while it still held a never grant")
		}
		for _, i := range []int{2, 3} {
			if end := auth(i, ctx).ExpiresAt; !end.IsZero() {
				t.Fatalf("never grant has deadline %v", end)
			}
		}
		if result, err := mgr.RefreshAccess(ctx, "", r.SessionKey); err != nil || result.RefreshedCount != 0 {
			t.Fatalf("never keep-alive = %+v, %v", result, err)
		}
	})
}

func TestTimingSweeperRechecksAllGrantModes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.CredentialGroups["free"] = []string{"github:read acme/auto"}
		cfg.Access["free"] = &config.AccessEntry{None: true}
		mgr := newTimingManager(t, cfg, WithSweeperInterval(time.Minute))
		defer mgr.Close()
		ctx := t.Context()
		hard := false
		auto := []PairInput{{Permission: "github:read", Target: "acme/auto", Lifetime: "never"}}
		c := timingCore(t, mgr)
		free, err := mgr.RequestAccess(ctx, RequestAccessInput{Pairs: auto})
		if err != nil || !free.GrantedImmediately {
			t.Fatalf("approval-free never = %+v, %v", free, err)
		}
		r, err := mgr.RequestAccess(ctx, RequestAccessInput{SessionKey: free.SessionKey, Pairs: []PairInput{
			{Permission: "github:read", Target: "acme/hard", Lifetime: "3d", Refresh: &hard},
			{Permission: "github:read", Target: "acme/sliding", Lifetime: "1h"},
			{Permission: "github:read", Target: "acme/never", Lifetime: "never"},
		}})
		if err != nil {
			t.Fatal(err)
		}
		approveRequest(t, mgr, r.RequestID)
		c.mu.Lock()
		cfg.Access["all-github"] = &config.AccessEntry{Principals: []string{"user:other"}}
		delete(cfg.Access, "free")
		c.mu.Unlock()

		start := time.Now()
		synctest.Wait()
		sleepUntil(t, start.Add(c.sweeperInterval))
		// Read the state directly so the test cannot pass via a request path.
		c.mu.RLock()
		n := len(c.sessionsByID[r.SessionID].grants)
		c.mu.RUnlock()
		if n != 0 {
			t.Fatalf("sweeper retained %d grants after policy removal", n)
		}
	})
}

func TestTimingTokenStaysBoundThroughPairExpansionAndReapproval(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		logged := new(bytes.Buffer)
		mgr, err := NewUnlocked(testConfig(), auditlog.New(logged, 50), WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()
		ctx := t.Context()
		const dest = "https://api.openai.com"
		hard := false
		secret := PairInput{Permission: "token:use", Target: dest, Lifetime: "1m", Refresh: &hard}
		request := func(key string, pairs ...PairInput) *RequestAccessResult {
			t.Helper()
			r, err := mgr.RequestAccess(ctx, RequestAccessInput{SessionKey: key, Pairs: pairs})
			if err != nil {
				t.Fatal(err)
			}
			if r.RequestID == "" {
				t.Fatalf("expected approval: %+v", r)
			}
			approveRequest(t, mgr, r.RequestID)
			return r
		}
		status := func(r *RequestAccessResult, key string) *AccessStatusResult {
			t.Helper()
			out, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: key, RequestID: r.RequestID})
			if err != nil || out.Status != RequestApproved {
				t.Fatalf("AccessStatus = %+v, %v", out, err)
			}
			return out
		}

		r := request("", secret)
		initial := status(r, r.SessionKey)
		if len(initial.Tokens) != 1 {
			t.Fatalf("issued %d tokens, want one", len(initial.Tokens))
		}
		token := initial.Tokens[0].Token
		expanded := request(r.SessionKey, PairInput{Permission: "github:read", Target: "acme/infra", Lifetime: "never"})
		if expanded.SessionID != r.SessionID || expanded.SessionKey != "" {
			t.Fatal("expansion unexpectedly created a new session")
		}

		time.Sleep(time.Minute)
		if _, err := mgr.AuthorizeToken(ctx, token, dest); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("dormant token: %v", err)
		}
		reapproved := request(r.SessionKey, secret)
		if out := status(reapproved, r.SessionKey); len(out.Tokens) != 0 {
			t.Fatal("reapproval disclosed a replacement token")
		}
		if _, err := mgr.AuthorizeToken(ctx, token, dest); err != nil {
			t.Fatalf("the old token failed after reapproval: %v", err)
		}

		secret.Lifetime = "never"
		upgraded := request(r.SessionKey, secret)
		auth, err := mgr.AuthorizeToken(ctx, token, dest)
		if err != nil || !auth.ExpiresAt.IsZero() {
			t.Fatalf("upgraded token before polling: %+v, %v", auth, err)
		}
		if out := status(upgraded, r.SessionKey); len(out.Tokens) != 0 || !out.ExpiresAt.IsZero() {
			t.Fatalf("never approval reported tokens=%d expiry=%v", len(out.Tokens), out.ExpiresAt)
		}
		covered, err := mgr.RequestAccess(ctx, RequestAccessInput{
			SessionKey: r.SessionKey, Pairs: []PairInput{{Permission: "token:use", Target: dest, Lifetime: "7d"}},
		})
		if err != nil || !covered.AlreadyGranted || covered.Lifetime != "never" {
			t.Fatalf("never grant did not cover sliding finite request: %+v, %v", covered, err)
		}
		time.Sleep(time.Minute)
		if err := mgr.RevokeGrant(ctx, r.SessionID, auth.GrantID, "approver-1", nil); err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.AuthorizeToken(ctx, token, dest); !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("revoked token: %v", err)
		}
		if !strings.Contains(logged.String(), `"lifetime":"never"`) {
			t.Fatal("audit log omitted the never lifetime")
		}
	})
}

func TestStableTokenSelectsSameGrantAcrossOverlappingNeverApprovals(t *testing.T) {
	now := time.Now()
	first := &grantState{id: "first", approvedAt: now, ctx: t.Context()}
	latest := &grantState{id: "latest", approvedAt: now.Add(time.Second), ctx: t.Context()}
	record := &tokenRecord{backing: map[string]*grantState{first.id: first, latest.id: latest}}
	core := new(memoryCore)
	for range 100 {
		if got := core.bestTokenGrantLocked(record, latest.approvedAt); got != latest {
			t.Fatalf("overlapping never approvals selected %s, want %s", got.id, latest.id)
		}
	}
}
