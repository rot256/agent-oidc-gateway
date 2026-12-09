package credservice

import (
	"bytes"
	"context"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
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
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		ctx := t.Context()
		hard, sliding := false, true
		pairs := []PairInput{
			{Permission: "github:contents:read", Target: "acme/hard", Lifetime: "1m"},
			{Permission: "github:contents:read", Target: "acme/sliding", Refresh: &sliding},
			{Permission: "github:contents:read", Target: "acme/never", Lifetime: "never"},
			{Permission: "github:contents:read", Target: "acme/never-refresh", Lifetime: "never", Refresh: &sliding},
		}
		identity := newTestIdentity(t, mgr)
		r, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: pairs, Lifetime: "1m", Refresh: &hard})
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
			res, err := mgr.Authorize(ctx, identity, pair)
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
		// The never grant still keeps the authority slot live.
		if _, ok := mgr.SessionLive(r.SessionID); !ok {
			t.Fatal("authority ended while it still held a never grant")
		}
		for _, i := range []int{2, 3} {
			if end := auth(i, ctx).ExpiresAt; !end.Equal(identity.principal().NotAfter()) {
				t.Fatalf("never grant did not inherit the leaf deadline: %v", end)
			}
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
		auto := []PairInput{{Permission: "github:contents:read", Target: "acme/auto", Lifetime: "never"}}
		c := timingCore(t, mgr)
		identity := newTestIdentity(t, mgr)
		free, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: auto})
		if err != nil || !free.GrantedImmediately {
			t.Fatalf("approval-free never = %+v, %v", free, err)
		}
		r, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
			{Permission: "github:contents:read", Target: "acme/hard", Lifetime: "3d", Refresh: &hard},
			{Permission: "github:contents:read", Target: "acme/sliding", Lifetime: "1h"},
			{Permission: "github:contents:read", Target: "acme/never", Lifetime: "never"},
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
		n := 0
		if slot := c.sessionsByID[r.SessionID]; slot != nil {
			n = len(slot.grants)
		}
		c.mu.RUnlock()
		if n != 0 {
			t.Fatalf("sweeper retained %d grants after policy removal", n)
		}
	})
}

func TestShadowedSlidingGrantRecordsEveryAuthorizedUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr, err := newTestManager(t, testConfig(), auditlog.New(new(bytes.Buffer), 50), WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()
		ctx := t.Context()
		const dest = "https://api.openai.com"
		yes, no := true, false
		identity := newTestIdentity(t, mgr)
		r, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "token:use", Target: dest, Lifetime: "2m", Refresh: &yes}}})
		if err != nil {
			t.Fatal(err)
		}
		approveRequest(t, mgr, r.RequestID)
		pair := concPair(t, "token:use", "openai@"+dest)
		time.Sleep(30 * time.Second)
		r2, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{{Permission: "token:use", Target: dest, Lifetime: "10m", Refresh: &no}}})
		if err != nil || r2.RequestID == "" {
			t.Fatal(r2, err)
		}
		approveRequest(t, mgr, r2.RequestID)
		start := time.Now()
		// Use the token every 30s for 11 minutes.
		for i := 0; i < 22; i++ {
			if _, err := mgr.Authorize(ctx, identity, pair); err != nil {
				t.Fatalf("use at +%v after fixed approval failed: %v (sliding 2m grant was used every 30s)", time.Since(start), err)
			}
			time.Sleep(30 * time.Second)
		}
	})
}

func TestTimingUseRacesExpiryCallback(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newTimingManager(t, testConfig())
		defer mgr.Close()
		ctx := t.Context()
		const dest = "https://api.openai.com"
		for _, offset := range []time.Duration{-time.Nanosecond, 0} {
			identity := newTestIdentity(t, mgr)
			r, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{
				{Permission: "token:use", Target: dest, Lifetime: "1m"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			approved := approveRequest(t, mgr, r.RequestID)
			pair := concPair(t, "token:use", "openai@"+dest)
			passive, err := mgr.Authorize(WithoutGrantActivity(ctx), identity, pair)
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				time.Sleep(time.Until(approved.ExpiresAt.Add(offset)))
				_, err := mgr.Authorize(ctx, identity, pair)
				result <- err
			}()
			sleepUntil(t, approved.ExpiresAt)
			err = <-result
			synctest.Wait()
			if offset < 0 && (err != nil || isClosed(passive.Done)) {
				t.Fatalf("expiry callback cancelled a pair used before expiry: %v", err)
			}
			if offset == 0 && (err == nil || !isClosed(passive.Done)) {
				t.Fatalf("use at expiry resurrected the pair: %v", err)
			}
		}
	})
}

func TestCoveredRequestAndCertificateDoNotKeepUnusedPairAlive(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := testConfig()
		cfg.SSH.CAKey = secret.New(concEd25519PEM(t))
		user, err := ssh.ParsePrivateKey([]byte(concEd25519PEM(t)))
		if err != nil {
			t.Fatal(err)
		}
		userKey := string(ssh.MarshalAuthorizedKey(user.PublicKey()))
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		ctx := t.Context()
		box := PairInput{Permission: "ssh:box1:agent", Target: "box1", Lifetime: "1m"}
		repo := PairInput{Permission: "github:contents:read", Target: "acme/infra", Lifetime: "1m"}
		identity := newTestIdentity(t, mgr)
		r, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{box, repo}})
		if err != nil {
			t.Fatal(err)
		}
		approved := approveRequest(t, mgr, r.RequestID)
		time.Sleep(45 * time.Second)
		repo.Lifetime = "10s"
		covered, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: identity, Pairs: []PairInput{repo}})
		if err != nil || !covered.AlreadyGranted {
			t.Fatalf("covered request: %+v, %v", covered, err)
		}
		if _, err := mgr.IssueSSHCertificate(ctx, identity, userKey); err != nil {
			t.Fatal(err)
		}
		pair, err := grants.ParsePair(box.Permission, box.Target, nil)
		if err != nil {
			t.Fatal(err)
		}
		boxUse, err := mgr.AuthorizeSession(ctx, r.SessionID, pair)
		if err != nil || !boxUse.ExpiresAt.After(approved.ExpiresAt) {
			t.Fatalf("box activity: %+v, %v", boxUse, err)
		}
		sleepUntil(t, approved.ExpiresAt)
		live, err := mgr.Capabilities(ctx, identity)
		if err != nil || len(live.LiveGrants) != 1 || live.LiveGrants[0].Pairs[0] != pair {
			t.Fatalf("live grants after unused repo expired: %+v, %v", live, err)
		}
	})
}
