package credservice

import (
	"bytes"
	"context"
	"errors"
	"golang.org/x/crypto/ssh"
	"strings"
	"sync"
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
		logged := new(lockedLogBuffer)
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
func TestShadowedSlidingGrantRecordsEveryAuthorizedUse(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr, err := NewUnlocked(testConfig(), auditlog.New(new(bytes.Buffer), 50), WithGitHubRepoResolver(githubrepo.Resolve))
		if err != nil {
			t.Fatal(err)
		}
		defer mgr.Close()
		ctx := t.Context()
		const dest = "https://api.openai.com"
		yes, no := true, false
		r, err := mgr.RequestAccess(ctx, RequestAccessInput{Pairs: []PairInput{{Permission: "token:use", Target: dest, Lifetime: "2m", Refresh: &yes}}})
		if err != nil {
			t.Fatal(err)
		}
		approveRequest(t, mgr, r.RequestID)
		st, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: r.SessionKey, RequestID: r.RequestID})
		if err != nil || len(st.Tokens) != 1 {
			t.Fatal(st, err)
		}
		tok := st.Tokens[0].Token
		time.Sleep(30 * time.Second)
		r2, err := mgr.RequestAccess(ctx, RequestAccessInput{SessionKey: r.SessionKey, Pairs: []PairInput{{Permission: "token:use", Target: dest, Lifetime: "10m", Refresh: &no}}})
		if err != nil || r2.RequestID == "" {
			t.Fatal(r2, err)
		}
		approveRequest(t, mgr, r2.RequestID)
		start := time.Now()
		// Use the token every 30s for 11 minutes.
		for i := 0; i < 22; i++ {
			if _, err := mgr.AuthorizeToken(ctx, tok, dest); err != nil {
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
			r, err := mgr.RequestAccess(ctx, RequestAccessInput{Pairs: []PairInput{
				{Permission: "token:use", Target: dest, Lifetime: "1m"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			approved := approveRequest(t, mgr, r.RequestID)
			st, err := mgr.AccessStatus(ctx, AccessStatusInput{SessionKey: r.SessionKey, RequestID: r.RequestID})
			if err != nil || len(st.Tokens) != 1 {
				t.Fatalf("issue token: %v", err)
			}
			token := st.Tokens[0].Token
			passive, err := mgr.AuthorizeToken(WithoutGrantActivity(ctx), token, dest)
			if err != nil {
				t.Fatal(err)
			}
			result := make(chan error, 1)
			go func() {
				time.Sleep(time.Until(approved.ExpiresAt.Add(offset)))
				_, err := mgr.AuthorizeToken(ctx, token, dest)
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
		cfg.SSH.CAKey = concEd25519PEM(t)
		user, err := ssh.ParsePrivateKey([]byte(concEd25519PEM(t)))
		if err != nil {
			t.Fatal(err)
		}
		userKey := string(ssh.MarshalAuthorizedKey(user.PublicKey()))
		mgr := newTimingManager(t, cfg)
		defer mgr.Close()
		ctx := t.Context()
		box := PairInput{Permission: "ssh:box1:agent", Target: "box1", Lifetime: "1m"}
		repo := PairInput{Permission: "github:read", Target: "acme/infra", Lifetime: "1m"}
		r, err := mgr.RequestAccess(ctx, RequestAccessInput{Pairs: []PairInput{box, repo}})
		if err != nil {
			t.Fatal(err)
		}
		approved := approveRequest(t, mgr, r.RequestID)
		time.Sleep(45 * time.Second)
		covered, err := mgr.RequestAccess(ctx, RequestAccessInput{SessionKey: r.SessionKey, Pairs: []PairInput{repo}})
		if err != nil || !covered.AlreadyGranted {
			t.Fatalf("covered request: %+v, %v", covered, err)
		}
		if _, err := mgr.IssueSSHCertificate(ctx, "", r.SessionKey, userKey); err != nil {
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
		live, err := mgr.Capabilities(ctx, "", r.SessionKey)
		if err != nil || len(live.LiveGrants) != 1 || live.LiveGrants[0].Pairs[0] != pair {
			t.Fatalf("live grants after unused repo expired: %+v, %v", live, err)
		}
	})
}

func TestNeverSessionCapAndTokenRotation(t *testing.T) {
	cfg := testConfig()
	cfg.Clients = map[string]config.ClientConfig{
		"agent": {TokenHash: config.HashClientToken("gwc_agent"), MaxSessions: 1},
		"other": {TokenHash: config.HashClientToken("gwc_other"), MaxSessions: 1},
	}
	cfg.Access["secrets"] = &config.AccessEntry{None: true}
	mgr := newTimingManager(t, cfg)
	defer mgr.Close()
	ctx := t.Context()
	const dest = "https://api.openai.com"
	pair := PairInput{Permission: "token:use", Target: dest, Lifetime: "never"}
	input := RequestAccessInput{Client: "agent", Pairs: []PairInput{pair}}
	r, err := mgr.RequestAccess(ctx, input)
	if err != nil || len(r.Tokens) != 1 {
		t.Fatalf("first never session: %+v, %v", r, err)
	}
	if _, err := mgr.RequestAccess(ctx, input); err == nil || !strings.Contains(err.Error(), "session limit reached") {
		t.Fatalf("session limit error = %v", err)
	}
	input.SessionKey = r.SessionKey
	covered, err := mgr.RequestAccess(ctx, input)
	if err != nil || !covered.AlreadyGranted || len(covered.ReusedTokens) != 1 || covered.ReusedTokens[0].Token != "" {
		t.Fatalf("covered token reuse: %+v, %v", covered, err)
	}
	if _, err := mgr.RotateToken("other", "", r.SessionKey, pair); !errors.Is(err, ErrInvalidSession) {
		t.Fatalf("cross-client rotation: %v", err)
	}
	rotated, err := mgr.RotateToken("agent", "", r.SessionKey, pair)
	if err != nil || rotated.Token == "" || rotated.Token == r.Tokens[0].Token {
		t.Fatalf("token rotation did not issue a replacement: %v", err)
	}
	if _, err := mgr.AuthorizeToken(ctx, r.Tokens[0].Token, dest); !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("old token: %v", err)
	}
	if _, err := mgr.AuthorizeToken(ctx, rotated.Token, dest); err != nil {
		t.Fatal(err)
	}
	if err := mgr.RevokeSession(ctx, r.SessionID, "approver-1", nil); err != nil {
		t.Fatal(err)
	}
	input.SessionKey = ""
	if _, err := mgr.RequestAccess(ctx, input); err != nil {
		t.Fatalf("session cap did not free the revoked session: %v", err)
	}
}

// lockedLogBuffer lets a test read audit output while the sweeper logs.
type lockedLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *lockedLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *lockedLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
