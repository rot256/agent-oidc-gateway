package cloudflare_test

// Tests from the security reviews of the Cloudflare backend, kept as
// regression tests. TestReviewBug* reproduced a finding before its fix.

import (
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

// A zone-level scope requested on target "account" must be refused locally,
// never sent as zone groups on the whole account.
func TestReviewBugZoneScopeOnAccountTarget(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	_, err := m.Token(context.Background(), context.Background(), "gr_1", "dns-edit", "account", time.Now().Add(time.Hour))
	if err == nil {
		tok := f.Snapshot()[0]
		t.Fatalf("gateway asked for zone groups %v on %v; want a local refusal (scope dns-edit is zone-level)",
			tok.Policies[0].PermissionGroups, tok.Policies[0].Resources)
	}
	if !errors.Is(err, cloudflare.ErrScope) {
		t.Fatalf("err = %v", err)
	}
}

// Scopes may not hold token-management groups, which would let the agent
// mint unrestricted tokens through /fwd.
func TestReviewBugTokenAdminGroupAllowedInScope(t *testing.T) {
	for _, group := range []string{"Account API Tokens Write", "API Tokens Edit", "account api tokens read", "Memberships Write", "Account Settings Edit"} {
		cfg := &cloudflare.Config{
			AccountID: testAccountID,
			APIToken:  secret.New(testAdminToken),
			EgressIPs: []string{"127.0.0.1"},
			Scopes: map[string]cloudflare.Scope{
				"oops": {PermissionGroups: []string{group}},
			},
		}
		if err := cfg.Validate(); err == nil {
			t.Errorf("scope with %q was accepted", group)
		}
	}
}

// An egress range matching every address makes the IP condition a no-op. It
// is accepted (some deployments cannot pin egress) but logged loudly.
func TestReviewBugEgressAnyAddressAccepted(t *testing.T) {
	for _, ip := range []string{"0.0.0.0/0", "::/0"} {
		cfg := testConfig()
		cfg.EgressIPs = []string{ip}
		if err := cfg.Validate(); err != nil {
			t.Fatalf("egress_ips %q refused: %v", ip, err)
		}
		var logBuf syncBuffer
		m, err := cloudflare.New(cfg, auditlog.New(&logBuf, 10))
		if err != nil {
			t.Fatal(err)
		}
		m.Close()
		if !strings.Contains(logBuf.String(), "cloudflare_egress_unrestricted") {
			t.Errorf("egress_ips %q: no warning logged", ip)
		}
	}
}

// pagedFake lists tokens 50 per page without result_info.total_count, as a
// cursor-style or count-less listing would.
type pagedFake struct {
	mu      sync.Mutex
	tokens  []string // ids, all named for instance "default"
	deleted map[string]bool
	srv     *httptest.Server
	caPEM   string
}

func newPagedFake(t *testing.T, n int) *pagedFake {
	p := &pagedFake{deleted: map[string]bool{}}
	for i := 0; i < n; i++ {
		p.tokens = append(p.tokens, fmt.Sprintf("%032x", i+1))
	}
	base := "/client/v4/accounts/" + testAccountID + "/tokens"
	p.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.URL.Path == base && r.Method == http.MethodGet:
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			var live []map[string]string
			for i, id := range p.tokens {
				if !p.deleted[id] {
					live = append(live, map[string]string{"id": id, "name": orphanName("default", i), "status": "active"})
				}
			}
			start := min((page-1)*50, len(live))
			end := min(start+50, len(live))
			_ = json.NewEncoder(w).Encode(map[string]any{
				"success": true, "errors": []any{}, "result": live[start:end],
				"result_info": map[string]int{"page": page, "per_page": 50, "count": end - start},
			})
		case strings.HasPrefix(r.URL.Path, base+"/") && r.Method == http.MethodDelete:
			p.deleted[strings.TrimPrefix(r.URL.Path, base+"/")] = true
			_ = json.NewEncoder(w).Encode(map[string]any{"success": true, "errors": []any{}, "result": map[string]string{}})
		default:
			w.WriteHeader(404)
			_ = json.NewEncoder(w).Encode(map[string]any{"success": false, "errors": []any{}})
		}
	}))
	t.Cleanup(p.srv.Close)
	p.caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.srv.Certificate().Raw}))
	return p
}

// One sweep must page through everything even when the listing carries no
// total_count.
func TestReviewBugSweepStopsAfterFirstPageWithoutTotalCount(t *testing.T) {
	p := newPagedFake(t, 120)
	m, err := cloudflare.New(testConfig(), auditlog.New(nil, 10),
		cloudflare.WithBaseURL(p.srv.URL+"/client/v4"), cloudflare.WithUpstreamCA(p.caPEM),
		cloudflare.WithSweepInterval(time.Hour), cloudflare.WithRetry(time.Millisecond, 1))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(m.Close)
	m.Start()
	waitFor(t, "one sweep to delete every orphan", func() bool {
		p.mu.Lock()
		defer p.mu.Unlock()
		return len(p.deleted) == 120
	})
}

// A token deleted behind the gateway's back is dropped once the upstream
// rejects it and Cloudflare confirms it is gone; the next use mints a new one.
func TestReviewBugDeletedTokenNeverReminted(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	ctx := context.Background()
	end := time.Now().Add(time.Hour)
	v1, err := m.Token(ctx, ctx, "gr_1", "dns-edit", "example.com", end)
	if err != nil {
		t.Fatal(err)
	}
	f.Remove(f.Snapshot()[0].ID)
	m.Rejected("gr_1", "dns-edit", "example.com", v1, http.StatusUnauthorized)
	waitFor(t, "a fresh token", func() bool {
		v2, err := m.Token(ctx, ctx, "gr_1", "dns-edit", "example.com", end)
		return err == nil && v2 != v1
	})
}

// A 401/403 for a token Cloudflare still knows keeps the token.
func TestRejectedButActiveTokenKept(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	ctx := context.Background()
	end := time.Now().Add(time.Hour)
	v1, err := m.Token(ctx, ctx, "gr_1", "dns-edit", "example.com", end)
	if err != nil {
		t.Fatal(err)
	}
	m.Rejected("gr_1", "dns-edit", "example.com", v1, http.StatusForbidden)
	time.Sleep(50 * time.Millisecond)
	if v2, err := m.Token(ctx, ctx, "gr_1", "dns-edit", "example.com", end); err != nil || v2 != v1 {
		t.Fatalf("active token replaced: %v", err)
	}
}

// Under concurrent mint, extend, grant end and sweeps (run with -race) a live
// grant's token is never swept, and every token is gone once all grants end.
func TestReviewSoundConcurrentLifecycle(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil, cloudflare.WithSweepInterval(2*time.Millisecond))
	m.Start()
	ctx := context.Background()
	var wg sync.WaitGroup
	var swept atomic.Int32
	for i := 0; i < 24; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			gid := liveGrantID(i) // matches the sweep pattern
			gctx, cancel := context.WithCancel(ctx)
			end := time.Now().Add(time.Hour)
			var inner sync.WaitGroup
			for j := 0; j < 4; j++ {
				inner.Add(1)
				go func(j int) {
					defer inner.Done()
					zone := []string{"example.com", "example.org"}[j%2]
					v, err := m.Token(ctx, gctx, gid, "dns-edit", zone, end.Add(time.Duration(j)*time.Minute))
					if err != nil {
						return
					}
					time.Sleep(10 * time.Millisecond) // several sweeps pass
					found := false
					for _, tk := range f.Snapshot() {
						found = found || tk.Value == v
					}
					if !found {
						swept.Add(1)
					}
				}(j)
			}
			inner.Wait()
			cancel()
		}(i)
	}
	wg.Wait()
	if n := swept.Load(); n != 0 {
		t.Fatalf("%d live tokens disappeared while their grant was alive", n)
	}
	waitFor(t, "all tokens deleted", func() bool { return len(f.Snapshot()) == 0 })
}

// A grant that ends while the create call is in flight never gets its token
// handed out, and the token is deleted.
func TestReviewSoundGrantEndsDuringMint(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	gctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := m.Token(context.Background(), gctx, "gr_x", "dns-edit", "example.com", time.Now().Add(time.Hour))
		done <- err
	}()
	cancel()
	<-done
	waitFor(t, "token deleted", func() bool { return len(f.Snapshot()) == 0 })
}

// The sweep crosses list pages without touching held or unrelated tokens.
func TestReviewSweepAcrossPagesPreservesHeldIDs(t *testing.T) {
	f := newFakeCloudflare(t)
	for i := range 50 {
		f.Seed(fmt.Sprintf("ci-%d", i), "active")
	}
	m := newTestManager(t, f, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	end := time.Now().Add(time.Hour)
	for _, zone := range []string{"example.com", "example.org"} {
		if _, err := m.Token(ctx, ctx, liveGrantID(9), "dns-edit", zone, end); err != nil {
			t.Fatal(err)
		}
	}
	held := f.Snapshot()
	f.Seed(orphanName("default", 9), "expired")
	m.Start()
	waitFor(t, "sweep of the second page", func() bool {
		return len(f.Snapshot()) == len(held)
	})
	for i, tok := range f.Snapshot() {
		if tok.ID != held[i].ID {
			t.Fatal("sweep changed the set of held or unrelated token IDs")
		}
	}
}

// The sweep only touches this instance's tokens, by exact name shape.
func TestSweepIsPerInstance(t *testing.T) {
	f := newFakeCloudflare(t)
	f.Seed(orphanName("default", 1), "active")
	f.Seed(orphanName("default-gr_x", 2), "active") // an instance whose name extends ours
	f.Seed(orphanName("staging", 3), "active")
	f.Seed("gateway-default-gr_not-a-grant", "active")
	m := newTestManager(t, f, nil)
	m.Start()
	waitFor(t, "sweep", func() bool { return len(f.Snapshot()) == 3 })
	time.Sleep(30 * time.Millisecond)
	for _, n := range f.Names() {
		if n == orphanName("default", 1) {
			t.Fatal("own orphan survived")
		}
	}
	if len(f.Snapshot()) != 3 {
		t.Fatalf("other tokens swept: %v", f.Names())
	}
}

// A token whose IP condition Cloudflare does not echo back is never used.
func TestIPConditionMustBeConfirmed(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	f.SetOmitCondition(true)
	ctx := context.Background()
	_, err := m.Token(ctx, ctx, "gr_ip", "dns-edit", "example.com", time.Now().Add(time.Hour))
	if err == nil || !strings.Contains(err.Error(), "did not confirm the IP condition") {
		t.Fatalf("err = %v", err)
	}
	waitFor(t, "unconfirmed token deleted", func() bool { return len(f.Snapshot()) == 0 })
}

// A slow mint for one target does not hold up another.
func TestMintsForDifferentTargetsDoNotBlock(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	ctx := context.Background()
	started, release := f.GateCreate(f.ZoneID("example.org"))
	defer release()
	slow := make(chan error, 1)
	go func() {
		_, err := m.Token(ctx, ctx, "gr_a", "dns-edit", "example.org", time.Now().Add(time.Hour))
		slow <- err
	}()
	select {
	case <-started:
	case <-time.After(3 * time.Second):
		t.Fatal("example.org mint did not start")
	}
	fast := make(chan error, 1)
	go func() {
		_, err := m.Token(ctx, ctx, "gr_b", "dns-edit", "example.com", time.Now().Add(time.Hour))
		fast <- err
	}()
	select {
	case err := <-fast:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("mint for example.com waited for the example.org mint")
	}
	release()
	if err := <-slow; err != nil {
		t.Fatal(err)
	}
}

// A token rolled out of band keeps its ID but its old bearer stops working:
// the bearer itself is verified, and a new token is minted.
func TestRolledTokenReplaced(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	ctx := context.Background()
	end := time.Now().Add(time.Hour)
	v1, err := m.Token(ctx, ctx, "gr_r", "dns-edit", "example.com", end)
	if err != nil {
		t.Fatal(err)
	}
	id := f.Snapshot()[0].ID
	f.Roll(id)
	m.Rejected("gr_r", "dns-edit", "example.com", v1, http.StatusUnauthorized)
	waitFor(t, "a fresh token", func() bool {
		v2, err := m.Token(ctx, ctx, "gr_r", "dns-edit", "example.com", end)
		return err == nil && v2 != v1
	})
	waitFor(t, "rolled token deleted", func() bool {
		s := f.Snapshot()
		return len(s) == 1 && s[0].ID != id
	})
}
