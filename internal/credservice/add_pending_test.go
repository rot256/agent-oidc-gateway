package credservice

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func TestAddToPendingAppendsAtomicallyAndChangesTermsDigest(t *testing.T) {
	cfg := concConfig(t)
	// Restrict all-github to example/* so forbidden/repo is policy-denied and
	// alice-only is exclusively approvable by user:alice (no common approver with concApprover).
	cfg.CredentialGroups["all-github"] = []string{"github:read example/*", "github:write example/*", "sign:commit"}
	cfg.CredentialGroups["alice-only"] = []string{"github:comment example/*"}
	cfg.Access["alice-only"] = &config.AccessEntry{Principals: []string{"user:alice"}}
	m := newConcManager(t, cfg)
	peer, identity := enrollTestPeer(t, m)
	ctx := t.Context()

	first := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concRepo+`"}]}`), http.StatusOK)
	if first.Status != RequestPending || first.RequestID == "" || first.ApprovalURL == "" {
		t.Fatalf("first add = %+v, want pending with ID and URL", first)
	}

	view1, err := m.ApprovePageView(ctx, first.RequestID)
	if err != nil {
		t.Fatalf("ApprovePageView(1): %v", err)
	}

	// Second add appends to the same pending request with the same ID and link.
	second := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
	if second.Status != RequestPending || second.RequestID != first.RequestID || second.ApprovalURL != first.ApprovalURL {
		t.Fatalf("second add = %+v, want same ID %q and URL %q", second, first.RequestID, first.ApprovalURL)
	}
	if len(second.Pairs) != 2 {
		t.Fatalf("second add pairs = %+v, want 2", second.Pairs)
	}

	// Adding an identical duplicate pair is idempotent and keeps the same link.
	dup := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
	if dup.RequestID != first.RequestID || dup.ApprovalURL != first.ApprovalURL || len(dup.Pairs) != 2 {
		t.Fatalf("duplicate add = %+v, want idempotent 2-pair pending request", dup)
	}

	view2, err := m.ApprovePageView(ctx, first.RequestID)
	if err != nil {
		t.Fatalf("ApprovePageView(2): %v", err)
	}
	if view2.RequestNonce != view1.RequestNonce {
		t.Fatalf("request nonce changed across append: %q -> %q", view1.RequestNonce, view2.RequestNonce)
	}
	if view2.Terms == view1.Terms {
		t.Fatal("terms digest did not change after appending a new pair")
	}
	if len(view2.PairViews) != 2 {
		t.Fatalf("view2 pairs = %d, want 2", len(view2.PairViews))
	}

	// Stale approval page (view1) cannot approve the updated request.
	if _, err := m.ApproveRequest(viewApproveCtx(ctx, view1), first.RequestID, concApprover, nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("stale approval err = %v, want ErrApprovalTermsChanged", err)
	}

	// Refused additions (conflicting terms, disallowed pair, no common approver) are atomic
	// and leave the pending request and its terms digest untouched.
	for _, tc := range []struct {
		name   string
		body   string
		status int
	}{
		{
			name:   "conflicting lifetime on pending pair",
			body:   `{"pairs":[{"permission":"sign:commit","lifetime":"30m"}]}`,
			status: http.StatusBadRequest,
		},
		{
			name:   "policy denied pair",
			body:   `{"pairs":[{"permission":"github:read","target":"forbidden/repo"}]}`,
			status: http.StatusForbidden,
		},
		{
			name:   "no single approver for combined request",
			body:   `{"pairs":[{"permission":"github:comment","target":"` + concRepo + `"}]}`,
			status: http.StatusForbidden,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, tc.body), tc.status)
			after, err := m.ApprovePageView(ctx, first.RequestID)
			if err != nil {
				t.Fatalf("ApprovePageView after refused add: %v", err)
			}
			if after.Terms != view2.Terms || len(after.PairViews) != 2 {
				t.Fatalf("refused add mutated pending request: terms=%q want=%q pairs=%d", after.Terms, view2.Terms, len(after.PairViews))
			}
		})
	}

	// Refreshed view approves all pairs in the single pending request.
	approved, err := m.ApproveRequest(viewApproveCtx(ctx, view2), first.RequestID, concApprover, nil)
	if err != nil {
		t.Fatalf("ApproveRequest(view2): %v", err)
	}
	if len(approved.GrantIDs) != 2 {
		t.Fatalf("approved grant count = %d, want 2", len(approved.GrantIDs))
	}
	if _, err := m.Authorize(ctx, identity, grants.Pair{Permission: "sign:commit"}); err != nil {
		t.Fatalf("Authorize(sign:commit): %v", err)
	}
	if _, err := m.Authorize(ctx, identity, grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "example", Repo: "test-repo"}}); err != nil {
		t.Fatalf("Authorize(github:read): %v", err)
	}
}

func TestAddAfterDecisionStartsNewRequest(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		add := func(perm, target string) submission {
			t.Helper()
			body := `{"pairs":[{"permission":"` + perm + `","target":"` + target + `"}]}`
			sub := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, body), http.StatusOK)
			if sub.Status != RequestPending || sub.RequestID == "" {
				t.Fatalf("add %s %s = %+v", perm, target, sub)
			}
			return sub
		}

		// 1. After approve -> new request ID and link.
		r1 := add("sign:commit", "")
		approveRequest(t, m, r1.RequestID)

		r2 := add("github:read", concRepo)
		if r2.RequestID == r1.RequestID || r2.ApprovalURL == r1.ApprovalURL {
			t.Fatalf("after approve: got same request %q", r2.RequestID)
		}

		// 2. After decline -> new request ID and link.
		if err := m.DeclineRequest(requestNonceCtx(ctx, m, r2.RequestID), r2.RequestID, concApprover, nil); err != nil {
			t.Fatalf("DeclineRequest: %v", err)
		}
		r3 := add("github:read", concRepo)
		if r3.RequestID == r2.RequestID || r3.ApprovalURL == r2.ApprovalURL {
			t.Fatalf("after decline: got same request %q", r3.RequestID)
		}

		// 3. After clear -> new request ID and link.
		cleared := controlResult[clearPendingResult](t, control(m, ctx, peer, http.MethodDelete, routeRequests, ""), http.StatusOK)
		if !slices.Equal(cleared.CanceledRequestIDs, []string{r3.RequestID}) {
			t.Fatalf("clear = %+v, want [%s]", cleared, r3.RequestID)
		}
		r4 := add("github:read", concRepo)
		if r4.RequestID == r3.RequestID || r4.ApprovalURL == r3.ApprovalURL {
			t.Fatalf("after clear: got same request %q", r4.RequestID)
		}

		// 4. After expire -> new request ID and link.
		time.Sleep(requestExpiryDuration + time.Second)
		synctest.Wait()
		r5 := add("github:read", concRepo)
		if r5.RequestID == r4.RequestID || r5.ApprovalURL == r4.ApprovalURL {
			t.Fatalf("after expire: got same request %q", r5.RequestID)
		}
	})
}

func TestClearPendingLeavesGrantsUntouchedAndWakesWaiter(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, identity := enrollTestPeer(t, m)
		ctx := t.Context()

		// Acquire an auto-approved live grant first.
		auto := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`"}]}`), http.StatusOK)
		if auto.Status != RequestApproved {
			t.Fatalf("auto add = %+v, want approved", auto)
		}

		// Start a pending request and a long-poll waiter on it.
		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
		waiter := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			waiter <- control(m, ctx, peer, http.MethodGet, routeRequests+"/"+pend.RequestID+"?wait=60", "")
		}()
		synctest.Wait()

		// Clear cancels the pending request and wakes the waiter.
		cleared := controlResult[clearPendingResult](t, control(m, ctx, peer, http.MethodDelete, routeRequests, ""), http.StatusOK)
		if !slices.Equal(cleared.CanceledRequestIDs, []string{pend.RequestID}) {
			t.Fatalf("clear = %+v, want [%s]", cleared, pend.RequestID)
		}
		v := controlResult[requestView](t, <-waiter, http.StatusOK)
		if v.Status != RequestCanceled || v.TerminalReason != "cleared_by_identity" {
			t.Fatalf("waiter after clear = %+v, want canceled/cleared_by_identity", v)
		}

		// Live grant is completely untouched.
		if _, err := m.Authorize(ctx, identity, grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "example", Repo: "auto-repo"}}); err != nil {
			t.Fatalf("live grant lost after clear: %v", err)
		}
		caps, err := m.Capabilities(ctx, identity)
		if err != nil || len(caps.LiveGrants) != 1 {
			t.Fatalf("live grants after clear = %+v, %v; want 1", caps.LiveGrants, err)
		}

		// Clearing with nothing pending succeeds cleanly.
		again := controlResult[clearPendingResult](t, control(m, ctx, peer, http.MethodDelete, routeRequests, ""), http.StatusOK)
		if len(again.CanceledRequestIDs) != 0 {
			t.Fatalf("second clear = %+v, want empty", again)
		}
	})
}

func TestConcurrentAddAppendsBothPairsToSingleRequest(t *testing.T) {
	// Use a barrier inside the repo resolver so both submissions are truly in-flight
	// concurrently before either acquires core.mu to commit.
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	var releaseOnce sync.Once
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(ctx context.Context, slug string) (int64, error) {
		entered <- struct{}{}
		<-release
		return githubrepo.Resolve(ctx, slug)
	}))
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()

	bodies := []string{
		`{"pairs":[{"permission":"github:read","target":"acme/concurrent-a"}]}`,
		`{"pairs":[{"permission":"github:write","target":"acme/concurrent-b"}]}`,
	}
	results := make([]submission, len(bodies))
	var wg sync.WaitGroup
	for i, body := range bodies {
		wg.Add(1)
		go func(i int, body string) {
			defer wg.Done()
			results[i] = controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, body), http.StatusOK)
		}(i, body)
	}
	for range len(bodies) {
		<-entered
	}
	releaseOnce.Do(func() { close(release) })
	wg.Wait()

	if results[0].RequestID == "" || results[0].RequestID != results[1].RequestID {
		t.Fatalf("concurrent adds created different requests: %+v vs %+v", results[0], results[1])
	}
	if results[0].ApprovalURL != results[1].ApprovalURL {
		t.Fatalf("concurrent adds returned different links: %q vs %q", results[0].ApprovalURL, results[1].ApprovalURL)
	}

	page := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
	if len(page.Requests) != 1 {
		t.Fatalf("request count = %d, want 1", len(page.Requests))
	}
	if len(page.Requests[0].Pairs) != 2 {
		t.Fatalf("merged pending pairs = %+v, want 2", page.Requests[0].Pairs)
	}
	view, err := m.ApprovePageView(ctx, results[0].RequestID)
	if err != nil {
		t.Fatalf("ApprovePageView: %v", err)
	}
	if len(view.PairViews) != 2 {
		t.Fatalf("approval page pair count = %d, want 2", len(view.PairViews))
	}
	approved, err := m.ApproveRequest(viewApproveCtx(ctx, view), results[0].RequestID, concApprover, nil)
	if err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}
	if len(approved.GrantIDs) != 2 {
		t.Fatalf("approved grant count = %d, want 2", len(approved.GrantIDs))
	}
}

func TestConcurrentAddAndApproveNeverApprovesUnreviewedPair(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()

	for range 20 {
		identity := admitTestPeer(t, m, peer)
		first, err := m.RequestAccess(ctx, RequestAccessInput{
			Identity: identity,
			Pairs:    []PairInput{{Permission: "github:read", Target: concRepo}},
		})
		if err != nil {
			t.Fatalf("seed add: %v", err)
		}
		view1, err := m.ApprovePageView(ctx, first.RequestID)
		if err != nil {
			t.Fatal(err)
		}

		start := make(chan struct{})
		var (
			addRes *RequestAccessResult
			addErr error
			appRes *ApproveRequestResult
			appErr error
			wg     sync.WaitGroup
		)
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			addRes, addErr = m.RequestAccess(ctx, RequestAccessInput{
				Identity: identity,
				Pairs:    []PairInput{{Permission: "sign:commit"}},
			})
		}()
		go func() {
			defer wg.Done()
			<-start
			appRes, appErr = m.ApproveRequest(viewApproveCtx(ctx, view1), first.RequestID, concApprover, nil)
		}()
		close(start)
		wg.Wait()

		if addErr != nil {
			t.Fatalf("concurrent add failed: %v", addErr)
		}
		switch {
		case appErr == nil:
			// Approve won before add: only pair 1 was granted, and add created a new request for sign:commit.
			if len(appRes.GrantIDs) != 1 || appRes.Pairs[0].Permission != "github:read" {
				t.Fatalf("stale approval granted unreviewed pair: %+v", appRes)
			}
			if addRes.RequestID == first.RequestID {
				t.Fatalf("add after approve reused decided request ID %q", first.RequestID)
			}
		case errors.Is(appErr, ErrApprovalTermsChanged):
			// Add won before approve: approve was rejected and the single pending request now has both pairs.
			if addRes.RequestID != first.RequestID {
				t.Fatalf("add before approve created new ID %q != %q", addRes.RequestID, first.RequestID)
			}
		default:
			t.Fatalf("unexpected approve error: %v", appErr)
		}

		if _, err := m.RevokeAll(ctx, concApprover, nil); err != nil {
			t.Fatal(err)
		}
	}
}

func TestSplitAddsMatchSingleAddHetznerScope(t *testing.T) {
	newCfg := func(autoWrite bool) *config.Config {
		cfg := concConfig(t)
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
			"staging": {Token: "test-key", ScopeLabelKeys: []string{"env"}},
		}
		if autoWrite {
			cfg.CredentialGroups["hetzner-write-auto"] = []string{"hcloud:write staging[env=dev]"}
			cfg.Access["hetzner-write-auto"] = &config.AccessEntry{None: true}
			cfg.CredentialGroups["hetzner-manual"] = []string{"hcloud:dangerous staging*", "hcloud:write staging[env=prod]"}
		} else {
			cfg.CredentialGroups["hetzner-manual"] = []string{"hcloud:dangerous staging*", "hcloud:write staging*"}
		}
		cfg.Access["hetzner-manual"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
		return cfg
	}

	assertDangerousScope := func(t *testing.T, label string, scope []grants.Pair, want ...string) {
		t.Helper()
		var got []string
		for _, p := range scope {
			got = append(got, p.Target.String())
		}
		if !slices.Equal(got, want) {
			t.Fatalf("%s: dangerous scope = %v, want %v", label, got, want)
		}
	}

	for _, autoWrite := range []bool{true, false} {
		mode := "manual-write"
		if autoWrite {
			mode = "auto-write"
		}
		t.Run(mode, func(t *testing.T) {
			writeBody := `{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`
			dangerBody := `{"pairs":[{"permission":"hcloud:dangerous","target":"staging"}]}`
			combinedBody := `{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"},{"permission":"hcloud:dangerous","target":"staging"}]}`

			runSequence := func(t *testing.T, name string, bodies ...string) []string {
				t.Helper()
				m := newConcManager(t, newCfg(autoWrite))
				peer, identity := enrollTestPeer(t, m)
				ctx := t.Context()

				var pendingID string
				var staleView *ApprovePageView
				for i, body := range bodies {
					sub := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, body), http.StatusOK)
					if sub.Status == RequestPending {
						pendingID = sub.RequestID
					}
					if i == 0 && len(bodies) > 1 && sub.Status == RequestPending {
						var err error
						staleView, err = m.ApprovePageView(ctx, sub.RequestID)
						if err != nil {
							t.Fatalf("%s: initial ApprovePageView: %v", name, err)
						}
					}
				}
				if pendingID == "" {
					t.Fatalf("%s: expected a pending request", name)
				}
				if staleView != nil {
					if _, err := m.ApproveRequest(viewApproveCtx(ctx, staleView), pendingID, concApprover, nil); !errors.Is(err, ErrApprovalTermsChanged) {
						t.Fatalf("%s: stale approval err = %v, want ErrApprovalTermsChanged", name, err)
					}
				}
				view, err := m.ApprovePageView(ctx, pendingID)
				if err != nil {
					t.Fatalf("%s: ApprovePageView: %v", name, err)
				}
				var viewScope []grants.Pair
				for _, pv := range view.PairViews {
					if pv.Pair.Permission == hetznerpolicy.PermHCloudDangerous {
						viewScope = pv.Scope
					}
				}
				assertDangerousScope(t, name+" approve page", viewScope, "staging[env=dev]")

				if _, err := m.ApproveRequest(viewApproveCtx(ctx, view), pendingID, concApprover, nil); err != nil {
					t.Fatalf("%s: ApproveRequest: %v", name, err)
				}
				caps, err := m.Capabilities(ctx, identity)
				if err != nil {
					t.Fatal(err)
				}
				for _, g := range caps.LiveGrantTerms {
					if g.Permission == hetznerpolicy.PermHCloudDangerous {
						if g.Scope == nil {
							t.Fatalf("%s: approved grant has nil scope", name)
						}
						return *g.Scope
					}
				}
				t.Fatalf("%s: missing approved hcloud:dangerous grant in %+v", name, caps.LiveGrantTerms)
				return nil
			}

			single := runSequence(t, "single", combinedBody)
			writeFirst := runSequence(t, "write-then-dangerous", writeBody, dangerBody)
			dangerFirst := runSequence(t, "dangerous-then-write", dangerBody, writeBody)
			if !slices.Equal(single, writeFirst) || !slices.Equal(single, dangerFirst) {
				t.Fatalf("scope mismatch across add orders: single=%v writeFirst=%v dangerFirst=%v", single, writeFirst, dangerFirst)
			}
		})
	}

	t.Run("disjoint write and dangerous refused in both orders", func(t *testing.T) {
		for _, dangerFirst := range []bool{false, true} {
			m := newConcManager(t, newCfg(true))
			peer, _ := enrollTestPeer(t, m)
			ctx := t.Context()

			writeBody := `{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`
			dangerBody := `{"pairs":[{"permission":"hcloud:dangerous","target":"staging[env=prod]"}]}`
			firstBody, secondBody := writeBody, dangerBody
			if dangerFirst {
				firstBody, secondBody = dangerBody, writeBody
			}
			controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, firstBody), http.StatusOK)
			p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, secondBody), http.StatusBadRequest)
			if len(p.Pairs) == 0 || p.Pairs[0].Code != "conflicting_scope" {
				t.Fatalf("dangerFirst=%t: expected conflicting_scope, got %+v", dangerFirst, p)
			}
		}
	})

	t.Run("releasing live write invalidates pending dangerous approval digest", func(t *testing.T) {
		m := newConcManager(t, newCfg(true))
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"hcloud:dangerous","target":"staging"}]}`), http.StatusOK)
		view1, err := m.ApprovePageView(ctx, pend.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		assertDangerousScope(t, "before rm", view1.PairViews[0].Scope, "staging[env=dev]")

		controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease,
			`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
		if _, err := m.ApproveRequest(viewApproveCtx(ctx, view1), pend.RequestID, concApprover, nil); !errors.Is(err, ErrApprovalTermsChanged) {
			t.Fatalf("stale approval after live write rm = %v, want ErrApprovalTermsChanged", err)
		}
		view2, err := m.ApprovePageView(ctx, pend.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if view2.PairViews[0].Scope != nil {
			t.Fatalf("scope after write rm = %+v, want nil (unrestricted)", view2.PairViews[0].Scope)
		}
	})
}

func TestPendingManualWriteDoesNotWidenAutoDangerousScope(t *testing.T) {
	newCfg := func() *config.Config {
		cfg := concConfig(t)
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
			"staging": {Token: "test-key", ScopeLabelKeys: []string{"env"}},
		}
		cfg.CredentialGroups["hetzner-auto"] = []string{
			"hcloud:write staging[env=dev]",
			"hcloud:dangerous staging*",
		}
		cfg.Access["hetzner-auto"] = &config.AccessEntry{None: true}
		cfg.CredentialGroups["hetzner-wide-write"] = []string{"hcloud:write staging"}
		cfg.Access["hetzner-wide-write"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
		return cfg
	}

	assertOnlyLabelScopedLive := func(t *testing.T, m *Manager, identity Identity) {
		t.Helper()
		caps, err := m.Capabilities(t.Context(), identity)
		if err != nil {
			t.Fatal(err)
		}
		var sawWrite, sawDangerous bool
		for _, g := range caps.LiveGrantTerms {
			switch g.Permission {
			case hetznerpolicy.PermHCloudWrite:
				if g.Target != "staging[env=dev]" {
					t.Fatalf("unexpected project-wide write grant: %+v", g)
				}
				sawWrite = true
			case hetznerpolicy.PermHCloudDangerous:
				if g.Scope == nil || !slices.Equal(*g.Scope, []string{"staging[env=dev]"}) {
					t.Fatalf("auto dangerous grant scope = %v, want [staging[env=dev]]", g.Scope)
				}
				sawDangerous = true
			}
		}
		if !sawWrite || !sawDangerous {
			t.Fatalf("expected live write + label-scoped dangerous grants, got %+v", caps.LiveGrantTerms)
		}
	}

	t.Run("separate pending write then auto dangerous", func(t *testing.T) {
		m := newConcManager(t, newCfg())
		peer, identity := enrollTestPeer(t, m)
		ctx := t.Context()

		controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"hcloud:write","target":"staging"}]}`), http.StatusOK)
		if pend.Status != RequestPending || pend.RequestID == "" {
			t.Fatalf("pending wide write = %+v", pend)
		}

		controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"hcloud:dangerous","target":"staging"}]}`), http.StatusOK)
		assertOnlyLabelScopedLive(t, m, identity)

		if err := m.DeclineRequest(requestNonceCtx(ctx, m, pend.RequestID), pend.RequestID, concApprover, nil); err != nil {
			t.Fatalf("DeclineRequest: %v", err)
		}
		assertOnlyLabelScopedLive(t, m, identity)
	})

	t.Run("mixed batch manual wide write and auto dangerous", func(t *testing.T) {
		m := newConcManager(t, newCfg())
		peer, identity := enrollTestPeer(t, m)
		ctx := t.Context()

		controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
		mixed := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"hcloud:write","target":"staging"},{"permission":"hcloud:dangerous","target":"staging"}]}`), http.StatusOK)
		if mixed.Status != RequestPending || mixed.RequestID == "" {
			t.Fatalf("mixed add = %+v", mixed)
		}
		assertOnlyLabelScopedLive(t, m, identity)

		if err := m.DeclineRequest(requestNonceCtx(ctx, m, mixed.RequestID), mixed.RequestID, concApprover, nil); err != nil {
			t.Fatalf("DeclineRequest: %v", err)
		}
		assertOnlyLabelScopedLive(t, m, identity)
	})
}

func TestHetznerScopeConflictConsistentAcrossGroupings(t *testing.T) {
	newCfg := func(autoIncoming bool) *config.Config {
		cfg := concConfig(t)
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
			"staging": {Token: "test-key", ScopeLabelKeys: []string{"env"}},
		}
		cfg.CredentialGroups["hetzner-dev-write"] = []string{"hcloud:write staging[env=dev]"}
		cfg.Access["hetzner-dev-write"] = &config.AccessEntry{None: true}
		cfg.CredentialGroups["hetzner-rest"] = []string{
			"hcloud:write staging[env=prod]",
			"hcloud:dangerous staging*",
		}
		if autoIncoming {
			cfg.Access["hetzner-rest"] = &config.AccessEntry{None: true}
		} else {
			cfg.Access["hetzner-rest"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
		}
		return cfg
	}

	prodWrite := `{"pairs":[{"permission":"hcloud:write","target":"staging[env=prod]"}]}`
	devDanger := `{"pairs":[{"permission":"hcloud:dangerous","target":"staging[env=dev]"}]}`
	combinedValid := `{"pairs":[{"permission":"hcloud:write","target":"staging[env=prod]"},{"permission":"hcloud:dangerous","target":"staging[env=dev]"}]}`
	qaDanger := `{"pairs":[{"permission":"hcloud:dangerous","target":"staging[env=qa]"}]}`
	combinedConflict := `{"pairs":[{"permission":"hcloud:write","target":"staging[env=prod]"},{"permission":"hcloud:dangerous","target":"staging[env=qa]"}]}`

	for _, autoIncoming := range []bool{true, false} {
		mode := "manual"
		if autoIncoming {
			mode = "auto"
		}
		t.Run(mode+"/overlapping-with-live-write-succeeds", func(t *testing.T) {
			runGrouping := func(t *testing.T, name string, bodies ...string) []string {
				t.Helper()
				m := newConcManager(t, newCfg(autoIncoming))
				peer, identity := enrollTestPeer(t, m)
				ctx := t.Context()

				// Seed live dev write.
				controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
					`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)

				var lastSub submission
				for _, body := range bodies {
					lastSub = controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, body), http.StatusOK)
				}
				if !autoIncoming {
					if lastSub.Status != RequestPending || lastSub.RequestID == "" {
						t.Fatalf("%s: expected pending, got %+v", name, lastSub)
					}
					approveRequest(t, m, lastSub.RequestID)
				}
				caps, err := m.Capabilities(ctx, identity)
				if err != nil {
					t.Fatal(err)
				}
				for _, g := range caps.LiveGrantTerms {
					if g.Permission == hetznerpolicy.PermHCloudDangerous {
						if g.Scope == nil {
							t.Fatalf("%s: dangerous grant has nil scope", name)
						}
						return *g.Scope
					}
				}
				t.Fatalf("%s: missing dangerous grant in %+v", name, caps.LiveGrantTerms)
				return nil
			}

			single := runGrouping(t, "single-batch", combinedValid)
			prodThenDev := runGrouping(t, "prod-then-dev", prodWrite, devDanger)
			devThenProd := runGrouping(t, "dev-then-prod", devDanger, prodWrite)
			want := []string{"staging[env=dev]"}
			if !slices.Equal(single, want) || !slices.Equal(prodThenDev, want) || !slices.Equal(devThenProd, want) {
				t.Fatalf("scope mismatch across groupings: single=%v prodThenDev=%v devThenProd=%v want=%v",
					single, prodThenDev, devThenProd, want)
			}
		})

		t.Run(mode+"/disjoint-from-live-write-rejected", func(t *testing.T) {
			checkConflict := func(t *testing.T, name string, setup []string, failing string) {
				t.Helper()
				m := newConcManager(t, newCfg(autoIncoming))
				peer, _ := enrollTestPeer(t, m)
				ctx := t.Context()

				controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
					`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
				for _, body := range setup {
					controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, body), http.StatusOK)
				}
				p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, failing), http.StatusBadRequest)
				if len(p.Pairs) == 0 || p.Pairs[0].Code != "conflicting_scope" {
					t.Fatalf("%s: expected conflicting_scope, got %+v", name, p)
				}
			}

			checkConflict(t, "single-batch", nil, combinedConflict)
			checkConflict(t, "prod-then-qa", []string{prodWrite}, qaDanger)
			checkConflict(t, "qa-direct", nil, qaDanger)
		})
	}
}

func TestPendingRequestExcludesGrantedPairsAndReportsLiveBudget(t *testing.T) {
	cfg := concConfig(t)
	cfg.Secrets["deploy"] = secretpolicy.SecretConfig{Value: "secret-val", Raw: true}
	cfg.CredentialGroups["raw-auto"] = []string{"token:raw deploy"}
	cfg.Access["raw-auto"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(2))}
	cfg.CredentialGroups["raw-manual"] = []string{"token:raw deploy"}
	cfg.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}

	t.Run("held then pending extension does not copy held pair into request", func(t *testing.T) {
		m := newConcManager(t, cfg)
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		// Acquire initial 1-redemption raw grant.
		initial := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":1}]}`), http.StatusOK)
		if initial.Status != RequestApproved || len(initial.Pairs) != 1 || initial.Pairs[0].GrantID == "" {
			t.Fatalf("initial grant = %+v", initial)
		}
		gr1 := initial.Pairs[0].GrantID

		// Batch 1: held max=1 plus pending sign:commit. Batch 1 reports held + pending,
		// while the pending request itself holds only sign:commit.
		b1 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":1},{"permission":"sign:commit"}]}`), http.StatusOK)
		if b1.Status != RequestPending || b1.RequestID == "" || len(b1.Pairs) != 2 {
			t.Fatalf("batch 1 = %+v, want pending with held + pending outcomes", b1)
		}
		reqView1 := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+b1.RequestID, ""), http.StatusOK)
		if len(reqView1.Pairs) != 1 || reqView1.Pairs[0].Permission != "sign:commit" {
			t.Fatalf("pending request stored non-pending pair: %+v", reqView1.Pairs)
		}

		// Batch 2: append manual extension token:raw=deploy with max_redemptions=5.
		b2 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":5}]}`), http.StatusOK)
		if b2.Status != RequestPending || b2.RequestID != b1.RequestID || len(b2.Pairs) != 2 {
			t.Fatalf("batch 2 = %+v, want same pending request %q with 2 pending pairs", b2, b1.RequestID)
		}

		var sawPendingExt, sawSign bool
		for _, p := range b2.Pairs {
			if p.GrantID != "" {
				t.Fatalf("batch 2 copied granted pair into pending response: %+v", b2.Pairs)
			}
			switch {
			case p.Permission == "token:raw" && p.Outcome == "extension" && p.MaxRedemptions == 5:
				sawPendingExt = true
			case p.Permission == "sign:commit" && p.Outcome == "new":
				sawSign = true
			}
		}
		if !sawPendingExt || !sawSign {
			t.Fatalf("batch 2 outcomes missing expected pending entries: %+v", b2.Pairs)
		}

		view, err := m.ApprovePageView(ctx, b1.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		approved, err := m.ApproveRequest(viewApproveCtx(ctx, view), b1.RequestID, concApprover, nil)
		if err != nil {
			t.Fatalf("ApproveRequest: %v", err)
		}
		if len(approved.GrantIDs) != 2 {
			t.Fatalf("approved GrantIDs = %+v, want 2", approved.GrantIDs)
		}
		reqView := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+b1.RequestID, ""), http.StatusOK)
		var sawNewGrant bool
		for _, p := range reqView.Pairs {
			if p.Permission == "token:raw" && p.GrantID != "" && p.GrantID != gr1 && p.MaxRedemptions == 5 && p.Outcome == "extension" {
				sawNewGrant = true
			}
		}
		if !sawNewGrant {
			t.Fatalf("approved request view missing new max=5 grant: %+v", reqView.Pairs)
		}
	})

	t.Run("pending max=5 then auto-granted max=1", func(t *testing.T) {
		m := newConcManager(t, cfg)
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		b1 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","max_redemptions":5}]}`), http.StatusOK)
		if b1.Status != RequestPending {
			t.Fatalf("batch 1 = %+v, want pending", b1)
		}

		// Adding auto-approved max=1 while max=5 is pending records its own approved
		// entry with its own ID, grants max=1, and keeps max=5 pending (now as extension).
		b2 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","max_redemptions":1}]}`), http.StatusOK)
		if b2.Status != RequestApproved || b2.RequestID == "" || b2.RequestID == b1.RequestID || b2.ApprovalURL != "" {
			t.Fatalf("batch 2 = %+v, want approved with own ID != %q and no link", b2, b1.RequestID)
		}
		if len(b2.Pairs) != 1 || b2.Pairs[0].Permission != "token:raw" || b2.Pairs[0].GrantID == "" || b2.Pairs[0].Outcome != "new" || b2.Pairs[0].MaxRedemptions != 1 {
			t.Fatalf("batch 2 outcomes = %+v, want single newly granted max=1", b2.Pairs)
		}
		pendView := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+b1.RequestID, ""), http.StatusOK)
		if pendView.Status != RequestPending || len(pendView.Pairs) != 1 || pendView.Pairs[0].Outcome != "extension" || pendView.Pairs[0].MaxRedemptions != 5 {
			t.Fatalf("pending request view after auto add = %+v, want pending extension max=5", pendView)
		}
	})

	t.Run("spent raw budget is read live and never copied", func(t *testing.T) {
		m := newConcManager(t, cfg)
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		// Auto-only raw grant with max_redemptions=2 records an approved request.
		sub := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":2}]}`), http.StatusOK)
		if sub.Status != RequestApproved || len(sub.Pairs) != 1 || sub.Pairs[0].RemainingRedemptions == nil || *sub.Pairs[0].RemainingRedemptions != 2 {
			t.Fatalf("auto raw grant = %+v", sub)
		}
		gid := sub.Pairs[0].GrantID

		checkListedRemaining := func(want *int) {
			t.Helper()
			page := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
			if len(page.Requests) != 1 || len(page.Requests[0].Pairs) != 1 {
				t.Fatalf("requests = %+v, want 1 approved record with 1 pair", page.Requests)
			}
			got := page.Requests[0].Pairs[0].RemainingRedemptions
			if want == nil {
				if got != nil {
					t.Fatalf("remaining_redemptions = %d, want nil after spending grant", *got)
				}
				return
			}
			if got == nil || *got != *want {
				t.Fatalf("remaining_redemptions = %v, want %d", got, *want)
			}
		}

		checkListedRemaining(new(2))

		// Spend 1 redemption: live remaining drops to 1 in GET /gw/v1/requests.
		pin := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":32}`, gid)
		redeemItems(t, m, peer, pin, false, 32, http.StatusOK)
		checkListedRemaining(new(1))

		// Start a pending request alongside the 1-remaining grant, spend the final redemption,
		// and append another pair: the spent grant must never appear with stale remaining budget.
		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":1},{"permission":"sign:commit"}]}`), http.StatusOK)
		if pend.Status != RequestPending || len(pend.Pairs) != 2 || pend.Pairs[0].Outcome != "held" ||
			pend.Pairs[0].RemainingRedemptions == nil || *pend.Pairs[0].RemainingRedemptions != 1 {
			t.Fatalf("mixed held+pending = %+v", pend)
		}
		redeemItems(t, m, peer, pin, false, 32, http.StatusOK)

		appended := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"github:read","target":"`+concRepo+`"}]}`), http.StatusOK)
		for _, p := range appended.Pairs {
			if p.Permission == "token:raw" {
				t.Fatalf("spent grant leaked into appended pending response: %+v", appended.Pairs)
			}
		}
		// Original approved record now reports remaining_redemptions == nil (grant spent/revoked).
		page := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
		if len(page.Requests) != 2 || page.Requests[1].Pairs[0].RemainingRedemptions != nil {
			t.Fatalf("spent auto-grant record still reported remaining budget: %+v", page.Requests)
		}
	})

	t.Run("spending raw redemption invalidates pending extension digest and updates status", func(t *testing.T) {
		cfg3 := concConfig(t)
		cfg3.Secrets["deploy"] = secretpolicy.SecretConfig{Value: "secret-val", Raw: true}
		cfg3.CredentialGroups["raw-auto"] = []string{"token:raw deploy"}
		cfg3.Access["raw-auto"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(3))}
		cfg3.CredentialGroups["raw-manual"] = []string{"token:raw deploy"}
		cfg3.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}

		m := newConcManager(t, cfg3)
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		initial := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":3}]}`), http.StatusOK)
		if initial.Status != RequestApproved || len(initial.Pairs) != 1 || initial.Pairs[0].GrantID == "" {
			t.Fatalf("initial auto grant = %+v", initial)
		}
		gid := initial.Pairs[0].GrantID

		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":5}]}`), http.StatusOK)
		if pend.Status != RequestPending || pend.RequestID == "" {
			t.Fatalf("pending extension = %+v", pend)
		}

		checkBudget := func(wantExt bool, wantRem *int) *ApprovePageView {
			t.Helper()
			view, err := m.ApprovePageView(ctx, pend.RequestID)
			if err != nil || len(view.PairViews) != 1 {
				t.Fatalf("ApprovePageView: %+v, %v", view, err)
			}
			pv := view.PairViews[0]
			if pv.Extension != wantExt {
				t.Fatalf("view.Extension = %v, want %v", pv.Extension, wantExt)
			}
			if (pv.RemainingRedemptions == nil) != (wantRem == nil) || (wantRem != nil && *pv.RemainingRedemptions != *wantRem) {
				t.Fatalf("view.RemainingRedemptions = %v, want %v", pv.RemainingRedemptions, wantRem)
			}

			status := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+pend.RequestID, ""), http.StatusOK)
			if len(status.Pairs) != 1 {
				t.Fatalf("status pairs = %+v, want 1", status.Pairs)
			}
			wantOutcome := "new"
			if wantExt {
				wantOutcome = "extension"
			}
			if status.Pairs[0].Outcome != wantOutcome {
				t.Fatalf("status outcome = %q, want %q", status.Pairs[0].Outcome, wantOutcome)
			}
			gotRem := status.Pairs[0].RemainingRedemptions
			if (gotRem == nil) != (wantRem == nil) || (wantRem != nil && *gotRem != *wantRem) {
				t.Fatalf("status remaining_redemptions = %v, want %v", gotRem, wantRem)
			}
			return view
		}

		view3 := checkBudget(true, new(3))

		// Spend 1 redemption: live remaining drops 3 -> 2, invalidating view3.
		pin := fmt.Sprintf(`{"secret":"deploy","grant":%q,"max_value_bytes":32}`, gid)
		redeemItems(t, m, peer, pin, false, 32, http.StatusOK)

		if _, err := m.ApproveRequest(viewApproveCtx(ctx, view3), pend.RequestID, concApprover, nil); !errors.Is(err, ErrApprovalTermsChanged) {
			t.Fatalf("stale approval after spending 1 redemption: err = %v, want ErrApprovalTermsChanged", err)
		}
		view2 := checkBudget(true, new(2))
		if view2.Terms == view3.Terms {
			t.Fatal("terms digest did not change after spending 1 redemption")
		}

		// Spend remaining 2 redemptions (exhausts and revokes the existing grant):
		// invalidates view2 and flips extension -> new with nil remaining.
		redeemItems(t, m, peer, pin, false, 32, http.StatusOK)
		redeemItems(t, m, peer, pin, false, 32, http.StatusOK)

		if _, err := m.ApproveRequest(viewApproveCtx(ctx, view2), pend.RequestID, concApprover, nil); !errors.Is(err, ErrApprovalTermsChanged) {
			t.Fatalf("stale approval after exhausting grant: err = %v, want ErrApprovalTermsChanged", err)
		}
		view0 := checkBudget(false, nil)
		if _, err := m.ApproveRequest(viewApproveCtx(ctx, view0), pend.RequestID, concApprover, nil); err != nil {
			t.Fatalf("ApproveRequest with refreshed view: %v", err)
		}
	})
}

func TestAutoAndHeldOnlyAddsWhilePendingRecordOwnApprovedEntry(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, identity := enrollTestPeer(t, m)
	ctx := t.Context()

	pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
	if pend.Status != RequestPending || pend.RequestID == "" || pend.ApprovalURL == "" {
		t.Fatalf("initial pending = %+v", pend)
	}

	// Adding only an auto-granted pair while a request is pending records its own
	// approved request with a new ID and higher sequence, leaving the pending request intact.
	autoAdd := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
	if autoAdd.Status != RequestApproved || autoAdd.RequestID == "" || autoAdd.RequestID == pend.RequestID || autoAdd.ApprovalURL != "" {
		t.Fatalf("auto-only add while pending = %+v, want approved with own ID != %q and no link", autoAdd, pend.RequestID)
	}
	if len(autoAdd.Pairs) != 1 || autoAdd.Pairs[0].Permission != "github:read" || autoAdd.Pairs[0].Target != concAutoRepo || autoAdd.Pairs[0].GrantID == "" || autoAdd.Pairs[0].Outcome != "new" {
		t.Fatalf("auto-only add outcomes = %+v, want single newly granted auto-repo", autoAdd.Pairs)
	}
	autoGrantID := autoAdd.Pairs[0].GrantID
	if _, err := m.Authorize(ctx, identity, grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "example", Repo: "auto-repo"}}); err != nil {
		t.Fatalf("auto-granted pair not usable: %v", err)
	}

	page := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
	if len(page.Requests) != 2 ||
		page.Requests[0].RequestID != autoAdd.RequestID || page.Requests[0].Status != RequestApproved ||
		page.Requests[1].RequestID != pend.RequestID || page.Requests[1].Status != RequestPending {
		t.Fatalf("requests after auto-only add = %+v, want [%s approved, %s pending]", page.Requests, autoAdd.RequestID, pend.RequestID)
	}

	// Adding only an already-held pair while a request is pending also records its
	// own approved request ordered newest by sequence.
	heldAdd := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
	if heldAdd.Status != RequestApproved || heldAdd.RequestID == "" || heldAdd.RequestID == pend.RequestID || heldAdd.RequestID == autoAdd.RequestID || heldAdd.ApprovalURL != "" {
		t.Fatalf("held-only add while pending = %+v, want approved with distinct ID and no link", heldAdd)
	}
	if len(heldAdd.Pairs) != 1 || heldAdd.Pairs[0].Permission != "github:read" || heldAdd.Pairs[0].GrantID != autoGrantID || heldAdd.Pairs[0].Outcome != "held" {
		t.Fatalf("held-only add outcomes = %+v, want single held auto-repo", heldAdd.Pairs)
	}

	page = controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
	if len(page.Requests) != 3 ||
		page.Requests[0].RequestID != heldAdd.RequestID || page.Requests[0].Status != RequestApproved ||
		page.Requests[1].RequestID != autoAdd.RequestID || page.Requests[1].Status != RequestApproved ||
		page.Requests[2].RequestID != pend.RequestID || page.Requests[2].Status != RequestPending {
		t.Fatalf("requests after held-only add = %+v, want [%s, %s, %s]", page.Requests, heldAdd.RequestID, autoAdd.RequestID, pend.RequestID)
	}

	// A subsequent manual add appends to the existing pending request and advances
	// its sequence so it becomes newest again.
	manualAppend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concRepo+`"}]}`), http.StatusOK)
	if manualAppend.Status != RequestPending || manualAppend.RequestID != pend.RequestID || manualAppend.ApprovalURL != pend.ApprovalURL {
		t.Fatalf("manual append = %+v, want pending %q", manualAppend, pend.RequestID)
	}
	page = controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
	if len(page.Requests) != 3 ||
		page.Requests[0].RequestID != pend.RequestID || page.Requests[0].Status != RequestPending || len(page.Requests[0].Pairs) != 2 ||
		page.Requests[1].RequestID != heldAdd.RequestID ||
		page.Requests[2].RequestID != autoAdd.RequestID {
		t.Fatalf("requests after manual append = %+v, want [%s pending, %s, %s]", page.Requests, pend.RequestID, heldAdd.RequestID, autoAdd.RequestID)
	}
}

func TestAppendRefusesChangedGitHubRepoID(t *testing.T) {
	repoID := int64(11)
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		return repoID, nil
	}))
	peer, identity := enrollTestPeer(t, m)
	ctx := t.Context()

	first := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concRepo+`"}]}`), http.StatusOK)
	if first.Status != RequestPending || len(first.Pairs) != 1 || first.Pairs[0].RepoID != 11 {
		t.Fatalf("first add = %+v, want pending with repo_id=11", first)
	}

	// Repository identity changes on GitHub for the same slug.
	repoID = 22

	// Go API returns typed *RepositoryIdentityChangedError wrapping ErrRepositoryIdentity.
	_, err := m.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:write", Target: concRepo}},
	})
	var changed *RepositoryIdentityChangedError
	if !errors.As(err, &changed) || !errors.Is(err, ErrRepositoryIdentity) {
		t.Fatalf("RequestAccess err = %v, want *RepositoryIdentityChangedError wrapping ErrRepositoryIdentity", err)
	}
	if changed.Repository != concRepo || changed.ExpectedID != 11 || changed.ActualID != 22 {
		t.Fatalf("RepositoryIdentityChangedError = %+v, want repo=%q expected=11 actual=22", changed, concRepo)
	}

	// HTTP API refuses with 409 repository_identity_changed and installs no auto-grants from the same batch.
	problem := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`"},{"permission":"github:write","target":"`+concRepo+`"}]}`), http.StatusConflict)
	if problem.Code != "repository_identity_changed" {
		t.Fatalf("HTTP error code = %q, want repository_identity_changed", problem.Code)
	}

	// Pending request remains untouched and no auto-grant was installed.
	view, err := m.ApprovePageView(ctx, first.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if len(view.PairViews) != 1 || view.PairViews[0].RepoID != 11 {
		t.Fatalf("pending request mutated after repo ID change refusal: %+v", view.PairViews)
	}
	caps, err := m.Capabilities(ctx, identity)
	if err != nil {
		t.Fatal(err)
	}
	if len(caps.LiveGrantTerms) != 0 {
		t.Fatalf("refused append installed auto-grant: %+v", caps.LiveGrantTerms)
	}
}

func TestRepoIDChangeRefusedWhenSlugCameFromAutoGrantedPair(t *testing.T) {
	repoID := int64(11)
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		return repoID, nil
	}))
	peer, identity := enrollTestPeer(t, m)
	ctx := t.Context()

	// Auto-granted pair pins concAutoRepo to ID 11 on a live grant.
	first := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`"},{"permission":"sign:commit"}]}`), http.StatusOK)
	if first.Status != RequestPending || len(first.Pairs) != 2 || first.Pairs[0].RepoID != 11 {
		t.Fatalf("first add = %+v, want auto-granted repo_id=11 and pending sign:commit", first)
	}

	// Repository identity changes on GitHub for the auto-granted slug.
	repoID = 22

	_, err := m.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:write", Target: concAutoRepo}},
	})
	var changed *RepositoryIdentityChangedError
	if !errors.As(err, &changed) || !errors.Is(err, ErrRepositoryIdentity) {
		t.Fatalf("RequestAccess err = %v, want *RepositoryIdentityChangedError", err)
	}
	if changed.Repository != concAutoRepo || changed.ExpectedID != 11 || changed.ActualID != 22 {
		t.Fatalf("RepositoryIdentityChangedError = %+v, want repo=%q expected=11 actual=22", changed, concAutoRepo)
	}

	problem := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:write","target":"`+concAutoRepo+`"}]}`), http.StatusConflict)
	if problem.Code != "repository_identity_changed" {
		t.Fatalf("HTTP error code = %q, want repository_identity_changed", problem.Code)
	}
}

func TestAutoAndHeldOnlyAddsOrderByMonotonicSeqAfterClear(t *testing.T) {
	now := time.Now().UTC()
	var mu sync.Mutex
	m := newConcManager(t, concConfig(t), WithClock(func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return now
	}))
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()

	// Advance past leaf NotBefore so stepping wall-clock backwards stays inside cert validity.
	mu.Lock()
	now = now.Add(30 * time.Minute)
	mu.Unlock()

	// 1. Create and clear a pending request at T+30m.
	pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
	controlResult[clearPendingResult](t, control(m, ctx, peer, http.MethodDelete, routeRequests, ""), http.StatusOK)

	// 2. Step wall-clock backwards before an auto-only add; monotonic sequence must still order it newest.
	mu.Lock()
	now = now.Add(-10 * time.Minute)
	mu.Unlock()
	auto := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
	if auto.Status != RequestApproved || auto.RequestID == "" || auto.ApprovalURL != "" {
		t.Fatalf("auto-only add = %+v, want approved with own request_id and no link", auto)
	}

	page := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
	if len(page.Requests) != 2 {
		t.Fatalf("requests = %+v, want 2", page.Requests)
	}
	if page.Requests[0].RequestID != auto.RequestID || page.Requests[0].Status != RequestApproved || page.Requests[1].RequestID != pend.RequestID || page.Requests[1].Status != RequestCanceled {
		t.Fatalf("ordering after wall-clock step backwards = %+v, want approved %s first then canceled %s", page.Requests, auto.RequestID, pend.RequestID)
	}

	// 3. Held-only add also records an approved request ordered newest by monotonic sequence.
	mu.Lock()
	now = now.Add(-10 * time.Minute)
	mu.Unlock()
	held := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
	if held.Status != RequestApproved || held.RequestID == "" || held.RequestID == auto.RequestID || len(held.Pairs) != 1 || held.Pairs[0].Outcome != "held" {
		t.Fatalf("held-only add = %+v, want approved/held with own request_id", held)
	}
	p1 := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests+"?limit=1", ""), http.StatusOK)
	if len(p1.Requests) != 1 || p1.Requests[0].RequestID != held.RequestID || p1.Requests[0].Status != RequestApproved || p1.Requests[0].Pairs[0].Outcome != "held" || p1.NextCursor == "" {
		t.Fatalf("page 1 = %+v, want held approved request %s first", p1, held.RequestID)
	}
	p2 := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests+"?limit=1&cursor="+p1.NextCursor, ""), http.StatusOK)
	if len(p2.Requests) != 1 || p2.Requests[0].RequestID != page.Requests[0].RequestID || p2.NextCursor == "" {
		t.Fatalf("page 2 = %+v, want auto approved request %s", p2, page.Requests[0].RequestID)
	}
	p3 := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests+"?limit=1&cursor="+p2.NextCursor, ""), http.StatusOK)
	if len(p3.Requests) != 1 || p3.Requests[0].RequestID != pend.RequestID || p3.NextCursor != "" {
		t.Fatalf("page 3 = %+v, want canceled request %s", p3, pend.RequestID)
	}
}

func TestReleaseAllRemovesGrantsOnlyAndLeavesPendingApprovable(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, identity := enrollTestPeer(t, m)
	ctx := t.Context()

	auto := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
	if auto.Status != RequestApproved || len(auto.Pairs) != 1 || auto.Pairs[0].GrantID == "" {
		t.Fatalf("auto grant = %+v", auto)
	}
	pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
	if pend.Status != RequestPending || pend.RequestID == "" {
		t.Fatalf("pending request = %+v", pend)
	}

	rel := controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)
	if !slices.Equal(rel.ReleasedGrantIDs, []string{auto.Pairs[0].GrantID}) {
		t.Fatalf("release --all = %+v, want grant released", rel)
	}

	// Auto grant is gone, pending request is still pending and approvable.
	if _, err := m.Authorize(ctx, identity, grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "example", Repo: "auto-repo"}}); err == nil {
		t.Fatal("released grant still authorized")
	}
	view, err := m.ApprovePageView(ctx, pend.RequestID)
	if err != nil || view.State != RequestPending {
		t.Fatalf("ApprovePageView after release --all = %+v, %v; want pending", view, err)
	}
	if _, err := m.ApproveRequest(viewApproveCtx(ctx, view), pend.RequestID, concApprover, nil); err != nil {
		t.Fatalf("ApproveRequest after release --all failed: %v", err)
	}
	if _, err := m.Authorize(ctx, identity, grants.Pair{Permission: "sign:commit"}); err != nil {
		t.Fatalf("approved sign:commit after release --all not usable: %v", err)
	}
}

func TestClearPendingDoesNotFenceSSHCertOrTokenize(t *testing.T) {
	pubKey := concUserPubKey(t)
	for _, withPending := range []bool{false, true} {
		t.Run(fmt.Sprintf("pending=%t", withPending), func(t *testing.T) {
			m := newConcManager(t, concConfig(t))
			peer, _ := enrollTestPeer(t, m)
			ctx := t.Context()

			var pendingID string
			if withPending {
				sub := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
					`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
				pendingID = sub.RequestID
			}

			startInFlight := func(route, payload string) (*blockingBody, *httptest.ResponseRecorder, <-chan struct{}) {
				body := &blockingBody{
					data:    []byte(payload),
					started: make(chan struct{}),
					unblock: make(chan struct{}),
				}
				req := httptest.NewRequestWithContext(ctx, http.MethodPost, enrolled.Origin+route, body)
				req.TLS = peer.TLS
				rec := httptest.NewRecorder()
				done := make(chan struct{})
				go func() {
					defer close(done)
					m.AgentHandler().ServeHTTP(rec, req)
				}()
				<-body.started
				return body, rec, done
			}

			sshBody, sshRec, sshDone := startInFlight(routeSSHCert, fmt.Sprintf(`{"public_key":%q}`, pubKey))
			tokBody, tokRec, tokDone := startInFlight(routeTokenize, `{"value":"my-secret-value"}`)

			cleared := controlResult[clearPendingResult](t, control(m, ctx, peer, http.MethodDelete, routeRequests, ""), http.StatusOK)
			if withPending {
				if !slices.Equal(cleared.CanceledRequestIDs, []string{pendingID}) {
					t.Fatalf("clear = %+v, want [%s]", cleared, pendingID)
				}
			} else if len(cleared.CanceledRequestIDs) != 0 {
				t.Fatalf("clear = %+v, want empty", cleared)
			}

			close(sshBody.unblock)
			close(tokBody.unblock)
			<-sshDone
			<-tokDone

			certRes := controlResult[sshCertResponse](t, sshRec, http.StatusOK)
			if certRes.Certificate == "" {
				t.Fatalf("in-flight SSH cert failed after clear: %+v", certRes)
			}
			tokRes := controlResult[tokenizeOutput](t, tokRec, http.StatusOK)
			if tokRes.Ref == "" {
				t.Fatalf("in-flight tokenize failed after clear: %+v", tokRes)
			}
		})
	}
}

func TestRequestStatusMatchesApprovalPageDerivedTerms(t *testing.T) {
	cfg := concConfig(t)
	cfg.AWS.Templates = map[string]aws.Template{
		"deploy": {
			RoleARN:       "arn:aws:iam::123456789012:role/deploy",
			SessionPolicy: `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::bucket/*"}]}`,
			SourceIPs:     []string{"93.184.216.0/24", "2606:2800:220::/48"},
		},
	}
	cfg.Secrets["api-key"] = secretpolicy.SecretConfig{
		Value:        "secret-value",
		Raw:          true,
		Destinations: []string{"https://api.example.com"},
		Inject:       secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
	}
	cfg.CredentialGroups["derived-manual"] = []string{
		"aws:assume deploy",
		"token:use api-key@https://api.example.com",
	}
	cfg.Access["derived-manual"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}

	m := newConcManager(t, cfg)
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()

	pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"aws:assume","target":"deploy","source_ip":"93.184.216.34"},{"permission":"token:use","target":"api-key@https://api.example.com"}]}`), http.StatusOK)
	if pend.Status != RequestPending || pend.RequestID == "" {
		t.Fatalf("pending submission = %+v", pend)
	}

	assertMatches := func(t *testing.T, wantIPs []string, wantRawDeliverable bool) {
		t.Helper()
		view, err := m.ApprovePageView(ctx, pend.RequestID)
		if err != nil {
			t.Fatalf("ApprovePageView: %v", err)
		}
		status := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+pend.RequestID, ""), http.StatusOK)
		if len(view.PairViews) != 2 || len(status.Pairs) != 2 {
			t.Fatalf("pair count mismatch: view=%d status=%d", len(view.PairViews), len(status.Pairs))
		}
		for i, pv := range view.PairViews {
			sp := status.Pairs[i]
			if sp.Permission != pv.Pair.Permission || sp.Target != pv.Pair.Target.String() {
				t.Fatalf("pair[%d] mismatch: status=%+v view=%+v", i, sp, pv)
			}
			if !slices.Equal(sp.SourceIPs, pv.AWSSourceIPs) {
				t.Fatalf("pair[%d] source_ips mismatch: status=%v view=%v", i, sp.SourceIPs, pv.AWSSourceIPs)
			}
			if sp.RawDeliverable != pv.RawDeliverable {
				t.Fatalf("pair[%d] raw_deliverable mismatch: status=%v view=%v", i, sp.RawDeliverable, pv.RawDeliverable)
			}
		}
		if !slices.Equal(status.Pairs[0].SourceIPs, wantIPs) {
			t.Fatalf("aws source_ips = %v, want %v", status.Pairs[0].SourceIPs, wantIPs)
		}
		if status.Pairs[1].RawDeliverable != wantRawDeliverable {
			t.Fatalf("token:use raw_deliverable = %v, want %v", status.Pairs[1].RawDeliverable, wantRawDeliverable)
		}
	}

	wantIPs := []string{"93.184.216.0/24", "2606:2800:220::/48"}
	assertMatches(t, wantIPs, true)

	// Toggle raw delivery off in live config: both request status and approval page update together.
	next := *m.Config()
	next.Secrets = maps.Clone(next.Secrets)
	sec := next.Secrets["api-key"]
	sec.Raw = false
	next.Secrets["api-key"] = sec
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatalf("applyConfig: %v", err)
	}
	assertMatches(t, wantIPs, false)
}

func TestHeldHistoryPreservesEffectiveTermsAfterRelease(t *testing.T) {
	cfg := concConfig(t)
	cfg.Secrets["deploy"] = secretpolicy.SecretConfig{Value: "secret-val", Raw: true}
	cfg.CredentialGroups["raw-auto"] = []string{"token:raw deploy"}
	cfg.Access["raw-auto"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(5))}
	m := newConcManager(t, cfg)
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()

	// Acquire live grants with broader/longer terms than the subsequent held-only add.
	initial := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`","lifetime":"never","refresh":false},{"permission":"token:raw","target":"deploy","lifetime":"2h","refresh":false,"max_redemptions":5}]}`), http.StatusOK)
	if initial.Status != RequestApproved || len(initial.Pairs) != 2 {
		t.Fatalf("initial auto add = %+v", initial)
	}

	// Held-only add submits shorter lifetime, refresh=true, and smaller max_redemptions.
	held := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`","lifetime":"30m","refresh":true},{"permission":"token:raw","target":"deploy","lifetime":"30m","refresh":false,"max_redemptions":2}]}`), http.StatusOK)
	if held.Status != RequestApproved || held.RequestID == "" || len(held.Pairs) != 2 {
		t.Fatalf("held-only add = %+v", held)
	}

	assertHeldHistory := func(phase string) {
		t.Helper()
		view := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+held.RequestID, ""), http.StatusOK)
		if view.Status != RequestApproved || len(view.Pairs) != 2 {
			t.Fatalf("%s: view = %+v", phase, view)
		}
		gh := view.Pairs[0]
		if gh.Outcome != "held" || gh.Lifetime != "never" || gh.AccessDuration != "" || gh.Refresh {
			t.Fatalf("%s: github held history = %+v, want lifetime=never refresh=false", phase, gh)
		}
		raw := view.Pairs[1]
		if raw.Outcome != "held" || raw.Lifetime != "2h" || raw.AccessDuration != (2*time.Hour).String() || raw.Refresh || raw.MaxRedemptions != 5 {
			t.Fatalf("%s: raw held history = %+v, want lifetime=2h refresh=false max_redemptions=5", phase, raw)
		}
	}

	assertHeldHistory("before release")

	// Release all live grants (gw rm --all): history must still report the effective terms that satisfied the add.
	controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)

	assertHeldHistory("after release")
}

func TestPreExistingPendingHetznerConflictDoesNotBlameUnrelatedPairs(t *testing.T) {
	cfg := concConfig(t)
	cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
		"staging": {Token: "test-key", ScopeLabelKeys: []string{"env"}},
		"other":   {Token: "test-key", ScopeLabelKeys: []string{"env"}},
	}
	cfg.CredentialGroups["hetzner-auto"] = []string{
		"hcloud:read staging*",
		"hcloud:write staging*",
		"hcloud:write other*",
	}
	cfg.Access["hetzner-auto"] = &config.AccessEntry{None: true}
	cfg.CredentialGroups["hetzner-manual"] = []string{"hcloud:dangerous staging*"}
	cfg.Access["hetzner-manual"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}

	m := newConcManager(t, cfg)
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()

	// Seed live dev and prod writes, create a pending dev dangerous request, then
	// release dev write so the pending request has a pre-existing scope conflict
	// against live prod write.
	controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"},{"permission":"hcloud:write","target":"staging[env=prod]"}]}`), http.StatusOK)
	pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"hcloud:dangerous","target":"staging[env=dev]"}]}`), http.StatusOK)
	if pend.Status != RequestPending {
		t.Fatalf("pending dangerous = %+v", pend)
	}
	controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease,
		`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)

	// Unrelated auto github:read must succeed without conflicting_scope.
	autoGH := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`"}]}`), http.StatusOK)
	if autoGH.Status != RequestApproved || len(autoGH.Pairs) != 1 || autoGH.Pairs[0].GrantID == "" {
		t.Fatalf("auto github:read under pre-existing Hetzner conflict = %+v", autoGH)
	}

	// Unrelated manual github:read, hcloud:read, and write on another project must succeed.
	manualGH := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concRepo+`"}]}`), http.StatusOK)
	if manualGH.Status != RequestPending {
		t.Fatalf("manual github:read under pre-existing Hetzner conflict = %+v", manualGH)
	}
	readHC := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"hcloud:read","target":"staging"}]}`), http.StatusOK)
	if readHC.Status != RequestApproved {
		t.Fatalf("hcloud:read under pre-existing Hetzner conflict = %+v", readHC)
	}
	otherWrite := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"hcloud:write","target":"other[env=qa]"}]}`), http.StatusOK)
	if otherWrite.Status != RequestApproved {
		t.Fatalf("other project hcloud:write under pre-existing Hetzner conflict = %+v", otherWrite)
	}

	// Mixed batch with github:read + conflicting hcloud:write on staging blames only index 1.
	mixedConflict := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`"},{"permission":"hcloud:write","target":"staging[env=qa]"}]}`), http.StatusBadRequest)
	if len(mixedConflict.Pairs) != 1 || mixedConflict.Pairs[0].Index != 1 || mixedConflict.Pairs[0].Code != "conflicting_scope" {
		t.Fatalf("mixed batch conflict = %+v, want single conflicting_scope on index 1 only", mixedConflict)
	}

	// Adding the matching write scope resolves the conflict and succeeds.
	resolved := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
	if resolved.Status != RequestApproved {
		t.Fatalf("resolving hcloud:write = %+v", resolved)
	}
}
