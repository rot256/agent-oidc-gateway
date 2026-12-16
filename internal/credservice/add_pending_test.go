package credservice

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func TestAddToPendingAppendsAtomicallyAndChangesTermsDigest(t *testing.T) {
	cfg := concConfig(t)
	// Restrict all-github to example/* so forbidden/repo is policy-denied and
	// alice-only is exclusively approvable by user:alice (no common approver with concApprover).
	cfg.CredentialGroups["all-github"] = []string{"github:contents:read example/*", "github:contents:write example/*", "sign:commit"}
	cfg.CredentialGroups["alice-only"] = []string{"github:issues:write example/*"}
	cfg.Access["alice-only"] = &config.AccessEntry{Principals: []string{"user:alice"}}
	m := newConcManager(t, cfg)
	peer, identity := enrollTestPeer(t, m)
	ctx := t.Context()

	first := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:contents:read","target":"`+concRepo+`"}]}`), http.StatusOK)
	if first.Status != RequestPending || first.RequestID == "" || first.ApprovalURL == "" {
		t.Fatalf("first add = %+v, want pending with ID and URL", first)
	}

	view1, err := m.ApprovePageView(ctx, first.RequestID)
	if err != nil {
		t.Fatalf("ApprovePageView(1): %v", err)
	}

	// Second add appends to the same pending request with its own record ID and the same link.
	second := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
	if second.Status != RequestPending || second.RequestID == "" || second.RequestID == first.RequestID || second.ApprovalURL != first.ApprovalURL {
		t.Fatalf("second add = %+v, want own ID != %q and same URL %q", second, first.RequestID, first.ApprovalURL)
	}
	if len(second.Pairs) != 1 || second.Pairs[0].Permission != "sign:commit" {
		t.Fatalf("second add pairs = %+v, want single sign:commit pair", second.Pairs)
	}

	// Adding an identical duplicate pair creates its own record linked to the same pending request.
	dup := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
	if dup.RequestID == "" || dup.RequestID == first.RequestID || dup.RequestID == second.RequestID ||
		dup.ApprovalURL != first.ApprovalURL || len(dup.Pairs) != 1 || dup.Pairs[0].Permission != "sign:commit" {
		t.Fatalf("duplicate add = %+v, want own ID linked to %q with 1 pair", dup, first.ApprovalURL)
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
			body:   `{"pairs":[{"permission":"github:contents:read","target":"forbidden/repo"}]}`,
			status: http.StatusForbidden,
		},
		{
			name:   "no single approver for combined request",
			body:   `{"pairs":[{"permission":"github:issues:write","target":"` + concRepo + `"}]}`,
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
	if _, err := m.Authorize(ctx, identity, grants.Pair{Permission: "github:contents:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "example", Repo: "test-repo"}}); err != nil {
		t.Fatalf("Authorize(github:contents:read): %v", err)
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

		r2 := add("github:contents:read", concRepo)
		if r2.RequestID == r1.RequestID || r2.ApprovalURL == r1.ApprovalURL {
			t.Fatalf("after approve: got same request %q", r2.RequestID)
		}

		// 2. After decline -> new request ID and link.
		if err := m.DeclineRequest(requestNonceCtx(ctx, m, r2.RequestID), r2.RequestID, concApprover, nil); err != nil {
			t.Fatalf("DeclineRequest: %v", err)
		}
		r3 := add("github:contents:read", concRepo)
		if r3.RequestID == r2.RequestID || r3.ApprovalURL == r2.ApprovalURL {
			t.Fatalf("after decline: got same request %q", r3.RequestID)
		}

		// 3. After clear -> new request ID and link.
		cleared := controlResult[clearPendingResult](t, control(m, ctx, peer, http.MethodDelete, routeRequests, ""), http.StatusOK)
		if !slices.Equal(cleared.CanceledRequestIDs, []string{r3.RequestID}) {
			t.Fatalf("clear = %+v, want [%s]", cleared, r3.RequestID)
		}
		r4 := add("github:contents:read", concRepo)
		if r4.RequestID == r3.RequestID || r4.ApprovalURL == r3.ApprovalURL {
			t.Fatalf("after clear: got same request %q", r4.RequestID)
		}

		// 4. After expire -> new request ID and link.
		time.Sleep(requestExpiryDuration + time.Second)
		synctest.Wait()
		r5 := add("github:contents:read", concRepo)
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
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"}]}`), http.StatusOK)
		if auto.Status != RequestApproved {
			t.Fatalf("auto add = %+v, want approved", auto)
		}

		// Start a pending request and a long-poll waiter on it.
		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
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
		if _, err := m.Authorize(ctx, identity, grants.Pair{Permission: "github:contents:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "example", Repo: "auto-repo"}}); err != nil {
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
	var calls atomic.Int32
	var releaseOnce sync.Once
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(ctx context.Context, slug string) (int64, error) {
		if calls.Add(1) <= 2 {
			entered <- struct{}{}
			<-release
		}
		return githubrepo.Resolve(ctx, slug)
	}))
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()

	bodies := []string{
		`{"pairs":[{"permission":"github:contents:read","target":"acme/concurrent-a"}]}`,
		`{"pairs":[{"permission":"github:contents:write","target":"acme/concurrent-b"}]}`,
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

	if results[0].RequestID == "" || results[1].RequestID == "" || results[0].RequestID == results[1].RequestID {
		t.Fatalf("concurrent adds did not get distinct record IDs: %+v vs %+v", results[0], results[1])
	}
	if results[0].ApprovalURL == "" || results[0].ApprovalURL != results[1].ApprovalURL {
		t.Fatalf("concurrent adds returned different links: %q vs %q", results[0].ApprovalURL, results[1].ApprovalURL)
	}
	pendingID := strings.TrimPrefix(results[0].ApprovalURL, m.Config().StatusPage.EffectiveBaseURL()+"/approve/")

	page := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
	if len(page.Requests) != 2 || len(page.Requests[0].Pairs) != 1 || len(page.Requests[1].Pairs) != 1 {
		t.Fatalf("requests = %+v, want 2 records with 1 pair each", page.Requests)
	}
	view, err := m.ApprovePageView(ctx, pendingID)
	if err != nil {
		t.Fatalf("ApprovePageView: %v", err)
	}
	if len(view.PairViews) != 2 {
		t.Fatalf("approval page pair count = %d, want 2", len(view.PairViews))
	}
	approved, err := m.ApproveRequest(viewApproveCtx(ctx, view), pendingID, concApprover, nil)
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
			Pairs:    []PairInput{{Permission: "github:contents:read", Target: concRepo}},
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
			// Approve won before add: only pair 1 was granted, and add created a new pending request for sign:commit.
			if len(appRes.GrantIDs) != 1 || appRes.Pairs[0].Permission != "github:contents:read" {
				t.Fatalf("stale approval granted unreviewed pair: %+v", appRes)
			}
			if addRes.RequestID == first.RequestID || addRes.ApproveURL == first.ApproveURL {
				t.Fatalf("add after approve reused decided request: id=%q url=%q", addRes.RequestID, addRes.ApproveURL)
			}
		case errors.Is(appErr, ErrApprovalTermsChanged):
			// Add won before approve: approve was rejected and the single pending request now has both pairs.
			if addRes.RequestID == first.RequestID || addRes.ApproveURL != first.ApproveURL {
				t.Fatalf("add before approve: id=%q url=%q, want distinct record ID with same URL %q", addRes.RequestID, addRes.ApproveURL, first.ApproveURL)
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
			"staging": {Token: secret.New("test-key"), ScopeLabelKeys: []string{"env"}},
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
			writeBody := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`
			dangerBody := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:dangerous","target":"staging"}]}`
			combinedBody := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"},{"permission":"hcloud:dangerous","target":"staging"}]}`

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
						pendingID = strings.TrimPrefix(sub.ApprovalURL, m.Config().StatusPage.EffectiveBaseURL()+"/approve/")
					}
					if i == 0 && len(bodies) > 1 && sub.Status == RequestPending {
						var err error
						staleView, err = m.ApprovePageView(ctx, pendingID)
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

			writeBody := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`
			dangerBody := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:dangerous","target":"staging[env=prod]"}]}`
			firstBody, secondBody := writeBody, dangerBody
			if dangerFirst {
				firstBody, secondBody = dangerBody, writeBody
			}
			controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, firstBody), http.StatusOK)
			p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, secondBody), http.StatusBadRequest)
			if len(p.Pairs) == 0 || p.Pairs[0].Code != errcode.ConflictingScope {
				t.Fatalf("dangerFirst=%t: expected conflicting_scope, got %+v", dangerFirst, p)
			}
		}
	})

	t.Run("releasing live write invalidates pending dangerous approval digest", func(t *testing.T) {
		m := newConcManager(t, newCfg(true))
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:dangerous","target":"staging"}]}`), http.StatusOK)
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
			"staging": {Token: secret.New("test-key"), ScopeLabelKeys: []string{"env"}},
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
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging"}]}`), http.StatusOK)
		if pend.Status != RequestPending || pend.RequestID == "" {
			t.Fatalf("pending wide write = %+v", pend)
		}

		controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:dangerous","target":"staging"}]}`), http.StatusOK)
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
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
		mixed := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging"},{"permission":"hcloud:dangerous","target":"staging"}]}`), http.StatusOK)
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
			"staging": {Token: secret.New("test-key"), ScopeLabelKeys: []string{"env"}},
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

	prodWrite := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=prod]"}]}`
	devDanger := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:dangerous","target":"staging[env=dev]"}]}`
	combinedValid := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=prod]"},{"permission":"hcloud:dangerous","target":"staging[env=dev]"}]}`
	qaDanger := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:dangerous","target":"staging[env=qa]"}]}`
	combinedConflict := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=prod]"},{"permission":"hcloud:dangerous","target":"staging[env=qa]"}]}`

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
					`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)

				var lastSub submission
				for _, body := range bodies {
					lastSub = controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, body), http.StatusOK)
				}
				if !autoIncoming {
					if lastSub.Status != RequestPending || lastSub.RequestID == "" {
						t.Fatalf("%s: expected pending, got %+v", name, lastSub)
					}
					pendingID := strings.TrimPrefix(lastSub.ApprovalURL, m.Config().StatusPage.EffectiveBaseURL()+"/approve/")
					approveRequest(t, m, pendingID)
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
					`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
				for _, body := range setup {
					controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, body), http.StatusOK)
				}
				p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests, failing), http.StatusBadRequest)
				if len(p.Pairs) == 0 || p.Pairs[0].Code != errcode.ConflictingScope {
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
	cfg.Secrets["deploy"] = secretpolicy.SecretConfig{Value: secret.New("secret-val"), Raw: true}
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

		// Batch 1: held max=1 plus pending sign:commit. The history record stores
		// both outcomes (held + pending), while the pending approval unit holds only sign:commit.
		b1 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":1},{"permission":"sign:commit"}]}`), http.StatusOK)
		if b1.Status != RequestPending || b1.RequestID == "" || len(b1.Pairs) != 2 {
			t.Fatalf("batch 1 = %+v, want pending with held + pending outcomes", b1)
		}
		reqView1 := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+b1.RequestID, ""), http.StatusOK)
		if len(reqView1.Pairs) != 2 || reqView1.Pairs[0].Permission != "token:raw" || reqView1.Pairs[0].Outcome != "held" || reqView1.Pairs[0].GrantID != gr1 ||
			reqView1.Pairs[1].Permission != "sign:commit" || reqView1.Pairs[1].GrantID != "" {
			t.Fatalf("mixed record view = %+v, want held token:raw + pending sign:commit", reqView1.Pairs)
		}
		approveView1, err := m.ApprovePageView(ctx, b1.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if len(approveView1.PairViews) != 1 || approveView1.PairViews[0].Pair.Permission != "sign:commit" {
			t.Fatalf("pending approval unit stored non-pending pair: %+v", approveView1.PairViews)
		}

		// Batch 2: append manual extension token:raw=deploy with max_redemptions=5.
		b2 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":5}]}`), http.StatusOK)
		if b2.Status != RequestPending || b2.RequestID == "" || b2.RequestID == b1.RequestID || b2.ApprovalURL != b1.ApprovalURL || len(b2.Pairs) != 1 {
			t.Fatalf("batch 2 = %+v, want own ID != %q linked to %q with 1 pair", b2, b1.RequestID, b1.ApprovalURL)
		}
		if b2.Pairs[0].GrantID != "" || b2.Pairs[0].Permission != "token:raw" || b2.Pairs[0].Outcome != "extension" || b2.Pairs[0].MaxRedemptions != 5 {
			t.Fatalf("batch 2 pair = %+v, want pending extension max=5", b2.Pairs[0])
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
		reqView2 := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+b2.RequestID, ""), http.StatusOK)
		if len(reqView2.Pairs) != 1 || reqView2.Pairs[0].Permission != "token:raw" || reqView2.Pairs[0].GrantID == "" ||
			reqView2.Pairs[0].GrantID == gr1 || reqView2.Pairs[0].MaxRedemptions != 5 || reqView2.Pairs[0].Outcome != "extension" {
			t.Fatalf("approved b2 record view = %+v, want new max=5 grant with extension outcome", reqView2.Pairs)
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
		// entry with its own ID, grants max=1, and updates live extension coverage on the approval page.
		b2 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","max_redemptions":1}]}`), http.StatusOK)
		if b2.Status != RequestApproved || b2.RequestID == "" || b2.RequestID == b1.RequestID || b2.ApprovalURL != "" {
			t.Fatalf("batch 2 = %+v, want approved with own ID != %q and no link", b2, b1.RequestID)
		}
		if len(b2.Pairs) != 1 || b2.Pairs[0].Permission != "token:raw" || b2.Pairs[0].GrantID == "" || b2.Pairs[0].Outcome != "new" || b2.Pairs[0].MaxRedemptions != 1 {
			t.Fatalf("batch 2 outcomes = %+v, want single newly granted max=1", b2.Pairs)
		}
		approveView, err := m.ApprovePageView(ctx, b1.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if len(approveView.PairViews) != 1 || !approveView.PairViews[0].Extension || approveView.PairViews[0].RemainingRedemptions == nil || *approveView.PairViews[0].RemainingRedemptions != 1 {
			t.Fatalf("approve page after auto add = %+v, want extension with 1 remaining", approveView.PairViews)
		}
		pendView := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+b1.RequestID, ""), http.StatusOK)
		if pendView.Status != RequestPending || len(pendView.Pairs) != 1 || pendView.Pairs[0].Outcome != "new" || pendView.Pairs[0].MaxRedemptions != 5 ||
			pendView.Pairs[0].RemainingRedemptions == nil || *pendView.Pairs[0].RemainingRedemptions != 1 {
			t.Fatalf("pending record view after auto add = %+v, want add-time outcome=new and live remaining=1", pendView)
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
			`{"pairs":[{"permission":"github:contents:read","target":"`+concRepo+`"}]}`), http.StatusOK)
		for _, p := range appended.Pairs {
			if p.Permission == "token:raw" {
				t.Fatalf("spent grant leaked into appended pending response: %+v", appended.Pairs)
			}
		}
		// Original approved record and mixed held record now report remaining_redemptions == nil (grant spent/revoked).
		page := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
		if len(page.Requests) != 3 || page.Requests[1].Pairs[0].RemainingRedemptions != nil || page.Requests[2].Pairs[0].RemainingRedemptions != nil {
			t.Fatalf("spent auto-grant record still reported remaining budget: %+v", page.Requests)
		}
	})

	t.Run("spending raw redemption invalidates pending extension digest and updates status", func(t *testing.T) {
		cfg3 := concConfig(t)
		cfg3.Secrets["deploy"] = secretpolicy.SecretConfig{Value: secret.New("secret-val"), Raw: true}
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
			if status.Pairs[0].Outcome != "extension" {
				t.Fatalf("status outcome = %q, want add-time extension", status.Pairs[0].Outcome)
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
		`{"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
	if autoAdd.Status != RequestApproved || autoAdd.RequestID == "" || autoAdd.RequestID == pend.RequestID || autoAdd.ApprovalURL != "" {
		t.Fatalf("auto-only add while pending = %+v, want approved with own ID != %q and no link", autoAdd, pend.RequestID)
	}
	if len(autoAdd.Pairs) != 1 || autoAdd.Pairs[0].Permission != "github:contents:read" || autoAdd.Pairs[0].Target != concAutoRepo || autoAdd.Pairs[0].GrantID == "" || autoAdd.Pairs[0].Outcome != "new" {
		t.Fatalf("auto-only add outcomes = %+v, want single newly granted auto-repo", autoAdd.Pairs)
	}
	autoGrantID := autoAdd.Pairs[0].GrantID
	if _, err := m.Authorize(ctx, identity, grants.Pair{Permission: "github:contents:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "example", Repo: "auto-repo"}}); err != nil {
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
		`{"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
	if heldAdd.Status != RequestApproved || heldAdd.RequestID == "" || heldAdd.RequestID == pend.RequestID || heldAdd.RequestID == autoAdd.RequestID || heldAdd.ApprovalURL != "" {
		t.Fatalf("held-only add while pending = %+v, want approved with distinct ID and no link", heldAdd)
	}
	if len(heldAdd.Pairs) != 1 || heldAdd.Pairs[0].Permission != "github:contents:read" || heldAdd.Pairs[0].GrantID != autoGrantID || heldAdd.Pairs[0].Outcome != "held" {
		t.Fatalf("held-only add outcomes = %+v, want single held auto-repo", heldAdd.Pairs)
	}

	page = controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
	if len(page.Requests) != 3 ||
		page.Requests[0].RequestID != heldAdd.RequestID || page.Requests[0].Status != RequestApproved ||
		page.Requests[1].RequestID != autoAdd.RequestID || page.Requests[1].Status != RequestApproved ||
		page.Requests[2].RequestID != pend.RequestID || page.Requests[2].Status != RequestPending {
		t.Fatalf("requests after held-only add = %+v, want [%s, %s, %s]", page.Requests, heldAdd.RequestID, autoAdd.RequestID, pend.RequestID)
	}

	// A subsequent manual add appends to the existing pending request and creates
	// its own newest history record linked to that pending request.
	manualAppend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:contents:read","target":"`+concRepo+`"}]}`), http.StatusOK)
	if manualAppend.Status != RequestPending || manualAppend.RequestID == "" ||
		manualAppend.RequestID == pend.RequestID || manualAppend.ApprovalURL != pend.ApprovalURL ||
		len(manualAppend.Pairs) != 1 || manualAppend.Pairs[0].Permission != "github:contents:read" {
		t.Fatalf("manual append = %+v, want own ID != %q linked to %q with 1 pair", manualAppend, pend.RequestID, pend.ApprovalURL)
	}
	page = controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
	if len(page.Requests) != 4 ||
		page.Requests[0].RequestID != manualAppend.RequestID || page.Requests[0].Status != RequestPending || len(page.Requests[0].Pairs) != 1 ||
		page.Requests[1].RequestID != heldAdd.RequestID ||
		page.Requests[2].RequestID != autoAdd.RequestID ||
		page.Requests[3].RequestID != pend.RequestID || page.Requests[3].Status != RequestPending || len(page.Requests[3].Pairs) != 1 {
		t.Fatalf("requests after manual append = %+v, want [%s pending, %s, %s, %s pending]", page.Requests, manualAppend.RequestID, heldAdd.RequestID, autoAdd.RequestID, pend.RequestID)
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
		`{"pairs":[{"permission":"github:contents:read","target":"`+concRepo+`"}]}`), http.StatusOK)
	if first.Status != RequestPending || len(first.Pairs) != 1 || first.Pairs[0].RepoID != 11 {
		t.Fatalf("first add = %+v, want pending with repo_id=11", first)
	}

	// Repository identity changes on GitHub for the same slug.
	repoID = 22

	// Go API returns typed *RepositoryIdentityChangedError.
	_, err := m.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: concRepo}},
	})
	var changed *RepositoryIdentityChangedError
	if !errors.As(err, &changed) {
		t.Fatalf("RequestAccess err = %v, want *RepositoryIdentityChangedError", err)
	}
	if changed.Repository != concRepo || changed.ExpectedID != 11 || changed.ActualID != 22 || !changed.Pending {
		t.Fatalf("RepositoryIdentityChangedError = %+v, want repo=%q expected=11 actual=22 for the pending request", changed, concRepo)
	}

	// HTTP API refuses with 409 pending_repository_identity_changed (the
	// binding is the pending request's: bx clear releases it, there is no
	// grant to remove) and installs no auto-grants from the same batch.
	problem := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"},{"permission":"github:contents:write","target":"`+concRepo+`"}]}`), http.StatusConflict)
	if problem.Code != errcode.PendingRepoChanged || !strings.Contains(problem.Message, `"bx clear"`) || strings.Contains(problem.Message, `"bx rm"`) {
		t.Fatalf("HTTP error = %q %q, want pending_repository_identity_changed advising bx clear", problem.Code, problem.Message)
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
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"},{"permission":"sign:commit"}]}`), http.StatusOK)
	if first.Status != RequestPending || len(first.Pairs) != 2 || first.Pairs[0].RepoID != 11 {
		t.Fatalf("first add = %+v, want auto-granted repo_id=11 and pending sign:commit", first)
	}

	// Repository identity changes on GitHub for the auto-granted slug.
	repoID = 22

	_, err := m.RequestAccess(ctx, RequestAccessInput{
		Lifetime: "default",
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: concAutoRepo}},
	})
	var changed *RepositoryIdentityChangedError
	if !errors.As(err, &changed) {
		t.Fatalf("RequestAccess err = %v, want *RepositoryIdentityChangedError", err)
	}
	if changed.Repository != concAutoRepo || changed.ExpectedID != 11 || changed.ActualID != 22 || changed.Pending {
		t.Fatalf("RepositoryIdentityChangedError = %+v, want repo=%q expected=11 actual=22 for the live grant", changed, concAutoRepo)
	}

	problem := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:write","target":"`+concAutoRepo+`"}]}`), http.StatusConflict)
	if problem.Code != errcode.RepositoryIdentityChanged {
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
		`{"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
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
		`{"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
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
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
	if auto.Status != RequestApproved || len(auto.Pairs) != 1 || auto.Pairs[0].GrantID == "" {
		t.Fatalf("auto grant = %+v", auto)
	}
	pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
	if pend.Status != RequestPending || pend.RequestID == "" {
		t.Fatalf("pending request = %+v", pend)
	}

	rel := controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)
	if !slices.Equal(rel.ReleasedGrantIDs, []string{auto.Pairs[0].GrantID}) {
		t.Fatalf("release --all = %+v, want grant released", rel)
	}

	// Auto grant is gone, pending request is still pending and approvable.
	if caps, err := m.Capabilities(ctx, identity); err != nil || len(caps.LiveGrants) != 0 {
		t.Fatalf("released grant still live: %+v, %v", caps, err)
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
			cfg := concConfig(t)
			cfg.Tokenize.EncryptionKey = enrolled.TokenizeKey
			m := newConcManager(t, cfg)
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
		Value:        secret.New("secret-value"),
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
	cfg.Secrets["deploy"] = secretpolicy.SecretConfig{Value: secret.New("secret-val"), Raw: true}
	cfg.CredentialGroups["raw-auto"] = []string{"token:raw deploy"}
	cfg.Access["raw-auto"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(5))}
	m := newConcManager(t, cfg)
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()

	// Acquire live grants with broader/longer terms than the subsequent held-only add.
	initial := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`","lifetime":"never","refresh":false},{"permission":"token:raw","target":"deploy","lifetime":"2h","refresh":false,"max_redemptions":5}]}`), http.StatusOK)
	if initial.Status != RequestApproved || len(initial.Pairs) != 2 {
		t.Fatalf("initial auto add = %+v", initial)
	}

	// Held-only add submits shorter lifetime, refresh=true, and smaller max_redemptions.
	held := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`","lifetime":"30m","refresh":true},{"permission":"token:raw","target":"deploy","lifetime":"30m","refresh":false,"max_redemptions":2}]}`), http.StatusOK)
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
		if raw.Outcome != "held" || raw.Lifetime != "2h" || raw.AccessDuration != "2h" || raw.Refresh || raw.MaxRedemptions != 5 {
			t.Fatalf("%s: raw held history = %+v, want lifetime=2h refresh=false max_redemptions=5", phase, raw)
		}
	}

	assertHeldHistory("before release")

	// Release all live grants (bx rm --all): history must still report the effective terms that satisfied the add.
	controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)

	assertHeldHistory("after release")
}

func TestPreExistingPendingHetznerConflictDoesNotBlameUnrelatedPairs(t *testing.T) {
	cfg := concConfig(t)
	cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
		"staging": {Token: secret.New("test-key"), ScopeLabelKeys: []string{"env"}},
		"other":   {Token: secret.New("test-key"), ScopeLabelKeys: []string{"env"}},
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
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"},{"permission":"hcloud:write","target":"staging[env=prod]"}]}`), http.StatusOK)
	pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:dangerous","target":"staging[env=dev]"}]}`), http.StatusOK)
	if pend.Status != RequestPending {
		t.Fatalf("pending dangerous = %+v", pend)
	}
	controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease,
		`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)

	// Unrelated auto github:contents:read must succeed without conflicting_scope.
	autoGH := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"}]}`), http.StatusOK)
	if autoGH.Status != RequestApproved || len(autoGH.Pairs) != 1 || autoGH.Pairs[0].GrantID == "" {
		t.Fatalf("auto github:contents:read under pre-existing Hetzner conflict = %+v", autoGH)
	}

	// Unrelated manual github:contents:read, hcloud:read, and write on another project must succeed.
	manualGH := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"`+concRepo+`"}]}`), http.StatusOK)
	if manualGH.Status != RequestPending {
		t.Fatalf("manual github:contents:read under pre-existing Hetzner conflict = %+v", manualGH)
	}
	readHC := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:read","target":"staging"}]}`), http.StatusOK)
	if readHC.Status != RequestApproved {
		t.Fatalf("hcloud:read under pre-existing Hetzner conflict = %+v", readHC)
	}
	otherWrite := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"other[env=qa]"}]}`), http.StatusOK)
	if otherWrite.Status != RequestApproved {
		t.Fatalf("other project hcloud:write under pre-existing Hetzner conflict = %+v", otherWrite)
	}

	// Mixed batch with github:contents:read + conflicting hcloud:write on staging blames only index 1.
	mixedConflict := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"},{"permission":"hcloud:write","target":"staging[env=qa]"}]}`), http.StatusBadRequest)
	if len(mixedConflict.Pairs) != 1 || mixedConflict.Pairs[0].Index != 1 || mixedConflict.Pairs[0].Code != errcode.ConflictingScope {
		t.Fatalf("mixed batch conflict = %+v, want single conflicting_scope on index 1 only", mixedConflict)
	}

	// Adding the matching write scope resolves the conflict and succeeds.
	resolved := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
	if resolved.Status != RequestApproved {
		t.Fatalf("resolving hcloud:write = %+v", resolved)
	}
}

func TestImmutableAddHistoryStablePaginationAndMixedAdd(t *testing.T) {
	t.Run("pending auto append yields three records with stable limit=1 pagination and wait", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m := newConcManager(t, concConfig(t))
			peer, _ := enrollTestPeer(t, m)
			ctx := t.Context()

			r1 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
				`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
			if r1.Status != RequestPending || r1.RequestID == "" || r1.ApprovalURL == "" || len(r1.Pairs) != 1 {
				t.Fatalf("r1 = %+v", r1)
			}
			r2 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
				`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"}]}`), http.StatusOK)
			if r2.Status != RequestApproved || r2.RequestID == "" || r2.RequestID == r1.RequestID || r2.ApprovalURL != "" {
				t.Fatalf("r2 = %+v", r2)
			}

			// Start limit=1 pagination BEFORE the manual append.
			p1 := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests+"?limit=1", ""), http.StatusOK)
			if len(p1.Requests) != 1 || p1.Requests[0].RequestID != r2.RequestID || p1.NextCursor == "" {
				t.Fatalf("page 1 before append = %+v, want [%s] with next_cursor", p1, r2.RequestID)
			}

			// Manual append creates a 3rd immutable record linked to r1's pending request.
			r3 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
				`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"`+concRepo+`"}]}`), http.StatusOK)
			if r3.Status != RequestPending || r3.RequestID == "" || r3.RequestID == r1.RequestID || r3.RequestID == r2.RequestID ||
				r3.ApprovalURL != r1.ApprovalURL || len(r3.Pairs) != 1 || r3.Pairs[0].Permission != "github:contents:read" {
				t.Fatalf("r3 = %+v, want distinct ID linked to %q with 1 pair", r3, r1.ApprovalURL)
			}

			// Continuing pagination with the pre-append cursor must yield r1 cleanly (no skip, no dup).
			p2 := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests+"?limit=1&cursor="+p1.NextCursor, ""), http.StatusOK)
			if len(p2.Requests) != 1 || p2.Requests[0].RequestID != r1.RequestID || p2.NextCursor != "" {
				t.Fatalf("page 2 across append = %+v, want [%s] with empty next_cursor", p2, r1.RequestID)
			}

			// Full fresh limit=1 walk returns all 3 records newest-first: [r3, r2, r1].
			var walked []string
			cursor := ""
			for {
				path := routeRequests + "?limit=1"
				if cursor != "" {
					path += "&cursor=" + cursor
				}
				pg := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, path, ""), http.StatusOK)
				if len(pg.Requests) != 1 {
					t.Fatalf("fresh walk page = %+v, want 1 record", pg)
				}
				walked = append(walked, pg.Requests[0].RequestID)
				if pg.NextCursor == "" {
					break
				}
				cursor = pg.NextCursor
			}
			wantWalk := []string{r3.RequestID, r2.RequestID, r1.RequestID}
			if !slices.Equal(walked, wantWalk) {
				t.Fatalf("fresh limit=1 walk = %v, want %v", walked, wantWalk)
			}

			// Waiting on the appended record ID blocks on the linked pending request and wakes on approval.
			waiter := make(chan *httptest.ResponseRecorder, 1)
			go func() {
				waiter <- control(m, ctx, peer, http.MethodGet, routeRequests+"/"+r3.RequestID+"?wait=60", "")
			}()
			synctest.Wait()

			approveRequest(t, m, r1.RequestID)
			waited := controlResult[requestView](t, <-waiter, http.StatusOK)
			if waited.RequestID != r3.RequestID || waited.Status != RequestApproved ||
				len(waited.Pairs) != 1 || waited.Pairs[0].Permission != "github:contents:read" || waited.Pairs[0].GrantID == "" {
				t.Fatalf("waited r3 view = %+v, want approved with grant_id", waited)
			}
			v1 := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+r1.RequestID, ""), http.StatusOK)
			if v1.Status != RequestApproved || len(v1.Pairs) != 1 || v1.Pairs[0].Permission != "sign:commit" || v1.Pairs[0].GrantID == "" {
				t.Fatalf("r1 view after approve = %+v, want approved sign:commit with grant_id", v1)
			}
		})
	})

	t.Run("mixed add on existing pending request keeps own ID and records auto plus linked pending pairs", func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		first := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
		mixed := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"},{"permission":"github:contents:read","target":"`+concRepo+`"}]}`), http.StatusOK)
		if mixed.Status != RequestPending || mixed.RequestID == "" || mixed.RequestID == first.RequestID ||
			mixed.ApprovalURL != first.ApprovalURL || len(mixed.Pairs) != 2 {
			t.Fatalf("mixed append = %+v, want own ID != %q linked to %q with 2 pairs", mixed, first.RequestID, first.ApprovalURL)
		}
		if mixed.Pairs[0].GrantID == "" || mixed.Pairs[0].Outcome != "new" ||
			mixed.Pairs[1].GrantID != "" || mixed.Pairs[1].Outcome != "new" {
			t.Fatalf("mixed pairs = %+v, want [auto granted, manual pending]", mixed.Pairs)
		}

		// Record view shows both auto outcome and linked pending pair.
		view := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+mixed.RequestID, ""), http.StatusOK)
		if view.Status != RequestPending || view.ApprovalURL != first.ApprovalURL || len(view.Pairs) != 2 ||
			view.Pairs[0].GrantID != mixed.Pairs[0].GrantID || view.Pairs[1].GrantID != "" {
			t.Fatalf("mixed record view while pending = %+v", view)
		}

		// Clearing the pending request cancels the linked status while preserving the auto pair's grant_id.
		controlResult[clearPendingResult](t, control(m, ctx, peer, http.MethodDelete, routeRequests, ""), http.StatusOK)
		afterClear := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+mixed.RequestID, ""), http.StatusOK)
		if afterClear.Status != RequestCanceled || afterClear.ApprovalURL != "" || len(afterClear.Pairs) != 2 ||
			afterClear.Pairs[0].GrantID != mixed.Pairs[0].GrantID || afterClear.Pairs[1].GrantID != "" {
			t.Fatalf("mixed record view after clear = %+v", afterClear)
		}
	})
}

func TestPendingExtensionOutcomePreservedOnTerminalTransitions(t *testing.T) {
	for _, action := range []string{"clear", "decline", "expire"} {
		t.Run(action, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				// The request must expire while the extended grant is live.
				cfg := concConfig(t)
				window := config.Lifetime(15 * time.Minute)
				cfg.Requests.Expiry = &window
				m := newConcManager(t, cfg)
				peer, _ := enrollTestPeer(t, m)
				ctx := t.Context()

				// Create an initial 30m live manual grant, then request a 2h pending extension.
				initial := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
					`{"pairs":[{"permission":"github:contents:read","target":"`+concRepo+`","lifetime":"30m","refresh":false}]}`), http.StatusOK)
				approveRequest(t, m, initial.RequestID)

				ext := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
					`{"pairs":[{"permission":"github:contents:read","target":"`+concRepo+`","lifetime":"2h","refresh":false}]}`), http.StatusOK)
				if ext.Status != RequestPending || len(ext.Pairs) != 1 || ext.Pairs[0].Outcome != "extension" {
					t.Fatalf("pending extension = %+v, want pending extension", ext)
				}

				var wantState RequestState
				switch action {
				case "clear":
					wantState = RequestCanceled
					controlResult[clearPendingResult](t, control(m, ctx, peer, http.MethodDelete, routeRequests, ""), http.StatusOK)
				case "decline":
					wantState = RequestDeclined
					if err := m.DeclineRequest(requestNonceCtx(ctx, m, ext.RequestID), ext.RequestID, concApprover, nil); err != nil {
						t.Fatalf("DeclineRequest: %v", err)
					}
				case "expire":
					wantState = RequestExpired
					time.Sleep(window.Std() + time.Second)
					synctest.Wait()
				}

				recView := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+ext.RequestID, ""), http.StatusOK)
				if recView.Status != wantState || len(recView.Pairs) != 1 || recView.Pairs[0].Outcome != "extension" {
					t.Fatalf("after %s: record view = %+v, want status=%s outcome=extension", action, recView, wantState)
				}
				approveView, err := m.ApprovePageView(ctx, ext.RequestID)
				if err != nil {
					t.Fatalf("ApprovePageView after %s: %v", action, err)
				}
				if approveView.State != wantState || len(approveView.PairViews) != 1 || !approveView.PairViews[0].Extension {
					t.Fatalf("after %s: ApprovePageView = %+v, want state=%s Extension=true", action, approveView, wantState)
				}
			})
		})
	}
}

func TestPendingRecordNotEvictedAndWaiterSurvivesLaterAdds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
		if pend.Status != RequestPending || pend.RequestID == "" {
			t.Fatalf("pending add = %+v", pend)
		}

		waiter := make(chan *httptest.ResponseRecorder, 1)
		go func() {
			waiter <- control(m, ctx, peer, http.MethodGet, routeRequests+"/"+pend.RequestID+"?wait=60", "")
		}()
		synctest.Wait()

		// Issue more than maxTerminalPerIdentity later auto/held adds while pend is pending.
		for range maxTerminalPerIdentity + 4 {
			auto := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
				`{"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"}]}`), http.StatusOK)
			if auto.Status != RequestApproved {
				t.Fatalf("auto add = %+v", auto)
			}
		}

		// The pending record must still be retrievable by ID.
		stillPending := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+pend.RequestID, ""), http.StatusOK)
		if stillPending.Status != RequestPending || stillPending.RequestID != pend.RequestID {
			t.Fatalf("pending record after 132 adds = %+v, want pending %s", stillPending, pend.RequestID)
		}

		// Approving the pending unit wakes the waiter with 200 approved (never 404).
		approveRequest(t, m, pend.RequestID)
		waited := controlResult[requestView](t, <-waiter, http.StatusOK)
		if waited.RequestID != pend.RequestID || waited.Status != RequestApproved ||
			len(waited.Pairs) != 1 || waited.Pairs[0].Permission != "sign:commit" || waited.Pairs[0].GrantID == "" {
			t.Fatalf("waiter after 132 adds + approve = %+v, want approved sign:commit with grant_id", waited)
		}
	})
}

func TestNewestRecordNotEvictedByGraceOrCapacity(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t), WithSweeperInterval(time.Minute))
		peer, _ := enrollTestPeer(t, m)
		peerOther, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
		if pend.Status != RequestPending {
			t.Fatalf("pending add = %+v", pend)
		}

		auto := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"}]}`), http.StatusOK)
		if auto.Status != RequestApproved || auto.RequestID == "" {
			t.Fatalf("auto add = %+v", auto)
		}

		// Advance past terminalGrace (5m01s) while the older manual add is still pending.
		time.Sleep(defaultTerminalRequestGrace + time.Second)
		synctest.Wait()

		// limit=1 (used by bx wait) must still select the newest auto record, not the older pending add.
		page := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests+"?limit=1", ""), http.StatusOK)
		if len(page.Requests) != 1 || page.Requests[0].RequestID != auto.RequestID || page.Requests[0].Status != RequestApproved {
			t.Fatalf("after grace: limit=1 = %+v, want newest approved %s (not older pending %s)", page, auto.RequestID, pend.RequestID)
		}

		// Capacity pressure on the same client/global lists must not evict peer's newest record either.
		for range maxTerminalPerIdentity + 4 {
			other := controlResult[submission](t, control(m, ctx, peerOther, http.MethodPost, routeRequests,
				`{"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"}]}`), http.StatusOK)
			if other.Status != RequestApproved {
				t.Fatalf("other auto add = %+v", other)
			}
		}
		page = controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests+"?limit=1", ""), http.StatusOK)
		if len(page.Requests) != 1 || page.Requests[0].RequestID != auto.RequestID || page.Requests[0].Status != RequestApproved {
			t.Fatalf("after capacity pressure: limit=1 = %+v, want newest approved %s", page, auto.RequestID)
		}
	})
}

func TestHeldHetznerWriteAllowedWithPreExistingPendingConflict(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := concConfig(t)
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
			"staging": {Token: secret.New("test-key"), ScopeLabelKeys: []string{"env"}},
		}
		cfg.CredentialGroups["hetzner-auto"] = []string{"hcloud:write staging*"}
		cfg.Access["hetzner-auto"] = &config.AccessEntry{None: true}
		cfg.CredentialGroups["hetzner-manual"] = []string{"hcloud:dangerous staging*"}
		cfg.Access["hetzner-manual"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}

		m := newConcManager(t, cfg)
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		// Seed live dev + prod writes, pend dev dangerous, then remove dev write so
		// only live prod write remains alongside pending dev dangerous.
		initial := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"},{"permission":"hcloud:write","target":"staging[env=prod]"}]}`), http.StatusOK)
		prodGrantID := initial.Pairs[1].GrantID
		if prodGrantID == "" {
			t.Fatalf("initial writes = %+v", initial)
		}
		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:dangerous","target":"staging[env=dev]"}]}`), http.StatusOK)
		if pend.Status != RequestPending {
			t.Fatalf("pending dangerous = %+v", pend)
		}
		controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease,
			`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)

		// Re-adding the already-held prod write must return 200 held, not 400 conflicting_scope.
		readd := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=prod]"}]}`), http.StatusOK)
		if readd.Status != RequestApproved || len(readd.Pairs) != 1 || readd.Pairs[0].Outcome != "held" || readd.Pairs[0].GrantID != prodGrantID {
			t.Fatalf("re-adding held prod write = %+v, want approved held %s", readd, prodGrantID)
		}

		// Same held prod write paired with a GitHub evidence lookup (exercising preflight too) must also succeed.
		mixedHeld := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"hcloud:write","target":"staging[env=prod]"},{"permission":"github:contents:read","target":"`+concAutoRepo+`"}]}`), http.StatusOK)
		if mixedHeld.Status != RequestApproved || len(mixedHeld.Pairs) != 2 || mixedHeld.Pairs[0].Outcome != "held" || mixedHeld.Pairs[0].GrantID != prodGrantID {
			t.Fatalf("mixed held prod write + github:contents:read = %+v, want approved with held %s", mixedHeld, prodGrantID)
		}
	})
}

func TestApprovedMixedHistoryExposesPairDisposition(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := concConfig(t)
		cfg.Secrets["auto-raw"] = secretpolicy.SecretConfig{Value: secret.New("val"), Raw: true}
		cfg.CredentialGroups["raw-auto"] = []string{"token:raw auto-raw"}
		cfg.Access["raw-auto"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(5))}
		m := newConcManager(t, cfg)
		peer, _ := enrollTestPeer(t, m)
		ctx := t.Context()

		// Hold github:contents:read concAutoRepo first so it is classified as "held" in the mixed add.
		seed := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"}]}`), http.StatusOK)
		if seed.Status != RequestApproved || len(seed.Pairs) != 1 || seed.Pairs[0].Disposition != "granted_now" {
			t.Fatalf("seed add = %+v, want granted_now", seed)
		}

		// Mixed add with held + auto-granted + manual-pending pairs.
		mixed := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"},{"permission":"token:raw","target":"auto-raw","lifetime":"1h","refresh":false,"max_redemptions":1},{"permission":"github:contents:read","target":"`+concRepo+`"}]}`), http.StatusOK)
		if mixed.Status != RequestPending || len(mixed.Pairs) != 3 {
			t.Fatalf("mixed add = %+v", mixed)
		}

		// Approve the pending unit; after approval all three pairs have grant_ids,
		// and disposition still identifies which pair was held, granted_now, or sent_for_approval.
		approveRequest(t, m, mixed.RequestID)

		view := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+mixed.RequestID, ""), http.StatusOK)
		if view.Status != RequestApproved || len(view.Pairs) != 3 {
			t.Fatalf("approved mixed view = %+v", view)
		}
		want := []struct {
			perm        string
			outcome     PairOutcome
			disposition Disposition
		}{
			{"github:contents:read", PairOutcomeHeld, DispositionHeld},
			{"token:raw", PairOutcomeNew, DispositionGrantedNow},
			{"github:contents:read", PairOutcomeNew, DispositionSentForApproval},
		}
		for i, w := range want {
			got := view.Pairs[i]
			if got.Permission != w.perm || got.Outcome != w.outcome || got.Disposition != w.disposition || got.GrantID == "" {
				t.Fatalf("pair[%d] = %+v, want perm=%s outcome=%s disposition=%s with grant_id", i, got, w.perm, w.outcome, w.disposition)
			}
		}
	})
}

func TestWaitAcrossPollBoundaryAfterFIFOEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, _ := enrollTestPeer(t, m)
		add := func(body string) submission {
			return controlResult[submission](t, control(m, t.Context(), peer, http.MethodPost, routeRequests, body), http.StatusOK)
		}
		first := add(`{"pairs":[{"permission":"sign:commit"}]}`)
		auto := `{"pairs":[{"permission":"github:contents:read","target":"` + concAutoRepo + `"}]}`
		for range maxTerminalPerIdentity {
			add(auto)
		}
		view := controlResult[requestView](t, control(m, t.Context(), peer, http.MethodGet, routeRequests+"/"+first.RequestID+"?wait=1", ""), http.StatusOK)
		if view.Status != RequestPending {
			t.Fatalf("poll before approve = %+v, want pending", view)
		}
		approveRequest(t, m, first.RequestID)
		add(auto)
		view = controlResult[requestView](t, control(m, t.Context(), peer, http.MethodGet, routeRequests+"/"+first.RequestID+"?wait=1", ""), http.StatusOK)
		if view.Status != RequestApproved {
			t.Fatalf("poll after approve + intervening add = %+v, want approved", view)
		}
	})
}

func TestPendingUnitWaitRouteSurvivesFIFOEviction(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, _ := enrollTestPeer(t, m)
		add := func(body string) submission {
			return controlResult[submission](t, control(m, t.Context(), peer, http.MethodPost, routeRequests, body), http.StatusOK)
		}
		first := add(`{"pairs":[{"permission":"sign:commit"}]}`)
		if first.PendingID != first.RequestID {
			t.Fatalf("first add pending_id = %q, want %q", first.PendingID, first.RequestID)
		}
		appended := add(`{"pairs":[{"permission":"github:contents:read","target":"` + concRepo + `"}]}`)
		if appended.RequestID == first.RequestID || appended.PendingID != first.PendingID {
			t.Fatalf("appended add = %+v, want distinct request_id with pending_id=%q", appended, first.PendingID)
		}
		selected := controlResult[requestView](t, control(m, t.Context(), peer, http.MethodGet, routeRequests+"/"+appended.RequestID, ""), http.StatusOK)
		path := routePendingRequests + "/" + selected.PendingID + "?generation=" + selected.PendingGeneration + "&wait=1"
		// Evict both records from the FIFO via 128 auto adds.
		auto := `{"pairs":[{"permission":"github:contents:read","target":"` + concAutoRepo + `"}]}`
		for range maxTerminalPerIdentity {
			add(auto)
		}
		// The appended record was evicted from FIFO (404), but waiting on pending_id works across poll boundaries.
		controlProblem(t, control(m, t.Context(), peer, http.MethodGet, routeRequests+"/"+appended.RequestID, ""), http.StatusNotFound)
		view := controlResult[requestView](t, control(m, t.Context(), peer, http.MethodGet, path, ""), http.StatusOK)
		if view.Status != RequestPending || view.PendingID != first.PendingID || len(view.Pairs) != 2 {
			t.Fatalf("pending unit poll before approve = %+v, want pending with 2 pairs", view)
		}
		approveRequest(t, m, appended.PendingID)
		add(auto)
		view = controlResult[requestView](t, control(m, t.Context(), peer, http.MethodGet, path, ""), http.StatusOK)
		if view.Status != RequestApproved || view.PendingID != first.PendingID || len(view.Pairs) != 2 {
			t.Fatalf("pending unit poll after approve = %+v, want approved with 2 pairs", view)
		}
	})
}

func TestRejectedAddLeavesHistoryUnchanged(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cfg := enrolled.Config(t, concConfig(t), time.Now())
		for key, client := range cfg.Clients {
			client.MaxSessions = 1
			cfg.Clients[key] = client
		}
		m, err := NewUnlocked(cfg, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { m.Close() })
		_, a := enrollTestPeer(t, m)
		_, b := enrollTestPeer(t, m)
		args := RequestAccessInput{Identity: a, Pairs: []PairInput{{Permission: "sign:commit"}}}
		old, err := m.RequestAccess(t.Context(), args)
		if err != nil {
			t.Fatal(err)
		}
		if err = m.DeclineRequest(requestNonceCtx(t.Context(), m, old.RequestID), old.RequestID, concApprover, nil); err != nil {
			t.Fatal(err)
		}
		args.Identity = b
		if _, err = m.RequestAccess(t.Context(), args); err != nil {
			t.Fatal(err)
		}
		time.Sleep(defaultTerminalRequestGrace + time.Second)
		m.core.mu.Lock()
		m.core.newRequestID = func() (string, error) { return old.RequestID, nil }
		m.core.mu.Unlock()
		args.Identity = a
		if _, err = m.RequestAccess(t.Context(), args); !errors.Is(err, ErrActiveIdentityLimit) {
			t.Fatalf("expected session limit: %v", err)
		}
		page, err := m.core.listRequests(t.Context(), a, 1, "")
		if err != nil || len(page.Requests) != 1 || page.Requests[0].RequestID != old.RequestID {
			t.Fatalf("failed add removed previous newest record: %+v %v", page, err)
		}
	})
}

func TestHistoryHardCapsWithRepeatedAppendsAndManyIdentities(t *testing.T) {
	t.Run("repeated_appends_capped_at_128", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m := newConcManager(t, concConfig(t))
			peer, owner := enrollTestPeer(t, m)
			for range maxTerminalPerIdentity + 16 {
				sub := controlResult[submission](t, control(m, t.Context(), peer, http.MethodPost, routeRequests,
					`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
				if sub.Status != RequestPending {
					t.Fatalf("append status = %+v, want pending", sub)
				}
			}
			m.core.mu.Lock()
			perID := m.core.recordsByIdentity[owner.ID()].Len()
			total := m.core.records.Len()
			m.core.mu.Unlock()
			if perID != maxTerminalPerIdentity || total != maxTerminalPerIdentity {
				t.Fatalf("repeated appends retained perID=%d total=%d, want hard cap %d", perID, total, maxTerminalPerIdentity)
			}
		})
	})

	t.Run("many_identities_never_add_again_capped_globally", func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		core := m.core
		core.mu.Lock()
		defer core.mu.Unlock()
		now := core.now().UTC()
		for i := range maxTerminalRequests + 128 {
			rec := &requestRecord{
				id:          fmt.Sprintf("r%07d", i),
				seq:         uint64(i + 1),
				principalID: fmt.Sprintf("principal-%d", i),
				client:      enrolled.Client,
				createdAt:   now,
			}
			core.retainRecordLocked(rec)
		}
		if got := core.records.Len(); got != maxTerminalRequests {
			t.Fatalf("global FIFO retained %d records across distinct identities, want hard cap %d", got, maxTerminalRequests)
		}
		if got := len(core.recordsByID); got != maxTerminalRequests {
			t.Fatalf("recordsByID retained %d entries, want %d", got, maxTerminalRequests)
		}
	})
}

func TestRevokedAndExpiredIdentityDeletesHistory(t *testing.T) {
	t.Run("revoked_identity", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			m := newConcManager(t, concConfig(t))
			peer, owner := enrollTestPeer(t, m)
			ctx := t.Context()

			auto := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
				`{"pairs":[{"permission":"github:contents:read","target":"`+concAutoRepo+`"}]}`), http.StatusOK)
			pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
				`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
			if auto.Status != RequestApproved || pend.Status != RequestPending {
				t.Fatalf("unexpected adds: auto=%+v pend=%+v", auto, pend)
			}

			if err := m.RevokeIdentity(ctx, owner.ID(), concApprover, nil); err != nil {
				t.Fatalf("RevokeIdentity: %v", err)
			}

			// Re-admitting the peer sees empty history and 404 on prior records/pending unit.
			page := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
			if len(page.Requests) != 0 {
				t.Fatalf("revoked identity still has history: %+v", page.Requests)
			}
			controlProblem(t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+auto.RequestID, ""), http.StatusNotFound)
			controlProblem(t, control(m, ctx, peer, http.MethodGet, routeRequests+"/"+pend.RequestID, ""), http.StatusNotFound)
		})
	})

	t.Run("expired_enrollment", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			cfg := concConfig(t)
			m := newConcManager(t, cfg)
			peer, owner := enrollTestPeer(t, m)
			ctx := t.Context()

			pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
				`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
			if pend.Status != RequestPending {
				t.Fatalf("pend = %+v", pend)
			}

			next := *m.Config()
			next.Clients = maps.Clone(next.Clients)
			client := next.Clients[enrolled.Client]
			client.IdentitiesNotBefore = config.NewUTCTimestamp(owner.principal().EnrolledAt())
			next.Clients[enrolled.Client] = client
			if err := m.applyConfig(m.core, &next, nil); err != nil {
				t.Fatalf("applyConfig: %v", err)
			}

			m.core.mu.Lock()
			hasFIFO := m.core.recordsByIdentity[owner.ID()] != nil
			hasLatest := m.core.identities[owner.ID()] != nil
			hasPending := m.core.pendingByID[pend.RequestID] != nil
			m.core.mu.Unlock()
			if hasFIFO || hasLatest || hasPending {
				t.Fatalf("expired enrollment retained state: fifo=%v latest=%v pending=%v", hasFIFO, hasLatest, hasPending)
			}
		})
	})
}

func TestLatestAndPendingSurviveGlobalIdentityPressure(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, _ := enrollTestPeer(t, m)
		_, other := enrollTestPeer(t, m)
		ctx := t.Context()

		pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
		if pend.Status != RequestPending || pend.PendingID == "" {
			t.Fatalf("pending add = %+v, want pending with pending_id", pend)
		}

		// Populate the indexes as if this many other identities had each added once.
		m.core.mu.Lock()
		now := m.core.now().UTC()
		for i := range maxTerminalRequests + 128 {
			m.core.recordSeq++
			rec := &requestRecord{
				id:          fmt.Sprintf("r%07d", i),
				seq:         m.core.recordSeq,
				principalID: fmt.Sprintf("other-principal-%d", i),
				client:      enrolled.Client,
				createdAt:   now,
			}
			m.core.retainRecordLocked(rec)
			m.core.setLatestLocked(other, rec)
		}
		fifoLen := m.core.records.Len()
		m.core.mu.Unlock()

		if fifoLen != maxTerminalRequests {
			t.Fatalf("history FIFO len = %d, want hard cap %d", fifoLen, maxTerminalRequests)
		}

		// Original identity's newest record (used by bx wait) and pending unit must survive.
		page := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests+"?limit=1", ""), http.StatusOK)
		if len(page.Requests) != 1 || page.Requests[0].RequestID != pend.RequestID || page.Requests[0].PendingID != pend.PendingID || page.Requests[0].Status != RequestPending {
			t.Fatalf("limit=1 after global identity pressure = %+v, want pending %s", page, pend.RequestID)
		}
		path := routePendingRequests + "/" + pend.PendingID + "?generation=" + page.Requests[0].PendingGeneration
		pendingView := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, path, ""), http.StatusOK)
		if pendingView.Status != RequestPending || pendingView.PendingID != pend.PendingID {
			t.Fatalf("pending route after global identity pressure = %+v, want pending %s", pendingView, pend.PendingID)
		}

		approveRequest(t, m, pend.PendingID)
		waited := controlResult[requestView](t, control(m, ctx, peer, http.MethodGet, path+"&wait=1", ""), http.StatusOK)
		if waited.Status != RequestApproved || waited.PendingID != pend.PendingID {
			t.Fatalf("pending route after approve = %+v, want approved %s", waited, pend.PendingID)
		}
	})
}

func TestRevokeIdentityWithOnlyRequestHistory(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, owner := enrollTestPeer(t, m)
		ctx := t.Context()
		add := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
		if err := m.DeclineRequest(requestNonceCtx(ctx, m, add.PendingID), add.PendingID, concApprover, nil); err != nil {
			t.Fatal(err)
		}
		synctest.Wait()
		m.core.mu.Lock()
		hasActive := m.core.active[owner.ID()] != nil
		m.core.mu.Unlock()
		if hasActive {
			t.Fatal("declined request retained an active slot")
		}
		before := controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests, ""), http.StatusOK)
		if len(before.Requests) != 1 || before.Requests[0].Status != RequestDeclined {
			t.Fatalf("history before revocation = %+v, want the declined add", before)
		}

		if err := m.RevokeIdentity(ctx, owner.ID(), concApprover, nil); err != nil {
			t.Fatalf("revoke identity with only history: %v", err)
		}
		m.core.mu.Lock()
		hasState := m.core.identities[owner.ID()] != nil || m.core.recordsByIdentity[owner.ID()] != nil ||
			m.core.latestByID[add.RequestID] != nil || m.core.recordsByID[add.RequestID] != nil ||
			m.core.pendingByID[add.PendingID] != nil || m.core.terminalByID[owner.ID()] != nil
		m.core.mu.Unlock()
		if hasState {
			t.Fatal("revocation retained request state")
		}
	})
}
