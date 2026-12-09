package credservice

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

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

func TestAppendNeverWidensPendingHetznerScope(t *testing.T) {
	t.Run("unrelated append keeps scope and manual label widening refused", func(t *testing.T) {
		cfg := concConfig(t)
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
			"staging": {Token: "test-key", ScopeLabelKeys: []string{"env"}},
		}
		cfg.CredentialGroups["hetzner-write-auto"] = []string{"hcloud:write staging[env=dev]"}
		cfg.Access["hetzner-write-auto"] = &config.AccessEntry{None: true}
		cfg.CredentialGroups["hetzner-manual"] = []string{"hcloud:dangerous staging*", "hcloud:write staging[env=prod]"}
		cfg.Access["hetzner-manual"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}

		m := newConcManager(t, cfg)
		peer, identity := enrollTestPeer(t, m)
		ctx := t.Context()

		// Batch 1: auto-granted label-scoped write restricts manual hcloud:dangerous to staging[env=dev].
		first := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"},{"permission":"hcloud:dangerous","target":"staging"}]}`), http.StatusOK)
		if first.Status != RequestPending || first.RequestID == "" {
			t.Fatalf("first batch = %+v, want pending", first)
		}
		checkDangerousScope := func(label string, pairs []RequestPairResult) {
			t.Helper()
			for _, p := range pairs {
				if p.Permission == hetznerpolicy.PermHCloudDangerous && p.GrantID == "" {
					if p.Scope == nil || !slices.Equal(*p.Scope, []string{"staging[env=dev]"}) {
						t.Fatalf("%s: dangerous pending scope = %v, want [staging[env=dev]]", label, p.Scope)
					}
					return
				}
			}
			t.Fatalf("%s: missing pending hcloud:dangerous outcome in %+v", label, pairs)
		}
		checkDangerousScope("batch 1", first.Pairs)

		// Batch 2: appending an unrelated manual pair must preserve the staging[env=dev] scope.
		second := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
		if second.Status != RequestPending || second.RequestID != first.RequestID {
			t.Fatalf("batch 2 = %+v, want same pending request %q", second, first.RequestID)
		}
		checkDangerousScope("batch 2", second.Pairs)

		view, err := m.ApprovePageView(ctx, first.RequestID)
		if err != nil {
			t.Fatalf("ApprovePageView: %v", err)
		}
		foundViewScope := false
		for _, pv := range view.PairViews {
			if pv.Pair.Permission == hetznerpolicy.PermHCloudDangerous {
				foundViewScope = true
				if len(pv.Scope) != 1 || pv.Scope[0].Target.String() != "staging[env=dev]" {
					t.Fatalf("approval page dangerous scope = %+v, want [staging[env=dev]]", pv.Scope)
				}
			}
		}
		if !foundViewScope {
			t.Fatalf("approval page missing hcloud:dangerous: %+v", view.PairViews)
		}

		// Appending a manual write for another label would widen dangerous scope and must be refused atomically.
		p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"hcloud:write","target":"staging[env=prod]"}]}`), http.StatusBadRequest)
		if len(p.Pairs) == 0 || p.Pairs[0].Code != "conflicting_scope" {
			t.Fatalf("expected conflicting_scope, got %+v", p)
		}
		afterView, err := m.ApprovePageView(ctx, first.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if afterView.Terms != view.Terms || len(afterView.PairViews) != len(view.PairViews) {
			t.Fatalf("refused widening append mutated pending request: %+v", afterView)
		}

		// Approving the request installs hcloud:dangerous restricted to staging[env=dev].
		if _, err := m.ApproveRequest(viewApproveCtx(ctx, view), first.RequestID, concApprover, nil); err != nil {
			t.Fatalf("ApproveRequest: %v", err)
		}
		caps, err := m.Capabilities(ctx, identity)
		if err != nil {
			t.Fatal(err)
		}
		foundDangerousGrant := false
		for _, g := range caps.LiveGrantTerms {
			if g.Permission == hetznerpolicy.PermHCloudDangerous {
				foundDangerousGrant = true
				if g.Scope == nil || !slices.Equal(*g.Scope, []string{"staging[env=dev]"}) {
					t.Fatalf("approved hcloud:dangerous grant scope = %v, want [staging[env=dev]]", g.Scope)
				}
			}
		}
		if !foundDangerousGrant {
			t.Fatalf("approved live grants missing hcloud:dangerous: %+v", caps.LiveGrantTerms)
		}
	})

	t.Run("unlabeled auto write with manual pair cannot widen pending dangerous", func(t *testing.T) {
		cfg := concConfig(t)
		cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{
			"staging": {Token: "test-key", ScopeLabelKeys: []string{"env"}},
		}
		cfg.CredentialGroups["hetzner-write-auto"] = []string{"hcloud:write staging"}
		cfg.Access["hetzner-write-auto"] = &config.AccessEntry{None: true}
		cfg.CredentialGroups["hetzner-manual"] = []string{"hcloud:dangerous staging*"}
		cfg.Access["hetzner-manual"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}

		m := newConcManager(t, cfg)
		peer, identity := enrollTestPeer(t, m)
		ctx := t.Context()

		first := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"},{"permission":"hcloud:dangerous","target":"staging"}]}`), http.StatusOK)
		view, err := m.ApprovePageView(ctx, first.RequestID)
		if err != nil {
			t.Fatal(err)
		}

		p := controlProblem(t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"hcloud:write","target":"staging"},{"permission":"github:read","target":"`+concRepo+`"}]}`), http.StatusBadRequest)
		if len(p.Pairs) == 0 || p.Pairs[0].Code != "conflicting_scope" {
			t.Fatalf("expected conflicting_scope, got %+v", p)
		}
		afterView, err := m.ApprovePageView(ctx, first.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if afterView.Terms != view.Terms || len(afterView.PairViews) != len(view.PairViews) {
			t.Fatalf("refused widening append mutated pending request: %+v", afterView)
		}
		caps, err := m.Capabilities(ctx, identity)
		if err != nil {
			t.Fatal(err)
		}
		if len(caps.LiveGrantTerms) != 1 || caps.LiveGrantTerms[0].Target != "staging[env=dev]" {
			t.Fatalf("refused batch altered live grants: %+v", caps.LiveGrantTerms)
		}
	})
}

func TestAppendReportsPendingExtensionAndGrantedOutcomes(t *testing.T) {
	cfg := concConfig(t)
	cfg.Secrets["deploy"] = secretpolicy.SecretConfig{Value: "secret-val", Raw: true}
	cfg.CredentialGroups["raw-auto"] = []string{"token:raw deploy"}
	cfg.Access["raw-auto"] = &config.AccessEntry{None: true, MaxRedemptions: new(int32(1))}
	cfg.CredentialGroups["raw-manual"] = []string{"token:raw deploy"}
	cfg.Access["raw-manual"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}

	t.Run("held then pending extension", func(t *testing.T) {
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

		// Batch 1: held max=1 plus pending sign:commit.
		b1 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":1},{"permission":"sign:commit"}]}`), http.StatusOK)
		if b1.Status != RequestPending || b1.RequestID == "" {
			t.Fatalf("batch 1 = %+v, want pending", b1)
		}

		// Batch 2: append manual extension token:raw=deploy with max_redemptions=5.
		b2 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","lifetime":"never","max_redemptions":5}]}`), http.StatusOK)
		if b2.Status != RequestPending || b2.RequestID != b1.RequestID {
			t.Fatalf("batch 2 = %+v, want same pending request %q", b2, b1.RequestID)
		}

		var sawHeld, sawPendingExt, sawSign bool
		for _, p := range b2.Pairs {
			switch {
			case p.Permission == "token:raw" && p.GrantID == gr1 && p.Outcome == "held" && p.MaxRedemptions == 1:
				sawHeld = true
			case p.Permission == "token:raw" && p.GrantID == "" && p.Outcome == "extension" && p.MaxRedemptions == 5:
				sawPendingExt = true
			case p.Permission == "sign:commit" && p.GrantID == "" && p.Outcome == "new":
				sawSign = true
			}
		}
		if !sawHeld || !sawPendingExt || !sawSign {
			t.Fatalf("batch 2 outcomes missing expected held/pending extension entries: %+v", b2.Pairs)
		}

		// Approval page and final approved view reflect the extension grant accurately.
		view, err := m.ApprovePageView(ctx, b1.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		var sawViewExt bool
		for _, pv := range view.PairViews {
			if pv.Pair.Permission == "token:raw" && pv.Extension && pv.MaxRedemptions == 5 {
				sawViewExt = true
			}
		}
		if !sawViewExt {
			t.Fatalf("approval page missing extension max_redemptions=5: %+v", view.PairViews)
		}
		approved, err := m.ApproveRequest(viewApproveCtx(ctx, view), b1.RequestID, concApprover, nil)
		if err != nil {
			t.Fatalf("ApproveRequest: %v", err)
		}
		if len(approved.GrantIDs) != 2 {
			t.Fatalf("approved GrantIDs = %+v, want 2", approved.GrantIDs)
		}
		afterApproveView, err := m.ApprovePageView(ctx, b1.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if !afterApproveView.ApprovedGrantsActive {
			t.Fatalf("ApprovedGrantsActive = false after approval")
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

		// Adding auto-approved max=1 while max=5 is pending grants max=1 and keeps max=5 pending (now as extension).
		b2 := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"token:raw","target":"deploy","max_redemptions":1}]}`), http.StatusOK)
		if b2.Status != RequestPending || b2.RequestID != b1.RequestID || b2.ApprovalURL != b1.ApprovalURL {
			t.Fatalf("batch 2 = %+v, want pending %q with link %q", b2, b1.RequestID, b1.ApprovalURL)
		}
		var sawGranted, sawPendingExt bool
		for _, p := range b2.Pairs {
			if p.Permission == "token:raw" && p.GrantID != "" && p.Outcome == "new" && p.MaxRedemptions == 1 {
				sawGranted = true
			}
			if p.Permission == "token:raw" && p.GrantID == "" && p.Outcome == "extension" && p.MaxRedemptions == 5 {
				sawPendingExt = true
			}
		}
		if !sawGranted || !sawPendingExt {
			t.Fatalf("batch 2 outcomes did not distinguish granted max=1 from pending max=5: %+v", b2.Pairs)
		}
	})
}

func TestAddOnlyAutoOrHeldWhilePendingReturnsPendingAndLink(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, identity := enrollTestPeer(t, m)
	ctx := t.Context()

	pend := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"sign:commit"}]}`), http.StatusOK)
	if pend.Status != RequestPending || pend.RequestID == "" || pend.ApprovalURL == "" {
		t.Fatalf("initial pending = %+v", pend)
	}

	// Adding only an auto-granted pair while a request is pending still reports pending + link,
	// and lists the newly granted pair with its grant ID.
	autoAdd := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
	if autoAdd.Status != RequestPending || autoAdd.RequestID != pend.RequestID || autoAdd.ApprovalURL != pend.ApprovalURL {
		t.Fatalf("auto-only add while pending = %+v, want pending %q/%q", autoAdd, pend.RequestID, pend.ApprovalURL)
	}
	var autoGrantID string
	var sawSignPending bool
	for _, p := range autoAdd.Pairs {
		if p.Permission == "github:read" && p.Target == concAutoRepo && p.GrantID != "" && p.Outcome == "new" {
			autoGrantID = p.GrantID
		}
		if p.Permission == "sign:commit" && p.GrantID == "" {
			sawSignPending = true
		}
	}
	if autoGrantID == "" || !sawSignPending {
		t.Fatalf("auto-only add outcomes = %+v, want granted auto-repo and pending sign:commit", autoAdd.Pairs)
	}
	if _, err := m.Authorize(ctx, identity, grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "example", Repo: "auto-repo"}}); err != nil {
		t.Fatalf("auto-granted pair not usable: %v", err)
	}

	// Adding only an already-held pair while a request is pending also reports pending + link.
	heldAdd := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
		`{"pairs":[{"permission":"github:read","target":"`+concAutoRepo+`","lifetime":"never"}]}`), http.StatusOK)
	if heldAdd.Status != RequestPending || heldAdd.RequestID != pend.RequestID || heldAdd.ApprovalURL != pend.ApprovalURL {
		t.Fatalf("held-only add while pending = %+v, want pending %q/%q", heldAdd, pend.RequestID, pend.ApprovalURL)
	}
	var sawHeld, sawPendingAgain bool
	for _, p := range heldAdd.Pairs {
		if p.Permission == "github:read" && p.Target == concAutoRepo && p.GrantID == autoGrantID && p.Outcome == "held" {
			sawHeld = true
		}
		if p.Permission == "sign:commit" && p.GrantID == "" {
			sawPendingAgain = true
		}
	}
	if !sawHeld || !sawPendingAgain {
		t.Fatalf("held-only add outcomes = %+v, want held auto-repo and pending sign:commit", heldAdd.Pairs)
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
	if !slices.Equal(rel.ReleasedGrantIDs, []string{auto.Pairs[0].GrantID}) || len(rel.CanceledRequestIDs) != 0 {
		t.Fatalf("release --all = %+v, want only grant released and no request canceled", rel)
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
