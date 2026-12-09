package credservice

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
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
