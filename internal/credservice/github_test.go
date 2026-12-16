package credservice

import (
	"context"
	"errors"
	"maps"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func branchRef(owner, repo, branch string, del bool) grants.Target {
	return grants.Target{Kind: grants.TargetRepoBranch, Owner: owner, Repo: repo, Branch: branch, AllowDelete: del}
}

func tagRef(owner, repo, tag string, del, upd bool) grants.Target {
	return grants.Target{Kind: grants.TargetRepoTag, Owner: owner, Repo: repo, Tag: tag, AllowDelete: del, AllowUpdate: upd}
}

func TestPendingGitHubRequestPinsIdentity(t *testing.T) {
	for _, initialID := range []int64{0, 100} {
		id := initialID
		mgr, err := newTestManager(t, testConfig(), nil, WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
			if slug != "Acme/Widgets" {
				t.Fatalf("lost exact spelling: %q", slug)
			}
			if id == 0 {
				return 0, errors.New("not found")
			}
			return id, nil
		}))
		if err != nil {
			t.Fatal(err)
		}
		ctx := t.Context()
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: newTestIdentity(t, mgr), Pairs: []PairInput{
			{Permission: "github:contents:read", Target: "Acme/Widgets"},
		}})
		if initialID == 0 {
			var bad *batchError
			if req != nil || !errors.As(err, &bad) || len(bad.issues) != 1 || bad.issues[0].Code != errcode.UpstreamUnavailable {
				t.Fatalf("unverified repository must not create a request: %+v, %v", req, err)
			}
			mgr.Close()
			continue
		}
		if err != nil || req.Status != RequestPending || req.RequestID == "" {
			t.Fatalf("verified repository must yield a pending request: %+v, %v", req, err)
		}
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil || len(view.PairViews) != 1 || view.PairViews[0].RepoFullName != "Acme/Widgets" ||
			view.PairViews[0].RepoID != initialID {
			t.Fatalf("unexpected approval identity: %+v, %v", view, err)
		}
		id = 101
		if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, view), req.RequestID, "approver-1", nil); !errors.Is(err, &RepositoryError{Cause: RepositoryIdentityChanged}) {
			t.Fatalf("approval accepted an unverified or replaced repository: %v", err)
		}
		if err := mgr.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGitHubApprovalRechecksPolicyAfterRepositoryLookup(t *testing.T) {
	cfg := testConfig()
	cfg.Access["all-github"].Principals = []string{"idp:repo-approvers", "user:fallback"}
	var mgr *Manager
	var onLookup func()
	mgr = newTimingManager(t, cfg, WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		if onLookup != nil {
			onLookup()
		}
		return 100, nil
	}))
	defer mgr.Close()

	ctx := WithActorIdentity(t.Context(), cfg.IDP.Issuer, "stable-subject")
	groups := []string{"repo-approvers"}
	req := timingRequest(t, mgr, newTestIdentity(t, mgr), "", nil)

	reloaded := false
	onLookup = func() {
		reloaded = true
		next := *mgr.core.cfg
		next.Access = maps.Clone(next.Access)
		next.Access["all-github"] = &config.AccessEntry{Principals: []string{"user:fallback"}}
		if err := mgr.applyConfig(mgr.core, &next, nil); err != nil {
			t.Errorf("applyConfig: %v", err)
		}
	}
	if _, err := mgr.ApproveRequest(approveCtxWithTerms(ctx, mgr, req.RequestID), req.RequestID, "approver-1", groups); !errors.Is(err, ErrNotAuthorized) {
		t.Fatalf("approval after policy reload during repository lookup = %v, want ErrNotAuthorized", err)
	}
	if !reloaded {
		t.Fatal("repository lookup did not trigger policy reload")
	}
	if state, ok := pendingState(t, mgr, req.RequestID); !ok || state != RequestPending {
		t.Fatalf("denied approval left request state %q, want pending", state)
	}
	if got := sessionGrants(t, mgr, req.SessionID); len(got) != 0 {
		t.Fatalf("denied approval installed %d grants", len(got))
	}
}

func TestAuthorizeGitPushBranchesTagsAndOptions(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["auto-own"] = []string{"github:contents:write acme/*@agent/{agent}/*"}
	cfg.CredentialGroups["main-branch"] = []string{"github:contents:write acme/widgets@main"}
	cfg.CredentialGroups["release-tags"] = []string{"github:contents:write acme/widgets@tag:v* update"}
	cfg.Access["auto-own"] = &config.AccessEntry{None: true}
	cfg.Access["main-branch"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	cfg.Access["release-tags"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}

	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	ownBranch := identity.BranchPrefix().String() + "work"
	otherAgentBranch := "agent/other/work"

	// Explicit own-prefix pattern is auto-approved under auto-own ({agent} rule).
	wantOwnPattern := "acme/widgets@" + identity.BranchPrefix().String() + "*"
	ownGrant, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Lifetime: "default",
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: wantOwnPattern}},
	})
	if err != nil || !ownGrant.GrantedImmediately {
		t.Fatalf("own-pattern write grant: %+v, %v", ownGrant, err)
	}
	if len(ownGrant.Outcomes) != 1 || ownGrant.Outcomes[0].Target != wantOwnPattern {
		t.Fatalf("own-pattern write target = %+v, want %q", ownGrant.Outcomes, wantOwnPattern)
	}
	sid := ownGrant.SessionID

	// Bare github:contents:write=acme/widgets means acme/widgets@* (any branch),
	// so it is NOT auto-approved by the scoped auto-own ({agent}) rule, and
	// renders explicitly as acme/widgets@* on the pending manual request.
	bareReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Lifetime: "default",
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: "acme/widgets"}},
	})
	if err != nil || bareReq.Status != RequestPending || bareReq.GrantedImmediately ||
		len(bareReq.Outcomes) != 1 || bareReq.Outcomes[0].Target != "acme/widgets@*" {
		t.Fatalf("bare github:contents:write request = %+v, %v; want pending acme/widgets@*", bareReq, err)
	}
	// Decline the bare request; otherwise later requests from this identity
	// would be appended to it and approved together.
	bareView, err := mgr.ApprovePageView(ctx, bareReq.RequestID)
	if err != nil {
		t.Fatalf("ApprovePageView(bareReq): %v", err)
	}
	if err := mgr.DeclineRequest(WithRequestNonce(ctx, bareView.RequestNonce), bareReq.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("DeclineRequest(bareReq): %v", err)
	}

	// Own-prefix branch is covered by the pattern grant (without delete).
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", branchRef("acme", "widgets", ownBranch, false)); err != nil {
		t.Fatalf("AuthorizeGitPush own prefix: %v", err)
	}
	// Delete requires delete option.
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", branchRef("acme", "widgets", ownBranch, true)); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("AuthorizeGitPush own delete without delete grant = %v, want ErrAccessDenied", err)
	}
	// Write implies read for contents:read.
	if _, err := mgr.AuthorizeSession(ctx, sid, grants.Pair{
		Permission: githubpolicy.PermContentsRead,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "widgets"},
	}); err != nil {
		t.Fatalf("contents:write should imply contents:read: %v", err)
	}

	// Non-agent branches (main, release/v1, otherAgentBranch) and tags are NOT covered by own pattern grant.
	for _, branch := range []string{"main", "release/v1", otherAgentBranch} {
		if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", branchRef("acme", "widgets", branch, false)); !errors.Is(err, ErrAccessDenied) ||
			!strings.Contains(err.Error(), "missing github:contents:write acme/widgets@"+branch) {
			t.Fatalf("AuthorizeGitPush(%q) = %v, want missing github:contents:write acme/widgets@%s", branch, err, branch)
		}
	}
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", tagRef("acme", "widgets", "v1.0", false, false)); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("AuthorizeGitPush(tag:v1.0) without tag grant = %v, want ErrAccessDenied", err)
	}

	// Requesting acme/widgets@main requires human approval.
	mainReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Lifetime: "default",
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: "acme/widgets@main"}},
	})
	if err != nil || mainReq.Status != RequestPending || mainReq.AlreadyGranted || mainReq.GrantedImmediately {
		t.Fatalf("main branch request = %+v, %v; want pending manual request", mainReq, err)
	}
	view, err := mgr.ApprovePageView(ctx, mainReq.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, view), mainReq.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("approve main branch grant: %v", err)
	}

	// Exact branch grant authorizes main (alone or combined with own-prefix branch).
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", branchRef("acme", "widgets", "main", false)); err != nil {
		t.Fatalf("AuthorizeGitPush(main): %v", err)
	}
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", branchRef("acme", "widgets", "main", false), branchRef("acme", "widgets", ownBranch, false)); err != nil {
		t.Fatalf("AuthorizeGitPush(main, own): %v", err)
	}
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", branchRef("acme", "widgets", "main", false), branchRef("acme", "widgets", "release/v1", false)); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("AuthorizeGitPush(main, release/v1) = %v, want ErrAccessDenied", err)
	}

	// Request and approve tag grant with update option.
	tagReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Lifetime: "default",
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: "acme/widgets@tag:v* update"}},
	})
	if err != nil || tagReq.Status != RequestPending {
		t.Fatalf("tag request = %+v, %v", tagReq, err)
	}
	tagView, err := mgr.ApprovePageView(ctx, tagReq.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if !tagView.PairViews[0].AllowUpdate || tagView.PairViews[0].AllowDelete {
		t.Fatalf("tagView flags = (%v, %v), want (update=true, delete=false)", tagView.PairViews[0].AllowUpdate, tagView.PairViews[0].AllowDelete)
	}
	if _, err := mgr.ApproveRequest(WithRequestNonce(WithApprovalTerms(ctx, tagView.Terms), tagView.RequestNonce), tagReq.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("approve tag grant: %v", err)
	}
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", tagRef("acme", "widgets", "v1.2.3", false, false)); err != nil {
		t.Fatalf("AuthorizeGitPush(tag create): %v", err)
	}
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", tagRef("acme", "widgets", "v1.2.3", false, true)); err != nil {
		t.Fatalf("AuthorizeGitPush(tag update): %v", err)
	}
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", tagRef("acme", "widgets", "v1.2.3", true, false)); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("AuthorizeGitPush(tag delete) without delete = %v, want ErrAccessDenied", err)
	}

	// Releasing acme/widgets@main removes main without leaving remaining coverage.
	rel, err := mgr.core.release(ctx, identity, releaseInput{
		Pairs: []releasePair{{Permission: "github:contents:write", Target: "acme/widgets@main"}},
	})
	if err != nil {
		t.Fatalf("release main grant: %v", err)
	}
	if len(rel.ReleasedGrantIDs) != 1 || len(rel.Remaining) != 0 {
		t.Fatalf("release main = %+v, want 1 released and 0 remaining coverage", rel)
	}
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", branchRef("acme", "widgets", "main", false)); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("AuthorizeGitPush(main) after release = %v, want ErrAccessDenied", err)
	}
}

func TestApprovePageViewBranchOwnerDefaultAndWildcardFlags(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["all-github"] = append(cfg.CredentialGroups["all-github"], "github:contents:write acme/*@* delete")

	var defaultBranch atomic.Value
	defaultBranch.Store("master")
	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoIdentityResolver(func(_ context.Context, slug string) (githubpolicy.RepoIdentity, error) {
		return githubpolicy.RepoIdentity{
			ID:            githubrepo.ID(slug),
			DefaultBranch: defaultBranch.Load().(string),
		}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	ownBranch := identity.BranchPrefix().String() + "work"
	otherAgentBranch := "agent/other-2/work"

	// Request bare write (canonicalized to @*), own-prefix, foreign agent branch, non-default, wildcard reaching default, and default branch.
	req, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs: []PairInput{
			{Permission: "github:contents:write", Target: "acme/widgets"},
			{Permission: "github:contents:write", Target: "acme/widgets@" + ownBranch},
			{Permission: "github:contents:write", Target: "acme/widgets@" + otherAgentBranch},
			{Permission: "github:contents:write", Target: "acme/widgets@release/v1 delete"},
			{Permission: "github:contents:write", Target: "acme/widgets@mas*"},
			{Permission: "github:contents:write", Target: "acme/widgets@master"},
		},
	})
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}
	view, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	type pvFlags struct {
		outside, del bool
		def          DefaultBranchEvidence
		owner        string
	}
	flagsByTarget := make(map[string]pvFlags, len(view.PairViews))
	for _, pv := range view.PairViews {
		flagsByTarget[pv.Pair.Target.String()] = pvFlags{
			outside: pv.OutsideAgentPrefix,
			del:     pv.AllowDelete,
			def:     pv.DefaultBranch,
			owner:   pv.BranchOwner,
		}
	}
	want := map[string]pvFlags{
		"acme/widgets@*":                   {true, false, DefaultBranchConfirmedDefault, ""},
		"acme/widgets@" + ownBranch:        {false, false, DefaultBranchNone, ""},
		"acme/widgets@" + otherAgentBranch: {true, false, DefaultBranchConfirmedNotDefault, "other-2"},
		"acme/widgets@release/v1 delete":   {true, true, DefaultBranchConfirmedNotDefault, ""},
		"acme/widgets@mas*":                {true, false, DefaultBranchConfirmedDefault, ""},
		"acme/widgets@master":              {true, false, DefaultBranchConfirmedDefault, ""},
	}
	for target, w := range want {
		if got := flagsByTarget[target]; got != w {
			t.Errorf("target %s flags = %+v, want %+v", target, got, w)
		}
	}

	// If the repo's default branch changes to main while a request for main is pending,
	// approving with stale terms fails with ErrApprovalTermsChanged and the refreshed view marks DefaultBranch.
	mainIdentity := newTestIdentity(t, mgr)
	mainReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: mainIdentity,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: "acme/widgets@main"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess(main): %v", err)
	}
	before, err := mgr.ApprovePageView(ctx, mainReq.RequestID)
	if err != nil || len(before.PairViews) != 1 || !before.PairViews[0].OutsideAgentPrefix || before.PairViews[0].DefaultBranch != DefaultBranchConfirmedNotDefault {
		t.Fatalf("before view = %+v, %v; want OutsideAgentPrefix=true, DefaultBranch=not_default", before, err)
	}

	defaultBranch.Store("main")
	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, before), mainReq.RequestID, "approver-1", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("ApproveRequest after default_branch flip = %v, want ErrApprovalTermsChanged", err)
	}
	after, err := mgr.ApprovePageView(ctx, mainReq.RequestID)
	if err != nil || len(after.PairViews) != 1 || !after.PairViews[0].OutsideAgentPrefix || after.PairViews[0].DefaultBranch != DefaultBranchConfirmedDefault {
		t.Fatalf("after view = %+v, %v; want OutsideAgentPrefix=true, DefaultBranch=default", after, err)
	}
	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, after), mainReq.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("ApproveRequest with refreshed terms: %v", err)
	}

	// StatusSnapshot must not perform GitHub default-branch lookups and never
	// sets DefaultBranch on granted pairs.
	snapMain, err := mgr.StatusSnapshot(ctx)
	if err != nil {
		t.Fatalf("StatusSnapshot(main): %v", err)
	}
	foundMain := false
	for _, sess := range snapMain.Sessions {
		for _, g := range sess.Grants {
			for _, pv := range g.ReviewPairs {
				if pv.Pair.Target.String() != "acme/widgets@main" {
					continue
				}
				foundMain = true
				if pv.DefaultBranch != DefaultBranchNone {
					t.Fatalf("StatusSnapshot unexpectedly set default-branch evidence: %+v", pv)
				}
			}
		}
	}
	if !foundMain {
		t.Fatal("StatusSnapshot did not list the approved acme/widgets@main grant")
	}
}

func TestApprovePageViewDefaultBranchParallelAndFailure(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["all-github"] = append(cfg.CredentialGroups["all-github"], "github:contents:write acme/*@*")

	var failSecond atomic.Bool
	var blockInLookup atomic.Bool
	var lookups atomic.Int32
	allStarted := make(chan struct{})
	var inFlight atomic.Int32
	releaseParallel := make(chan struct{})

	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoIdentityResolver(func(ctx context.Context, slug string) (githubpolicy.RepoIdentity, error) {
		lookups.Add(1)
		if blockInLookup.Load() {
			if inFlight.Add(1) == 2 {
				close(allStarted)
			}
			select {
			case <-releaseParallel:
			case <-ctx.Done():
				return githubpolicy.RepoIdentity{}, ctx.Err()
			}
		}
		if slug == "acme/beta" && failSecond.Load() {
			return githubpolicy.RepoIdentity{}, errors.New("upstream unavailable")
		}
		return githubpolicy.RepoIdentity{
			ID:            githubrepo.ID(slug),
			DefaultBranch: "main",
		}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	req, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs: []PairInput{
			{Permission: "github:contents:write", Target: "acme/alpha@main"},
			{Permission: "github:contents:write", Target: "acme/beta@main"},
		},
	})
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}

	// Verify lookups run in parallel: both repos must enter the resolver concurrently
	// before either returns.
	blockInLookup.Store(true)
	failSecond.Store(true)
	done := make(chan struct{})
	var view *ApprovePageView
	var viewErr error
	go func() {
		defer close(done)
		view, viewErr = mgr.ApprovePageView(ctx, req.RequestID)
	}()
	select {
	case <-allStarted:
	case <-time.After(2 * time.Second):
		close(releaseParallel)
		t.Fatal("ApprovePageView did not run default-branch lookups in parallel")
	}
	close(releaseParallel)
	<-done
	if viewErr != nil {
		t.Fatalf("ApprovePageView: %v", viewErr)
	}
	byTarget := make(map[string]ApprovePairView, len(view.PairViews))
	for _, pv := range view.PairViews {
		byTarget[pv.Pair.Target.String()] = pv
	}
	if byTarget["acme/alpha@main"].DefaultBranch != DefaultBranchConfirmedDefault {
		t.Fatalf("acme/alpha@main evidence = %v, want default", byTarget["acme/alpha@main"].DefaultBranch)
	}
	if byTarget["acme/beta@main"].DefaultBranch != DefaultBranchUnchecked {
		t.Fatalf("acme/beta@main evidence = %v, want unchecked", byTarget["acme/beta@main"].DefaultBranch)
	}

	// Once GitHub recovers, approving with the unchecked terms must fail with
	// ErrApprovalTermsChanged because acme/beta@main is actually the default branch.
	blockInLookup.Store(false)
	failSecond.Store(false)
	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, view), req.RequestID, "approver-1", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("ApproveRequest with unchecked terms after recovery = %v, want ErrApprovalTermsChanged", err)
	}

	// Approve with refreshed terms, then verify StatusSnapshot makes zero resolver calls.
	refreshed, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatalf("refreshed ApprovePageView: %v", err)
	}
	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, refreshed), req.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("ApproveRequest with refreshed terms: %v", err)
	}
	beforeSnap := lookups.Load()
	if _, err := mgr.StatusSnapshot(ctx); err != nil {
		t.Fatalf("StatusSnapshot: %v", err)
	}
	if lookups.Load() != beforeSnap {
		t.Fatalf("StatusSnapshot made %d GitHub repo lookups, want 0", lookups.Load()-beforeSnap)
	}
}

func TestDefaultBranchEvidenceThreeStatesAndTermsDigest(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["all-github"] = append(cfg.CredentialGroups["all-github"], "github:contents:write acme/*@*")

	// Modes: "ok" returns DefaultBranch="main", "fail" returns error, "empty" returns ID with empty DefaultBranch.
	var mode atomic.Value
	mode.Store("ok")

	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoIdentityResolver(func(_ context.Context, slug string) (githubpolicy.RepoIdentity, error) {
		switch mode.Load().(string) {
		case "fail":
			return githubpolicy.RepoIdentity{}, errors.New("upstream unavailable")
		case "empty":
			return githubpolicy.RepoIdentity{ID: githubrepo.ID(slug)}, nil
		default:
			return githubpolicy.RepoIdentity{ID: githubrepo.ID(slug), DefaultBranch: "main"}, nil
		}
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	req, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: "acme/beta@release/v1"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}

	// 1. Render while lookup fails -> unchecked. When GitHub recovers and confirms
	//    the branch is NOT default, approving with the old unchecked digest must fail.
	mode.Store("fail")
	uncheckedView, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatalf("ApprovePageView (fail): %v", err)
	}
	if got := uncheckedView.PairViews[0].DefaultBranch; got != DefaultBranchUnchecked {
		t.Fatalf("failed lookup evidence = %v, want unchecked", got)
	}

	mode.Store("ok")
	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, uncheckedView), req.RequestID, "approver-1", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("ApproveRequest with unchecked digest after recovery to non-default = %v, want ErrApprovalTermsChanged", err)
	}

	// 2. Repo ID returned without default_branch must also be treated as unchecked
	//    and produce a digest distinct from confirmed non-default.
	mode.Store("empty")
	emptyBranchView, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatalf("ApprovePageView (empty default_branch): %v", err)
	}
	if got := emptyBranchView.PairViews[0].DefaultBranch; got != DefaultBranchUnchecked {
		t.Fatalf("empty default_branch evidence = %v, want unchecked", got)
	}

	mode.Store("ok")
	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, emptyBranchView), req.RequestID, "approver-1", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("ApproveRequest with empty-branch digest after recovery to non-default = %v, want ErrApprovalTermsChanged", err)
	}

	// 3. Refreshed view confirms not default and approval succeeds.
	confirmedView, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatalf("ApprovePageView (ok): %v", err)
	}
	if got := confirmedView.PairViews[0].DefaultBranch; got != DefaultBranchConfirmedNotDefault {
		t.Fatalf("confirmed non-default evidence = %v, want not_default", got)
	}
	if confirmedView.Terms == uncheckedView.Terms {
		t.Fatal("confirmed non-default and unchecked produced identical terms digests")
	}
	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, confirmedView), req.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("ApproveRequest with confirmed non-default digest: %v", err)
	}
}

func TestApprovePageViewRejectsRequestReplacedDuringLookup(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["all-github"] = append(cfg.CredentialGroups["all-github"], "github:contents:write acme/*@*")

	var blockLookup atomic.Bool
	lookupEntered := make(chan struct{})
	lookupRelease := make(chan struct{})

	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoIdentityResolver(func(ctx context.Context, slug string) (githubpolicy.RepoIdentity, error) {
		if slug == "acme/alpha" && blockLookup.CompareAndSwap(true, false) {
			close(lookupEntered)
			select {
			case <-lookupRelease:
			case <-ctx.Done():
				return githubpolicy.RepoIdentity{}, ctx.Err()
			}
		}
		return githubpolicy.RepoIdentity{
			ID:            githubrepo.ID(slug),
			DefaultBranch: "main",
		}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	req1, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: "acme/alpha@main"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess(req1): %v", err)
	}
	// A second identity, so req2 is a separate pending request.
	identity2 := newTestIdentity(t, mgr)
	req2, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: identity2,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: "acme/beta@main"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess(req2): %v", err)
	}

	// Start a GET-style ApprovePageView (no request nonce in ctx) for req1.
	blockLookup.Store(true)
	type viewResult struct {
		view *ApprovePageView
		err  error
	}
	resCh := make(chan viewResult, 1)
	go func() {
		v, err := mgr.ApprovePageView(ctx, req1.RequestID)
		resCh <- viewResult{view: v, err: err}
	}()

	<-lookupEntered

	// Simulate short-ID reuse while the default-branch lookup is in flight:
	// req1's ID now points to req2.
	c, err := mgr.getCore()
	if err != nil {
		close(lookupRelease)
		t.Fatal(err)
	}
	c.mu.Lock()
	pr2 := c.pendingByID[req2.RequestID]
	delete(c.pendingByID, req2.RequestID)
	pr2.id = req1.RequestID
	c.pendingByID[req1.RequestID] = pr2
	c.mu.Unlock()

	close(lookupRelease)
	got := <-resCh
	if !errors.Is(got.err, ErrRequestReplaced) {
		t.Fatalf("ApprovePageView after ID reuse during lookup = (%+v, %v), want ErrRequestReplaced", got.view, got.err)
	}
}

func TestForeignAgentBranchTakeoverAllowedByPolicyAndGitHubReadExpansion(t *testing.T) {
	cfg := testConfig()
	cfg.Capabilities = map[string]config.CapabilityConfig{
		"github-read": {
			Description: "Read code, pull requests, issues and CI runs.",
			Pairs: []string{
				"github:contents:read={repo}",
				"github:pull-requests:read={repo}",
				"github:issues:read={repo}",
				"github:actions:read={repo}",
			},
		},
	}
	cfg.CredentialGroups["own-auto"] = []string{"github:contents:write acme/*@agent/{agent}/*"}
	cfg.CredentialGroups["takeover"] = []string{"github:contents:write acme/*@*"}
	cfg.CredentialGroups["auto-read"] = []string{
		"github:contents:read acme/*",
		"github:pull-requests:read acme/*",
		"github:issues:read acme/*",
		"github:actions:read acme/*",
	}
	cfg.Access["own-auto"] = &config.AccessEntry{None: true}
	cfg.Access["takeover"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}
	cfg.Access["auto-read"] = &config.AccessEntry{None: true}

	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	otherAgentBranch := "agent/other-2/work"

	// Foreign agent branch is NOT auto-approved by {agent} rule, but IS manually approvable via takeover rule.
	req, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Lifetime: "default",
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:contents:write", Target: "acme/widgets@" + otherAgentBranch}},
	})
	if err != nil || req.Status != RequestPending {
		t.Fatalf("foreign takeover request = %+v, %v, want pending", req, err)
	}
	view, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if view.PairViews[0].BranchOwner != "other-2" {
		t.Fatalf("BranchOwner = %q, want other-2", view.PairViews[0].BranchOwner)
	}
	if _, err := mgr.ApproveRequest(WithRequestNonce(WithApprovalTerms(ctx, view.Terms), view.RequestNonce), req.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("approve foreign takeover: %v", err)
	}
	if _, err := mgr.AuthorizeGitPush(ctx, req.SessionID, "acme", "widgets", branchRef("acme", "widgets", otherAgentBranch, false)); err != nil {
		t.Fatalf("AuthorizeGitPush foreign branch after approval: %v", err)
	}

	// The configured github-read capability expands into all 4 concrete read permissions.
	readReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Lifetime: "default",
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github-read", Target: "acme/widgets"}},
	})
	if err != nil || !readReq.GrantedImmediately {
		t.Fatalf("github-read capability request = %+v, %v", readReq, err)
	}
	if len(readReq.Outcomes) != 4 {
		t.Fatalf("github-read capability expanded to %d outcomes, want 4: %+v", len(readReq.Outcomes), readReq.Outcomes)
	}

	// Removed github:read shorthand and unknown GitHub permissions fail normal validation with code "invalid_pair".
	for _, unknownPerm := range []string{"github:read", "github:write"} {
		if _, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Lifetime: "default",
			Identity: identity,
			Pairs:    []PairInput{{Permission: unknownPerm, Target: "acme/widgets"}},
		}); err == nil {
			t.Fatalf("unknown %s unexpectedly succeeded", unknownPerm)
		} else {
			var bad *batchError
			if !errors.As(err, &bad) || len(bad.issues) != 1 || bad.issues[0].Code != errcode.InvalidPair {
				t.Fatalf("unknown %s err = %v, want invalid_pair batchError", unknownPerm, err)
			}
		}
	}
}

func TestAuthorizeGitPushBindsAllMatchedGrants(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["branches"] = []string{"github:contents:write acme/widgets@*"}
	cfg.Access["branches"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}

	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	grantBranch := func(branch string) (sid, grantID string) {
		t.Helper()
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Identity: identity,
			Pairs:    []PairInput{{Permission: "github:contents:write", Target: "acme/widgets@" + branch}},
		})
		if err != nil {
			t.Fatalf("RequestAccess(%s): %v", branch, err)
		}
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		approved, err := mgr.ApproveRequest(viewApproveCtx(ctx, view), req.RequestID, "approver-1", nil)
		if err != nil {
			t.Fatalf("ApproveRequest(%s): %v", branch, err)
		}
		return req.SessionID, approved.GrantID
	}

	sid, _ := grantBranch("branch-a")
	_, grantB := grantBranch("branch-b")

	auth, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", branchRef("acme", "widgets", "branch-a", false), branchRef("acme", "widgets", "branch-b", false))
	if err != nil {
		t.Fatalf("AuthorizeGitPush: %v", err)
	}
	if len(auth.GrantDone) != 2 {
		t.Fatalf("len(GrantDone) = %d, want 2", len(auth.GrantDone))
	}

	boundCtx, cancelBound := auth.BindContext(ctx)
	defer cancelBound()
	if boundCtx.Err() != nil {
		t.Fatalf("boundCtx cancelled prematurely: %v", boundCtx.Err())
	}

	// Revoke ONLY the second branch grant while the first stays live.
	if err := mgr.RevokeGrant(ctx, sid, grantB, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant(branch-b): %v", err)
	}
	select {
	case <-boundCtx.Done():
	default:
		t.Fatal("boundCtx was not cancelled when the second branch grant was revoked")
	}
}

func TestApprovePageFlagsDefaultBranchUnderOwnPrefix(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["all-github"] = append(cfg.CredentialGroups["all-github"], "github:contents:write acme/*@*")
	var defaultBranch string
	var lookups int
	m, err := newTestManager(t, cfg, nil, WithGitHubRepoIdentityResolver(func(_ context.Context, slug string) (githubpolicy.RepoIdentity, error) {
		lookups++
		return githubpolicy.RepoIdentity{ID: githubrepo.ID(slug), DefaultBranch: defaultBranch}, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	identity := newTestIdentity(t, m)
	defaultBranch = identity.BranchPrefix().String() + "release"
	req, err := m.RequestAccess(t.Context(), RequestAccessInput{Identity: identity, Pairs: []PairInput{
		{Permission: "github:contents:write", Target: "acme/widgets@" + defaultBranch},
	}})
	if err != nil {
		t.Fatal(err)
	}
	before := lookups
	view, err := m.ApprovePageView(t.Context(), req.RequestID)
	if err != nil || len(view.PairViews) != 1 {
		t.Fatalf("approval view: %+v, %v", view, err)
	}
	pair := view.PairViews[0]
	if pair.DefaultBranch != DefaultBranchConfirmedDefault || pair.DefaultBranchName != defaultBranch || pair.OutsideAgentPrefix {
		t.Errorf("own default branch flags = (%v, %q, outside=%v), want (default, %q, outside=false)",
			pair.DefaultBranch, pair.DefaultBranchName, pair.OutsideAgentPrefix, defaultBranch)
	}
	if lookups != before+1 {
		t.Errorf("approval made %d repository lookups, want 1", lookups-before)
	}
}
