package credservice

import (
	"context"
	"errors"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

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
			{Permission: "github:read", Target: "Acme/Widgets"},
		}})
		if initialID == 0 {
			var bad *batchError
			if req != nil || !errors.As(err, &bad) || len(bad.issues) != 1 || bad.issues[0].Code != "upstream_unavailable" {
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
		if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, view), req.RequestID, "approver-1", nil); !errors.Is(err, ErrRepositoryIdentity) {
			t.Fatalf("approval accepted an unverified or replaced repository: %v", err)
		}
		if err := mgr.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGitHubApprovalRechecksIdentityAfterRepositoryLookup(t *testing.T) {
	tests := []struct {
		name      string
		principal string
		username  string
		groups    []string
	}{
		{name: "username changed", principal: "user:approver-1", username: "renamed", groups: []string{"repo-approvers"}},
		{name: "group removed", principal: "idp:repo-approvers", username: "approver-1"},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := testConfig()
			cfg.Access["all-github"].Principals = []string{test.principal}
			issuer, subject := cfg.IDP.Issuer, "stable-subject"
			var nextLogin func()
			mgr := newTimingManager(t, cfg, WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
				if nextLogin != nil {
					nextLogin()
				}
				return 100, nil
			}))
			defer mgr.Close()

			ctx := WithActorIdentity(t.Context(), issuer, subject)
			groups := []string{"repo-approvers"}
			mgr.RecordUserIdentity(issuer, subject, "approver-1", groups)
			req := timingRequest(t, mgr, newTestIdentity(t, mgr), "", nil)

			// Complete a verified login while approval is checking the repository.
			loginRecorded := false
			nextLogin = func() {
				mgr.RecordUserIdentity(issuer, subject, test.username, test.groups)
				loginRecorded = true
			}
			if _, err := mgr.ApproveRequest(approveCtxWithTerms(ctx, mgr, req.RequestID), req.RequestID, "approver-1", groups); !errors.Is(err, ErrNotAuthorized) {
				t.Fatalf("approval after login during repository lookup = %v, want ErrNotAuthorized", err)
			}
			if !loginRecorded {
				t.Fatal("repository lookup did not record the new identity")
			}
			if state, ok := pendingState(t, mgr, req.RequestID); !ok || state != RequestPending {
				t.Fatalf("denied approval left request state %q, want pending", state)
			}
			if got := sessionGrants(t, mgr, req.SessionID); len(got) != 0 {
				t.Fatalf("denied approval installed %d grants", len(got))
			}
		})
	}
}

func TestAuthorizeGitPushNonAgentBranches(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["auto-write"] = []string{"github:write acme/*"}
	cfg.CredentialGroups["main-branch"] = []string{"github:write acme/widgets@main"}
	cfg.Access["auto-write"] = &config.AccessEntry{None: true}
	cfg.Access["main-branch"] = &config.AccessEntry{Principals: []string{"user:approver-1"}}

	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	ownBranch := identity.BranchPrefix().String() + "work"
	otherAgentBranch := "agent/other-00000000/work"

	// Repo-wide github:write is auto-approved under auto-write (access: none).
	repoGrant, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:write", Target: "acme/widgets"}},
	})
	if err != nil || !repoGrant.GrantedImmediately {
		t.Fatalf("repo-wide write grant: %+v, %v", repoGrant, err)
	}
	sid := repoGrant.SessionID

	// Own-prefix branch is covered by the repo-wide grant.
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", ownBranch); err != nil {
		t.Fatalf("AuthorizeGitPush own prefix with repo-wide grant: %v", err)
	}

	// Non-agent branches (including main and another agent's prefix) are NOT covered by repo-wide grant.
	for _, branch := range []string{"main", "release/v1", otherAgentBranch} {
		if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", branch); !errors.Is(err, ErrAccessDenied) ||
			!strings.Contains(err.Error(), "missing github:write acme/widgets@"+branch) {
			t.Fatalf("AuthorizeGitPush(%q) with repo-wide grant = %v, want missing github:write acme/widgets@%s", branch, err, branch)
		}
		branchPair := grants.Pair{
			Permission: "github:write",
			Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: branch},
		}
		if _, err := mgr.AuthorizeSession(ctx, sid, branchPair); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("AuthorizeSession(%q) with repo-wide grant = %v, want ErrAccessDenied", branch, err)
		}
		if _, err := mgr.Authorize(ctx, identity, branchPair); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("Authorize(%q) with repo-wide grant = %v, want ErrAccessDenied", branch, err)
		}
	}

	// A non-agent branch without an explicit branch rule is rejected even though github:write acme/* is access: none.
	if req, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:write", Target: "acme/widgets@release/v1"}},
	}); err == nil || req != nil {
		t.Fatalf("unruled non-agent branch request unexpectedly succeeded: %+v, %v", req, err)
	}

	// Requesting acme/widgets@main requires human approval (NOT AlreadyGranted via repo-wide grant, NOT auto-approved).
	mainReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:write", Target: "acme/widgets@main"}},
	})
	if err != nil || mainReq.Status != RequestPending || mainReq.AlreadyGranted || mainReq.GrantedImmediately {
		t.Fatalf("main branch request = %+v, %v; want pending manual request", mainReq, err)
	}
	if len(mainReq.Outcomes) != 1 || mainReq.Outcomes[0].Outcome != "new" {
		t.Fatalf("main branch outcome = %+v, want new (not extension/held)", mainReq.Outcomes)
	}
	view, err := mgr.ApprovePageView(ctx, mainReq.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, view), mainReq.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("approve main branch grant: %v", err)
	}

	// Exact branch grant authorizes main (alone or combined with own-prefix branch), still rejects other branches.
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", "main"); err != nil {
		t.Fatalf("AuthorizeGitPush(main) with exact grant: %v", err)
	}
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", "main", ownBranch); err != nil {
		t.Fatalf("AuthorizeGitPush(main, own) with exact + repo grants: %v", err)
	}
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", "main", "release/v1"); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("AuthorizeGitPush(main, release/v1) = %v, want ErrAccessDenied", err)
	}

	repoID := githubrepo.ID("acme/widgets")
	if got := mgr.GitPushBranches(sid, "acme", "widgets", repoID); !slices.Equal(got, []string{"main"}) {
		t.Fatalf("GitPushBranches = %v, want [main]", got)
	}
	if got := mgr.GitPushBranches(sid, "acme", "widgets", repoID+1); len(got) != 0 {
		t.Fatalf("GitPushBranches with wrong repoID = %v, want empty", got)
	}

	// Releasing acme/widgets@main must not report repo-wide acme/widgets as remaining coverage.
	rel, err := mgr.core.release(ctx, identity, releaseInput{
		Pairs: []releasePair{{Permission: "github:write", Target: "acme/widgets@main"}},
	})
	if err != nil {
		t.Fatalf("release main grant: %v", err)
	}
	if len(rel.ReleasedGrantIDs) != 1 || len(rel.Remaining) != 0 {
		t.Fatalf("release main = %+v, want 1 released and 0 remaining coverage", rel)
	}
	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", "main"); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("AuthorizeGitPush(main) after release = %v, want ErrAccessDenied", err)
	}
}

func TestApprovePageViewNonAgentBranchAndDefaultBranch(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["all-github"] = append(cfg.CredentialGroups["all-github"], "github:write acme/*@*")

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

	// Request repo-wide, own-prefix, non-default branch, and default branch.
	req, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs: []PairInput{
			{Permission: "github:write", Target: "acme/widgets"},
			{Permission: "github:write", Target: "acme/widgets@" + ownBranch},
			{Permission: "github:write", Target: "acme/widgets@release/v1"},
			{Permission: "github:write", Target: "acme/widgets@master"},
		},
	})
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}
	view, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	flagsByTarget := make(map[string][2]bool, len(view.PairViews))
	for _, pv := range view.PairViews {
		flagsByTarget[pv.Pair.Target.String()] = [2]bool{pv.OutsideAgentPrefix, pv.DefaultBranch}
	}
	want := map[string][2]bool{
		"acme/widgets":              {false, false},
		"acme/widgets@" + ownBranch: {false, false},
		"acme/widgets@release/v1":   {true, false},
		"acme/widgets@master":       {true, true},
	}
	for target, w := range want {
		if got := flagsByTarget[target]; got != w {
			t.Errorf("target %s flags (outside, default) = %v, want %v", target, got, w)
		}
	}

	// If the repo's default branch changes to main while a request for main is pending,
	// approving with stale terms fails with ErrApprovalTermsChanged and the refreshed view marks DefaultBranch.
	mainReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs:    []PairInput{{Permission: "github:write", Target: "acme/widgets@main"}},
	})
	if err != nil {
		t.Fatalf("RequestAccess(main): %v", err)
	}
	before, err := mgr.ApprovePageView(ctx, mainReq.RequestID)
	if err != nil || len(before.PairViews) != 1 || !before.PairViews[0].OutsideAgentPrefix || before.PairViews[0].DefaultBranch {
		t.Fatalf("before view = %+v, %v; want OutsideAgentPrefix=true, DefaultBranch=false", before, err)
	}

	defaultBranch.Store("main")
	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, before), mainReq.RequestID, "approver-1", nil); !errors.Is(err, ErrApprovalTermsChanged) {
		t.Fatalf("ApproveRequest after default_branch flip = %v, want ErrApprovalTermsChanged", err)
	}
	after, err := mgr.ApprovePageView(ctx, mainReq.RequestID)
	if err != nil || len(after.PairViews) != 1 || !after.PairViews[0].OutsideAgentPrefix || !after.PairViews[0].DefaultBranch {
		t.Fatalf("after view = %+v, %v; want OutsideAgentPrefix=true, DefaultBranch=true", after, err)
	}
	if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, after), mainReq.RequestID, "approver-1", nil); err != nil {
		t.Fatalf("ApproveRequest with refreshed terms: %v", err)
	}
}

func TestForeignAgentPrefixWriteRejectedAndDenied(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["auto-any-branch"] = []string{"github:write acme/*@*", "github:write acme/*@agent/*"}
	cfg.Access["auto-any-branch"] = &config.AccessEntry{None: true}

	mgr, err := newTestManager(t, cfg, nil, WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()

	ctx := t.Context()
	identity := newTestIdentity(t, mgr)
	ownPrefix := identity.BranchPrefix()
	ownBranch := ownPrefix.String() + "work"
	otherAgentBranch := "agent/other-00000002/work"

	// 1. Request validation rejects every branch under agent/ outside ownPrefix,
	//    even when @* and @agent/* are configured with access: none.
	for _, badBranch := range []string{
		otherAgentBranch,
		"agent/work",
		"agent",
		strings.TrimSuffix(ownPrefix.String(), "/"),
	} {
		req, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Identity: identity,
			Pairs:    []PairInput{{Permission: "github:write", Target: "acme/widgets@" + badBranch}},
		})
		var bad *batchError
		if req != nil || !errors.As(err, &bad) || len(bad.issues) != 1 || bad.issues[0].Code != "permission_denied" {
			t.Fatalf("RequestAccess(%q) = (%+v, %v), want permission_denied batchError", badBranch, req, err)
		}
	}

	// Own-prefix branch and non-agent branch still succeed under the rule.
	okReq, err := mgr.RequestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Pairs: []PairInput{
			{Permission: "github:write", Target: "acme/widgets@" + ownBranch},
			{Permission: "github:write", Target: "acme/widgets@release/v1"},
		},
	})
	if err != nil || !okReq.GrantedImmediately {
		t.Fatalf("own + non-agent branch request: %+v, %v", okReq, err)
	}
	sid := okReq.SessionID

	// 2. Defence in depth: pairCoversForSession denies foreign agent/ targets even
	//    when the held pair matches identically.
	foreignPair := grants.Pair{
		Permission: "github:write",
		Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: otherAgentBranch},
	}
	if pairCoversForSession(ownPrefix, foreignPair, foreignPair) {
		t.Fatal("pairCoversForSession unexpectedly allowed foreign agent branch")
	}
	bareAgentPair := grants.Pair{
		Permission: "github:write",
		Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "widgets", Branch: "agent"},
	}
	if pairCoversForSession(ownPrefix, bareAgentPair, bareAgentPair) {
		t.Fatal("pairCoversForSession unexpectedly allowed bare agent branch")
	}

	// 3. Defence in depth: even if a synthetic foreign-prefix grant were present
	//    in session state, AuthorizeGitPush, AuthorizeSession, Authorize, and
	//    GitPushBranches must all refuse it.
	repoID := githubrepo.ID("acme/widgets")
	mgr.core.mu.Lock()
	s := mgr.core.sessionsByID[sid]
	gCtx, gCancel := context.WithCancel(s.ctx)
	g := &grantState{
		id:           "gr_synthetic_foreign",
		repoBindings: map[string]repoBinding{"acme/widgets": {slug: "acme/widgets", id: repoID}},
		branchPrefix: ownPrefix,
		sessionID:    sid,
		pairs:        []grants.Pair{foreignPair},
		approvedAt:   mgr.core.now().UTC(),
		ctx:          gCtx,
		cancel:       gCancel,
	}
	s.grants[g.id] = g
	s.grantOrder = append(s.grantOrder, g.id)
	mgr.core.indexGrantLocked(s, g)
	mgr.core.mu.Unlock()

	if _, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", otherAgentBranch); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("AuthorizeGitPush(foreign) = %v, want ErrAccessDenied", err)
	}
	if _, err := mgr.AuthorizeSession(ctx, sid, foreignPair); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("AuthorizeSession(foreign) = %v, want ErrAccessDenied", err)
	}
	if _, err := mgr.Authorize(ctx, identity, foreignPair); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("Authorize(foreign) = %v, want ErrAccessDenied", err)
	}
	if got := mgr.GitPushBranches(sid, "acme", "widgets", repoID); slices.Contains(got, otherAgentBranch) {
		t.Fatalf("GitPushBranches leaked foreign branch: %v", got)
	}
}

func TestAuthorizeGitPushBindsAllMatchedGrants(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups["branches"] = []string{"github:write acme/widgets@*"}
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
			Pairs:    []PairInput{{Permission: "github:write", Target: "acme/widgets@" + branch}},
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

	auth, err := mgr.AuthorizeGitPush(ctx, sid, "acme", "widgets", "branch-a", "branch-b")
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
