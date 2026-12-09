package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestPROwnership_BranchOnlyGrantAfterRestartAndUniformDenials(t *testing.T) {
	const repoSlug = "acme/widgets"
	repoID := githubrepo.ID(repoSlug)

	cfg := &config.Config{
		Instance: "gw1",
		CredentialGroups: map[string][]string{
			"all-github": {"github:* *"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
			"all-github":             {Principals: []string{"user:" + liveApprover}},
		},
		Lifetimes: config.LifetimesConfig{
			Access: config.Duration(12 * time.Hour),
		},
		GitHub:   githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
		LoadedAt: time.Now().UTC(),
	}
	enrolledCfg := enrolled.Config(t, cfg, time.Now())

	// Start first gateway instance, enroll identity, then stop it to simulate restart.
	mgr1, err := credservice.NewUnlocked(enrolledCfg, auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewUnlocked #1: %v", err)
	}
	peerReq, _ := enrolled.Request(t, mgr1.AgentHandler(), enrolled.Origin, enrolled.Token, "worker")
	id1, err := mgr1.Admit(peerReq)
	if err != nil {
		t.Fatalf("Admit #1: %v", err)
	}
	wantPrefix := id1.BranchPrefix().String()
	if err := mgr1.Close(); err != nil {
		t.Fatalf("Close #1: %v", err)
	}

	// Restart gateway with the same durable namespace and CA: no PR creation map exists.
	mgr2, err := credservice.NewUnlocked(enrolledCfg, auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewUnlocked #2: %v", err)
	}
	defer mgr2.Close()

	identity, err := mgr2.Admit(peerReq)
	if err != nil {
		t.Fatalf("Admit after restart: %v", err)
	}
	if identity.BranchPrefix().String() != wantPrefix {
		t.Fatalf("branch prefix after restart = %q, want %q", identity.BranchPrefix().String(), wantPrefix)
	}

	ownedBranch := wantPrefix + "fix"
	siblingBranch := wantPrefix + "other"

	var (
		upstreamCalls atomic.Int32
		mutations     atomic.Int32
	)
	type prFixture struct {
		status     int
		headRepoID int64
		headRepo   string
		baseRepoID int64
		baseRepo   string
		headRef    string
		baseRef    string
	}
	fixtures := map[int]prFixture{
		10: {status: http.StatusOK, headRepoID: repoID, headRepo: repoSlug, baseRepoID: repoID, baseRepo: repoSlug, headRef: ownedBranch, baseRef: "main"},
		11: {status: http.StatusNotFound},                                                                                                                              // missing
		12: {status: http.StatusOK, headRepoID: repoID + 1, headRepo: "fork/widgets", baseRepoID: repoID, baseRepo: repoSlug, headRef: ownedBranch, baseRef: "main"},   // forked
		13: {status: http.StatusOK, headRepoID: repoID, headRepo: repoSlug, baseRepoID: repoID, baseRepo: repoSlug, headRef: "agent/other/fix", baseRef: "main"},       // foreign prefix
		14: {status: http.StatusOK, headRepoID: repoID, headRepo: repoSlug, baseRepoID: repoID, baseRepo: repoSlug, headRef: siblingBranch, baseRef: "main"},           // sibling branch
		15: {status: http.StatusOK, headRepoID: repoID + 99, headRepo: repoSlug, baseRepoID: repoID, baseRepo: repoSlug, headRef: ownedBranch, baseRef: "main"},        // wrong head repo ID
		16: {status: http.StatusOK, headRepoID: repoID, headRepo: repoSlug, baseRepoID: repoID + 99, baseRepo: repoSlug, headRef: ownedBranch, baseRef: "main"},        // wrong base repo ID
		17: {status: http.StatusOK, headRepoID: repoID, headRepo: repoSlug, baseRepoID: repoID, baseRepo: repoSlug, headRef: siblingBranch, baseRef: "release-secret"}, // sibling branch with non-default base
	}

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == concRepoPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": repoID, "full_name": repoSlug, "default_branch": "main"})
		case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, concRepoPath+"/pulls/"):
			n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, concRepoPath+"/pulls/"))
			fx, ok := fixtures[n]
			if !ok || fx.status == http.StatusNotFound {
				w.WriteHeader(http.StatusNotFound)
				_ = json.NewEncoder(w).Encode(map[string]any{"message": "Not Found"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": n,
				"title":  "PR",
				"state":  "open",
				"head": map[string]any{
					"ref":  fx.headRef,
					"sha":  concHeadSHA,
					"repo": map[string]any{"id": fx.headRepoID, "full_name": fx.headRepo},
				},
				"base": map[string]any{
					"ref":  fx.baseRef,
					"sha":  concHeadSHA,
					"repo": map[string]any{"id": fx.baseRepoID, "full_name": fx.baseRepo},
				},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments"):
			mutations.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "user": map[string]any{"login": "owner"}, "body": "ok"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	svc := NewService(mgr2, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))

	// 1. Without any live github:pr candidate, no upstream fetch may happen.
	if _, err := svc.PRComment(liveCtx(), PRCommentInput{Identity: identity, Repo: repoSlug, Number: 10, Body: "no grant"}); !errors.Is(err, credservice.ErrInvalidSession) && !errors.Is(err, credservice.ErrAccessDenied) {
		t.Fatalf("PRComment without grant: err = %v", err)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("upstream received %d calls without a live candidate grant", upstreamCalls.Load())
	}

	// 2. Grant only a branch-scoped github:pr for a foreign branch (outside prefix): still no upstream fetch.
	foreignGrant := grantLive(t, mgr2, identity, [2]string{"github:pr", repoSlug + "@main"})
	if _, err := svc.PRComment(liveCtx(), PRCommentInput{Identity: identity, Repo: repoSlug, Number: 10, Body: "foreign branch grant"}); !errors.Is(err, credservice.ErrAccessDenied) {
		t.Fatalf("PRComment with foreign-branch grant: err = %v, want ErrAccessDenied", err)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("upstream received %d calls with non-prefix branch grant", upstreamCalls.Load())
	}
	_ = mgr2.RevokeGrant(context.Background(), foreignGrant.sessionID, foreignGrant.grantIDs[0], liveApprover, nil)

	// 3. Reapprove ONLY the narrowed branch grant after restart (no github:read, no PR creation map).
	ownedGrant := grantLive(t, mgr2, identity, [2]string{"github:pr", repoSlug + "@" + ownedBranch})
	if _, err := svc.PRComment(liveCtx(), PRCommentInput{Identity: identity, Repo: repoSlug, Number: 10, Body: "after restart"}); err != nil {
		t.Fatalf("PRComment on owned branch after restart: %v", err)
	}
	if mutations.Load() != 1 {
		t.Fatalf("mutations = %d, want 1", mutations.Load())
	}

	// 4. Missing, forked, foreign-prefix, sibling-branch, and wrong-repo-ID PRs get the exact same denial
	// with no branch or existence metadata.
	for _, tc := range []struct {
		name   string
		number int
	}{
		{"missing", 11},
		{"forked", 12},
		{"foreign_prefix", 13},
		{"sibling_branch", 14},
		{"wrong_head_repo_id", 15},
		{"wrong_base_repo_id", 16},
		{"sibling_non_default_base", 17},
	} {
		t.Run(tc.name, func(t *testing.T) {
			beforeMut := mutations.Load()
			_, err := svc.PRComment(liveCtx(), PRCommentInput{Identity: identity, Repo: repoSlug, Number: tc.number, Body: "nope"})
			if !errors.Is(err, ErrPolicyDenied) {
				t.Fatalf("err = %v, want ErrPolicyDenied", err)
			}
			wantMsg := ownedPRDenied(tc.number).Error()
			if err.Error() != wantMsg {
				t.Fatalf("error message = %q, want uniform %q", err.Error(), wantMsg)
			}
			if strings.Contains(err.Error(), siblingBranch) || strings.Contains(err.Error(), "fork") || strings.Contains(err.Error(), "Not Found") || strings.Contains(err.Error(), "release-secret") || strings.Contains(err.Error(), "default branch") {
				t.Fatalf("denial leaked metadata: %q", err.Error())
			}
			if mutations.Load() != beforeMut {
				t.Fatalf("denied PR mutated upstream")
			}
		})
	}

	// 5. Withdrawing the captured grant during metadata fetch prevents mutation even if a replacement
	// grant is approved before Stage 2 completes.
	var swapped atomic.Bool
	srv2 := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == concRepoPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": repoID, "full_name": repoSlug, "default_branch": "main"})
		case r.Method == http.MethodGet && r.URL.Path == concRepoPath+"/pulls/10":
			if swapped.CompareAndSwap(false, true) {
				if err := mgr2.RevokeGrant(context.Background(), ownedGrant.sessionID, ownedGrant.grantIDs[0], liveApprover, nil); err != nil {
					t.Errorf("RevokeGrant during metadata fetch: %v", err)
				}
				// Install a fresh grant in the same generation; Stage 2 must still reject because
				// only captured grants are eligible.
				grantLive(t, mgr2, identity, [2]string{"github:pr", repoSlug})
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 10,
				"title":  "PR",
				"state":  "open",
				"head": map[string]any{
					"ref":  ownedBranch,
					"sha":  concHeadSHA,
					"repo": map[string]any{"id": repoID, "full_name": repoSlug},
				},
				"base": map[string]any{
					"ref":  "main",
					"sha":  concHeadSHA,
					"repo": map[string]any{"id": repoID, "full_name": repoSlug},
				},
			})
		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/comments"):
			mutations.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 2, "user": map[string]any{"login": "owner"}, "body": "should not run"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv2.Close()

	beforeSwapMut := mutations.Load()
	svc2 := NewService(mgr2, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv2.URL), WithHTTPClient(srv2.Client()))
	if _, err := svc2.PRComment(liveCtx(), PRCommentInput{Identity: identity, Repo: repoSlug, Number: 10, Body: "raced"}); !errors.Is(err, credservice.ErrAccessDenied) {
		t.Fatalf("PRComment after captured grant withdrawn during fetch: err = %v, want ErrAccessDenied", err)
	}
	if mutations.Load() != beforeSwapMut {
		t.Fatalf("withdrawn captured grant still reached mutation")
	}
}

func TestPROwnership_RetargetDuringMetadataLookupRejected(t *testing.T) {
	const repoSlug = "acme/widgets"
	repoID := githubrepo.ID(repoSlug)

	cfg := &config.Config{
		Instance: "gw1",
		CredentialGroups: map[string][]string{
			"all-github": {"github:* *"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
			"all-github":             {Principals: []string{"user:" + liveApprover}},
		},
		Lifetimes: config.LifetimesConfig{Access: config.Duration(12 * time.Hour)},
		GitHub:    githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
		LoadedAt:  time.Now().UTC(),
	}
	enrolledCfg := enrolled.Config(t, cfg, time.Now())
	mgr, err := credservice.NewUnlocked(enrolledCfg, auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	peerReq, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "worker")
	identity, err := mgr.Admit(peerReq)
	if err != nil {
		t.Fatal(err)
	}
	ownedBranch := identity.BranchPrefix().String() + "fix"
	grantLive(t, mgr, identity, [2]string{"github:pr", repoSlug + "@" + ownedBranch})

	var (
		retargetMode atomic.Int32 // 1 = retarget head during /repos, 2 = retarget base during /repos, 3 = race after GET in PATCH response
		retargeted   atomic.Bool
		mutations    atomic.Int32
	)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == concRepoPath:
			if retargetMode.Load() == 1 || retargetMode.Load() == 2 {
				retargeted.Store(true)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": repoID, "full_name": repoSlug, "default_branch": "main"})
		case r.Method == http.MethodGet && r.URL.Path == concRepoPath+"/pulls/42":
			headRef := ownedBranch
			baseRef := "main"
			if retargeted.Load() && retargetMode.Load() == 1 {
				headRef = "agent/other/hijacked"
			}
			if retargeted.Load() && retargetMode.Load() == 2 {
				baseRef = "release-secret"
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 42,
				"title":  "PR",
				"state":  "open",
				"head":   map[string]any{"ref": headRef, "sha": concHeadSHA, "repo": map[string]any{"id": repoID, "full_name": repoSlug}},
				"base":   map[string]any{"ref": baseRef, "sha": concHeadSHA, "repo": map[string]any{"id": repoID, "full_name": repoSlug}},
			})
		case r.Method == http.MethodPatch && r.URL.Path == concRepoPath+"/pulls/42":
			mutations.Add(1)
			// Simulate an upstream retarget that landed between final GET and PATCH.
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   42,
				"title":    "secret-foreign-title",
				"state":    "open",
				"html_url": "https://github.com/acme/widgets/pull/42",
				"head":     map[string]any{"ref": "agent/other/secret", "sha": concHeadSHA, "repo": map[string]any{"id": repoID, "full_name": repoSlug}},
				"base":     map[string]any{"ref": "prod-secret", "sha": concHeadSHA, "repo": map[string]any{"id": repoID, "full_name": repoSlug}},
			})
		case r.Method == http.MethodPost && r.URL.Path == concRepoPath+"/issues/42/comments":
			mutations.Add(1)
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "user": map[string]any{"login": "owner"}, "body": "ok"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))
	title := "updated"

	// 1. Head renamed to foreign prefix during metadata round-trip: no PATCH or disclosure.
	retargetMode.Store(1)
	retargeted.Store(false)
	if _, err := svc.PREdit(liveCtx(), PREditInput{Identity: identity, Repo: repoSlug, Number: 42, Title: &title}); !errors.Is(err, ErrPolicyDenied) || err.Error() != ownedPRDenied(42).Error() {
		t.Fatalf("PREdit after head retarget: err = %v, want %v", err, ownedPRDenied(42))
	}
	if mutations.Load() != 0 {
		t.Fatalf("retargeted PR received %d writes, want 0", mutations.Load())
	}

	// 2. Base retargeted to disallowed branch during metadata round-trip: no POST or write.
	retargetMode.Store(2)
	retargeted.Store(false)
	if _, err := svc.PRComment(liveCtx(), PRCommentInput{Identity: identity, Repo: repoSlug, Number: 42, Body: "hi"}); !errors.Is(err, ErrPolicyDenied) {
		t.Fatalf("PRComment after base retarget: err = %v, want ErrPolicyDenied", err)
	}
	if mutations.Load() != 0 {
		t.Fatalf("base-retargeted PR received %d writes, want 0", mutations.Load())
	}

	// 3. If upstream retargets after final GET, PREdit omits unverified response metadata.
	retargetMode.Store(3)
	retargeted.Store(false)
	res, err := svc.PREdit(liveCtx(), PREditInput{Identity: identity, Repo: repoSlug, Number: 42, Title: &title})
	if err != nil {
		t.Fatalf("PREdit: %v", err)
	}
	if res.HeadRef != ownedBranch || res.BaseRef != "main" || res.Title != "" || res.HeadSHA != "" || res.HTMLURL != "" {
		t.Fatalf("PREdit disclosed unverified upstream response fields: %+v", res)
	}
}

func TestPROwnership_CandidateGrantCancellationAndReselection(t *testing.T) {
	const repoSlug = "acme/widgets"
	repoID := githubrepo.ID(repoSlug)

	cfg := &config.Config{
		Instance: "gw1",
		CredentialGroups: map[string][]string{
			"all-github": {"github:* *", "sign:commit"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
			"all-github":             {Principals: []string{"user:" + liveApprover}},
		},
		Lifetimes: config.LifetimesConfig{Access: config.Duration(12 * time.Hour)},
		GitHub:    githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
		LoadedAt:  time.Now().UTC(),
	}
	enrolledCfg := enrolled.Config(t, cfg, time.Now())
	mgr, err := credservice.NewUnlocked(enrolledCfg, auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	peerReq, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "worker")
	identity, err := mgr.Admit(peerReq)
	if err != nil {
		t.Fatal(err)
	}
	ownedBranch := identity.BranchPrefix().String() + "fix"

	// Keep the identity generation alive with an unrelated sign:commit grant so
	// only grant-scoped cancellation can cancel the preliminary PR GET.
	grantLive(t, mgr, identity, [2]string{"sign:commit", ""})

	// 1. Revoking the sole candidate grant BEFORE HTTP dispatch sends zero HTTP requests.
	g1 := grantLive(t, mgr, identity, [2]string{"github:pr", repoSlug + "@" + ownedBranch})
	cand, err := mgr.CapturePROwnership(liveCtx(), identity, "acme", "widgets", 10)
	if err != nil {
		t.Fatalf("CapturePROwnership: %v", err)
	}
	if err := mgr.RevokeGrant(context.Background(), g1.sessionID, g1.grantIDs[0], liveApprover, nil); err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	srvNoHit := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer srvNoHit.Close()
	svcNoHit := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srvNoHit.URL), WithHTTPClient(srvNoHit.Client()))
	var out ghPullRequest
	if _, err := svcNoHit.fetchWithCandidate(liveCtx(), cand, "pr_comment", "acme", "widgets", []string{"repos", "acme", "widgets", "pulls", "10"}, &out); !errors.Is(err, credservice.ErrAccessDenied) {
		t.Fatalf("doOwnedPRFetch after candidate revoke: err = %v, want ErrAccessDenied", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("revoked candidate grant still dispatched %d HTTP request(s)", hits.Load())
	}

	// 2. Revoking the sole candidate grant DURING a delayed GET immediately aborts it.
	g2 := grantLive(t, mgr, identity, [2]string{"github:pr", repoSlug + "@" + ownedBranch})
	entered := make(chan struct{})
	srvCanceled := make(chan struct{})
	srvSlow := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == concRepoPath {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": repoID, "full_name": repoSlug, "default_branch": "main"})
			return
		}
		close(entered)
		<-r.Context().Done()
		close(srvCanceled)
	}))
	defer srvSlow.Close()
	svcSlow := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srvSlow.URL), WithHTTPClient(srvSlow.Client()))
	doneErr := make(chan error, 1)
	go func() {
		_, err := svcSlow.PRComment(liveCtx(), PRCommentInput{Identity: identity, Repo: repoSlug, Number: 10, Body: "slow"})
		doneErr <- err
	}()
	<-entered
	if err := mgr.RevokeGrant(context.Background(), g2.sessionID, g2.grantIDs[0], liveApprover, nil); err != nil {
		t.Fatal(err)
	}
	select {
	case <-srvCanceled:
	case <-time.After(3 * time.Second):
		t.Fatal("delayed preliminary GET was not canceled when its candidate grant was revoked")
	}
	select {
	case err := <-doneErr:
		if !errors.Is(err, credservice.ErrAccessDenied) {
			t.Fatalf("PRComment after in-flight candidate revoke: err = %v, want ErrAccessDenied", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("PRComment did not return promptly after candidate grant revoke")
	}

	// 3. With two captured candidate grants, revoking the first reselects the second.
	ga := grantLive(t, mgr, identity, [2]string{"github:pr", repoSlug + "@" + ownedBranch})
	gb := grantLive(t, mgr, identity, [2]string{"github:pr", repoSlug})
	defer func() {
		_ = mgr.RevokeGrant(context.Background(), gb.sessionID, gb.grantIDs[0], liveApprover, nil)
	}()
	cand2, err := mgr.CapturePROwnership(liveCtx(), identity, "acme", "widgets", 10)
	if err != nil {
		t.Fatal(err)
	}
	// Revoke whichever grant was chosen first; the other captured candidate must take over.
	firstID := cand2.FetchAuth.GrantID
	if err := mgr.RevokeGrant(context.Background(), ga.sessionID, firstID, liveApprover, nil); err != nil {
		t.Fatal(err)
	}
	reselected, err := cand2.LiveFetchAuth()
	if err != nil || reselected.GrantID == firstID {
		t.Fatalf("LiveFetchAuth after revoking first candidate: res=%+v err=%v", reselected, err)
	}
}

func TestPROwnership_ZeroNetworkLookupAfterFinalPRGet(t *testing.T) {
	const repoSlug = "acme/widgets"
	repoID := githubrepo.ID(repoSlug)

	var (
		eventsMu sync.Mutex
		events   []string
	)
	record := func(ev string) {
		eventsMu.Lock()
		events = append(events, ev)
		eventsMu.Unlock()
	}

	cfg := &config.Config{
		Instance: "gw1",
		CredentialGroups: map[string][]string{
			"all-github": {"github:* *"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
			"all-github":             {Principals: []string{"user:" + liveApprover}},
		},
		Lifetimes: config.LifetimesConfig{Access: config.Duration(12 * time.Hour)},
		GitHub:    githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
		LoadedAt:  time.Now().UTC(),
	}
	enrolledCfg := enrolled.Config(t, cfg, time.Now())
	mgr, err := credservice.NewUnlocked(enrolledCfg, auditlog.New(&bytes.Buffer{}, 50), credservice.WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
		record("resolve:" + slug)
		return repoID, nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer mgr.Close()
	peerReq, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "worker")
	identity, err := mgr.Admit(peerReq)
	if err != nil {
		t.Fatal(err)
	}
	ownedBranch := identity.BranchPrefix().String() + "fix"
	grantLive(t, mgr, identity, [2]string{"github:pr", repoSlug + "@" + ownedBranch})

	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		record(r.Method + " " + r.URL.Path)
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == concRepoPath:
			_ = json.NewEncoder(w).Encode(map[string]any{"id": repoID, "full_name": repoSlug, "default_branch": "main"})
		case r.Method == http.MethodGet && r.URL.Path == concRepoPath+"/pulls/42":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 42,
				"title":  "PR",
				"state":  "open",
				"head":   map[string]any{"ref": ownedBranch, "sha": concHeadSHA, "repo": map[string]any{"id": repoID, "full_name": repoSlug}},
				"base":   map[string]any{"ref": "main", "sha": concHeadSHA, "repo": map[string]any{"id": repoID, "full_name": repoSlug}},
			})
		case r.Method == http.MethodPatch && r.URL.Path == concRepoPath+"/pulls/42":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number": 42,
				"title":  "Updated",
				"state":  "open",
				"head":   map[string]any{"ref": ownedBranch, "sha": concHeadSHA, "repo": map[string]any{"id": repoID, "full_name": repoSlug}},
				"base":   map[string]any{"ref": "main", "sha": concHeadSHA, "repo": map[string]any{"id": repoID, "full_name": repoSlug}},
			})
		case r.Method == http.MethodPost && r.URL.Path == concRepoPath+"/issues/42/comments":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"id": 1, "user": map[string]any{"login": "owner"}, "body": "ok"})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv.URL), WithHTTPClient(srv.Client()))

	title := "Updated"
	events = nil
	if _, err := svc.PREdit(liveCtx(), PREditInput{Identity: identity, Repo: repoSlug, Number: 42, Title: &title}); err != nil {
		t.Fatalf("PREdit: %v", err)
	}
	wantEdit := []string{
		"resolve:acme/widgets",
		"GET " + concRepoPath,
		"GET " + concRepoPath + "/pulls/42",
		"PATCH " + concRepoPath + "/pulls/42",
	}
	if strings.Join(events, ",") != strings.Join(wantEdit, ",") {
		t.Fatalf("PREdit sequence = %v, want %v (no network call may occur after final PR GET)", events, wantEdit)
	}

	events = nil
	if _, err := svc.PRComment(liveCtx(), PRCommentInput{Identity: identity, Repo: repoSlug, Number: 42, Body: "ok"}); err != nil {
		t.Fatalf("PRComment: %v", err)
	}
	wantComment := []string{
		"resolve:acme/widgets",
		"GET " + concRepoPath,
		"GET " + concRepoPath + "/pulls/42",
		"POST " + concRepoPath + "/issues/42/comments",
	}
	if strings.Join(events, ",") != strings.Join(wantComment, ",") {
		t.Fatalf("PRComment sequence = %v, want %v (no network call may occur after final PR GET)", events, wantComment)
	}
}
