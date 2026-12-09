package gitgw

import (
	"io"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestGitTransportGrantScope(t *testing.T) {
	cfg := &config.Config{
		Instance: "git-test",
		Lifetimes: config.LifetimesConfig{
			Access: config.Duration(time.Hour),
		},
		CredentialGroups: map[string][]string{
			"github": {"github:* *"},
		},
		Access: map[string]*config.AccessEntry{
			"github": {Principals: []string{"user:approver"}},
		},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	e := newConcEnvWithAuthorizer(t, mgr)
	ctx := t.Context()
	repo := concOwner + "/" + concRepo
	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "git")
	identity, err := mgr.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	grant := func(pairs ...credservice.PairInput) *credservice.RequestAccessResult {
		t.Helper()
		req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: pairs})
		if err != nil || req.RequestID == "" {
			t.Fatalf("request access: %+v, %v", req, err)
		}
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil {
			t.Fatalf("approve view: %v", err)
		}
		if _, err := mgr.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), req.RequestID, "approver", nil); err != nil {
			t.Fatalf("approve access: %v", err)
		}
		return req
	}

	// Start with a branch-read grant, then add a branch-write grant for
	// exactly one branch inside the identity's typed branch prefix.
	session := grant(credservice.PairInput{Permission: "github:read", Target: repo + "@main"})
	if out, err := e.lsRemote(session.SessionID); err == nil ||
		!strings.Contains(out, "missing github:read "+repo) ||
		!strings.Contains(out, "gw request github:read="+repo) {
		t.Fatalf("branch read unexpectedly admitted fetch or lacked hint: %v\n%s", err, out)
	}
	branch := identity.BranchPrefix().String() + "allowed"
	other := identity.BranchPrefix().String() + "other"
	grant(credservice.PairInput{Permission: "github:write", Target: repo + "@" + branch})

	oid := e.commit(e.mainOID, "agent change")
	ref := func(branch string) string { return "refs/heads/" + branch }
	out, err := concGit(e.local, e.clientEnv(session.SessionID), "push", "--quiet", e.url(), oid+":"+ref(branch), oid+":"+ref(other))
	if err == nil ||
		!strings.Contains(out, "missing github:write "+repo+"@"+other) ||
		!strings.Contains(out, "gw request github:write="+repo+"@"+other) {
		t.Fatalf("mixed-scope push was not denied for the ungranted branch: %v\n%s", err, out)
	}
	if got := e.upstreamPushLog(); len(got) != 0 {
		t.Fatalf("denied push changed upstream: %+v", got)
	}
	if out, err := e.push(session.SessionID, oid, ref(branch)); err != nil {
		t.Fatalf("push to granted branch: %v\n%s", err, out)
	}

	grant(
		credservice.PairInput{Permission: "github:write", Target: repo},
		credservice.PairInput{Permission: "github:read", Target: repo},
	)
	if out, err := e.push(session.SessionID, oid, ref(other)); err != nil {
		t.Fatalf("repo-wide push to other branch: %v\n%s", err, out)
	}
	if out, err := e.lsRemote(session.SessionID); err != nil || !strings.Contains(out, ref(other)) {
		t.Fatalf("repo-wide fetch: %v\n%s", err, out)
	}
	upstream := refsOf(t, e.upRepo)
	for _, name := range []string{branch, other} {
		if got := upstream[ref(name)]; got != oid {
			t.Errorf("upstream %s = %q, want %s", name, got, oid)
		}
	}
}

func TestNonAgentBranchPushPolicy(t *testing.T) {
	cfg := &config.Config{
		Instance: "git-nonagent-policy-test",
		Lifetimes: config.LifetimesConfig{
			Access: config.Duration(time.Hour),
		},
		CredentialGroups: map[string][]string{
			"github": {"github:* *", "github:write " + concOwner + "/*@*"},
		},
		Access: map[string]*config.AccessEntry{
			"github": {Principals: []string{"user:approver"}},
		},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	repo := concOwner + "/" + concRepo
	e := newConcEnvWithAuthorizer(t, mgr)
	ctx := t.Context()

	// Seed an existing non-agent branch (release) in upstream.
	releaseBase := e.commit(e.mainOID, "release base")
	concGitMust(t, e.local, "push", "--quiet", e.upRepo, releaseBase+":refs/heads/release")

	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "writer")
	identity, err := mgr.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	grant := func(pairs ...credservice.PairInput) *credservice.RequestAccessResult {
		t.Helper()
		req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: pairs})
		if err != nil || req.RequestID == "" {
			t.Fatalf("request access: %+v, %v", req, err)
		}
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil {
			t.Fatalf("approve view: %v", err)
		}
		if _, err := mgr.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), req.RequestID, "approver", nil); err != nil {
			t.Fatalf("approve access: %v", err)
		}
		return req
	}

	// Start with repo-wide read and repo-wide write only.
	session := grant(
		credservice.PairInput{Permission: "github:read", Target: repo},
		credservice.PairInput{Permission: "github:write", Target: repo},
	)
	sid := session.SessionID

	// 1. Repo-wide write does NOT allow pushing to main or release; denial suggests exact grant.
	mainNext := e.commit(e.mainOID, "fast-forward main")
	if out, err := e.push(sid, mainNext, "refs/heads/main"); err == nil ||
		!strings.Contains(out, "missing github:write "+repo+"@main") ||
		!strings.Contains(out, "gw request github:write="+repo+"@main") {
		t.Fatalf("repo-wide write unexpectedly allowed main or lacked hint: %v\n%s", err, out)
	}
	releaseNext := e.commit(releaseBase, "fast-forward release")
	if out, err := e.push(sid, releaseNext, "refs/heads/release"); err == nil ||
		!strings.Contains(out, "missing github:write "+repo+"@release") ||
		!strings.Contains(out, "gw request github:write="+repo+"@release") {
		t.Fatalf("repo-wide write unexpectedly allowed release or lacked hint: %v\n%s", err, out)
	}

	// Own-prefix push works (including non-fast-forward updates; GitHub rulesets control force pushes).
	ownRef := "refs/heads/" + identity.BranchPrefix().String() + "work"
	ownC1 := e.commit(e.mainOID, "own c1")
	ownC2 := e.commit(e.mainOID, "own c2 (rewritten)")
	if out, err := e.push(sid, ownC1, ownRef); err != nil {
		t.Fatalf("own-prefix push: %v\n%s", err, out)
	}
	if out, err := concGit(e.local, e.clientEnv(sid), "push", "--quiet", "--force", e.url(), ownC2+":"+ownRef); err != nil {
		t.Fatalf("own-prefix force push: %v\n%s", err, out)
	}

	// 2. Grant exact branches: main, release, new-branch.
	grant(
		credservice.PairInput{Permission: "github:write", Target: repo + "@main"},
		credservice.PairInput{Permission: "github:write", Target: repo + "@release"},
		credservice.PairInput{Permission: "github:write", Target: repo + "@new-branch"},
	)

	// Push to main succeeds.
	if out, err := e.push(sid, mainNext, "refs/heads/main"); err != nil {
		t.Fatalf("exact-grant push to main failed: %v\n%s", err, out)
	}
	if got := refsOf(t, e.upRepo)["refs/heads/main"]; got != mainNext {
		t.Fatalf("upstream main = %q, want %s", got, mainNext)
	}

	// Delete of granted non-agent branch is REJECTED.
	if out, err := concGit(e.local, e.clientEnv(sid), "push", "--quiet", e.url(), ":refs/heads/release"); err == nil ||
		!strings.Contains(out, "branch deletion is not allowed") {
		t.Fatalf("delete of release unexpectedly succeeded: %v\n%s", err, out)
	}

	// Tag and notes pushes stay REJECTED.
	if out, err := concGit(e.local, e.clientEnv(sid), "push", "--quiet", e.url(), mainNext+":refs/tags/v2.0.0"); err == nil ||
		!strings.Contains(out, "pushing tags is not allowed") {
		t.Fatalf("tag push unexpectedly succeeded: %v\n%s", err, out)
	}
	if out, err := concGit(e.local, e.clientEnv(sid), "push", "--quiet", e.url(), mainNext+":refs/notes/commits"); err == nil ||
		!strings.Contains(out, "not under refs/heads/ or refs/tags/") {
		t.Fatalf("notes push unexpectedly succeeded: %v\n%s", err, out)
	}

	// New granted non-agent branch succeeds.
	validNewBranch := e.commit(mainNext, "new non-agent branch")
	if out, err := e.push(sid, validNewBranch, "refs/heads/new-branch"); err != nil {
		t.Fatalf("valid new non-agent branch failed: %v\n%s", err, out)
	}
}

func TestOwnPrefixReservedSuffixesRejected(t *testing.T) {
	cfg := &config.Config{
		Instance: "git-own-prefix-suffix-test",
		Lifetimes: config.LifetimesConfig{
			Access: config.Duration(time.Hour),
		},
		CredentialGroups: map[string][]string{
			"github": {"github:* *"},
		},
		Access: map[string]*config.AccessEntry{
			"github": {Principals: []string{"user:approver"}},
		},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	e := newConcEnvWithAuthorizer(t, mgr)
	ctx := t.Context()
	repo := concOwner + "/" + concRepo

	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "writer")
	identity, err := mgr.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{
		Identity: identity,
		Pairs: []credservice.PairInput{
			{Permission: "github:read", Target: repo},
			{Permission: "github:write", Target: repo},
		},
	})
	if err != nil || req.RequestID == "" {
		t.Fatalf("request access: %+v, %v", req, err)
	}
	view, err := mgr.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatalf("approve view: %v", err)
	}
	if _, err := mgr.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), req.RequestID, "approver", nil); err != nil {
		t.Fatalf("approve access: %v", err)
	}

	oid := e.commit(e.mainOID, "reserved suffix commit")
	goodRef := "refs/heads/" + identity.BranchPrefix().String() + "ok"
	if out, err := e.push(req.SessionID, oid, goodRef); err != nil {
		t.Fatalf("seed own-prefix push: %v\n%s", err, out)
	}
	beforeLog := len(e.upstreamPushLog())

	badSuffixes := []string{"HEAD", "-foo", "refs/heads/main", "@"}
	for _, suffix := range badSuffixes {
		badRef := "refs/heads/" + identity.BranchPrefix().String() + suffix
		if out, err := e.push(req.SessionID, oid, badRef); err == nil {
			t.Fatalf("push to %q under repo-wide write unexpectedly succeeded:\n%s", badRef, out)
		}
		_, _, reason, ok := evaluatePushUpdates(
			[]RefUpdate{{OldOID: zeroOID, NewOID: oid, Ref: badRef}},
			pushPolicyRules{BranchPrefix: identity.BranchPrefix()},
		)
		if ok || reason != "disallowed_ref" {
			t.Fatalf("evaluatePushUpdates(%q) = (ok=%v, reason=%q), want false/disallowed_ref", badRef, ok, reason)
		}
	}
	if got := len(e.upstreamPushLog()); got != beforeLog {
		t.Fatalf("rejected own-prefix reserved suffix push reached upstream (before=%d after=%d)", beforeLog, got)
	}
}

func TestRevokingBranchGrantBeforeForwardCancelsPush(t *testing.T) {
	cfg := &config.Config{
		Instance: "git-revoke-midpush-branch-test",
		Lifetimes: config.LifetimesConfig{
			Access: config.Duration(time.Hour),
		},
		CredentialGroups: map[string][]string{
			"github": {"github:* *", "github:write " + concOwner + "/*@*"},
		},
		Access: map[string]*config.AccessEntry{
			"github": {Principals: []string{"user:approver"}},
		},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 50), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	e := newConcEnvWithAuthorizer(t, mgr)
	ctx := t.Context()
	repo := concOwner + "/" + concRepo

	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "writer")
	identity, err := mgr.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	grant := func(pairs ...credservice.PairInput) (sessionID, grantID string) {
		t.Helper()
		req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{Identity: identity, Pairs: pairs})
		if err != nil || req.RequestID == "" {
			t.Fatalf("request access: %+v, %v", req, err)
		}
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil {
			t.Fatalf("approve view: %v", err)
		}
		approved, err := mgr.ApproveRequest(credservice.WithRequestNonce(credservice.WithApprovalTerms(ctx, view.Terms), view.RequestNonce), req.RequestID, "approver", nil)
		if err != nil {
			t.Fatalf("approve access: %v", err)
		}
		return req.SessionID, approved.GrantID
	}

	sid, _ := grant(credservice.PairInput{Permission: "github:read", Target: repo})
	_, _ = grant(credservice.PairInput{Permission: "github:write", Target: repo + "@branch-a"})
	_, grantB := grant(credservice.PairInput{Permission: "github:write", Target: repo + "@branch-b"})

	oidA := e.commit(e.mainOID, "branch-a commit")
	oidB := e.commit(e.mainOID, "branch-b commit")

	// Gate the upstream git-receive-pack exec so we can revoke branch-b's grant
	// after push admission and before the agent's command list is forwarded.
	gate := e.up.setGate("git-receive-pack")
	defer gate.open()

	type pushRes struct {
		out string
		err error
	}
	done := make(chan pushRes, 1)
	go func() {
		out, err := concGit(e.local, e.clientEnv(sid), "push", "--quiet", e.url(),
			oidA+":refs/heads/branch-a",
			oidB+":refs/heads/branch-b",
		)
		done <- pushRes{out: out, err: err}
	}()

	waitOrFatal(t, gate.arrived, "upstream receive-pack arrival")

	// Revoke ONLY the second branch's grant while upstream advertisement is gated.
	if err := mgr.RevokeGrant(ctx, sid, grantB, "approver", nil); err != nil {
		t.Fatalf("RevokeGrant(branch-b): %v", err)
	}
	gate.open()

	select {
	case res := <-done:
		if res.err == nil {
			t.Fatalf("push unexpectedly succeeded after branch-b grant revocation:\n%s", res.out)
		}
		if !strings.Contains(res.out, "[remote rejected]") || !strings.Contains(res.out, "branch-b") {
			t.Fatalf("expected remote rejected for branch-b, got:\n%s", res.out)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("push did not finish after branch-b grant was revoked")
	}

	upRefs := refsOf(t, e.upRepo)
	for _, ref := range []string{"refs/heads/branch-a", "refs/heads/branch-b"} {
		if got := upRefs[ref]; got != "" {
			t.Fatalf("upstream %s unexpectedly created (%q) after revocation", ref, got)
		}
	}
}
