package gitgw

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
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
	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, mgr)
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

func runRawReceivePack(t *testing.T, h *Handler, sessionID string, stdinPayload []byte) (stdout, stderr []byte) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	server, client := net.Pipe()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.HandleExec(ctx, sshgw.GitExecRequest{
			SessionID: sessionID,
			Command:   "git-receive-pack '" + concOwner + "/" + concRepo + ".git'",
			Channel:   &frameChannel{conn: server},
		})
	}()

	var outBuf, errBuf bytes.Buffer
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		for {
			typ, payload, err := readFrame(client)
			if err != nil {
				return
			}
			switch typ {
			case frameStdout:
				outBuf.Write(payload)
			case frameStderr:
				errBuf.Write(payload)
			}
		}
	}()

	if len(stdinPayload) > 0 {
		if err := writeFrame(client, frameStdin, stdinPayload); err != nil && err != io.EOF {
			t.Fatalf("write stdin frame: %v", err)
		}
	}
	_ = writeFrame(client, frameStdinEOF, nil)
	<-done
	_ = client.Close()
	<-readDone
	return outBuf.Bytes(), errBuf.Bytes()
}

func TestReceivePackHidesRefsWithoutRepoRead(t *testing.T) {
	cfg := &config.Config{
		Instance: "git-hide-refs-test",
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

	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, mgr)
	ctx := t.Context()
	repo := concOwner + "/" + concRepo

	// Seed main with compressible content (for thin-delta push) plus hidden branches and tags.
	baseData := bytes.Repeat([]byte("shared baseline line 0123456789abcdef\n"), 200)
	mainOID := commitBlobInRepo(t, e.local, e.mainOID, baseData, "baseline file on main")
	concGitMust(t, e.local, "push", "--quiet", e.upRepo, mainOID+":refs/heads/main")
	e.mainOID = mainOID

	sharedHiddenBlob := []byte("blob already present on a hidden branch\n")
	secretOID := commitBlobInRepo(t, e.local, mainOID, sharedHiddenBlob, "unadvertised feature commit")
	otherAgentOID := e.commit(mainOID, "another agent branch commit")
	concGitMust(t, e.local, "push", "--quiet", e.upRepo,
		secretOID+":refs/heads/secret-feature",
		otherAgentOID+":refs/heads/agent/other-00000000/private",
	)
	concGitMust(t, e.upRepo, "update-ref", "refs/tags/v1.0.0", mainOID)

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

	// Grant ONLY branch-scoped write (no repo-wide github:read; branch-read on main does not grant repo-wide read).
	ownBranch := identity.BranchPrefix().String() + "work"
	sharedBlobBranch := identity.BranchPrefix().String() + "shared-blob"
	session := grant(
		credservice.PairInput{Permission: "github:read", Target: repo + "@main"},
		credservice.PairInput{Permission: "github:write", Target: repo + "@" + ownBranch},
		credservice.PairInput{Permission: "github:write", Target: repo + "@" + sharedBlobBranch},
	)

	// 1. Receive-pack ref advertisement hides non-default branches, other agents' branches, and tags.
	bannerBytes, _ := runRawReceivePack(t, e.h, session.SessionID, []byte("0000"))
	banner := string(bannerBytes)
	if !strings.Contains(banner, "refs/heads/main") {
		t.Fatalf("expected default branch refs/heads/main in receive-pack banner:\n%s", banner)
	}
	for _, hidden := range []string{
		"refs/heads/secret-feature",
		"refs/heads/agent/other-00000000/private",
		"refs/tags/v1.0.0",
		secretOID,
		otherAgentOID,
	} {
		if strings.Contains(banner, hidden) {
			t.Fatalf("write-only receive-pack leaked hidden ref or OID %q:\n%s", hidden, banner)
		}
	}

	// 2. Legitimate new-branch push, thin-delta fast-forward push, and small push
	//    introducing a blob identical to one on a hidden branch all succeed cleanly.
	c1 := commitBlobInRepo(t, e.local, mainOID, append(append([]byte(nil), baseData...), []byte("edit 1\n")...), "own commit 1")
	if out, err := e.push(session.SessionID, c1, "refs/heads/"+ownBranch); err != nil {
		t.Fatalf("legitimate write-only new-branch push failed: %v\n%s", err, out)
	}
	c2 := commitBlobInRepo(t, e.local, c1, append(append([]byte(nil), baseData...), []byte("edit 2\n")...), "own commit 2")
	if out, err := e.push(session.SessionID, c2, "refs/heads/"+ownBranch); err != nil {
		t.Fatalf("legitimate write-only fast-forward push failed: %v\n%s", err, out)
	}
	cShared := commitBlobInRepo(t, e.local, mainOID, sharedHiddenBlob, "independent commit with identical blob")
	if out, err := e.push(session.SessionID, cShared, "refs/heads/"+sharedBlobBranch); err != nil {
		t.Fatalf("small write-only push with blob matching hidden branch failed: %v\n%s", err, out)
	}

	// Own pushed branch is advertised back to the same identity on subsequent pushes.
	bannerAfterBytes, _ := runRawReceivePack(t, e.h, session.SessionID, []byte("0000"))
	if !strings.Contains(string(bannerAfterBytes), "refs/heads/"+ownBranch) {
		t.Fatalf("own branch %s missing from receive-pack banner:\n%s", ownBranch, string(bannerAfterBytes))
	}

	// 3. Once repo-wide github:read is granted, all refs are advertised again.
	grant(credservice.PairInput{Permission: "github:read", Target: repo})
	fullBannerBytes, _ := runRawReceivePack(t, e.h, session.SessionID, []byte("0000"))
	fullBanner := string(fullBannerBytes)
	for _, visible := range []string{"refs/heads/secret-feature", "refs/tags/v1.0.0", secretOID} {
		if !strings.Contains(fullBanner, visible) {
			t.Fatalf("receive-pack with repo-wide read omitted %q:\n%s", visible, fullBanner)
		}
	}
}

func commitPathInRepo(t *testing.T, repoDir, parent, relPath, content, msg string) string {
	t.Helper()
	work := t.TempDir()
	concGitMust(t, "", "init", "-b", "tmp", work)
	concGitMust(t, work, "config", "user.name", "Test")
	concGitMust(t, work, "config", "user.email", "test@example.com")
	if parent != "" {
		concGitMust(t, work, "fetch", "--quiet", repoDir, parent)
		concGitMust(t, work, "checkout", "--quiet", "FETCH_HEAD")
	}
	fullPath := filepath.Join(work, relPath)
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fullPath, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	concGitMust(t, work, "add", relPath)
	concGitMust(t, work, "commit", "-m", msg)
	oid := strings.TrimSpace(concGitMust(t, work, "rev-parse", "HEAD"))
	concGitMust(t, work, "push", "--quiet", repoDir, oid+":refs/heads/tmp-push-"+oid[:12])
	concGitMust(t, repoDir, "update-ref", "-d", "refs/heads/tmp-push-"+oid[:12])
	return oid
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
	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{ForceOwnPrefix: true}, mgr, func(c *Config) {
		c.Repos = map[string]githubpolicy.RepoPolicy{
			repo: {ProtectedPaths: []string{"protected/"}},
		}
	})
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

	// Own-prefix push and force-push still work under ForceOwnPrefix: true.
	ownRef := "refs/heads/" + identity.BranchPrefix().String() + "work"
	ownC1 := e.commit(e.mainOID, "own c1")
	ownC2 := e.commit(e.mainOID, "own c2 (rewritten)")
	if out, err := e.push(sid, ownC1, ownRef); err != nil {
		t.Fatalf("own-prefix push: %v\n%s", err, out)
	}
	if out, err := concGit(e.local, e.clientEnv(sid), "push", "--quiet", "--force", e.url(), ownC2+":"+ownRef); err != nil {
		t.Fatalf("own-prefix force push with ForceOwnPrefix=true: %v\n%s", err, out)
	}

	// 2. Grant exact branches: main, release, new-branch.
	grant(
		credservice.PairInput{Permission: "github:write", Target: repo + "@main"},
		credservice.PairInput{Permission: "github:write", Target: repo + "@release"},
		credservice.PairInput{Permission: "github:write", Target: repo + "@new-branch"},
	)

	// Fast-forward push to main succeeds.
	if out, err := e.push(sid, mainNext, "refs/heads/main"); err != nil {
		t.Fatalf("exact-grant fast-forward push to main failed: %v\n%s", err, out)
	}
	if got := refsOf(t, e.upRepo)["refs/heads/main"]; got != mainNext {
		t.Fatalf("upstream main = %q, want %s", got, mainNext)
	}

	// Non-fast-forward push to main is REJECTED even with ForceOwnPrefix: true.
	mainDiverged := e.commit(e.mainOID, "diverged main")
	if out, err := concGit(e.local, e.clientEnv(sid), "push", "--quiet", "--force", e.url(), mainDiverged+":refs/heads/main"); err == nil ||
		!strings.Contains(out, "non-fast-forward update is not allowed") {
		t.Fatalf("non-ff push to main unexpectedly succeeded: %v\n%s", err, out)
	}

	// Delete of granted non-agent branch is REJECTED.
	if out, err := concGit(e.local, e.clientEnv(sid), "push", "--quiet", e.url(), ":refs/heads/release"); err == nil ||
		!strings.Contains(out, "branch deletion is not allowed") {
		t.Fatalf("delete of release unexpectedly succeeded: %v\n%s", err, out)
	}

	// Tag and notes pushes stay REJECTED.
	if out, err := concGit(e.local, e.clientEnv(sid), "push", "--quiet", e.url(), mainNext+":refs/tags/v2.0.0"); err == nil {
		t.Fatalf("tag push unexpectedly succeeded:\n%s", out)
	}
	if out, err := concGit(e.local, e.clientEnv(sid), "push", "--quiet", e.url(), mainNext+":refs/notes/commits"); err == nil {
		t.Fatalf("notes push unexpectedly succeeded:\n%s", out)
	}

	// New non-agent branch must descend from the current default branch (mainNext).
	orphanOID := commitPathInRepo(t, e.local, "", "orphan.txt", "orphan\n", "orphan commit")
	if out, err := e.push(sid, orphanOID, "refs/heads/new-branch"); err == nil ||
		!strings.Contains(out, "new branch must descend from the current default branch") {
		t.Fatalf("orphan new non-agent branch unexpectedly succeeded: %v\n%s", err, out)
	}
	validNewBranch := e.commit(mainNext, "new non-agent branch from default")
	if out, err := e.push(sid, validNewBranch, "refs/heads/new-branch"); err != nil {
		t.Fatalf("valid new non-agent branch failed: %v\n%s", err, out)
	}

	// Protected paths (.github/ and configured protected/) remain enforced on non-agent branches.
	ghDirOID := commitPathInRepo(t, e.local, mainNext, ".github/workflows/ci.yml", "name: ci\n", "touch workflow")
	if out, err := e.push(sid, ghDirOID, "refs/heads/main"); err == nil ||
		!strings.Contains(out, `touches protected path ".github/workflows/ci.yml"`) {
		t.Fatalf(".github/ push to main unexpectedly succeeded: %v\n%s", err, out)
	}
	protOID := commitPathInRepo(t, e.local, mainNext, "protected/secret.txt", "secret\n", "touch protected")
	if out, err := e.push(sid, protOID, "refs/heads/main"); err == nil ||
		!strings.Contains(out, `touches protected path "protected/secret.txt"`) {
		t.Fatalf("protected/ push to main unexpectedly succeeded: %v\n%s", err, out)
	}
	if got := refsOf(t, e.upRepo)["refs/heads/main"]; got != mainNext {
		t.Fatalf("upstream main changed after rejected pushes: %q, want %s", got, mainNext)
	}
}

func TestReceivePackUnhidesExactGrantedBranches(t *testing.T) {
	cfg := &config.Config{
		Instance: "git-unhide-granted-test",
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

	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, mgr)
	ctx := t.Context()
	repo := concOwner + "/" + concRepo

	releaseOID := e.commit(e.mainOID, "existing release branch")
	secretOID := e.commit(e.mainOID, "hidden secret branch")
	secretNestedOID := e.commit(e.mainOID, "hidden nested branch")
	concGitMust(t, e.local, "push", "--quiet", e.upRepo,
		releaseOID+":refs/heads/release",
		secretOID+":refs/heads/secret-feature",
		secretNestedOID+":refs/heads/secret-dir/private",
	)
	concGitMust(t, e.upRepo, "update-ref", "refs/tags/v1.0.0", e.mainOID)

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

	// Grant exact writes on existing `release` and nonexistent `secret-dir` (no github:read).
	session := grant(
		credservice.PairInput{Permission: "github:write", Target: repo + "@release"},
		credservice.PairInput{Permission: "github:write", Target: repo + "@secret-dir"},
	)

	// Receive-pack advertises main and existing granted `release`, while keeping
	// unrelated branches, tags, AND `secret-dir/private` hidden (no prefix leak).
	bannerBytes, _ := runRawReceivePack(t, e.h, session.SessionID, []byte("0000"))
	banner := string(bannerBytes)
	for _, want := range []string{"refs/heads/main", "refs/heads/release", releaseOID} {
		if !strings.Contains(banner, want) {
			t.Fatalf("receive-pack banner missing %q:\n%s", want, banner)
		}
	}
	for _, hidden := range []string{
		"refs/heads/secret-feature",
		"refs/heads/secret-dir/private",
		"refs/tags/v1.0.0",
		secretOID,
		secretNestedOID,
	} {
		if strings.Contains(banner, hidden) {
			t.Fatalf("receive-pack banner leaked hidden ref or OID %q:\n%s", hidden, banner)
		}
	}

	// Fast-forward push to existing `release` succeeds without repo-wide github:read.
	releaseNext := e.commit(releaseOID, "advance release")
	if out, err := e.push(session.SessionID, releaseNext, "refs/heads/release"); err != nil {
		t.Fatalf("fast-forward push to existing granted branch without repo read failed: %v\n%s", err, out)
	}
	if got := refsOf(t, e.upRepo)["refs/heads/release"]; got != releaseNext {
		t.Fatalf("upstream release = %q, want %s", got, releaseNext)
	}

	// Probing an ungranted hidden branch must fail with access denied, not "ref already exists".
	probeOID := e.commit(e.mainOID, "probe hidden branch")
	if out, err := e.push(session.SessionID, probeOID, "refs/heads/secret-feature"); err == nil ||
		strings.Contains(out, "ref already exists") ||
		!strings.Contains(out, "missing github:write "+repo+"@secret-feature") {
		t.Fatalf("hidden branch probe leaked existence or wrong error: %v\n%s", err, out)
	}
}

func TestCreateNewGrantedBranchWithoutRepoRead(t *testing.T) {
	cfg := &config.Config{
		Instance: "git-create-new-no-read-test",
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

	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, mgr)
	ctx := t.Context()
	repo := concOwner + "/" + concRepo

	secretOID := e.commit(e.mainOID, "hidden branch")
	concGitMust(t, e.local, "push", "--quiet", e.upRepo, secretOID+":refs/heads/secret-feature")
	concGitMust(t, e.upRepo, "update-ref", "refs/tags/v1.0.0", e.mainOID)

	request, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "writer")
	identity, err := mgr.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{
		Identity: identity,
		Pairs:    []credservice.PairInput{{Permission: "github:write", Target: repo + "@brand-new"}},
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

	// Creating the granted nonexistent branch without repo-wide read succeeds end-to-end
	// and client, mirror, and upstream all agree on the new ref.
	newOID := e.commit(e.mainOID, "create brand-new branch")
	if out, err := e.push(req.SessionID, newOID, "refs/heads/brand-new"); err != nil {
		t.Fatalf("creating new granted branch without repo read failed: %v\n%s", err, out)
	}
	if got := refsOf(t, e.upRepo)["refs/heads/brand-new"]; got != newOID {
		t.Fatalf("upstream refs/heads/brand-new = %q, want %s", got, newOID)
	}
	mirrorRefs := refsOf(t, e.h.mirrorPath(githubrepo.ID(repo)))
	if got := mirrorRefs["refs/heads/brand-new"]; got != newOID {
		t.Fatalf("mirror refs/heads/brand-new = %q, want %s", got, newOID)
	}

	// Subsequent banner advertises brand-new while still hiding unrelated refs.
	bannerBytes, _ := runRawReceivePack(t, e.h, req.SessionID, []byte("0000"))
	banner := string(bannerBytes)
	if !strings.Contains(banner, "refs/heads/brand-new") || !strings.Contains(banner, newOID) {
		t.Fatalf("receive-pack banner missing newly created branch:\n%s", banner)
	}
	for _, hidden := range []string{"refs/heads/secret-feature", "refs/tags/v1.0.0", secretOID} {
		if strings.Contains(banner, hidden) {
			t.Fatalf("receive-pack banner leaked hidden ref %q:\n%s", hidden, banner)
		}
	}

	// Fast-forward update on brand-new also succeeds without repo-wide read.
	nextOID := e.commit(newOID, "advance brand-new")
	if out, err := e.push(req.SessionID, nextOID, "refs/heads/brand-new"); err != nil {
		t.Fatalf("fast-forward push to brand-new failed: %v\n%s", err, out)
	}
	if got := refsOf(t, e.upRepo)["refs/heads/brand-new"]; got != nextOID {
		t.Fatalf("upstream refs/heads/brand-new = %q, want %s", got, nextOID)
	}
	if got := refsOf(t, e.h.mirrorPath(githubrepo.ID(repo)))["refs/heads/brand-new"]; got != nextOID {
		t.Fatalf("mirror refs/heads/brand-new = %q, want %s", got, nextOID)
	}
}

type afterListBranchesAuth struct {
	*credservice.Manager
	once      sync.Once
	afterList func()
}

func (a *afterListBranchesAuth) GitPushBranches(sessionID, owner, repo string, repoID int64) []string {
	branches := a.Manager.GitPushBranches(sessionID, owner, repo, repoID)
	a.once.Do(func() {
		if a.afterList != nil {
			a.afterList()
		}
	})
	return branches
}

func TestPushOutsideAdmissionHiddenSetRejectedBeforeUpstream(t *testing.T) {
	cfg := &config.Config{
		Instance: "git-outside-admission-set-test",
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

	ctx := t.Context()
	repo := concOwner + "/" + concRepo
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

	wrappedAuth := &afterListBranchesAuth{
		Manager: mgr,
		afterList: func() {
			// Approve late-branch AFTER receive.hideRefs admission snapshot has
			// been computed, before pre-receive runs.
			grant(credservice.PairInput{Permission: "github:write", Target: repo + "@late-branch"})
		},
	}
	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, wrappedAuth)

	nestedOID := e.commit(e.mainOID, "nested hidden branch")
	concGitMust(t, e.local, "push", "--quiet", e.upRepo, nestedOID+":refs/heads/secret-dir/private")

	// Session holds exact grants on release and secret-dir (no github:read).
	session := grant(
		credservice.PairInput{Permission: "github:write", Target: repo + "@release"},
		credservice.PairInput{Permission: "github:write", Target: repo + "@secret-dir"},
	)

	// 1. Grant approved between hideRefs computation and pre-receive hook:
	//    must be rejected BEFORE any upstream push, with a retry message.
	beforeLateCount := len(e.upstreamPushLog())
	lateOID := e.commit(e.mainOID, "late granted branch")
	if out, err := e.push(session.SessionID, lateOID, "refs/heads/late-branch"); err == nil ||
		!strings.Contains(out, "retry") {
		t.Fatalf("push to branch granted after admission = (%v, %s), want retry error", err, out)
	}
	if got := e.upstreamPushLog(); len(got) != beforeLateCount {
		t.Fatalf("rejected mid-push grant still pushed upstream: %+v", got[beforeLateCount:])
	}
	if got := refsOf(t, e.upRepo)["refs/heads/late-branch"]; got != "" {
		t.Fatalf("upstream unexpectedly created refs/heads/late-branch = %q", got)
	}

	// Retrying now sees late-branch in the admission set and succeeds cleanly.
	if out, err := e.push(session.SessionID, lateOID, "refs/heads/late-branch"); err != nil {
		t.Fatalf("retry push to late-branch failed: %v\n%s", err, out)
	}
	if got := refsOf(t, e.upRepo)["refs/heads/late-branch"]; got != lateOID {
		t.Fatalf("upstream refs/heads/late-branch = %q, want %s", got, lateOID)
	}
	if got := refsOf(t, e.h.mirrorPath(githubrepo.ID(repo)))["refs/heads/late-branch"]; got != lateOID {
		t.Fatalf("mirror refs/heads/late-branch = %q, want %s", got, lateOID)
	}

	// 2. Branch shadowed by refs/heads/secret-dir/private stayed hidden at admission:
	//    push must be rejected with generic retry BEFORE any upstream push.
	beforePushCount := len(e.upstreamPushLog())
	shadowOID := e.commit(e.mainOID, "shadowed dir branch")
	if out, err := e.push(session.SessionID, shadowOID, "refs/heads/secret-dir"); err == nil ||
		!strings.Contains(out, "retry") ||
		strings.Contains(out, "secret-dir/private") {
		t.Fatalf("push to shadowed hidden branch = (%v, %s), want generic retry error", err, out)
	}
	if got := len(e.upstreamPushLog()); got != beforePushCount {
		t.Fatalf("rejected shadowed branch push reached upstream (before=%d after=%d)", beforePushCount, got)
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

	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, mgr)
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

	// Ensure mirror is initialized before testing hook policy directly and via git push.
	oid := e.commit(e.mainOID, "reserved suffix commit")
	goodRef := "refs/heads/" + identity.BranchPrefix().String() + "ok"
	if out, err := e.push(req.SessionID, oid, goodRef); err != nil {
		t.Fatalf("seed own-prefix push: %v\n%s", err, out)
	}
	beforeLog := len(e.upstreamPushLog())
	repoID := githubrepo.ID(repo)
	mp := e.h.mirrorPath(repoID)
	head := defaultHead{ref: "refs/heads/main", oid: e.mainOID}

	badSuffixes := []string{"HEAD", "-foo", "refs/heads/main", "@"}
	for _, suffix := range badSuffixes {
		badRef := "refs/heads/" + identity.BranchPrefix().String() + suffix
		// End-to-end push rejection.
		if out, err := e.push(req.SessionID, oid, badRef); err == nil {
			t.Fatalf("push to %q under repo-wide write unexpectedly succeeded:\n%s", badRef, out)
		}
		// Direct pre-receive check verifies exact reason == disallowed_ref.
		stdin := zeroOID + " " + oid + " " + badRef + "\n"
		_, outcome, reason, _, resp := e.h.validateAndPushUpstreamLocked(
			ctx, req.SessionID, identity.BranchPrefix(), concOwner, concRepo, mp, head, repoID, nil,
			hookRequest{Stdin: stdin},
		)
		if resp.Allow || outcome != "rejected" || reason != "disallowed_ref" {
			t.Fatalf("validateAndPushUpstreamLocked(%q) = (allow=%v, outcome=%q, reason=%q, msg=%q), want rejected/disallowed_ref",
				badRef, resp.Allow, outcome, reason, resp.Message)
		}
	}
	if got := len(e.upstreamPushLog()); got != beforeLog {
		t.Fatalf("rejected own-prefix reserved suffix push reached upstream (before=%d after=%d)", beforeLog, got)
	}
}

func TestRevokingBranchGrantMidPushCancelsUpstreamPush(t *testing.T) {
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

	e := newConcEnvWithAuthorizer(t, githubpolicy.PushPolicy{}, mgr)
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
	// while the upstream push for both branch-a and branch-b is in flight.
	// branch-a's grant (the admission grant and first branch grant) stays live.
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

	// Revoke ONLY the second branch's grant while upstream push is blocked.
	if err := mgr.RevokeGrant(ctx, sid, grantB, "approver", nil); err != nil {
		t.Fatalf("RevokeGrant(branch-b): %v", err)
	}

	// The push must abort promptly WITHOUT opening the upstream gate.
	select {
	case res := <-done:
		if res.err == nil {
			t.Fatalf("push unexpectedly succeeded after branch-b grant revocation:\n%s", res.out)
		}
	case <-time.After(10 * time.Second):
		gate.open()
		t.Fatal("upstream push was not cancelled when second branch grant was revoked")
	}

	gate.open()
	upRefs := refsOf(t, e.upRepo)
	for _, ref := range []string{"refs/heads/branch-a", "refs/heads/branch-b"} {
		if got := upRefs[ref]; got != "" {
			t.Fatalf("upstream %s unexpectedly created (%q) after mid-push revocation", ref, got)
		}
	}
}
