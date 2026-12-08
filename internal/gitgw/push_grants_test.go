package gitgw

import (
	"bytes"
	"context"
	"io"
	"net"
	"strings"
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
		if _, err := mgr.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), req.RequestID, "approver", nil); err != nil {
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
		if _, err := mgr.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), req.RequestID, "approver", nil); err != nil {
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
