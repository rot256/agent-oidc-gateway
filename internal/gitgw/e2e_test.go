package gitgw_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/statuspage"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/quictest"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/statusui"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

type upstreamGitServer struct {
	addr       string
	user       string
	hostKey    string
	privateKey string
	reposDir   string
}

func startUpstreamGitSSHD(t *testing.T) upstreamGitServer {
	t.Helper()

	sshdBin := sshtest.FindSSHDBinary()
	if sshdBin == "" {
		if os.Getenv("CI") != "" || os.Getenv("GITGW_E2E_REQUIRED") == "1" {
			t.Fatalf("real sshd binary is required in CI")
		}
		t.Skip("no sshd binary found")
	}

	curUser, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}

	dir := t.TempDir()
	reposDir := filepath.Join(dir, "repos")
	if err := os.MkdirAll(reposDir, 0o700); err != nil {
		t.Fatal(err)
	}

	hostPrivPEM, hostPubAuth := sshtest.GenerateEd25519KeyPair(t)
	ownerPrivPEM, ownerPubAuth := sshtest.GenerateEd25519KeyPair(t)

	hostKeyPath := filepath.Join(dir, "ssh_host_ed25519_key")
	authKeysPath := filepath.Join(dir, "authorized_keys")
	pidPath := filepath.Join(dir, "sshd.pid")
	cfgPath := filepath.Join(dir, "sshd_config")
	serveScriptPath := filepath.Join(dir, "git-serve.sh")

	// Wrapper invoked by sshd forced-command so upstream behaves like GitHub,
	// mapping `git-upload-pack 'owner/repo.git'` to `<reposDir>/owner/repo.git`.
	serveScript := fmt.Sprintf(`#!/bin/sh
set -eu
REPOS_DIR=%q
case "${SSH_ORIGINAL_COMMAND:-}" in
  "git-upload-pack '"*"'")
    cmd="git-upload-pack"
    repo="${SSH_ORIGINAL_COMMAND#git-upload-pack \'}"
    repo="${repo%%\'}"
    ;;
  "git-receive-pack '"*"'")
    cmd="git-receive-pack"
    repo="${SSH_ORIGINAL_COMMAND#git-receive-pack \'}"
    repo="${repo%%\'}"
    ;;
  *)
    echo "unsupported command: ${SSH_ORIGINAL_COMMAND:-}" >&2
    exit 1
    ;;
esac
exec "$cmd" "$REPOS_DIR/$repo"
`, reposDir)
	if err := os.WriteFile(serveScriptPath, []byte(serveScript), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(hostKeyPath, []byte(hostPrivPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	authLine := fmt.Sprintf("command=%q,restrict %s\n", serveScriptPath, ownerPubAuth)
	if err := os.WriteFile(authKeysPath, []byte(authLine), 0o600); err != nil {
		t.Fatal(err)
	}

	port := sshtest.PickFreePort(t)
	sshdConf := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
AuthorizedKeysFile %s
PidFile %s
UsePAM no
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
AcceptEnv GIT_PROTOCOL
`, port, hostKeyPath, authKeysPath, pidPath)
	if err := os.WriteFile(cfgPath, []byte(sshdConf), 0o600); err != nil {
		t.Fatal(err)
	}

	addr := sshtest.StartSSHD(t, sshdBin, cfgPath, port)

	return upstreamGitServer{
		addr:       addr,
		user:       curUser.Username,
		hostKey:    hostPubAuth,
		privateKey: ownerPrivPEM,
		reposDir:   reposDir,
	}
}

func seedBareRepo(t *testing.T, reposDir, owner, repo, initialContent string) (barePath, mainOID string) {
	t.Helper()
	barePath = filepath.Join(reposDir, owner, repo+".git")
	if err := os.MkdirAll(filepath.Dir(barePath), 0o700); err != nil {
		t.Fatal(err)
	}
	runGitMust(t, "", nil, "init", "--bare", "-b", "main", barePath)

	seedWork := filepath.Join(t.TempDir(), "seed")
	runGitMust(t, "", nil, "init", "-b", "main", seedWork)
	runGitMust(t, seedWork, nil, "config", "user.name", "Test Owner")
	runGitMust(t, seedWork, nil, "config", "user.email", "owner@example.com")
	if err := os.WriteFile(filepath.Join(seedWork, "README.md"), []byte(initialContent), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitMust(t, seedWork, nil, "add", "README.md")
	runGitMust(t, seedWork, nil, "commit", "-m", "initial commit")
	runGitMust(t, seedWork, nil, "push", barePath, "HEAD:refs/heads/main")
	mainOID = strings.TrimSpace(runGitMust(t, barePath, nil, "rev-parse", "refs/heads/main"))
	return barePath, mainOID
}

func runGit(dir string, extraEnv []string, args ...string) (string, error) {
	cmd := exec.Command("git", args...)
	if dir != "" {
		cmd.Dir = dir
	}
	cmd.Env = append(os.Environ(),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	)
	cmd.Env = append(cmd.Env, extraEnv...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func runGitMust(t *testing.T, dir string, extraEnv []string, args ...string) string {
	t.Helper()
	out, err := runGit(dir, extraEnv, args...)
	if err != nil {
		t.Fatalf("git %v (dir=%q) failed: %v\n%s", args, dir, err, out)
	}
	return out
}

func snapshotRefs(t *testing.T, barePath string) string {
	t.Helper()
	return strings.TrimSpace(runGitMust(t, barePath, nil, "for-each-ref", "--format=%(refname) %(objectname)"))
}

// Git runs this process for each operation. The test binary already links
// the production bx client so it needs no separately installed executable.
func TestGitQUICClient(t *testing.T) {
	dir := os.Getenv("TEST_GIT_QUIC_DIR")
	if dir == "" {
		return
	}
	s, err := gwclient.OpenGatewaySession(t.Context(), gwclient.SessionOptions{Cwd: dir, Getenv: gitClientEnv(dir, os.Getenv("TEST_GIT_QUIC_ORIGIN"))})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(255)
	}
	status, err := s.RunGitStream(t.Context(), gwclient.SSHExecOptions{
		Command: os.Args[len(os.Args)-1], SendEnv: map[string]string{"GIT_PROTOCOL": os.Getenv("GIT_PROTOCOL")},
		Stdin: os.Stdin, Stdout: os.Stdout, Stderr: os.Stderr,
	})
	_ = s.Close()
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
	os.Exit(status)
}

func gitClientEnv(dir, origin string) gwclient.GetenvFunc {
	return func(k string) string {
		switch k {
		case gwclient.EnvOrigin:
			return origin
		case gwclient.EnvServerCert:
			return filepath.Join(dir, "server.pem")
		case gwclient.EnvDir:
			return filepath.Join(dir, ".bx")
		}
		return ""
	}
}

func TestGitOverQUICEndToEnd(t *testing.T) {
	upstream := startUpstreamGitSSHD(t)
	widgetsBare, widgetsMainOID := seedBareRepo(t, upstream.reposDir, "acme", "widgets", "hello widgets\n")
	otherBare, _ := seedBareRepo(t, upstream.reposDir, "acme", "other", "hello other\n")

	_, wrongUpstreamHostPub := sshtest.GenerateEd25519KeyPair(t)

	var logBuf sshtest.SyncBuffer
	log := auditlog.New(&logBuf, 500)
	uiAuth := &statusui.Auth{}

	cfg := &config.Config{
		Instance: "gw1",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://ui.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "gateway-gw1",
		},
		CredentialGroups: map[string][]string{
			"github": {
				"github:contents:read acme/*",
				"github:contents:write acme/*@agent/{agent}/*",
				"github:contents:write acme/widgets@main",
				"github:issues:write acme/*",
			},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"github":                   {Principals: []string{"user:approver-1"}},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		GitHub: githubpolicy.GitHubConfig{
			SSHUpstreamAddr: upstream.addr,
			Token:           secret.New("ghp_test_secret_token"),
			SSHKey:          secret.New(upstream.privateKey),
			HostKeys:        []string{upstream.hostKey},
			Identity: githubpolicy.GitIdentity{
				Name:  "Alice Example",
				Email: "alice@example.com",
			},
		},
		LoadedAt: time.Now().UTC(),
	}

	var widgetsID atomic.Int64
	widgetsID.Store(githubrepo.ID("acme/widgets"))
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log, credservice.WithGitHubRepoResolver(func(ctx context.Context, slug string) (int64, error) {
		if slug == "acme/widgets" {
			return widgetsID.Load(), nil
		}
		return githubrepo.Resolve(ctx, slug)
	}))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer svc.Close()

	statusTS := httptest.NewTLSServer(statuspage.NewHandler(svc, uiAuth, log, "gw1"))
	defer statusTS.Close()

	var gitConfig atomic.Pointer[githubpolicy.GitHubConfig]
	gitConfig.Store(&cfg.GitHub)
	gitHandler, err := gitgw.New(gitgw.Config{
		LiveConfig:   gitConfig.Load,
		SSHKeyPEM:    upstream.privateKey,
		UpstreamAddr: upstream.addr,
		UpstreamUser: upstream.user,
		HostKeys:     []string{upstream.hostKey},
	}, svc, log)
	if err != nil {
		t.Fatalf("gitgw.New: %v", err)
	}
	defer gitHandler.Close()

	sshSrv, err := sshgw.NewRelay(sshgw.Config{GitHandler: gitHandler}, svc, log)
	if err != nil {
		t.Fatal(err)
	}
	defer sshSrv.Close()
	pair, serverPEM := quictest.Certificate(t)
	serverTLS, err := tlsutil.AgentServerConfig(pair, svc.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	gw := quictest.Serve(t, quictest.Listen(t), serverTLS, svc.AgentHandler(), sshSrv.ServeQUIC)
	origin := "https://" + gw.Addr().String()
	work := t.TempDir()
	enrolled.WritePrivateFile(t, filepath.Join(work, "server.pem"), serverPEM)
	getenv := gitClientEnv(work, origin)
	issued, err := gwclient.Init(t.Context(), gwclient.InitOptions{Cwd: work, Getenv: func(k string) string {
		if k == gwclient.EnvClientToken {
			return enrolled.Token
		}
		return getenv(k)
	}})
	if err != nil {
		t.Fatal(err)
	}
	session, err := gwclient.OpenGatewaySession(t.Context(), gwclient.SessionOptions{Cwd: work, Getenv: getenv})
	if err != nil {
		t.Fatal(err)
	}
	defer session.Close()

	httpClient := statusTS.Client()
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	uiCookie := statusui.SignIn(t, httpClient, statusTS.URL, uiAuth, idp.User{Sub: "approver-1", Username: "approver-1"})

	requestAndApprove := func(tb testing.TB, pairs []gwclient.PairInput) {
		tb.Helper()
		opCtx, opCancel := context.WithTimeout(tb.Context(), 20*time.Second)
		defer opCancel()
		reqOut, err := session.SubmitRequest(opCtx, gwclient.RequestSubmissionInput{Pairs: pairs, Defaults: gwclient.RequestDefaults{Lifetime: "default"}})
		if err != nil || reqOut.Status != gwclient.RequestStatePending {
			tb.Fatalf("request Git access: %v", err)
		}
		statusui.Approve(tb, httpClient, statusTS.URL, uiCookie, reqOut.RequestID)
	}
	requestAndApprove(t, []gwclient.PairInput{{Permission: "github:issues:write", Target: "acme/widgets"}})
	view, err := svc.StatusSnapshot(t.Context())
	if err != nil || len(view.Sessions) != 1 {
		t.Fatalf("expected one session: %v", err)
	}
	sessionID := view.Sessions[0].ID
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	gitSSHEnv := []string{
		"GIT_SSH_COMMAND='" + strings.ReplaceAll(testBin, "'", "'\\''") + "' -test.run=^TestGitQUICClient$ --",
		"GIT_SSH_VARIANT=ssh", "TEST_GIT_QUIC_DIR=" + work, "TEST_GIT_QUIC_ORIGIN=" + origin,
		"GORACE=atexit_sleep_ms=0", "QUIC_GO_DISABLE_RECEIVE_BUFFER_WARNING=true",
	}

	// 1. Clone without github:contents:read grant must be refused with exact bx add hint.
	t.Run("clone_without_read_grant_refused", func(t *testing.T) {
		cloneDir := filepath.Join(t.TempDir(), "no-read")
		out, err := runGit("", gitSSHEnv, "clone", "git@gateway.internal:acme/widgets.git", cloneDir)
		if err == nil {
			t.Fatalf("expected clone without github:contents:read to fail, got:\n%s", out)
		}
		if !strings.Contains(out, "bx add 'github:contents:read=acme/widgets'") {
			t.Errorf("clone without grant missing hint, got:\n%s", out)
		}
	})

	// Grant github:contents:read (expands to all 4 read permissions including github:contents:read) on acme/widgets.
	requestAndApprove(t, []gwclient.PairInput{
		{Permission: "github:contents:read", Target: "acme/widgets"},
	})

	// 2. Clone with github:contents:read grant works directly against upstream.
	cloneDir := filepath.Join(t.TempDir(), "widgets")
	t.Run("clone_with_read_grant_succeeds", func(t *testing.T) {
		runGitMust(t, "", gitSSHEnv, "clone", "git@gateway.internal:acme/widgets.git", cloneDir)
		gotReadme, err := os.ReadFile(filepath.Join(cloneDir, "README.md"))
		if err != nil {
			t.Fatalf("read cloned README.md: %v", err)
		}
		if string(gotReadme) != "hello widgets\n" {
			t.Fatalf("cloned README.md = %q, want %q", string(gotReadme), "hello widgets\n")
		}
		gotHead := strings.TrimSpace(runGitMust(t, cloneDir, nil, "rev-parse", "HEAD"))
		if gotHead != widgetsMainOID {
			t.Fatalf("cloned HEAD = %s, want %s", gotHead, widgetsMainOID)
		}
	})

	// Configure git identity in agent clone for commits.
	runGitMust(t, cloneDir, nil, "config", "user.name", "Agent")
	runGitMust(t, cloneDir, nil, "config", "user.email", "agent@example.com")

	// 3. Clone of repo outside the grant (acme/other) must be refused.
	t.Run("repo_outside_grant_refused", func(t *testing.T) {
		otherCloneDir := filepath.Join(t.TempDir(), "other")
		if out, err := runGit("", gitSSHEnv, "clone", "git@gateway.internal:acme/other.git", otherCloneDir); err == nil {
			t.Fatalf("expected clone of ungranted acme/other to fail, got:\n%s", out)
		}
	})

	// Create branch under the identity's typed agent/<name>/ prefix with a commit descending from main.
	agentBranch := "agent/" + issued.Name + "/x"
	runGitMust(t, cloneDir, nil, "checkout", "-b", agentBranch)
	if err := os.WriteFile(filepath.Join(cloneDir, "feature.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitMust(t, cloneDir, nil, "add", "feature.txt")
	runGitMust(t, cloneDir, nil, "commit", "-m", "add feature v1")
	commit1OID := strings.TrimSpace(runGitMust(t, cloneDir, nil, "rev-parse", "HEAD"))

	// 4. Push without github:contents:write grant must be refused with hint and leave upstream unchanged.
	t.Run("push_without_write_grant_refused", func(t *testing.T) {
		before := snapshotRefs(t, widgetsBare)
		out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", agentBranch)
		if err == nil {
			t.Fatalf("expected push without github:contents:write to fail, got:\n%s", out)
		}
		if !strings.Contains(out, "bx add 'github:contents:write=acme/widgets@agent/") {
			t.Errorf("push without grant missing hint, got:\n%s", out)
		}
		if after := snapshotRefs(t, widgetsBare); after != before {
			t.Fatalf("upstream changed on denied push:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})

	// Grant github:contents:write scoped to this agent's own prefix.
	requestAndApprove(t, []gwclient.PairInput{
		{Permission: "github:contents:write", Target: "acme/widgets@agent/" + issued.Name + "/*"},
	})

	// 5. Push to agent/<session>/x with github:contents:write lands upstream; fast-forward update also lands.
	var commit2OID string
	t.Run("push_agent_branch_and_fast_forward_land_upstream", func(t *testing.T) {
		runGitMust(t, cloneDir, gitSSHEnv, "push", "origin", agentBranch)
		gotUpstream := strings.TrimSpace(runGitMust(t, widgetsBare, nil, "rev-parse", "refs/heads/"+agentBranch))
		if gotUpstream != commit1OID {
			t.Fatalf("upstream %s = %s, want %s", agentBranch, gotUpstream, commit1OID)
		}

		// Fast-forward update.
		if err := os.WriteFile(filepath.Join(cloneDir, "feature.txt"), []byte("v2\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitMust(t, cloneDir, nil, "add", "feature.txt")
		runGitMust(t, cloneDir, nil, "commit", "-m", "update feature v2")
		commit2OID = strings.TrimSpace(runGitMust(t, cloneDir, nil, "rev-parse", "HEAD"))

		runGitMust(t, cloneDir, gitSSHEnv, "push", "origin", agentBranch)
		gotUpstream = strings.TrimSpace(runGitMust(t, widgetsBare, nil, "rev-parse", "refs/heads/"+agentBranch))
		if gotUpstream != commit2OID {
			t.Fatalf("upstream %s after ff = %s, want %s", agentBranch, gotUpstream, commit2OID)
		}
	})

	t.Run("replacement_repository_denied_under_existing_grant", func(t *testing.T) {
		before := snapshotRefs(t, widgetsBare)
		const reason = `"reason":"repository_identity_changed"`
		priorDenials := strings.Count(logBuf.String(), reason)
		original := widgetsID.Load()
		widgetsID.Store(original + 1)
		defer widgetsID.Store(original)

		out, err := runGit("", gitSSHEnv, "ls-remote", "git@gateway.internal:acme/widgets.git")
		if err == nil {
			t.Fatalf("fetch with replaced repo: %v\n%s", err, out)
		}
		runGitMust(t, cloneDir, nil, "commit", "--allow-empty", "-m", "unapproved replacement")
		out, err = runGit(cloneDir, gitSSHEnv, "push", "origin", agentBranch)
		if err == nil {
			t.Fatalf("push with replaced repo: %v\n%s", err, out)
		}
		// OpenSSH can discard channel stderr when the exec request is
		// refused. Verify the policy reason in Baxter audit log.
		if got := strings.Count(logBuf.String(), reason) - priorDenials; got != 2 {
			t.Fatalf("got %d identity denials for fetch and push, want 2", got)
		}
		runGitMust(t, cloneDir, nil, "reset", "--hard", commit2OID)
		if after := snapshotRefs(t, widgetsBare); after != before {
			t.Fatal("upstream changed despite replacement repository rejection")
		}
	})

	// 6. Push to main, tag push, notes push, delete, another session's prefix,
	//    and ungranted repo are each refused with native remote rejected output and upstream unchanged.
	t.Run("push_policy_rejections_leave_upstream_unchanged", func(t *testing.T) {
		beforeWidgets := snapshotRefs(t, widgetsBare)
		beforeOther := snapshotRefs(t, otherBare)

		// Push to main under own-pattern write only is refused with exact-branch request hint.
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "HEAD:refs/heads/main"); err == nil ||
			!strings.Contains(out, "[remote rejected]") ||
			!strings.Contains(out, "bx add 'github:contents:write=acme/widgets@main'") {
			t.Fatalf("expected push to main without exact grant to fail with hint, got err=%v:\n%s", err, out)
		}

		// Tag push without tag grant.
		runGitMust(t, cloneDir, nil, "tag", "v1.0.0")
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "refs/tags/v1.0.0"); err == nil ||
			!strings.Contains(out, "[remote rejected]") ||
			!strings.Contains(out, "missing github:contents:write acme/widgets@tag:v1.0.0") {
			t.Fatalf("expected tag push to fail, got err=%v:\n%s", err, out)
		}

		// Notes push.
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "HEAD:refs/notes/commits"); err == nil ||
			!strings.Contains(out, "[remote rejected]") {
			t.Fatalf("expected notes push to fail, got err=%v:\n%s", err, out)
		}

		// Delete push without delete grant.
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "--delete", agentBranch); err == nil ||
			!strings.Contains(out, "[remote rejected]") ||
			!strings.Contains(out, "missing github:contents:write acme/widgets@"+agentBranch+" delete") {
			t.Fatalf("expected delete push to fail, got err=%v:\n%s", err, out)
		}

		// Push under another identity's prefix or under the raw generation/session ID.
		for _, badBranch := range []string{
			"agent/other/x",
			"agent/" + sessionID + "/x",
		} {
			if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "HEAD:refs/heads/"+badBranch); err == nil ||
				!strings.Contains(out, "[remote rejected]") {
				t.Fatalf("expected push under %q to fail, got err=%v:\n%s", badBranch, err, out)
			}
		}

		// Push to a repo outside the grant (acme/other).
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "git@gateway.internal:acme/other.git", commit2OID+":refs/heads/"+agentBranch); err == nil {
			t.Fatalf("expected push to ungranted repo acme/other to fail, got:\n%s", out)
		}

		if afterWidgets := snapshotRefs(t, widgetsBare); afterWidgets != beforeWidgets {
			t.Fatalf("upstream acme/widgets changed after refused pushes:\nbefore:\n%s\nafter:\n%s", beforeWidgets, afterWidgets)
		}
		if afterOther := snapshotRefs(t, otherBare); afterOther != beforeOther {
			t.Fatalf("upstream acme/other changed after refused push:\nbefore:\n%s\nafter:\n%s", beforeOther, afterOther)
		}
	})

	// 6b. Push to default branch (main) succeeds under an exact github:contents:write=acme/widgets@main grant.
	t.Run("push_default_branch_with_exact_grant", func(t *testing.T) {
		requestAndApprove(t, []gwclient.PairInput{
			{Permission: "github:contents:write", Target: "acme/widgets@main"},
		})

		runGitMust(t, cloneDir, nil, "checkout", agentBranch)
		runGitMust(t, cloneDir, nil, "reset", "--hard", commit2OID)
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "HEAD:refs/heads/main"); err != nil {
			t.Fatalf("push to main with exact branch grant failed: %v\n%s", err, out)
		}
		gotUpstream := strings.TrimSpace(runGitMust(t, widgetsBare, nil, "rev-parse", "refs/heads/main"))
		if gotUpstream != commit2OID {
			t.Fatalf("upstream main = %s, want %s", gotUpstream, commit2OID)
		}
	})

	t.Run("malformed Git commands are refused", func(t *testing.T) {
		malformed := []string{
			"git-upload-pack '../widgets.git'",
			"git-upload-pack 'acme/../widgets.git'",
			"git-upload-pack 'acme/widgets.git' --extra",
			"git-upload-pack 'acme/widgets.git; id'",
			"git-upload-pack 'acme/widgets$(id).git'",
			"git-receive-pack 'acme/widgets.git' && id",
			"sh -c 'echo pwned'",
			"git-upload-archive 'acme/widgets.git'",
		}
		for _, command := range malformed {
			if code, err := session.RunGitStream(t.Context(), gwclient.SSHExecOptions{Command: command}); err != nil || code == 0 {
				t.Errorf("malformed Git command %q: exit %d, error %v", command, code, err)
			}
		}
	})

	// 8. Revoking grants immediately refuses subsequent fetch and push.
	t.Run("revoked_grants_refused", func(t *testing.T) {
		opCtx, opCancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer opCancel()
		snap, err := svc.StatusSnapshot(opCtx)
		if err != nil {
			t.Fatalf("StatusSnapshot: %v", err)
		}
		if len(snap.Sessions) != 1 || len(snap.Sessions[0].Grants) == 0 {
			t.Fatalf("expected 1 session with grants, got %+v", snap.Sessions)
		}
		for _, g := range snap.Sessions[0].Grants {
			if err := svc.RevokeGrant(opCtx, snap.Sessions[0].ID, g.ID, "approver-1", nil); err != nil {
				t.Fatalf("RevokeGrant(%s): %v", g.ID, err)
			}
		}

		// Clone after revoke must fail.
		revokedCloneDir := filepath.Join(t.TempDir(), "revoked-clone")
		if out, err := runGit("", gitSSHEnv, "clone", "git@gateway.internal:acme/widgets.git", revokedCloneDir); err == nil {
			t.Fatalf("expected clone after grant revoke to fail, got:\n%s", out)
		}

		// Push after revoke must fail.
		runGitMust(t, cloneDir, nil, "checkout", agentBranch)
		runGitMust(t, cloneDir, nil, "reset", "--hard", commit2OID)
		if err := os.WriteFile(filepath.Join(cloneDir, "feature.txt"), []byte("v3-revoked\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitMust(t, cloneDir, nil, "add", "feature.txt")
		runGitMust(t, cloneDir, nil, "commit", "-m", "v3 after revoke")
		before := snapshotRefs(t, widgetsBare)
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", agentBranch); err == nil {
			t.Fatalf("expected push after grant revoke to fail, got:\n%s", out)
		}
		if after := snapshotRefs(t, widgetsBare); after != before {
			t.Fatalf("upstream changed on push after revoke")
		}
	})

	// 9. Pinned upstream host key mismatch is refused with a log correlation id.
	t.Run("mismatched_upstream_host_key_refused", func(t *testing.T) {
		bad := cfg.GitHub
		bad.HostKeys = []string{wrongUpstreamHostPub}
		gitConfig.Store(&bad)
		// Re-grant github:contents:read so auth passes and upstream host key check is reached.
		requestAndApprove(t, []gwclient.PairInput{
			{Permission: "github:contents:read", Target: "acme/widgets"},
		})

		out, err := runGit("", gitSSHEnv, "clone", "git@gateway.internal:acme/widgets.git", filepath.Join(t.TempDir(), "bad-hostkey"))
		if err == nil {
			t.Fatalf("expected clone with mismatched upstream host key to fail, got:\n%s", out)
		}
		if !strings.Contains(out, "Baxter: could not connect to GitHub (log ") {
			t.Fatalf("expected upstream connect error with log id, got:\n%s", out)
		}
	})

	// Wait for all server and git handler goroutines to finish flushing audit logs.
	_ = sshSrv.Close()
	_ = gitHandler.Close()

	// 10. Audit log records session, grant, repo, direction, ref updates, results,
	//     and NEVER leaks any secret or private key material.
	logs := logBuf.String()
	for _, want := range []string{
		`"msg":"git_op"`,
		`"session":"` + sessionID + `"`,
		`"repo":"acme/widgets"`,
		`"direction":"fetch"`,
		`"direction":"push"`,
		`"result":"ok"`,
		`"result":"denied"`,
		`"result":"rejected"`,
		`refs/heads/` + agentBranch,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("audit log missing %s", want)
		}
	}
	for _, secret := range []string{
		"BEGIN OPENSSH PRIVATE KEY",
		upstream.privateKey,
		enrolled.Token,
		"ghp_test_secret_token",
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("audit log leaked secret material")
		}
	}
}
