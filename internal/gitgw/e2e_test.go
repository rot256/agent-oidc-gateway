package gitgw_test

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/statuspage"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/sshtest"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/statusui"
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

func writeAgentSSHConfig(t *testing.T, sshAddr string, gwHostPub ssh.PublicKey, agentPrivPEM, agentCertAuth string) (sshConfigPath string) {
	t.Helper()
	dir := t.TempDir()
	host, port, err := net.SplitHostPort(sshAddr)
	if err != nil {
		t.Fatalf("split sshAddr %q: %v", sshAddr, err)
	}

	keyPath := filepath.Join(dir, "id_ed25519")
	certPath := filepath.Join(dir, "id_ed25519-cert.pub")
	knownHostsPath := filepath.Join(dir, "known_hosts")
	cfgPath := filepath.Join(dir, "ssh_config")

	if err := os.WriteFile(keyPath, []byte(agentPrivPEM), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certPath, []byte(agentCertAuth+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	knownHostLine := fmt.Sprintf("[%s]:%s %s\n", host, port, strings.TrimSpace(string(ssh.MarshalAuthorizedKey(gwHostPub))))
	if err := os.WriteFile(knownHostsPath, []byte(knownHostLine), 0o600); err != nil {
		t.Fatal(err)
	}

	sshCfg := fmt.Sprintf(`Host gateway.internal
	HostName %s
	Port %s
	User git
	IdentityFile %s
	CertificateFile %s
	IdentitiesOnly yes
	UserKnownHostsFile %s
	StrictHostKeyChecking yes
	BatchMode yes
	KexAlgorithms mlkem768x25519-sha256
	SendEnv GIT_PROTOCOL
`, host, port, keyPath, certPath, knownHostsPath)
	if err := os.WriteFile(cfgPath, []byte(sshCfg), 0o600); err != nil {
		t.Fatal(err)
	}
	return cfgPath
}

func fastHelperBinary(t testing.TB) string {
	t.Helper()
	testBin, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	wrapper := filepath.Join(t.TempDir(), "gitgw-helper")
	coverLine := ""
	if coverDir := os.Getenv("GOCOVERDIR"); coverDir != "" {
		coverLine = fmt.Sprintf("export GOCOVERDIR='%s'\n", strings.ReplaceAll(coverDir, "'", `'\''`))
	}
	script := fmt.Sprintf("#!/bin/sh\n%sGORACE=atexit_sleep_ms=0 exec '%s' \"$@\"\n",
		coverLine, strings.ReplaceAll(testBin, "'", `'\''`))
	if err := os.WriteFile(wrapper, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return wrapper
}

func TestGitOverSSHEndToEnd(t *testing.T) {
	upstream := startUpstreamGitSSHD(t)
	widgetsBare, widgetsMainOID := seedBareRepo(t, upstream.reposDir, "acme", "widgets", "hello widgets\n")
	otherBare, _ := seedBareRepo(t, upstream.reposDir, "acme", "other", "hello other\n")

	gwHostPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	gwCAPrivPEM, _ := sshtest.GenerateEd25519KeyPair(t)
	_, wrongUpstreamHostPub := sshtest.GenerateEd25519KeyPair(t)

	var logBuf sshtest.SyncBuffer
	log := auditlog.New(&logBuf, 500)
	uiAuth := &statusui.Auth{}

	const testClientToken = "gwc_gitgw_e2e_test_token_0123456789abcdef"

	cfg := &config.Config{
		Instance: "gw1",
		SSH: sshpolicy.SSHConfig{
			Addr:    "127.0.0.1:0",
			HostKey: gwHostPrivPEM,
			CAKey:   gwCAPrivPEM,
		},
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
		Clients: map[string]config.ClientConfig{
			"test": {TokenHash: config.HashClientToken(testClientToken)},
		},
		CredentialGroups: map[string][]string{
			"github": {"github:read acme/*", "github:write acme/*", "github:write acme/widgets@main", "github:issue acme/*"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver-1"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver-1"}},
			"github":                   {Principals: []string{"user:approver-1"}},
		},
		Lifetimes: config.LifetimesConfig{
			Access: config.Duration(12 * time.Hour),
		},
		GitHub: githubpolicy.GitHubConfig{
			Token:    "ghp_test_secret_token",
			Repos:    map[string]githubpolicy.RepoPolicy{"acme/widgets": {ProtectedPaths: []string{"protected/"}}},
			SSHKey:   upstream.privateKey,
			HostKeys: []string{upstream.hostKey},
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

	helperBin := fastHelperBinary(t)
	dataDir := t.TempDir()
	gitHandler, err := gitgw.New(gitgw.Config{
		DataDir:      dataDir,
		SSHKeyPEM:    upstream.privateKey,
		UpstreamAddr: upstream.addr,
		UpstreamUser: upstream.user,
		HostKeys:     []string{upstream.hostKey},
		BinaryPath:   helperBin,
		Repos:        cfg.GitHub.Repos,
	}, svc, log)
	if err != nil {
		t.Fatalf("gitgw.New: %v", err)
	}
	defer gitHandler.Close()

	sshSrv, err := sshgw.NewServer(sshgw.Config{
		HostKeyPEM: gwHostPrivPEM,
		CAKeyPEM:   gwCAPrivPEM,
		GitHandler: gitHandler,
	}, svc, log)
	if err != nil {
		t.Fatalf("sshgw.NewServer: %v", err)
	}
	sshLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen ssh: %v", err)
	}
	sshAddr := sshLn.Addr().String()
	go func() { _ = sshSrv.Serve(sshLn) }()
	defer sshSrv.Close()

	httpClient := statusTS.Client()
	httpClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	uiCookie := statusui.SignIn(t, httpClient, statusTS.URL, uiAuth, idp.User{Sub: "approver-1", Username: "approver-1"})

	request, _ := enrolled.Request(t, svc.AgentHandler(), enrolled.Origin, enrolled.Token, "git")
	identity, err := svc.Admit(request)
	if err != nil {
		t.Fatal(err)
	}
	requestAndApprove := func(tb testing.TB, pairs []credservice.PairInput) {
		tb.Helper()
		opCtx, opCancel := context.WithTimeout(tb.Context(), 20*time.Second)
		defer opCancel()
		reqOut, err := svc.RequestAccess(opCtx, credservice.RequestAccessInput{Identity: identity, Pairs: pairs})
		if err != nil || reqOut.Status != credservice.RequestPending {
			tb.Fatalf("request Git access: %v", err)
		}
		statusui.Approve(tb, httpClient, statusTS.URL, uiCookie, reqOut.RequestID)
	}
	requestAndApprove(t, []credservice.PairInput{{Permission: "github:issue", Target: "acme/widgets"}})
	agentPrivPEM, agentPubAuth := sshtest.GenerateEd25519KeyPair(t)
	certCtx, certCancel := context.WithTimeout(t.Context(), 20*time.Second)
	certOut, err := svc.IssueSSHCertificate(certCtx, identity, agentPubAuth)
	certCancel()
	if err != nil {
		t.Fatal(err)
	}
	parsedCertPub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(certOut.Certificate))
	if err != nil {
		t.Fatalf("parse cert: %v", err)
	}
	agentCert := parsedCertPub.(*ssh.Certificate)
	sessionID := agentCert.KeyId

	agentSigner, err := ssh.ParsePrivateKey([]byte(agentPrivPEM))
	if err != nil {
		t.Fatal(err)
	}
	certSigner, err := ssh.NewCertSigner(agentCert, agentSigner)
	if err != nil {
		t.Fatal(err)
	}

	sshCfgPath := writeAgentSSHConfig(t, sshAddr, sshSrv.HostPublicKey(), agentPrivPEM, certOut.Certificate)
	gitSSHEnv := []string{
		fmt.Sprintf("GIT_SSH_COMMAND=ssh -F %s", sshCfgPath),
	}

	// 1. Clone without github:read grant must be refused with exact gw request hint.
	t.Run("clone_without_read_grant_refused", func(t *testing.T) {
		cloneDir := filepath.Join(t.TempDir(), "no-read")
		out, err := runGit("", gitSSHEnv, "clone", "git@gateway.internal:acme/widgets.git", cloneDir)
		if err == nil {
			t.Fatalf("expected clone without github:read to fail, got:\n%s", out)
		}
		if !strings.Contains(out, "gw request github:read=acme/widgets") {
			t.Errorf("clone without grant missing hint, got:\n%s", out)
		}
	})

	// Grant github:read on acme/widgets.
	requestAndApprove(t, []credservice.PairInput{
		{Permission: "github:read", Target: "acme/widgets"},
	})

	// 2. Clone with github:read grant works, and mirror config is hardened.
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

		// Verify bare mirror fixed config on disk.
		mirrorCfgBytes, err := os.ReadFile(filepath.Join(dataDir, "mirrors-id", strconv.FormatInt(githubrepo.ID("acme/widgets"), 10)+".git", "config"))
		if err != nil {
			t.Fatalf("read mirror config: %v", err)
		}
		mirrorCfg := string(mirrorCfgBytes)
		for _, want := range []string{
			"logAllRefUpdates = false",
			"denyDeletes = true",
			"denyNonFastForwards = true",
			"advertisePushOptions = false",
			"allowFilter = false",
			"allowAnySHA1InWant = false",
			"allowReachableSHA1InWant = false",
			"allowTipSHA1InWant = false",
			"[uploadpackfilter]\n\tallow = false",
			"[transfer]\n\tfsckObjects = true\n\tadvertiseObjectInfo = false",
			"cruftPacks = false",
			"hooksPath =",
			"helper =",
			`[protocol "file"]`,
			`[protocol "ext"]`,
		} {
			if !strings.Contains(mirrorCfg, want) {
				t.Errorf("mirror config missing %q:\n%s", want, mirrorCfg)
			}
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
	agentBranch := identity.BranchPrefix().String() + "x"
	runGitMust(t, cloneDir, nil, "checkout", "-b", agentBranch)
	if err := os.WriteFile(filepath.Join(cloneDir, "feature.txt"), []byte("v1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitMust(t, cloneDir, nil, "add", "feature.txt")
	runGitMust(t, cloneDir, nil, "commit", "-m", "add feature v1")
	commit1OID := strings.TrimSpace(runGitMust(t, cloneDir, nil, "rev-parse", "HEAD"))

	// 4. Push without github:write grant must be refused with hint and leave upstream unchanged.
	t.Run("push_without_write_grant_refused", func(t *testing.T) {
		before := snapshotRefs(t, widgetsBare)
		out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", agentBranch)
		if err == nil {
			t.Fatalf("expected push without github:write to fail, got:\n%s", out)
		}
		if !strings.Contains(out, "gw request github:write=acme/widgets") {
			t.Errorf("push without grant missing hint, got:\n%s", out)
		}
		if after := snapshotRefs(t, widgetsBare); after != before {
			t.Fatalf("upstream changed on denied push:\nbefore:\n%s\nafter:\n%s", before, after)
		}
	})

	// Grant github:write on acme/widgets.
	requestAndApprove(t, []credservice.PairInput{
		{Permission: "github:write", Target: "acme/widgets"},
	})

	t.Run("protected_push_is_audited_and_leaves_upstream_unchanged", func(t *testing.T) {
		before := snapshotRefs(t, widgetsBare)
		if err := os.Mkdir(filepath.Join(cloneDir, "protected"), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(cloneDir, "protected", "file.txt"), []byte("protected\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		runGitMust(t, cloneDir, nil, "add", "protected/file.txt")
		runGitMust(t, cloneDir, nil, "commit", "-m", "add a protected file")
		out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", agentBranch)
		if err == nil || !strings.Contains(out, `touches protected path "protected/file.txt"`) {
			t.Fatalf("expected protected path rejection, got %v:\n%s", err, out)
		}
		if after := snapshotRefs(t, widgetsBare); after != before {
			t.Fatalf("upstream changed on denied push:\nbefore:\n%s\nafter:\n%s", before, after)
		}
		if !strings.Contains(logBuf.String(), `"reason":"protected_path"`) {
			t.Fatal("missing protected path audit reason")
		}
		runGitMust(t, cloneDir, nil, "reset", "--hard", commit1OID)
	})

	// 5. Push to agent/<session>/x with github:write lands upstream; fast-forward update also lands.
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
		const reason = `"reason":"repo_identity_unverified"`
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
		// refused. Verify the policy reason in the gateway audit log.
		if got := strings.Count(logBuf.String(), reason) - priorDenials; got != 2 {
			t.Fatalf("got %d identity denials for fetch and push, want 2", got)
		}
		runGitMust(t, cloneDir, nil, "reset", "--hard", commit2OID)
		if after := snapshotRefs(t, widgetsBare); after != before {
			t.Fatal("upstream changed despite replacement repository rejection")
		}
	})

	// 6. Push to main, tag push, notes push, delete, non-fast-forward, orphan new branch,
	//    another session's prefix, and ungranted repo are each refused with upstream unchanged.
	t.Run("push_policy_rejections_leave_upstream_unchanged", func(t *testing.T) {
		beforeWidgets := snapshotRefs(t, widgetsBare)
		beforeOther := snapshotRefs(t, otherBare)

		// Push to main under repo-wide write only is refused with exact-branch request hint.
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "HEAD:refs/heads/main"); err == nil ||
			!strings.Contains(out, "gw request github:write=acme/widgets@main") {
			t.Fatalf("expected push to main without exact grant to fail with hint, got err=%v:\n%s", err, out)
		}

		// Tag push.
		runGitMust(t, cloneDir, nil, "tag", "v1.0.0")
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "refs/tags/v1.0.0"); err == nil {
			t.Fatalf("expected tag push to fail, got:\n%s", out)
		}

		// Notes push.
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "HEAD:refs/notes/commits"); err == nil {
			t.Fatalf("expected notes push to fail, got:\n%s", out)
		}

		// Delete push.
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "--delete", agentBranch); err == nil {
			t.Fatalf("expected delete push to fail, got:\n%s", out)
		}

		// Non-fast-forward push (amend commit2 and force push).
		if err := os.WriteFile(filepath.Join(cloneDir, "feature.txt"), []byte("v2-amended\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitMust(t, cloneDir, nil, "add", "feature.txt")
		runGitMust(t, cloneDir, nil, "commit", "--amend", "-m", "amended non-ff")
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "--force", "origin", "HEAD:refs/heads/"+agentBranch); err == nil {
			t.Fatalf("expected non-fast-forward push to fail, got:\n%s", out)
		}

		// Push under another identity's prefix or under the raw generation/session ID.
		for _, badBranch := range []string{
			"agent/other-00000000/x",
			"agent/" + sessionID + "/x",
		} {
			if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "HEAD:refs/heads/"+badBranch); err == nil {
				t.Fatalf("expected push under %q to fail, got:\n%s", badBranch, out)
			}
		}

		// New branch that does not descend from current default branch (orphan commit).
		runGitMust(t, cloneDir, nil, "checkout", "--orphan", "orphan-local")
		if err := os.WriteFile(filepath.Join(cloneDir, "orphan.txt"), []byte("orphan\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		runGitMust(t, cloneDir, nil, "add", "orphan.txt")
		runGitMust(t, cloneDir, nil, "commit", "-m", "orphan commit")
		if out, err := runGit(cloneDir, gitSSHEnv, "push", "origin", "HEAD:refs/heads/"+identity.BranchPrefix().String()+"orphan"); err == nil {
			t.Fatalf("expected orphan new branch push to fail, got:\n%s", out)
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

	// 6b. Push to default branch (main) succeeds under an exact github:write=acme/widgets@main grant,
	//     while non-fast-forward to main stays rejected.
	t.Run("push_default_branch_with_exact_grant", func(t *testing.T) {
		requestAndApprove(t, []credservice.PairInput{
			{Permission: "github:write", Target: "acme/widgets@main"},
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

	// 7. Malformed repo arguments and non-exec SSH requests are refused.
	t.Run("malformed_commands_and_disallowed_ssh_requests_refused", func(t *testing.T) {
		client, err := ssh.Dial("tcp", sshAddr, &ssh.ClientConfig{
			Config:          ssh.Config{KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519}},
			User:            "git",
			Auth:            []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
			HostKeyCallback: ssh.FixedHostKey(sshSrv.HostPublicKey()),
			Timeout:         5 * time.Second,
		})
		if err != nil {
			t.Fatalf("ssh.Dial git@: %v", err)
		}
		defer client.Close()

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
		for _, cmdStr := range malformed {
			sess, err := client.NewSession()
			if err != nil {
				t.Fatalf("NewSession(%q): %v", cmdStr, err)
			}
			if err := sess.Run(cmdStr); err == nil {
				t.Errorf("expected malformed command %q to be refused", cmdStr)
			}
			_ = sess.Close()
		}

		// Shell, PTY, sftp subsystem, non-GIT_PROTOCOL env, and port forwarding must be refused.
		sShell, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := sShell.Shell(); err == nil {
			t.Errorf("expected shell on git@ to be refused")
		}
		_ = sShell.Close()

		sReq, err := client.NewSession()
		if err != nil {
			t.Fatal(err)
		}
		if err := sReq.RequestPty("xterm", 24, 80, ssh.TerminalModes{}); err == nil {
			t.Errorf("expected pty-req on git@ to be refused")
		}
		if err := sReq.Setenv("LD_PRELOAD", "/tmp/evil.so"); err == nil {
			t.Errorf("expected non-GIT_PROTOCOL env on git@ to be refused")
		}
		if err := sReq.RequestSubsystem("sftp"); err == nil {
			t.Errorf("expected sftp subsystem on git@ to be refused")
		}
		_ = sReq.Close()

		if fwdConn, err := client.Dial("tcp", "127.0.0.1:80"); err == nil {
			_ = fwdConn.Close()
			t.Errorf("expected local port forwarding on git@ to be refused")
		}
		if fwdLn, err := client.Listen("tcp", "127.0.0.1:0"); err == nil {
			_ = fwdLn.Close()
			t.Errorf("expected remote port forwarding on git@ to be refused")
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

	// 9. Pinned upstream host key mismatch is refused.
	t.Run("mismatched_upstream_host_key_refused", func(t *testing.T) {
		badGitHandler, err := gitgw.New(gitgw.Config{
			DataDir:      t.TempDir(),
			SSHKeyPEM:    upstream.privateKey,
			UpstreamAddr: upstream.addr,
			UpstreamUser: upstream.user,
			HostKeys:     []string{wrongUpstreamHostPub},
			BinaryPath:   helperBin,
		}, svc, log)
		if err != nil {
			t.Fatalf("gitgw.New bad host key: %v", err)
		}
		defer badGitHandler.Close()

		badSSHSrv, err := sshgw.NewServer(sshgw.Config{
			HostKeyPEM: gwHostPrivPEM,
			CAKeyPEM:   gwCAPrivPEM,
			GitHandler: badGitHandler,
		}, svc, log)
		if err != nil {
			t.Fatal(err)
		}
		badLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = badSSHSrv.Serve(badLn) }()
		defer badSSHSrv.Close()

		// Re-grant github:read so auth passes and upstream host key check is reached.
		requestAndApprove(t, []credservice.PairInput{
			{Permission: "github:read", Target: "acme/widgets"},
		})

		badCfgPath := writeAgentSSHConfig(t, badLn.Addr().String(), badSSHSrv.HostPublicKey(), agentPrivPEM, certOut.Certificate)
		badEnv := []string{fmt.Sprintf("GIT_SSH_COMMAND=ssh -F %s", badCfgPath)}
		if out, err := runGit("", badEnv, "clone", "git@gateway.internal:acme/widgets.git", filepath.Join(t.TempDir(), "bad-hostkey")); err == nil {
			t.Fatalf("expected clone with mismatched upstream host key to fail, got:\n%s", out)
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
		gwHostPrivPEM,
		gwCAPrivPEM,
		upstream.privateKey,
		agentPrivPEM,
		testClientToken,
		"ghp_test_secret_token",
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("audit log leaked secret material")
		}
	}
}
