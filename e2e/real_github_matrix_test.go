//go:build e2e

package e2e_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

type realGitHubTokenPass struct {
	kind          realGitHubTokenKind
	token         string
	runID         string
	manifest      *canaryCleanupManifest
	runCollab     bool
	runShapes     bool
	runRefusals   bool
	envCfg        realGitHubEnvConfig
	defaultBranch string
	commitName    string
	commitEmail   string
	gitBin        string
	gatewayBin    string
	gwBin         string
	ghAPIClient   *http.Client
}

// attemptDisposableRefusedPush runs a git push to a unique, disposable
// out-of-grant ref (never targeting the real default branch or a shared fixed
// ref): confirms absence before the attempt, records the ref and expected SHA
// in the run inventory, triggers emergency cleanup on unexpected success, and
// retires the entry once refusal is confirmed.
func attemptDisposableRefusedPush(
	t *testing.T,
	name, refspec, cleanupRef, srcName, destName string,
	refusal canaryRefusal,
	cleaner canaryCleaner,
	runPush func() commandResult,
	secrets []string,
) {
	t.Helper()
	cleaner.prepareRef(t, cleanupRef, "", false, srcName)

	if err := attemptDisposableRefusedPushErr(name, refspec, cleanupRef, srcName, destName, refusal, cleaner, runPush, secrets); err != nil {
		t.Fatal(err)
	}
	cleaner.retireRef(t, cleanupRef)
}

func attemptDisposableRefusedPushErr(
	name, refspec, cleanupRef, srcName, destName string,
	refusal canaryRefusal,
	cleaner canaryCleaner,
	runPush func() commandResult,
	secrets []string,
) error {
	res := runPush()
	combined := res.out + "\n" + res.err
	if res.code == 0 {
		// Policy regression: immediately clean up the disposable ref before failing.
		ctx, cancel := context.WithTimeout(context.Background(), canaryCleanupTimeout)
		defer cancel()
		entry := manifestRefEntry{
			Repo:               cleaner.repoSlug,
			TokenKind:          cleaner.tokenKind,
			Ref:                cleanupRef,
			AbsentBeforeCreate: true,
			ExpectedSHAs:       []string{srcName},
		}
		_, cleanErr := cleaner.cleanupRefEntry(ctx, entry, nil)
		if cleanErr != nil {
			return fmt.Errorf("step refused-push(%s): push to %s unexpectedly succeeded (and emergency cleanup of %s failed: %v):\n%s",
				name, refspec, cleanupRef, cleanErr, formatSafeOutput(combined, secrets))
		}
		return fmt.Errorf("step refused-push(%s): push to %s unexpectedly succeeded (emergency-deleted %s):\n%s",
			name, refspec, cleanupRef, formatSafeOutput(combined, secrets))
	}
	if want := refusal.message(); !matchRemoteRejectedLine(combined, srcName, destName, want) {
		return fmt.Errorf("step refused-push(%s): missing exact [remote rejected] line %q -> %q (%s):\n%s",
			name, srcName, destName, want, formatSafeOutput(combined, secrets))
	}
	return nil
}

func runRealGitHubTokenPass(t *testing.T, p realGitHubTokenPass) {
	t.Helper()
	envCfg := p.envCfg
	repoSlug := envCfg.repoSlug
	defaultBranch := p.defaultBranch
	nonce := randomHexToken(t, 8)
	ns := canaryRunNamespace{runID: p.runID, tokenKind: p.kind, nonce: nonce}
	var probe canaryProbe
	// This token can read check annotations and provision the dispatch
	// workflow. Run the writes once, with repository-scoped grants only.
	if p.kind == tokenKindClassicBroad {
		ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
		id, err := prepareCanaryProbe(ctx, p.ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, p.token, repoSlug, defaultBranch)
		cancel()
		if err != nil {
			t.Fatalf("step prepare scoped gh fixtures: %v", err)
		}
		probe = canaryProbe{workflowID: id, ref: defaultBranch, suite: p.runID + "-" + nonce}
	}

	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	wsDir := filepath.Join(root, "ws")
	gwStateDir := filepath.Join(root, "gw-state")
	for _, d := range []string{homeDir, wsDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatalf("step setup: mkdir %s: %v", d, err)
		}
	}

	// Start an ephemeral Baxter configured with this pass's GitHub token.
	pki := newE2EPKI(t, root)
	combinedCA := buildCombinedCABundle(t, root, pki.caPEM)
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)

	sshPort := f.sshPort(t)
	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshPort)
	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	ca := enrolled.Namespace(t, time.Now())

	knownHostsPath := filepath.Join(root, "known_hosts")
	enrolled.WritePrivateFile(t, knownHostsPath, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, gwHost.pubAuth)))

	collabSlug := ""
	if p.runCollab {
		collabSlug = envCfg.collabRepoSlug
	}
	plainYAML := renderRealGitHubGatewayConfig(realGitHubGatewayParams{
		lifecycle:      f,
		sshAddr:        sshAddr,
		sshPort:        sshPort,
		knownHostsPath: knownHostsPath,
		gwHostPrivPEM:  gwHost.privPEM,
		gwCAPrivPEM:    gwCA.privPEM,
		signingKeyPEM:  envCfg.signingKeyPEM,
		githubToken:    p.token,
		githubSSHKey:   envCfg.githubSSHKeyPEM,
		commitName:     p.commitName,
		commitEmail:    p.commitEmail,
		repoSlug:       repoSlug,
		collabRepoSlug: collabSlug,
		probe:          probe,
		issuerURL:      issuer,
		clientToken:    enrolled.Token,
		ca:             ca,
	})
	if _, err := config.ParseStrict([]byte(plainYAML)); err != nil {
		t.Fatalf("step setup: ParseStrict Baxter config: %v", err)
	}

	ageIdent := agekey.NewX25519(t)
	ageKeyPath := filepath.Join(root, "identity.age")
	cfgPath := filepath.Join(root, "baxter.sops.yaml")
	t.Cleanup(func() {
		_ = wipeAndRemoveFile(ageKeyPath)
		_ = wipeAndRemoveFile(cfgPath)
	})
	enrolled.WritePrivateFile(t, ageKeyPath, []byte(ageIdent.String()+"\n"))
	recipient := ageIdent.Recipient().String()
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plainYAML), []string{recipient}, nil))

	proc := startRealGitHubGateway(t, p.gatewayBin, f, homeDir, root, combinedCA, cfgPath, []string{recipient}, ageKeyPath)
	gatewaySecrets := allCanarySecretMarkers(envCfg, enrolled.Token, gwHost.privPEM, gwCA.privPEM)
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		proc.stop()
		if logOutput := proc.logs.String(); logLeaksSecret(logOutput, gatewaySecrets) {
			t.Error("Baxter log withheld: it contains a secret")
		} else {
			t.Logf("Baxter log (%s):\n%s", p.kind, logOutput)
		}
	})
	f.wait(t)
	waitForSSHListener(t, sshAddr)

	if err := wipeAndRemoveFile(ageKeyPath); err != nil {
		t.Fatalf("step setup: remove age identity file: %v", err)
	}
	if err := wipeAndRemoveFile(cfgPath); err != nil {
		t.Fatalf("step setup: remove encrypted config file: %v", err)
	}

	baseEnv := []string{
		"PATH=" + filepath.Dir(envCfg.ghOraclePath) + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"TMPDIR=" + root,
		"LC_ALL=C",
		"TZ=UTC",
		"TERM=dumb",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"GH_PROMPT_DISABLED=1",
		"GH_NO_UPDATE_NOTIFIER=1",
		"BX_DIR=" + gwStateDir,
		"BX_ORIGIN=" + f.agentOrigin,
		"BX_SERVER_CERT=" + pki.leafCertFn,
		"BX_CA_FILE=" + pki.caFile,
	}
	runGW := func(t *testing.T, dir string, extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, dir, append(slices.Clone(baseEnv), extra...), p.gwBin, args...)
	}
	mustGW := func(t *testing.T, step, dir string, extra []string, args ...string) commandResult {
		t.Helper()
		res := runGW(t, dir, extra, args...)
		if res.code != 0 {
			t.Fatalf("step %s: gw %v failed (exit %d)\nstdout:\n%s\nstderr:\n%s",
				step, args, res.code, formatSafeOutput(res.out, gatewaySecrets), formatSafeOutput(res.err, gatewaySecrets))
		}
		return res
	}
	mustGit := func(t *testing.T, step, dir string, args ...string) commandResult {
		t.Helper()
		res := runCommand(t, dir, baseEnv, p.gitBin, args...)
		if res.code != 0 {
			t.Fatalf("step %s: git %v failed (exit %d)\nstdout:\n%s\nstderr:\n%s",
				step, args, res.code, formatSafeOutput(res.out, gatewaySecrets), formatSafeOutput(res.err, gatewaySecrets))
		}
		return res
	}

	// Step 1: Enroll and verify Baxter-assigned branch prefix.
	mustGW(t, "enroll", wsDir, []string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init")
	capsRes := mustGW(t, "capabilities", wsDir, nil, "caps", "--full", "--json")
	var caps gwclient.CapabilitiesResponse
	if err := json.Unmarshal([]byte(capsRes.out), &caps); err != nil {
		t.Fatalf("step capabilities: decode bx caps --json: %v\n%s", err, formatSafeOutput(capsRes.out, gatewaySecrets))
	}
	if caps.Name == "" || caps.BranchPrefix != "agent/"+caps.Name+"/" {
		t.Fatalf("step capabilities: name = %q, branch_prefix = %q", caps.Name, caps.BranchPrefix)
	}
	if caps.SigningPublicKey == "" || caps.CommitIdentity == nil {
		t.Fatalf("step capabilities: Baxter did not advertise signing key and commit identity")
	}
	heartbeatBranch := expectedCanaryHeartbeatBranch
	t.Logf("token=%s run=%s enrolled agent=%s branch=%s", p.kind, p.runID, caps.Name, heartbeatBranch)

	// Step 2: Add standing grants for canary (and collaborator repo on classic tokens).
	grantArgs := []string{
		"add",
		"github:contents:read=" + repoSlug,
		"github:contents:write=" + repoSlug + "@" + heartbeatBranch,
		"github:contents:write=" + repoSlug + "@" + canaryWriteBranchPrefix + "* delete",
		"github:contents:write=" + repoSlug + "@tag:" + canaryTagPrefix + "* delete",
		"sign:commit",
		"sign:tag",
	}
	if p.runCollab {
		grantArgs = append(grantArgs,
			"github:contents:read="+envCfg.collabRepoSlug,
			"github:contents:write="+envCfg.collabRepoSlug+"@"+canaryWriteBranchPrefix+"* delete",
		)
	}
	mustGW(t, "add-grants", wsDir, nil, grantArgs...)

	// Exercise the real gh through the same scoped proxy as the agent.
	verifyRepo := func(t *testing.T, slug string) {
		t.Helper()
		res := mustGW(t, "repo-view", wsDir, nil, "gh", "repo", "view", slug, "--json", "nameWithOwner,isPrivate")
		var meta struct {
			NameWithOwner string
			IsPrivate     bool
		}
		if json.Unmarshal([]byte(res.out), &meta) != nil || !strings.EqualFold(meta.NameWithOwner, slug) || !meta.IsPrivate {
			t.Fatalf("expected private repository %s", slug)
		}
	}
	verifyRepo(t, repoSlug)
	if p.runCollab {
		verifyRepo(t, envCfg.collabRepoSlug)
	}
	cloneDir := filepath.Join(wsDir, "canary-repo")
	cloneURL := "https://github.com/" + repoSlug + ".git"
	mustGW(t, "clone", wsDir, nil, "git", "clone", cloneURL, cloneDir)

	lsDefault := mustGW(t, "verify-default-branch", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+defaultBranch)
	if strings.TrimSpace(lsDefault.out) == "" {
		t.Fatalf("step verify-default-branch: remote default branch refs/heads/%s does not exist", defaultBranch)
	}
	mustGW(t, "verify-default-branch", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+defaultBranch+":refs/remotes/origin/"+defaultBranch)

	lsBefore := mustGW(t, "fetch-heartbeat", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
	if strings.TrimSpace(lsBefore.out) != "" {
		mustGW(t, "fetch-heartbeat", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+heartbeatBranch+":refs/remotes/origin/"+heartbeatBranch)
		mustGit(t, "checkout-heartbeat", cloneDir, "checkout", "-B", heartbeatBranch, "refs/remotes/origin/"+heartbeatBranch)
	} else {
		mustGit(t, "checkout-heartbeat", cloneDir, "checkout", "-B", heartbeatBranch, "refs/remotes/origin/"+defaultBranch)
	}

	mustGit(t, "configure-signing", cloneDir, "config", "gpg.format", "ssh")
	mustGit(t, "configure-signing", cloneDir, "config", "user.signingKey", gwclient.GitSigningKeySentinel)
	mustGit(t, "configure-signing", cloneDir, "config", "commit.gpgSign", "true")
	mustGit(t, "configure-signing", cloneDir, "config", "user.name", p.commitName)
	mustGit(t, "configure-signing", cloneDir, "config", "user.email", p.commitEmail)
	marker := fmt.Sprintf("gw-canary-heartbeat %s %s %s %s", p.runID, p.kind, time.Now().UTC().Format(time.RFC3339), nonce)
	readmeBody := "# gw-canary\n\n" + marker + "\n"
	if err := os.WriteFile(filepath.Join(cloneDir, "README.md"), []byte(readmeBody), 0o600); err != nil {
		t.Fatalf("step commit: write README.md: %v", err)
	}
	mustGit(t, "commit", cloneDir, "add", "README.md")
	mustGW(t, "commit", cloneDir, nil, "git", "commit", "-m", "canary heartbeat "+string(p.kind)+" "+nonce)
	pushedOID := strings.TrimSpace(mustGit(t, "commit", cloneDir, "rev-parse", "HEAD").out)
	if len(pushedOID) < 40 {
		t.Fatalf("step commit: unexpected HEAD SHA %q", pushedOID)
	}

	allowedSigners := filepath.Join(root, "allowed_signers")
	enrolled.WritePrivateFile(t, allowedSigners, []byte(caps.CommitIdentity.Email+" "+caps.SigningPublicKey+"\n"))
	mustGit(t, "verify-signature-local", cloneDir, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
	mustGW(t, "verify-signature-local", cloneDir, nil, "git", "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	mustGW(t, "push", cloneDir, nil, "git", "push", "origin", "HEAD:refs/heads/"+heartbeatBranch)
	lsAfter := mustGW(t, "verify-remote-ref", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
	if fields := strings.Fields(lsAfter.out); len(fields) < 2 || fields[0] != pushedOID || fields[1] != "refs/heads/"+heartbeatBranch {
		t.Fatalf("step verify-remote-ref: ls-remote = %q, want %s refs/heads/%s", strings.TrimSpace(lsAfter.out), pushedOID, heartbeatBranch)
	}

	var lastBranchView commandResult
	verifiedBranchContent := false
	for deadline := time.Now().Add(15 * time.Second); time.Now().Before(deadline); time.Sleep(1 * time.Second) {
		lastBranchView = runGW(t, wsDir, nil, "gh", "repo", "view", repoSlug, "--branch", heartbeatBranch)
		if lastBranchView.code == 0 && strings.Contains(lastBranchView.out, marker) {
			verifiedBranchContent = true
			break
		}
	}
	if !verifiedBranchContent {
		t.Fatalf("step verify-gh-branch: bx gh repo view %s --branch %s did not return marker %q (exit %d)\nstdout:\n%s\nstderr:\n%s",
			repoSlug, heartbeatBranch, marker, lastBranchView.code, formatSafeOutput(lastBranchView.out, gatewaySecrets), formatSafeOutput(lastBranchView.err, gatewaySecrets))
	}
	if err := verifyGitHubCommitSignature(t.Context(), p.ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, p.token, repoSlug, pushedOID, 15*time.Second, 1*time.Second); err != nil {
		t.Fatalf("step verify-signature-github: %v", err)
	}

	cleaner := canaryCleaner{
		api:        p.ghAPIClient,
		apiBaseURL: githubpolicy.DefaultGitHubAPIBaseURL,
		gitBaseURL: defaultRealGitHubGitBaseURL,
		gitBin:     p.gitBin,
		token:      p.token,
		tokenKind:  p.kind,
		repoSlug:   repoSlug,
		author:     envCfg.repoOwner,
		manifest:   p.manifest,
	}
	cleaner.registerInventoryCleanup(t)
	writes := realGitHubWrites{
		repoSlug:        repoSlug,
		defaultBranch:   defaultBranch,
		heartbeatBranch: heartbeatBranch,
		pushedOID:       pushedOID,
		readmeBody:      readmeBody,
		ns:              ns,
		root:            root,
		wsDir:           wsDir,
		cloneDir:        cloneDir,
		allowedSigners:  allowedSigners,
		api:             p.ghAPIClient,
		token:           p.token,
		cleaner:         cleaner,
		gw: func(t *testing.T, step, dir string, args ...string) commandResult {
			t.Helper()
			return mustGW(t, step, dir, nil, args...)
		},
		git: mustGit,
	}
	if p.runShapes {
		t.Run("git-shapes", writes.gitShapes)
	}
	if p.kind == tokenKindClassicBroad {
		t.Run("scoped-gh", func(t *testing.T) { writes.scopedCommands(t, probe) })
	}

	if !p.runCollab {
		t.Logf("skipping collaborator repository %s for %s token (GitHub fine-grained tokens cannot access another user's personal repository)", envCfg.collabRepoSlug, p.kind)
	} else {
		t.Run("collab-repo", func(t *testing.T) {
			runRealGitHubCollabRepo(t, p, ns, root, wsDir, allowedSigners, gatewaySecrets, mustGW, mustGit)
		})
	}

	// Step 14 & 15: Live refused pushes against unique DISPOSABLE out-of-grant
	// refs (never targeting real main or a shared fixed branch; exact default
	// and foreign branch enforcement stays pinned locally) + grant release.
	if p.runRefusals {
		mustGW(t, "prepare-refused-probe", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+defaultBranch+":refs/remotes/origin/"+defaultBranch)
		mustGit(t, "prepare-refused-probe", cloneDir, "checkout", "--detach", "refs/remotes/origin/"+defaultBranch)
		mustGW(t, "prepare-refused-probe", cloneDir, nil, "git", "commit", "--allow-empty", "-m", "canary refused probe "+nonce)
		probeSrc := strings.TrimSpace(mustGit(t, "prepare-refused-probe", cloneDir, "rev-parse", "HEAD").out)

		disposableOutOfPrefix := fmt.Sprintf("disposable-refused-%s-%s", p.runID, nonce)
		disposableForeignBranch := fmt.Sprintf("agent/other-refused-%s-%s/probe", p.runID, nonce)
		disposableTag := fmt.Sprintf("canary-refused-%s-%s", p.runID, nonce)
		mustRefusal := func(r canaryRefusal, err error) canaryRefusal {
			t.Helper()
			if err != nil {
				t.Fatalf("step refused-push: %v", err)
			}
			return r
		}
		refusedTargets := []struct {
			name       string
			refspec    string
			cleanupRef string
			srcName    string
			destName   string
			refusal    canaryRefusal
		}{
			{"out-of-prefix-branch", probeSrc + ":refs/heads/" + disposableOutOfPrefix, "heads/" + disposableOutOfPrefix, probeSrc, disposableOutOfPrefix, mustRefusal(canaryRefusedBranchWrite(repoSlug, disposableOutOfPrefix))},
			{"tag", pushedOID + ":refs/tags/" + disposableTag, "tags/" + disposableTag, pushedOID, disposableTag, mustRefusal(canaryRefusedPair(githubpolicy.PermContentsWrite, repoSlug+"@tag:"+disposableTag))},
			{"foreign-agent-branch", pushedOID + ":refs/heads/" + disposableForeignBranch, "heads/" + disposableForeignBranch, pushedOID, disposableForeignBranch, mustRefusal(canaryRefusedBranchWrite(repoSlug, disposableForeignBranch))},
		}
		for _, tc := range refusedTargets {
			attemptDisposableRefusedPush(t, tc.name, tc.refspec, tc.cleanupRef, tc.srcName, tc.destName, tc.refusal, cleaner, func() commandResult {
				return runGW(t, cloneDir, nil, "git", "push", "origin", tc.refspec)
			}, gatewaySecrets)
		}

		mustGW(t, "release-grants", wsDir, nil, "rm", "--all")
		afterReleaseCaps := mustGW(t, "verify-release", wsDir, nil, "caps", "--json")
		var releasedCaps gwclient.CapabilitiesResponse
		if err := json.Unmarshal([]byte(afterReleaseCaps.out), &releasedCaps); err != nil {
			t.Fatalf("step verify-release: decode caps: %v\n%s", err, formatSafeOutput(afterReleaseCaps.out, gatewaySecrets))
		}
		if len(releasedCaps.LiveGrants) != 0 {
			t.Fatalf("step verify-release: expected 0 live grants after rm --all, got %d", len(releasedCaps.LiveGrants))
		}
		standingRead := mustGW(t, "verify-release", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+heartbeatBranch)
		if got := strings.Fields(standingRead.out); len(got) != 2 || got[0] != pushedOID {
			t.Fatalf("step verify-release: standing read ls-remote = %q, want %s", standingRead.out, pushedOID)
		}
		unconfigured := canaryUnconfiguredRepo(repoSlug)
		wantReadDenied := mustRefusal(canaryRefusedPair(githubpolicy.PermContentsRead, unconfigured)).message()
		refusedRead := runGW(t, cloneDir, nil, "git", "ls-remote", "https://github.com/"+unconfigured+".git")
		if refusedRead.code == 0 {
			t.Fatalf("step verify-release: git ls-remote of %s succeeded", unconfigured)
		}
		if !containsExactLine(refusedRead.err, wantReadDenied) {
			t.Fatalf("step verify-release: expected exact Baxter diagnostic %q\nstdout:\n%s\nstderr:\n%s",
				wantReadDenied, formatSafeOutput(refusedRead.out, gatewaySecrets), formatSafeOutput(refusedRead.err, gatewaySecrets))
		}
	}

	proc.stop()
}

func runRealGitHubCollabRepo(
	t *testing.T,
	p realGitHubTokenPass,
	ns canaryRunNamespace,
	root, wsDir, allowedSigners string,

	secrets []string,
	mustGW func(t *testing.T, step, dir string, extra []string, args ...string) commandResult,
	mustGit func(t *testing.T, step, dir string, args ...string) commandResult,
) {
	t.Helper()
	collabSlug := p.envCfg.collabRepoSlug
	pre, err := fetchGitHubRepoPreflight(t.Context(), p.ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, p.token, collabSlug)
	if err != nil {
		t.Fatalf("step collab-preflight: inspect %s on GitHub: %v", collabSlug, err)
	}
	if err := validateCollabPreflightRepo(pre, p.envCfg.repoOwner, expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err != nil {
		t.Fatalf("step collab-preflight: %v", err)
	}

	// Never run any prefix sweep on another owner's repository; clean up ONLY
	// the exact run-owned throwaway branch this pass creates.
	cleaner := canaryCleaner{
		api:        p.ghAPIClient,
		apiBaseURL: githubpolicy.DefaultGitHubAPIBaseURL,
		gitBaseURL: defaultRealGitHubGitBaseURL,
		gitBin:     p.gitBin,
		token:      p.token,
		tokenKind:  p.kind,
		repoSlug:   collabSlug,
		author:     p.envCfg.repoOwner,
		manifest:   p.manifest,
	}
	cleaner.registerInventoryCleanup(t)

	// Push a signed run-owned throwaway branch and delete it (confirming
	// absence and recording its expected tip SHA BEFORE pushing).
	collabDir := filepath.Join(root, "collab-repo")
	cloneURL := "https://github.com/" + collabSlug + ".git"
	mustGW(t, "collab-clone", wsDir, nil, "git", "clone", cloneURL, collabDir)
	mustGW(t, "collab-fetch", collabDir, nil, "git", "fetch", "origin", "refs/heads/"+pre.DefaultBranch+":refs/remotes/origin/"+pre.DefaultBranch)
	mustGit(t, "collab-config", collabDir, "config", "gpg.format", "ssh")
	mustGit(t, "collab-config", collabDir, "config", "user.signingKey", gwclient.GitSigningKeySentinel)
	mustGit(t, "collab-config", collabDir, "config", "commit.gpgSign", "true")
	mustGit(t, "collab-config", collabDir, "config", "user.name", p.commitName)
	mustGit(t, "collab-config", collabDir, "config", "user.email", p.commitEmail)

	branch := ns.branch("collab")
	mustGit(t, "collab-branch", collabDir, "checkout", "-B", branch, "refs/remotes/origin/"+pre.DefaultBranch)
	mustGW(t, "collab-commit", collabDir, nil, "git", "commit", "--allow-empty", "-m", "canary collab probe "+string(p.kind)+" "+ns.nonce)
	pushedOID := strings.TrimSpace(mustGit(t, "collab-commit", collabDir, "rev-parse", "HEAD").out)
	mustGit(t, "collab-verify-local", collabDir, "-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")

	cleaner.prepareRef(t, "heads/"+branch, "", false, pushedOID)
	mustGW(t, "collab-push", collabDir, nil, "git", "push", "origin", "HEAD:refs/heads/"+branch)
	lsAfter := mustGW(t, "collab-ls-remote", collabDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+branch)
	if fields := strings.Fields(lsAfter.out); len(fields) < 2 || fields[0] != pushedOID || fields[1] != "refs/heads/"+branch {
		t.Fatalf("step collab-ls-remote: got %q, want %s refs/heads/%s", formatSafeOutput(strings.TrimSpace(lsAfter.out), secrets), pushedOID, branch)
	}
	if err := verifyGitHubCommitSignature(t.Context(), p.ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, p.token, collabSlug, pushedOID, 15*time.Second, 1*time.Second); err != nil {
		t.Fatalf("step collab-verify-signature: %v", err)
	}

	mustGW(t, "collab-delete", collabDir, nil, "git", "push", "--force-with-lease=refs/heads/"+branch+":"+pushedOID, "origin", ":refs/heads/"+branch)
	eventually(t, "collab-delete", "collaborator throwaway branch still exists after conditional delete", func() bool {
		exists, err := cleaner.refExists(t.Context(), "heads/"+branch)
		return err == nil && !exists
	})
	cleaner.retireRef(t, "heads/"+branch)

}

// TestRealGitHubSetupDryRun dry-runs the real-GitHub Baxter configuration,
// and enrollment without contacting GitHub.
func TestRealGitHubSetupDryRun(t *testing.T) {
	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	wsDir := filepath.Join(root, "ws")
	gwStateDir := filepath.Join(root, "gw-state")
	for _, d := range []string{homeDir, wsDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	pki := newE2EPKI(t, root)
	combinedCA := buildCombinedCABundle(t, root, pki.caPEM)
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gatewayBin := buildGatewayBinary(t)
	gwBin := buildRunGW(t, root)
	_, ghOrigin := startTypedGitHub(t, pki)

	sshPort := f.sshPort(t)
	sshAddr := fmt.Sprintf("127.0.0.1:%d", sshPort)
	gwHost := makeSSHKeyPair(t)
	gwCA := makeSSHKeyPair(t)
	signKey := makeSSHKeyPair(t)
	upKey := makeSSHKeyPair(t)
	ca := enrolled.Namespace(t, time.Now())
	knownHostsPath := filepath.Join(root, "known_hosts")
	enrolled.WritePrivateFile(t, knownHostsPath, []byte(fmt.Sprintf("[127.0.0.1]:%d %s\n", sshPort, gwHost.pubAuth)))

	plainYAML := renderRealGitHubGatewayConfig(realGitHubGatewayParams{
		lifecycle:       f,
		sshAddr:         sshAddr,
		sshPort:         sshPort,
		knownHostsPath:  knownHostsPath,
		gwHostPrivPEM:   gwHost.privPEM,
		gwCAPrivPEM:     gwCA.privPEM,
		signingKeyPEM:   signKey.privPEM,
		githubToken:     githubToken,
		githubSSHKey:    upKey.privPEM,
		apiBaseURL:      ghOrigin,
		sshUpstreamAddr: "127.0.0.1:1",
		commitName:      "gw-test-user",
		commitEmail:     "12345+gw-test-user@users.noreply.github.com",
		repoSlug:        githubRepo,
		collabRepoSlug:  "canary-owner/GW-Canary-Private",
		issuerURL:       issuer,
		clientToken:     enrolled.Token,
		ca:              ca,
	})
	if _, err := config.ParseStrict([]byte(plainYAML)); err != nil {
		t.Fatalf("ParseStrict dry-run config: %v", err)
	}

	ageIdent := agekey.NewX25519(t)
	ageKeyPath := filepath.Join(root, "identity.age")
	cfgPath := filepath.Join(root, "baxter.sops.yaml")
	enrolled.WritePrivateFile(t, ageKeyPath, []byte(ageIdent.String()+"\n"))
	recipient := ageIdent.Recipient().String()
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plainYAML), []string{recipient}, nil))

	proc := startRealGitHubGateway(t, gatewayBin, f, homeDir, root, combinedCA, cfgPath, []string{recipient}, ageKeyPath)
	t.Cleanup(func() {
		if t.Failed() {
			proc.stop()
			t.Logf("dry-run Baxter log:\n%s", proc.logs.String())
		}
	})
	f.wait(t)
	waitForSSHListener(t, sshAddr)
	if err := wipeAndRemoveFile(ageKeyPath); err != nil {
		t.Fatal(err)
	}
	if err := wipeAndRemoveFile(cfgPath); err != nil {
		t.Fatal(err)
	}

	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"TMPDIR=" + root,
		"LC_ALL=C",
		"TZ=UTC",
		"TERM=dumb",
		"BX_DIR=" + gwStateDir,
		"BX_ORIGIN=" + f.agentOrigin,
		"BX_SERVER_CERT=" + pki.leafCertFn,
		"BX_CA_FILE=" + pki.caFile,
	}
	mustGW := func(step string, extra []string, args ...string) commandResult {
		t.Helper()
		res := runCommand(t, wsDir, append(slices.Clone(env), extra...), gwBin, args...)
		if res.code != 0 {
			t.Fatalf("dry-run %s: gw %v exit %d\nstdout:\n%s\nstderr:\n%s", step, args, res.code, res.out, res.err)
		}
		return res
	}

	mustGW("enroll", []string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init")
	mustGW("caps", nil, "caps", "--json")
	proc.stop()
}
