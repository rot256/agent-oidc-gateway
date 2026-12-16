//go:build e2e

package e2e_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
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

// expectedPrimaryReadSteps returns the exact set of side-by-side read steps
// that MUST run against the primary canary repository for token kind.
func expectedPrimaryReadSteps(kind realGitHubTokenKind) []string {
	steps := []string{
		"repo-view-json",
		"repo-view-lowercase",
		"repo-view-text",
		"repo-view-branch",
		"issue-list-json",
		"issue-list-pipe",
		"issue-list-tty",
		"issue-view-text",
		"issue-view-json",
		"issue-view-projectItems",
		"pr-list-json",
		"pr-list-pipe",
		"pr-list-tty",
		"pr-view-json",
		"pr-diff-pipe",
		"pr-diff-tty",
		"pr-diff-name-only-pipe",
		"pr-diff-name-only-tty",
		"run-list-json",
		"run-list-pipe",
		"run-list-tty",
		"run-view-json",
		"run-view-pipe",
		"run-view-tty",
		"run-view-verbose-pipe",
		"run-view-verbose-tty",
		"run-view-job-pipe",
		"run-view-job-tty",
		"run-view-log",
		"run-view-log-failed",
	}
	switch kind {
	case tokenKindClassicBroad:
		steps = append(steps,
			"pr-view-text",
			"pr-view-comments",
			"pr-view-default-json",
			"pr-view-projectItems",
			"pr-checks-pipe",
			"pr-checks-tty",
			"pr-view-statusCheckRollup",
			"pr-list-statusCheckRollup",
		)
	case tokenKindClassicNoProject:
		steps = append(steps,
			"pr-view-text-no-org",
			"pr-view-comments-no-org",
			"pr-view-default-json-no-org",
			"pr-view-reviewRequests-no-org",
			"pr-view-no-org-json",
			"pr-view-projectItems",
			"pr-checks-pipe",
			"pr-checks-tty",
			"pr-view-statusCheckRollup",
			"pr-list-statusCheckRollup",
		)
	case tokenKindFineGrained:
		steps = append(steps,
			"pr-view-text-checks-forbidden",
			"pr-view-comments-checks-forbidden",
			"pr-checks-forbidden",
			"pr-view-statusCheckRollup-forbidden",
			"pr-list-statusCheckRollup-forbidden",
			"pr-view-no-checks-json",
			"pr-view-projectItems",
		)
	}
	slices.Sort(steps)
	return steps
}

// expectedCollabReadSteps returns the exact set of side-by-side read steps
// that MUST run against the private collaborator repository for each classic
// token (fine-grained tokens are explicitly primary-only).
func expectedCollabReadSteps() []string {
	steps := []string{
		"collab-repo-view-json",
		"collab-repo-view-lower",
		"collab-repo-view-text",
		"collab-repo-view-branch",
		"collab-issue-list-json",
		"collab-issue-list-pipe",
		"collab-issue-list-tty",
		"collab-pr-list-json",
		"collab-pr-list-pipe",
		"collab-pr-list-tty",
		"collab-run-list-json",
		"collab-run-list-pipe",
		"collab-run-list-tty",
	}
	slices.Sort(steps)
	return steps
}

// verifyRecordedSteps checks that every step in want ran at least once in got.
func verifyRecordedSteps(want, got []string) error {
	seen := make(map[string]bool, len(got))
	for _, s := range got {
		seen[s] = true
	}
	var missing []string
	for _, s := range want {
		if !seen[s] {
			missing = append(missing, s)
		}
	}
	if len(missing) > 0 {
		return fmt.Errorf("missing required read steps: %v", missing)
	}
	return nil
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

	root := t.TempDir()
	homeDir := filepath.Join(root, "home")
	wsDir := filepath.Join(root, "ws")
	gwStateDir := filepath.Join(root, "gw-state")
	for _, d := range []string{homeDir, wsDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatalf("step setup: mkdir %s: %v", d, err)
		}
	}

	// Start an ephemeral Bxtion configured with this pass's GitHub token.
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
	var extraRules []string
	if realGitHubProjectsExtraRules != nil {
		extraRules = realGitHubProjectsExtraRules(envCfg.repoOwner)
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
		extraRules:     extraRules,
		issuerURL:      issuer,
		clientToken:    enrolled.Token,
		ca:             ca,
	})
	if _, err := config.ParseStrict([]byte(plainYAML)); err != nil {
		t.Fatalf("step setup: ParseStrict Bxtion config: %v", err)
	}

	ageIdent := agekey.NewX25519(t)
	ageKeyPath := filepath.Join(root, "identity.age")
	cfgPath := filepath.Join(root, "bxtion.sops.yaml")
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
			t.Error("Bxtion log withheld: it contains a secret")
		} else {
			t.Logf("Bxtion log (%s):\n%s", p.kind, logOutput)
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

	// Native-gh stub first on PATH is strictly a tripwire (rule 97): any
	// bx gh invocation that tries to hand off to native gh exits 97 and fails.
	stubDir := filepath.Join(root, "native-stub")
	writeNativeGHStub(t, stubDir)
	baseEnv := []string{
		"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"TMPDIR=" + root,
		"LC_ALL=C",
		"TZ=UTC",
		"TERM=dumb",
		"COLUMNS=" + strconv.Itoa(realGitHubPTYCols),
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"BX_DIR=" + gwStateDir,
		"BX_ORIGIN=" + f.agentOrigin,
		"BX_SERVER_CERT=" + pki.leafCertFn,
		"BX_CA_FILE=" + pki.caFile,
	}
	var recordedPrimaryReads []string
	oracle := ghReadOracle{
		gwBin:       p.gwBin,
		gwEnv:       baseEnv,
		ghOracleBin: envCfg.ghOraclePath,
		ghEnv:       buildNativeGHEnv(t, root, p.token),
		secrets:     gatewaySecrets,
		recorded:    &recordedPrimaryReads,
	}
	runGW := func(t *testing.T, dir string, extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, dir, append(slices.Clone(baseEnv), extra...), p.gwBin, args...)
	}
	mustGW := func(t *testing.T, step, dir string, extra []string, args ...string) commandResult {
		t.Helper()
		res := runGW(t, dir, extra, args...)
		if res.code == nativeGHStubExit {
			t.Fatalf("step %s: gw %v ran native gh instead of Bxtion\nstderr:\n%s", step, args, formatSafeOutput(res.err, gatewaySecrets))
		}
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

	// Step 1: Enroll and verify Bxtion-assigned branch prefix.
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
		t.Fatalf("step capabilities: Bxtion did not advertise signing key and commit identity")
	}
	heartbeatBranch := expectedCanaryHeartbeatBranch
	t.Logf("token=%s run=%s enrolled agent=%s branch=%s", p.kind, p.runID, caps.Name, heartbeatBranch)

	// Step 2: Add standing grants for canary (and collaborator repo on classic tokens).
	grantArgs := []string{
		"add",
		"github:contents:read=" + repoSlug,
		"github:contents:write=" + repoSlug + "@" + heartbeatBranch,
		"github:contents:write=" + repoSlug + "@" + realGitHubProbeBranch,
		"github:contents:write=" + repoSlug + "@" + canaryWriteBranchPrefix + "* delete",
		"github:contents:write=" + repoSlug + "@tag:" + canaryTagPrefix + "* delete",
		"github:pull-requests:write=" + repoSlug,
		"github:issues:write=" + repoSlug,
		"github:actions:write=" + repoSlug,
		"sign:commit",
		"sign:tag",
	}
	if p.runCollab {
		grantArgs = append(grantArgs,
			"github:contents:read="+envCfg.collabRepoSlug,
			"github:contents:write="+envCfg.collabRepoSlug+"@"+canaryWriteBranchPrefix+"* delete",
			"github:pull-requests:read="+envCfg.collabRepoSlug,
			"github:issues:read="+envCfg.collabRepoSlug,
			"github:actions:read="+envCfg.collabRepoSlug,
		)
	}
	mustGW(t, "add-grants", wsDir, nil, grantArgs...)

	// Step 3: Side-by-side repo view reads (raw exact byte comparison).
	var repoMeta struct {
		NameWithOwner    string `json:"nameWithOwner"`
		IsPrivate        bool   `json:"isPrivate"`
		Visibility       string `json:"visibility"`
		URL              string `json:"url"`
		DefaultBranchRef struct {
			Name string `json:"name"`
		} `json:"defaultBranchRef"`
	}
	oracle.compareJSON(t, "repo-view-json", wsDir, &repoMeta, "repo", "view", repoSlug, "--json", "nameWithOwner,isPrivate,visibility,url,defaultBranchRef")
	if !strings.EqualFold(repoMeta.NameWithOwner, repoSlug) || !repoMeta.IsPrivate || repoMeta.Visibility != "PRIVATE" {
		t.Fatalf("step repo-view: unexpected repo metadata %+v (want private %q)", repoMeta, repoSlug)
	}
	if repoMeta.DefaultBranchRef.Name != defaultBranch || !strings.EqualFold(repoMeta.URL, "https://github.com/"+repoSlug) {
		t.Fatalf("step repo-view: defaultBranchRef %q url %q, want %q https://github.com/%s", repoMeta.DefaultBranchRef.Name, repoMeta.URL, defaultBranch, repoSlug)
	}
	var lowerMeta struct {
		NameWithOwner string `json:"nameWithOwner"`
	}
	oracle.compareJSON(t, "repo-view-lowercase", wsDir, &lowerMeta, "repo", "view", strings.ToLower(repoSlug), "--json", "nameWithOwner")
	if !strings.EqualFold(lowerMeta.NameWithOwner, repoSlug) {
		t.Fatalf("step repo-view-lowercase: nameWithOwner %q, want %q", lowerMeta.NameWithOwner, repoSlug)
	}
	repoText := oracle.compareSuccess(t, "repo-view-text", wsDir, false, "repo", "view", repoSlug)
	if !strings.HasPrefix(repoText.out, "name:\t"+repoSlug+"\ndescription:\t") {
		t.Fatalf("step repo-view: bx gh repo view %s text output:\n%s", repoSlug, formatSafeOutput(repoText.out, gatewaySecrets))
	}

	// Step 4: Side-by-side issue list/view reads against native gh 2.107.0.
	// Issue text, basic JSON, AND --json projectItems must all succeed (exit 0)
	// and match native gh raw byte-for-byte on ALL three tokens (including
	// classic-noproject, reconciled with pr-view-ci).
	issueNumber, err := ensureCanaryIssue(t.Context(), p.ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, p.token, repoSlug)
	if err != nil {
		t.Fatalf("step issue: find or create the canary issue: %v", err)
	}
	issueNum := strconv.Itoa(issueNumber)
	var issueList []ghListedItem
	oracle.compareJSON(t, "issue-list-json", wsDir, &issueList, "issue", "list", "-R", repoSlug, "--state", "open", "--limit", "100", "--json", "number,title,state,url")
	listedIssue, ok := findListedItem(issueList, issueNumber)
	if !ok || listedIssue.Title != canaryIssueTitle || listedIssue.State != "OPEN" || !strings.HasSuffix(listedIssue.URL, "/issues/"+issueNum) {
		t.Fatalf("step issue-list: --json lacks #%d %q: %+v", issueNumber, canaryIssueTitle, issueList)
	}
	issueListText := oracle.comparePipeAndTTY(t, "issue-list", wsDir, ghCompareExact, ghCompareTTYListTable, "issue", "list", "-R", repoSlug, "--state", "open", "--limit", "100")
	if row, ok := tsvRow(issueListText.out, 0, issueNum); !ok || len(row) < 3 || row[1] != listedIssue.State || row[2] != canaryIssueTitle {
		t.Fatalf("step issue-list: text output lacks row %s\t%s\t%s:\n%s", issueNum, listedIssue.State, canaryIssueTitle, formatSafeOutput(issueListText.out, gatewaySecrets))
	}
	issueView := oracle.compareSuccess(t, "issue-view-text", wsDir, false, "issue", "view", issueNum, "-R", repoSlug)
	for _, want := range []string{"title:\t" + canaryIssueTitle + "\n", "state:\t" + listedIssue.State + "\n", "number:\t" + issueNum + "\n", "--\n" + canaryIssueBody + "\n"} {
		if !strings.Contains(issueView.out, want) {
			t.Fatalf("step issue-view: bx gh issue view %d lacks %q:\n%s", issueNumber, want, formatSafeOutput(issueView.out, gatewaySecrets))
		}
	}
	var issueMeta ghListedItem
	oracle.compareJSON(t, "issue-view-json", wsDir, &issueMeta, "issue", "view", issueNum, "-R", repoSlug, "--json", "number,title,state,url,body")
	if issueMeta != (ghListedItem{Number: issueNumber, Title: canaryIssueTitle, State: listedIssue.State, URL: listedIssue.URL, Body: canaryIssueBody}) {
		t.Fatalf("step issue-view: --json = %+v, want #%d %q %s", issueMeta, issueNumber, canaryIssueTitle, listedIssue.URL)
	}
	oracle.compareJSON(t, "issue-view-projectItems", wsDir, nil, "issue", "view", issueNum, "-R", repoSlug, "--json", "number,title,projectItems")

	// Step 5-9: Clone, signed heartbeat commit, push, side-by-side repo view
	// --branch, and GitHub commit signature verification.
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
	nonce := randomHexToken(t, 8)
	ns := canaryRunNamespace{runID: p.runID, tokenKind: p.kind, nonce: nonce}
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
	oracle.compareSuccess(t, "repo-view-branch", wsDir, false, "repo", "view", repoSlug, "--branch", heartbeatBranch)

	if err := verifyGitHubCommitSignature(t.Context(), p.ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, p.token, repoSlug, pushedOID, 15*time.Second, 1*time.Second); err != nil {
		t.Fatalf("step verify-signature-github: %v", err)
	}

	// Step 10: Ensure long-lived probe branch and open probe pull request.
	probeTip := ""
	lsProbe := mustGW(t, "probe-branch", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+realGitHubProbeBranch)
	if strings.TrimSpace(lsProbe.out) == "" {
		mustGit(t, "probe-branch", cloneDir, "checkout", "-B", realGitHubProbeBranch, "refs/remotes/origin/"+defaultBranch)
		if err := os.MkdirAll(filepath.Join(cloneDir, filepath.Dir(realGitHubProbeWorkflowPath)), 0o700); err != nil {
			t.Fatalf("step probe-branch: %v", err)
		}
		for path, body := range map[string]string{realGitHubProbeFile: realGitHubProbeFileBody, realGitHubProbeWorkflowPath: realGitHubProbeWorkflow} {
			if err := os.WriteFile(filepath.Join(cloneDir, path), []byte(body), 0o600); err != nil {
				t.Fatalf("step probe-branch: write %s: %v", path, err)
			}
		}
		mustGit(t, "probe-branch", cloneDir, "add", realGitHubProbeFile, realGitHubProbeWorkflowPath)
		mustGW(t, "probe-branch", cloneDir, nil, "git", "commit", "-m", "gw-canary probe")
		mustGW(t, "probe-branch", cloneDir, nil, "git", "push", "origin", "HEAD:refs/heads/"+realGitHubProbeBranch)
	} else {
		mustGW(t, "probe-branch", cloneDir, nil, "git", "fetch", "origin", "refs/heads/"+realGitHubProbeBranch+":refs/remotes/origin/"+realGitHubProbeBranch)
		committed, err := strconv.ParseInt(strings.TrimSpace(mustGit(t, "probe-branch", cloneDir, "log", "-1", "--format=%ct", "refs/remotes/origin/"+realGitHubProbeBranch).out), 10, 64)
		if err != nil {
			t.Fatalf("step probe-branch: probe tip commit time: %v", err)
		}
		refresh := probeNeedsRefresh(time.Unix(committed, 0), time.Now())
		if !refresh {
			tip := strings.TrimSpace(mustGit(t, "probe-branch", cloneDir, "rev-parse", "refs/remotes/origin/"+realGitHubProbeBranch).out)
			run, found, err := findProbeRun(t.Context(), p.ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, p.token, repoSlug, realGitHubProbeBranch, tip)
			if err != nil {
				t.Fatalf("step probe-branch: probe run of %s: %v", tip, err)
			}
			refresh = probeRunNeedsRefresh(run, found, time.Unix(committed, 0), time.Now())
		}
		if refresh {
			mustGit(t, "probe-branch", cloneDir, "checkout", "-B", realGitHubProbeBranch, "refs/remotes/origin/"+realGitHubProbeBranch)
			mustGW(t, "probe-branch", cloneDir, nil, "git", "commit", "--allow-empty", "-m", "gw-canary probe refresh")
			mustGW(t, "probe-branch", cloneDir, nil, "git", "push", "origin", "HEAD:refs/heads/"+realGitHubProbeBranch)
		}
	}
	lsProbe = mustGW(t, "probe-branch", cloneDir, nil, "git", "ls-remote", "--heads", "origin", "refs/heads/"+realGitHubProbeBranch)
	if probeFields := strings.Fields(lsProbe.out); len(probeFields) == 2 && probeFields[1] == "refs/heads/"+realGitHubProbeBranch {
		probeTip = probeFields[0]
	} else {
		t.Fatalf("step probe-branch: ls-remote = %q", lsProbe.out)
	}

	listProbePRs := func(t *testing.T) []ghListedItem {
		t.Helper()
		var prs []ghListedItem
		oracle.compareJSON(t, "pr-list-json", wsDir, &prs, "pr", "list", "-R", repoSlug, "--head", realGitHubProbeBranch, "--state", "open", "--json", "number,title,state,url,headRefName,baseRefName")
		return prs
	}
	probePRs := listProbePRs(t)
	if len(probePRs) == 0 {
		created := mustGW(t, "pr-create", wsDir, nil, "gh", "pr", "create", "-R", repoSlug,
			"--head", realGitHubProbeBranch, "--base", defaultBranch, "--title", realGitHubProbePRTitle, "--body", realGitHubProbePRBody)
		createdNumber, err := parsePRURLNumber(created.out, repoSlug)
		if err != nil {
			t.Fatalf("step pr-create: %v\n%s", err, formatSafeOutput(created.out, gatewaySecrets))
		}
		for deadline := time.Now().Add(30 * time.Second); len(probePRs) == 0 && time.Now().Before(deadline); time.Sleep(2 * time.Second) {
			probePRs = listProbePRs(t)
		}
		if len(probePRs) != 1 || probePRs[0].Number != createdNumber {
			t.Fatalf("step pr-create: pr list --head %s = %+v, want #%d", realGitHubProbeBranch, probePRs, createdNumber)
		}
	}
	if len(probePRs) != 1 {
		t.Fatalf("step pr-list: %d open probe pull requests from %s, want 1: %+v", len(probePRs), realGitHubProbeBranch, probePRs)
	}
	probePR := probePRs[0]
	prNum := strconv.Itoa(probePR.Number)
	if probePR.Title != realGitHubProbePRTitle || probePR.State != "OPEN" || probePR.HeadRefName != realGitHubProbeBranch ||
		probePR.BaseRefName != defaultBranch || !strings.HasSuffix(probePR.URL, "/pull/"+prNum) {
		t.Fatalf("step pr-list: probe pull request %+v, want %q OPEN %s -> %s", probePR, realGitHubProbePRTitle, realGitHubProbeBranch, defaultBranch)
	}

	// Step 11: Side-by-side PR list/diff/metadata reads.
	prListText := oracle.comparePipeAndTTY(t, "pr-list", wsDir, ghCompareExact, ghCompareTTYListTable, "pr", "list", "-R", repoSlug, "--head", realGitHubProbeBranch)
	if row, ok := tsvRow(prListText.out, 0, prNum); !ok || len(row) < 4 || row[1] != realGitHubProbePRTitle || row[2] != realGitHubProbeBranch || row[3] != "OPEN" {
		t.Fatalf("step pr-list: text output lacks row %s\t%s\t%s\tOPEN:\n%s", prNum, realGitHubProbePRTitle, realGitHubProbeBranch, formatSafeOutput(prListText.out, gatewaySecrets))
	}
	var prMeta struct {
		ghListedItem
		HeadRefOid   string `json:"headRefOid"`
		IsDraft      bool   `json:"isDraft"`
		ChangedFiles int    `json:"changedFiles"`
	}
	for deadline := time.Now().Add(30 * time.Second); ; time.Sleep(2 * time.Second) {
		res := mustGW(t, "pr-view-wait-head", wsDir, nil, "gh", "pr", "view", prNum, "-R", repoSlug, "--json", "number,title,state,url,headRefName,baseRefName,headRefOid,isDraft,changedFiles")
		if err := json.Unmarshal([]byte(res.out), &prMeta); err != nil {
			t.Fatalf("step pr-view: decode: %v\n%s", err, formatSafeOutput(res.out, gatewaySecrets))
		}
		if prMeta.HeadRefOid == probeTip || time.Now().After(deadline) {
			break
		}
	}
	oracle.compareJSON(t, "pr-view-json", wsDir, &prMeta, "pr", "view", prNum, "-R", repoSlug, "--json", "number,title,state,url,headRefName,baseRefName,headRefOid,isDraft,changedFiles")
	if prMeta.ghListedItem != probePR || prMeta.HeadRefOid != probeTip || prMeta.IsDraft || prMeta.ChangedFiles != 2 {
		t.Fatalf("step pr-view: --json = %+v, want %+v at %s, not draft, 2 changed files", prMeta, probePR, probeTip)
	}

	prDiff := oracle.comparePipeAndTTY(t, "pr-diff", wsDir, ghCompareExact, ghCompareExact, "pr", "diff", prNum, "-R", repoSlug)
	for _, want := range []string{
		"diff --git a/" + realGitHubProbeFile + " b/" + realGitHubProbeFile + "\n",
		"diff --git a/" + realGitHubProbeWorkflowPath + " b/" + realGitHubProbeWorkflowPath + "\n",
		"\n+" + strings.TrimSuffix(realGitHubProbeFileBody, "\n") + "\n",
	} {
		if !strings.Contains(prDiff.out, want) {
			t.Fatalf("step pr-diff: bx gh pr diff %s lacks %q:\n%s", prNum, want, formatSafeOutput(prDiff.out, gatewaySecrets))
		}
	}
	prDiffNames := oracle.comparePipeAndTTY(t, "pr-diff-name-only", wsDir, ghCompareExact, ghCompareExact, "pr", "diff", prNum, "-R", repoSlug, "--name-only")
	if got, want := strings.Fields(prDiffNames.out), []string{realGitHubProbeWorkflowPath, realGitHubProbeFile}; !slices.Equal(got, want) {
		t.Fatalf("step pr-diff: --name-only = %q, want %q", got, want)
	}

	// Step 12: Side-by-side Actions run reads + token-profile PR view / checks
	// matrix (after the probe run completes so completed durations and checks
	// are completely stable).
	t.Run("actions-and-pr-checks", func(t *testing.T) {
		run, err := waitForProbeRun(t.Context(), p.ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, p.token, repoSlug, realGitHubProbeBranch, probeTip, 4*time.Minute, 5*time.Second)
		if errors.Is(err, errProbeRunMissing) {
			t.Fatalf("step run: GitHub started no %q run for %s at %s: enable Actions on %s (%v)",
				realGitHubProbeWorkflowName, realGitHubProbeBranch, probeTip, repoSlug, err)
		}
		if err != nil {
			t.Fatalf("step run: %v", err)
		}
		if run.Conclusion != "success" {
			t.Fatalf("step run: probe run %d concluded %q, want success (%s)", run.ID, run.Conclusion, run.HTMLURL)
		}
		runID := strconv.FormatInt(run.ID, 10)

		// Token-profile PR view, checks, and statusCheckRollup expectations.
		checkTokenPRViewAndChecks(t, p.kind, oracle, wsDir, repoSlug, prNum, realGitHubProbeBranch, probeTip, probePR)

		var runs []ghListedRun
		oracle.compareJSON(t, "run-list-json", wsDir, &runs, "run", "list", "-R", repoSlug, "--branch", realGitHubProbeBranch, "--commit", probeTip, "--limit", "20",
			"--json", "databaseId,headBranch,headSha,workflowName,event,status,conclusion,url")
		listed := slices.IndexFunc(runs, func(r ghListedRun) bool { return r.DatabaseID == run.ID })
		if listed < 0 {
			t.Fatalf("step run-list: --json lacks run %d: %+v", run.ID, runs)
		}
		runListText := oracle.comparePipeAndTTY(t, "run-list", wsDir, ghCompareExact, ghCompareTTYListTable, "run", "list", "-R", repoSlug, "--branch", realGitHubProbeBranch, "--commit", probeTip, "--limit", "20")
		if row, ok := tsvRow(runListText.out, 6, runID); !ok || row[0] != "completed" || row[1] != "success" ||
			row[3] != realGitHubProbeWorkflowName || row[4] != realGitHubProbeBranch || row[5] != "push" {
			t.Fatalf("step run-list: text output lacks completed successful push run %s:\n%s", runID, formatSafeOutput(runListText.out, gatewaySecrets))
		}

		var runMeta struct {
			DatabaseID   int64  `json:"databaseId"`
			HeadSha      string `json:"headSha"`
			WorkflowName string `json:"workflowName"`
			Conclusion   string `json:"conclusion"`
			Jobs         []struct {
				DatabaseID int64  `json:"databaseId"`
				Name       string `json:"name"`
				Conclusion string `json:"conclusion"`
				Steps      []struct {
					Name string `json:"name"`
				} `json:"steps"`
			} `json:"jobs"`
		}
		oracle.compareJSON(t, "run-view-json", wsDir, &runMeta, "run", "view", runID, "-R", repoSlug, "--json", "databaseId,headSha,workflowName,conclusion,jobs")
		if runMeta.DatabaseID != run.ID || runMeta.HeadSha != probeTip || runMeta.WorkflowName != realGitHubProbeWorkflowName ||
			runMeta.Conclusion != "success" || len(runMeta.Jobs) != 1 || runMeta.Jobs[0].Name != realGitHubProbeJobName || runMeta.Jobs[0].Conclusion != "success" {
			t.Fatalf("step run-view: --json = %+v, want run %d with one successful %q job", runMeta, run.ID, realGitHubProbeJobName)
		}
		jobID := strconv.FormatInt(runMeta.Jobs[0].DatabaseID, 10)

		readable := p.kind != tokenKindFineGrained
		runView := oracle.comparePipeAndTTY(t, "run-view", wsDir, ghCompareRunViewText, ghCompareRunViewText, "run", "view", runID, "-R", repoSlug)
		if hasNote := strings.Contains(runView.out, "\nANNOTATIONS\n"+ghAnnotationsForbiddenNote+"\n"); hasNote == readable {
			t.Fatalf("step run-view: token reads checks: %v, but run view notes refused annotations: %v:\n%s",
				readable, hasNote, formatSafeOutput(runView.out, gatewaySecrets))
		}
		oracle.comparePipeAndTTY(t, "run-view-verbose", wsDir, ghCompareRunViewText, ghCompareRunViewText, "run", "view", runID, "-R", repoSlug, "--verbose")
		oracle.comparePipeAndTTY(t, "run-view-job", wsDir, ghCompareRunViewText, ghCompareRunViewText, "run", "view", runID, "-R", repoSlug, "--job", jobID)

		var stepNames []string
		for _, step := range runMeta.Jobs[0].Steps {
			stepNames = append(stepNames, step.Name)
		}
		compareRunLogStable(t, oracle, func() (bool, error) {
			return probeRunHasStepLogs(t.Context(), p.ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, p.token, repoSlug, run.ID)
		}, stepNames, wsDir, runID, repoSlug)

		failedLog := oracle.compareSuccess(t, "run-view-log-failed", wsDir, false, "run", "view", runID, "-R", repoSlug, "--log-failed")
		if failedLog.out != "" {
			t.Fatalf("step run-log: --log-failed printed logs of a successful run (%d bytes)", len(failedLog.out))
		}
	})
	if err := verifyRecordedSteps(expectedPrimaryReadSteps(p.kind), recordedPrimaryReads); err != nil {
		t.Fatalf("step read-inventory (%s): %v", p.kind, err)
	}

	// Step 13: Rule 97 — unsupported gh forms (`gh api`) must be refused with
	// gw's exact unsupported-command guidance without invoking native gh.
	t.Run("unsupported-refusal", func(t *testing.T) {
		apiRes := runGW(t, wsDir, nil, "gh", "api", "repos/"+repoSlug)
		if err := checkGHUnsupportedRefusal(apiRes, "gh api", ghListCommandsHintText); err != nil {
			t.Fatalf("step gh-api (rule 97): %v", err)
		}
	})

	// Step 13b: Write suite on run-owned throwaway objects tracked in this
	// run's exact cleanup inventory (no age/prefix live sweep).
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
		author:          envCfg.repoOwner,
		defaultBranch:   defaultBranch,
		heartbeatBranch: heartbeatBranch,
		pushedOID:       pushedOID,
		readmeBody:      readmeBody,
		ns:              ns,
		root:            root,
		wsDir:           wsDir,
		cloneDir:        cloneDir,
		allowedSigners:  allowedSigners,
		probeTip:        probeTip,
		api:             p.ghAPIClient,
		token:           p.token,
		cleaner:         cleaner,
		secrets:         gatewaySecrets,
		gw: func(t *testing.T, step, dir string, args ...string) commandResult {
			t.Helper()
			return mustGW(t, step, dir, nil, args...)
		},
		gwRun: func(t *testing.T, dir string, args ...string) commandResult {
			t.Helper()
			return runGW(t, dir, nil, args...)
		},
		git: mustGit,
	}
	t.Run("pr-writes", writes.pullRequestWrites)
	t.Run("issue-writes", writes.issueWrites)
	t.Run("run-rerun", writes.rerunAndWatch)
	if p.runShapes {
		t.Run("git-shapes", writes.gitShapes)
	}

	// Step 13c: GitHub Projects plug-in suite (wired in on merge with
	// agent/aog-release-3/gh-projects).
	if realGitHubProjectsHook != nil {
		t.Run("projects", func(t *testing.T) {
			broadNativeEnv := buildNativeGHEnv(t, filepath.Join(root, "broad-cleanup"), envCfg.githubPAT)
			realGitHubProjectsHook(t, realGitHubTokenRunContext{
				tokenKind:     p.kind,
				token:         p.token,
				broadPAT:      envCfg.githubPAT,
				envCfg:        envCfg,
				runID:         p.runID,
				nonce:         nonce,
				wsDir:         wsDir,
				issueNumber:   issueNumber,
				probePRNumber: probePR.Number,
				manifest:      p.manifest,
				api:           p.ghAPIClient,
				oracle:        oracle,
				gw:            writes.gw,
				gwCleanup: func(ctx context.Context, dir string, args ...string) (commandResult, error) {
					return runCommandWithContext(ctx, dir, baseEnv, p.gwBin, args...)
				},
				broadCleanup: func(ctx context.Context, dir string, args ...string) (commandResult, error) {
					if len(args) > 0 && args[0] == "gh" {
						args = args[1:]
					}
					return runCommandWithContext(ctx, dir, broadNativeEnv, envCfg.ghOraclePath, args...)
				},
			})
		})
	}

	// Step 13d: Collaborator repository (owned by another account, e.g.
	// canary-owner/GW-Canary-Private). GitHub fine-grained personal access tokens
	// can only be scoped to repositories owned by the token's account or an
	// organization, never another personal user's repository where
	// gw-test-user is only a collaborator, so the fine-grained pass skips it.
	if !p.runCollab {
		t.Logf("skipping collaborator repository %s for %s token (GitHub fine-grained tokens cannot access another user's personal repository)", envCfg.collabRepoSlug, p.kind)
	} else {
		t.Run("collab-repo", func(t *testing.T) {
			runRealGitHubCollabRepo(t, p, ns, root, wsDir, allowedSigners, oracle, gatewaySecrets, mustGW, mustGit)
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
			t.Fatalf("step verify-release: expected exact Bxtion diagnostic %q\nstdout:\n%s\nstderr:\n%s",
				wantReadDenied, formatSafeOutput(refusedRead.out, gatewaySecrets), formatSafeOutput(refusedRead.err, gatewaySecrets))
		}
	}

	// Step 16: Shut down Bxtion, assert no secrets leaked into logs, and
	// verify the startup scope-check warning matches the classic token's scopes.
	proc.stop()
	logs := proc.logs.String()
	if logLeaksSecret(logs, gatewaySecrets) {
		t.Fatalf("step log-check (%s): Bxtion log leaked a secret", p.kind)
	}
	if p.kind == tokenKindClassicNoProject || p.kind == tokenKindClassicBroad {
		want := p.kind == tokenKindClassicNoProject
		if got := hasOrgScopeWarning(logs); got != want {
			t.Fatalf("step log-check (%s): read:org warning present = %t, want %t", p.kind, got, want)
		}
	}
}

// Match one structured record. Other fields can appear between msg and scope.
func hasOrgScopeWarning(logs string) bool {
	for line := range strings.Lines(logs) {
		var event struct {
			Level, Msg, Credential, Scope string
		}
		if json.Unmarshal([]byte(line), &event) == nil && event.Level == "WARN" &&
			event.Msg == "github_token_scope_missing" && event.Credential == "github_token" && event.Scope == "read:org" {
			return true
		}
	}
	return false
}

func TestOrgScopeWarning(t *testing.T) {
	const warning = `{"level":"WARN","msg":"github_token_scope_missing","credential":"github_token","config_generation":1,"scope":"read:org"}`
	if !hasOrgScopeWarning(warning) {
		t.Fatal("missed startup warning with configuration metadata")
	}
	project := strings.Replace(warning, "read:org", "read:project", 1)
	other := strings.Replace(warning, "github_token_scope_missing", "other", 1)
	if hasOrgScopeWarning(project + "\n" + other) {
		t.Fatal("combined fields from separate log records")
	}
}

func runRealGitHubCollabRepo(
	t *testing.T,
	p realGitHubTokenPass,
	ns canaryRunNamespace,
	root, wsDir, allowedSigners string,
	oracle ghReadOracle,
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

	var recordedCollabReads []string
	collabOracle := oracle
	collabOracle.recorded = &recordedCollabReads

	// Side-by-side read subset on the collaborator repository against native
	// gh 2.107.0 (repo metadata, issue list, PR list, workflow run list).
	var collabMeta struct {
		NameWithOwner string `json:"nameWithOwner"`
		IsPrivate     bool   `json:"isPrivate"`
	}
	collabOracle.compareJSON(t, "collab-repo-view-json", wsDir, &collabMeta, "repo", "view", collabSlug, "--json", "nameWithOwner,isPrivate,visibility,url,defaultBranchRef")
	if !strings.EqualFold(collabMeta.NameWithOwner, collabSlug) || !collabMeta.IsPrivate {
		t.Fatalf("step collab-repo-view: unexpected metadata %+v", collabMeta)
	}
	collabOracle.compareJSON(t, "collab-repo-view-lower", wsDir, nil, "repo", "view", strings.ToLower(collabSlug), "--json", "nameWithOwner")
	collabOracle.compareSuccess(t, "collab-repo-view-text", wsDir, false, "repo", "view", collabSlug)
	collabOracle.compareJSON(t, "collab-issue-list-json", wsDir, nil, "issue", "list", "-R", collabSlug, "--state", "open", "--limit", "20", "--json", "number,title,state,url")
	collabOracle.comparePipeAndTTY(t, "collab-issue-list", wsDir, ghCompareExact, ghCompareTTYListTable, "issue", "list", "-R", collabSlug, "--state", "open", "--limit", "20")
	var collabPRs []ghListedItem
	collabOracle.compareJSON(t, "collab-pr-list-json", wsDir, &collabPRs, "pr", "list", "-R", collabSlug, "--state", "open", "--limit", "20", "--json", "number,title,state,url,headRefName,baseRefName")
	collabOracle.comparePipeAndTTY(t, "collab-pr-list", wsDir, ghCompareExact, ghCompareTTYListTable, "pr", "list", "-R", collabSlug, "--state", "open", "--limit", "20")
	if len(collabPRs) > 0 {
		// Compare pr checks allowing legitimate matching nonzero exits (exit 0
		// pass, exit 8 pending, exit 1 failed/no checks) between both clients.
		prNum := strconv.Itoa(collabPRs[0].Number)
		res := collabOracle.compare(t, "collab-pr-checks", wsDir, false, "pr", "checks", prNum, "-R", collabSlug)
		if res.code != 0 && res.code != 1 && res.code != 8 {
			t.Fatalf("step collab-pr-checks: unexpected exit %d for %s#%s", res.code, collabSlug, prNum)
		}
	}
	collabOracle.compareJSON(t, "collab-run-list-json", wsDir, nil, "run", "list", "-R", collabSlug, "--limit", "20", "--json", "databaseId,headBranch,headSha,workflowName,event,status,conclusion,url")
	collabOracle.comparePipeAndTTY(t, "collab-run-list", wsDir, ghCompareExact, ghCompareTTYListTable, "run", "list", "-R", collabSlug, "--limit", "20")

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
	collabOracle.compareSuccess(t, "collab-repo-view-branch", wsDir, false, "repo", "view", collabSlug, "--branch", branch)
	if err := verifyGitHubCommitSignature(t.Context(), p.ghAPIClient, githubpolicy.DefaultGitHubAPIBaseURL, p.token, collabSlug, pushedOID, 15*time.Second, 1*time.Second); err != nil {
		t.Fatalf("step collab-verify-signature: %v", err)
	}

	mustGW(t, "collab-delete", collabDir, nil, "git", "push", "--force-with-lease=refs/heads/"+branch+":"+pushedOID, "origin", ":refs/heads/"+branch)
	eventually(t, "collab-delete", "collaborator throwaway branch still exists after conditional delete", func() bool {
		exists, err := cleaner.refExists(t.Context(), "heads/"+branch)
		return err == nil && !exists
	})
	cleaner.retireRef(t, "heads/"+branch)

	if err := verifyRecordedSteps(expectedCollabReadSteps(), recordedCollabReads); err != nil {
		t.Fatalf("step collab-read-inventory (%s): %v", p.kind, err)
	}
}

// TestRealGitHubSetupDryRun dry-runs the real-GitHub Bxtion configuration,
// literal canary standing-access rules, enrollment, native-gh stub tripwire,
// and pipe/TTY bx gh reads locally against the typed fake GitHub without
// contacting real GitHub (rule 67).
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
	cfgPath := filepath.Join(root, "bxtion.sops.yaml")
	enrolled.WritePrivateFile(t, ageKeyPath, []byte(ageIdent.String()+"\n"))
	recipient := ageIdent.Recipient().String()
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plainYAML), []string{recipient}, nil))

	proc := startRealGitHubGateway(t, gatewayBin, f, homeDir, root, combinedCA, cfgPath, []string{recipient}, ageKeyPath)
	t.Cleanup(func() {
		if t.Failed() {
			proc.stop()
			t.Logf("dry-run Bxtion log:\n%s", proc.logs.String())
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

	stubDir := filepath.Join(root, "native-stub")
	writeNativeGHStub(t, stubDir)
	env := []string{
		"PATH=" + stubDir + string(os.PathListSeparator) + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"TMPDIR=" + root,
		"LC_ALL=C",
		"TZ=UTC",
		"TERM=dumb",
		"COLUMNS=" + strconv.Itoa(realGitHubPTYCols),
		"BX_DIR=" + gwStateDir,
		"BX_ORIGIN=" + f.agentOrigin,
		"BX_SERVER_CERT=" + pki.leafCertFn,
		"BX_CA_FILE=" + pki.caFile,
	}
	mustGW := func(step string, extra []string, args ...string) commandResult {
		t.Helper()
		res := runCommand(t, wsDir, append(slices.Clone(env), extra...), gwBin, args...)
		if res.code == nativeGHStubExit {
			t.Fatalf("dry-run %s: gw %v hit native gh stub", step, args)
		}
		if res.code != 0 {
			t.Fatalf("dry-run %s: gw %v exit %d\nstdout:\n%s\nstderr:\n%s", step, args, res.code, res.out, res.err)
		}
		return res
	}

	mustGW("enroll", []string{"BX_CLIENT_TOKEN=" + enrolled.Token}, "init")
	// Verify standing access without explicit bx add.
	mustGW("repo-view", nil, "gh", "repo", "view", githubRepo, "--json", "nameWithOwner,isPrivate")
	mustGW("issue-view", nil, "gh", "issue", "view", "7", "-R", githubRepo)
	mustGW("pr-list-pipe", nil, "gh", "pr", "list", "-R", githubRepo, "--head", githubHead)
	mustGW("pr-view", nil, "gh", "pr", "view", "42", "-R", githubRepo, "--json", "number,title")
	mustGW("pr-diff", nil, "gh", "pr", "diff", "42", "-R", githubRepo)
	mustGW("run-view", nil, "gh", "run", "view", "100", "-R", githubRepo, "--json", "databaseId,workflowName")

	// Verify PTY read path against the local fake GitHub with our PTY runner.
	ttyEnv := append(slices.Clone(env), "TERM=xterm-256color")
	ptyRes := runCommandRealGitHubPTY(t, wsDir, ttyEnv, gwBin, "gh", "pr", "list", "-R", githubRepo, "--head", githubHead)
	if ptyRes.code != 0 || !strings.Contains(ptyRes.out, "#42") {
		t.Fatalf("dry-run pr-list PTY: code=%d out=%q err=%q", ptyRes.code, ptyRes.out, ptyRes.err)
	}

	// Require the actual rule-97 refusal for `bx gh api` (never exit 97).
	apiRes := runCommand(t, wsDir, env, gwBin, "gh", "api", "repos/"+githubRepo)
	if err := checkGHUnsupportedRefusal(apiRes, "gh api", ghListCommandsHintText); err != nil {
		t.Fatalf("dry-run gh api refusal: %v", err)
	}

	proc.stop()
	if logLeaksSecret(proc.logs.String(), []string{githubToken, upKey.privPEM, signKey.privPEM, enrolled.Token}) {
		t.Fatal("dry-run Bxtion log leaked a secret")
	}
}
