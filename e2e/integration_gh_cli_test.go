//go:build e2e

package e2e_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// TestIntegrationGWGHCLI runs the gw binary's gh commands against a gateway
// process and the typed fake GitHub: the agent-facing CLI path end to end
// (gw gh -> gateway HTTP API -> GitHub REST/GraphQL), reads and writes. A
// stub gh first on PATH makes any fallback to native gh fail the test.
// staleHeadMergeErr is what gw gh pr merge --match-head-commit prints when
// the pull request head is not the given commit.
const staleHeadMergeErr = "gw gh: gateway error (409 head_changed): pull request head changed; review the current tip before merging\n"

func TestIntegrationGWGHCLI(t *testing.T) {
	root := t.TempDir()
	work := filepath.Join(root, "work")
	if err := os.Mkdir(work, 0o700); err != nil {
		t.Fatal(err)
	}
	pki := newE2EPKI(t, t.TempDir())
	f := newLifecycle(t, pki)
	issuer := integrationIssuer(t, pki)
	gwBin := buildRunGW(t, root)
	gatewayBin := buildGatewayBinary(t)
	gh, origin := startTypedGitHub(t, pki)

	plain := f.yaml(issuer, "gateway-enrollment", "groups", "idp:ops", "", enrolled.Namespace(t, time.Now()), enrolled.Token, "")
	plain = strings.Replace(plain, "  token: ghp_enrollment_fixture\n  ssh_key: enrollment-fixture", fmt.Sprintf("  token: %q\n  api_base_url: %q\n  ssh_key: enrollment-fixture", githubToken, origin), 1)
	plain = strings.Replace(plain, "credential_groups:\n", "credential_groups:\n  fixture-github: [\"github:* acme/widgets\", \"github:contents:write acme/widgets@main\"]\n", 1)
	// Standing access: the CLI path, not approvals, is under test here.
	plain = strings.Replace(plain, "access:\n", "access:\n  fixture-github: none\n", 1)
	if _, err := config.ParseStrict([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	identity := agekey.NewX25519(t)
	keyPath := filepath.Join(root, "identity.age")
	enrolled.WritePrivateFile(t, keyPath, []byte(identity.String()+"\n"))
	recipient := identity.Recipient().String()
	cfgPath := filepath.Join(root, "gateway.yaml")
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plain), []string{recipient}, nil))
	startGatewayProcess(t, gatewayBin, f, cfgPath, []string{recipient}, keyPath)
	f.wait(t)

	stubDir := filepath.Join(root, "native-stub")
	writeNativeGHStub(t, stubDir)
	env := runTestEnv(root, f)
	for i, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			env[i] = "PATH=" + stubDir + string(os.PathListSeparator) + strings.TrimPrefix(kv, "PATH=")
		}
	}
	runGW := func(t *testing.T, extra []string, args ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), gwBin, args...)
	}
	mustGH := func(t *testing.T, args ...string) commandResult {
		t.Helper()
		res := runGW(t, nil, append([]string{"gh"}, args...)...)
		if res.code == nativeGHStubExit {
			t.Fatalf("gw gh %v ran native gh instead of the gateway\nstderr:\n%s", args, res.err)
		}
		if res.code != 0 {
			t.Fatalf("gw gh %v failed (exit %d)\nstdout:\n%s\nstderr:\n%s", args, res.code, res.out, res.err)
		}
		return res
	}
	if got := runGW(t, []string{"GW_CLIENT_TOKEN=" + enrolled.Token}, "init", "--name", "workspace"); got.code != 0 {
		t.Fatalf("gw init: %+v", got)
	}

	t.Run("reads", func(t *testing.T) {
		var pr struct {
			Number      int    `json:"number"`
			Title       string `json:"title"`
			HeadRefName string `json:"headRefName"`
			HeadRefOid  string `json:"headRefOid"`
		}
		res := mustGH(t, "pr", "view", "42", "-R", githubRepo, "--json", "number,title,headRefName,headRefOid")
		if err := json.Unmarshal([]byte(res.out), &pr); err != nil || pr.Number != 42 || pr.HeadRefOid != githubSHA || pr.HeadRefName != githubHead {
			t.Fatalf("pr view --json: %+v (%v)\n%s", pr, err, res.out)
		}
		if res := mustGH(t, "pr", "view", "42", "-R", githubRepo); !strings.Contains(res.out, "number:\t42\n") {
			t.Fatalf("pr view text:\n%s", res.out)
		}
		if res := mustGH(t, "pr", "list", "-R", githubRepo, "--head", githubHead, "--json", "number"); !strings.Contains(res.out, `"number":42`) {
			t.Fatalf("pr list --json:\n%s", res.out)
		}
		if res := mustGH(t, "pr", "diff", "42", "-R", githubRepo); res.out != "diff --git a/main.go b/main.go\n+widget\n" {
			t.Fatalf("pr diff:\n%q", res.out)
		}
		if res := mustGH(t, "issue", "view", "7", "-R", githubRepo); !strings.Contains(res.out, "number:\t7\n") {
			t.Fatalf("issue view:\n%s", res.out)
		}
		if res := mustGH(t, "repo", "view", githubRepo, "--json", "nameWithOwner,isPrivate"); strings.TrimSpace(res.out) != `{"isPrivate":true,"nameWithOwner":"`+githubRepo+`"}` {
			t.Fatalf("repo view --json:\n%s", res.out)
		}
		if res := mustGH(t, "run", "view", "100", "-R", githubRepo, "--json", "databaseId,workflowName"); !strings.Contains(res.out, `"workflowName":"Workflow name"`) {
			t.Fatalf("run view --json:\n%s", res.out)
		}
	})

	// A fine-grained token (the kind the real-GitHub canary uses) cannot
	// read checks: gw gh refuses the reads that need them with
	// checks_forbidden and, like gh, notes refused annotations.
	t.Run("fine-grained token", func(t *testing.T) {
		gh.noChecksRead.Store(true)
		defer gh.noChecksRead.Store(false)
		for _, args := range [][]string{
			{"gh", "pr", "checks", "42", "-R", githubRepo},
			{"gh", "pr", "view", "42", "-R", githubRepo, "--json", "statusCheckRollup"},
		} {
			if res := runGW(t, nil, args...); res.code != 1 || res.out != "" || !strings.Contains(res.err, "(502 checks_forbidden)") {
				t.Fatalf("gw %v: %+v, want exit 1 and checks_forbidden", args, res)
			}
		}
		res := mustGH(t, "run", "view", "100", "-R", githubRepo)
		if !strings.Contains(res.out, "\nANNOTATIONS\nrequesting annotations returned 403 Forbidden as the token does not have sufficient permissions.") {
			t.Fatalf("run view with a fine-grained token lacks the annotations note:\n%s", res.out)
		}
	})

	t.Run("writes", func(t *testing.T) {
		before := gh.writes.Load()
		if res := mustGH(t, "pr", "create", "-R", githubRepo, "--head", githubHead, "--base", "main", "--title", "PR title", "--body", "", "--draft"); !strings.Contains(res.out, "/pull/") {
			t.Fatalf("pr create:\n%s", res.out)
		}
		mustGH(t, "pr", "edit", "42", "-R", githubRepo, "--body", "")
		if res := mustGH(t, "pr", "comment", "42", "-R", githubRepo, "--body", "hello"); !strings.Contains(res.out, "#issuecomment-") {
			t.Fatalf("pr comment:\n%s", res.out)
		}
		mustGH(t, "pr", "review", "42", "-R", githubRepo, "--approve")
		mustGH(t, "pr", "review", "42", "-R", githubRepo, "--request-changes", "-b", "please fix")
		// Pull request 43 is the token account's own: GitHub refuses
		// approving it and requesting changes (a typed refusal) and
		// accepts a comment review.
		for _, args := range [][]string{{"--approve"}, {"--request-changes", "-b", "please fix"}} {
			if res := runGW(t, nil, append([]string{"gh", "pr", "review", "43", "-R", githubRepo}, args...)...); res.code != 1 || !strings.Contains(res.err, "422 upstream_rejected") {
				t.Fatalf("own pull request review %v: %+v", args, res)
			}
		}
		mustGH(t, "pr", "review", "43", "-R", githubRepo, "--comment", "-b", "noted")
		// gh and gw gh send a whitespace review body; GitHub refuses it.
		if res := runGW(t, nil, "gh", "pr", "review", "42", "-R", githubRepo, "--comment", "-b", "  "); res.code != 1 || res.out != "" || !strings.Contains(res.err, "(422 upstream_rejected)") {
			t.Fatalf("whitespace comment review: %+v, want exit 1 and GitHub's 422", res)
		}
		mustGH(t, "pr", "close", "42", "-R", githubRepo)
		mustGH(t, "pr", "reopen", "42", "-R", githubRepo)
		// A stale --match-head-commit is refused by the gateway's own head
		// check (typed head_changed) before any merge write.
		written := gh.writes.Load()
		if res := runGW(t, nil, "gh", "pr", "merge", "42", "-R", githubRepo, "--squash", "--match-head-commit", strings.Repeat("f", 40)); res.code != 1 || res.out != "" || res.err != staleHeadMergeErr || gh.writes.Load() != written {
			t.Fatalf("merge with a stale head SHA: %+v (%d writes), want exit 1, %q and no write", res, gh.writes.Load()-written, staleHeadMergeErr)
		}
		mustGH(t, "pr", "merge", "42", "-R", githubRepo, "--squash", "--match-head-commit", githubSHA)
		if res := mustGH(t, "issue", "create", "-R", githubRepo, "--title", "Issue title", "--body", "", "--label", "bug", "--label", "DOCS"); !strings.Contains(res.out, "/issues/") {
			t.Fatalf("issue create:\n%s", res.out)
		}
		mustGH(t, "issue", "comment", "7", "-R", githubRepo, "--body", "hello")
		// As gh, gw gh sends an empty or blank comment body to GitHub,
		// which refuses it.
		for _, args := range [][]string{{"issue", "comment", "7", "--body", ""}, {"pr", "comment", "42", "--body", " \n "}} {
			written := gh.writes.Load()
			if res := runGW(t, nil, append(append([]string{"gh"}, args...), "-R", githubRepo)...); res.code != 1 || res.out != "" || !strings.Contains(res.err, "(422 upstream_rejected)") || gh.writes.Load() != written+1 {
				t.Fatalf("blank comment %v: %+v, want exit 1 and GitHub's 422 after one write", args, res)
			}
		}
		mustGH(t, "issue", "close", "7", "-R", githubRepo, "--reason", "not planned")
		mustGH(t, "issue", "reopen", "7", "-R", githubRepo)
		mustGH(t, "run", "rerun", "100", "-R", githubRepo)
		// GitHub refuses re-running a run created more than 30 days ago
		// (403): gw reports the typed refusal, not a retryable error.
		gh.rerunExpired.Store(true)
		refusedFrom := gh.writes.Load()
		if res := runGW(t, nil, "gh", "run", "rerun", "100", "-R", githubRepo); res.code != 1 || res.out != "" ||
			!strings.Contains(res.err, "(403 upstream_forbidden)") || strings.Contains(res.err, "; retry\n") || gh.writes.Load() != refusedFrom {
			t.Fatalf("rerun of an expired run: %+v, want exit 1 and 403 upstream_forbidden without a write", res)
		}
		gh.rerunExpired.Store(false)
		if gh.writes.Load() == before {
			t.Fatal("gw gh writes reached no GitHub mutation")
		}
	})
}
