//go:build e2e

package e2e_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// TestGHCompareModesAndCounterexamples verifies that output comparison is raw
// byte-for-byte on JSON, stderr, diffs, logs, views, checks, and completed
// durations, and only allows forward adjacent ghFuzzyAgo bucket transitions in
// the exact time positions of ghCompareRunViewText (line index 2, after the
// leading newline and title header) and ghCompareTTYListTable (trailing dim
// age cell) (review findings 8, F, and r3 #5).
func TestGHCompareModesAndCounterexamples(t *testing.T) {
	ok := func(out string) commandResult { return commandResult{code: 0, out: out} }

	// Counterexample 1: JSON fields containing relative-time prose must never be normalized.
	if ghResultsMatch(ok(`{"title":"about 2 days ago"}`+"\n"), ok(`{"title":"about 7 years ago"}`+"\n"), ghCompareExact) {
		t.Fatal("counterexample 1 collapsed differing JSON titles")
	}

	// Counterexample 2: completed job durations in run view must stay exact.
	rvA := "\n✓ main probe · 123\nTriggered via push about 2 minutes ago\n\nJOBS\n✓ probe in 2s (ID 456)\n"
	rvB := "\n✓ main probe · 123\nTriggered via push about 2 minutes ago\n\nJOBS\n✓ probe in 10h0m0s (ID 456)\n"
	if ghResultsMatch(ok(rvA), ok(rvB), ghCompareRunViewText) {
		t.Fatal("counterexample 2 collapsed differing completed job durations")
	}

	// Counterexample 3: passing check elapsed time 0 vs 30s must stay exact.
	chkA := "probe\tpass\t0\thttps://github.com/o/r/actions/runs/1/job/2\t\n"
	chkB := "probe\tpass\t30s\thttps://github.com/o/r/actions/runs/1/job/2\t\n"
	if ghResultsMatch(ok(chkA), ok(chkB), ghCompareExact) {
		t.Fatal("counterexample 3 collapsed differing check durations")
	}

	// Forward progression ONLY: want = native gh (ran second), got = bx gh (ran first).
	// Matches renderRunViewSummary (cmd/bx/gh_render_extra.go): leading newline (index 0),
	// title header (index 1), trigger line (index 2), blank separator (index 3).
	rvMin0 := "\n✓ main probe · 123\nTriggered via push less than a minute ago\n\nJOBS\n✓ probe in 2s (ID 456)\n"
	rvMin1 := "\n✓ main probe · 123\nTriggered via push about 1 minute ago\n\nJOBS\n✓ probe in 2s (ID 456)\n"
	if !ghResultsMatch(ok(rvMin1), ok(rvMin0), ghCompareRunViewText) {
		t.Fatal("run view rejected valid forward adjacent transition (gw=less than a minute, native=about 1 minute)")
	}
	// Backward progression MUST fail!
	if ghResultsMatch(ok(rvMin0), ok(rvMin1), ghCompareRunViewText) {
		t.Fatal("run view accepted backward relative-time progression (gw=about 1 minute, native=less than a minute)")
	}

	// Line position check: Triggered via ... on line index 1 (missing leading newline)
	// or line index 4 (body/job text) MUST fail!
	rvIdx1A := "✓ main probe · 123\nTriggered via push less than a minute ago\n\nJOBS\n✓ probe in 2s (ID 456)\n"
	rvIdx1B := "✓ main probe · 123\nTriggered via push about 1 minute ago\n\nJOBS\n✓ probe in 2s (ID 456)\n"
	if ghResultsMatch(ok(rvIdx1B), ok(rvIdx1A), ghCompareRunViewText) {
		t.Fatal("run view allowed relative-time transition on unanchored line index 1")
	}
	rvBodyA := "\n✓ main probe · 123\nTriggered via push about 2 minutes ago\n\nTriggered via push less than a minute ago\n"
	rvBodyB := "\n✓ main probe · 123\nTriggered via push about 2 minutes ago\n\nTriggered via push about 1 minute ago\n"
	if ghResultsMatch(ok(rvBodyB), ok(rvBodyA), ghCompareRunViewText) {
		t.Fatal("run view allowed relative-time transition outside line index 2")
	}

	// Relative time in stderr must never be normalized.
	errA := commandResult{code: 1, err: "Triggered via push less than a minute ago\n"}
	errB := commandResult{code: 1, err: "Triggered via push about 1 minute ago\n"}
	if ghResultsMatch(errB, errA, ghCompareRunViewText) {
		t.Fatal("stderr relative time was unexpectedly normalized")
	}

	// TTY list table: forward adjacent trailing age cell passes; backward, earlier
	// columns, completed durations, and non-adjacent ages fail.
	ttyRow := func(title, dur, age string) string {
		return fmt.Sprintf("✓  %s  probe  main  push  \x1b[36m24355476929\x1b[0m  %s  \x1b[38;5;242m%s\x1b[0m\n", title, dur, age)
	}
	if !ghResultsMatch(
		ok(ttyRow("commit msg", "2s", "about 1 hour ago")),
		ok(ttyRow("commit msg", "2s", "about 59 minutes ago")),
		ghCompareTTYListTable,
	) {
		t.Fatal("TTY list table rejected valid forward adjacent trailing age boundary")
	}
	if ghResultsMatch(
		ok(ttyRow("commit msg", "2s", "about 59 minutes ago")),
		ok(ttyRow("commit msg", "2s", "about 1 hour ago")),
		ghCompareTTYListTable,
	) {
		t.Fatal("TTY list table accepted backward trailing age progression")
	}
	if ghResultsMatch(
		ok(ttyRow("commit msg", "2s", "about 7 years ago")),
		ok(ttyRow("commit msg", "2s", "about 2 days ago")),
		ghCompareTTYListTable,
	) {
		t.Fatal("TTY list table allowed non-adjacent trailing ages")
	}
	if ghResultsMatch(
		ok(ttyRow("commit msg", "10s", "about 1 minute ago")),
		ok(ttyRow("commit msg", "2s", "about 1 minute ago")),
		ghCompareTTYListTable,
	) {
		t.Fatal("TTY list table collapsed differing completed durations")
	}
	if ghResultsMatch(
		ok(ttyRow("about 2 minutes ago", "2s", "about 1 minute ago")),
		ok(ttyRow("about 1 minute ago", "2s", "about 1 minute ago")),
		ghCompareTTYListTable,
	) {
		t.Fatal("TTY list table normalized relative time inside the title column")
	}

	// Exact ghFuzzyAgo bucket transitions (switches at 60s, 60m, 24h, 30d, 365d).
	for _, tc := range []struct {
		earlier, later string
		want           bool
	}{
		{"less than a minute ago", "less than a minute ago", true},
		{"less than a minute ago", "about 1 minute ago", true},
		{"about 1 minute ago", "less than a minute ago", false}, // backward
		{"about 2 minutes ago", "about 1 minute ago", false},    // backward
		{"about 1 minute ago", "about 2 minutes ago", true},
		{"about 58 minutes ago", "about 59 minutes ago", true},
		{"about 59 minutes ago", "about 60 minutes ago", false}, // renderer never emits 60 minutes
		{"about 59 minutes ago", "about 1 hour ago", true},
		{"about 23 hours ago", "about 1 day ago", true},
		{"about 28 days ago", "about 29 days ago", true},
		{"about 28 days ago", "about 1 month ago", false}, // finding F: 28d -> 1m is NOT adjacent
		{"about 29 days ago", "about 1 month ago", true},  // 29d -> 30d (1 month)
		{"about 30 days ago", "about 1 month ago", false}, // renderer never emits 30 days
		{"about 31 days ago", "about 1 month ago", false}, // renderer never emits 31 days
		{"about 11 months ago", "about 12 months ago", true},
		{"about 11 months ago", "about 1 year ago", false}, // finding F: 11m -> 1y is NOT adjacent
		{"about 12 months ago", "about 1 year ago", true},  // 364/30 == 12 months -> 1 year
		{"about 1 year ago", "about 2 years ago", true},
		{"about 1 minute ago", "about 3 minutes ago", false},
		{"about 2 days ago", "about 7 years ago", false},
		{"about 1 minutes ago", "about 2 minutes ago", false}, // ungrammatical
	} {
		if got := isForwardAdjacentRelativeTime(tc.earlier, tc.later); got != tc.want {
			t.Errorf("isForwardAdjacentRelativeTime(%q, %q) = %v, want %v", tc.earlier, tc.later, got, tc.want)
		}
	}
}

// TestSafeReportingAndFilteredParentEnv verifies minimal Bxtion environment
// isolation, complete secret markers, secret withholding, URL query redaction,
// and line/total bounds in failure diagnostics.
func TestSafeReportingAndFilteredParentEnv(t *testing.T) {
	t.Setenv("GW_E2E_GITHUB_TOKEN", "secret_ambient_fg")
	t.Setenv("GW_E2E_GITHUB_PAT", "secret_ambient_broad")
	t.Setenv("GH_TOKEN", "secret_ambient_gh")
	gwEnv := realGitHubGatewayEnv("/tmp/home", "/tmp/tmp", "/tmp/ca.pem")
	for _, kv := range gwEnv {
		for _, forbidden := range []string{"secret_ambient", "GW_E2E_GITHUB_", "GH_TOKEN="} {
			if strings.Contains(kv, forbidden) {
				t.Fatalf("realGitHubGatewayEnv inherited forbidden entry %q", kv)
			}
		}
	}

	parent := []string{
		"PATH=/usr/bin",
		"HOME=/tmp/home",
		"GW_E2E_GITHUB_TOKEN=secret_fg",
		"GW_E2E_GITHUB_PAT=secret_broad",
		"GW_E2E_GITHUB_PAT_NOPROJECT=secret_noproj",
		"GW_E2E_GITHUB_SSH_KEY=secret_ssh",
		"GW_E2E_SIGNING_KEY=secret_sign",
		"GW_E2E_CLEANUP_MANIFEST=/tmp/manifest.json",
		"GH_TOKEN=secret_gh",
		"GITHUB_TOKEN=secret_github",
		"SOPS_AGE_KEY=secret_age",
		"SOPS_AGE_KEY_FILE=/tmp/age",
		"E2E_LOG_DIR=/tmp/logs",
		"LC_ALL=C",
	}
	gotEnv := filteredParentEnv(parent)
	wantEnv := []string{"PATH=/usr/bin", "HOME=/tmp/home", "LC_ALL=C"}
	if !slices.Equal(gotEnv, wantEnv) {
		t.Fatalf("filteredParentEnv = %v, want %v", gotEnv, wantEnv)
	}

	markers := allCanarySecretMarkers(realGitHubEnvConfig{
		githubToken:        "tok_fg",
		githubPAT:          "tok_broad",
		githubPATNoProject: "tok_np",
		githubSSHKeyPEM:    "ssh_pem",
		signingKeyPEM:      "sign_pem",
	}, "enrolled_tok")
	for _, want := range []string{"tok_fg", "tok_broad", "tok_np", "ssh_pem", "sign_pem", "enrolled_tok", "BEGIN OPENSSH PRIVATE KEY", "AGE-SECRET-KEY-"} {
		if !slices.Contains(markers, want) {
			t.Errorf("allCanarySecretMarkers missing %q", want)
		}
	}

	const sentinel = "ghp_SyntheticFailureSentinel987654321"
	secrets := []string{sentinel}
	wantRes := commandResult{
		code: 1,
		out:  "clean line\nhttps://pipelines.actions.githubusercontent.com/dl/log.zip?sv=2025&sig=SuperSignedSig123\n",
		err:  "fatal: bearer " + sentinel + " failed\n",
	}
	gotRes := commandResult{
		code: 1,
		out:  "clean line\nhttps://pipelines.actions.githubusercontent.com/dl/log.zip?sv=2025&sig=OtherSignedSig456\n",
		err:  "different error\n",
	}
	diff := formatSafeCommandDiff(wantRes, gotRes, secrets)
	if strings.Contains(diff, sentinel) {
		t.Fatalf("formatSafeCommandDiff leaked secret sentinel:\n%s", diff)
	}
	if strings.Contains(diff, "SuperSignedSig123") || strings.Contains(diff, "OtherSignedSig456") {
		t.Fatalf("formatSafeCommandDiff leaked URL query string:\n%s", diff)
	}
	if !strings.Contains(diff, "?<redacted-query>") || !strings.Contains(diff, "withheld") {
		t.Fatalf("formatSafeCommandDiff did not redact URL query and withhold secret:\n%s", diff)
	}

	huge := strings.Repeat("x", 2000) + "\n"
	safeHuge := formatSafeOutput(huge, secrets)
	if len(safeHuge) > 400 || !strings.Contains(safeHuge, "truncated") {
		t.Fatalf("formatSafeOutput did not bound huge line: len=%d %q", len(safeHuge), safeHuge)
	}
	if safeSec := formatSafeOutput("oops "+sentinel, secrets); strings.Contains(safeSec, sentinel) || !strings.Contains(safeSec, "withheld") {
		t.Fatalf("formatSafeOutput did not withhold secret: %q", safeSec)
	}
}

// TestGHReadOracleHarness exercises ghReadOracle in pipe and PTY modes
// (including OSC 11 probing) and verifies exact read inventory tracking.
func TestGHReadOracleHarness(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	if err := os.Mkdir(ws, 0o700); err != nil {
		t.Fatal(err)
	}

	writeFakeBin := func(name, script string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	body := `
[ "$GH_PROMPT_DISABLED" = 1 ] || exit 2
if [ "$1" = "gh" ]; then shift; fi
if [ -t 1 ]; then
  stty raw -echo 2>/dev/null || true
  printf '\033]11;?\033\\'
  reply=$(dd bs=1 count=25 2>/dev/null || true)
  printf '✓  probe  main  push  \033[36m42\033[0m  2s  \033[38;5;242m%s\033[0m\n' "$AGE"
else
  printf '{"ok":true,"arg":"%s"}\n' "$1"
fi
`
	gwBin := writeFakeBin("fake-gw", body)
	ghBin := writeFakeBin("fake-gh", body)

	var recorded []string
	oracle := ghReadOracle{
		gwBin:       gwBin,
		gwEnv:       []string{"PATH=" + os.Getenv("PATH"), "AGE=less than a minute ago"},
		ghOracleBin: ghBin,
		ghEnv:       []string{"PATH=" + os.Getenv("PATH"), "AGE=about 1 minute ago"},
		secrets:     []string{"ghp_never_print"},
		recorded:    &recorded,
	}

	var decoded struct {
		OK  bool   `json:"ok"`
		Arg string `json:"arg"`
	}
	oracle.compareJSON(t, "pipe-json", ws, &decoded, "repo")
	if !decoded.OK || decoded.Arg != "repo" {
		t.Fatalf("compareJSON decoded %+v", decoded)
	}
	oracle.comparePipeAndTTY(t, "pipe-and-tty", ws, ghCompareExact, ghCompareTTYListTable, "run", "list")

	if err := verifyRecordedSteps([]string{"pipe-json", "pipe-and-tty-pipe", "pipe-and-tty-tty"}, recorded); err != nil {
		t.Fatalf("verifyRecordedSteps: %v", err)
	}
	if err := verifyRecordedSteps([]string{"pipe-json", "missing-step"}, recorded); err == nil {
		t.Fatal("verifyRecordedSteps unexpectedly succeeded with missing step")
	}

	// Verify exact non-empty inventories across all 3 primary tokens + collab (5 combinations).
	for _, kind := range []realGitHubTokenKind{tokenKindFineGrained, tokenKindClassicBroad, tokenKindClassicNoProject} {
		if got := expectedPrimaryReadSteps(kind); len(got) < 35 {
			t.Errorf("expectedPrimaryReadSteps(%s) too small: %d", kind, len(got))
		}
	}
	if got := expectedCollabReadSteps(); len(got) != 13 {
		t.Errorf("expectedCollabReadSteps() len = %d, want 13", len(got))
	}
}

// TestCheckGHUnsupportedRefusal verifies rule-97 unsupported-command refusal matching.
func TestCheckGHUnsupportedRefusal(t *testing.T) {
	exact := commandResult{
		code: 1,
		err:  "bx gh: gh api is not supported through Bxtion; " + ghListCommandsHintText + "\n",
	}
	if err := checkGHUnsupportedRefusal(exact, "gh api", ghListCommandsHintText); err != nil {
		t.Fatalf("exact refusal rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		res  commandResult
	}{
		{"native-stub-exit-97", commandResult{code: nativeGHStubExit, err: "native gh stub: api repos/o/r\n"}},
		{"startup-error", commandResult{code: 1, err: "bx: could not open state dir\n"}},
		{"non-empty-stdout", commandResult{code: 1, out: "{}\n", err: exact.err}},
		{"wrong-exit-code", commandResult{code: 2, err: exact.err}},
		{"exit-zero", commandResult{code: 0}},
	} {
		if err := checkGHUnsupportedRefusal(tc.res, "gh api", ghListCommandsHintText); err == nil {
			t.Errorf("%s: unexpectedly accepted", tc.name)
		}
	}
}

// TestCheckTokenPRViewAndChecksMatrix tests the per-token PR view / checks
// matrix and negative denial predicate tests (findings G, prview-r2 #1 and #5).
func TestCheckTokenPRViewAndChecksMatrix(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	if err := os.Mkdir(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFake := func(name, script string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}

	orgLine := strings.TrimSuffix(ghOrgRefusal, "\n")
	checksLine := strings.TrimSuffix(ghChecksRefusal, "\n")
	gwBin := writeFake("gw", fmt.Sprintf(`
shift # drop "gh"
sub="$1"; shift
case "$MODE:$sub:$*" in
  classic-broad:pr:view*--json*statusCheckRollup*)
    printf '{"statusCheckRollup":[{"name":"probe","conclusion":"SUCCESS"}]}\n' ;;
  classic-broad:pr:view*--json*)
    printf '{"number":42,"title":"probe title","reviewRequests":[],"projectItems":[]}\n' ;;
  classic-broad:pr:view*)
    printf 'title:\tprobe title\nstate:\tOPEN\nnumber:\t42\nurl:\thttps://github.com/o/r/pull/42\n' ;;
  classic-broad:pr:checks*)
    printf 'probe\tpass\t2s\thttps://github.com/o/r/runs/1\t\n' ;;
  classic-broad:pr:list*statusCheckRollup*)
    printf '[{"number":42,"statusCheckRollup":[{"name":"probe"}]}]\n' ;;

  classic-noproject:pr:view*--json*reviewRequests*)
    printf '%%s\n' %q >&2
    exit 1 ;;
  classic-noproject:pr:view*--json*statusCheckRollup*)
    printf '{"statusCheckRollup":[{"name":"probe","conclusion":"SUCCESS"}]}\n' ;;
  classic-noproject:pr:view*--json*)
    printf '{"number":42,"title":"probe title","projectItems":[]}\n' ;;
  classic-noproject:pr:view*)
    printf '%%s\n' %q >&2
    exit 1 ;;
  classic-noproject:pr:checks*)
    printf 'probe\tpass\t2s\thttps://github.com/o/r/runs/1\t\n' ;;
  classic-noproject:pr:list*statusCheckRollup*)
    printf '[{"number":42,"statusCheckRollup":[{"name":"probe"}]}]\n' ;;

  fine-grained:pr:view*--json*statusCheckRollup*)
    printf '%%s\n' %q >&2
    exit 1 ;;
  fine-grained:pr:view*--json*)
    printf '{"number":42,"title":"probe title","projectItems":[]}\n' ;;
  fine-grained:pr:view*)
    printf '%%s\n' %q >&2
    exit 1 ;;
  fine-grained:pr:checks*)
    printf '%%s\n' %q >&2
    exit 1 ;;
  fine-grained:pr:list*statusCheckRollup*)
    printf '%%s\n' %q >&2
    exit 1 ;;
  *)
    printf 'unexpected gw invocation: %%s %%s %%s\n' "$MODE" "$sub" "$*" >&2
    exit 99 ;;
esac
`, orgLine, orgLine, checksLine, checksLine, checksLine, checksLine))

	ghBin := writeFake("gh", `
sub="$1"; shift
case "$MODE:$sub:$*" in
  classic-broad:pr:view*--json*statusCheckRollup*)
    printf '{"statusCheckRollup":[{"name":"probe","conclusion":"SUCCESS"}]}\n' ;;
  classic-broad:pr:view*--json*)
    printf '{"number":42,"title":"probe title","reviewRequests":[],"projectItems":[]}\n' ;;
  classic-broad:pr:view*)
    printf 'title:\tprobe title\nstate:\tOPEN\nnumber:\t42\nurl:\thttps://github.com/o/r/pull/42\n' ;;
  classic-broad:pr:checks*)
    printf 'probe\tpass\t2s\thttps://github.com/o/r/runs/1\t\n' ;;
  classic-broad:pr:list*statusCheckRollup*)
    printf '[{"number":42,"statusCheckRollup":[{"name":"probe"}]}]\n' ;;

  classic-noproject:pr:view*--json*reviewRequests*)
    printf "GraphQL: Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens., Your token has not been granted the required scopes to execute this query. The 'name' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n" >&2
    exit 1 ;;
  classic-noproject:pr:view*--json*statusCheckRollup*)
    printf '{"statusCheckRollup":[{"name":"probe","conclusion":"SUCCESS"}]}\n' ;;
  classic-noproject:pr:view*--json*)
    printf '{"number":42,"title":"probe title","projectItems":[]}\n' ;;
  classic-noproject:pr:view*)
    printf "GraphQL: Your token has not been granted the required scopes to execute this query. The 'name' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n" >&2
    exit 1 ;;
  classic-noproject:pr:checks*)
    printf 'probe\tpass\t2s\thttps://github.com/o/r/runs/1\t\n' ;;
  classic-noproject:pr:list*statusCheckRollup*)
    printf '[{"number":42,"statusCheckRollup":[{"name":"probe"}]}]\n' ;;

  fine-grained:pr:view*--json*statusCheckRollup*)
    printf 'GraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n' >&2
    exit 1 ;;
  fine-grained:pr:view*--json*)
    printf '{"number":42,"title":"probe title","projectItems":[]}\n' ;;
  fine-grained:pr:view*)
    printf 'GraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n' >&2
    exit 1 ;;
  fine-grained:pr:checks*)
    printf 'GraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n' >&2
    exit 1 ;;
  fine-grained:pr:list*statusCheckRollup*)
    printf 'GraphQL: Resource not accessible by personal access token (repository.pullRequests.nodes.0.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n' >&2
    exit 1 ;;
  *)
    printf 'unexpected gh invocation: %s %s %s\n' "$MODE" "$sub" "$*" >&2
    exit 99 ;;
esac
`)

	const probeHeadSHA = "0123456789abcdef0123456789abcdef01234567"
	probePR := ghListedItem{Number: 42, Title: "probe title", URL: "https://github.com/o/r/pull/42"}
	for _, kind := range []realGitHubTokenKind{tokenKindClassicBroad, tokenKindClassicNoProject, tokenKindFineGrained} {
		t.Run(string(kind), func(t *testing.T) {
			env := []string{"PATH=" + os.Getenv("PATH"), "MODE=" + string(kind)}
			oracle := ghReadOracle{gwBin: gwBin, gwEnv: env, ghOracleBin: ghBin, ghEnv: env}
			checkTokenPRViewAndChecks(t, kind, oracle, ws, "o/r", "42", realGitHubProbeBranch, probeHeadSHA, probePR)
		})
	}

	// Finding G, prview-r2 #5, r3 #7, r4 #4, and r5 #5 negative tests for checkNativeChecksDenied:
	viewSpec := nativeChecksDenialSpec{kind: nativeChecksDenialPRView, repoSlug: "o/r", headSHA: probeHeadSHA}
	checksSpec := nativeChecksDenialSpec{kind: nativeChecksDenialPRChecks, repoSlug: "o/r", headSHA: probeHeadSHA}
	listSpec := nativeChecksDenialSpec{kind: nativeChecksDenialPRList, repoSlug: "o/r", headSHA: probeHeadSHA, expectedCount: 1}
	listSpec2 := nativeChecksDenialSpec{kind: nativeChecksDenialPRList, repoSlug: "o/r", headSHA: probeHeadSHA, expectedCount: 2}
	for _, tc := range []struct {
		name string
		spec nativeChecksDenialSpec
		res  commandResult
	}{
		{"unknown-field-statusCheckRollup", viewSpec, commandResult{code: 1, err: "Unknown JSON field: \"statusCheckRollup\"\n"}},
		{"pat-denial-wrong-field", viewSpec, commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (repository.issues)\n"}},
		{"r3-counterexample-warning-403-checkSuites", checksSpec, commandResult{code: 1, err: "warning: 403 FORBIDDEN checkSuites\n"}},
		{"r3-counterexample-other-statusCheckRollup", checksSpec, commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (other.statusCheckRollup)\n"}},
		{"wrong-command-list-path-in-pr-view", viewSpec, commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (repository.pullRequests.nodes.0.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}},
		{"rest-check-runs-disallowed-for-pr-view", viewSpec, commandResult{code: 1, err: "HTTP 403: Resource not accessible by personal access token (https://api.github.com/repos/o/r/commits/" + probeHeadSHA + "/check-runs)\n"}},
		{"r4-rest-check-runs-wrong-repo", checksSpec, commandResult{code: 1, err: "HTTP 403: Resource not accessible by personal access token (https://api.github.com/repos/other/repo/commits/" + probeHeadSHA + "/check-runs)\n"}},
		{"r4-rest-check-runs-wrong-sha", checksSpec, commandResult{code: 1, err: "HTTP 403: Resource not accessible by personal access token (https://api.github.com/repos/o/r/commits/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/check-runs)\n"}},
		{"r4-mixed-rest-and-graphql", checksSpec, commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)\nHTTP 403: Resource not accessible by personal access token (https://api.github.com/repos/o/r/commits/" + probeHeadSHA + "/check-runs)\n"}},
		{"r4-repeated-pr-view-clause", viewSpec, commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup), Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}},
		{"r4-repeated-pr-list-index-0", listSpec2, commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (repository.pullRequests.nodes.0.statusCheckRollup.nodes.0.commit.statusCheckRollup), Resource not accessible by personal access token (repository.pullRequests.nodes.0.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}},
		{"r4-nonconsecutive-pr-list-index", listSpec, commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (repository.pullRequests.nodes.1.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}},
		{"r5-excess-pr-list-indices-2-for-1", listSpec, commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (repository.pullRequests.nodes.0.statusCheckRollup.nodes.0.commit.statusCheckRollup), Resource not accessible by personal access token (repository.pullRequests.nodes.1.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}},
		{"r5-zero-expected-count-rejected", nativeChecksDenialSpec{kind: nativeChecksDenialPRList, repoSlug: "o/r", headSHA: probeHeadSHA}, commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (repository.pullRequests.nodes.0.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}},
		{"r4-extra-leading-blank-line", viewSpec, commandResult{code: 1, err: "\nGraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}},
		{"r4-extra-trailing-blank-line", viewSpec, commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n\n"}},
		{"r4-leading-space", viewSpec, commandResult{code: 1, err: " GraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}},
		{"r4-missing-trailing-newline", viewSpec, commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)"}},
		{"extra-unrelated-warning-line", viewSpec, commandResult{code: 1, err: "warning: unrelated failure\nGraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}},
		{"non-empty-stdout", viewSpec, commandResult{code: 1, out: "{}\n", err: "GraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}},
		{"network-error", viewSpec, commandResult{code: 1, err: "dial tcp: lookup api.github.com: no such host\n"}},
		{"exit-0", viewSpec, commandResult{code: 0}},
	} {
		if err := checkNativeChecksDenied(tc.res, tc.spec); err == nil {
			t.Errorf("checkNativeChecksDenied(%s) unexpectedly accepted", tc.name)
		}
	}
	if err := checkNativeChecksDenied(commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (repository.pullRequests.nodes.0.statusCheckRollup.nodes.0.commit.statusCheckRollup), Resource not accessible by personal access token (repository.pullRequests.nodes.1.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}, listSpec2); err != nil {
		t.Errorf("checkNativeChecksDenied rejected valid 2-item pr-list refusal for expectedCount=2: %v", err)
	}
	nodeDenied := commandResult{code: 1, err: "GraphQL: Resource not accessible by personal access token (node.statusCheckRollup.nodes.0.commit.statusCheckRollup)\n"}
	if err := checkNativeChecksDenied(nodeDenied, checksSpec); err != nil {
		t.Errorf("pr checks rejected node denial: %v", err)
	}
	if checkNativeChecksDenied(nodeDenied, viewSpec) == nil {
		t.Error("pr view accepted a pr checks node denial")
	}
	if err := checkNativeChecksDenied(commandResult{code: 1, err: "HTTP 403: Resource not accessible by personal access token (https://api.github.com/repos/o/r/commits/" + probeHeadSHA + "/check-runs)\n"}, checksSpec); err != nil {
		t.Errorf("checkNativeChecksDenied rejected valid exact REST check-runs 403: %v", err)
	}

	// Finding G, prview-r2 #5, r3 #7, and r4 #4 negative tests for checkNativeOrgDenied:
	for _, tc := range []struct {
		name string
		res  commandResult
	}{
		{"mentions-read-org-without-scope-error", commandResult{code: 1, err: "usage: pass read:org to gh auth refresh\n"}},
		{"r3-counterexample-wrong-field", commandResult{code: 1, err: "INSUFFICIENT_SCOPES 'read:org' wrong field\n"}},
		{"r4-contradictory-already-has-read-org", commandResult{code: 1, err: "GraphQL: Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['read:org', 'repo'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n"}},
		{"r4-unexpected-granted-scope", commandResult{code: 1, err: "GraphQL: Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow', 'gist'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n"}},
		{"r4-duplicate-slug-clause", commandResult{code: 1, err: "GraphQL: Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens., Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n"}},
		{"r4-extra-blank-line", commandResult{code: 1, err: "\nGraphQL: Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n"}},
		{"r4-leading-space", commandResult{code: 1, err: " GraphQL: Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n"}},
		{"r4-missing-trailing-newline", commandResult{code: 1, err: "GraphQL: Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens."}},
		{"graphql-wrong-field-with-read-org", commandResult{code: 1, err: "GraphQL: Your token has not been granted the required scopes to execute this query. The 'organization' field requires one of the following scopes: ['read:org'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n"}},
		{"insufficient-scopes-wrong-scope", commandResult{code: 1, err: "GraphQL: Your token has not been granted the required scopes to execute this query. The 'id' field requires one of the following scopes: ['read:project'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n"}},
		{"extra-warning-line", commandResult{code: 1, err: "warning: extra\nGraphQL: Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n"}},
		{"non-empty-stdout", commandResult{code: 1, out: "x\n", err: "GraphQL: Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n"}},
	} {
		if err := checkNativeOrgDenied(tc.res); err == nil {
			t.Errorf("checkNativeOrgDenied(%s) unexpectedly accepted", tc.name)
		}
	}
	if err := checkNativeOrgDenied(commandResult{code: 1, err: "GraphQL: Your token has not been granted the required scopes to execute this query. The 'slug' field requires one of the following scopes: ['read:org', 'read:discussion'], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.\n"}); err != nil {
		t.Errorf("checkNativeOrgDenied rejected genuine read:org error: %v", err)
	}
	// gh also selects the team organization's login, which requires
	// read:org even when the two Team fields allow read:discussion.
	clause := func(field, scopes string) string {
		return "Your token has not been granted the required scopes to execute this query. The '" + field + "' field requires one of the following scopes: [" + scopes + "], but your token has only been granted the: ['repo', 'workflow'] scopes. Please modify your token's scopes at: https://github.com/settings/tokens."
	}
	const teamScopes = "'read:org', 'read:discussion'"
	denial := "GraphQL: " + clause("login", "'read:org'") + ", " + clause("name", teamScopes) + ", " + clause("slug", teamScopes) + "\n"
	if err := checkNativeOrgDenied(commandResult{code: 1, err: denial}); err != nil {
		t.Errorf("rejected team organization denial: %v", err)
	}
}

// TestVerifyRealGitHubTokenProfiles verifies strict up-front token profile
// preflight, empty SHA rejection, exact limited scope matching, broad project+org
// requirements, and rate-limit 403 separation (finding H, prview-r2 #8).
func TestVerifyRealGitHubTokenProfiles(t *testing.T) {
	const (
		repo = "gw-test-user/GW-Canary"
		sha  = "0123456789abcdef0123456789abcdef01234567"
	)
	type tokenSpec struct {
		hasHeader   bool
		oauthScopes string
		checksCode  int
		rateLimited bool
	}
	var (
		mu    sync.Mutex
		specs map[string]tokenSpec
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		mu.Lock()
		sp, ok := specs[tok]
		mu.Unlock()
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if sp.hasHeader {
			w.Header().Set("X-OAuth-Scopes", sp.oauthScopes)
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/repos/" + repo:
			_, _ = w.Write([]byte(`{"full_name":"gw-test-user/GW-Canary"}`))
		case "/repos/" + repo + "/commits/" + sha + "/check-runs":
			if sp.rateLimited {
				w.Header().Set("X-RateLimit-Remaining", "0")
				w.Header().Set("X-RateLimit-Reset", "1900000000")
			}
			w.WriteHeader(sp.checksCode)
			_, _ = w.Write([]byte(`{"total_count":1}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	run := func(s map[string]tokenSpec, headSHA, fg, broad, noproj string) error {
		mu.Lock()
		specs = s
		mu.Unlock()
		return verifyRealGitHubTokenProfiles(t.Context(), srv.Client(), srv.URL, repo, headSHA, fg, broad, noproj)
	}

	valid := func() map[string]tokenSpec {
		return map[string]tokenSpec{
			"fg_tok":     {hasHeader: false, checksCode: http.StatusForbidden},
			"broad_tok":  {hasHeader: true, oauthScopes: "repo, workflow, project, read:org", checksCode: http.StatusOK},
			"noproj_tok": {hasHeader: true, oauthScopes: "repo, workflow", checksCode: http.StatusOK},
		}
	}

	if err := run(valid(), sha, "fg_tok", "broad_tok", "noproj_tok"); err != nil {
		t.Fatalf("valid profiles rejected: %v", err)
	}

	// Empty default branch SHA must fail immediately (never silently skipping checks probes).
	if err := run(valid(), "", "fg_tok", "broad_tok", "noproj_tok"); err == nil || !strings.Contains(err.Error(), "head SHA is empty") {
		t.Fatalf("empty headSHA err = %v, want empty SHA error", err)
	}

	for _, tc := range []struct {
		name              string
		mutate            func(map[string]tokenSpec)
		fg, broad, noproj string
		wantSubstr        string
	}{
		{
			name: "duplicate-tokens", fg: "broad_tok", broad: "broad_tok", noproj: "noproj_tok",
			wantSubstr: "distinct",
		},
		{
			name: "classic-in-fine-grained-slot", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["fg_tok"] = tokenSpec{hasHeader: true, oauthScopes: "repo", checksCode: http.StatusForbidden}
			},
			wantSubstr: "X-OAuth-Scopes",
		},
		{
			name: "fine-grained-reads-checks", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate:     func(m map[string]tokenSpec) { m["fg_tok"] = tokenSpec{hasHeader: false, checksCode: http.StatusOK} },
			wantSubstr: "unexpectedly read check runs",
		},
		{
			name: "fine-grained-403-rate-limit-not-missing-checks", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["fg_tok"] = tokenSpec{hasHeader: false, checksCode: http.StatusForbidden, rateLimited: true}
			},
			wantSubstr: "rate limit",
		},
		{
			name: "broad-read-project-only-rejected", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["broad_tok"] = tokenSpec{hasHeader: true, oauthScopes: "repo, workflow, read:project, read:org", checksCode: http.StatusOK}
			},
			wantSubstr: "project",
		},
		{
			name: "broad-discussion-instead-of-org-rejected", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["broad_tok"] = tokenSpec{hasHeader: true, oauthScopes: "repo, workflow, project, read:discussion", checksCode: http.StatusOK}
			},
			wantSubstr: "read:org",
		},
		{
			name: "noproject-has-project", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["noproj_tok"] = tokenSpec{hasHeader: true, oauthScopes: "repo, workflow, project", checksCode: http.StatusOK}
			},
			wantSubstr: "must equal",
		},
		{
			name: "noproject-has-extra-unrelated-scope", fg: "fg_tok", broad: "broad_tok", noproj: "noproj_tok",
			mutate: func(m map[string]tokenSpec) {
				m["noproj_tok"] = tokenSpec{hasHeader: true, oauthScopes: "repo, workflow, gist", checksCode: http.StatusOK}
			},
			wantSubstr: "must equal",
		},
		{
			name: "swapped-broad-and-noproject", fg: "fg_tok", broad: "noproj_tok", noproj: "broad_tok",
			wantSubstr: "GW_E2E_GITHUB_PAT",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := valid()
			if tc.mutate != nil {
				tc.mutate(m)
			}
			err := run(m, sha, tc.fg, tc.broad, tc.noproj)
			if err == nil || !strings.Contains(err.Error(), tc.wantSubstr) {
				t.Fatalf("err = %v, want substring %q", err, tc.wantSubstr)
			}
			for _, tok := range []string{tc.fg, tc.broad, tc.noproj} {
				if strings.Contains(err.Error(), tok) {
					t.Fatalf("error echoed secret token %q: %v", tok, err)
				}
			}
		})
	}
}

// TestCompareRunLogStable verifies mid-pair archive transition retry and
// secret-safe failure on stable differing log lines.
func TestCompareRunLogStable(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	if err := os.Mkdir(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	stateFile := filepath.Join(dir, "attempt")
	writeFake := func(name, script string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}
	gwBin := writeFake("gw", `
n=0; [ -f "$STATE" ] && n=$(cat "$STATE")
if [ "$n" = "0" ]; then
  printf 'probe\tSet up job\t2026-12-11T12:00:00Z gw-canary-probe-42\n'
else
  printf 'probe\tUNKNOWN STEP\t2026-12-11T12:00:00Z gw-canary-probe-42\n'
fi
`)
	ghBin := writeFake("gh", `
printf 'probe\tUNKNOWN STEP\t2026-12-11T12:00:00Z gw-canary-probe-42\n'
`)
	env := []string{"PATH=" + os.Getenv("PATH"), "STATE=" + stateFile}
	oracle := ghReadOracle{gwBin: gwBin, gwEnv: env, ghOracleBin: ghBin, ghEnv: env}
	stepNames := []string{"Set up job"}

	sampleCount := 0
	sample := func() (bool, error) {
		sampleCount++
		switch sampleCount {
		case 1:
			_ = os.WriteFile(stateFile, []byte("0"), 0o600)
			return true, nil
		case 2:
			_ = os.WriteFile(stateFile, []byte("1"), 0o600)
			return false, nil
		default:
			return false, nil
		}
	}
	if err := compareRunLogStableErr(t, oracle, sample, stepNames, ws, "7", "o/r"); err != nil {
		t.Fatalf("mid-pair transition should retry and succeed: %v", err)
	}
	if sampleCount != 4 {
		t.Fatalf("expected 4 archive samples across retry, got %d", sampleCount)
	}

	diffGW := writeFake("gw-diff", `printf 'probe\tSet up job\tPRIVATE_LOG_LINE_GW\n'`)
	diffGH := writeFake("gh-diff", `printf 'probe\tSet up job\tPRIVATE_LOG_LINE_GH\n'`)
	diffOracle := ghReadOracle{gwBin: diffGW, gwEnv: env, ghOracleBin: diffGH, ghEnv: env}
	err := compareRunLogStableErr(t, diffOracle, func() (bool, error) { return true, nil }, stepNames, ws, "7", "o/r")
	if err == nil {
		t.Fatal("genuine differing log line unexpectedly passed")
	}
	if strings.Contains(err.Error(), "PRIVATE_LOG_LINE_GW") || strings.Contains(err.Error(), "PRIVATE_LOG_LINE_GH") {
		t.Fatalf("log mismatch error leaked raw private log lines: %v", err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func mustLookPathGit(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("git")
	if err != nil {
		t.Fatalf("git not found on PATH: %v", err)
	}
	return p
}

// testBareGitRemote creates a real local bare Git repository under a temporary
// directory (accessible via file://<root>/<owner>/<repo>.git) seeded with three
// distinct commits so both Go and Python cleanup helpers execute real
// `git push --force-with-lease` ref deletions in unit tests.
type testBareGitRemote struct {
	gitBaseURL string
	bareDir    string
	sha1       string
	sha2       string
	shaBad     string
}

func newTestBareGitRemote(t *testing.T, repoSlug string) *testBareGitRemote {
	t.Helper()
	root := t.TempDir()
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok {
		t.Fatalf("invalid repoSlug %q", repoSlug)
	}
	bareDir := filepath.Join(root, owner, repo+".git")
	if err := os.MkdirAll(filepath.Dir(bareDir), 0o700); err != nil {
		t.Fatal(err)
	}
	runGit := func(dir string, args ...string) string {
		t.Helper()
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		cmd.Env = []string{
			"PATH=" + os.Getenv("PATH"),
			"HOME=" + root,
			"LC_ALL=C",
			"GIT_CONFIG_NOSYSTEM=1",
			"GIT_CONFIG_GLOBAL=/dev/null",
			"GIT_AUTHOR_NAME=test",
			"GIT_AUTHOR_EMAIL=test@example.com",
			"GIT_COMMITTER_NAME=test",
			"GIT_COMMITTER_EMAIL=test@example.com",
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
		}
		return strings.TrimSpace(string(out))
	}
	runGit(root, "init", "--bare", "-q", bareDir)
	seedDir := filepath.Join(root, "seed")
	if err := os.Mkdir(seedDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit(seedDir, "init", "-q")
	commit := func(name, content string) string {
		if err := os.WriteFile(filepath.Join(seedDir, "f"), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		runGit(seedDir, "add", "f")
		runGit(seedDir, "commit", "-q", "-m", name)
		return runGit(seedDir, "rev-parse", "HEAD")
	}
	sha1 := commit("c1", "one\n")
	sha2 := commit("c2", "two\n")
	shaBad := commit("c3", "three\n")
	runGit(seedDir, "push", "-q", bareDir, sha1+":refs/heads/seed1", sha2+":refs/heads/seed2", shaBad+":refs/heads/seed3")
	for _, r := range []string{"refs/heads/seed1", "refs/heads/seed2", "refs/heads/seed3"} {
		runGit(bareDir, "update-ref", "-d", r)
	}
	return &testBareGitRemote{
		gitBaseURL: "file://" + root,
		bareDir:    bareDir,
		sha1:       sha1,
		sha2:       sha2,
		shaBad:     shaBad,
	}
}

func (b *testBareGitRemote) setRef(t *testing.T, ref, sha string) {
	t.Helper()
	cmd := exec.Command("git", "--git-dir", b.bareDir, "update-ref", "refs/"+ref, sha)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("update-ref refs/%s -> %s: %v\n%s", ref, sha, err, out)
	}
}

func (b *testBareGitRemote) refSHA(ref string) (string, bool) {
	cmd := exec.Command("git", "--git-dir", b.bareDir, "rev-parse", "--verify", "--quiet", "refs/"+ref)
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

func (b *testBareGitRemote) setPreReceiveRejectOnce(t *testing.T, markerPath string) {
	t.Helper()
	hookPath := filepath.Join(b.bareDir, "hooks", "pre-receive")
	script := fmt.Sprintf("#!/bin/sh\nif [ ! -f %q ]; then\n  touch %q\n  echo 'simulated transient push failure' >&2\n  exit 1\nfi\nexit 0\n", markerPath, markerPath)
	if err := os.WriteFile(hookPath, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
}

// TestExactInventoryCleanupGoAndPython exercises exact-inventory cleanup across
// BOTH Go cleanupInventory and Python scripts/cleanup-real-github-e2e.py:
//   - exclusive manifest reservation (O_CREATE|O_EXCL refuses same/different run reopens);
//   - lease-checked `git push --force-with-lease` ref deletion against a real bare Git
//     remote (forbidding unconditional REST DELETE, preserving TOCTOU replacement tips,
//     keeping refs pending when git_base_url is missing on both default and loopback APIs,
//     and discarding untrusted git output so raw/base64/non-UTF-8 bytes never decode or leak);
//   - PR identity checks requiring recorded base, head, author, title prefix, and exact
//     positive PR number on every numbered GET (before and after PATCH), rejecting
//     negative recorded numbers, unreadable heads, and missing/invalid search numbers;
//   - verified merged=true merge_commit_sha persistence across retries and rejection
//     of unmerged PR SHAs;
//   - stable paginated issue collection (101 issues -> closes #1 and #101) and
//     incomplete pagination failure on 20 full pages;
//   - per-stage Python subprocess & HTTP deadline enforcement and pending Projects draft retention.
func TestExactInventoryCleanupGoAndPython(t *testing.T) {
	const (
		token  = "ghp_exact_inventory_token"
		repo   = "gw-test-user/GW-Canary"
		author = "gw-test-user"
	)

	// Subtest 1 (r3 #9): Manifest reserves a new path exclusively via O_CREATE|O_EXCL.
	// Reopening the same path — even for the same run_id or before any fixture
	// registration — MUST fail without discarding existing entries.
	mPath := filepath.Join(t.TempDir(), "cleanup.json")
	m1, err := newCanaryCleanupManifest(mPath, "run-100a1", "https://api.github.com")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newCanaryCleanupManifest(mPath, "run-200a1", "https://api.github.com"); err == nil {
		t.Fatal("newCanaryCleanupManifest allowed reopening path before first registration with different run_id")
	}
	if _, err := newCanaryCleanupManifest(mPath, "run-100a1", "https://api.github.com"); err == nil {
		t.Fatal("newCanaryCleanupManifest allowed reopening path before first registration with same run_id")
	}
	m1.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/x", AbsentBeforeCreate: true, ExpectedSHAs: []string{"1111111111111111111111111111111111111111"}})
	if _, err := newCanaryCleanupManifest(mPath, "run-100a1", "https://api.github.com"); err == nil {
		t.Fatal("newCanaryCleanupManifest allowed reopening existing manifest with same run_id")
	}
	if _, err := newCanaryCleanupManifest(mPath, "run-200a1", "https://api.github.com"); err == nil {
		t.Fatal("newCanaryCleanupManifest allowed reopening existing manifest with different run_id")
	}
	rawM1, err := os.ReadFile(mPath)
	if err != nil || !strings.Contains(string(rawM1), `"heads/x"`) {
		t.Fatalf("existing manifest entry was lost after rejected reopens: err=%v raw=%s", err, rawM1)
	}

	// Subtest 2: Coordinated Go & Python test backed by a real bare Git remote
	// for PR-503 holding linked refs, changed tip SHA skipped, lease-checked
	// delete of unrelatedRef, and 101-issue stable pagination!
	runCoordinatedCase := func(t *testing.T, usePython bool) {
		t.Helper()
		const (
			blockedHead  = "agent/canary/write-run-700a1-fine-grained-0123456789abcdef-head"
			blockedBase  = "agent/canary/write-run-700a1-fine-grained-0123456789abcdef-base"
			changedRef   = "agent/canary/write-run-700a1-fine-grained-0123456789abcdef-collab"
			unrelatedRef = "tags/canary-probe/run-700a1-fine-grained-0123456789abcdef"
			retiredRef   = "heads/agent/canary/write-run-700a1-fine-grained-0123456789abcdef-retired"
			issueTitle   = "gw-canary write probe [run:700a1 token:fine-grained id:0123456789abcdef]"
			issueMarker  = "gw-canary-owner: run=700a1 token=fine-grained id=0123456789abcdef"
		)
		bare := newTestBareGitRemote(t, repo)
		bare.setRef(t, "heads/"+blockedHead, bare.sha1)
		bare.setRef(t, "heads/"+blockedBase, bare.sha1)
		bare.setRef(t, "heads/"+changedRef, bare.shaBad) // unexpected tip!
		bare.setRef(t, unrelatedRef, bare.sha2)
		bare.setRef(t, retiredRef, bare.sha1)

		var (
			mu           sync.Mutex
			closedIssues []int
			restDeletes  int
			openIssues   = make([]map[string]any, 0, 101)
		)
		// 101 open issues: #1 and #101 match (reproduces Astra finding E's shifting-page bug!).
		openIssues = append(openIssues, map[string]any{"number": 1, "state": "open", "title": issueTitle, "body": issueMarker, "user": map[string]any{"login": author}})
		for i := 2; i <= 100; i++ {
			openIssues = append(openIssues, map[string]any{"number": i, "state": "open", "title": "noise", "body": "noise", "user": map[string]any{"login": author}})
		}
		openIssues = append(openIssues, map[string]any{"number": 101, "state": "open", "title": issueTitle, "body": issueMarker, "user": map[string]any{"login": author}})

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "Bearer "+token {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			p := r.URL.Path
			switch {
			case r.Method == http.MethodGet && p == "/repos/"+repo+"/pulls":
				// Simulate transient 503 on PR lookup!
				http.Error(w, "service unavailable", http.StatusServiceUnavailable)
			case r.Method == http.MethodGet && strings.HasPrefix(p, "/repos/"+repo+"/git/ref/"):
				ref := strings.TrimPrefix(p, "/repos/"+repo+"/git/ref/")
				sha, ok := bare.refSHA(ref)
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + ref, "object": map[string]any{"sha": sha}})
			case r.Method == http.MethodDelete && strings.HasPrefix(p, "/repos/"+repo+"/git/refs/"):
				// Must NEVER issue unconditional REST DELETE!
				restDeletes++
				http.Error(w, "unconditional REST DELETE forbidden", http.StatusTeapot)
			case r.Method == http.MethodGet && p == "/repos/"+repo+"/issues":
				page, _ := strconv.Atoi(r.URL.Query().Get("page"))
				if page <= 0 {
					page = 1
				}
				var live []map[string]any
				for _, is := range openIssues {
					if is["state"] == "open" {
						live = append(live, is)
					}
				}
				start := (page - 1) * 100
				if start >= len(live) {
					_ = json.NewEncoder(w).Encode([]map[string]any{})
					return
				}
				end := min(start+100, len(live))
				_ = json.NewEncoder(w).Encode(live[start:end])
			case r.Method == http.MethodGet && strings.HasPrefix(p, "/repos/"+repo+"/issues/"):
				num, _ := strconv.Atoi(strings.TrimPrefix(p, "/repos/"+repo+"/issues/"))
				for _, is := range openIssues {
					if is["number"].(int) == num {
						_ = json.NewEncoder(w).Encode(is)
						return
					}
				}
				http.NotFound(w, r)
			case r.Method == http.MethodPatch && strings.HasPrefix(p, "/repos/"+repo+"/issues/"):
				num, _ := strconv.Atoi(strings.TrimPrefix(p, "/repos/"+repo+"/issues/"))
				for _, is := range openIssues {
					if is["number"].(int) == num {
						is["state"] = "closed"
						closedIssues = append(closedIssues, num)
						_ = json.NewEncoder(w).Encode(is)
						return
					}
				}
				http.NotFound(w, r)
			default:
				http.Error(w, "unexpected "+r.Method+" "+p, http.StatusTeapot)
			}
		}))
		defer srv.Close()

		mp := filepath.Join(t.TempDir(), "cleanup-coord.json")
		m, err := newCanaryCleanupManifestWithGit(mp, "700a1", srv.URL, bare.gitBaseURL)
		if err != nil {
			t.Fatal(err)
		}
		m.recordPR(t, manifestPREntry{
			ID: "pr-1", Repo: repo, TokenKind: tokenKindFineGrained,
			HeadBranch: blockedHead, BaseBranch: blockedBase,
			HeadRef: "heads/" + blockedHead, BaseRef: "heads/" + blockedBase,
			TitlePrefix: issueTitle, Author: author,
		})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + blockedHead, PRID: "pr-1", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + blockedBase, PRID: "pr-1", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + changedRef, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: unrelatedRef, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha2}})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: retiredRef, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}, Retired: true})
		m.recordIssue(t, manifestIssueEntry{Repo: repo, TokenKind: tokenKindFineGrained, Title: issueTitle, BodyMarker: issueMarker, Author: author})

		rawManifest, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rawManifest), token) {
			t.Fatal("cleanup manifest stored raw token")
		}

		if usePython {
			scriptPath := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
			cmd := exec.Command("python3", scriptPath, "--manifest", mp)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			out, runErr := cmd.CombinedOutput()
			if runErr == nil {
				t.Fatalf("python cleanup unexpectedly exited 0 despite PR 503 and changed tip:\n%s", out)
			}
		} else {
			cleaner := canaryCleaner{
				api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token,
				tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m,
			}
			_, errs := cleaner.cleanupInventory(t.Context())
			if len(errs) < 3 {
				t.Fatalf("Go cleanupInventory errs = %v, want PR 503 + skipped refs + changed tip errors", errs)
			}
		}

		if restDeletes != 0 {
			t.Fatalf("unexpected unconditional REST DELETE calls: %d", restDeletes)
		}
		if _, ok := bare.refSHA(unrelatedRef); ok {
			t.Fatalf("unrelatedRef %s was not deleted via lease-checked push", unrelatedRef)
		}
		for _, kept := range []string{"heads/" + blockedHead, "heads/" + blockedBase, "heads/" + changedRef, retiredRef} {
			if _, ok := bare.refSHA(kept); !ok {
				t.Fatalf("ref %s was wrongly deleted", kept)
			}
		}
		if !slices.Equal(closedIssues, []int{1, 101}) {
			t.Fatalf("closedIssues = %v, want [1 101]", closedIssues)
		}
		var persisted canaryCleanupManifestData
		rawAfter, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(rawAfter, &persisted); err != nil {
			t.Fatal(err)
		}
		for _, r := range persisted.Refs {
			if r.Ref == unrelatedRef && !r.Retired {
				t.Error("unrelatedRef was not retired after deletion")
			}
			if r.Ref == "heads/"+blockedHead && r.Retired {
				t.Error("blockedHead was wrongly retired")
			}
			if r.Ref == "heads/"+changedRef && r.Retired {
				t.Error("changedRef was wrongly retired")
			}
		}
	}

	t.Run("go-inventory-cleanup", func(t *testing.T) { runCoordinatedCase(t, false) })
	t.Run("python-inventory-cleanup", func(t *testing.T) { runCoordinatedCase(t, true) })

	// Subtest 3 (r4 #1): TOCTOU replacement race between GET /git/ref and
	// mutation MUST preserve the replacement tip in BOTH Go and Python, and
	// missing git_base_url (lease delete impossible) MUST keep the ref pending.
	runTOCTOUCase := func(t *testing.T, usePython bool) {
		t.Helper()
		const ref = "heads/agent/canary/write-run-705a1-fine-grained-0123456789abcdef-base"
		bare := newTestBareGitRemote(t, repo)
		bare.setRef(t, ref, bare.sha1)

		var (
			mu       sync.Mutex
			advanced bool
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			if r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/git/ref/"+ref {
				sha, ok := bare.refSHA(ref)
				if !ok {
					http.NotFound(w, r)
					return
				}
				// On first GET, report sha1 and IMMEDIATELY replace remote tip with shaBad!
				if !advanced {
					advanced = true
					bare.setRef(t, ref, bare.shaBad)
				}
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + ref, "object": map[string]any{"sha": sha}})
				return
			}
			http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
		}))
		defer srv.Close()

		mp := filepath.Join(t.TempDir(), "toctou.json")
		m, err := newCanaryCleanupManifestWithGit(mp, "705a1", srv.URL, bare.gitBaseURL)
		if err != nil {
			t.Fatal(err)
		}
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: ref, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})

		if usePython {
			cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			if out, err := cmd.CombinedOutput(); err == nil {
				t.Fatalf("python TOCTOU unexpectedly exited 0:\n%s", out)
			}
		} else {
			c := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m}
			if _, errs := c.cleanupInventory(t.Context()); len(errs) == 0 {
				t.Fatal("Go TOCTOU unexpectedly succeeded")
			}
		}

		// Replacement ref MUST still exist at shaBad and manifest entry MUST stay unretired!
		if gotSHA, ok := bare.refSHA(ref); !ok || gotSHA != bare.shaBad {
			t.Fatalf("TOCTOU (python=%v): replacement ref = (%q, %v), want (%s, true)", usePython, gotSHA, ok, bare.shaBad)
		}
		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		var persisted canaryCleanupManifestData
		if err := json.Unmarshal(raw, &persisted); err != nil {
			t.Fatal(err)
		}
		if len(persisted.Refs) != 1 || persisted.Refs[0].Retired {
			t.Fatalf("TOCTOU (python=%v): ref should stay unretired: %+v", usePython, persisted.Refs)
		}

		// Unavailable lease-checked delete (missing/blank git_base_url) MUST keep ref
		// pending on BOTH loopback API and default https://api.github.com without
		// starting any git process (r5 #2).
		gitInvoked := filepath.Join(t.TempDir(), "git-invoked")
		fakeGitDir := t.TempDir()
		fakeGit := filepath.Join(fakeGitDir, "git")
		if err := os.WriteFile(fakeGit, []byte(fmt.Sprintf("#!/bin/sh\ntouch %q\nexit 0\n", gitInvoked)), 0o700); err != nil {
			t.Fatal(err)
		}
		for _, apiCase := range []struct {
			name   string
			apiURL string
			client *http.Client
		}{
			{"loopback-api", srv.URL, srv.Client()},
			{"default-github-api", "https://api.github.com", &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				req := r.Clone(r.Context())
				u, _ := url.Parse(srv.URL + r.URL.RequestURI())
				req.URL = u
				req.Host = u.Host
				return srv.Client().Transport.RoundTrip(req)
			})}},
		} {
			mpNoGit := filepath.Join(t.TempDir(), "nogit-"+apiCase.name+".json")
			mNoGit, err := newCanaryCleanupManifestWithGit(mpNoGit, "705a2", apiCase.apiURL, "")
			if err != nil {
				t.Fatal(err)
			}
			mNoGit.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: ref, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.shaBad}})
			if usePython {
				// For default-github-api in Python, inject an in-memory opener via python3 -c
				// so no live network call is ever attempted while exercising main()'s real loader.
				if apiCase.name == "default-github-api" {
					scriptPath := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
					pyCode := `
import importlib.util, sys
script_path, manifest_path, loopback_url = sys.argv[1], sys.argv[2], sys.argv[3]
spec = importlib.util.spec_from_file_location("cleanup", script_path)
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
orig_api = mod.api_request
def fake_api(api_base, token, method, path, payload=None, deadline=None):
    assert api_base == "https://api.github.com", api_base
    return orig_api(loopback_url, token, method, path, payload, deadline=deadline)
mod.api_request = fake_api
sys.argv = ["cleanup", "--manifest", manifest_path]
raise SystemExit(mod.main())
`
					cmd := exec.Command("python3", "-B", "-c", pyCode, scriptPath, mpNoGit, srv.URL)
					cmd.Env = []string{"PATH=" + fakeGitDir + string(os.PathListSeparator) + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
					if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "keeping entry pending") {
						t.Fatalf("python no-git (%s) = (err=%v, out=%s), want pending failure", apiCase.name, err, out)
					}
				} else {
					cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mpNoGit)
					cmd.Env = []string{"PATH=" + fakeGitDir + string(os.PathListSeparator) + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
					if out, err := cmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "keeping entry pending") {
						t.Fatalf("python no-git (%s) = (err=%v, out=%s), want pending failure", apiCase.name, err, out)
					}
				}
			} else {
				cNoGit := canaryCleaner{api: apiCase.client, apiBaseURL: apiCase.apiURL, gitBin: fakeGit, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: mNoGit}
				if _, errs := cNoGit.cleanupInventory(t.Context()); len(errs) == 0 || !strings.Contains(errs[0].Error(), "keeping entry pending") {
					t.Fatalf("Go no-git (%s) errs = %v, want pending failure", apiCase.name, errs)
				}
			}
			if _, statErr := os.Stat(gitInvoked); statErr == nil {
				t.Fatalf("no-git (%s, python=%v): git process was started despite missing git_base_url", apiCase.name, usePython)
			}
		}

		// r5 #1: Authenticated git push failure MUST NOT leak either the raw token
		// or the base64("x-access-token:" + token) Basic marker when the subprocess
		// writes both to stderr; it must still report stage, ref, exit status, and
		// follow-up ref state.
		const dummyToken = "ghp_DummyLeakSentinelR5_1234567890"
		dummyBasic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + dummyToken))
		leakyGitDir := t.TempDir()
		leakyGit := filepath.Join(leakyGitDir, "git")
		leakyScript := fmt.Sprintf("#!/bin/sh\nif [ \"$1\" = \"push\" ]; then\n  printf 'fatal: auth leaked raw=%%s basic=%%s\\n' %q %q >&2\n  exit 42\nfi\nexec %q \"$@\"\n",
			dummyToken, dummyBasic, mustLookPathGit(t))
		if err := os.WriteFile(leakyGit, []byte(leakyScript), 0o700); err != nil {
			t.Fatal(err)
		}
		mpLeak := filepath.Join(t.TempDir(), "leak.json")
		mLeak, err := newCanaryCleanupManifestWithGit(mpLeak, "705a3", srv.URL, "https://github.com")
		if err != nil {
			t.Fatal(err)
		}
		mLeak.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: ref, AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.shaBad}})
		var diag string
		if usePython {
			cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mpLeak)
			cmd.Env = []string{"PATH=" + leakyGitDir + string(os.PathListSeparator) + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + dummyToken}
			out, runErr := cmd.CombinedOutput()
			if runErr == nil {
				t.Fatalf("python leaky-git unexpectedly exited 0:\n%s", out)
			}
			diag = string(out)
		} else {
			cLeak := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: "https://github.com", gitBin: leakyGit, token: dummyToken, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: mLeak}
			_, errs := cLeak.cleanupInventory(t.Context())
			if len(errs) == 0 {
				t.Fatal("Go leaky-git unexpectedly succeeded")
			}
			diag = errs[0].Error()
		}
		if strings.Contains(diag, dummyToken) || strings.Contains(diag, dummyBasic) {
			t.Fatalf("leaky-git (python=%v) leaked raw or base64 token into diagnostic: %q", usePython, diag)
		}
		for _, wantPart := range []string{"git-push", "refs/" + ref, "exit=42", bare.shaBad} {
			if !strings.Contains(diag, wantPart) {
				t.Fatalf("leaky-git (python=%v) diagnostic %q missing %q", usePython, diag, wantPart)
			}
		}
	}
	t.Run("go-toctou-preserves-replacement-ref", func(t *testing.T) { runTOCTOUCase(t, false) })
	t.Run("python-toctou-preserves-replacement-ref", func(t *testing.T) { runTOCTOUCase(t, true) })

	// Subtest 3b (r5 #6): Python git_delete_ref_with_lease must recompute remaining
	// deadline before each git subprocess and leave the ref pending when expired.
	t.Run("python-per-stage-git-deadline", func(t *testing.T) {
		scriptPath := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
		stageLog := filepath.Join(t.TempDir(), "stages.log")
		fakeGitDir := t.TempDir()
		fakeGit := filepath.Join(fakeGitDir, "git")
		if err := os.WriteFile(fakeGit, []byte(fmt.Sprintf("#!/bin/sh\necho \"$1\" >> %q\nexit 0\n", stageLog)), 0o700); err != nil {
			t.Fatal(err)
		}
		pyCode := `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("cleanup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
now = [100.0]
def fake_monotonic():
    return now[0]
orig_run = mod.subprocess.run
def fake_run(cmd, **kwargs):
    now[0] += 4.0
    return orig_run(cmd, **kwargs)
mod.time.monotonic = fake_monotonic
mod.subprocess.run = fake_run
try:
    mod.git_delete_ref_with_lease("file:///tmp", "tok", "o/r", "heads/b", "1"*40, 105.0)
except RuntimeError as exc:
    print(exc)
    raise SystemExit(0)
raise SystemExit("expected timeout error")
`
		cmd := exec.Command("python3", "-B", "-c", pyCode, scriptPath)
		cmd.Env = []string{"PATH=" + fakeGitDir + string(os.PathListSeparator) + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "timed out before stage git-push") {
			t.Fatalf("python per-stage deadline = (err=%v, out=%s), want timeout before git-push", err, out)
		}
		rawStages, err := os.ReadFile(stageLog)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(rawStages), "push") {
			t.Fatalf("git push ran after deadline expired; stages=%q", string(rawStages))
		}
	})

	// Subtest 3c (r6 #1): Python git_delete_ref_with_lease must discard git stdout
	// and stderr via DEVNULL (no UTF-8 decoding), so invalid UTF-8 bytes combined
	// with raw and base64 auth markers raise RuntimeError (never UnicodeDecodeError)
	// and leak neither marker into str(exc), repr(exc), or tracebacks.
	t.Run("python-binary-git-output-no-decode-or-leak", func(t *testing.T) {
		const dummyToken = "ghp_BinaryLeakSentinelR6_9876543210"
		dummyBasic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + dummyToken))
		scriptPath := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
		fakeGitDir := t.TempDir()
		fakeGit := filepath.Join(fakeGitDir, "git")
		fakeScript := fmt.Sprintf(`#!/usr/bin/env python3
import sys
if len(sys.argv) > 1 and sys.argv[1] == "push":
    blob = b"\xff\xfeauth raw=%s basic=%s\x80\xff\n"
    sys.stdout.buffer.write(blob)
    sys.stdout.buffer.flush()
    sys.stderr.buffer.write(blob)
    sys.stderr.buffer.flush()
    raise SystemExit(42)
raise SystemExit(0)
`, dummyToken, dummyBasic)
		if err := os.WriteFile(fakeGit, []byte(fakeScript), 0o700); err != nil {
			t.Fatal(err)
		}
		pyCode := `
import importlib.util, sys, time, traceback
spec = importlib.util.spec_from_file_location("cleanup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
raw_tok, basic_tok = sys.argv[2], sys.argv[3]
try:
    mod.git_delete_ref_with_lease("https://github.com", raw_tok, "o/r", "heads/b", "1"*40, time.monotonic() + 30.0)
except RuntimeError as exc:
    tb = traceback.format_exc()
    for text in (str(exc), repr(exc), tb):
        assert raw_tok not in text, f"raw token leaked: {text!r}"
        assert basic_tok not in text, f"base64 token leaked: {text!r}"
    assert "git-push" in str(exc) and "exit=42" in str(exc) and "refs/heads/b" in str(exc), str(exc)
    print(exc)
    raise SystemExit(0)
except Exception as exc:
    raise SystemExit(f"wrong exception type {type(exc).__name__}: {exc!r}")
raise SystemExit("expected RuntimeError")
`
		cmd := exec.Command("python3", "-B", "-c", pyCode, scriptPath, dummyToken, dummyBasic)
		cmd.Env = []string{"PATH=" + fakeGitDir + string(os.PathListSeparator) + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("python binary-git-output check failed: %v\n%s", err, out)
		}
		if strings.Contains(string(out), dummyToken) || strings.Contains(string(out), dummyBasic) {
			t.Fatalf("python binary-git-output leaked token into output: %q", string(out))
		}
	})

	// Subtest 3d (r6 #6): Python HTTP calls must pass remaining budget as urlopen
	// timeout and MUST NOT start any follow-up GET once the total budget expires.
	t.Run("python-http-budget-no-post-deadline-get", func(t *testing.T) {
		scriptPath := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
		pyCode := `
import importlib.util, io, json, sys
spec = importlib.util.spec_from_file_location("cleanup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

now = [100.0]
deadline = 104.0
http_calls = []

class FakeResp:
    def __init__(self, status, payload):
        self.status = status
        self._raw = json.dumps(payload).encode("utf-8")
    def read(self, n=-1):
        return self._raw
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False

def fake_monotonic():
    return now[0]

def fake_urlopen(req, timeout=None):
    http_calls.append((req.full_url, timeout, now[0]))
    return FakeResp(200, {"ref": "refs/heads/b", "object": {"sha": "1"*40}})

def fake_git_delete(git_base, token, repo_slug, ref, expected_sha, dl):
    # Consume the entire 4-second budget during git-init/push and fail.
    now[0] = 104.0
    raise RuntimeError("lease-checked delete timed out at stage git-init")

mod.time.monotonic = fake_monotonic
mod.urllib.request.urlopen = fake_urlopen
mod.git_delete_ref_with_lease = fake_git_delete

entry = {
    "repo": "o/r",
    "ref": "heads/b",
    "absent_before_create": True,
    "expected_shas": ["1"*40],
    "retired": False,
}
try:
    mod.cleanup_ref_entry("https://api.example", "https://git.example", "tok", entry, set(), deadline)
except RuntimeError as exc:
    assert "git-init" in str(exc), str(exc)
else:
    raise SystemExit("expected RuntimeError from cleanup_ref_entry")

assert not entry["retired"], "ref entry should stay pending"
assert len(http_calls) == 1, f"expected exactly 1 HTTP GET (zero post-deadline recheck), got {http_calls!r}"
assert http_calls[0][1] == 4.0, f"expected initial GET timeout=4.0, got {http_calls[0]!r}"

# Direct api_request at/past deadline must fail without invoking urlopen.
try:
    mod.api_request("https://api.example", "tok", "GET", "/repos/o/r/git/ref/heads/b", deadline=deadline)
except RuntimeError as exc:
    assert "cleanup timeout" in str(exc), str(exc)
else:
    raise SystemExit("expected api_request timeout at expired deadline")
assert len(http_calls) == 1, f"expired api_request still invoked urlopen: {http_calls!r}"
print("ok")
`
		cmd := exec.Command("python3", "-B", "-c", pyCode, scriptPath)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		out, err := cmd.CombinedOutput()
		if err != nil || strings.TrimSpace(string(out)) != "ok" {
			t.Fatalf("python HTTP deadline check failed: err=%v out=%s", err, out)
		}
	})

	// Subtest 4: Incomplete pagination (20 full pages of 100 open issues) MUST fail loudly in BOTH Go and Python!
	pagSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/issues" {
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			out := make([]map[string]any, 100)
			for i := range out {
				out[i] = map[string]any{"number": page*1000 + i, "state": "open", "title": "other", "body": "other", "user": map[string]any{"login": author}}
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		http.Error(w, "unexpected", http.StatusTeapot)
	}))
	defer pagSrv.Close()

	pagMP := filepath.Join(t.TempDir(), "pag.json")
	pagM, err := newCanaryCleanupManifest(pagMP, "701a1", pagSrv.URL)
	if err != nil {
		t.Fatal(err)
	}
	pagM.recordIssue(t, manifestIssueEntry{Repo: repo, TokenKind: tokenKindFineGrained, Title: "t", BodyMarker: "m", Author: author})
	pagCleaner := canaryCleaner{api: pagSrv.Client(), apiBaseURL: pagSrv.URL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: pagM}
	if _, errs := pagCleaner.cleanupInventory(t.Context()); len(errs) == 0 || !strings.Contains(errs[0].Error(), "incomplete issue pagination") {
		t.Fatalf("Go incomplete pagination errs = %v, want incomplete issue pagination error", errs)
	}
	pyPagCmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", pagMP)
	pyPagCmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
	if out, err := pyPagCmd.CombinedOutput(); err == nil || !strings.Contains(string(out), "incomplete issue pagination") {
		t.Fatalf("Python incomplete pagination = (err=%v, out=%s), want incomplete issue pagination failure", err, out)
	}

	// Subtest 5 (r3 #2, r4 #2, r4 #5): Recorded PR 404, wrong base (numbered &
	// unnumbered), changed title, missing/malformed PR number, pre-PATCH
	// identity change, and post-PATCH identity mismatch MUST keep BOTH linked
	// head and base refs pending in BOTH Go and Python!
	runPRBlockCase := func(t *testing.T, usePython bool, mode string) {
		t.Helper()
		const (
			headBr = "agent/canary/write-run-702a1-fine-grained-0123456789abcdef-head"
			baseBr = "agent/canary/write-run-702a1-fine-grained-0123456789abcdef-base"
			prefix = "gw-canary write probe [run:702a1 token:fine-grained id:0123456789abcdef]"
		)
		bare := newTestBareGitRemote(t, repo)
		bare.setRef(t, "heads/"+headBr, bare.sha1)
		bare.setRef(t, "heads/"+baseBr, bare.sha1)

		var (
			mu         sync.Mutex
			patchedPRs int
			prGetCount int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			switch {
			case mode == "recorded-404" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/71":
				http.NotFound(w, r)
			case mode == "recorded-wrong-base" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/71":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 71, "state": "open", "merged": false, "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": "main"},
					"user": map[string]any{"login": author},
				})
			case mode == "recorded-wrong-number" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/71":
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 99, "state": "open", "merged": false, "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				})
			case mode == "post-patch-wrong-number" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/71":
				prGetCount++
				if prGetCount <= 2 {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"number": 71, "state": "open", "merged": false, "title": prefix,
						"head": map[string]any{"ref": headBr},
						"base": map[string]any{"ref": baseBr},
						"user": map[string]any{"login": author},
					})
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 99, "state": "closed", "merged": false, "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				})
			case mode == "unreadable-head" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"number": 88, "state": "open", "title": prefix,
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				}})
			case mode == "ambiguous-title" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"number": 88, "state": "open", "title": "renamed title that no longer matches prefix",
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				}})
			case mode == "ambiguous-wrong-base" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"number": 88, "state": "open", "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": "main"},
					"user": map[string]any{"login": author},
				}})
			case mode == "missing-pr-number" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"state": "open", "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				}})
			case mode == "pre-patch-recheck-mismatch" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"number": 88, "state": "open", "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				}})
			case mode == "pre-patch-recheck-mismatch" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/88":
				// Base retargeted to main between list and pre-PATCH recheck!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 88, "state": "open", "merged": false, "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": "main"},
					"user": map[string]any{"login": author},
				})
			case mode == "post-patch-verify-mismatch" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls":
				_ = json.NewEncoder(w).Encode([]map[string]any{{
					"number": 88, "state": "open", "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": baseBr},
					"user": map[string]any{"login": author},
				}})
			case mode == "post-patch-verify-mismatch" && r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/88":
				prGetCount++
				if prGetCount == 1 {
					_ = json.NewEncoder(w).Encode(map[string]any{
						"number": 88, "state": "open", "merged": false, "title": prefix,
						"head": map[string]any{"ref": headBr},
						"base": map[string]any{"ref": baseBr},
						"user": map[string]any{"login": author},
					})
					return
				}
				// Post-PATCH verification sees wrong base!
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number": 88, "state": "closed", "merged": false, "title": prefix,
					"head": map[string]any{"ref": headBr},
					"base": map[string]any{"ref": "main"},
					"user": map[string]any{"login": author},
				})
			case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/repos/"+repo+"/pulls/"):
				patchedPRs++
				_ = json.NewEncoder(w).Encode(map[string]any{"number": 88, "state": "closed"})
			case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/repos/"+repo+"/git/ref/"):
				ref := strings.TrimPrefix(r.URL.Path, "/repos/"+repo+"/git/ref/")
				sha, ok := bare.refSHA(ref)
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + ref, "object": map[string]any{"sha": sha}})
			default:
				http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
			}
		}))
		defer srv.Close()

		mp := filepath.Join(t.TempDir(), "pr-block.json")
		m, err := newCanaryCleanupManifestWithGit(mp, "702a1", srv.URL, bare.gitBaseURL)
		if err != nil {
			t.Fatal(err)
		}
		prEntry := manifestPREntry{
			ID: "pr-blk", Repo: repo, TokenKind: tokenKindFineGrained,
			HeadBranch: headBr, BaseBranch: baseBr,
			HeadRef: "heads/" + headBr, BaseRef: "heads/" + baseBr,
			TitlePrefix: prefix, Author: author,
		}
		switch mode {
		case "recorded-404", "recorded-wrong-base", "recorded-wrong-number", "post-patch-wrong-number":
			prEntry.Number = 71
		case "negative-recorded-number":
			prEntry.Number = -1
		}
		m.recordPR(t, prEntry)
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + headBr, PRID: "pr-blk", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
		m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + baseBr, PRID: "pr-blk", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})

		if usePython {
			cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			if out, runErr := cmd.CombinedOutput(); runErr == nil {
				t.Fatalf("python (%s) unexpectedly exited 0:\n%s", mode, out)
			}
		} else {
			c := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m}
			if _, errs := c.cleanupInventory(t.Context()); len(errs) == 0 {
				t.Fatalf("Go (%s) unexpectedly succeeded with 0 errors", mode)
			}
		}
		mu.Lock()
		gotPatch := patchedPRs
		mu.Unlock()
		if mode != "post-patch-verify-mismatch" && mode != "post-patch-wrong-number" && gotPatch != 0 {
			t.Fatalf("%s (python=%v): patched PR %d times, want 0", mode, usePython, gotPatch)
		}
		for _, kept := range []string{"heads/" + headBr, "heads/" + baseBr} {
			if _, ok := bare.refSHA(kept); !ok {
				t.Fatalf("%s (python=%v): linked ref %s was wrongly deleted", mode, usePython, kept)
			}
		}
		var persisted canaryCleanupManifestData
		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &persisted); err != nil {
			t.Fatal(err)
		}
		if len(persisted.PRs) != 1 || persisted.PRs[0].Retired {
			t.Fatalf("%s (python=%v): PR should stay unretired: %+v", mode, usePython, persisted.PRs)
		}
		for _, r := range persisted.Refs {
			if r.Retired {
				t.Fatalf("%s (python=%v): linked ref %s should stay unretired", mode, usePython, r.Ref)
			}
		}
	}
	for _, mode := range []string{
		"recorded-404",
		"recorded-wrong-base",
		"recorded-wrong-number",
		"post-patch-wrong-number",
		"negative-recorded-number",
		"ambiguous-title",
		"ambiguous-wrong-base",
		"unreadable-head",
		"missing-pr-number",
		"pre-patch-recheck-mismatch",
		"post-patch-verify-mismatch",
	} {
		t.Run("go-"+mode, func(t *testing.T) { runPRBlockCase(t, false, mode) })
		t.Run("python-"+mode, func(t *testing.T) { runPRBlockCase(t, true, mode) })
	}

	// Subtest 6 (r3 #3, r4 #3): Retry preserves verified merge_commit_sha
	// persisted onto the linked base ref BEFORE retiring a merged=true PR,
	// whereas a closed merged=false PR with a non-empty merge_commit_sha MUST
	// NOT expand expected_shas or delete the base ref (Go AND Python).
	runMergeTipCase := func(t *testing.T, usePython bool, merged bool) {
		t.Helper()
		const (
			headBr = "agent/canary/write-run-703a1-fine-grained-0123456789abcdef-head"
			baseBr = "agent/canary/write-run-703a1-fine-grained-0123456789abcdef-base"
		)
		bare := newTestBareGitRemote(t, repo)
		bare.setRef(t, "heads/"+baseBr, bare.sha2)
		if merged {
			// Simulate transient push failure on pass 1 so pass 2 retries from persisted manifest.
			bare.setPreReceiveRejectOnce(t, filepath.Join(t.TempDir(), "rejected-once"))
		}

		var (
			mu     sync.Mutex
			prGets int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/pulls/71":
				prGets++
				_ = json.NewEncoder(w).Encode(map[string]any{
					"number":           71,
					"state":            "closed",
					"merged":           merged,
					"title":            "gw-canary write probe [run:703a1]",
					"merge_commit_sha": bare.sha2,
					"head":             map[string]any{"ref": headBr},
					"base":             map[string]any{"ref": baseBr},
					"user":             map[string]any{"login": author},
				})
			case r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/git/ref/heads/"+baseBr:
				sha, ok := bare.refSHA("heads/" + baseBr)
				if !ok {
					http.NotFound(w, r)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/heads/" + baseBr, "object": map[string]any{"sha": sha}})
			default:
				http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
			}
		}))
		defer srv.Close()

		mp := filepath.Join(t.TempDir(), "merge-tip.json")
		m, err := newCanaryCleanupManifestWithGit(mp, "703a1", srv.URL, bare.gitBaseURL)
		if err != nil {
			t.Fatal(err)
		}
		m.recordPR(t, manifestPREntry{
			ID: "pr-m", Repo: repo, TokenKind: tokenKindFineGrained, Number: 71,
			HeadBranch: headBr, BaseBranch: baseBr, HeadRef: "heads/" + headBr, BaseRef: "heads/" + baseBr,
			TitlePrefix: "gw-canary write probe [run:703a1]", Author: author,
		})
		m.recordRef(t, manifestRefEntry{
			Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + baseBr,
			PRID: "pr-m", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}, AllowPRMergeTip: true,
		})

		if !merged {
			// Negative r4 #3 case: merged=false MUST NOT expand expected_shas or delete base!
			if usePython {
				cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
				if out, err := cmd.CombinedOutput(); err == nil {
					t.Fatalf("python unmerged PR unexpectedly exited 0:\n%s", out)
				}
			} else {
				c := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m}
				if _, errs := c.cleanupInventory(t.Context()); len(errs) == 0 {
					t.Fatal("Go unmerged PR unexpectedly deleted base ref")
				}
			}
			if gotSHA, ok := bare.refSHA("heads/" + baseBr); !ok || gotSHA != bare.sha2 {
				t.Fatalf("unmerged PR (python=%v): base ref = (%q, %v), want preserved at %s", usePython, gotSHA, ok, bare.sha2)
			}
			raw, err := os.ReadFile(mp)
			if err != nil {
				t.Fatal(err)
			}
			var persisted canaryCleanupManifestData
			if err := json.Unmarshal(raw, &persisted); err != nil {
				t.Fatal(err)
			}
			if slices.Contains(persisted.Refs[0].ExpectedSHAs, bare.sha2) || persisted.Refs[0].Retired {
				t.Fatalf("unmerged PR (python=%v): persisted ref unexpectedly expanded or retired: %+v", usePython, persisted.Refs[0])
			}
			return
		}

		// Positive retry case: pass 1 fails push (hook rejects once), pass 2 succeeds without re-reading retired PR.
		if usePython {
			script := filepath.Join("..", "scripts", "cleanup-real-github-e2e.py")
			cmd1 := exec.Command("python3", script, "--manifest", mp)
			cmd1.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			if out, err := cmd1.CombinedOutput(); err == nil {
				t.Fatalf("python pass 1 unexpectedly succeeded despite pre-receive reject:\n%s", out)
			}
			cmd2 := exec.Command("python3", script, "--manifest", mp)
			cmd2.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			if out, err := cmd2.CombinedOutput(); err != nil {
				t.Fatalf("python pass 2 retry failed (lost merge tip?): %v\n%s", err, out)
			}
		} else {
			c1 := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m}
			if _, errs := c1.cleanupInventory(t.Context()); len(errs) == 0 {
				t.Fatal("Go pass 1 unexpectedly succeeded despite pre-receive reject")
			}
			raw, err := os.ReadFile(mp)
			if err != nil {
				t.Fatal(err)
			}
			var reloaded canaryCleanupManifestData
			if err := json.Unmarshal(raw, &reloaded); err != nil {
				t.Fatal(err)
			}
			m2 := &canaryCleanupManifest{path: mp, apiBaseURL: srv.URL, data: reloaded}
			c2 := canaryCleaner{api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m2}
			if _, errs := c2.cleanupInventory(t.Context()); len(errs) != 0 {
				t.Fatalf("Go pass 2 retry failed (lost merge tip?): %v", errs)
			}
		}
		mu.Lock()
		gotPRGets := prGets
		mu.Unlock()
		if gotPRGets != 1 {
			t.Fatalf("merge-tip retry (python=%v): prGets=%d, want 1", usePython, gotPRGets)
		}
		if _, ok := bare.refSHA("heads/" + baseBr); ok {
			t.Fatalf("merge-tip retry (python=%v): base ref still exists after pass 2", usePython)
		}
	}
	t.Run("go-merge-tip-persisted-across-retry", func(t *testing.T) { runMergeTipCase(t, false, true) })
	t.Run("python-merge-tip-persisted-across-retry", func(t *testing.T) { runMergeTipCase(t, true, true) })
	t.Run("go-unmerged-pr-sha-rejected", func(t *testing.T) { runMergeTipCase(t, false, false) })
	t.Run("python-unmerged-pr-sha-rejected", func(t *testing.T) { runMergeTipCase(t, true, false) })

	// Subtest 7 (r3 #4): Python cleanup MUST exit 1 and preserve the manifest
	// when any unretired GitHub Project draft entry remains.
	t.Run("python-pending-project-draft-fails-and-preserves-manifest", func(t *testing.T) {
		mp := filepath.Join(t.TempDir(), "pending-draft.json")
		m, err := newCanaryCleanupManifest(mp, "704a1", "https://api.github.com")
		if err != nil {
			t.Fatal(err)
		}
		m.recordProjectDraft(t, manifestProjectDraftEntry{
			Owner:         author,
			ProjectNumber: 1,
			TokenKind:     tokenKindClassicBroad,
			DraftTitle:    "gw canary draft [run:704a1 token:classic-broad id:0123456789abcdef]",
			ItemID:        "PVTI_pending_1",
		})
		cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_PAT=" + token}
		out, runErr := cmd.CombinedOutput()
		if runErr == nil {
			t.Fatalf("python cleanup exited 0 with unretired project draft:\n%s", out)
		}
		if strings.Contains(string(out), "no leftover fixtures found") {
			t.Fatalf("python cleanup printed misleading no-leftover message:\n%s", out)
		}
		if !strings.Contains(string(out), "PVTI_pending_1") {
			t.Fatalf("python cleanup error did not name pending draft ID:\n%s", out)
		}
		raw, err := os.ReadFile(mp)
		if err != nil || !strings.Contains(string(raw), "PVTI_pending_1") {
			t.Fatalf("manifest did not preserve pending draft record: err=%v raw=%s", err, raw)
		}
	})
}

// TestMalformedCleanupResponsesGoAndPython is a single table-driven test
// feeding malformed PR, issue, ref, and project-draft variants through BOTH
// the Go and Python cleanup implementations. Every malformed variant MUST be
// rejected as ambiguous, keeping the entry and any linked refs pending.
func TestMalformedCleanupResponsesGoAndPython(t *testing.T) {
	const (
		token       = "ghp_malformed_matrix_token"
		repo        = "gw-test-user/GW-Canary"
		author      = "gw-test-user"
		headBr      = "agent/canary/write-run-710a1-fine-grained-0123456789abcdef-head"
		baseBr      = "agent/canary/write-run-710a1-fine-grained-0123456789abcdef-base"
		prPrefix    = "gw-canary write probe [run:710a1 token:fine-grained id:0123456789abcdef]"
		issueTitle  = "gw-canary issue probe [run:710a1 token:fine-grained id:0123456789abcdef]"
		issueMarker = "gw-canary-owner: run=710a1 token=fine-grained id=0123456789abcdef"
		validSHA    = "0123456789abcdef0123456789abcdef01234567"
	)

	// Part 1: Direct parity check on branch-name and SHA validators in Go vs Python.
	t.Run("primitive-validator-parity", func(t *testing.T) {
		branchCases := []struct {
			val  string
			want bool
		}{
			{"main", true},
			{headBr, true},
			{"", false},
			{"  ", false},
			{" main", false},
			{"main ", false},
			{"-lead", false},
			{".lead", false},
			{"a..b", false},
			{"a//b", false},
			{"a@{b}", false},
			{"@", false},
			{"HEAD", false},
			{"foo.lock", false},
			{"a.lock/b", false},
			{"a/.b", false},
			{"a/b.", false},
			{"bad branch", false},
			{"a~b", false},
			{"a^b", false},
			{"a:b", false},
			{"a?b", false},
			{"a*b", false},
			{"a[b", false},
			{"a\\b", false},
			{"a\nb", false},
		}
		for _, tc := range branchCases {
			if got := isValidBranchName(tc.val); got != tc.want {
				t.Errorf("Go isValidBranchName(%q) = %v, want %v", tc.val, got, tc.want)
			}
		}
		shaCases := []struct {
			val  string
			want bool
		}{
			{validSHA, true},
			{"not-a-sha", false},
			{strings.ToUpper(validSHA), false},
			{validSHA[:39], false},
			{validSHA + "0", false},
			{"", false},
		}
		for _, tc := range shaCases {
			if got := isValidGitSHA(tc.val); got != tc.want {
				t.Errorf("Go isValidGitSHA(%q) = %v, want %v", tc.val, got, tc.want)
			}
		}
		payload, err := json.Marshal(map[string]any{
			"branches": func() [][]any {
				out := make([][]any, 0, len(branchCases))
				for _, tc := range branchCases {
					out = append(out, []any{tc.val, tc.want})
				}
				return out
			}(),
			"shas": func() [][]any {
				out := make([][]any, 0, len(shaCases))
				for _, tc := range shaCases {
					out = append(out, []any{tc.val, tc.want})
				}
				return out
			}(),
		})
		if err != nil {
			t.Fatal(err)
		}
		pyCode := `
import importlib.util, json, sys
spec = importlib.util.spec_from_file_location("cleanup", sys.argv[1])
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)
cases = json.loads(sys.argv[2])
for val, want in cases["branches"]:
    got = mod.is_valid_branch_name(val)
    assert got == want, f"Python is_valid_branch_name({val!r}) = {got}, want {want}"
for val, want in cases["shas"]:
    got = mod.is_valid_git_sha(val)
    assert got == want, f"Python is_valid_git_sha({val!r}) = {got}, want {want}"
print("ok")
`
		cmd := exec.Command("python3", "-B", "-c", pyCode, filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), string(payload))
		cmd.Env = []string{"PATH=" + os.Getenv("PATH")}
		if out, err := cmd.CombinedOutput(); err != nil || strings.TrimSpace(string(out)) != "ok" {
			t.Fatalf("Python primitive validator parity failed: err=%v out=%s", err, out)
		}
	})

	// Part 2: Unified table-driven malformed API response matrix through BOTH Go & Python.
	type malformedCase struct {
		name          string
		kind          string // "pr", "issue", "ref", "project_draft"
		recordedNum   int    // for pr/issue: >0 recorded, 0 list-discovered, <0 invalid negative
		expectNoHTTP  bool
		expectNoPatch bool
		draftEntry    manifestProjectDraftEntry
		itemListRaw   string // for Go cleanupProjectDraftByTitle item-list validation (Go-only)
		goOnly        bool
		handler       func(w http.ResponseWriter, r *http.Request, getCount int)
	}

	writeRaw := func(w http.ResponseWriter, body string) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}

	cases := []malformedCase{
		// --- Pull Request malformed variants ---
		{
			name:          "pr-list-whitespace-head",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":88,"state":"open","title":%q,"head":{"ref":"  "},"base":{"ref":%q},"user":{"login":%q}}]`, prPrefix, baseBr, author))
			},
		},
		{
			name:          "pr-list-invalid-head-branch",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":88,"state":"open","title":%q,"head":{"ref":"bad..branch"},"base":{"ref":%q},"user":{"login":%q}}]`, prPrefix, baseBr, author))
			},
		},
		{
			name:          "pr-list-invalid-base-branch",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":88,"state":"open","title":%q,"head":{"ref":%q},"base":{"ref":"-leading-dash"},"user":{"login":%q}}]`, prPrefix, headBr, author))
			},
		},
		{
			name:          "pr-list-json-null-page",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, `null`)
			},
		},
		{
			name:          "pr-list-zero-number",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":0,"state":"open","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}]`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-list-bool-number",
			kind:          "pr",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":true,"state":"open","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}]`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-missing-merged",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"closed","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-nonbool-merged",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"closed","merged":"yes","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-malformed-merge-sha-when-merged-true",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"closed","merged":true,"merge_commit_sha":"not-a-sha","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-malformed-merge-sha-when-merged-false",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"closed","merged":false,"merge_commit_sha":"not-a-sha","title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-invalid-state",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"draft","merged":false,"title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":%q}}`, prPrefix, headBr, baseBr, author))
			},
		},
		{
			name:          "pr-single-empty-user-login",
			kind:          "pr",
			recordedNum:   71,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":71,"state":"closed","merged":false,"title":%q,"head":{"ref":%q},"base":{"ref":%q},"user":{"login":""}}`, prPrefix, headBr, baseBr))
			},
		},
		// --- Issue malformed variants ---
		{
			name:          "issue-recorded-negative-number",
			kind:          "issue",
			recordedNum:   -1,
			expectNoHTTP:  true,
			expectNoPatch: true,
		},
		{
			name:          "issue-recorded-wrong-number",
			kind:          "issue",
			recordedNum:   55,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":99,"state":"open","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-recorded-missing-state",
			kind:          "issue",
			recordedNum:   55,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":55,"title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-recorded-invalid-state",
			kind:          "issue",
			recordedNum:   55,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":55,"state":"pending","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-recorded-whitespace-login",
			kind:          "issue",
			recordedNum:   55,
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"number":55,"state":"open","title":%q,"body":%q,"user":{"login":"  "}}`, issueTitle, issueMarker))
			},
		},
		{
			name:        "issue-recorded-post-patch-wrong-number",
			kind:        "issue",
			recordedNum: 55,
			handler: func(w http.ResponseWriter, r *http.Request, getCount int) {
				if r.Method == http.MethodPatch {
					writeRaw(w, `{"number":55,"state":"closed"}`)
					return
				}
				if getCount == 1 {
					writeRaw(w, fmt.Sprintf(`{"number":55,"state":"open","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
					return
				}
				writeRaw(w, fmt.Sprintf(`{"number":99,"state":"closed","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		{
			name:        "issue-recorded-post-patch-still-open",
			kind:        "issue",
			recordedNum: 55,
			handler: func(w http.ResponseWriter, r *http.Request, getCount int) {
				if r.Method == http.MethodPatch {
					writeRaw(w, `{"number":55,"state":"closed"}`)
					return
				}
				writeRaw(w, fmt.Sprintf(`{"number":55,"state":"open","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-list-json-null-page",
			kind:          "issue",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, `null`)
			},
		},
		{
			name:          "issue-list-zero-number",
			kind:          "issue",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":0,"state":"open","title":%q,"body":%q,"user":{"login":%q}}]`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-list-missing-state",
			kind:          "issue",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":55,"title":%q,"body":%q,"user":{"login":%q}}]`, issueTitle, issueMarker, author))
			},
		},
		{
			name:          "issue-list-nonstring-body",
			kind:          "issue",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`[{"number":55,"state":"open","title":%q,"body":12345,"user":{"login":%q}}]`, issueTitle, author))
			},
		},
		{
			name: "issue-list-post-patch-wrong-number",
			kind: "issue",
			handler: func(w http.ResponseWriter, r *http.Request, getCount int) {
				if r.Method == http.MethodPatch {
					writeRaw(w, `{"number":55,"state":"closed"}`)
					return
				}
				if r.URL.Path == "/repos/"+repo+"/issues" {
					writeRaw(w, fmt.Sprintf(`[{"number":55,"state":"open","title":%q,"body":%q,"user":{"login":%q}}]`, issueTitle, issueMarker, author))
					return
				}
				if getCount == 2 {
					writeRaw(w, fmt.Sprintf(`{"number":55,"state":"open","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
					return
				}
				writeRaw(w, fmt.Sprintf(`{"number":99,"state":"closed","title":%q,"body":%q,"user":{"login":%q}}`, issueTitle, issueMarker, author))
			},
		},
		// --- Ref / Commit malformed variants ---
		{
			name:          "ref-malformed-sha",
			kind:          "ref",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"sha":"not-a-sha"}}`, headBr))
			},
		},
		{
			name:          "ref-uppercase-sha",
			kind:          "ref",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"ref":"refs/heads/%s","object":{"sha":%q}}`, headBr, strings.ToUpper(validSHA)))
			},
		},
		{
			name:          "ref-json-null-response",
			kind:          "ref",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, `null`)
			},
		},
		{
			name:          "ref-mismatched-ref-field",
			kind:          "ref",
			expectNoPatch: true,
			handler: func(w http.ResponseWriter, r *http.Request, _ int) {
				writeRaw(w, fmt.Sprintf(`{"ref":"refs/heads/other","object":{"sha":%q}}`, validSHA))
			},
		},
		// --- Project draft malformed variants ---
		{
			name:         "project-draft-invalid-owner",
			kind:         "project_draft",
			expectNoHTTP: true,
			draftEntry:   manifestProjectDraftEntry{Owner: " ", ProjectNumber: 1, TokenKind: tokenKindClassicBroad, DraftTitle: "gw draft"},
		},
		{
			name:         "project-draft-nonpositive-project-number",
			kind:         "project_draft",
			expectNoHTTP: true,
			draftEntry:   manifestProjectDraftEntry{Owner: author, ProjectNumber: 0, TokenKind: tokenKindClassicBroad, DraftTitle: "gw draft"},
		},
		{
			name:         "project-draft-blank-title",
			kind:         "project_draft",
			expectNoHTTP: true,
			draftEntry:   manifestProjectDraftEntry{Owner: author, ProjectNumber: 1, TokenKind: tokenKindClassicBroad, DraftTitle: "  "},
		},
		{
			name:         "project-draft-null-item-list",
			kind:         "project_draft",
			expectNoHTTP: true,
			goOnly:       true,
			draftEntry:   manifestProjectDraftEntry{Owner: author, ProjectNumber: 1, TokenKind: tokenKindClassicBroad, DraftTitle: "gw draft"},
			itemListRaw:  `{"items":null,"totalCount":0}`,
		},
		{
			name:         "project-draft-missing-item-id",
			kind:         "project_draft",
			expectNoHTTP: true,
			goOnly:       true,
			draftEntry:   manifestProjectDraftEntry{Owner: author, ProjectNumber: 1, TokenKind: tokenKindClassicBroad, DraftTitle: "gw draft"},
			itemListRaw:  `{"items":[{"title":"gw draft"}],"totalCount":1}`,
		},
	}

	runCase := func(t *testing.T, tc malformedCase, usePython bool) {
		t.Helper()
		if tc.kind == "project_draft" {
			if usePython {
				mp := filepath.Join(t.TempDir(), "draft.json")
				m, err := newCanaryCleanupManifest(mp, "710a1", "https://api.github.com")
				if err != nil {
					t.Fatal(err)
				}
				m.recordProjectDraft(t, tc.draftEntry)
				cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
				cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_PAT=" + token}
				out, runErr := cmd.CombinedOutput()
				if runErr == nil {
					t.Fatalf("python (%s) unexpectedly exited 0:\n%s", tc.name, out)
				}
				if tc.itemListRaw == "" && !strings.Contains(string(out), "malformed project draft") {
					t.Fatalf("python (%s) did not report malformed project draft:\n%s", tc.name, out)
				}
				return
			}
			// Go: test cleanupProjectDraftByTitle with the draft entry and optional item-list payload.
			fakeCmd := func(_ context.Context, args ...string) (commandResult, error) {
				if tc.itemListRaw != "" {
					return commandResult{code: 0, out: tc.itemListRaw}, nil
				}
				t.Fatalf("Go (%s) unexpectedly invoked cleanupCmd %v on malformed draft entry", tc.name, args)
				return commandResult{}, nil
			}
			if _, err := cleanupProjectDraftByTitle(context.Background(), fakeCmd, tc.draftEntry.Owner, tc.draftEntry.ProjectNumber, tc.draftEntry.DraftTitle, tc.draftEntry.ItemID); err == nil {
				t.Fatalf("Go (%s) unexpectedly accepted malformed project draft", tc.name)
			}
			return
		}

		bare := newTestBareGitRemote(t, repo)
		bare.setRef(t, "heads/"+headBr, bare.sha1)
		bare.setRef(t, "heads/"+baseBr, bare.sha1)

		var (
			mu       sync.Mutex
			httpHits int
			getCount int
			patches  int
		)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			defer mu.Unlock()
			httpHits++
			if r.Method == http.MethodGet {
				getCount++
			}
			if r.Method == http.MethodPatch {
				patches++
			}
			if tc.handler == nil {
				http.Error(w, "unexpected request", http.StatusTeapot)
				return
			}
			tc.handler(w, r, getCount)
		}))
		defer srv.Close()

		mp := filepath.Join(t.TempDir(), "malformed.json")
		m, err := newCanaryCleanupManifestWithGit(mp, "710a1", srv.URL, bare.gitBaseURL)
		if err != nil {
			t.Fatal(err)
		}
		switch tc.kind {
		case "pr":
			m.recordPR(t, manifestPREntry{
				ID: "pr-m", Repo: repo, TokenKind: tokenKindFineGrained, Number: tc.recordedNum,
				HeadBranch: headBr, BaseBranch: baseBr,
				HeadRef: "heads/" + headBr, BaseRef: "heads/" + baseBr,
				TitlePrefix: prPrefix, Author: author,
			})
			m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + headBr, PRID: "pr-m", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
			m.recordRef(t, manifestRefEntry{Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + baseBr, PRID: "pr-m", AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1}})
		case "issue":
			m.recordIssue(t, manifestIssueEntry{
				Repo: repo, TokenKind: tokenKindFineGrained, Number: tc.recordedNum,
				Title: issueTitle, BodyMarker: issueMarker, Author: author,
			})
		case "ref":
			m.recordRef(t, manifestRefEntry{
				Repo: repo, TokenKind: tokenKindFineGrained, Ref: "heads/" + headBr,
				AbsentBeforeCreate: true, ExpectedSHAs: []string{bare.sha1, validSHA},
			})
		}

		if usePython {
			cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
			cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_TOKEN=" + token}
			if out, runErr := cmd.CombinedOutput(); runErr == nil {
				t.Fatalf("python (%s) unexpectedly exited 0:\n%s", tc.name, out)
			}
		} else {
			c := canaryCleaner{
				api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL,
				token: token, tokenKind: tokenKindFineGrained, repoSlug: repo, author: author, manifest: m,
			}
			if _, errs := c.cleanupInventory(t.Context()); len(errs) == 0 {
				t.Fatalf("Go (%s) unexpectedly succeeded with 0 errors", tc.name)
			}
		}

		mu.Lock()
		gotHits, gotPatches := httpHits, patches
		mu.Unlock()
		if tc.expectNoHTTP && gotHits != 0 {
			t.Fatalf("%s (python=%v): made %d HTTP calls, want 0", tc.name, usePython, gotHits)
		}
		if tc.expectNoPatch && gotPatches != 0 {
			t.Fatalf("%s (python=%v): made %d PATCH calls, want 0", tc.name, usePython, gotPatches)
		}

		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		var persisted canaryCleanupManifestData
		if err := json.Unmarshal(raw, &persisted); err != nil {
			t.Fatal(err)
		}
		switch tc.kind {
		case "pr":
			if len(persisted.PRs) != 1 || persisted.PRs[0].Retired {
				t.Fatalf("%s (python=%v): PR should stay unretired: %+v", tc.name, usePython, persisted.PRs)
			}
			for _, ref := range []string{"heads/" + headBr, "heads/" + baseBr} {
				if _, ok := bare.refSHA(ref); !ok {
					t.Fatalf("%s (python=%v): linked ref %s was wrongly deleted", tc.name, usePython, ref)
				}
			}
			for _, r := range persisted.Refs {
				if r.Retired {
					t.Fatalf("%s (python=%v): linked ref %s was wrongly retired", tc.name, usePython, r.Ref)
				}
			}
		case "issue":
			if len(persisted.Issues) != 1 || persisted.Issues[0].Retired {
				t.Fatalf("%s (python=%v): issue should stay unretired: %+v", tc.name, usePython, persisted.Issues)
			}
		case "ref":
			if _, ok := bare.refSHA("heads/" + headBr); !ok {
				t.Fatalf("%s (python=%v): ref was wrongly deleted", tc.name, usePython)
			}
			if len(persisted.Refs) != 1 || persisted.Refs[0].Retired {
				t.Fatalf("%s (python=%v): ref should stay unretired: %+v", tc.name, usePython, persisted.Refs)
			}
		}
	}

	for _, tc := range cases {
		t.Run("go/"+tc.name, func(t *testing.T) { runCase(t, tc, false) })
		if !tc.goOnly {
			t.Run("python/"+tc.name, func(t *testing.T) { runCase(t, tc, true) })
		}
	}

	// The Python REST fallback never deletes ProjectV2 draft items; verify
	// separately that a valid unretired draft fails with the pending-draft
	// message and preserves the exact record in the saved manifest.
	t.Run("python/project-draft-valid-kept-pending", func(t *testing.T) {
		mp := filepath.Join(t.TempDir(), "draft-pending.json")
		m, err := newCanaryCleanupManifest(mp, "710a1", "https://api.github.com")
		if err != nil {
			t.Fatal(err)
		}
		wantEntry := manifestProjectDraftEntry{
			Owner:         author,
			ProjectNumber: 1,
			TokenKind:     tokenKindClassicBroad,
			DraftTitle:    "gw draft pending",
		}
		m.recordProjectDraft(t, wantEntry)
		cmd := exec.Command("python3", filepath.Join("..", "scripts", "cleanup-real-github-e2e.py"), "--manifest", mp)
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "GW_E2E_GITHUB_PAT=" + token}
		out, runErr := cmd.CombinedOutput()
		if runErr == nil {
			t.Fatalf("python valid pending draft unexpectedly exited 0:\n%s", out)
		}
		if !strings.Contains(string(out), "pending unretired project draft") || !strings.Contains(string(out), "not confirmed deleted; preserving manifest") {
			t.Fatalf("python valid pending draft missing expected message:\n%s", out)
		}
		raw, err := os.ReadFile(mp)
		if err != nil {
			t.Fatal(err)
		}
		var persisted canaryCleanupManifestData
		if err := json.Unmarshal(raw, &persisted); err != nil {
			t.Fatal(err)
		}
		if len(persisted.ProjectDrafts) != 1 || persisted.ProjectDrafts[0].Retired {
			t.Fatalf("expected 1 unretired project draft preserved, got %+v", persisted.ProjectDrafts)
		}
		got := persisted.ProjectDrafts[0]
		if got.Owner != wantEntry.Owner || got.ProjectNumber != wantEntry.ProjectNumber || got.DraftTitle != wantEntry.DraftTitle || got.TokenKind != wantEntry.TokenKind {
			t.Fatalf("preserved draft = %+v, want %+v", got, wantEntry)
		}
	})
}

// TestAttemptDisposableRefusedPush verifies expected refusal succeeds without
// cleanup, while unexpected push success triggers lease-checked emergency
// delete of the exact expected OID and preserves any replacement tip.
func TestAttemptDisposableRefusedPush(t *testing.T) {
	const (
		token  = "ghp_disposable_refusal_token"
		repo   = "gw-test-user/GW-Canary"
		branch = "agent/other/refusal-probe-700a1-0123456789abcdef"
		ref    = "heads/" + branch
	)
	bare := newTestBareGitRemote(t, repo)
	bare.setRef(t, ref, bare.sha1)

	refusal, err := canaryRefusedBranchWrite(repo, branch)
	if err != nil {
		t.Fatal(err)
	}
	want := refusal.message()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/repos/"+repo+"/git/ref/"+ref {
			sha, ok := bare.refSHA(ref)
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ref": "refs/" + ref, "object": map[string]any{"sha": sha}})
			return
		}
		http.Error(w, "unexpected "+r.Method+" "+r.URL.Path, http.StatusTeapot)
	}))
	defer srv.Close()

	cleaner := canaryCleaner{
		api: srv.Client(), apiBaseURL: srv.URL, gitBaseURL: bare.gitBaseURL, token: token,
		tokenKind: tokenKindFineGrained, repoSlug: repo, author: "gw-test-user",
	}

	if err := attemptDisposableRefusedPushErr("foreign", bare.sha1+":refs/"+ref, ref, bare.sha1, branch, refusal, cleaner, func() commandResult {
		return commandResult{code: 1, err: fmt.Sprintf(" ! [remote rejected] %s -> %s (%s)\n", bare.sha1, branch, want)}
	}, nil); err != nil {
		t.Fatalf("expected refusal failed: %v", err)
	}
	if got, ok := bare.refSHA(ref); !ok || got != bare.sha1 {
		t.Fatalf("unexpected cleanup on refused push: (%q, %v)", got, ok)
	}

	err = attemptDisposableRefusedPushErr("foreign", bare.sha1+":refs/"+ref, ref, bare.sha1, branch, refusal, cleaner, func() commandResult {
		return commandResult{code: 0, out: "pushed\n"}
	}, nil)
	if err == nil || !strings.Contains(err.Error(), "unexpectedly succeeded") {
		t.Fatalf("unexpected-success err = %v", err)
	}
	if _, ok := bare.refSHA(ref); ok {
		t.Fatal("emergency lease-checked cleanup did not delete unexpected ref")
	}
}

// TestRealGitHubProjectsHelper exercises runRealGitHubProjectsReads,
// runRealGitHubProjectsWrites, specific unscoped refusals, and real
// failure-path recovery through the actual helper (finding I).
func TestRealGitHubProjectsHelper(t *testing.T) {
	dir := t.TempDir()
	ws := filepath.Join(dir, "ws")
	if err := os.Mkdir(ws, 0o700); err != nil {
		t.Fatal(err)
	}
	writeFake := func(name, script string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o700); err != nil {
			t.Fatal(err)
		}
		return p
	}

	gwBin := writeFake("gw-proj", `
if [ "$1" = "gh" ]; then shift; fi
case "$MODE:$*" in
  classic-broad:project\ item-create*)
    printf '{"id":"PVTI_draft_1","type":"DraftIssue"}\n' ;;
  classic-broad:project\ item-add*)
    printf 'PVTI_issue_1\n' ;;
  classic-broad:issue\ view*--json\ projectItems)
    printf '{"projectItems":[]}\n' ;;
  classic-broad:pr\ view*--json\ projectItems)
    printf '{"projectItems":[]}\n' ;;
  classic-broad:*)
    printf '{"ok":true}\n' ;;
  *:project\ item-create*)
    printf 'GraphQL: Your token has not been granted the required scopes to execute this query (project)\n' >&2
    exit 1 ;;
  *:project\ *)
    printf 'GraphQL: Your token has not been granted the required scopes to execute this query (project)\n' >&2
    exit 1 ;;
  *)
    printf 'unexpected %s: %s\n' "$MODE" "$*" >&2
    exit 99 ;;
esac
`)

	for _, kind := range []realGitHubTokenKind{tokenKindClassicBroad, tokenKindClassicNoProject, tokenKindFineGrained} {
		t.Run(string(kind), func(t *testing.T) {
			env := []string{"PATH=" + os.Getenv("PATH"), "MODE=" + string(kind)}
			oracle := ghReadOracle{gwBin: gwBin, gwEnv: env, ghOracleBin: gwBin, ghEnv: env}
			m, err := newCanaryCleanupManifest(filepath.Join(t.TempDir(), "proj.json"), "800a1", "https://api.github.com")
			if err != nil {
				t.Fatal(err)
			}
			rc := realGitHubTokenRunContext{
				tokenKind:     kind,
				envCfg:        realGitHubEnvConfig{repoSlug: defaultRealGitHubRepo, repoOwner: "gw-test-user"},
				runID:         "800a1",
				nonce:         "0123456789abcdef",
				wsDir:         ws,
				issueNumber:   7,
				probePRNumber: 42,
				manifest:      m,
				oracle:        oracle,
				gw: func(t *testing.T, step, d string, args ...string) commandResult {
					t.Helper()
					res := runCommand(t, d, env, gwBin, args...)
					if res.code != 0 {
						t.Fatalf("step %s: exit %d out=%q err=%q", step, res.code, res.out, res.err)
					}
					return res
				},
				gwCleanup: func(ctx context.Context, d string, args ...string) (commandResult, error) {
					if ctx.Err() != nil {
						return commandResult{}, ctx.Err()
					}
					return runCommandWithContext(ctx, d, env, gwBin, args...)
				},
			}
			runRealGitHubProjectsReads(t, rc, "gw-test-user", 1)
			runRealGitHubProjectsWrites(t, rc, "gw-test-user", 1, "GW Canary Board")
		})
	}

	// Negative test: checkProjectsRefusal rejects generic unrelated errors.
	if err := checkProjectsRefusal(commandResult{code: 1, err: "dial tcp: timeout\n"}, "gw"); err == nil {
		t.Fatal("checkProjectsRefusal accepted unrelated timeout error")
	}
	if err := checkProjectsRefusal(commandResult{code: 0}, "gw"); err == nil {
		t.Fatal("checkProjectsRefusal accepted exit 0")
	}

	// Test real recovery helper (cleanupProjectDraftByTitle) for lost ID,
	// truncated listing failure, and listing error failure!
	var deletedIDs []string
	recCmd := func(mode string) func(ctx context.Context, args ...string) (commandResult, error) {
		return func(ctx context.Context, args ...string) (commandResult, error) {
			if ctx.Err() != nil {
				return commandResult{}, ctx.Err()
			}
			joined := strings.Join(args, " ")
			switch {
			case strings.Contains(joined, "item-list") && mode == "found":
				return commandResult{code: 0, out: `{"items":[{"id":"PVTI_lost_1","title":"gw canary draft [run:900a1 token:classic-broad id:fedcba9876543210]"}],"totalCount":1}`}, nil
			case strings.Contains(joined, "item-list") && mode == "truncated":
				return commandResult{code: 0, out: `{"items":[],"totalCount":250}`}, nil
			case strings.Contains(joined, "item-list") && mode == "error":
				return commandResult{code: 1, err: "503"}, nil
			case strings.Contains(joined, "item-delete"):
				deletedIDs = append(deletedIDs, args[len(args)-1])
				return commandResult{code: 0}, nil
			default:
				return commandResult{code: 99}, nil
			}
		}
	}
	delID, err := cleanupProjectDraftByTitle(context.Background(), recCmd("found"), "gw-test-user", 1, "gw canary draft [run:900a1 token:classic-broad id:fedcba9876543210]", "")
	if err != nil || delID != "PVTI_lost_1" || !slices.Equal(deletedIDs, []string{"PVTI_lost_1"}) {
		t.Fatalf("cleanupProjectDraftByTitle(found) = (%q, %v) deleted=%v", delID, err, deletedIDs)
	}
	if _, err := cleanupProjectDraftByTitle(context.Background(), recCmd("truncated"), "gw-test-user", 1, "missing", ""); err == nil || !strings.Contains(err.Error(), "incomplete project item listing") {
		t.Fatalf("cleanupProjectDraftByTitle(truncated) = %v, want incomplete listing error", err)
	}
	if _, err := cleanupProjectDraftByTitle(context.Background(), recCmd("error"), "gw-test-user", 1, "missing", ""); err == nil {
		t.Fatal("cleanupProjectDraftByTitle(error) silently returned nil")
	}
}

// TestCheckBlankReviewRefusalNoExtraWrite verifies read-only state inspection
// with zero diagnostic POSTs.
func TestCheckBlankReviewRefusalNoExtraWrite(t *testing.T) {
	var (
		mu        sync.Mutex
		postCount int
		getCount  int
		reviews   []restComment
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Method == http.MethodPost {
			postCount++
			http.Error(w, "unexpected POST", http.StatusTeapot)
			return
		}
		getCount++
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(reviews)
	}))
	defer srv.Close()

	readReviews := func() ([]restComment, error) {
		var out []restComment
		_, err := githubAPIGetJSON(t.Context(), srv.Client(), srv.URL, "tok", "/repos/o/r/pulls/1/reviews", &out)
		return out, err
	}

	rejected := commandResult{code: 1, err: "bx gh: Bxtion error (422 upstream_rejected): Body cannot be blank\n"}
	if err := checkBlankReviewRefusal(rejected, readReviews); err != nil {
		t.Fatalf("rejected blank review failed: %v", err)
	}
	if postCount != 0 || getCount != 0 {
		t.Fatalf("rejected case sent post=%d get=%d, want 0/0", postCount, getCount)
	}

	reviews = []restComment{{Body: "   ", State: "COMMENTED"}}
	err := checkBlankReviewRefusal(commandResult{code: 0, out: "submitted\n"}, readReviews)
	if err == nil || !strings.Contains(err.Error(), "read-only reviews=[COMMENTED]") {
		t.Fatalf("accepted blank review err = %v", err)
	}
	if postCount != 0 || getCount != 1 {
		t.Fatalf("accepted case sent post=%d get=%d, want 0/1", postCount, getCount)
	}
}

func TestValidateCollabPreflightRepo(t *testing.T) {
	valid := githubRepoPreflight{
		FullName:      "canary-owner/GW-Canary-Private",
		Private:       true,
		DefaultBranch: "main",
		Owner: struct {
			Login string `json:"login"`
			ID    int64  `json:"id"`
			Type  string `json:"type"`
		}{Login: "canary-owner", ID: 1, Type: "User"},
	}
	if err := validateCollabPreflightRepo(valid, "gw-test-user", expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err != nil {
		t.Fatalf("valid collab repo rejected: %v", err)
	}
	sameOwner := valid
	sameOwner.Owner.Login = "GW-Test-User"
	if err := validateCollabPreflightRepo(sameOwner, "gw-test-user", expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err == nil {
		t.Fatal("collab repo owned by canary account was accepted")
	}
	pub := valid
	pub.Private = false
	if err := validateCollabPreflightRepo(pub, "gw-test-user", expectedCanaryBranchPrefix, expectedCanaryHeartbeatBranch); err == nil {
		t.Fatal("public collab repo was accepted")
	}
}

// TestRecordedGraphQLScopeParityOnCombinedTree exercises the compiled Bxtion
// and gw CLI on the combined pr-view-ci + rule-97 + real-github-ci tree against
// the recorded GraphQL scope fake (startTypedGitHub / internal/testfixture/githubscopes)
// across all three token profiles, asserting exact Bxtion refusals (ghOrgRefusal,
// ghChecksRefusal, and rule-97 gh api refusal) and exit-0 success paths.
func TestRecordedGraphQLScopeParityOnCombinedTree(t *testing.T) {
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
	ghFake, ghOrigin := startTypedGitHub(t, pki)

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
		t.Fatalf("ParseStrict config: %v", err)
	}

	ageIdent := agekey.NewX25519(t)
	ageKeyPath := filepath.Join(root, "identity.age")
	cfgPath := filepath.Join(root, "bxtion.sops.yaml")
	enrolled.WritePrivateFile(t, ageKeyPath, []byte(ageIdent.String()+"\n"))
	recipient := ageIdent.Recipient().String()
	enrolled.WritePrivateFile(t, cfgPath, encryptSOPSConfig(t, []byte(plainYAML), []string{recipient}, nil))

	proc := startRealGitHubGateway(t, gatewayBin, f, homeDir, root, combinedCA, cfgPath, []string{recipient}, ageKeyPath)
	t.Cleanup(proc.stop)
	f.wait(t)
	waitForSSHListener(t, sshAddr)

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
	runGW := func(args ...string) commandResult {
		return runCommand(t, wsDir, env, gwBin, args...)
	}

	if res := runCommand(t, wsDir, append(slices.Clone(env), "BX_CLIENT_TOKEN="+enrolled.Token), gwBin, "init"); res.code != 0 {
		t.Fatalf("init: %+v", res)
	}

	// 1. Broad classic profile: all views and checks succeed.
	t.Run("classic-broad", func(t *testing.T) {
		ghFake.noProjectScope.Store(false)
		ghFake.noOrgScope.Store(false)
		ghFake.noChecksRead.Store(false)
		for _, args := range [][]string{
			{"gh", "issue", "view", "7", "-R", githubRepo},
			{"gh", "issue", "view", "7", "-R", githubRepo, "--json", "number,title,projectItems"},
			{"gh", "pr", "view", "42", "-R", githubRepo},
			{"gh", "pr", "view", "42", "-R", githubRepo, "--json", "number,title,projectItems,reviewRequests,statusCheckRollup"},
			{"gh", "pr", "checks", "42", "-R", githubRepo},
		} {
			if res := runGW(args...); res.code != 0 || res.err != "" {
				t.Errorf("broad %v = code %d err=%q", args, res.code, res.err)
			}
		}
	})

	// 2. Limited classic profile (repo, workflow only): issue reads, PR JSON without
	//    reviewRequests (including projectItems), and pr checks succeed; PR text and
	//    reviewRequests JSON fail with exact ghOrgRefusal.
	t.Run("classic-noproject", func(t *testing.T) {
		ghFake.noProjectScope.Store(true)
		ghFake.noOrgScope.Store(true)
		ghFake.noChecksRead.Store(false)
		for _, args := range [][]string{
			{"gh", "issue", "view", "7", "-R", githubRepo},
			{"gh", "issue", "view", "7", "-R", githubRepo, "--json", "number,title,projectItems"},
			{"gh", "pr", "view", "42", "-R", githubRepo, "--json", "number,title"},
			{"gh", "pr", "view", "42", "-R", githubRepo, "--json", "number,title,projectItems,statusCheckRollup"},
			{"gh", "pr", "checks", "42", "-R", githubRepo},
		} {
			if res := runGW(args...); res.code != 0 || res.err != "" {
				t.Errorf("noproject success %v = code %d out=%q err=%q", args, res.code, res.out, res.err)
			}
		}
		for _, args := range [][]string{
			{"gh", "pr", "view", "42", "-R", githubRepo},
			{"gh", "pr", "view", "42", "-R", githubRepo, "-c"},
			{"gh", "pr", "view", "42", "-R", githubRepo, "--json", "number,reviewRequests"},
		} {
			res := runGW(args...)
			if res.code != 1 || res.out != "" || res.err != ghOrgRefusal {
				t.Errorf("noproject org-refusal %v = code %d out=%q err=%q, want %q", args, res.code, res.out, res.err, ghOrgRefusal)
			}
		}
	})

	// 3. Fine-grained profile (no checks:read): plain pr view, -c, pr checks,
	//    and statusCheckRollup JSON fail with exact ghChecksRefusal; filtered JSON succeeds.
	t.Run("fine-grained", func(t *testing.T) {
		ghFake.noProjectScope.Store(false)
		ghFake.noOrgScope.Store(false)
		ghFake.noChecksRead.Store(true)
		for _, args := range [][]string{
			{"gh", "pr", "view", "42", "-R", githubRepo},
			{"gh", "pr", "view", "42", "-R", githubRepo, "-c"},
			{"gh", "pr", "checks", "42", "-R", githubRepo},
			{"gh", "pr", "view", "42", "-R", githubRepo, "--json", "number,statusCheckRollup"},
		} {
			res := runGW(args...)
			if res.code != 1 || res.out != "" || res.err != ghChecksRefusal {
				t.Errorf("fine-grained checks-refusal %v = code %d out=%q err=%q, want %q", args, res.code, res.out, res.err, ghChecksRefusal)
			}
		}
		if res := runGW("gh", "pr", "view", "42", "-R", githubRepo, "--json", "number,title"); res.code != 0 || res.err != "" {
			t.Errorf("fine-grained filtered JSON = code %d err=%q", res.code, res.err)
		}
	})

	// 4. Rule-97 refusal for `bx gh api` (no native-gh stub fallback).
	if err := checkGHUnsupportedRefusal(runGW("gh", "api", "repos/"+githubRepo), "gh api", ghListCommandsHintText); err != nil {
		t.Fatalf("rule-97 gh api refusal: %v", err)
	}

	// 5. Finding r3 #5: Real rendered `bx gh run view` (plain and --verbose) in
	//    BOTH pipe and PTY/TTY modes must accept a valid forward time-bucket
	//    boundary transition on the rendered trigger header (line index 2) and
	//    reject backward transitions or differing job durations.
	t.Run("run-view-real-rendered-time-boundary", func(t *testing.T) {
		ghFake.noProjectScope.Store(false)
		ghFake.noOrgScope.Store(false)
		ghFake.noChecksRead.Store(false)
		ttyEnv := slices.Clone(env)
		for i, kv := range ttyEnv {
			if strings.HasPrefix(kv, "TERM=") {
				ttyEnv[i] = "TERM=xterm-256color"
			}
		}
		for _, tc := range []struct {
			name string
			tty  bool
			args []string
		}{
			{"plain-pipe", false, []string{"gh", "run", "view", "100", "-R", githubRepo}},
			{"plain-tty", true, []string{"gh", "run", "view", "100", "-R", githubRepo}},
			{"verbose-pipe", false, []string{"gh", "run", "view", "100", "--verbose", "-R", githubRepo}},
			{"verbose-tty", true, []string{"gh", "run", "view", "100", "--verbose", "-R", githubRepo}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var res commandResult
				if tc.tty {
					res = runCommandRealGitHubPTY(t, wsDir, ttyEnv, gwBin, tc.args...)
				} else {
					res = runGW(tc.args...)
				}
				if res.code != 0 || res.err != "" {
					t.Fatalf("gw %v = code %d err=%q", tc.args, res.code, res.err)
				}
				lines := strings.Split(res.out, "\n")
				if len(lines) <= 3 {
					t.Fatalf("unexpected short run view output: %q", res.out)
				}
				m := reRunViewTriggerHeader.FindStringSubmatch(lines[2])
				if m == nil {
					t.Fatalf("real rendered run view line index 2 = %q (all lines=%q), want Triggered via header", lines[2], lines[:min(len(lines), 5)])
				}
				earlierLines := slices.Clone(lines)
				laterLines := slices.Clone(lines)
				earlierLines[2] = m[1] + "about 59 minutes ago"
				laterLines[2] = m[1] + "about 1 hour ago"
				earlier := commandResult{code: 0, out: strings.Join(earlierLines, "\n")}
				later := commandResult{code: 0, out: strings.Join(laterLines, "\n")}
				if !ghResultsMatch(later, earlier, ghCompareRunViewText) {
					t.Fatalf("ghCompareRunViewText rejected valid 59m->1h boundary on real %s output", tc.name)
				}
				if ghResultsMatch(earlier, later, ghCompareRunViewText) {
					t.Fatalf("ghCompareRunViewText accepted backward 1h->59m transition on real %s output", tc.name)
				}
			})
		}
	})
}
