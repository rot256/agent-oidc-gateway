package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// TestGHUsageErrorsWithoutNativeGHCredentials runs bx gh with the gh 2.107.0
// oracle as the native gh and no gh credentials (no GH_TOKEN, an empty gh
// config), as an agent using bx gh usually runs. gh checks these flag
// combinations only after requiring credentials, so a hand-off to native gh
// would print gh's "gh auth login" notice (exit 4) instead of the usage
// error. bx gh must print gh's message itself (exit 1), without contacting
// Bxtion; the same command run by the oracle with a token shows that
// the message is gh's.
func TestGHUsageErrorsWithoutNativeGHCredentials(t *testing.T) {
	t.Parallel()
	ghOracle := requireGHOracle(t)

	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)

	root := t.TempDir()
	requireNoGHTelemetry(t, root)
	gwBin := buildAWSFixtureGW(t, root)
	wsDir := filepath.Join(root, "ws")
	if err := os.Mkdir(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	h.enrollWorkspace(t, wsDir, "agent")
	for _, gitArgs := range [][]string{
		{"init", "-b", "agent/agent/fix"},
		{"remote", "add", "origin", "https://github.com/Acme/widgets.git"},
	} {
		if out, err := exec.Command("git", append([]string{"-C", wsDir}, gitArgs...)...).CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", gitArgs, err, out)
		}
	}
	if err := os.WriteFile(filepath.Join(wsDir, "empty.md"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wsDir, "body.md"), []byte("Body from file\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	nativeDir := filepath.Join(root, "native-bin")
	if err := os.Mkdir(nativeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(ghOracle, filepath.Join(nativeDir, "gh")); err != nil {
		t.Fatal(err)
	}
	ghConfig := filepath.Join(root, "ghcfg") // stays empty: no gh login
	if err := os.Mkdir(ghConfig, 0o700); err != nil {
		t.Fatal(err)
	}
	// Any request gh makes fails at this proxy, so a network error can
	// never pass for a usage error.
	baseEnv := []string{
		"HOME=" + root,
		"XDG_CONFIG_HOME=" + filepath.Join(root, "xdg"),
		"GH_CONFIG_DIR=" + ghConfig,
		ghTelemetryOff,
		ghNoUpdateNotifier,
		"HTTPS_PROXY=http://127.0.0.1:1",
		"HTTP_PROXY=http://127.0.0.1:1",
		"LC_ALL=C",
		"TZ=UTC",
	}
	oracleEnv := slices.Concat(baseEnv, []string{"PATH=/usr/bin:/bin", "GH_TOKEN=" + testGHOracleToken})
	gwEnv := slices.Concat(baseEnv, []string{
		"PATH=" + nativeDir + ":/usr/bin:/bin",
		gwclient.EnvOrigin + "=" + h.origin,
		gwclient.EnvServerCert + "=" + h.pinFile,
	})

	// The setup really has no gh credentials: native gh refuses first.
	if code, _, errOut := runSubprocess(t, wsDir, slices.Concat(baseEnv, []string{"PATH=/usr/bin:/bin"}), nil, ghOracle,
		"pr", "review", "42", "-R", "Acme/widgets", "--comment", "-b", ""); exitCode(code) != exitGHAuth || !bytes.Contains(errOut, []byte("gh auth login")) {
		t.Fatalf("native gh without credentials: code=%d stderr=%q, want exit %d asking for gh auth login", code, errOut, exitGHAuth)
	}

	prFields := strings.Join(ghPRJSONFields, "\n  ")
	runFields := strings.Join(ghRunListJSONFields, "\n  ")
	cases := []struct {
		name     string
		args     []string
		stdin    []byte
		extraEnv []string
		want     string // bx gh's stderr: gh's message
		// messageOnly: gh prints only the message (an unknown --json
		// field, or a plain error); otherwise it is a flag error, which
		// gh follows with a blank line and usage or help.
		messageOnly bool
	}{
		// The review-body refusals of the reviewed change.
		{name: "pr_review_comment_empty_body", args: []string{"pr", "review", "42", "-R", "Acme/widgets", "--comment", "-b", ""}, want: "body cannot be blank for comment review"},
		{name: "pr_review_comment_empty_body_agent", extraEnv: []string{"CLAUDECODE=1"}, args: []string{"pr", "review", "42", "--comment", "--body="}, want: "body cannot be blank for comment review"},
		{name: "pr_review_request_changes_empty_body_file", args: []string{"pr", "review", "42", "--request-changes", "--body-file", "empty.md"}, want: "body cannot be blank for request-changes review"},
		{name: "pr_review_comment_empty_stdin", stdin: []byte{}, args: []string{"pr", "review", "42", "-c", "-F", "-"}, want: "body cannot be blank for comment review"},
		{name: "pr_review_comment_without_body", args: []string{"pr", "review", "42", "--comment"}, want: "body cannot be blank for comment review"},
		{name: "pr_review_url_selector_empty_body", args: []string{"pr", "review", "https://github.com/Acme/widgets/pull/42", "-r", "-b", ""}, want: "body cannot be blank for request-changes review"},
		// Other review flag errors.
		{name: "pr_review_comment_and_approve", args: []string{"pr", "review", "42", "--comment", "--approve", "-b", "x"}, want: "need exactly one of --approve, --request-changes, or --comment"},
		{name: "pr_review_body_and_body_file", args: []string{"pr", "review", "42", "--approve", "-b", "x", "-F", "body.md"}, want: "specify only one of `--body` or `--body-file`"},
		{name: "pr_review_body_without_type", args: []string{"pr", "review", "42", "-F", "body.md"}, want: "--body unsupported without --approve, --request-changes, or --comment"},
		{name: "pr_review_stdin_body_without_type", stdin: []byte("text"), args: []string{"pr", "review", "42", "-F", "-"}, want: "--body unsupported without --approve, --request-changes, or --comment"},
		{name: "pr_review_without_type", args: []string{"pr", "review", "42"}, want: "--approve, --request-changes, or --comment required when not running interactively"},
		{name: "pr_review_repo_without_argument", args: []string{"pr", "-R", "Acme/widgets", "review", "--approve"}, want: "argument required when using the --repo flag"},
		// Comments, edits, creation.
		{name: "pr_comment_without_body", args: []string{"pr", "comment", "42"}, want: "flags required when not running interactively"},
		{name: "pr_comment_body_and_body_file", args: []string{"pr", "comment", "42", "-b", "x", "-F", "body.md"}, want: "specify only one of `--body`, `--body-file`, `--editor`, or `--web`"},
		{name: "pr_comment_repo_without_argument", args: []string{"pr", "comment", "-R", "Acme/widgets", "-b", "x"}, want: "argument required when using the --repo flag"},
		{name: "issue_comment_without_body", args: []string{"issue", "comment", "7"}, want: "flags required when not running interactively"},
		{name: "issue_comment_body_and_body_file", args: []string{"issue", "comment", "7", "-b", "x", "--body-file", "body.md"}, want: "specify only one of `--body`, `--body-file`, `--editor`, or `--web`"},
		{name: "pr_edit_without_fields", args: []string{"pr", "edit", "42"}, want: "--title, --body, --reviewer, --assignee, --label, --project, or --milestone required when not running interactively"},
		{name: "pr_edit_body_and_body_file", args: []string{"pr", "edit", "42", "-b", "x", "-F", "body.md"}, want: "specify only one of `--body` or `--body-file`"},
		{name: "pr_create_title_only", args: []string{"pr", "create", "--title", "T"}, want: "must provide `--title` and `--body` (or `--fill` or `fill-first` or `--fillverbose`) when not running interactively"},
		{name: "issue_create_body_only", args: []string{"issue", "create", "-F", "body.md"}, want: "must provide `--title` and `--body` when not running interactively"},
		// Merges, readiness, views.
		{name: "pr_merge_two_methods", args: []string{"pr", "merge", "42", "--merge", "--squash"}, want: "only one of --merge, --rebase, or --squash can be enabled"},
		{name: "pr_merge_repo_without_argument", args: []string{"pr", "merge", "-R", "Acme/widgets", "--squash"}, want: "argument required when using the --repo flag"},
		{name: "pr_ready_repo_without_argument", args: []string{"pr", "ready", "-R", "Acme/widgets"}, want: "argument required when using the --repo flag"},
		{name: "pr_view_repo_without_argument", args: []string{"pr", "view", "-R", "Acme/widgets"}, want: "argument required when using the --repo flag"},
		{name: "pr_view_comments_and_json", args: []string{"pr", "view", "42", "--comments", "--json", "title"}, want: "specify only one of --comments or --json"},
		{name: "issue_view_comments_and_json", args: []string{"issue", "view", "7", "-c", "--json", "title"}, want: "specify only one of --comments or --json"},
		{name: "pr_checks_repo_without_argument", args: []string{"pr", "checks", "-R", "Acme/widgets"}, want: "argument required when using the `--repo` flag"},
		{name: "pr_diff_repo_without_argument", args: []string{"pr", "diff", "-R", "Acme/widgets"}, want: "argument required when using the `--repo` flag"},
		{name: "pr_diff_uppercase_color", args: []string{"pr", "diff", "42", "--color", "ALWAYS"}, want: `unsupported color "ALWAYS"`, messageOnly: true},
		// Lists and --json.
		{name: "pr_list_limit_zero", args: []string{"pr", "list", "--limit", "0"}, want: "invalid value for --limit: 0"},
		{name: "issue_list_limit_negative", args: []string{"issue", "list", "-L", "-3"}, want: "invalid limit: -3"},
		{name: "run_list_limit_zero", args: []string{"run", "list", "-L", "0"}, want: "invalid limit: 0"},
		{name: "pr_view_unknown_json_field", args: []string{"pr", "view", "42", "--json", "title,nosuch"}, want: "Unknown JSON field: \"nosuch\"\nAvailable fields:\n  " + prFields, messageOnly: true},
		{name: "run_list_unknown_json_field", args: []string{"run", "list", "--json", "nosuch"}, want: "Unknown JSON field: \"nosuch\"\nAvailable fields:\n  " + runFields, messageOnly: true},
		// Runs.
		{name: "run_view_without_id", args: []string{"run", "view"}, want: "run or job ID required when not running interactively"},
		{name: "run_view_log_and_log_failed", args: []string{"run", "view", "100", "--log", "--log-failed"}, want: "specify only one of --log or --log-failed"},
		{name: "run_rerun_without_id", args: []string{"run", "rerun"}, want: "`<run-id>` or `--job` required when not running interactively"},
		{name: "run_watch_without_id", args: []string{"run", "watch"}, want: "run ID required when not running interactively"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			want := tc.want + "\n"
			oCode, oOut, oErr := runSubprocess(t, wsDir, slices.Concat(oracleEnv, tc.extraEnv), tc.stdin, ghOracle, tc.args...)
			oracleMatches := bytes.HasPrefix(oErr, []byte(want+"\n"))
			if tc.messageOnly {
				oracleMatches = string(oErr) == want
			}
			if exitCode(oCode) != exitGHError || len(oOut) != 0 || !oracleMatches {
				t.Fatalf("oracle gh: code=%d stdout=%q stderr=%q, want exit 1 with message %q", oCode, oOut, oErr, want)
			}

			hits := h.gatewayHits.Load()
			code, out, errOut := runSubprocess(t, wsDir, slices.Concat(gwEnv, tc.extraEnv), tc.stdin, gwBin, append([]string{"gh"}, tc.args...)...)
			if exitCode(code) != exitGHError || len(out) != 0 || string(errOut) != want {
				t.Fatalf("bx gh: code=%d stdout=%q stderr=%q, want exit 1 with stderr %q", code, out, errOut, want)
			}
			if got := h.gatewayHits.Load() - hits; got != 0 {
				t.Fatalf("bx gh contacted Bxtion %d times", got)
			}
		})
	}
}

// requireGHFlagErrMessage checks that bx gh printed the message of the flag
// error gh printed: gh's stderr starts with bx gh's, followed by the blank
// line gh writes before the usage or help.
func requireGHFlagErrMessage(t *testing.T, gwErr, ghErr []byte) {
	t.Helper()
	if len(gwErr) == 0 || !bytes.HasSuffix(gwErr, []byte("\n")) || !bytes.HasPrefix(ghErr, append(slices.Clip(gwErr), '\n')) {
		t.Fatalf("want bx gh's stderr to be the message of gh's flag error:\n  gw: %q\n  gh: %q", gwErr, ghErr)
	}
}

// ghRoutedCommands lists every Bxtion-routed gh command once, by its
// canonical name.
func ghRoutedCommands() [][2]string {
	var cmds [][2]string
	for group, subs := range ghRoutedSubcommands {
		for _, canon := range subs {
			if !slices.Contains(cmds, [2]string{group, canon}) {
				cmds = append(cmds, [2]string{group, canon})
			}
		}
	}
	slices.SortFunc(cmds, func(a, b [2]string) int { return strings.Compare(a[0]+" "+a[1], b[0]+" "+b[1]) })
	return cmds
}

// TestGHJSONFieldListsConsistent checks bx gh's --json tables against each
// other for every Bxtion-routed command: a command takes --json exactly
// when it has gh's field list and the list of fields bx gh serves, and gw
// gh serves only fields gh knows. TestGHJSONFieldListsMatchOracle checks
// the lists against gh itself.
func TestGHJSONFieldListsConsistent(t *testing.T) {
	for _, cmd := range ghRoutedCommands() {
		takesJSON := newGHSubcommandFlagSet(cmd[0], cmd[1]).fs.Lookup("json") != nil
		known, served := ghKnownJSONFields(cmd[0], cmd[1]), ghJSONAllowlist(cmd[0], cmd[1])
		if takesJSON != (known != nil) || takesJSON != (served != nil) {
			t.Errorf("gh %s %s: takes --json %v, has gh's field list %v, has a served field list %v",
				cmd[0], cmd[1], takesJSON, known != nil, served != nil)
		}
		if !slices.IsSorted(known) {
			t.Errorf("gh %s %s: gh's field list is not sorted as gh lists it", cmd[0], cmd[1])
		}
		for _, f := range served {
			if !slices.Contains(known, f) {
				t.Errorf("gh %s %s: bx gh serves --json field %q, which gh 2.107.0 does not know", cmd[0], cmd[1], f)
			}
		}
	}
}

// TestGHJSONFieldListsMatchOracle derives, for every Bxtion-routed
// command, whether gh 2.107.0 takes --json and its field list from the
// oracle, and pins bx gh's copy to it. gh lists the fields when --json has
// no value, while parsing flags (before its credential check); a command
// without --json fails with "unknown flag". bx gh sends a command whose
// --json it does not take (such as pr checks) to native gh.
func TestGHJSONFieldListsMatchOracle(t *testing.T) {
	ghOracle := requireGHOracle(t)
	home := t.TempDir()
	requireNoGHTelemetry(t, home)
	env := []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, "xdg"),
		"GH_CONFIG_DIR=" + filepath.Join(home, "ghcfg"),
		"LC_ALL=C",
		ghTelemetryOff,
		ghNoUpdateNotifier,
	}
	const listing = "Specify one or more comma-separated fields for `--json`:\n"
	for _, cmd := range ghRoutedCommands() {
		code, _, errOut := runSubprocess(t, home, env, nil, ghOracle, cmd[0], cmd[1], "--json")
		var oracle []string
		switch {
		case exitCode(code) == exitGHError && strings.HasPrefix(string(errOut), listing) && strings.HasSuffix(string(errOut), "\n"):
			for line := range strings.SplitSeq(strings.TrimSuffix(strings.TrimPrefix(string(errOut), listing), "\n"), "\n") {
				field, ok := strings.CutPrefix(line, "  ")
				if !ok || field == "" {
					t.Fatalf("gh %s %s --json: unexpected listing line %q", cmd[0], cmd[1], line)
				}
				oracle = append(oracle, field)
			}
		case exitCode(code) == exitGHError && strings.HasPrefix(string(errOut), "unknown flag: --json\n"):
		default:
			t.Fatalf("gh %s %s --json: code=%d stderr=%q", cmd[0], cmd[1], code, errOut)
		}
		known := ghKnownJSONFields(cmd[0], cmd[1])
		if known != nil && !slices.Equal(known, oracle) {
			t.Errorf("gh %s %s --json fields:\n  bx gh: %q\n  gh:    %q", cmd[0], cmd[1], known, oracle)
		}
		if known == nil && newGHSubcommandFlagSet(cmd[0], cmd[1]).fs.Lookup("json") != nil {
			t.Errorf("gh %s %s: bx gh takes --json without gh's field list (gh's: %q)", cmd[0], cmd[1], oracle)
		}
	}
}
