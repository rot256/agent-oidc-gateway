//go:build e2e

package e2e_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/oracletools"
)

const (
	// realGitHubPTYCols matches the fixed terminal width used by both bx gh
	// and native gh 2.107.0 during side-by-side TTY reads.
	realGitHubPTYCols = 120
	// realGitHubPTYRows matches the fixed terminal height used for PTY runs.
	realGitHubPTYRows = 40
	// realGitHubPTYTermBG is the deterministic dark terminal background sent
	// in response to OSC 11 queries from lipgloss/termenv.
	realGitHubPTYTermBG = "rgb:1e1e/1e1e/1e1e"

	// canaryCleanupTimeout bounds every t.Cleanup REST/CLI recovery pass so a
	// failing cleanup can never hang the job.
	canaryCleanupTimeout = 90 * time.Second
	// canaryCleanupMaxPages bounds paginated REST listing during recovery.
	canaryCleanupMaxPages = 20
	// defaultRealGitHubGitBaseURL is the Git HTTPS base URL for live lease-checked
	// ref deletion during recovery.
	defaultRealGitHubGitBaseURL = "https://github.com"

	// maxSafeDiffLineBytes and maxSafeDiffTotalBytes cap diagnostic output so
	// large private CI logs or binary lines are never dumped verbatim.
	maxSafeDiffLineBytes  = 240
	maxSafeDiffTotalBytes = 8192

	// ghListCommandsHintText is the exact alternative guidance emitted by
	// bx gh for rule-97 unsupported subcommands (e.g. bx gh api).
	ghListCommandsHintText = `"bx gh --help" lists the commands bx gh serves`

	// cleanupManifestSchemaVersion pins the JSON schema shared between
	// TestRealGitHubE2E and scripts/cleanup-real-github-e2e.py.
	cleanupManifestSchemaVersion = 2
)

// prViewDefaultJSONFields are the fields gh 2.107.0's pr view reads for its
// text output (matching origin/agent/aog-release-3/pr-view-ci).
var prViewDefaultJSONFields = []string{
	"url", "number", "title", "state", "body", "author", "autoMergeRequest",
	"isDraft", "maintainerCanModify", "mergeable", "additions", "deletions",
	"baseRefName", "headRefName", "headRepositoryOwner", "headRepository", "isCrossRepository",
	"reviewRequests", "reviews", "assignees", "labels", "projectItems", "milestone",
	"comments", "reactionGroups", "createdAt", "statusCheckRollup",
}

// ghOutcome is how a bx gh command ended: its exit status and, when gw
// reports a Bastion error, the error's HTTP status and code.
type ghOutcome struct {
	Exit   int
	Status int
	Code   string
}

var (
	ghOrgRefused    = ghOutcome{Exit: 1, Status: http.StatusForbidden, Code: "upstream_forbidden"}
	ghChecksRefused = ghOutcome{Exit: 1, Status: http.StatusBadGateway, Code: "checks_forbidden"}
	// Exact stderr line gw prints for the missing-read:org refusal (matching
	// internal/gwclient/client.go; ghChecksRefusal is defined in
	// integration_gh_cli_test.go).
	ghOrgRefusal     = "bx gh: Bastion error (403 upstream_forbidden): GitHub refused the query: Bastion's GitHub token lacks the read:org scope that this read needs. Retrying will not help.\n"
	reGWGatewayError = regexp.MustCompile(`(?m)^bx gh: Bastion error \((\d{3}) ([a-z0-9_]+)\)`)
)

// ghOutcomeOf extracts exit code and Bastion problem status/code from a bx gh result.
func ghOutcomeOf(res commandResult) ghOutcome {
	out := ghOutcome{Exit: res.code}
	if m := reGWGatewayError.FindStringSubmatch(res.err); m != nil {
		out.Status, _ = strconv.Atoi(m[1])
		out.Code = m[2]
	}
	return out
}

// realGitHubGatewayEnv constructs a minimal explicit environment for a
// real-GitHub Bastion subprocess so it never inherits CI tokens, keys, or
// ambient overrides from the parent test process.
func realGitHubGatewayEnv(homeDir, tmpDir, combinedCAFile string) []string {
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + homeDir,
		"TMPDIR=" + tmpDir,
		"LC_ALL=C",
		"TZ=UTC",
		"SSL_CERT_FILE=" + combinedCAFile,
		"GORACE=halt_on_error=1 exitcode=66",
		"SOPS_AGE_KEY=",
		"SOPS_AGE_KEY_FILE=",
		"E2E_LOG_DIR=",
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	return env
}

// filteredParentEnv returns a copy of parentEnv with all real-GitHub secrets,
// ambient GitHub tokens, and test-harness overrides removed.
func filteredParentEnv(parentEnv []string) []string {
	out := make([]string, 0, len(parentEnv))
	for _, kv := range parentEnv {
		key, _, _ := strings.Cut(kv, "=")
		switch {
		case strings.HasPrefix(key, "GW_E2E_GITHUB_"),
			key == "GW_E2E_SIGNING_KEY",
			key == "GW_E2E_CLEANUP_MANIFEST",
			key == "GH_TOKEN",
			key == "GITHUB_TOKEN",
			key == "SOPS_AGE_KEY",
			key == "SOPS_AGE_KEY_FILE",
			key == "E2E_LOG_DIR":
			continue
		default:
			out = append(out, kv)
		}
	}
	return out
}

// allCanarySecretMarkers returns every secret value and private-key marker that
// must never appear in Bastion logs or failure diagnostics.
func allCanarySecretMarkers(envCfg realGitHubEnvConfig, extra ...string) []string {
	out := []string{
		envCfg.githubToken,
		envCfg.githubPAT,
		envCfg.githubPATNoProject,
		envCfg.githubSSHKeyPEM,
		envCfg.signingKeyPEM,
		"BEGIN OPENSSH PRIVATE KEY",
		"BEGIN PRIVATE KEY",
		"BEGIN RSA PRIVATE KEY",
		"BEGIN EC PRIVATE KEY",
		"AGE-SECRET-KEY-",
	}
	for _, s := range extra {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// runCommandWithContext executes name with an explicit ctx (never t.Context())
// so t.Cleanup callbacks still run cleanly after test failure or cancellation.
func runCommandWithContext(ctx context.Context, dir string, env []string, name string, args ...string) (commandResult, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	code := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			code = ee.ExitCode()
			err = nil
		}
	}
	return commandResult{code: code, out: stdout.String(), err: stderr.String()}, err
}

// ghCompareMode selects how ghResultsMatch compares stdout from bx gh (earlier)
// and native gh 2.107.0 (later). Exit code and stderr are ALWAYS compared raw
// byte-for-byte with zero normalization.
type ghCompareMode int

const (
	// ghCompareExact requires raw byte-for-byte equality on stdout, stderr,
	// and exit code. Used for all JSON, diffs, logs, repo/issue/pr views,
	// pr checks, and non-TTY list tables.
	ghCompareExact ghCompareMode = iota
	// ghCompareRunViewText allows ONLY line index 2 ("Triggered via <event>
	// <relative_time>" after the leading blank line on index 0 and run title
	// header on index 1, matching cmd/bx/gh_render_extra.go renderRunViewSummary)
	// to progress forward by at most one ghFuzzyAgo bucket. Every job line and
	// completed duration stays raw byte-for-byte exact.
	ghCompareRunViewText
	// ghCompareTTYListTable allows ONLY the trailing dim relative-time cell of
	// TTY list data rows to progress forward by at most one ghFuzzyAgo bucket.
	// Every other column (title, ID, completed duration) stays raw exact.
	ghCompareTTYListTable
)

const ghFuzzyAgoPattern = `less than a minute ago|about \d+ (?:minute|hour|day|month|year)s? ago`

var (
	reRunViewTriggerHeader = regexp.MustCompile(`^(Triggered via [A-Za-z0-9_-]+ )(` + ghFuzzyAgoPattern + `)$`)
	reTTYTrailingAgeCell   = regexp.MustCompile(`^(.*  \x1b\[(?:0;90|38;5;242)m)(` + ghFuzzyAgoPattern + `)(\x1b\[0m)$`)
	reFuzzyAgoUnit         = regexp.MustCompile(`^about (\d+) (minute|hour|day|month|year)s? ago$`)
	reURLWithQuery         = regexp.MustCompile(`https?://[^\s"'<>?#]+\?[^\s"'<>]+`)
)

// isForwardAdjacentRelativeTime reports whether earlier (bx gh, run first) and
// later (native gh, run second) are identical ghFuzzyAgo strings or represent
// a single forward bucket transition matching cmd/bx/gh_render_extra.go
// ghFuzzyAgo (switches at 60s, 60m, 24h, 30d, 365d). Backward transitions and
// non-adjacent jumps are rejected.
func isForwardAdjacentRelativeTime(earlier, later string) bool {
	if earlier == later {
		return true
	}
	return isNextRelativeTime(earlier, later)
}

func isNextRelativeTime(earlier, later string) bool {
	if earlier == "less than a minute ago" {
		return later == "about 1 minute ago"
	}
	eUnit, eVal, okE := parseFuzzyAgo(earlier)
	lUnit, lVal, okL := parseFuzzyAgo(later)
	if !okE || !okL || eVal <= 0 || lVal <= 0 {
		return false
	}
	switch eUnit {
	case "minute":
		if lUnit == "minute" {
			return eVal <= 58 && lVal == eVal+1
		}
		return eVal == 59 && lUnit == "hour" && lVal == 1
	case "hour":
		if lUnit == "hour" {
			return eVal <= 22 && lVal == eVal+1
		}
		return eVal == 23 && lUnit == "day" && lVal == 1
	case "day":
		if lUnit == "day" {
			return eVal <= 28 && lVal == eVal+1
		}
		// ghFuzzyAgo switches at 30*24h: max day is 29, then 30d -> 1 month.
		return eVal == 29 && lUnit == "month" && lVal == 1
	case "month":
		if lUnit == "month" {
			return eVal <= 11 && lVal == eVal+1
		}
		// ghFuzzyAgo switches at 365*24h: int(364/30) == 12 months -> 1 year.
		return eVal == 12 && lUnit == "year" && lVal == 1
	case "year":
		return lUnit == "year" && lVal == eVal+1
	default:
		return false
	}
}

func parseFuzzyAgo(s string) (unit string, n int, ok bool) {
	m := reFuzzyAgoUnit.FindStringSubmatch(s)
	if m == nil {
		return "", 0, false
	}
	v, err := strconv.Atoi(m[1])
	if err != nil {
		return "", 0, false
	}
	// Reject ungrammatical singular/plural mismatches that ghFuzzyAgo never emits.
	if (v == 1 && strings.Contains(s, m[2]+"s ago")) || (v != 1 && !strings.Contains(s, m[2]+"s ago")) {
		return "", 0, false
	}
	return m[2], v, true
}

// ghResultsMatch compares want (native gh, run second) and got (bx gh, run
// first) under mode. Exit code and stderr must always match raw byte-for-byte.
func ghResultsMatch(want, got commandResult, mode ghCompareMode) bool {
	if want.code != got.code || want.err != got.err {
		return false
	}
	if want.out == got.out {
		return true
	}
	if mode == ghCompareExact {
		return false
	}
	wantLines := strings.Split(want.out, "\n")
	gotLines := strings.Split(got.out, "\n")
	if len(wantLines) != len(gotLines) {
		return false
	}
	for i := range wantLines {
		if wantLines[i] == gotLines[i] {
			continue
		}
		if !ghLineMatchesMode(i, wantLines, gotLines, mode) {
			return false
		}
	}
	return true
}

// isRunViewLeadingLine reports whether line 0 of run view output is empty
// (pipe mode) or contains only terminal OSC 11 / CSI 6n background probes
// emitted before renderRunViewSummary's leading newline (TTY mode).
func isRunViewLeadingLine(line string) bool {
	s := strings.ReplaceAll(line, "\x1b]11;?\x1b\\", "")
	s = strings.ReplaceAll(s, "\x1b]11;?\a", "")
	s = strings.ReplaceAll(s, "\x1b[6n", "")
	return s == ""
}

func ghLineMatchesMode(lineIdx int, wantLines, gotLines []string, mode ghCompareMode) bool {
	wantLine, gotLine := wantLines[lineIdx], gotLines[lineIdx]
	switch mode {
	case ghCompareRunViewText:
		// renderRunViewSummary (cmd/bx/gh_render_extra.go) and native gh run
		// view emit a leading newline (index 0 empty in pipe mode, or only
		// OSC 11 / CSI 6n terminal queries in TTY mode), the run title header
		// (index 1 != ""), and "Triggered via <event> <relative_time>" on
		// line index 2, followed by a blank line (index 3 == "").
		if lineIdx != 2 || len(wantLines) <= 3 || !isRunViewLeadingLine(wantLines[0]) || wantLines[1] == "" || wantLines[3] != "" {
			return false
		}
		wm := reRunViewTriggerHeader.FindStringSubmatch(wantLine)
		gm := reRunViewTriggerHeader.FindStringSubmatch(gotLine)
		return wm != nil && gm != nil && wm[1] == gm[1] && isForwardAdjacentRelativeTime(gm[2], wm[2])
	case ghCompareTTYListTable:
		wm := reTTYTrailingAgeCell.FindStringSubmatch(wantLine)
		gm := reTTYTrailingAgeCell.FindStringSubmatch(gotLine)
		return wm != nil && gm != nil && wm[1] == gm[1] && wm[3] == gm[3] && isForwardAdjacentRelativeTime(gm[2], wm[2])
	default:
		return false
	}
}

// redactURLQueries strips query strings from URLs so signed download links in
// diagnostics are never written to CI logs.
func redactURLQueries(s string) string {
	return reURLWithQuery.ReplaceAllStringFunc(s, func(raw string) string {
		base, _, _ := strings.Cut(raw, "?")
		return base + "?<redacted-query>"
	})
}

func truncateForDiff(s string) string {
	if len(s) <= maxSafeDiffLineBytes {
		return s
	}
	return s[:maxSafeDiffLineBytes] + fmt.Sprintf("... (%d bytes truncated)", len(s)-maxSafeDiffLineBytes)
}

// formatSafeStreamDiff renders a bounded, secret-guarded line-by-line diff
// between want (native gh) and got (bx gh). If either stream contains any
// secret in secrets, raw text is withheld completely.
func formatSafeStreamDiff(label, want, got string, secrets []string) string {
	if logLeaksSecret(want, secrets) || logLeaksSecret(got, secrets) {
		firstLine := firstDifferingLine(want, got)
		return fmt.Sprintf("--- native gh (%s, %d bytes) [withheld: contains secret material]\n+++ bx gh     (%s, %d bytes) [withheld: contains secret material]\nfirst differing line: L%d\n",
			label, len(want), label, len(got), firstLine)
	}
	rawWantLines := strings.Split(want, "\n")
	rawGotLines := strings.Split(got, "\n")
	maxLines := max(len(rawWantLines), len(rawGotLines))
	var b strings.Builder
	fmt.Fprintf(&b, "--- native gh (%s, %d bytes)\n+++ bx gh     (%s, %d bytes)\n", label, len(want), label, len(got))
	hasEscape := func(s string) bool {
		return strings.ContainsAny(s, "\x1b\r\t")
	}
	shown := 0
	const maxDiffLines = 40
	for i := 0; i < maxLines; i++ {
		var wRaw, gRaw string
		wOK := i < len(rawWantLines)
		gOK := i < len(rawGotLines)
		if wOK {
			wRaw = rawWantLines[i]
		}
		if gOK {
			gRaw = rawGotLines[i]
		}
		if wOK && gOK && wRaw == gRaw {
			continue
		}
		if shown >= maxDiffLines || b.Len() >= maxSafeDiffTotalBytes {
			fmt.Fprintf(&b, "... (%d more line(s) omitted)\n", maxLines-i)
			break
		}
		shown++
		wLine := redactURLQueries(wRaw)
		gLine := redactURLQueries(gRaw)
		quote := hasEscape(wLine) || hasEscape(gLine)
		wDisp := truncateForDiff(wLine)
		gDisp := truncateForDiff(gLine)
		if wOK {
			if quote {
				fmt.Fprintf(&b, "-L%d: %q\n", i+1, wDisp)
			} else {
				fmt.Fprintf(&b, "-L%d: %s\n", i+1, wDisp)
			}
		}
		if gOK {
			if quote {
				fmt.Fprintf(&b, "+L%d: %q\n", i+1, gDisp)
			} else {
				fmt.Fprintf(&b, "+L%d: %s\n", i+1, gDisp)
			}
		}
	}
	return b.String()
}

func firstDifferingLine(want, got string) int {
	wl := strings.Split(want, "\n")
	gl := strings.Split(got, "\n")
	n := max(len(wl), len(gl))
	for i := 0; i < n; i++ {
		if i >= len(wl) || i >= len(gl) || wl[i] != gl[i] {
			return i + 1
		}
	}
	return 1
}

func formatSafeCommandDiff(want, got commandResult, secrets []string) string {
	var b strings.Builder
	if want.code != got.code {
		fmt.Fprintf(&b, "exit code: native gh=%d, bx gh=%d\n", want.code, got.code)
	}
	if want.out != got.out {
		b.WriteString(formatSafeStreamDiff("stdout", want.out, got.out, secrets))
	}
	if want.err != got.err {
		b.WriteString(formatSafeStreamDiff("stderr", want.err, got.err, secrets))
	}
	return b.String()
}

// formatSafeOutput returns a bounded, secret-guarded representation of raw
// output for failure diagnostics.
func formatSafeOutput(raw string, secrets []string) string {
	if logLeaksSecret(raw, secrets) {
		return fmt.Sprintf("<withheld: contains secret material; %d bytes>", len(raw))
	}
	redacted := redactURLQueries(raw)
	lines := strings.Split(redacted, "\n")
	var b strings.Builder
	for i, line := range lines {
		if i > 0 {
			b.WriteByte('\n')
		}
		seg := truncateForDiff(line)
		if b.Len()+len(seg) > maxSafeDiffTotalBytes {
			rem := maxSafeDiffTotalBytes - b.Len()
			if rem > 0 {
				b.WriteString(seg[:rem])
			}
			fmt.Fprintf(&b, "\n... (%d bytes truncated)", len(redacted)-b.Len())
			break
		}
		b.WriteString(seg)
	}
	return b.String()
}

// verifyRealGitHubGHOracle checks that oraclePath is an absolute path to the
// pinned gh version declared in scripts/oracle-tools.json using an isolated
// environment with no tokens and telemetry disabled.
func verifyRealGitHubGHOracle(t *testing.T, oraclePath string) {
	t.Helper()
	if oraclePath == "" || !filepath.IsAbs(oraclePath) {
		t.Fatalf("step setup: GW_GH_ORACLE must be an absolute path (got %q)", oraclePath)
	}
	tool, versionRe := oracletools.MustTool(t, "gh")
	home := t.TempDir()
	res := runCommand(t, home, []string{
		"PATH=" + filepath.Dir(oraclePath) + string(os.PathListSeparator) + "/usr/bin:/bin",
		"HOME=" + home,
		"TMPDIR=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, "config"),
		"XDG_STATE_HOME=" + filepath.Join(home, "state"),
		"XDG_DATA_HOME=" + filepath.Join(home, "data"),
		"GH_CONFIG_DIR=" + filepath.Join(home, "gh-config"),
		"GH_PROMPT_DISABLED=1",
		"GH_TELEMETRY=disabled",
		"GH_NO_UPDATE_NOTIFIER=1",
		"LC_ALL=C",
		"TZ=UTC",
	}, oraclePath, "--version")
	firstLine, _, _ := strings.Cut(res.out, "\n")
	if res.code != 0 {
		t.Fatalf("step setup: GW_GH_ORACLE (%s) --version exited %d: %s", oraclePath, res.code, strings.TrimSpace(res.err))
	}
	if !versionRe.MatchString(firstLine) {
		t.Fatalf("step setup: GW_GH_ORACLE (%s) version %q does not match pinned %s %s (%q)",
			oraclePath, strings.TrimSpace(firstLine), tool.Name, tool.Version, tool.VersionRegex)
	}
}

// serveRealGitHubTestTerminal reads PTY master output while answering OSC 11
// background color queries and CSI 6n cursor position queries in order (as
// cmd/bx/gh_theme_test.go serveTestTerminal does) so lipgloss/termenv produce
// identical ANSI output for bx gh and native gh 2.107.0 without blocking on
// unacknowledged terminal queries.
func serveRealGitHubTestTerminal(ptm *os.File, background string) []byte {
	const (
		oscST  = "\x1b]11;?\x1b\\"
		oscBEL = "\x1b]11;?\a"
		cpr    = "\x1b[6n"
	)
	var out []byte
	scanned := 0
	buf := make([]byte, 4096)
	for {
		n, err := ptm.Read(buf)
		if n > 0 {
			out = append(out, buf[:n]...)
			for {
				rest := string(out[scanned:])
				iST, iBEL, iCPR := strings.Index(rest, oscST), strings.Index(rest, oscBEL), strings.Index(rest, cpr)
				nextIdx, kind := -1, ""
				for _, cand := range []struct {
					idx  int
					kind string
				}{{iST, oscST}, {iBEL, oscBEL}, {iCPR, cpr}} {
					if cand.idx >= 0 && (nextIdx < 0 || cand.idx < nextIdx) {
						nextIdx, kind = cand.idx, cand.kind
					}
				}
				if nextIdx < 0 {
					scanned = max(scanned, len(out)-len(oscST)+1)
					break
				}
				switch kind {
				case oscST, oscBEL:
					_, _ = ptm.WriteString("\x1b]11;" + background + "\x1b\\")
				case cpr:
					_, _ = ptm.WriteString("\x1b[1;1R")
				}
				scanned += nextIdx + len(kind)
			}
		}
		if err != nil {
			break
		}
	}
	return out
}

// runCommandRealGitHubPTY runs name on a fresh PTY sized to realGitHubPTYRows
// x realGitHubPTYCols with ONLCR cleared and stderr on a pipe (so native gh
// emits no progress spinner on stderr).
func runCommandRealGitHubPTY(t *testing.T, dir string, env []string, name string, args ...string) commandResult {
	t.Helper()
	fd, err := unix.Open("/dev/ptmx", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatalf("open /dev/ptmx: %v", err)
	}
	ptm := os.NewFile(uintptr(fd), "ptmx")
	defer ptm.Close()
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatalf("unlockpt: %v", err)
	}
	n, err := unix.IoctlGetInt(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatalf("TIOCGPTN: %v", err)
	}
	pts, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|unix.O_NOCTTY, 0)
	if err != nil {
		t.Fatalf("open pts: %v", err)
	}
	if err := unix.IoctlSetWinsize(int(pts.Fd()), unix.TIOCSWINSZ, &unix.Winsize{
		Row: realGitHubPTYRows,
		Col: realGitHubPTYCols,
	}); err != nil {
		_ = pts.Close()
		t.Fatalf("TIOCSWINSZ: %v", err)
	}
	if termios, tErr := unix.IoctlGetTermios(int(pts.Fd()), unix.TCGETS); tErr == nil {
		termios.Oflag &^= unix.ONLCR
		_ = unix.IoctlSetTermios(int(pts.Fd()), unix.TCSETS, termios)
	}

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin = pts
	cmd.Stdout = pts
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true, Ctty: 0}
	cmd.WaitDelay = 3 * time.Second
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}

	if err := cmd.Start(); err != nil {
		pts.Close()
		t.Fatalf("start %s in PTY: %v", name, err)
	}
	_ = pts.Close()

	done := make(chan []byte, 1)
	go func() {
		done <- serveRealGitHubTestTerminal(ptm, realGitHubPTYTermBG)
	}()

	waitErr := cmd.Wait()
	var stdout []byte
	select {
	case stdout = <-done:
	case <-time.After(5 * time.Second):
		_ = ptm.Close()
		t.Fatalf("timed out draining PTY for %s %v", name, args)
	}

	code := 0
	if waitErr != nil {
		if ee, ok := waitErr.(*exec.ExitError); ok {
			code = ee.ExitCode()
		} else {
			t.Fatalf("wait %s %v in PTY: %v", name, args, waitErr)
		}
	}
	return commandResult{
		code: code,
		out:  strings.ReplaceAll(string(stdout), "\r\n", "\n"),
		err:  stderr.String(),
	}
}

// ghReadOracle executes a gh read command through both bx gh (through the
// Bastion, with the native-gh stub tripwire first on PATH) and native gh
// 2.107.0 (with the same GitHub token), then compares exit code, stdout, and
// stderr under an explicit ghCompareMode with secret-guarded failure reporting.
type ghReadOracle struct {
	gwBin       string
	gwEnv       []string
	ghOracleBin string
	ghEnv       []string
	secrets     []string
	recorded    *[]string
}

func (o ghReadOracle) record(step string) {
	if o.recorded != nil {
		*o.recorded = append(*o.recorded, step)
	}
}

func (o ghReadOracle) envWithTerm(base []string, tty bool) []string {
	term := "dumb"
	if tty {
		term = "xterm-256color"
	}
	out := make([]string, 0, len(base)+2)
	for _, kv := range base {
		if strings.HasPrefix(kv, "TERM=") || strings.HasPrefix(kv, "COLUMNS=") {
			continue
		}
		out = append(out, kv)
	}
	return append(out, "TERM="+term, "COLUMNS="+strconv.Itoa(realGitHubPTYCols))
}

func (o ghReadOracle) runBoth(t *testing.T, step, dir string, tty bool, args ...string) (gwRes, nativeRes commandResult) {
	t.Helper()
	o.record(step)
	gwArgs := append([]string{"gh"}, args...)
	gwEnv := o.envWithTerm(o.gwEnv, tty)
	ghEnv := o.envWithTerm(o.ghEnv, tty)
	if tty {
		gwRes = runCommandRealGitHubPTY(t, dir, gwEnv, o.gwBin, gwArgs...)
		nativeRes = runCommandRealGitHubPTY(t, dir, ghEnv, o.ghOracleBin, args...)
	} else {
		gwRes = runCommand(t, dir, gwEnv, o.gwBin, gwArgs...)
		nativeRes = runCommand(t, dir, ghEnv, o.ghOracleBin, args...)
	}
	if gwRes.code == nativeGHStubExit {
		t.Fatalf("step %s: bx gh %v delegated to native gh stub\nstderr:\n%s", step, args, formatSafeOutput(gwRes.err, o.secrets))
	}
	return gwRes, nativeRes
}

// compareMode runs args in pipe or PTY mode through both bx gh and native gh
// and fails t with a secret-guarded, bounded diff if they diverge under mode.
func (o ghReadOracle) compareMode(t *testing.T, step, dir string, tty bool, mode ghCompareMode, args ...string) commandResult {
	t.Helper()
	gwRes, nativeRes := o.runBoth(t, step, dir, tty, args...)
	if !ghResultsMatch(nativeRes, gwRes, mode) {
		streamMode := "pipe"
		if tty {
			streamMode = "tty"
		}
		t.Fatalf("step %s (%s): bx gh %v diverged from native gh 2.107.0:\n%s",
			step, streamMode, args, formatSafeCommandDiff(nativeRes, gwRes, o.secrets))
	}
	return gwRes
}

// compare compares raw byte-for-byte (ghCompareExact).
func (o ghReadOracle) compare(t *testing.T, step, dir string, tty bool, args ...string) commandResult {
	t.Helper()
	return o.compareMode(t, step, dir, tty, ghCompareExact, args...)
}

// compareSuccessMode requires exit 0 and equality under mode.
func (o ghReadOracle) compareSuccessMode(t *testing.T, step, dir string, tty bool, mode ghCompareMode, args ...string) commandResult {
	t.Helper()
	res := o.compareMode(t, step, dir, tty, mode, args...)
	if res.code != 0 {
		t.Fatalf("step %s: bx gh %v and native gh both exited %d, want 0\nstdout:\n%s\nstderr:\n%s",
			step, args, res.code, formatSafeOutput(res.out, o.secrets), formatSafeOutput(res.err, o.secrets))
	}
	return res
}

// compareSuccess requires exit 0 and raw byte-for-byte equality.
func (o ghReadOracle) compareSuccess(t *testing.T, step, dir string, tty bool, args ...string) commandResult {
	t.Helper()
	return o.compareSuccessMode(t, step, dir, tty, ghCompareExact, args...)
}

// compareJSON requires exit 0, raw byte-for-byte equality (no normalization),
// and valid JSON unmarshaling into out.
func (o ghReadOracle) compareJSON(t *testing.T, step, dir string, out any, args ...string) commandResult {
	t.Helper()
	res := o.compareSuccess(t, step, dir, false, args...)
	if out != nil {
		if err := json.Unmarshal([]byte(res.out), out); err != nil {
			t.Fatalf("step %s: decode bx gh %v JSON: %v\n%s", step, args, err, formatSafeOutput(res.out, o.secrets))
		}
	}
	return res
}

// comparePipeAndTTY compares a command in pipe mode under pipeMode and TTY
// mode under ttyMode, requiring exit 0 in both, and returns the pipe result.
func (o ghReadOracle) comparePipeAndTTY(t *testing.T, step, dir string, pipeMode, ttyMode ghCompareMode, args ...string) commandResult {
	t.Helper()
	pipeRes := o.compareSuccessMode(t, step+"-pipe", dir, false, pipeMode, args...)
	o.compareSuccessMode(t, step+"-tty", dir, true, ttyMode, args...)
	return pipeRes
}

// compareRunLogStable collects both bx gh and native gh `run view --log`
// outputs alongside before/after step-log archive probes. If GitHub drops
// per-step files mid-pair (before != after), it retries once on the stable
// archive; when stable, it enforces exact byte-for-byte equality without
// printing raw private CI log contents on failure.
func compareRunLogStable(
	t *testing.T,
	oracle ghReadOracle,
	sampleStepLogs func() (bool, error),
	stepNames []string,
	dir, runID, repoSlug string,
) {
	t.Helper()
	if err := compareRunLogStableErr(t, oracle, sampleStepLogs, stepNames, dir, runID, repoSlug); err != nil {
		t.Fatal(err)
	}
}

func compareRunLogStableErr(
	t *testing.T,
	oracle ghReadOracle,
	sampleStepLogs func() (bool, error),
	stepNames []string,
	dir, runID, repoSlug string,
) error {
	t.Helper()
	const maxAttempts = 2
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		before, err := sampleStepLogs()
		if err != nil {
			return fmt.Errorf("step run-log: sample archive before: %w", err)
		}
		gwRes, nativeRes := oracle.runBoth(t, "run-view-log", dir, false, "run", "view", runID, "-R", repoSlug, "--log")
		after, err := sampleStepLogs()
		if err != nil {
			return fmt.Errorf("step run-log: sample archive after: %w", err)
		}
		if before != after {
			if attempt < maxAttempts {
				t.Logf("step run-log: log archive transitioned per-step=%v -> %v during comparison; retrying on stable archive", before, after)
				continue
			}
			return fmt.Errorf("step run-log: log archive did not stabilize after %d attempts (%v -> %v)", maxAttempts, before, after)
		}
		if gwRes.code != 0 || nativeRes.code != 0 || gwRes.err != nativeRes.err || gwRes.out != nativeRes.out {
			return fmt.Errorf("step run-log: bx gh run view %s --log diverged from native gh (stable per-step=%v): gw(code=%d, stdout=%dB/%d lines) native(code=%d, stdout=%dB/%d lines) first differing stdout line=L%d\n%s",
				runID, before,
				gwRes.code, len(gwRes.out), strings.Count(gwRes.out, "\n"),
				nativeRes.code, len(nativeRes.out), strings.Count(nativeRes.out, "\n"),
				firstDifferingLine(nativeRes.out, gwRes.out),
				formatSafeStreamDiff("stderr", nativeRes.err, gwRes.err, oracle.secrets),
			)
		}
		if err := checkProbeRunLog(gwRes.out, before, stepNames); err != nil {
			return fmt.Errorf("step run-log: bx gh run view %s --log failed shape check (per-step=%v): %w (stdout=%dB)", runID, before, err, len(gwRes.out))
		}
		return nil
	}
	return fmt.Errorf("step run-log: exhausted %d attempts", maxAttempts)
}

// checkGHUnsupportedRefusal validates the exact rule-97 unsupported-command
// refusal format emitted by bx gh (never delegating to native gh stub exit 97
// and never accepting an unrelated startup or Bastion error).
func checkGHUnsupportedRefusal(res commandResult, wantWhat, wantInstead string) error {
	if res.code == nativeGHStubExit {
		return fmt.Errorf("delegated to native gh stub (exit %d)", nativeGHStubExit)
	}
	wantErr := fmt.Sprintf("bx gh: %s is not supported through Bastion; %s\n", wantWhat, wantInstead)
	if res.code != 1 || res.out != "" || res.err != wantErr {
		return fmt.Errorf("got exit %d stdout=%q stderr=%q, want exit 1 empty stdout and exact stderr %q",
			res.code, res.out, res.err, wantErr)
	}
	return nil
}

type nativeChecksDenialKind string

const (
	nativeChecksDenialPRView   nativeChecksDenialKind = "pr-view"
	nativeChecksDenialPRChecks nativeChecksDenialKind = "pr-checks"
	nativeChecksDenialPRList   nativeChecksDenialKind = "pr-list"
)

type nativeChecksDenialSpec struct {
	kind          nativeChecksDenialKind
	repoSlug      string
	headSHA       string
	expectedCount int
}

// checkNativeChecksDenied validates that native gh 2.107.0 failed with one of
// the exact complete pinned diagnostics for spec, preserving line boundaries,
// whitespace, multiplicity, target repository, and probe commit SHA.
func checkNativeChecksDenied(res commandResult, spec nativeChecksDenialSpec) error {
	if res.code != 1 || res.out != "" {
		return fmt.Errorf("native gh checks denial: got exit %d stdout=%dB, want exit 1 with empty stdout", res.code, len(res.out))
	}
	if !strings.HasSuffix(res.err, "\n") {
		return fmt.Errorf("native gh checks denial: stderr %q missing trailing newline", truncateForDiff(res.err))
	}
	line := strings.TrimSuffix(res.err, "\n")
	if line == "" || strings.Contains(line, "\n") {
		return fmt.Errorf("native gh checks denial: want exactly 1 diagnostic line without extra blank lines, got %q", truncateForDiff(res.err))
	}

	prViewExactLines := []string{
		"GraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup.nodes.0.commit.statusCheckRollup)",
		"GraphQL: Resource not accessible by personal access token (repository.pullRequest.commits.nodes.0.commit.statusCheckRollup)",
		"GraphQL: Resource not accessible by personal access token (repository.pullRequest.statusCheckRollup)",
	}

	switch spec.kind {
	case nativeChecksDenialPRView:
		if slices.Contains(prViewExactLines, line) {
			return nil
		}
		return fmt.Errorf("native gh checks denial (pr-view): stderr %q does not match pinned pr-view GraphQL checks denial", truncateForDiff(line))

	case nativeChecksDenialPRChecks:
		if slices.Contains(prViewExactLines, line) {
			return nil
		}
		if spec.repoSlug != "" && spec.headSHA != "" {
			wantREST := fmt.Sprintf("HTTP 403: Resource not accessible by personal access token (https://api.github.com/repos/%s/commits/%s/check-runs)", spec.repoSlug, spec.headSHA)
			if line == wantREST {
				return nil
			}
		}
		return fmt.Errorf("native gh checks denial (pr-checks): stderr %q does not match pinned pr-checks GraphQL or REST (%s@%s) denial", truncateForDiff(line), spec.repoSlug, spec.headSHA)

	case nativeChecksDenialPRList:
		if spec.expectedCount <= 0 {
			return fmt.Errorf("native gh checks denial (pr-list): expectedCount must be positive, got %d", spec.expectedCount)
		}
		rest, ok := strings.CutPrefix(line, "GraphQL: ")
		if !ok || rest == "" {
			return fmt.Errorf("native gh checks denial (pr-list): stderr %q does not start with GraphQL:", truncateForDiff(line))
		}
		clauses := strings.Split(rest, ", ")
		if len(clauses) != spec.expectedCount {
			return fmt.Errorf("native gh checks denial (pr-list): got %d clause(s), want exactly %d (%q)", len(clauses), spec.expectedCount, truncateForDiff(line))
		}
		for _, tmpl := range []string{
			"Resource not accessible by personal access token (repository.pullRequests.nodes.%d.statusCheckRollup.nodes.0.commit.statusCheckRollup)",
			"Resource not accessible by personal access token (repository.pullRequests.nodes.%d.commits.nodes.0.commit.statusCheckRollup)",
		} {
			matched := true
			for i, clause := range clauses {
				if clause != fmt.Sprintf(tmpl, i) {
					matched = false
					break
				}
			}
			if matched {
				return nil
			}
		}
		return fmt.Errorf("native gh checks denial (pr-list): stderr %q does not match pinned sequential pullRequests.nodes.0..%d checks denial", truncateForDiff(line), spec.expectedCount-1)

	default:
		return fmt.Errorf("native gh checks denial: unknown spec kind %q", spec.kind)
	}
}

// checkNativeOrgDenied validates that native gh 2.107.0 failed with the exact
// complete pinned GraphQL INSUFFICIENT_SCOPES diagnostic for the limited
// classic PAT (documented granted scopes repo and workflow only — never
// read:org) on Team 'slug'/'name' fields, preserving line boundaries,
// whitespace, and field multiplicity (at most once per field).
func checkNativeOrgDenied(res commandResult) error {
	if res.code != 1 || res.out != "" {
		return fmt.Errorf("native gh read:org denial: got exit %d stdout=%dB, want exit 1 with empty stdout", res.code, len(res.out))
	}
	if !strings.HasSuffix(res.err, "\n") {
		return fmt.Errorf("native gh read:org denial: stderr %q missing trailing newline", truncateForDiff(res.err))
	}
	line := strings.TrimSuffix(res.err, "\n")
	if line == "" || strings.Contains(line, "\n") {
		return fmt.Errorf("native gh read:org denial: want exactly 1 diagnostic line without extra blank lines, got %q", truncateForDiff(res.err))
	}

	clauseFor := func(field, reqScopes, grantedScopes string) string {
		return fmt.Sprintf(
			"Your token has not been granted the required scopes to execute this query. The '%s' field requires one of the following scopes: [%s], but your token has only been granted the: [%s] scopes. Please modify your token's scopes at: https://github.com/settings/tokens.",
			field, reqScopes, grantedScopes,
		)
	}
	reqVariants := []string{"'read:org', 'read:discussion'", "'read:org'"}
	grantedVariants := []string{"'repo', 'workflow'", "'workflow', 'repo'"}
	for _, req := range reqVariants {
		for _, granted := range grantedVariants {
			slugC := clauseFor("slug", req, granted)
			nameC := clauseFor("name", req, granted)
			for _, exact := range []string{
				"GraphQL: " + slugC,
				"GraphQL: " + nameC,
				"GraphQL: " + slugC + ", " + nameC,
				"GraphQL: " + nameC + ", " + slugC,
			} {
				if line == exact {
					return nil
				}
			}
		}
	}
	return fmt.Errorf("native gh read:org denial: stderr %q does not match pinned gh read:org INSUFFICIENT_SCOPES diagnostic for ['repo', 'workflow']", truncateForDiff(line))
}

// checkProjectsRefusal validates that a project write refusal carries an
// authentic project/scope/permission denial rather than an unrelated error.
func checkProjectsRefusal(res commandResult, label string) error {
	if res.code == nativeGHStubExit {
		return fmt.Errorf("%s: delegated to native gh stub", label)
	}
	if res.code == 0 || res.out != "" {
		return fmt.Errorf("%s: got exit %d stdout=%dB, want nonzero exit with empty stdout", label, res.code, len(res.out))
	}
	lower := strings.ToLower(res.err)
	hasDenial := strings.Contains(lower, "upstream_forbidden") ||
		strings.Contains(lower, "required scopes") ||
		strings.Contains(lower, "insufficient_scopes") ||
		strings.Contains(lower, "resource not accessible by personal access token") ||
		strings.Contains(lower, "forbidden")
	hasProjectCtx := strings.Contains(lower, "project") ||
		strings.Contains(lower, "addprojectv2") ||
		strings.Contains(lower, "personal access token")
	if !hasDenial || !hasProjectCtx {
		return fmt.Errorf("%s: stderr %q does not name a project/scope permission refusal", label, truncateForDiff(res.err))
	}
	return nil
}

// inspectTokenOAuthScopes queries GET /repos/<owner>/<repo> with token and
// returns the normalized sorted X-OAuth-Scopes header values and whether the
// header was present (classic PATs send X-OAuth-Scopes; fine-grained PATs do not).
func inspectTokenOAuthScopes(ctx context.Context, client *http.Client, apiBaseURL, token, repoSlug string) (scopes []string, hasHeader bool, err error) {
	owner, repo, ok := strings.Cut(repoSlug, "/")
	if !ok {
		return nil, false, fmt.Errorf("invalid repo slug %q", repoSlug)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet,
		strings.TrimRight(apiBaseURL, "/")+"/repos/"+url.PathEscape(owner)+"/"+url.PathEscape(repo), nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("inspect token scopes on %s: network error", repoSlug)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if wait, limited := githubpolicy.RateLimitWait(resp.StatusCode, resp.Header, time.Now()); limited {
		return nil, false, fmt.Errorf("inspect token scopes on %s: %w", repoSlug, &githubpolicy.RateLimitError{RetryAfter: wait})
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, fmt.Errorf("inspect token scopes on %s: HTTP %d", repoSlug, resp.StatusCode)
	}
	vals, present := resp.Header[http.CanonicalHeaderKey("X-OAuth-Scopes")]
	if !present {
		return nil, false, nil
	}
	var out []string
	for _, raw := range vals {
		for _, part := range strings.Split(raw, ",") {
			if s := strings.TrimSpace(part); s != "" {
				out = append(out, s)
			}
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	return out, true, nil
}

func scopesHaveOrg(scopes []string) bool {
	return slices.Contains(scopes, "read:org") || slices.Contains(scopes, "write:org") || slices.Contains(scopes, "admin:org")
}

// verifyRealGitHubTokenProfiles validates all three token slots BEFORE any
// writes occur so swapped, duplicated, or mis-scoped tokens fail immediately
// without mutating the canary repository. Rate-limit 403s are treated as
// errors via githubpolicy.RateLimitWait, never as missing checks access.
func verifyRealGitHubTokenProfiles(ctx context.Context, client *http.Client, apiBaseURL, repoSlug, headSHA, fineGrained, classicBroad, classicNoProject string) error {
	if strings.TrimSpace(headSHA) == "" {
		return fmt.Errorf("default branch head SHA is empty; cannot verify token checks capability")
	}
	if fineGrained == classicBroad || fineGrained == classicNoProject || classicBroad == classicNoProject {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN, GW_E2E_GITHUB_PAT, and GW_E2E_GITHUB_PAT_NOPROJECT must be three distinct tokens")
	}

	// 1. Fine-grained token: no X-OAuth-Scopes header and cannot read checks.
	fgScopes, fgHasHeader, err := inspectTokenOAuthScopes(ctx, client, apiBaseURL, fineGrained, repoSlug)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN preflight: %w", err)
	}
	if fgHasHeader {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN sent X-OAuth-Scopes=%q; want a fine-grained PAT (not a classic PAT)", strings.Join(fgScopes, ", "))
	}
	fgChecks, err := tokenReadsChecks(ctx, client, apiBaseURL, fineGrained, repoSlug, headSHA)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN checks probe: %w", err)
	}
	if fgChecks {
		return fmt.Errorf("GW_E2E_GITHUB_TOKEN unexpectedly read check runs; want a fine-grained PAT without checks:read")
	}

	// 2. Broad classic PAT: repo + workflow + project (write) + org scope, and reads checks.
	broadScopes, broadHasHeader, err := inspectTokenOAuthScopes(ctx, client, apiBaseURL, classicBroad, repoSlug)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_PAT preflight: %w", err)
	}
	if !broadHasHeader {
		return fmt.Errorf("GW_E2E_GITHUB_PAT did not send X-OAuth-Scopes; want a classic PAT")
	}
	if !slices.Contains(broadScopes, "repo") || !slices.Contains(broadScopes, "workflow") || !slices.Contains(broadScopes, "project") || !scopesHaveOrg(broadScopes) {
		return fmt.Errorf("GW_E2E_GITHUB_PAT scopes %q must include repo, workflow, project, and read:org (or write:org/admin:org)", broadScopes)
	}
	broadChecks, err := tokenReadsChecks(ctx, client, apiBaseURL, classicBroad, repoSlug, headSHA)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_PAT checks probe: %w", err)
	}
	if !broadChecks {
		return fmt.Errorf("GW_E2E_GITHUB_PAT cannot read check runs; want a classic PAT with repo scope")
	}

	// 3. Limited classic PAT (no project, no read:org): exact normalized scopes ["repo", "workflow"] only, and reads checks.
	npScopes, npHasHeader, err := inspectTokenOAuthScopes(ctx, client, apiBaseURL, classicNoProject, repoSlug)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_PAT_NOPROJECT preflight: %w", err)
	}
	if !npHasHeader {
		return fmt.Errorf("GW_E2E_GITHUB_PAT_NOPROJECT did not send X-OAuth-Scopes; want a classic PAT")
	}
	wantNPScopes := []string{"repo", "workflow"}
	if !slices.Equal(npScopes, wantNPScopes) {
		return fmt.Errorf("GW_E2E_GITHUB_PAT_NOPROJECT scopes %q must equal %q (repo and workflow only)", npScopes, wantNPScopes)
	}
	npChecks, err := tokenReadsChecks(ctx, client, apiBaseURL, classicNoProject, repoSlug, headSHA)
	if err != nil {
		return fmt.Errorf("GW_E2E_GITHUB_PAT_NOPROJECT checks probe: %w", err)
	}
	if !npChecks {
		return fmt.Errorf("GW_E2E_GITHUB_PAT_NOPROJECT cannot read check runs; want a classic PAT with repo scope")
	}
	return nil
}

// checkTokenPRViewAndChecks enforces the per-token matrix for pr view / pr checks /
// statusCheckRollup across all three token profiles, reconciled with
// origin/agent/aog-release-3/pr-view-ci (including commit 7a1e10b1 where plain
// pr view and pr view -c request checks and fail with exact 502 checks_forbidden
// on a fine-grained token).
func checkTokenPRViewAndChecks(
	t *testing.T,
	kind realGitHubTokenKind,
	oracle ghReadOracle,
	wsDir, repoSlug, prNum, probeBranch, probeHeadSHA string,
	probePR ghListedItem,
) {
	t.Helper()
	switch kind {
	case tokenKindClassicBroad:
		prView := oracle.compareSuccess(t, "pr-view-text", wsDir, false, "pr", "view", prNum, "-R", repoSlug)
		for _, want := range []string{"title:\t" + probePR.Title + "\n", "state:\tOPEN\n", "number:\t" + prNum + "\n", "url:\t" + probePR.URL + "\n"} {
			if !strings.Contains(prView.out, want) {
				t.Fatalf("step pr-view: bx gh pr view %s lacks %q:\n%s", prNum, want, formatSafeOutput(prView.out, oracle.secrets))
			}
		}
		oracle.compareSuccess(t, "pr-view-comments", wsDir, false, "pr", "view", prNum, "-R", repoSlug, "-c")
		oracle.compareJSON(t, "pr-view-default-json", wsDir, nil, "pr", "view", prNum, "-R", repoSlug, "--json", strings.Join(prViewDefaultJSONFields, ","))
		oracle.compareJSON(t, "pr-view-projectItems", wsDir, nil, "pr", "view", prNum, "-R", repoSlug, "--json", "number,title,projectItems")
		prChecks := oracle.comparePipeAndTTY(t, "pr-checks", wsDir, ghCompareExact, ghCompareExact, "pr", "checks", prNum, "-R", repoSlug)
		if row, ok := tsvRow(prChecks.out, 0, realGitHubProbeJobName); !ok || len(row) < 2 || row[1] != "pass" {
			t.Fatalf("step pr-checks: bx gh pr checks %s lacks passing %q check:\n%s", prNum, realGitHubProbeJobName, formatSafeOutput(prChecks.out, oracle.secrets))
		}
		oracle.compareJSON(t, "pr-view-statusCheckRollup", wsDir, nil, "pr", "view", prNum, "-R", repoSlug, "--json", "number,statusCheckRollup")
		oracle.compareJSON(t, "pr-list-statusCheckRollup", wsDir, nil, "pr", "list", "-R", repoSlug, "--head", probeBranch, "--state", "open", "--json", "number,statusCheckRollup")

	case tokenKindClassicNoProject:
		// Limited classic PAT (exact scopes: repo, workflow; lacks project and read:org):
		// - pr view text, -c, and --json with reviewRequests return exact ghOrgRefusal
		//   while native gh fails with read:org scope denial.
		// - Reads omitting reviewRequests (including projectItems and statusCheckRollup)
		//   and pr checks exit 0 with byte-for-byte parity.
		for _, tc := range []struct {
			step string
			args []string
		}{
			{"pr-view-text-no-org", []string{"pr", "view", prNum, "-R", repoSlug}},
			{"pr-view-comments-no-org", []string{"pr", "view", prNum, "-R", repoSlug, "-c"}},
			{"pr-view-default-json-no-org", []string{"pr", "view", prNum, "-R", repoSlug, "--json", strings.Join(prViewDefaultJSONFields, ",")}},
			{"pr-view-reviewRequests-no-org", []string{"pr", "view", prNum, "-R", repoSlug, "--json", "number,reviewRequests"}},
		} {
			gwRes, nativeRes := oracle.runBoth(t, tc.step, wsDir, false, tc.args...)
			if got := ghOutcomeOf(gwRes); got != ghOrgRefused || gwRes.out != "" || gwRes.err != ghOrgRefusal {
				t.Fatalf("step %s: bx gh %v ended %+v\nstdout:\n%s\nstderr:\n%s\nwant %q",
					tc.step, tc.args, got, formatSafeOutput(gwRes.out, oracle.secrets), formatSafeOutput(gwRes.err, oracle.secrets), ghOrgRefusal)
			}
			if err := checkNativeOrgDenied(nativeRes); err != nil {
				t.Fatalf("step %s: %v (args=%v)", tc.step, err, tc.args)
			}
		}
		noOrgFields := slices.DeleteFunc(slices.Clone(prViewDefaultJSONFields), func(f string) bool { return f == "reviewRequests" })
		oracle.compareJSON(t, "pr-view-no-org-json", wsDir, nil, "pr", "view", prNum, "-R", repoSlug, "--json", strings.Join(noOrgFields, ","))
		oracle.compareJSON(t, "pr-view-projectItems", wsDir, nil, "pr", "view", prNum, "-R", repoSlug, "--json", "number,title,projectItems")
		prChecks := oracle.comparePipeAndTTY(t, "pr-checks", wsDir, ghCompareExact, ghCompareExact, "pr", "checks", prNum, "-R", repoSlug)
		if row, ok := tsvRow(prChecks.out, 0, realGitHubProbeJobName); !ok || len(row) < 2 || row[1] != "pass" {
			t.Fatalf("step pr-checks: bx gh pr checks %s lacks passing %q check:\n%s", prNum, realGitHubProbeJobName, formatSafeOutput(prChecks.out, oracle.secrets))
		}
		oracle.compareJSON(t, "pr-view-statusCheckRollup", wsDir, nil, "pr", "view", prNum, "-R", repoSlug, "--json", "number,statusCheckRollup")
		oracle.compareJSON(t, "pr-list-statusCheckRollup", wsDir, nil, "pr", "list", "-R", repoSlug, "--head", probeBranch, "--state", "open", "--json", "number,statusCheckRollup")

	case tokenKindFineGrained:
		// Fine-grained PAT (no checks:read):
		// - Plain pr view, pr view -c, pr checks, pr view --json statusCheckRollup,
		//   and pr list --json statusCheckRollup ALL return exact ghChecksRefusal
		//   (502 checks_forbidden) while native gh fails with personal-token checks denial.
		// - JSON reads omitting statusCheckRollup exit 0 with byte-for-byte parity.
		for _, tc := range []struct {
			step string
			args []string
			spec nativeChecksDenialSpec
		}{
			{"pr-view-text-checks-forbidden", []string{"pr", "view", prNum, "-R", repoSlug}, nativeChecksDenialSpec{kind: nativeChecksDenialPRView, repoSlug: repoSlug, headSHA: probeHeadSHA}},
			{"pr-view-comments-checks-forbidden", []string{"pr", "view", prNum, "-R", repoSlug, "-c"}, nativeChecksDenialSpec{kind: nativeChecksDenialPRView, repoSlug: repoSlug, headSHA: probeHeadSHA}},
			{"pr-checks-forbidden", []string{"pr", "checks", prNum, "-R", repoSlug}, nativeChecksDenialSpec{kind: nativeChecksDenialPRChecks, repoSlug: repoSlug, headSHA: probeHeadSHA}},
			{"pr-view-statusCheckRollup-forbidden", []string{"pr", "view", prNum, "-R", repoSlug, "--json", "number,statusCheckRollup"}, nativeChecksDenialSpec{kind: nativeChecksDenialPRView, repoSlug: repoSlug, headSHA: probeHeadSHA}},
			{"pr-list-statusCheckRollup-forbidden", []string{"pr", "list", "-R", repoSlug, "--head", probeBranch, "--state", "open", "--json", "number,statusCheckRollup"}, nativeChecksDenialSpec{kind: nativeChecksDenialPRList, repoSlug: repoSlug, headSHA: probeHeadSHA, expectedCount: 1}},
		} {
			gwRes, nativeRes := oracle.runBoth(t, tc.step, wsDir, false, tc.args...)
			if got := ghOutcomeOf(gwRes); got != ghChecksRefused || gwRes.out != "" || gwRes.err != ghChecksRefusal {
				t.Fatalf("step %s: bx gh %v ended %+v\nstdout:\n%s\nstderr:\n%s\nwant %q",
					tc.step, tc.args, got, formatSafeOutput(gwRes.out, oracle.secrets), formatSafeOutput(gwRes.err, oracle.secrets), ghChecksRefusal)
			}
			if err := checkNativeChecksDenied(nativeRes, tc.spec); err != nil {
				t.Fatalf("step %s: %v (args=%v)", tc.step, err, tc.args)
			}
		}
		noChecksFields := slices.DeleteFunc(slices.Clone(prViewDefaultJSONFields), func(f string) bool { return f == "statusCheckRollup" })
		oracle.compareJSON(t, "pr-view-no-checks-json", wsDir, nil, "pr", "view", prNum, "-R", repoSlug, "--json", strings.Join(noChecksFields, ","))
		oracle.compareJSON(t, "pr-view-projectItems", wsDir, nil, "pr", "view", prNum, "-R", repoSlug, "--json", "number,title,projectItems")

	default:
		t.Fatalf("unknown token kind %q", kind)
	}
}

// buildNativeGHEnv builds an isolated environment for native gh 2.107.0 using
// only the selected pass's token (no ambient secrets, gw vars, or telemetry).
func buildNativeGHEnv(t *testing.T, root, token string) []string {
	t.Helper()
	ghHome := filepath.Join(root, "native-gh-home")
	for _, sub := range []string{"", "config", "state", "data", "gh-config"} {
		if err := os.MkdirAll(filepath.Join(ghHome, sub), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + ghHome,
		"TMPDIR=" + root,
		"XDG_CONFIG_HOME=" + filepath.Join(ghHome, "config"),
		"XDG_STATE_HOME=" + filepath.Join(ghHome, "state"),
		"XDG_DATA_HOME=" + filepath.Join(ghHome, "data"),
		"GH_CONFIG_DIR=" + filepath.Join(ghHome, "gh-config"),
		"GH_TOKEN=" + token,
		"GH_PROMPT_DISABLED=1",
		"GH_TELEMETRY=disabled",
		"GH_NO_UPDATE_NOTIFIER=1",
		"LC_ALL=C",
		"TZ=UTC",
		"TERM=dumb",
		"COLUMNS=" + strconv.Itoa(realGitHubPTYCols),
	}
}

// canaryRunNamespace generates strictly structured per-run, per-token names and
// markers for one token pass of a real-GitHub CI run.
type canaryRunNamespace struct {
	runID     string
	tokenKind realGitHubTokenKind
	nonce     string
}

var reRunIDSanitize = regexp.MustCompile(`[^a-z0-9-]+`)

func newCanaryRunID(t *testing.T, getenv func(string) string) string {
	t.Helper()
	if id := strings.TrimSpace(getenv("GITHUB_RUN_ID")); id != "" {
		attempt := strings.TrimSpace(getenv("GITHUB_RUN_ATTEMPT"))
		if attempt == "" {
			attempt = "1"
		}
		raw := strings.ToLower(id + "a" + attempt)
		cleaned := strings.Trim(reRunIDSanitize.ReplaceAllString(raw, "-"), "-")
		if cleaned != "" {
			return cleaned
		}
	}
	return "local" + randomHexToken(t, 6)
}

func (ns canaryRunNamespace) branch(role string) string {
	return fmt.Sprintf("%srun-%s-%s-%s-%s", canaryWriteBranchPrefix, ns.runID, ns.tokenKind, ns.nonce, role)
}

func (ns canaryRunNamespace) tag() string {
	return fmt.Sprintf("%srun-%s-%s-%s", canaryTagPrefix, ns.runID, ns.tokenKind, ns.nonce)
}

func (ns canaryRunNamespace) prTitlePrefix() string {
	return fmt.Sprintf("gw-canary write probe [run:%s token:%s id:%s]", ns.runID, ns.tokenKind, ns.nonce)
}

func (ns canaryRunNamespace) issueTitle() string {
	return ns.prTitlePrefix()
}

func (ns canaryRunNamespace) issueBodyMarker() string {
	return fmt.Sprintf("gw-canary-owner: run=%s token=%s id=%s", ns.runID, ns.tokenKind, ns.nonce)
}

// canaryCleanupManifest records every run-owned remote fixture to a per-run
// JSON file BEFORE mutation and retires completed entries after deletion so
// both in-process t.Cleanup and the external `if: always()` script act ONLY on
// this run's exact inventory. Tokens are never stored in the manifest.
type canaryCleanupManifest struct {
	mu         sync.Mutex
	path       string
	apiBaseURL string
	data       canaryCleanupManifestData
}

type canaryCleanupManifestData struct {
	SchemaVersion int                         `json:"schema_version"`
	RunID         string                      `json:"run_id"`
	APIBaseURL    string                      `json:"api_base_url,omitempty"`
	GitBaseURL    string                      `json:"git_base_url,omitempty"`
	PRs           []manifestPREntry           `json:"prs,omitempty"`
	Refs          []manifestRefEntry          `json:"refs,omitempty"`
	Issues        []manifestIssueEntry        `json:"issues,omitempty"`
	ProjectDrafts []manifestProjectDraftEntry `json:"project_drafts,omitempty"`
}

type manifestPREntry struct {
	ID          string              `json:"id"`
	Repo        string              `json:"repo"`
	TokenKind   realGitHubTokenKind `json:"token_kind"`
	HeadBranch  string              `json:"head_branch"`
	BaseBranch  string              `json:"base_branch,omitempty"`
	HeadRef     string              `json:"head_ref,omitempty"`
	BaseRef     string              `json:"base_ref,omitempty"`
	TitlePrefix string              `json:"title_prefix"`
	Author      string              `json:"author"`
	Number      int                 `json:"number,omitempty"`
	Retired     bool                `json:"retired,omitempty"`
}

type manifestRefEntry struct {
	Repo               string              `json:"repo"`
	TokenKind          realGitHubTokenKind `json:"token_kind"`
	Ref                string              `json:"ref"`
	PRID               string              `json:"pr_id,omitempty"`
	AbsentBeforeCreate bool                `json:"absent_before_create"`
	ExpectedSHAs       []string            `json:"expected_shas,omitempty"`
	AllowPRMergeTip    bool                `json:"allow_pr_merge_tip,omitempty"`
	Retired            bool                `json:"retired,omitempty"`
}

type manifestIssueEntry struct {
	Repo       string              `json:"repo"`
	TokenKind  realGitHubTokenKind `json:"token_kind"`
	Number     int                 `json:"number,omitempty"`
	Title      string              `json:"title"`
	BodyMarker string              `json:"body_marker"`
	Author     string              `json:"author"`
	Retired    bool                `json:"retired,omitempty"`
}

type manifestProjectDraftEntry struct {
	Owner         string              `json:"owner"`
	ProjectNumber int                 `json:"project_number"`
	TokenKind     realGitHubTokenKind `json:"token_kind"`
	DraftTitle    string              `json:"draft_title"`
	ItemID        string              `json:"item_id,omitempty"`
	Retired       bool                `json:"retired,omitempty"`
}

// newCanaryCleanupManifest exclusively reserves a brand-new per-run manifest
// file at path via O_CREATE|O_EXCL and writes its initial header immediately
// so reopening an existing manifest path (even with the same run_id or before
// the first fixture registration) fails instead of discarding recovery entries.
func newCanaryCleanupManifest(path, runID, apiBaseURL string) (*canaryCleanupManifest, error) {
	gitBaseURL := ""
	if strings.TrimRight(strings.TrimSpace(apiBaseURL), "/") == githubpolicy.DefaultGitHubAPIBaseURL {
		gitBaseURL = defaultRealGitHubGitBaseURL
	}
	return newCanaryCleanupManifestWithGit(path, runID, apiBaseURL, gitBaseURL)
}

func newCanaryCleanupManifestWithGit(path, runID, apiBaseURL, gitBaseURL string) (*canaryCleanupManifest, error) {
	cleanPath := strings.TrimSpace(path)
	m := &canaryCleanupManifest{
		path:       cleanPath,
		apiBaseURL: apiBaseURL,
		data: canaryCleanupManifestData{
			SchemaVersion: cleanupManifestSchemaVersion,
			RunID:         runID,
			APIBaseURL:    apiBaseURL,
			GitBaseURL:    strings.TrimSpace(gitBaseURL),
		},
	}
	if cleanPath != "" {
		raw, err := json.MarshalIndent(m.data, "", "  ")
		if err != nil {
			return nil, err
		}
		raw = append(raw, '\n')
		f, err := os.OpenFile(cleanPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			if errors.Is(err, os.ErrExist) {
				return nil, fmt.Errorf("cleanup manifest %s already exists (current run %q); use a distinct path per run and attempt", cleanPath, runID)
			}
			return nil, fmt.Errorf("create cleanup manifest %s: %w", cleanPath, err)
		}
		_, writeErr := f.Write(raw)
		closeErr := f.Close()
		if writeErr != nil {
			_ = os.Remove(cleanPath)
			return nil, fmt.Errorf("initialize cleanup manifest %s: %w", cleanPath, writeErr)
		}
		if closeErr != nil {
			_ = os.Remove(cleanPath)
			return nil, fmt.Errorf("close cleanup manifest %s: %w", cleanPath, closeErr)
		}
	}
	return m, nil
}

func (m *canaryCleanupManifest) flushLocked() error {
	if m == nil || m.path == "" {
		return nil
	}
	raw, err := json.MarshalIndent(m.data, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := fmt.Sprintf("%s.tmp.%d", m.path, os.Getpid())
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, m.path)
}

func (m *canaryCleanupManifest) recordPR(t *testing.T, e manifestPREntry) {
	t.Helper()
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data.PRs = append(m.data.PRs, e)
	if err := m.flushLocked(); err != nil {
		t.Fatalf("write cleanup manifest (PR): %v", err)
	}
}

func (m *canaryCleanupManifest) updatePRNumber(t *testing.T, id string, number int) {
	t.Helper()
	if m == nil || id == "" || number <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.data.PRs {
		if m.data.PRs[i].ID == id {
			m.data.PRs[i].Number = number
			break
		}
	}
	if err := m.flushLocked(); err != nil {
		t.Fatalf("update cleanup manifest (PR %s #%d): %v", id, number, err)
	}
}

func (m *canaryCleanupManifest) retirePR(id string) error {
	if m == nil || id == "" {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.data.PRs {
		if m.data.PRs[i].ID == id {
			m.data.PRs[i].Retired = true
			break
		}
	}
	return m.flushLocked()
}

func (m *canaryCleanupManifest) recordRef(t *testing.T, e manifestRefEntry) {
	t.Helper()
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data.Refs = append(m.data.Refs, e)
	if err := m.flushLocked(); err != nil {
		t.Fatalf("write cleanup manifest (ref): %v", err)
	}
}

func (m *canaryCleanupManifest) addExpectedRefSHA(t *testing.T, repo, ref, sha string) {
	t.Helper()
	if m == nil || sha == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.data.Refs {
		if m.data.Refs[i].Repo == repo && m.data.Refs[i].Ref == ref {
			if !slices.Contains(m.data.Refs[i].ExpectedSHAs, sha) {
				m.data.Refs[i].ExpectedSHAs = append(m.data.Refs[i].ExpectedSHAs, sha)
			}
			break
		}
	}
	if err := m.flushLocked(); err != nil {
		t.Fatalf("update cleanup manifest (ref %s SHA): %v", ref, err)
	}
}

// persistMergeTipForPR records verified merged PR tip SHA(s) on any linked
// base ref (allow_pr_merge_tip=true) and flushes the manifest BEFORE retiring
// the PR so a subsequent retry never loses the only known merge tip.
func (m *canaryCleanupManifest) persistMergeTipForPR(repo, prID string, mergeSHAs []string) error {
	if m == nil || prID == "" || len(mergeSHAs) == 0 {
		return nil
	}
	for _, sha := range mergeSHAs {
		if !isValidGitSHA(sha) {
			return fmt.Errorf("refusing to persist invalid merge SHA %q for PR %s", sha, prID)
		}
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	changed := false
	for i := range m.data.Refs {
		r := &m.data.Refs[i]
		if r.Repo == repo && r.PRID == prID && r.AllowPRMergeTip {
			for _, sha := range mergeSHAs {
				if !slices.Contains(r.ExpectedSHAs, sha) {
					r.ExpectedSHAs = append(r.ExpectedSHAs, sha)
					changed = true
				}
			}
		}
	}
	if !changed {
		return nil
	}
	return m.flushLocked()
}

func (m *canaryCleanupManifest) retireRef(repo, ref string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.data.Refs {
		if m.data.Refs[i].Repo == repo && m.data.Refs[i].Ref == ref {
			m.data.Refs[i].Retired = true
			break
		}
	}
	return m.flushLocked()
}

func (m *canaryCleanupManifest) recordIssue(t *testing.T, e manifestIssueEntry) {
	t.Helper()
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data.Issues = append(m.data.Issues, e)
	if err := m.flushLocked(); err != nil {
		t.Fatalf("write cleanup manifest (issue): %v", err)
	}
}

func (m *canaryCleanupManifest) updateIssueNumber(t *testing.T, repo, bodyMarker string, number int) {
	t.Helper()
	if m == nil || number <= 0 {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.data.Issues {
		if m.data.Issues[i].Repo == repo && m.data.Issues[i].BodyMarker == bodyMarker {
			m.data.Issues[i].Number = number
			break
		}
	}
	if err := m.flushLocked(); err != nil {
		t.Fatalf("update cleanup manifest (issue #%d): %v", number, err)
	}
}

func (m *canaryCleanupManifest) retireIssue(repo, bodyMarker string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.data.Issues {
		if m.data.Issues[i].Repo == repo && m.data.Issues[i].BodyMarker == bodyMarker {
			m.data.Issues[i].Retired = true
			break
		}
	}
	return m.flushLocked()
}

func (m *canaryCleanupManifest) recordProjectDraft(t *testing.T, e manifestProjectDraftEntry) {
	t.Helper()
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data.ProjectDrafts = append(m.data.ProjectDrafts, e)
	if err := m.flushLocked(); err != nil {
		t.Fatalf("write cleanup manifest (project draft): %v", err)
	}
}

func (m *canaryCleanupManifest) updateProjectDraftID(t *testing.T, draftTitle, itemID string) {
	t.Helper()
	if m == nil || itemID == "" {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.data.ProjectDrafts {
		if m.data.ProjectDrafts[i].DraftTitle == draftTitle {
			m.data.ProjectDrafts[i].ItemID = itemID
			break
		}
	}
	if err := m.flushLocked(); err != nil {
		t.Fatalf("update cleanup manifest (project draft %s): %v", draftTitle, err)
	}
}

func (m *canaryCleanupManifest) retireProjectDraft(draftTitle string) error {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for i := range m.data.ProjectDrafts {
		if m.data.ProjectDrafts[i].DraftTitle == draftTitle {
			m.data.ProjectDrafts[i].Retired = true
			break
		}
	}
	return m.flushLocked()
}

// canaryCleaner manages exact-inventory cleanup for a single repository and
// token pass. Every object is registered in the run's inventory BEFORE creation
// (with an absent-before-create check and expected tip SHAs for refs), retired
// once deleted, and cleaned in strict dependency order (PRs -> Refs -> Issues).
type canaryCleaner struct {
	api        *http.Client
	apiBaseURL string
	gitBaseURL string
	gitBin     string
	token      string
	tokenKind  realGitHubTokenKind
	repoSlug   string
	author     string
	manifest   *canaryCleanupManifest
	timeout    time.Duration
}

// effectiveGitBaseURL returns the explicitly configured Git remote base URL
// (from the cleaner or the manifest). It never infers a default remote when
// git_base_url is missing or blank so recovery entries stay pending instead of
// targeting an unrecorded remote.
func (c canaryCleaner) effectiveGitBaseURL() string {
	if s := strings.TrimSpace(c.gitBaseURL); s != "" {
		return s
	}
	if c.manifest != nil {
		c.manifest.mu.Lock()
		s := strings.TrimSpace(c.manifest.data.GitBaseURL)
		c.manifest.mu.Unlock()
		if s != "" {
			return s
		}
	}
	return ""
}

// deleteRefWithLease deletes refs/<ref> ONLY via `git push --force-with-lease`
// pinned to expectedSHA so the remote checks the tip SHA atomically at the
// moment of mutation. Never falls back to unconditional REST DELETE, and never
// includes untrusted subprocess stdout/stderr in returned errors so neither raw
// nor base64-encoded authorization material can ever leak into logs.
func (c canaryCleaner) deleteRefWithLease(ctx context.Context, ref, expectedSHA string) error {
	gitBase := c.effectiveGitBaseURL()
	if gitBase == "" {
		return fmt.Errorf("cannot perform lease-checked delete for %s refs/%s: no git remote base URL configured; keeping entry pending for manual action", c.repoSlug, ref)
	}
	owner, repo, ok := strings.Cut(c.repoSlug, "/")
	if !ok || owner == "" || repo == "" {
		return fmt.Errorf("cannot perform lease-checked delete for invalid repo %q", c.repoSlug)
	}
	gitBin := strings.TrimSpace(c.gitBin)
	if gitBin == "" {
		var err error
		gitBin, err = exec.LookPath("git")
		if err != nil {
			return fmt.Errorf("cannot perform lease-checked delete for %s refs/%s: git binary unavailable (%w); keeping entry pending for manual action", c.repoSlug, ref, err)
		}
	}

	var remoteURL string
	if strings.HasPrefix(gitBase, "http://") || strings.HasPrefix(gitBase, "https://") {
		remoteURL = strings.TrimRight(gitBase, "/") + "/" + url.PathEscape(owner) + "/" + url.PathEscape(repo) + ".git"
	} else {
		remoteURL = strings.TrimRight(gitBase, "/") + "/" + owner + "/" + repo + ".git"
	}

	tmpDir, err := os.MkdirTemp("", "gw-lease-del-*")
	if err != nil {
		return fmt.Errorf("create scratch git dir for %s refs/%s: %w", c.repoSlug, ref, err)
	}
	defer os.RemoveAll(tmpDir)

	baseEnv := []string{
		"PATH=" + os.Getenv("PATH"),
		"HOME=" + tmpDir,
		"TMPDIR=" + tmpDir,
		"LC_ALL=C",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
	}
	for _, key := range []string{"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy"} {
		if v := os.Getenv(key); v != "" {
			baseEnv = append(baseEnv, key+"="+v)
		}
	}

	if res, runErr := runCommandWithContext(ctx, tmpDir, baseEnv, gitBin, "init", "--bare", "-q"); runErr != nil || res.code != 0 {
		return fmt.Errorf("lease-checked delete %s refs/%s@%s failed at stage git-init (exit=%d err=%v)", c.repoSlug, ref, expectedSHA, res.code, runErr)
	}
	if res, runErr := runCommandWithContext(ctx, tmpDir, baseEnv, gitBin, "remote", "add", "origin", remoteURL); runErr != nil || res.code != 0 {
		return fmt.Errorf("lease-checked delete %s refs/%s@%s failed at stage git-remote-add (exit=%d err=%v)", c.repoSlug, ref, expectedSHA, res.code, runErr)
	}

	pushEnv := slices.Clone(baseEnv)
	if strings.HasPrefix(remoteURL, "http://") || strings.HasPrefix(remoteURL, "https://") {
		basic := base64.StdEncoding.EncodeToString([]byte("x-access-token:" + c.token))
		pushEnv = append(pushEnv,
			"GIT_CONFIG_COUNT=1",
			"GIT_CONFIG_KEY_0=http.extraHeader",
			"GIT_CONFIG_VALUE_0=Authorization: Basic "+basic,
		)
	}

	fullRef := "refs/" + ref
	res, runErr := runCommandWithContext(ctx, tmpDir, pushEnv, gitBin,
		"push", "--force-with-lease="+fullRef+":"+expectedSHA, "origin", ":"+fullRef)
	if runErr != nil || res.code != 0 {
		return fmt.Errorf("lease-checked delete %s %s@%s failed at stage git-push (exit=%d err=%v)", c.repoSlug, fullRef, expectedSHA, res.code, runErr)
	}
	return nil
}

func (c canaryCleaner) effectiveTimeout() time.Duration {
	if c.timeout > 0 {
		return c.timeout
	}
	return canaryCleanupTimeout
}

func (c canaryCleaner) repoPath() string {
	owner, repo, _ := strings.Cut(c.repoSlug, "/")
	return "/repos/" + url.PathEscape(owner) + "/" + url.PathEscape(repo)
}

func (c canaryCleaner) repoOwner() string {
	owner, _, _ := strings.Cut(c.repoSlug, "/")
	return owner
}

// Unified strict validators for cleanup API responses (identical rules in
// Go here and Python in scripts/cleanup-real-github-e2e.py). Every API object
// read to make a cleanup decision MUST pass its object validator before any
// field is used (PATCH calls check the HTTP status code, and the independent
// post-PATCH numbered GET readback confirms identity and closure). Any
// validation failure is treated as ambiguous, keeping the object and any
// linked refs pending.

func isValidGitSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// isValidBranchName enforces the same branch-name rules as
// `git check-ref-format --branch` plus no leading or trailing whitespace.
func isValidBranchName(s string) bool {
	if s == "" || strings.TrimSpace(s) != s || s == "@" || s == "HEAD" {
		return false
	}
	if strings.HasPrefix(s, "/") || strings.HasPrefix(s, "-") || strings.HasPrefix(s, ".") ||
		strings.HasSuffix(s, "/") || strings.HasSuffix(s, ".") || strings.HasSuffix(s, ".lock") {
		return false
	}
	if strings.Contains(s, "//") || strings.Contains(s, "..") || strings.Contains(s, "@{") ||
		strings.Contains(s, "/.") || strings.Contains(s, ".lock/") {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsSpace(r) {
			return false
		}
		switch r {
		case '~', '^', ':', '?', '*', '[', '\\':
			return false
		}
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == "" || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return false
		}
	}
	return true
}

func isValidGitHubState(s string) bool {
	return s == "open" || s == "closed"
}

func isValidGitHubLogin(s string) bool {
	return s != "" && strings.TrimSpace(s) == s
}

func decodeStrictJSONObject(raw json.RawMessage, dst any) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return errors.New("expected JSON object")
	}
	return json.Unmarshal(trimmed, dst)
}

func decodeStrictJSONSlice(raw json.RawMessage) ([]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || trimmed[0] != '[' {
		return nil, errors.New("expected JSON array")
	}
	var out []json.RawMessage
	if err := json.Unmarshal(trimmed, &out); err != nil {
		return nil, err
	}
	if out == nil {
		return nil, errors.New("expected non-null JSON array")
	}
	return out, nil
}

func validateRefResponse(raw json.RawMessage, expectedRef string) (string, error) {
	var doc struct {
		Ref    json.RawMessage `json:"ref"`
		Object json.RawMessage `json:"object"`
	}
	if err := decodeStrictJSONObject(raw, &doc); err != nil {
		return "", fmt.Errorf("malformed ref payload: %w", err)
	}
	if rTrim := bytes.TrimSpace(doc.Ref); len(rTrim) > 0 && string(rTrim) != "null" {
		var refStr string
		if err := json.Unmarshal(rTrim, &refStr); err != nil {
			return "", fmt.Errorf("malformed ref.ref field: %w", err)
		}
		if expectedRef != "" && refStr != "refs/"+expectedRef {
			return "", fmt.Errorf("ref payload mismatch: got %q, want %q", refStr, "refs/"+expectedRef)
		}
	}
	var obj struct {
		SHA *string `json:"sha"`
	}
	if err := decodeStrictJSONObject(doc.Object, &obj); err != nil {
		return "", fmt.Errorf("malformed ref.object: %w", err)
	}
	if obj.SHA == nil || !isValidGitSHA(*obj.SHA) {
		return "", fmt.Errorf("malformed ref object.sha")
	}
	return *obj.SHA, nil
}

// getRefSHA inspects refs/<ref> via GET /git/ref/<ref>, returning (false, "", nil)
// on 404, (true, sha, nil) on 200 with a valid 40-char lowercase hex SHA, and
// an error on any ambiguous status or malformed payload.
func (c canaryCleaner) getRefSHA(ctx context.Context, ref string) (exists bool, sha string, err error) {
	var raw json.RawMessage
	status, err := githubAPIJSON(ctx, c.api, http.MethodGet, c.apiBaseURL, c.token, c.repoPath()+"/git/ref/"+ref, nil, http.StatusOK, &raw)
	if status == http.StatusNotFound {
		return false, "", nil
	}
	if err != nil {
		return false, "", fmt.Errorf("inspect ref %s refs/%s: %w", c.repoSlug, ref, err)
	}
	validatedSHA, err := validateRefResponse(raw, ref)
	if err != nil {
		return false, "", fmt.Errorf("inspect ref %s refs/%s: %w", c.repoSlug, ref, err)
	}
	return true, validatedSHA, nil
}

func (c canaryCleaner) refExists(ctx context.Context, ref string) (bool, error) {
	exists, _, err := c.getRefSHA(ctx, ref)
	return exists, err
}

// prepareRef verifies ref is absent BEFORE creating it and records it in the
// run inventory with its planned expected commit SHA(s).
func (c canaryCleaner) prepareRef(t *testing.T, ref, prID string, allowPRMergeTip bool, expectedSHAs ...string) {
	t.Helper()
	exists, sha, err := c.getRefSHA(t.Context(), ref)
	if err != nil {
		t.Fatalf("step prepare-ref (%s): %v", ref, err)
	}
	if exists {
		t.Fatalf("step prepare-ref (%s): ref refs/%s already exists on %s at %s; refusing to clobber", ref, ref, c.repoSlug, sha)
	}
	c.manifest.recordRef(t, manifestRefEntry{
		Repo:               c.repoSlug,
		TokenKind:          c.tokenKind,
		Ref:                ref,
		PRID:               prID,
		AbsentBeforeCreate: true,
		ExpectedSHAs:       slices.Clone(expectedSHAs),
		AllowPRMergeTip:    allowPRMergeTip,
	})
}

func (c canaryCleaner) addExpectedRefSHA(t *testing.T, ref, sha string) {
	t.Helper()
	c.manifest.addExpectedRefSHA(t, c.repoSlug, ref, sha)
}

func (c canaryCleaner) retireRef(t *testing.T, ref string) {
	t.Helper()
	if err := c.manifest.retireRef(c.repoSlug, ref); err != nil {
		t.Fatalf("retire ref %s in manifest: %v", ref, err)
	}
}

func (c canaryCleaner) preparePR(t *testing.T, id, headBranch, baseBranch, titlePrefix string) {
	t.Helper()
	e := manifestPREntry{
		ID:          id,
		Repo:        c.repoSlug,
		TokenKind:   c.tokenKind,
		HeadBranch:  headBranch,
		BaseBranch:  baseBranch,
		HeadRef:     "heads/" + headBranch,
		TitlePrefix: titlePrefix,
		Author:      c.author,
	}
	if baseBranch != "" {
		e.BaseRef = "heads/" + baseBranch
	}
	c.manifest.recordPR(t, e)
}

func (c canaryCleaner) recordPRNumber(t *testing.T, id string, number int) {
	t.Helper()
	c.manifest.updatePRNumber(t, id, number)
}

func (c canaryCleaner) retirePR(t *testing.T, id string) {
	t.Helper()
	if err := c.manifest.retirePR(id); err != nil {
		t.Fatalf("retire PR %s in manifest: %v", id, err)
	}
}

func (c canaryCleaner) prepareIssue(t *testing.T, title, bodyMarker string) {
	t.Helper()
	c.manifest.recordIssue(t, manifestIssueEntry{
		Repo:       c.repoSlug,
		TokenKind:  c.tokenKind,
		Title:      title,
		BodyMarker: bodyMarker,
		Author:     c.author,
	})
}

func (c canaryCleaner) recordIssueNumber(t *testing.T, bodyMarker string, number int) {
	t.Helper()
	c.manifest.updateIssueNumber(t, c.repoSlug, bodyMarker, number)
}

func (c canaryCleaner) retireIssue(t *testing.T, bodyMarker string) {
	t.Helper()
	if err := c.manifest.retireIssue(c.repoSlug, bodyMarker); err != nil {
		t.Fatalf("retire issue in manifest: %v", err)
	}
}

// cleanupRefEntry deletes a single inventory ref ONLY when absent_before_create
// was confirmed, its current tip SHA matches expectedSHAs (plus verified merged
// PR merge_commit_sha when allow_pr_merge_tip is set), AND a lease-checked
// `git push --force-with-lease=refs/<ref>:<sha> origin :refs/<ref>` succeeds at
// the moment of mutation. Never falls back to unconditional REST DELETE; if the
// tip changed or lease-checked deletion is unavailable, the entry stays pending.
func (c canaryCleaner) cleanupRefEntry(ctx context.Context, e manifestRefEntry, extraMergeSHAs []string) (deleted bool, err error) {
	if !e.AbsentBeforeCreate {
		return false, fmt.Errorf("refusing to delete %s refs/%s: absent_before_create not confirmed", c.repoSlug, e.Ref)
	}
	exists, currentSHA, err := c.getRefSHA(ctx, e.Ref)
	if err != nil {
		return false, err
	}
	if !exists {
		if err := c.manifest.retireRef(c.repoSlug, e.Ref); err != nil {
			return false, fmt.Errorf("retire absent ref %s refs/%s: %w", c.repoSlug, e.Ref, err)
		}
		return false, nil
	}
	allowed := slices.Clone(e.ExpectedSHAs)
	if e.AllowPRMergeTip {
		allowed = append(allowed, extraMergeSHAs...)
	}
	if len(allowed) == 0 || !slices.Contains(allowed, currentSHA) {
		return false, fmt.Errorf("refusing to delete %s refs/%s: current tip %s does not match expected SHAs %v", c.repoSlug, e.Ref, currentSHA, allowed)
	}
	if c.effectiveGitBaseURL() == "" {
		return false, fmt.Errorf("cannot perform lease-checked delete for %s refs/%s: no git remote base URL configured; keeping entry pending for manual action", c.repoSlug, e.Ref)
	}
	if pushErr := c.deleteRefWithLease(ctx, e.Ref, currentSHA); pushErr != nil {
		stillExists, nowSHA, checkErr := c.getRefSHA(ctx, e.Ref)
		if checkErr == nil && !stillExists {
			if err := c.manifest.retireRef(c.repoSlug, e.Ref); err != nil {
				return false, fmt.Errorf("retire absent ref %s refs/%s: %w", c.repoSlug, e.Ref, err)
			}
			return false, nil
		}
		if checkErr == nil {
			return false, fmt.Errorf("%w (ref still exists at %s; keeping pending)", pushErr, nowSHA)
		}
		return false, pushErr
	}
	if err := c.manifest.retireRef(c.repoSlug, e.Ref); err != nil {
		return true, fmt.Errorf("retire deleted ref %s refs/%s: %w", c.repoSlug, e.Ref, err)
	}
	return true, nil
}

type restPRIdentity struct {
	Number         int
	State          string
	Title          string
	Merged         bool
	MergeCommitSHA string
	HeadRef        string
	BaseRef        string
	UserLogin      string
}

func validatePRResponse(raw json.RawMessage, expectedNum int, requireMerged bool) (restPRIdentity, error) {
	var doc struct {
		Number         *int            `json:"number"`
		State          *string         `json:"state"`
		Title          *string         `json:"title"`
		Merged         json.RawMessage `json:"merged"`
		MergeCommitSHA json.RawMessage `json:"merge_commit_sha"`
		Head           json.RawMessage `json:"head"`
		Base           json.RawMessage `json:"base"`
		User           json.RawMessage `json:"user"`
	}
	if err := decodeStrictJSONObject(raw, &doc); err != nil {
		return restPRIdentity{}, fmt.Errorf("malformed PR payload: %w", err)
	}
	if doc.Number == nil || *doc.Number <= 0 {
		return restPRIdentity{}, errors.New("malformed PR: missing or nonpositive number")
	}
	if expectedNum > 0 && *doc.Number != expectedNum {
		return restPRIdentity{}, fmt.Errorf("PR number mismatch: got %d, want %d", *doc.Number, expectedNum)
	}
	if doc.State == nil || !isValidGitHubState(*doc.State) {
		return restPRIdentity{}, errors.New("malformed PR: state must be open or closed")
	}
	if doc.Title == nil {
		return restPRIdentity{}, errors.New("malformed PR: missing title")
	}
	var head struct {
		Ref *string `json:"ref"`
	}
	if err := decodeStrictJSONObject(doc.Head, &head); err != nil || head.Ref == nil || !isValidBranchName(*head.Ref) {
		return restPRIdentity{}, errors.New("malformed PR: invalid head.ref")
	}
	var base struct {
		Ref *string `json:"ref"`
	}
	if err := decodeStrictJSONObject(doc.Base, &base); err != nil || base.Ref == nil || !isValidBranchName(*base.Ref) {
		return restPRIdentity{}, errors.New("malformed PR: invalid base.ref")
	}
	var user struct {
		Login *string `json:"login"`
	}
	if err := decodeStrictJSONObject(doc.User, &user); err != nil || user.Login == nil || !isValidGitHubLogin(*user.Login) {
		return restPRIdentity{}, errors.New("malformed PR: invalid user.login")
	}
	var merged bool
	mTrim := bytes.TrimSpace(doc.Merged)
	if requireMerged {
		if len(mTrim) == 0 || string(mTrim) == "null" {
			return restPRIdentity{}, errors.New("malformed PR: missing boolean merged")
		}
		if err := json.Unmarshal(mTrim, &merged); err != nil {
			return restPRIdentity{}, fmt.Errorf("malformed PR: merged must be boolean: %w", err)
		}
	} else if len(mTrim) > 0 && string(mTrim) != "null" {
		if err := json.Unmarshal(mTrim, &merged); err != nil {
			return restPRIdentity{}, fmt.Errorf("malformed PR: merged must be boolean: %w", err)
		}
	}
	var mergeSHA string
	sTrim := bytes.TrimSpace(doc.MergeCommitSHA)
	if len(sTrim) > 0 && string(sTrim) != "null" {
		if err := json.Unmarshal(sTrim, &mergeSHA); err != nil {
			return restPRIdentity{}, fmt.Errorf("malformed PR: merge_commit_sha must be string or null: %w", err)
		}
		if mergeSHA != "" && !isValidGitSHA(mergeSHA) {
			return restPRIdentity{}, fmt.Errorf("malformed PR: invalid merge_commit_sha %q", mergeSHA)
		}
	}
	if merged && !isValidGitSHA(mergeSHA) {
		return restPRIdentity{}, errors.New("malformed PR: merged=true requires valid 40-char lowercase hex merge_commit_sha")
	}
	return restPRIdentity{
		Number:         *doc.Number,
		State:          *doc.State,
		Title:          *doc.Title,
		Merged:         merged,
		MergeCommitSHA: mergeSHA,
		HeadRef:        *head.Ref,
		BaseRef:        *base.Ref,
		UserLogin:      *user.Login,
	}, nil
}

func (pr restPRIdentity) matches(headBranch, baseBranch, titlePrefix, author string) bool {
	if pr.HeadRef != headBranch || baseBranch == "" || pr.BaseRef != baseBranch {
		return false
	}
	if !strings.EqualFold(pr.UserLogin, author) {
		return false
	}
	return titlePrefix != "" && strings.HasPrefix(pr.Title, titlePrefix)
}

func (pr restPRIdentity) matchesNumbered(wantNum int, headBranch, baseBranch, titlePrefix, author string) bool {
	return wantNum > 0 && pr.Number == wantNum && pr.matches(headBranch, baseBranch, titlePrefix, author)
}

// cleanupPREntry closes and verifies owned open pull requests matching e (head,
// recorded base, author, and title prefix) before any associated branches may
// be deleted. Every PR object read to make a cleanup decision passes
// validatePRResponse before any field is used (PATCH checks status 200 and
// the independent post-PATCH numbered GET confirms closure). Rechecks full PR
// identity (including exact positive PR number) immediately before closing and
// again when confirming closure. A 404 on a recorded PR, a negative recorded PR
// number, any malformed or ambiguous PR payload, or a failed verification fails
// loudly and keeps both linked refs pending. Only a matching PR confirmed with
// merged=true contributes a validated merge_commit_sha, which is persisted
// BEFORE retiring the PR.
func (c canaryCleaner) cleanupPREntry(ctx context.Context, e manifestPREntry) (closed []int, mergeSHAs []string, err error) {
	if !isValidBranchName(e.HeadBranch) {
		return nil, nil, fmt.Errorf("PR %s %q has invalid recorded head_branch; keeping linked refs pending", c.repoSlug, e.HeadBranch)
	}
	if !isValidBranchName(e.BaseBranch) {
		return nil, nil, fmt.Errorf("PR %s %s has invalid or empty recorded base_branch %q; keeping linked refs pending", c.repoSlug, e.HeadBranch, e.BaseBranch)
	}
	if e.Number < 0 {
		return nil, nil, fmt.Errorf("PR %s %s has invalid negative recorded number %d; keeping linked refs pending", c.repoSlug, e.HeadBranch, e.Number)
	}

	closeAndVerify := func(num int) (didClose bool, mergeSHA string, err error) {
		if num <= 0 {
			return false, "", fmt.Errorf("refusing to close PR %s#%d: nonpositive PR number", c.repoSlug, num)
		}
		// Recheck full identity (including exact positive number) immediately before mutating.
		var rawCurrent json.RawMessage
		status, getErr := githubAPIJSON(ctx, c.api, http.MethodGet, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/pulls/%d", c.repoPath(), num), nil, http.StatusOK, &rawCurrent)
		if status == http.StatusNotFound {
			return false, "", fmt.Errorf("recheck PR %s#%d before close returned HTTP 404; keeping linked refs pending", c.repoSlug, num)
		}
		if getErr != nil {
			return false, "", fmt.Errorf("recheck PR %s#%d before close: %w", c.repoSlug, num, getErr)
		}
		current, valErr := validatePRResponse(rawCurrent, num, true)
		if valErr != nil {
			return false, "", fmt.Errorf("recheck PR %s#%d before close: %w; keeping linked refs pending", c.repoSlug, num, valErr)
		}
		if !current.matchesNumbered(num, e.HeadBranch, e.BaseBranch, e.TitlePrefix, e.Author) {
			return false, "", fmt.Errorf("refusing to close PR %s#%d: identity mismatch before PATCH (number=%d head=%q base=%q title=%q author=%q)",
				c.repoSlug, num, current.Number, current.HeadRef, current.BaseRef, current.Title, current.UserLogin)
		}
		if current.State == "closed" {
			if current.Merged {
				return false, current.MergeCommitSHA, nil
			}
			return false, "", nil
		}

		if _, err := githubAPIJSON(ctx, c.api, http.MethodPatch, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/pulls/%d", c.repoPath(), num),
			map[string]string{"state": "closed"}, http.StatusOK, nil); err != nil {
			return false, "", fmt.Errorf("close PR %s#%d: %w", c.repoSlug, num, err)
		}
		var rawVerified json.RawMessage
		if _, err := githubAPIGetJSON(ctx, c.api, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/pulls/%d", c.repoPath(), num), &rawVerified); err != nil {
			return false, "", fmt.Errorf("verify PR %s#%d closed: %w", c.repoSlug, num, err)
		}
		verified, valErr := validatePRResponse(rawVerified, num, true)
		if valErr != nil {
			return false, "", fmt.Errorf("verify PR %s#%d closed: %w; keeping linked refs pending", c.repoSlug, num, valErr)
		}
		if verified.State != "closed" {
			return false, "", fmt.Errorf("PR %s#%d still state=%q after PATCH closed", c.repoSlug, num, verified.State)
		}
		if !verified.matchesNumbered(num, e.HeadBranch, e.BaseBranch, e.TitlePrefix, e.Author) {
			return false, "", fmt.Errorf("PR %s#%d identity mismatch when verifying closure (number=%d head=%q base=%q title=%q author=%q)",
				c.repoSlug, num, verified.Number, verified.HeadRef, verified.BaseRef, verified.Title, verified.UserLogin)
		}
		if verified.Merged {
			return true, verified.MergeCommitSHA, nil
		}
		return true, "", nil
	}

	if e.Number > 0 {
		var rawPR json.RawMessage
		status, getErr := githubAPIJSON(ctx, c.api, http.MethodGet, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/pulls/%d", c.repoPath(), e.Number), nil, http.StatusOK, &rawPR)
		if status == http.StatusNotFound {
			return nil, nil, fmt.Errorf("recorded PR %s#%d returned HTTP 404; keeping linked refs pending", c.repoSlug, e.Number)
		}
		if getErr != nil {
			return nil, nil, fmt.Errorf("inspect PR %s#%d: %w", c.repoSlug, e.Number, getErr)
		}
		pr, valErr := validatePRResponse(rawPR, e.Number, true)
		if valErr != nil {
			return nil, nil, fmt.Errorf("inspect PR %s#%d: %w; keeping linked refs pending", c.repoSlug, e.Number, valErr)
		}
		if !pr.matchesNumbered(e.Number, e.HeadBranch, e.BaseBranch, e.TitlePrefix, e.Author) {
			return nil, nil, fmt.Errorf("refusing to close PR %s#%d: identity mismatch (number=%d head=%q base=%q title=%q author=%q)",
				c.repoSlug, e.Number, pr.Number, pr.HeadRef, pr.BaseRef, pr.Title, pr.UserLogin)
		}
		if pr.Merged {
			mergeSHAs = append(mergeSHAs, pr.MergeCommitSHA)
		}
		if pr.State == "open" {
			didClose, msha, err := closeAndVerify(e.Number)
			if err != nil {
				return closed, mergeSHAs, err
			}
			if didClose {
				closed = append(closed, e.Number)
			}
			if msha != "" && !slices.Contains(mergeSHAs, msha) {
				mergeSHAs = append(mergeSHAs, msha)
			}
		}
		if err := c.manifest.persistMergeTipForPR(c.repoSlug, e.ID, mergeSHAs); err != nil {
			return closed, mergeSHAs, fmt.Errorf("persist merge tip for PR %s#%d: %w", c.repoSlug, e.Number, err)
		}
		if err := c.manifest.retirePR(e.ID); err != nil {
			return closed, mergeSHAs, fmt.Errorf("retire PR %s#%d: %w", c.repoSlug, e.Number, err)
		}
		return closed, mergeSHAs, nil
	}

	// Collect ALL open PRs on exact headBranch from a stable listing before
	// closing any. Every list page must be a non-null JSON array and every
	// item must pass validatePRResponse before any field is inspected; any
	// malformed or ambiguous item keeps both linked refs pending.
	headQuery := url.QueryEscape(c.repoOwner() + ":" + e.HeadBranch)
	var candidates []int
	seen := make(map[int]bool)
	complete := false
	for page := 1; page <= canaryCleanupMaxPages; page++ {
		var rawPage json.RawMessage
		if _, err := githubAPIGetJSON(ctx, c.api, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/pulls?state=open&head=%s&per_page=100&page=%d", c.repoPath(), headQuery, page), &rawPage); err != nil {
			return nil, nil, fmt.Errorf("list open PRs for %s %s: %w", c.repoSlug, e.HeadBranch, err)
		}
		rawItems, err := decodeStrictJSONSlice(rawPage)
		if err != nil {
			return nil, nil, fmt.Errorf("list open PRs for %s %s: %w; keeping linked refs pending", c.repoSlug, e.HeadBranch, err)
		}
		for _, rawItem := range rawItems {
			pr, valErr := validatePRResponse(rawItem, 0, false)
			if valErr != nil {
				return nil, nil, fmt.Errorf("ambiguous open PR in head=%q search on %s: %w; keeping linked refs pending",
					e.HeadBranch, c.repoSlug, valErr)
			}
			if pr.HeadRef != e.HeadBranch {
				continue
			}
			if !pr.matches(e.HeadBranch, e.BaseBranch, e.TitlePrefix, e.Author) {
				return nil, nil, fmt.Errorf("ambiguous open PR %s#%d on exact head %q (base=%q want=%q title=%q author=%q); keeping linked refs pending",
					c.repoSlug, pr.Number, e.HeadBranch, pr.BaseRef, e.BaseBranch, pr.Title, pr.UserLogin)
			}
			if !seen[pr.Number] {
				seen[pr.Number] = true
				candidates = append(candidates, pr.Number)
			}
		}
		if len(rawItems) < 100 {
			complete = true
			break
		}
	}
	if !complete {
		return nil, nil, fmt.Errorf("incomplete PR pagination for %s %s: reached %d full pages", c.repoSlug, e.HeadBranch, canaryCleanupMaxPages)
	}
	for _, num := range candidates {
		didClose, msha, err := closeAndVerify(num)
		if err != nil {
			return closed, mergeSHAs, err
		}
		if didClose {
			closed = append(closed, num)
		}
		if msha != "" && !slices.Contains(mergeSHAs, msha) {
			mergeSHAs = append(mergeSHAs, msha)
		}
	}
	if err := c.manifest.persistMergeTipForPR(c.repoSlug, e.ID, mergeSHAs); err != nil {
		return closed, mergeSHAs, fmt.Errorf("persist merge tip for PR %s %s: %w", c.repoSlug, e.HeadBranch, err)
	}
	if err := c.manifest.retirePR(e.ID); err != nil {
		return closed, mergeSHAs, fmt.Errorf("retire PR %s %s: %w", c.repoSlug, e.HeadBranch, err)
	}
	return closed, mergeSHAs, nil
}

type restIssueIdentity struct {
	Number        int
	State         string
	Title         string
	Body          string
	IsPullRequest bool
	UserLogin     string
}

func validateIssueResponse(raw json.RawMessage, expectedNum int) (restIssueIdentity, error) {
	var doc struct {
		Number      *int            `json:"number"`
		State       *string         `json:"state"`
		Title       *string         `json:"title"`
		Body        json.RawMessage `json:"body"`
		PullRequest json.RawMessage `json:"pull_request"`
		User        json.RawMessage `json:"user"`
	}
	if err := decodeStrictJSONObject(raw, &doc); err != nil {
		return restIssueIdentity{}, fmt.Errorf("malformed issue payload: %w", err)
	}
	if doc.Number == nil || *doc.Number <= 0 {
		return restIssueIdentity{}, errors.New("malformed issue: missing or nonpositive number")
	}
	if expectedNum > 0 && *doc.Number != expectedNum {
		return restIssueIdentity{}, fmt.Errorf("issue number mismatch: got %d, want %d", *doc.Number, expectedNum)
	}
	if doc.State == nil || !isValidGitHubState(*doc.State) {
		return restIssueIdentity{}, errors.New("malformed issue: state must be open or closed")
	}
	if doc.Title == nil {
		return restIssueIdentity{}, errors.New("malformed issue: missing title")
	}
	var body string
	if bTrim := bytes.TrimSpace(doc.Body); len(bTrim) > 0 && string(bTrim) != "null" {
		if err := json.Unmarshal(bTrim, &body); err != nil {
			return restIssueIdentity{}, fmt.Errorf("malformed issue: body must be string or null: %w", err)
		}
	}
	var user struct {
		Login *string `json:"login"`
	}
	if err := decodeStrictJSONObject(doc.User, &user); err != nil || user.Login == nil || !isValidGitHubLogin(*user.Login) {
		return restIssueIdentity{}, errors.New("malformed issue: invalid user.login")
	}
	isPR := false
	if prTrim := bytes.TrimSpace(doc.PullRequest); len(prTrim) > 0 && string(prTrim) != "null" {
		var prObj map[string]json.RawMessage
		if err := decodeStrictJSONObject(prTrim, &prObj); err != nil {
			return restIssueIdentity{}, fmt.Errorf("malformed issue: pull_request must be object or null: %w", err)
		}
		isPR = true
	}
	return restIssueIdentity{
		Number:        *doc.Number,
		State:         *doc.State,
		Title:         *doc.Title,
		Body:          body,
		IsPullRequest: isPR,
		UserLogin:     *user.Login,
	}, nil
}

func (is restIssueIdentity) matches(title, bodyMarker, author string) bool {
	if is.IsPullRequest {
		return false
	}
	if title == "" || bodyMarker == "" || is.Title != title || !strings.Contains(is.Body, bodyMarker) {
		return false
	}
	return strings.EqualFold(is.UserLogin, author)
}

// cleanupIssueEntry verifies exact non-PR identity (title, unique bodyMarker,
// author, exact positive number, and valid open/closed state) before and after
// closing an owned issue. Every issue object read to make a cleanup decision
// passes validateIssueResponse before any field is read (PATCH checks status
// 200 and the independent post-PATCH numbered GET confirms closure). When
// number == 0, it collects all matching candidates from a stable paginated
// listing before closing any and returns an error if pagination is incomplete
// or any item/page is malformed.
func (c canaryCleaner) cleanupIssueEntry(ctx context.Context, e manifestIssueEntry) ([]int, error) {
	if e.Number < 0 {
		return nil, fmt.Errorf("issue %s %q has invalid negative recorded number %d; keeping pending", c.repoSlug, e.Title, e.Number)
	}
	if e.Title == "" || e.BodyMarker == "" || !isValidGitHubLogin(e.Author) {
		return nil, fmt.Errorf("issue %s %q has incomplete recorded identity; keeping pending", c.repoSlug, e.Title)
	}

	patchAndVerifyIssue := func(num int) error {
		if _, err := githubAPIJSON(ctx, c.api, http.MethodPatch, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/issues/%d", c.repoPath(), num),
			map[string]string{"state": "closed"}, http.StatusOK, nil); err != nil {
			return fmt.Errorf("close issue %s#%d: %w", c.repoSlug, num, err)
		}
		var rawVerified json.RawMessage
		if _, err := githubAPIGetJSON(ctx, c.api, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/issues/%d", c.repoPath(), num), &rawVerified); err != nil {
			return fmt.Errorf("verify issue %s#%d closed: %w", c.repoSlug, num, err)
		}
		verified, valErr := validateIssueResponse(rawVerified, num)
		if valErr != nil {
			return fmt.Errorf("verify issue %s#%d closed: %w", c.repoSlug, num, valErr)
		}
		if verified.State != "closed" {
			return fmt.Errorf("issue %s#%d still state=%q after PATCH closed", c.repoSlug, num, verified.State)
		}
		if !verified.matches(e.Title, e.BodyMarker, e.Author) {
			return fmt.Errorf("issue %s#%d identity mismatch when verifying closure (non-PR=%v title=%q author=%q)",
				c.repoSlug, num, !verified.IsPullRequest, verified.Title, verified.UserLogin)
		}
		return nil
	}

	if e.Number > 0 {
		var rawIssue json.RawMessage
		status, err := githubAPIJSON(ctx, c.api, http.MethodGet, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/issues/%d", c.repoPath(), e.Number), nil, http.StatusOK, &rawIssue)
		if status == http.StatusNotFound {
			if err := c.manifest.retireIssue(c.repoSlug, e.BodyMarker); err != nil {
				return nil, fmt.Errorf("retire absent issue %s#%d: %w", c.repoSlug, e.Number, err)
			}
			return nil, nil
		}
		if err != nil {
			return nil, fmt.Errorf("inspect issue %s#%d: %w", c.repoSlug, e.Number, err)
		}
		is, valErr := validateIssueResponse(rawIssue, e.Number)
		if valErr != nil {
			return nil, fmt.Errorf("inspect issue %s#%d: %w", c.repoSlug, e.Number, valErr)
		}
		if !is.matches(e.Title, e.BodyMarker, e.Author) {
			return nil, fmt.Errorf("refusing to close %s#%d: identity mismatch (non-PR=%v title=%q author=%q)",
				c.repoSlug, e.Number, !is.IsPullRequest, is.Title, is.UserLogin)
		}
		var closed []int
		if is.State == "open" {
			if err := patchAndVerifyIssue(e.Number); err != nil {
				return nil, err
			}
			closed = append(closed, e.Number)
		}
		if err := c.manifest.retireIssue(c.repoSlug, e.BodyMarker); err != nil {
			return closed, fmt.Errorf("retire issue %s#%d: %w", c.repoSlug, e.Number, err)
		}
		return closed, nil
	}

	// Collect all matching open issues from a stable listing before mutating.
	var candidates []int
	seen := make(map[int]bool)
	complete := false
	for page := 1; page <= canaryCleanupMaxPages; page++ {
		var rawPage json.RawMessage
		if _, err := githubAPIGetJSON(ctx, c.api, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/issues?state=open&per_page=100&page=%d", c.repoPath(), page), &rawPage); err != nil {
			return nil, fmt.Errorf("list open issues on %s (page %d): %w", c.repoSlug, page, err)
		}
		rawItems, err := decodeStrictJSONSlice(rawPage)
		if err != nil {
			return nil, fmt.Errorf("list open issues on %s (page %d): %w", c.repoSlug, page, err)
		}
		for _, rawItem := range rawItems {
			is, valErr := validateIssueResponse(rawItem, 0)
			if valErr != nil {
				return nil, fmt.Errorf("list open issues on %s (page %d): %w", c.repoSlug, page, valErr)
			}
			if !seen[is.Number] && is.matches(e.Title, e.BodyMarker, e.Author) {
				seen[is.Number] = true
				candidates = append(candidates, is.Number)
			}
		}
		if len(rawItems) < 100 {
			complete = true
			break
		}
	}
	if !complete {
		return nil, fmt.Errorf("incomplete issue pagination on %s: reached %d full pages without exhausting open issues", c.repoSlug, canaryCleanupMaxPages)
	}

	var closed []int
	for _, num := range candidates {
		// Recheck exact identity (including positive number and state) at mutation time.
		var rawIssue json.RawMessage
		status, err := githubAPIJSON(ctx, c.api, http.MethodGet, c.apiBaseURL, c.token,
			fmt.Sprintf("%s/issues/%d", c.repoPath(), num), nil, http.StatusOK, &rawIssue)
		if status == http.StatusNotFound {
			continue
		}
		if err != nil {
			return closed, fmt.Errorf("recheck issue %s#%d: %w", c.repoSlug, num, err)
		}
		is, valErr := validateIssueResponse(rawIssue, num)
		if valErr != nil {
			return closed, fmt.Errorf("recheck issue %s#%d: %w", c.repoSlug, num, valErr)
		}
		if !is.matches(e.Title, e.BodyMarker, e.Author) {
			return closed, fmt.Errorf("refusing to close %s#%d: identity changed before PATCH", c.repoSlug, num)
		}
		if is.State != "open" {
			continue
		}
		if err := patchAndVerifyIssue(num); err != nil {
			return closed, err
		}
		closed = append(closed, num)
	}
	if err := c.manifest.retireIssue(c.repoSlug, e.BodyMarker); err != nil {
		return closed, fmt.Errorf("retire issue %s (%s): %w", c.repoSlug, e.Title, err)
	}
	return closed, nil
}

// cleanupInventory cleans ONLY the unretired entries in c.manifest belonging to
// (c.repoSlug, c.tokenKind) in strict dependency order:
//  1. Close and verify owned PRs first; if a PR lookup or close fails, block
//     its linked refs and continue cleaning unrelated fixtures.
//  2. Delete unblocked owned refs after verifying tip SHA matches expectedSHAs.
//  3. Close owned issues after verifying identity (collecting before closing).
func (c canaryCleaner) cleanupInventory(ctx context.Context) (removed []string, errs []error) {
	if c.manifest == nil {
		return nil, nil
	}
	ctx, cancel := context.WithTimeout(ctx, c.effectiveTimeout())
	defer cancel()

	// Snapshot this cleaner's entries under lock.
	c.manifest.mu.Lock()
	var prs []manifestPREntry
	for _, e := range c.manifest.data.PRs {
		if !e.Retired && e.Repo == c.repoSlug && e.TokenKind == c.tokenKind {
			prs = append(prs, e)
		}
	}
	var refs []manifestRefEntry
	for _, e := range c.manifest.data.Refs {
		if !e.Retired && e.Repo == c.repoSlug && e.TokenKind == c.tokenKind {
			refs = append(refs, e)
		}
	}
	var issues []manifestIssueEntry
	for _, e := range c.manifest.data.Issues {
		if !e.Retired && e.Repo == c.repoSlug && e.TokenKind == c.tokenKind {
			issues = append(issues, e)
		}
	}
	c.manifest.mu.Unlock()

	blockedPRs := make(map[string]bool)
	blockedRefs := make(map[string]bool)
	mergeSHAsByPR := make(map[string][]string)

	for _, pr := range prs {
		closed, mshas, err := c.cleanupPREntry(ctx, pr)
		if len(mshas) > 0 && pr.ID != "" {
			mergeSHAsByPR[pr.ID] = mshas
		}
		for _, num := range closed {
			removed = append(removed, fmt.Sprintf("PR %s#%d (%s)", c.repoSlug, num, pr.HeadBranch))
		}
		if err != nil {
			errs = append(errs, err)
			if pr.ID != "" {
				blockedPRs[pr.ID] = true
			}
			if pr.HeadRef != "" {
				blockedRefs[pr.HeadRef] = true
			}
			if pr.BaseRef != "" {
				blockedRefs[pr.BaseRef] = true
			}
		}
	}

	for _, ref := range refs {
		if (ref.PRID != "" && blockedPRs[ref.PRID]) || blockedRefs[ref.Ref] {
			errs = append(errs, fmt.Errorf("skipped ref %s refs/%s: linked PR cleanup failed", c.repoSlug, ref.Ref))
			continue
		}
		deleted, err := c.cleanupRefEntry(ctx, ref, mergeSHAsByPR[ref.PRID])
		if deleted {
			removed = append(removed, fmt.Sprintf("ref %s refs/%s", c.repoSlug, ref.Ref))
		}
		if err != nil {
			errs = append(errs, err)
		}
	}

	for _, is := range issues {
		closed, err := c.cleanupIssueEntry(ctx, is)
		for _, num := range closed {
			removed = append(removed, fmt.Sprintf("issue %s#%d (%s)", c.repoSlug, num, is.Title))
		}
		if err != nil {
			errs = append(errs, err)
		}
	}

	return removed, errs
}

// registerInventoryCleanup registers a single coordinated, bounded t.Cleanup
// callback using context.Background() (never t.Context()) for this cleaner.
func (c canaryCleaner) registerInventoryCleanup(t *testing.T) {
	t.Helper()
	t.Cleanup(func() {
		removed, errs := c.cleanupInventory(context.Background())
		for _, item := range removed {
			t.Logf("cleanup: removed leftover %s", item)
		}
		for _, err := range errs {
			t.Errorf("cleanup: %v", err)
		}
	})
}

// validateCollabPreflightRepo validates the collaborator repository: private,
// valid default branch outside agent/, and owned by a different account than
// the canary repository.
func validateCollabPreflightRepo(pre githubRepoPreflight, canaryOwner, expectedPrefix, expectedHeartbeat string) error {
	if err := validatePreflightRepo(pre, expectedPrefix, expectedHeartbeat); err != nil {
		return err
	}
	if pre.Owner.Login == "" || strings.EqualFold(pre.Owner.Login, canaryOwner) {
		return fmt.Errorf("collaborator repository %s is owned by %q, want a different account than canary owner %q", pre.FullName, pre.Owner.Login, canaryOwner)
	}
	return nil
}

type realGitHubTokenKind string

const (
	tokenKindFineGrained      realGitHubTokenKind = "fine-grained"
	tokenKindClassicBroad     realGitHubTokenKind = "classic-broad"
	tokenKindClassicNoProject realGitHubTokenKind = "classic-noproject"
)

// realGitHubTokenRunContext passes the live ephemeral Bastion, oracle, and
// fixture identifiers for one token pass to plug-in suites (such as GitHub
// Projects from branch agent/aog-release-3/gh-projects).
type realGitHubTokenRunContext struct {
	tokenKind     realGitHubTokenKind
	token         string
	broadPAT      string
	envCfg        realGitHubEnvConfig
	runID         string
	nonce         string
	wsDir         string
	issueNumber   int
	probePRNumber int
	manifest      *canaryCleanupManifest
	api           *http.Client
	oracle        ghReadOracle
	gw            func(t *testing.T, step, dir string, args ...string) commandResult
	// gwCleanup runs gw with an explicit context (never t.Context()) so
	// t.Cleanup callbacks run cleanly after test failure or cancellation.
	gwCleanup func(ctx context.Context, dir string, args ...string) (commandResult, error)
	// broadCleanup runs gw/gh with the broad project-capable credential and an
	// explicit context so unexpected unscoped draft creations can be cleaned up.
	broadCleanup func(ctx context.Context, dir string, args ...string) (commandResult, error)
}

// Optional plug-in hooks for GitHub Projects (branch agent/aog-release-3/gh-projects).
var (
	realGitHubProjectsExtraRules func(owner string) []string
	realGitHubProjectsHook       func(t *testing.T, rc realGitHubTokenRunContext)
)

// runRealGitHubProjectsReads runs the GitHub Projects read commands side by
// side against native gh 2.107.0 with the pass's token.
func runRealGitHubProjectsReads(t *testing.T, rc realGitHubTokenRunContext, owner string, projectNumber int) {
	t.Helper()
	num := strconv.Itoa(projectNumber)
	readCmds := []struct {
		step string
		args []string
	}{
		{"project-list-text", []string{"project", "list", "--owner", owner}},
		{"project-list-json", []string{"project", "list", "--owner", owner, "--format", "json"}},
		{"project-view-text", []string{"project", "view", num, "--owner", owner}},
		{"project-view-json", []string{"project", "view", num, "--owner", owner, "--format", "json"}},
		{"project-field-list-text", []string{"project", "field-list", num, "--owner", owner}},
		{"project-field-list-json", []string{"project", "field-list", num, "--owner", owner, "--format", "json"}},
		{"project-item-list-text", []string{"project", "item-list", num, "--owner", owner, "--limit", "100"}},
		{"project-item-list-json", []string{"project", "item-list", num, "--owner", owner, "--limit", "100", "--format", "json"}},
	}
	for _, cmd := range readCmds {
		if rc.tokenKind == tokenKindClassicBroad {
			rc.oracle.compareSuccess(t, cmd.step, rc.wsDir, false, cmd.args...)
		} else {
			rc.oracle.compare(t, cmd.step, rc.wsDir, false, cmd.args...)
		}
	}
}

type validatedProjectItem struct {
	ID    string
	Title string
}

type validatedProjectItemList struct {
	Items      []validatedProjectItem
	TotalCount int
}

func validateProjectDraftEntry(owner string, projectNumber int, draftTitle, itemID string) error {
	if !isValidGitHubLogin(owner) {
		return fmt.Errorf("malformed project draft: invalid owner %q", owner)
	}
	if projectNumber <= 0 {
		return fmt.Errorf("malformed project draft: nonpositive project_number %d", projectNumber)
	}
	if draftTitle == "" || strings.TrimSpace(draftTitle) != draftTitle {
		return fmt.Errorf("malformed project draft: invalid draft_title %q", draftTitle)
	}
	if itemID != "" && strings.TrimSpace(itemID) != itemID {
		return fmt.Errorf("malformed project draft: invalid item_id %q", itemID)
	}
	return nil
}

func validateProjectItemListResponse(raw json.RawMessage) (validatedProjectItemList, error) {
	var doc struct {
		Items      json.RawMessage `json:"items"`
		TotalCount *int            `json:"totalCount"`
	}
	if err := decodeStrictJSONObject(raw, &doc); err != nil {
		return validatedProjectItemList{}, fmt.Errorf("malformed project item-list payload: %w", err)
	}
	if doc.TotalCount == nil || *doc.TotalCount < 0 {
		return validatedProjectItemList{}, errors.New("malformed project item-list: missing or negative totalCount")
	}
	rawItems, err := decodeStrictJSONSlice(doc.Items)
	if err != nil {
		return validatedProjectItemList{}, fmt.Errorf("malformed project item-list.items: %w", err)
	}
	out := validatedProjectItemList{
		Items:      make([]validatedProjectItem, 0, len(rawItems)),
		TotalCount: *doc.TotalCount,
	}
	for _, rawItem := range rawItems {
		var it struct {
			ID    *string `json:"id"`
			Title *string `json:"title"`
		}
		if err := decodeStrictJSONObject(rawItem, &it); err != nil {
			return validatedProjectItemList{}, fmt.Errorf("malformed project item: %w", err)
		}
		if it.ID == nil || *it.ID == "" || strings.TrimSpace(*it.ID) != *it.ID {
			return validatedProjectItemList{}, errors.New("malformed project item: missing or invalid id")
		}
		if it.Title == nil {
			return validatedProjectItemList{}, errors.New("malformed project item: missing title")
		}
		out.Items = append(out.Items, validatedProjectItem{ID: *it.ID, Title: *it.Title})
	}
	return out, nil
}

// cleanupProjectDraftByTitle locates and deletes an unretired disposable draft
// item using cleanupCmd with an explicit context. Validates both the draft
// identity and the item-list JSON response strictly, failing loudly on
// malformed data, listing/parse errors, or truncated pagination.
func cleanupProjectDraftByTitle(
	ctx context.Context,
	cleanupCmd func(ctx context.Context, args ...string) (commandResult, error),
	owner string,
	projectNumber int,
	draftTitle, knownID string,
) (deletedID string, err error) {
	if err := validateProjectDraftEntry(owner, projectNumber, draftTitle, knownID); err != nil {
		return "", err
	}
	num := strconv.Itoa(projectNumber)
	id := knownID
	if id == "" {
		const itemLimit = 100
		res, err := cleanupCmd(ctx, "gh", "project", "item-list", num, "--owner", owner, "--limit", strconv.Itoa(itemLimit), "--format", "json")
		if err != nil {
			return "", fmt.Errorf("list project items for %s/%d: %w", owner, projectNumber, err)
		}
		if res.code != 0 {
			return "", fmt.Errorf("list project items for %s/%d: exit %d", owner, projectNumber, res.code)
		}
		listed, err := validateProjectItemListResponse(json.RawMessage(res.out))
		if err != nil {
			return "", fmt.Errorf("decode project item-list for %s/%d: %w", owner, projectNumber, err)
		}
		for _, it := range listed.Items {
			if it.Title == draftTitle {
				id = it.ID
				break
			}
		}
		if id == "" {
			if listed.TotalCount > len(listed.Items) || len(listed.Items) >= itemLimit {
				return "", fmt.Errorf("incomplete project item listing for %s/%d (%d/%d items); could not verify absence of %q",
					owner, projectNumber, len(listed.Items), listed.TotalCount, draftTitle)
			}
			return "", nil
		}
	}
	res, err := cleanupCmd(ctx, "gh", "project", "item-delete", num, "--owner", owner, "--id", id)
	if err != nil || res.code != 0 {
		return "", fmt.Errorf("delete draft item %s (%s) from %s/%d: err=%v code=%d", id, draftTitle, owner, projectNumber, err, res.code)
	}
	return id, nil
}

// runRealGitHubProjectsWrites exercises GitHub Projects write commands using
// disposable per-run items and verified initial state, registering bounded
// independent cleanup (using context.Background(), never t.Context()) BEFORE
// EVERY mutation attempt (both broad and unscoped).
func runRealGitHubProjectsWrites(t *testing.T, rc realGitHubTokenRunContext, owner string, projectNumber int, projectTitle string) {
	t.Helper()
	num := strconv.Itoa(projectNumber)
	draftTitle := fmt.Sprintf("gw canary draft [run:%s token:%s id:%s]", rc.runID, rc.tokenKind, rc.nonce)

	cleanupCmd := func(ctx context.Context, args ...string) (commandResult, error) {
		if rc.gwCleanup != nil {
			return rc.gwCleanup(ctx, rc.wsDir, args...)
		}
		return runCommandWithContext(ctx, rc.wsDir, rc.oracle.gwEnv, rc.oracle.gwBin, args...)
	}
	draftRecoveryCmd := cleanupCmd
	if rc.broadCleanup != nil {
		draftRecoveryCmd = func(ctx context.Context, args ...string) (commandResult, error) {
			return rc.broadCleanup(ctx, rc.wsDir, args...)
		}
	}

	// Register inventory & recovery for the disposable draft BEFORE any
	// creation attempt (including unscoped tokens, so an unexpected creation
	// is still cleaned up).
	rc.manifest.recordProjectDraft(t, manifestProjectDraftEntry{
		Owner:         owner,
		ProjectNumber: projectNumber,
		TokenKind:     rc.tokenKind,
		DraftTitle:    draftTitle,
	})
	var draftMu sync.Mutex
	draftID := ""
	draftDeleted := false
	t.Cleanup(func() {
		draftMu.Lock()
		id, done := draftID, draftDeleted
		draftMu.Unlock()
		if done {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), canaryCleanupTimeout)
		defer cancel()
		delID, err := cleanupProjectDraftByTitle(ctx, draftRecoveryCmd, owner, projectNumber, draftTitle, id)
		if err != nil {
			t.Errorf("cleanup: %v", err)
			return
		}
		if err := rc.manifest.retireProjectDraft(draftTitle); err != nil {
			t.Errorf("cleanup: retire project draft %q: %v", draftTitle, err)
		}
		if delID != "" {
			t.Logf("cleanup: deleted leftover draft item %s (%s) from %s/%d", delID, draftTitle, owner, projectNumber)
		}
	})

	if rc.tokenKind != tokenKindClassicBroad {
		// Unscoped tokens must specifically refuse project creation on BOTH
		// bx gh and native gh. Run bx gh first and verify before invoking
		// native gh, recording any unexpected ID for cleanup.
		gwArgs := []string{"gh", "project", "item-create", num, "--owner", owner, "--title", draftTitle, "--format", "json"}
		gwRes := runCommand(t, rc.wsDir, rc.oracle.envWithTerm(rc.oracle.gwEnv, false), rc.oracle.gwBin, gwArgs...)
		if gwRes.code == 0 {
			var created struct {
				ID string `json:"id"`
			}
			if json.Unmarshal([]byte(gwRes.out), &created) == nil && created.ID != "" {
				draftMu.Lock()
				draftID = created.ID
				draftMu.Unlock()
				rc.manifest.updateProjectDraftID(t, draftTitle, created.ID)
			}
		}
		if err := checkProjectsRefusal(gwRes, "bx gh project item-create ("+string(rc.tokenKind)+")"); err != nil {
			t.Fatalf("step project-item-create-unscoped: %v", err)
		}

		nativeArgs := []string{"project", "item-create", num, "--owner", owner, "--title", draftTitle, "--format", "json"}
		nativeRes := runCommand(t, rc.wsDir, rc.oracle.envWithTerm(rc.oracle.ghEnv, false), rc.oracle.ghOracleBin, nativeArgs...)
		if nativeRes.code == 0 {
			var created struct {
				ID string `json:"id"`
			}
			if json.Unmarshal([]byte(nativeRes.out), &created) == nil && created.ID != "" {
				draftMu.Lock()
				draftID = created.ID
				draftMu.Unlock()
				rc.manifest.updateProjectDraftID(t, draftTitle, created.ID)
			}
		}
		if err := checkProjectsRefusal(nativeRes, "native gh project item-create ("+string(rc.tokenKind)+")"); err != nil {
			t.Fatalf("step project-item-create-unscoped: %v", err)
		}

		// Both refused without creating anything; retire the pre-registered draft.
		draftMu.Lock()
		draftDeleted = true
		draftMu.Unlock()
		if err := rc.manifest.retireProjectDraft(draftTitle); err != nil {
			t.Fatalf("retire project draft %q: %v", draftTitle, err)
		}
		return
	}

	var draft struct {
		ID   string `json:"id"`
		Type string `json:"type"`
	}
	draftOut := rc.gw(t, "project-item-create", rc.wsDir,
		"gh", "project", "item-create", num, "--owner", owner, "--title", draftTitle, "--format", "json").out
	if err := json.Unmarshal([]byte(draftOut), &draft); err != nil || draft.Type != "DraftIssue" || draft.ID == "" {
		t.Fatalf("step project-item-create: decode %q: %v (%+v)", formatSafeOutput(draftOut, rc.oracle.secrets), err, draft)
	}
	draftMu.Lock()
	draftID = draft.ID
	draftMu.Unlock()
	rc.manifest.updateProjectDraftID(t, draftTitle, draft.ID)

	rc.oracle.compareSuccess(t, "project-item-list-populated", rc.wsDir, false,
		"project", "item-list", num, "--owner", owner, "--limit", "100", "--format", "json")
	rc.gw(t, "project-item-archive", rc.wsDir,
		"gh", "project", "item-archive", num, "--owner", owner, "--id", draft.ID)
	rc.gw(t, "project-item-unarchive", rc.wsDir,
		"gh", "project", "item-archive", num, "--owner", owner, "--id", draft.ID, "--undo")
	rc.gw(t, "project-item-delete-draft", rc.wsDir,
		"gh", "project", "item-delete", num, "--owner", owner, "--id", draft.ID)
	draftMu.Lock()
	draftDeleted = true
	draftMu.Unlock()
	if err := rc.manifest.retireProjectDraft(draftTitle); err != nil {
		t.Fatalf("retire project draft %q: %v", draftTitle, err)
	}

	// Verify initial absence before adding/removing the canary issue so cleanup
	// can never delete a pre-existing project membership.
	issueNum := strconv.Itoa(rc.issueNumber)
	issueURL := fmt.Sprintf("https://github.com/%s/issues/%d", rc.envCfg.repoSlug, rc.issueNumber)
	var beforeIssue struct {
		ProjectItems []struct {
			Title string `json:"title"`
		} `json:"projectItems"`
	}
	rc.oracle.compareJSON(t, "issue-view-projectItems-before", rc.wsDir, &beforeIssue,
		"issue", "view", issueNum, "-R", rc.envCfg.repoSlug, "--json", "projectItems")
	for _, pi := range beforeIssue.ProjectItems {
		if pi.Title == projectTitle {
			t.Fatalf("step project-item-add: issue %s#%d is already in project %q before mutation", rc.envCfg.repoSlug, rc.issueNumber, projectTitle)
		}
	}

	var issueRemovedMu sync.Mutex
	issueRemoved := false
	t.Cleanup(func() {
		issueRemovedMu.Lock()
		done := issueRemoved
		issueRemovedMu.Unlock()
		if done {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), canaryCleanupTimeout)
		defer cancel()
		if res, err := cleanupCmd(ctx, "gh", "issue", "edit", issueNum, "-R", rc.envCfg.repoSlug, "--remove-project", projectTitle); err != nil || res.code != 0 {
			t.Errorf("cleanup: failed to remove project %q from issue %s#%d: err=%v code=%d", projectTitle, rc.envCfg.repoSlug, rc.issueNumber, err, res.code)
			return
		}
		t.Logf("cleanup: removed leftover project %q from issue %s#%d", projectTitle, rc.envCfg.repoSlug, rc.issueNumber)
	})

	itemID := strings.TrimSpace(rc.gw(t, "project-item-add", rc.wsDir,
		"gh", "project", "item-add", num, "--owner", owner, "--url", issueURL).out)
	if !strings.HasPrefix(itemID, "PVTI_") {
		t.Fatalf("step project-item-add: printed %q, want PVTI_ item ID", itemID)
	}
	rc.gw(t, "project-item-edit", rc.wsDir,
		"gh", "project", "item-edit", num, "--owner", owner, "--url", issueURL, "--field", "Status", "--value", "Done")
	rc.oracle.compareSuccess(t, "issue-view-projectItems-populated", rc.wsDir, false,
		"issue", "view", issueNum, "-R", rc.envCfg.repoSlug, "--json", "number,title,projectItems")
	rc.gw(t, "project-item-delete", rc.wsDir,
		"gh", "project", "item-delete", num, "--owner", owner, "--id", itemID)
	rc.gw(t, "issue-edit-add-project", rc.wsDir,
		"gh", "issue", "edit", issueNum, "-R", rc.envCfg.repoSlug, "--add-project", projectTitle)
	rc.gw(t, "issue-edit-remove-project", rc.wsDir,
		"gh", "issue", "edit", issueNum, "-R", rc.envCfg.repoSlug, "--remove-project", projectTitle)
	issueRemovedMu.Lock()
	issueRemoved = true
	issueRemovedMu.Unlock()

	if rc.probePRNumber > 0 {
		prNum := strconv.Itoa(rc.probePRNumber)
		var beforePR struct {
			ProjectItems []struct {
				Title string `json:"title"`
			} `json:"projectItems"`
		}
		rc.oracle.compareJSON(t, "pr-view-projectItems-before", rc.wsDir, &beforePR,
			"pr", "view", prNum, "-R", rc.envCfg.repoSlug, "--json", "projectItems")
		for _, pi := range beforePR.ProjectItems {
			if pi.Title == projectTitle {
				t.Fatalf("step pr-edit-add-project: PR %s#%d is already in project %q before mutation", rc.envCfg.repoSlug, rc.probePRNumber, projectTitle)
			}
		}
		var prRemovedMu sync.Mutex
		prRemoved := false
		t.Cleanup(func() {
			prRemovedMu.Lock()
			done := prRemoved
			prRemovedMu.Unlock()
			if done {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), canaryCleanupTimeout)
			defer cancel()
			if res, err := cleanupCmd(ctx, "gh", "pr", "edit", prNum, "-R", rc.envCfg.repoSlug, "--remove-project", projectTitle); err != nil || res.code != 0 {
				t.Errorf("cleanup: failed to remove project %q from PR %s#%d: err=%v code=%d", projectTitle, rc.envCfg.repoSlug, rc.probePRNumber, err, res.code)
				return
			}
			t.Logf("cleanup: removed leftover project %q from PR %s#%d", projectTitle, rc.envCfg.repoSlug, rc.probePRNumber)
		})
		rc.gw(t, "pr-edit-add-project", rc.wsDir,
			"gh", "pr", "edit", prNum, "-R", rc.envCfg.repoSlug, "--add-project", projectTitle)
		rc.gw(t, "pr-edit-remove-project", rc.wsDir,
			"gh", "pr", "edit", prNum, "-R", rc.envCfg.repoSlug, "--remove-project", projectTitle)
		prRemovedMu.Lock()
		prRemoved = true
		prRemovedMu.Unlock()
	}
}
