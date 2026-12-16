package main

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unicode"

	"golang.org/x/sys/unix"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	ghsvc "github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubactions"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubscopes"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/oracletools"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

// githubBlankBody reports whether GitHub refuses body as blank where it
// requires one (a comment, or a comment or request-changes review): empty or
// only whitespace. This models GitHub's presence validation, which counts
// whitespace as blank; it is not yet observed against real GitHub (the
// real-GitHub e2e test's pr-writes step pins it for reviews).
func githubBlankBody(body string) bool {
	return strings.TrimSpace(body) == ""
}

// githubBlankCommentREST is the 422 body the fakes answer a blank REST
// comment with.
var githubBlankCommentREST = map[string]any{
	"message": "Validation Failed",
	"errors":  []any{map[string]any{"resource": "IssueComment", "code": "missing_field", "field": "body"}},
}

// githubBlankReviewREST is the 422 body the fakes answer a comment or
// request-changes review with a blank body with.
var githubBlankReviewREST = map[string]any{
	"message": "Unprocessable Entity",
	"errors":  []string{"Body can't be blank"},
}

// githubBlankBodyGraphQL is the GraphQL response the fakes answer a blank
// body in mutation with.
func githubBlankBodyGraphQL(mutation string) map[string]any {
	return map[string]any{
		"data": map[string]any{mutation: nil},
		"errors": []any{map[string]any{
			"type": "UNPROCESSABLE", "message": "Body cannot be blank", "path": []any{mutation},
		}},
	}
}

// ghTelemetryOff turns off gh's usage telemetry, for the oracle gh and for
// the native gh bx gh hands off to. With telemetry on, gh writes a device id
// to $HOME/.local/state/gh on every run, and a sampled run starts a
// detached `gh send-telemetry` that nothing waits for. That child writes the
// device id again if it is missing, so it can refill a test's HOME while
// TempDir cleanup removes it.
const (
	ghTelemetryOff     = "GH_TELEMETRY=disabled"
	ghNoUpdateNotifier = "GH_NO_UPDATE_NOTIFIER=1"
)

// requireNoGHTelemetry fails the test if gh recorded telemetry under home
// (the device id every run with telemetry on writes). Call it right after
// creating home with t.TempDir, so the check runs before home is removed.
func requireNoGHTelemetry(t *testing.T, home string) {
	t.Helper()
	deviceID := filepath.Join(home, ".local", "state", "gh", "device-id")
	t.Cleanup(func() {
		switch _, err := os.Lstat(deviceID); {
		case err == nil:
			t.Errorf("gh telemetry is on: gh wrote %s", deviceID)
		case !errors.Is(err, os.ErrNotExist):
			t.Errorf("check for gh telemetry: %v", err)
		}
	})
}

func requireGHOracle(t *testing.T) string {
	t.Helper()
	oracle := os.Getenv("GW_GH_ORACLE")
	if oracle == "" {
		if os.Getenv("GW_REQUIRE_GH_ORACLE") != "" {
			t.Fatal("GW_GH_ORACLE is required")
		}
		t.Skip("set GW_GH_ORACLE to the provisioned gh binary")
	}
	if !filepath.IsAbs(oracle) {
		t.Fatalf("GW_GH_ORACLE must be an absolute path (got %q)", oracle)
	}
	tool, versionRe := oracletools.MustTool(t, "gh")
	home := t.TempDir()
	requireNoGHTelemetry(t, home)
	code, out, errOut := runSubprocess(t, home, []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + home,
		"XDG_CONFIG_HOME=" + filepath.Join(home, "xdg"),
		"GH_CONFIG_DIR=" + filepath.Join(home, "ghcfg"),
		"LC_ALL=C",
		ghTelemetryOff,
		ghNoUpdateNotifier,
	}, nil, oracle, "--version")
	firstLine, _, _ := strings.Cut(string(out), "\n")
	if code != 0 || !versionRe.MatchString(firstLine) {
		t.Fatalf("unexpected GW_GH_ORACLE version: code=%d out=%q err=%q (want gh version %s)", code, out, errOut, tool.Version)
	}
	return oracle
}

// gqlSelField and parseTestGQLSelection project a complete GraphQL fixture map
// down to the exact fields and aliases requested by either `gh 2.107.0`
// (`shurcooL/githubv4`, which rejects unrequested fields) or `internal/github`.
type gqlSelField struct {
	alias string
	name  string
	args  string
	sub   []gqlSelField
}

func parseTestGQLSelection(q string) (map[string][]gqlSelField, []gqlSelField) {
	frags := map[string][]gqlSelField{}
	i, n := 0, len(q)
	skipWS := func() {
		for i < n {
			if unicode.IsSpace(rune(q[i])) || q[i] == ',' {
				i++
			} else if q[i] == '#' {
				for i < n && q[i] != '\n' {
					i++
				}
			} else {
				break
			}
		}
	}
	readIdent := func() string {
		skipWS()
		s := i
		for i < n && (unicode.IsLetter(rune(q[i])) || unicode.IsDigit(rune(q[i])) || q[i] == '_') {
			i++
		}
		return q[s:i]
	}
	readParens := func() string {
		skipWS()
		if i >= n || q[i] != '(' {
			return ""
		}
		start := i
		d, inS := 0, false
		for i < n {
			c := q[i]
			i++
			if c == '"' && (i < 2 || q[i-2] != '\\') {
				inS = !inS
			} else if !inS {
				if c == '(' {
					d++
				} else if c == ')' {
					d--
					if d == 0 {
						break
					}
				}
			}
		}
		return q[start:i]
	}
	var parseBlock func() []gqlSelField
	parseBlock = func() []gqlSelField {
		skipWS()
		if i >= n || q[i] != '{' {
			return nil
		}
		i++
		var fs []gqlSelField
		for {
			skipWS()
			if i >= n || q[i] == '}' {
				if i < n {
					i++
				}
				break
			}
			if strings.HasPrefix(q[i:], "...") {
				i += 3
				skipWS()
				w := readIdent()
				if w == "on" {
					typeName := readIdent()
					for _, subF := range parseBlock() {
						if subF.args == "" {
							subF.args = "@on:" + typeName
						}
						fs = append(fs, subF)
					}
				} else if w == "" {
					fs = append(fs, parseBlock()...)
				} else {
					fs = append(fs, gqlSelField{name: "..." + w})
				}
				continue
			}
			id := readIdent()
			if id == "" {
				i++
				continue
			}
			alias, name := id, id
			skipWS()
			if i < n && q[i] == ':' {
				i++
				name = readIdent()
			}
			argStr := readParens()
			skipWS()
			for i < n && q[i] == '@' {
				i++
				_ = readIdent()
				_ = readParens()
				skipWS()
			}
			var sub []gqlSelField
			if i < n && q[i] == '{' {
				sub = parseBlock()
			}
			fs = append(fs, gqlSelField{alias: alias, name: name, args: argStr, sub: sub})
		}
		return fs
	}

	var root []gqlSelField
	for {
		skipWS()
		if i >= n {
			break
		}
		if q[i] == '{' {
			root = append(root, parseBlock()...)
			continue
		}
		kw := readIdent()
		switch kw {
		case "fragment":
			fn := readIdent()
			_ = readIdent()
			_ = readIdent()
			frags[fn] = parseBlock()
		case "query", "mutation":
			skipWS()
			if i < n && q[i] != '(' && q[i] != '{' {
				_ = readIdent()
			}
			_ = readParens()
			root = append(root, parseBlock()...)
		default:
			if kw == "" {
				i++
			}
		}
	}
	return frags, root
}

func projectTestGQL(val any, fields []gqlSelField, frags map[string][]gqlSelField) any {
	if val == nil || len(fields) == 0 {
		return val
	}
	switch v := val.(type) {
	case []any:
		out := make([]any, len(v))
		for idx, e := range v {
			out[idx] = projectTestGQL(e, fields, frags)
		}
		return out
	case map[string]any:
		objType, _ := v["__typename"].(string)
		var exp []gqlSelField
		var expand func([]gqlSelField)
		expand = func(fs []gqlSelField) {
			for _, f := range fs {
				if strings.HasPrefix(f.name, "...") {
					expand(frags[strings.TrimPrefix(f.name, "...")])
					continue
				}
				if strings.HasPrefix(f.args, "@on:") {
					wantType := strings.TrimPrefix(f.args, "@on:")
					if objType != "" && objType != wantType &&
						!(wantType == "Actor" || wantType == "RepositoryOwner") {
						continue
					}
				}
				exp = append(exp, f)
			}
		}
		expand(fields)

		type merged struct {
			name string
			args string
			sub  []gqlSelField
		}
		var order []string
		byA := map[string]*merged{}
		for _, f := range exp {
			m, ok := byA[f.alias]
			if !ok {
				m = &merged{name: f.name, args: f.args}
				byA[f.alias] = m
				order = append(order, f.alias)
			}
			m.sub = append(m.sub, f.sub...)
		}
		out := map[string]any{}
		for _, a := range order {
			m := byA[a]
			if fn, ok := v["__resolve_"+m.name].(func(string, string) any); ok {
				out[a] = projectTestGQL(fn(a, m.args), m.sub, frags)
				continue
			}
			// Resolve the field by its schema name so an alias such as
			// `databaseId: fullDatabaseId` gets the aliased field's value and
			// type; alias-only fixture keys remain as a fallback.
			raw, ok := v[m.name]
			if !ok {
				raw, ok = v[a]
			}
			if !ok {
				continue
			}
			out[a] = projectTestGQL(raw, m.sub, frags)
		}
		return out
	default:
		return val
	}
}

const (
	testGHRepo         = "Acme/widgets"
	testGHRepoID       = int64(123)
	testGHDocsRepo     = "Acme/docs"
	testGHDocsRepoID   = int64(124)
	testGHGatewayToken = "ghp_gateway_upstream_fixture_token_012345"
	testGHOracleToken  = "ghp_oracle_direct_fixture_token_012345678"
	testGHHeadSHA      = "0123456789abcdef0123456789abcdef01234567"
	// testGHEscapeDiff is a pull request diff carrying an ESC sequence and a
	// C1 control (prMode "escape_diff").
	testGHEscapeDiff = "diff --git a/colors.go b/colors.go\n" +
		"index 0000001..0000002 100644\n" +
		"--- a/colors.go\n" +
		"+++ b/colors.go\n" +
		"@@ -1 +1,3 @@\n" +
		" package colors\n" +
		"+const Red = \"\x1b[31mred\x1b[0m\"\n" +
		"+const CSI = \"\u009b32m\"\n"
)

// ghInvalidUTF8Diff is a pull request diff whose invalid UTF-8 byte is rest
// bytes from its end (prMode "invalid_utf8_diff_<rest>").
func ghInvalidUTF8Diff(rest int) string {
	return "diff --git a/bad.go b/bad.go\n" +
		"index 0000001..0000002 100644\n" +
		"--- a/bad.go\n" +
		"+++ b/bad.go\n" +
		"@@ -1 +1,2 @@\n" +
		" package bad\n" +
		"+var Bad = \"\xff" + strings.Repeat("y", rest-2) + "\n"
}

// ghRun100CreatedAt is when the fixture's workflow run 100 was created.
var ghRun100CreatedAt = time.Date(2024, 2, 1, 0, 0, 0, 0, time.UTC)

type ghFixtureState struct {
	mu sync.Mutex

	prMode     string // "populated", "empty", "draft", "closed", "merged", "queue", "scrub", "list_empty", "bot_reviewers"
	issueMode  string // "populated", "empty", "closed", "scrub", "list_empty"
	runsMode   string // "populated", "empty", "success", "in_progress", "job_in_progress", "workflow_fail", "watch_fail"
	checksMode string // "", "all_pass", "has_fail", "cancelled_only", "empty", "forbidden"
	repoMode   string // "", "no_readme", "empty"
	// projectsMode "forbidden" answers as GitHub does a credential that
	// cannot read the projects: every project item is null, with a
	// FORBIDDEN error at its path. "no_scope" answers as GitHub does a
	// classic token without the read:project scope: a query selecting
	// project items is refused whole (githubscopes.ProjectRefusal).
	// "repo_workflow" answers as GitHub does a classic token with scopes
	// repo and workflow only: project items and team reviewers refused.
	projectsMode      string
	multiPage         bool
	issueLinks        bool // issue #7 has a parent, sub-issues and blocking links across repositories
	customBodyActive  bool
	customBody        string
	prHeadRef         string
	prHeadSHA         string
	watchFrameFetched bool
	watchCompleted    bool
	lastCreatedPR     map[string]any
	lastEditedPR      map[string]any
	lastReviewedPR    map[string]any
	lastMergedPR      map[string]any
	lastCreatedIss    map[string]any
	lastIssueState    map[string]any
	lastCloseReason   string
	lastMergeMethod   string
	lastCommentBody   string
	lastRunsQuery     string
	lastRunsStatus    string
	lastHost          string
	// projects answers GitHub Projects (v2) queries when set
	// (gh_project_test.go).
	projects *ghProjectFixture

	// rerunMode places run 100 where GitHub refuses a re-run: "expired"
	// (created more than 30 days before the re-run) or "attempt_limit"
	// (re-run the maximum number of times). "" re-runs it an hour after
	// it was created, which GitHub accepts.
	rerunMode string

	calls  atomic.Int64
	writes atomic.Int64

	smallLog   string
	zipBytes   []byte
	stepLogZip []byte
	runLogZips map[string][]byte // by logArchive mode other than "" and "expired"
	unitLogs   map[string]string // job 202's log from the log storage, by logArchive mode (default smallLog)

	// logArchive is the age of run 100's log archive: "" (fresh: whole-job
	// and per-step files), "aged" (whole-job files only, as GitHub serves
	// about an hour after the run ends), "mixed" (no step files for e2e),
	// "missing_job" (no file at all for e2e) or "expired" (410 Gone, as
	// GitHub answers once the logs are past retention). The other modes
	// serve logs gh cannot print in full: "unit_log_404", "unit_log_500"
	// and "unit_log_storage_404" (no file for unit, whose job log download
	// fails at the API or, after the redirect, at the log storage),
	// "invalid_utf8" and "invalid_utf8_long" (a step log with an invalid
	// UTF-8 byte, followed by less or more than gh's 4096-byte transform
	// buffer), "invalid_utf8_4095", "invalid_utf8_4096" and
	// "invalid_utf8_4097" (a step log ending that many bytes from its
	// invalid UTF-8 byte on, in a deflated entry that reports its end with
	// its last bytes), "invalid_utf8_4096_stored" and
	// "invalid_utf8_4096_window" (the same 4096 bytes in a stored entry, and
	// in a deflated entry of 32 KiB, both reporting their end only after
	// their last bytes), "job_log_invalid_utf8_4095", "..._4096" and
	// "..._4097" (no file for unit, whose job log from the log storage ends
	// that many bytes from its invalid UTF-8 byte on), and "control_names"
	// (job and step names with control characters, and an archive named
	// after them).
	logArchive string
}

// fixtureJobLog is one job of a fixture run and the logs of its steps.
type fixtureJobLog struct {
	name  string
	steps []fixtureStepLog
}

type fixtureStepLog struct {
	number int
	name   string
	log    string
}

// ghFixtureControlJobName, ghFixtureControlUnitName and
// ghFixtureControlE2EName replace the names of jobs 201, 202 and 203 in
// logArchive mode "control_names". gh's API transport turns the JSON escape
// of ESC and the raw C1 control into caret notation, so gh no longer finds
// job 201's files in the archive; backspace and form feed arrive as JSON's
// short escapes, which it leaves alone. The caret notation of U+001C (and
// U+009C) is a caret and two backslashes, written into the JSON text, so gh
// reads a caret and one backslash for job 203's name.
const (
	ghFixtureControlJobName  = "lint\x1b[1m\u009b"
	ghFixtureControlUnitName = "unit\f\b"
	ghFixtureControlE2EName  = "e2e\x1c"
)

// ghFixtureJobNames returns the names of jobs 201 and 202 and of 202's two
// steps for a logArchive mode.
func ghFixtureJobNames(logArchive string) (lint, unit, setUp, runTests string) {
	if logArchive == "control_names" {
		// A literal backslash before "u001b" and "u001c": gh's JSON
		// sanitizer turns the escaped text into caret notation too.
		return ghFixtureControlJobName, ghFixtureControlUnitName, `Set up \u001b \u001c job`, "Run\x1b tests\u0085\u009c"
	}
	return "lint", "unit", "Set up job", "Run tests"
}

// githubLogBOM starts every log file GitHub serves.
const githubLogBOM = "\uFEFF"

// buildRunLogArchive builds a run log archive laid out as GitHub's: for the
// job at index i a whole-job log "<i>_<job>.txt" (its steps' logs in order)
// and "<job>/system.txt", and, for jobs withSteps reports, one
// "<job>/<n>_<step>.txt" per step. GitHub drops the per-step files about an
// hour after the run ends; jobs listed in omit have no file at all.
func buildRunLogArchive(t *testing.T, jobs []fixtureJobLog, withSteps func(job string) bool, omit ...string) []byte {
	t.Helper()
	return buildRunLogArchiveMethod(t, zip.Deflate, jobs, withSteps, omit...)
}

// buildRunLogArchiveMethod is buildRunLogArchive with entries compressed
// with method (zip.Deflate or zip.Store).
func buildRunLogArchiveMethod(t *testing.T, method uint16, jobs []fixtureJobLog, withSteps func(job string) bool, omit ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	add := func(name, content string) {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatal(err)
		}
	}
	for i, job := range jobs {
		if slices.Contains(omit, job.name) {
			continue
		}
		var whole strings.Builder
		whole.WriteString(githubLogBOM)
		for _, step := range job.steps {
			whole.WriteString(step.log)
		}
		add(fmt.Sprintf("%d_%s.txt", i, job.name), whole.String())
		add(job.name+"/system.txt", githubLogBOM+"2024-02-01T00:00:59.0000000Z Requested labels: ubuntu-latest\n")
		if withSteps(job.name) {
			for _, step := range job.steps {
				add(fmt.Sprintf("%s/%d_%s.txt", job.name, step.number, step.name), githubLogBOM+step.log)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildStepLogZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, entries[name]); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newGHFixtureState(t *testing.T, prHeadRef string) *ghFixtureState {
	t.Helper()
	bigZip := buildStepLogZip(t, map[string]string{
		"archive-build/1_Build.txt": "2024-02-01T00:01:01.0000000Z " +
			strings.Repeat("log line before failure\n2024-02-01T00:01:02.0000000Z ", 3600) +
			"##[error] assertion failed in TestWidget\n",
	})
	run100Logs := []fixtureJobLog{
		{name: "lint", steps: []fixtureStepLog{
			{1, "Run linter", "2024-02-01T00:01:05.1234567Z Running golangci-lint\n2024-02-01T00:01:09.0000000Z Lint clean\n"},
		}},
		{name: "unit", steps: []fixtureStepLog{
			{1, "Set up job", "2024-02-01T00:01:01.0000000Z Runner initialized\n"},
			{2, "Run tests", "2024-02-01T00:01:10.0000000Z === RUN   TestWidget\n2024-02-01T00:01:12.0000000Z --- FAIL: TestWidget (0.02s)\n2024-02-01T00:01:12.5000000Z     widget_test.go:19: unexpected nil\r\n" +
				"2024-02-01T00:01:12.6000000Z \x1b[31mgot \"C:\\\\tmp\\\\x\" \\n\u009b0m\x1b[0m\tcol\rover\n"},
		}},
		{name: "e2e", steps: []fixtureStepLog{
			{1, "Run e2e", "2024-02-01T00:01:20.0000000Z Starting e2e suite\n2024-02-01T00:03:20.0000000Z Error: timed out waiting for server\n"},
		}},
	}
	all := func(string) bool { return true }
	none := func(string) bool { return false }
	stepZip := buildRunLogArchive(t, run100Logs, all)
	withUnitLog := func(log string) []fixtureJobLog {
		logs := slices.Clone(run100Logs)
		unit := logs[1]
		unit.steps = slices.Clone(unit.steps)
		unit.steps[1].log = log
		logs[1] = unit
		return logs
	}
	invalidUTF8 := "2024-02-01T00:01:10.0000000Z === RUN   TestWidget\n2024-02-01T00:01:11.0000000Z \x1b[31mbad byte \xff here\r\n"
	// A step log whose invalid UTF-8 byte is rest bytes from its end.
	invalidUTF8Rest := func(rest int) string {
		return "2024-02-01T00:01:10.0000000Z === RUN   TestWidget\n2024-02-01T00:01:11.0000000Z bad \xff" + strings.Repeat("y", rest-2) + "\n"
	}
	// invalidUTF8Rest padded with log lines to size bytes, the size of
	// its step file with GitHub's byte order mark.
	invalidUTF8RestSized := func(rest, size int) string {
		log := invalidUTF8Rest(rest)
		pad := size - len(githubLogBOM) - len(log)
		line := "2024-02-01T00:01:10.5000000Z ok\n"
		var b strings.Builder
		for b.Len()+2*len(line) <= pad {
			b.WriteString(line)
		}
		b.WriteString("2024-02-01T00:01:10.6000000Z " + strings.Repeat("o", pad-b.Len()-len("2024-02-01T00:01:10.6000000Z \n")) + "\n")
		log = b.String() + log
		if len(githubLogBOM)+len(log) != size {
			t.Fatalf("step file size %d, want %d", len(githubLogBOM)+len(log), size)
		}
		return log
	}
	controlNames := slices.Clone(run100Logs)
	controlNames[0].name = ghFixtureControlJobName
	controlNames[1].name = ghFixtureControlUnitName
	controlNames[2].name = ghFixtureControlE2EName
	runLogZips := map[string][]byte{
		"aged":                 buildRunLogArchive(t, run100Logs, none),
		"mixed":                buildRunLogArchive(t, run100Logs, func(job string) bool { return job != "e2e" }),
		"missing_job":          buildRunLogArchive(t, run100Logs, none, "e2e"),
		"unit_log_404":         buildRunLogArchive(t, run100Logs, none, "unit"),
		"unit_log_500":         buildRunLogArchive(t, run100Logs, none, "unit"),
		"unit_log_429":         buildRunLogArchive(t, run100Logs, none, "unit"),
		"unit_log_storage_404": buildRunLogArchive(t, run100Logs, none, "unit"),
		"invalid_utf8":         buildRunLogArchive(t, withUnitLog(invalidUTF8+"2024-02-01T00:01:12.0000000Z after\n"), all),
		"invalid_utf8_long":    buildRunLogArchive(t, withUnitLog(invalidUTF8+strings.Repeat("2024-02-01T00:01:12.0000000Z after\n", 200)), all),
		"invalid_utf8_4095":    buildRunLogArchive(t, withUnitLog(invalidUTF8Rest(4095)), all),
		"invalid_utf8_4096":    buildRunLogArchive(t, withUnitLog(invalidUTF8Rest(4096)), all),
		"invalid_utf8_4097":    buildRunLogArchive(t, withUnitLog(invalidUTF8Rest(4097)), all),
		// A stored entry, and a deflated one whose size is a multiple of
		// compress/flate's 32 KiB window, report their end only after
		// their last bytes.
		"invalid_utf8_4096_stored":  buildRunLogArchiveMethod(t, zip.Store, withUnitLog(invalidUTF8Rest(4096)), all),
		"invalid_utf8_4096_window":  buildRunLogArchive(t, withUnitLog(invalidUTF8RestSized(4096, 32768)), all),
		"job_log_invalid_utf8_4095": buildRunLogArchive(t, run100Logs, none, "unit"),
		"job_log_invalid_utf8_4096": buildRunLogArchive(t, run100Logs, none, "unit"),
		"job_log_invalid_utf8_4097": buildRunLogArchive(t, run100Logs, none, "unit"),
		"control_names":             buildRunLogArchive(t, controlNames, all),
	}

	return &ghFixtureState{
		prMode:     "populated",
		issueMode:  "populated",
		runsMode:   "populated",
		prHeadRef:  prHeadRef,
		prHeadSHA:  testGHHeadSHA,
		smallLog:   "--- FAIL: TestUnit (0.02s)\n    widget_test.go:19: unexpected nil\n",
		zipBytes:   bigZip,
		stepLogZip: stepZip,
		runLogZips: runLogZips,
		unitLogs: map[string]string{
			"job_log_invalid_utf8_4095": githubLogBOM + invalidUTF8Rest(4095),
			"job_log_invalid_utf8_4096": githubLogBOM + invalidUTF8Rest(4096),
			"job_log_invalid_utf8_4097": githubLogBOM + invalidUTF8Rest(4097),
		},
	}
}

func (st *ghFixtureState) resetCounters() {
	st.calls.Store(0)
	st.writes.Store(0)
	st.mu.Lock()
	st.lastCloseReason = ""
	st.lastMergeMethod = ""
	st.lastRunsQuery = ""
	st.lastRunsStatus = ""
	st.watchFrameFetched = false
	st.watchCompleted = false
	st.mu.Unlock()
}

type fakeGitHubUpstream struct {
	state     *ghFixtureState
	apiURL    string
	apiClient *http.Client
	proxyURL  string
	caFile    string
}

type notifyCloseConn struct {
	net.Conn
	closeDone func()
}

func (c *notifyCloseConn) Close() error {
	err := c.Conn.Close()
	c.closeDone()
	return err
}

// singleConnListener serves one already-accepted connection (the
// proxied CONNECT stream; the server does TLS on it) and then blocks
// Accept until that connection closes.
type singleConnListener struct {
	c         net.Conn
	done      chan struct{}
	closeDone func()
	used      bool
}

func newSingleConnListener(c net.Conn) *singleConnListener {
	done := make(chan struct{})
	return &singleConnListener{
		c:         c,
		done:      done,
		closeDone: sync.OnceFunc(func() { close(done) }),
	}
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.used {
		<-l.done
		return nil, net.ErrClosed
	}
	l.used = true
	return &notifyCloseConn{Conn: l.c, closeDone: l.closeDone}, nil
}

func (l *singleConnListener) Close() error {
	l.closeDone()
	return l.c.Close()
}

func (l *singleConnListener) Addr() net.Addr { return l.c.LocalAddr() }

var fakeLabelAliasRe = regexp.MustCompile(`(l\d+):\s*label\(name:\s*"([^"]+)"\)`)

// fakeLogStorageHost is the host of GitHub's log storage, where log
// downloads redirect gh to.
const fakeLogStorageHost = "productionresultssa0.blob.core.windows.net"

// redirectToLogStorage redirects a log download to path on GitHub's log
// storage: for gh (which reaches the fake through its CONNECT proxy), on
// the storage host; for the in-process Bxtion, which has only the API
// server's address, on that server.
func redirectToLogStorage(w http.ResponseWriter, r *http.Request, path string) {
	if r.Host == "api.github.com" {
		path = "https://" + fakeLogStorageHost + path
	}
	http.Redirect(w, r, path, http.StatusFound)
}

// withContentLength sends each response of h with a Content-Length, as
// api.github.com and GitHub's log storage do, instead of chunking (HTTP/1.1)
// or ending the stream (HTTP/2) after a body larger than net/http buffers.
func withContentLength(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rec := &bufferedResponse{header: w.Header(), status: http.StatusOK}
		h.ServeHTTP(rec, r)
		if rec.status != http.StatusNoContent && rec.status != http.StatusNotModified {
			w.Header().Set("Content-Length", strconv.Itoa(rec.body.Len()))
		}
		w.WriteHeader(rec.status)
		_, _ = w.Write(rec.body.Bytes())
	})
}

type bufferedResponse struct {
	header      http.Header
	status      int
	wroteHeader bool
	body        bytes.Buffer
}

func (b *bufferedResponse) Header() http.Header { return b.header }

func (b *bufferedResponse) WriteHeader(status int) {
	if !b.wroteHeader {
		b.status, b.wroteHeader = status, true
	}
}

func (b *bufferedResponse) Write(p []byte) (int, error) {
	b.WriteHeader(http.StatusOK)
	return b.body.Write(p)
}

func startFakeGitHubUpstream(t *testing.T, state *ghFixtureState) *fakeGitHubUpstream {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "fake-github-ca"},
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              time.Now().Add(48 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(dir, "github-ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "api.github.com"},
		DNSNames:     []string{"api.github.com", "github.com", "enterprise.example", fakeLogStorageHost},
		NotBefore:    time.Now().Add(-24 * time.Hour),
		NotAfter:     time.Now().Add(48 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	tlsCert := tls.Certificate{Certificate: [][]byte{leafDER}, PrivateKey: leafKey}

	handler := withContentLength(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		state.serveHTTP(t, w, r)
	}))

	// TLS server for in-process `github.Service`.
	apiSrv := httptest.NewTLSServer(handler)
	t.Cleanup(apiSrv.Close)

	// CONNECT HTTPS proxy listener for the `gh 2.107.0` oracle subprocess so
	// `gh` talks TLS to `api.github.com` locally without touching the network.
	proxyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := proxyLn.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(conn net.Conn) {
				defer wg.Done()
				br := bufio.NewReader(conn)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					_ = conn.Close()
					return
				}
				_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
				// api.github.com answers over HTTP/2. GitHub's log
				// storage (Azure Blob Storage) offers only HTTP/1.1. How
				// gh's transform readers fail on invalid UTF-8 depends on
				// it (ghtext.ReaderBytes).
				protocols := new(http.Protocols)
				protocols.SetHTTP1(true)
				if host, _, _ := net.SplitHostPort(req.Host); host != fakeLogStorageHost {
					protocols.SetHTTP2(true)
				}
				srv := &http.Server{
					Handler:   handler,
					Protocols: protocols,
					TLSConfig: &tls.Config{Certificates: []tls.Certificate{tlsCert}},
				}
				ln := newSingleConnListener(conn)
				_ = srv.ServeTLS(ln, "", "")
				_ = conn.Close()
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = proxyLn.Close()
		wg.Wait()
	})

	return &fakeGitHubUpstream{
		state:     state,
		apiURL:    apiSrv.URL,
		apiClient: apiSrv.Client(),
		proxyURL:  "http://" + proxyLn.Addr().String(),
		caFile:    caFile,
	}
}

func (st *ghFixtureState) serveHTTP(t *testing.T, w http.ResponseWriter, r *http.Request) {
	st.calls.Add(1)
	if r.URL.Path == "/archive.zip" {
		st.mu.Lock()
		zb := st.zipBytes
		st.mu.Unlock()
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zb)
		return
	}
	if jobID, ok := strings.CutPrefix(r.URL.Path, "/job-logs/"); ok {
		// The log storage's copy of a job log.
		st.mu.Lock()
		log := st.smallLog
		if unitLog, ok := st.unitLogs[st.logArchive]; ok && jobID == "202" {
			log = unitLog
		}
		st.mu.Unlock()
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, log)
		return
	}
	if r.URL.Path == "/missing-job-log" {
		// The log storage's answer for a blob it does not have.
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(http.StatusNotFound)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><Error><Code>BlobNotFound</Code><Message>The specified blob does not exist.</Message></Error>`)
		return
	}
	if r.URL.Path == "/step-archive.zip" {
		st.mu.Lock()
		zb := st.stepLogZip
		if st.logArchive != "" {
			zb = st.runLogZips[st.logArchive]
		}
		st.mu.Unlock()
		w.Header().Set("Content-Type", "application/zip")
		_, _ = w.Write(zb)
		return
	}
	auth := r.Header.Get("Authorization")
	if auth != "Bearer "+testGHGatewayToken && auth != "Bearer "+testGHOracleToken && auth != "token "+testGHOracleToken {
		http.Error(w, `{"message":"Bad credentials"}`, http.StatusUnauthorized)
		return
	}

	rawBody, _ := io.ReadAll(r.Body)
	st.mu.Lock()
	st.lastHost = r.Host
	st.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	write := func(code int, v any) {
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}

	if r.Method == http.MethodPost && (r.URL.Path == "/graphql" || r.URL.Path == "/api/graphql") {
		st.mu.Lock()
		projects := st.projects
		st.mu.Unlock()
		if projects != nil && projects.serveGraphQL(w, auth == "Bearer "+testGHGatewayToken, rawBody) {
			return
		}
		st.serveGraphQL(w, rawBody)
		return
	}

	st.mu.Lock()
	prMode := st.prMode
	issMode := st.issueMode
	runsMode := st.runsMode
	rerunMode := st.rerunMode
	checksForbidden := st.checksMode == "forbidden"
	repoMode := st.repoMode
	headRef := st.prHeadRef
	headSHA := st.prHeadSHA
	logArchive := st.logArchive
	st.mu.Unlock()

	baseRepo := map[string]any{
		"id":             testGHRepoID,
		"name":           "widgets",
		"full_name":      testGHRepo,
		"owner":          map[string]any{"login": "Acme"},
		"default_branch": "main",
	}

	restPR := func(num int) map[string]any {
		stateStr := "open"
		draft := false
		merged := false
		switch prMode {
		case "draft":
			draft = true
		case "closed":
			stateStr = "closed"
		case "merged":
			stateStr = "closed"
			merged = true
		}
		hRef := headRef
		hRepo := baseRepo
		if num == 43 {
			hRef = "agent/foreign/fix"
		} else if num == 44 {
			hRepo = map[string]any{"id": 999, "full_name": "fork/widgets"}
		}
		title := "Fix widget rendering"
		if prMode == "scrub" {
			title = "PR \x1b[31mtitle\x1b[0m gwc_0123456789abcdef0123456789abcdef0123456789A"
		}
		return map[string]any{
			"node_id":  fmt.Sprintf("PR_%d", num),
			"number":   num,
			"title":    title,
			"state":    stateStr,
			"draft":    draft,
			"merged":   merged,
			"html_url": fmt.Sprintf("https://github.com/%s/pull/%d", testGHRepo, num),
			"head":     map[string]any{"ref": hRef, "sha": headSHA, "repo": hRepo},
			"base":     map[string]any{"ref": "main", "sha": headSHA, "repo": baseRepo},
		}
	}

	restIssue := func(num int) map[string]any {
		stateStr := "open"
		reason := ""
		if issMode == "closed" {
			stateStr = "closed"
			reason = "not_planned"
		}
		title := "Widget crash on startup"
		if issMode == "scrub" {
			title = "Issue \x1b]0;pwn\x07title ghp_secret0123456789"
		}
		out := map[string]any{
			"number":       num,
			"title":        title,
			"state":        stateStr,
			"state_reason": reason,
			"html_url":     fmt.Sprintf("https://github.com/%s/issues/%d", testGHRepo, num),
		}
		if num == 42 {
			out["pull_request"] = map[string]any{"url": "https://api.github.com/repos/Acme/widgets/pulls/42"}
		}
		return out
	}

	path := strings.TrimPrefix(r.URL.Path, "/api/v3")
	isRepoRoot := strings.EqualFold(path, "/repos/"+testGHRepo) || path == "/repositories/123"
	subPath := ""
	repoSlugPrefix := "/repos/" + testGHRepo + "/"
	const repoIDPrefix = "/repositories/123/"
	switch {
	case len(path) >= len(repoSlugPrefix) && strings.EqualFold(path[:len(repoSlugPrefix)], repoSlugPrefix):
		subPath = path[len(repoSlugPrefix)-1:]
	case strings.HasPrefix(path, repoIDPrefix):
		subPath = path[len(repoIDPrefix)-1:]
	}

	switch {
	case r.Method == http.MethodGet && isRepoRoot:
		write(http.StatusOK, baseRepo)

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/readme"):
		if repoMode == "no_readme" || repoMode == "empty" {
			write(http.StatusNotFound, map[string]any{"message": "Not Found"})
			return
		}
		readmeName := "README.txt"
		readmeText := "Widget toolkit\nSecond line of README\n"
		if repoMode == "readme_md" {
			readmeName = "README.md"
			readmeText = "# Widget Toolkit\n\nSome **bold** Markdown text.\n"
		} else if repoMode == "readme_percent" {
			readmeName = "README.md"
			readmeText = "# Widget Toolkit\n\nFormatting example: %s and 100%.\n"
		}
		if strings.Contains(r.Header.Get("Accept"), "raw") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			_, _ = io.WriteString(w, readmeText)
			return
		}
		write(http.StatusOK, map[string]any{
			"name":     readmeName,
			"path":     readmeName,
			"content":  base64.StdEncoding.EncodeToString([]byte(readmeText)),
			"encoding": "base64",
			"html_url": "https://github.com/Acme/widgets/blob/main/" + readmeName,
		})

	case r.Method == http.MethodPost && strings.EqualFold(subPath, "/pulls"):
		st.writes.Add(1)
		var in map[string]any
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastCreatedPR = in
		st.mu.Unlock()
		out := restPR(42)
		if d, _ := in["draft"].(bool); d {
			out["draft"] = true
		}
		write(http.StatusCreated, out)

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/pulls/42") ||
		strings.EqualFold(subPath, "/pulls/43") ||
		strings.EqualFold(subPath, "/pulls/44")):
		if strings.Contains(r.Header.Get("Accept"), "diff") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			if prMode == "escape_diff" {
				_, _ = io.WriteString(w, testGHEscapeDiff)
				return
			}
			if rest, ok := strings.CutPrefix(prMode, "invalid_utf8_diff_"); ok {
				n, err := strconv.Atoi(rest)
				if err != nil {
					t.Errorf("prMode %q: %v", prMode, err)
				}
				_, _ = io.WriteString(w, ghInvalidUTF8Diff(n))
				return
			}
			if prMode == "escape_invalid_utf8_diff" {
				_, _ = io.WriteString(w, testGHEscapeDiff+"+const Bad = \"\xff\" // \x1b[1m\n+const After = 1\n")
				return
			}
			if prMode == "quoted_paths" {
				_, _ = io.WriteString(w,
					`diff --git "a/cmd/widget/caf\303\251.go" "b/cmd/widget/caf\303\251.go"`+"\n"+
						"index 0000001..0000002 100644\n"+
						`--- "a/cmd/widget/caf\303\251.go"`+"\n"+
						`+++ "b/cmd/widget/caf\303\251.go"`+"\n"+
						"@@ -1,2 +1,3 @@\n"+
						" package main\n"+
						"+func cafe() {}\n"+
						`diff --git "a/dir/tab\there.go" "b/dir/tab\there.go"`+"\n"+
						"index 0000003..0000004 100644\n"+
						`--- "a/dir/tab\there.go"`+"\n"+
						`+++ "b/dir/tab\there.go"`+"\n"+
						"@@ -1 +1,2 @@\n"+
						" package dir\n"+
						"+var Tab = 1\n"+
						`diff --git "a/dir/with\"quote.go" "b/dir/with\"quote.go"`+"\n"+
						"index 0000005..0000006 100644\n"+
						`--- "a/dir/with\"quote.go"`+"\n"+
						`+++ "b/dir/with\"quote.go"`+"\n"+
						"@@ -1 +1,2 @@\n"+
						" package dir\n"+
						"+var Quote = 1\n"+
						"diff --git a/dir/space name.go b/dir/space name.go\n"+
						"index 0000007..0000008 100644\n"+
						"--- a/dir/space name.go\n"+
						"+++ b/dir/space name.go\n"+
						"@@ -1 +1,2 @@\n"+
						" package dir\n"+
						"+var Space = 1\n"+
						"diff --git a/widget.go b/widget.go\n"+
						"index 1111111..2222222 100644\n"+
						"--- a/widget.go\n"+
						"+++ b/widget.go\n"+
						"@@ -1,3 +1,4 @@\n"+
						" package widget\n"+
						"-var oldVal = 1\n"+
						"+var newVal = 2\n"+
						"diff --git a/widget_test.go b/widget_test.go\n"+
						"index 3333333..4444444 100644\n"+
						"--- a/widget_test.go\n"+
						"+++ b/widget_test.go\n"+
						"@@ -1,2 +1,3 @@\n"+
						" package widget\n"+
						"+func TestNew() {}\n")
				return
			}
			_, _ = io.WriteString(w, "diff --git a/cmd/widget/main.go b/cmd/widget/main.go\n"+
				"index 0000001..0000002 100644\n"+
				"--- a/cmd/widget/main.go\n"+
				"+++ b/cmd/widget/main.go\n"+
				"@@ -1,2 +1,3 @@\n"+
				" package main\n"+
				"+func run() {}\n"+
				"diff --git a/widget.go b/widget.go\n"+
				"index 1111111..2222222 100644\n"+
				"--- a/widget.go\n"+
				"+++ b/widget.go\n"+
				"@@ -1,3 +1,4 @@\n"+
				" package widget\n"+
				"-var oldVal = 1\n"+
				"+var newVal = 2\n"+
				"+var addedVal = 3\n"+
				"diff --git a/widget_test.go b/widget_test.go\n"+
				"index 3333333..4444444 100644\n"+
				"--- a/widget_test.go\n"+
				"+++ b/widget_test.go\n"+
				"@@ -1,2 +1,3 @@\n"+
				" package widget\n"+
				"+func TestNew() {}\n")
			return
		}
		n, _ := strconv.Atoi(filepath.Base(subPath))
		write(http.StatusOK, restPR(n))

	case r.Method == http.MethodPatch && (strings.EqualFold(subPath, "/pulls/42") || strings.EqualFold(subPath, "/pulls/43") || strings.EqualFold(subPath, "/pulls/44")):
		n := 42
		if strings.EqualFold(subPath, "/pulls/43") {
			n = 43
		} else if strings.EqualFold(subPath, "/pulls/44") {
			n = 44
		}
		st.writes.Add(1)
		var in map[string]any
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastEditedPR = in
		if n == 42 {
			if s, ok := in["state"].(string); ok && s != "" {
				if s == "closed" {
					st.prMode = "closed"
				} else if s == "open" {
					st.prMode = "populated"
				}
				prMode = st.prMode
			}
		}
		st.mu.Unlock()
		write(http.StatusOK, restPR(n))

	case r.Method == http.MethodPost && (strings.EqualFold(subPath, "/pulls/42/reviews") || strings.EqualFold(subPath, "/pulls/43/reviews")):
		st.writes.Add(1)
		var in map[string]any
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastReviewedPR = in
		st.mu.Unlock()
		ev, _ := in["event"].(string)
		if body, _ := in["body"].(string); ev != "APPROVE" && githubBlankBody(body) {
			write(http.StatusUnprocessableEntity, githubBlankReviewREST)
			return
		}
		// Pull request 43 is the token account's own: GitHub refuses
		// approving it and requesting changes, and accepts a comment.
		if strings.EqualFold(subPath, "/pulls/43/reviews") && ev != "COMMENT" {
			msg := "Can not approve your own pull request"
			if ev == "REQUEST_CHANGES" {
				msg = "Can not request changes on your own pull request"
			}
			write(http.StatusUnprocessableEntity, map[string]any{
				"message": "Unprocessable Entity",
				"errors":  []string{msg},
			})
			return
		}
		state := "COMMENTED"
		switch ev {
		case "APPROVE":
			state = "APPROVED"
		case "REQUEST_CHANGES":
			state = "CHANGES_REQUESTED"
		}
		write(http.StatusOK, map[string]any{
			"id":       501,
			"state":    state,
			"html_url": "https://github.com/Acme/widgets/pull/42#pullrequestreview-501",
		})

	case r.Method == http.MethodPut && strings.EqualFold(subPath, "/pulls/42/merge"):
		st.writes.Add(1)
		var in map[string]any
		_ = json.Unmarshal(rawBody, &in)
		mm, _ := in["merge_method"].(string)
		st.mu.Lock()
		st.lastMergedPR = in
		st.lastMergeMethod = strings.ToLower(mm)
		st.mu.Unlock()
		write(http.StatusOK, map[string]any{"merged": true, "sha": headSHA})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/pulls/42/comments"):
		write(http.StatusOK, []map[string]any{{
			"id": 9, "node_id": "RC9", "pull_request_review_id": 21,
			"body": "Inline comment", "path": "widget.go", "line": 12,
			"created_at": "2024-02-01T00:00:00Z", "updated_at": "2024-02-01T00:00:00Z",
			"html_url": "https://github.com/Acme/widgets/pull/42#discussion_r9",
			"user":     map[string]any{"id": 88, "login": "dave", "node_id": "U_dave"},
		}})

	case r.Method == http.MethodPost && strings.EqualFold(subPath, "/issues"):
		st.writes.Add(1)
		var in map[string]any
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastCreatedIss = in
		st.mu.Unlock()
		write(http.StatusCreated, restIssue(7))

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/issues/7") || strings.EqualFold(subPath, "/issues/42")):
		n, _ := strconv.Atoi(filepath.Base(subPath))
		write(http.StatusOK, restIssue(n))

	case r.Method == http.MethodPatch && strings.EqualFold(subPath, "/issues/7"):
		st.writes.Add(1)
		var in map[string]any
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastIssueState = in
		if s, ok := in["state"].(string); ok {
			if s == "closed" {
				st.issueMode = "closed"
				rsn, _ := in["state_reason"].(string)
				st.lastCloseReason = strings.ToLower(rsn)
			} else if s == "open" {
				st.issueMode = "populated"
			}
			issMode = st.issueMode
		}
		st.mu.Unlock()
		out := restIssue(7)
		if rsn, ok := in["state_reason"].(string); ok && rsn != "" {
			out["state_reason"] = rsn
		}
		write(http.StatusOK, out)

	case r.Method == http.MethodPost && (strings.EqualFold(subPath, "/issues/7/comments") || strings.EqualFold(subPath, "/issues/42/comments")):
		st.writes.Add(1)
		var in struct {
			Body string `json:"body"`
		}
		_ = json.Unmarshal(rawBody, &in)
		st.mu.Lock()
		st.lastCommentBody = in.Body
		st.mu.Unlock()
		if githubBlankBody(in.Body) {
			write(http.StatusUnprocessableEntity, githubBlankCommentREST)
			return
		}
		numStr := filepath.Base(filepath.Dir(subPath))
		urlStr := fmt.Sprintf("https://github.com/%s/issues/%s#issuecomment-99", testGHRepo, numStr)
		if numStr == "42" {
			urlStr = fmt.Sprintf("https://github.com/%s/pull/42#issuecomment-99", testGHRepo)
		}
		write(http.StatusCreated, map[string]any{"id": 99, "html_url": urlStr})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/workflows"):
		write(http.StatusOK, map[string]any{
			"total_count": 1,
			"workflows": []map[string]any{
				{"id": 88, "name": "CI Build", "path": ".github/workflows/ci.yml", "state": "active"},
			},
		})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/workflows/88") ||
		strings.EqualFold(subPath, "/actions/workflows/ci.yml")):
		write(http.StatusOK, map[string]any{"id": 88, "name": "CI Build", "path": ".github/workflows/ci.yml", "state": "active"})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/runs") ||
		strings.EqualFold(subPath, "/actions/workflows/88/runs") ||
		strings.EqualFold(subPath, "/actions/workflows/ci.yml/runs")):
		st.mu.Lock()
		st.lastRunsQuery = r.URL.RawQuery
		st.lastRunsStatus = r.URL.Query().Get("status")
		st.mu.Unlock()
		if runsMode == "empty" {
			write(http.StatusOK, map[string]any{"total_count": 0, "workflow_runs": []any{}})
			return
		}
		runs := []map[string]any{
			{
				"id": 100, "name": "Run name 1", "display_title": "Display title 1",
				"workflow_id": 88, "run_number": 12,
				"event": "pull_request", "status": "completed", "conclusion": "failure",
				"head_branch": "main", "head_sha": headSHA,
				"html_url":       "https://github.com/Acme/widgets/actions/runs/100",
				"created_at":     "2024-02-01T00:00:00Z",
				"run_started_at": "2024-02-01T00:01:00Z",
				"updated_at":     "2024-02-01T00:03:35Z",
				"repository":     baseRepo, "head_repository": baseRepo,
			},
			{
				"id": 101, "name": "Run name 2", "display_title": "",
				"head_commit": map[string]any{"message": "Commit fallback title\nsecond line"},
				"workflow_id": 88, "run_number": 13,
				"event": "push", "status": "completed", "conclusion": "success",
				"head_branch": headRef, "head_sha": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
				"html_url":   "https://github.com/Acme/widgets/actions/runs/101",
				"created_at": "2024-02-01T01:00:00Z",
				"updated_at": "2024-02-01T01:00:42Z",
				"repository": baseRepo, "head_repository": baseRepo,
			},
		}
		limit := 20
		if p := r.URL.Query().Get("per_page"); p != "" {
			if n, err := strconv.Atoi(p); err == nil && n > 0 && n < len(runs) {
				limit = n
				runs = runs[:limit]
			}
		}
		write(http.StatusOK, map[string]any{"total_count": len(runs), "workflow_runs": runs})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/runs/100") ||
		strings.EqualFold(subPath, "/actions/runs/100/attempts/1") ||
		strings.EqualFold(subPath, "/actions/runs/100/attempts/2")):
		attemptNum := 1
		jobsURL := fmt.Sprintf("https://api.github.com/repos/%s/actions/runs/100/jobs", testGHRepo)
		if rerunMode == "attempt_limit" && strings.EqualFold(subPath, "/actions/runs/100") {
			attemptNum = githubactions.MaxReruns + 1
		}
		if strings.HasSuffix(subPath, "/attempts/2") {
			attemptNum = 2
			jobsURL = fmt.Sprintf("https://api.github.com/repos/%s/actions/runs/100/attempts/2/jobs", testGHRepo)
		}
		runStatus := "completed"
		runConc := any("failure")
		switch runsMode {
		case "in_progress":
			runStatus = "in_progress"
			runConc = nil
		case "success":
			runConc = "success"
		}
		write(http.StatusOK, map[string]any{
			"id": 100, "workflow_id": 88, "name": "CI Build", "display_title": "Fix widget rendering",
			"run_number": 12, "run_attempt": attemptNum,
			"event": "pull_request", "status": runStatus, "conclusion": runConc,
			"head_branch": headRef, "head_sha": headSHA,
			"actor":            map[string]any{"login": "alice"},
			"triggering_actor": map[string]any{"login": "alice"},
			"html_url":         "https://github.com/Acme/widgets/actions/runs/100",
			"jobs_url":         jobsURL,
			"artifacts_url":    fmt.Sprintf("https://api.github.com/repos/%s/actions/runs/100/artifacts", testGHRepo),
			"created_at":       ghRun100CreatedAt.Format(time.RFC3339),
			"run_started_at":   "2024-02-01T00:01:00Z",
			"updated_at":       "2024-02-01T00:03:35Z",
			"repository":       baseRepo, "head_repository": baseRepo,
			"pull_requests": []any{},
		})

	case r.Method == http.MethodPost && (strings.EqualFold(subPath, "/actions/runs/100/rerun") ||
		strings.EqualFold(subPath, "/actions/runs/100/rerun-failed-jobs")):
		// GitHub's re-run rules, keyed on run 100's created_at,
		// run_attempt and status as GET /actions/runs/100 reports them.
		run := githubactions.Run{CreatedAt: ghRun100CreatedAt, Attempt: 1, Status: "completed"}
		now := ghRun100CreatedAt.Add(time.Hour)
		switch rerunMode {
		case "expired":
			now = ghRun100CreatedAt.Add(githubactions.RerunWindow + time.Hour)
		case "attempt_limit":
			run.Attempt = githubactions.MaxReruns + 1
		}
		if runsMode == "in_progress" {
			run.Status = "in_progress"
		}
		if status, body, refused := githubactions.RerunRefusal(run, now); refused {
			write(status, body)
			return
		}
		st.writes.Add(1)
		write(http.StatusCreated, map[string]any{})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/runs/100/jobs") ||
		strings.EqualFold(subPath, "/actions/runs/100/attempts/1/jobs") ||
		strings.EqualFold(subPath, "/actions/runs/100/attempts/2/jobs")):
		if runsMode == "workflow_fail" {
			write(http.StatusOK, map[string]any{"total_count": 0, "jobs": []any{}})
			return
		}
		attemptNum := 1
		if strings.Contains(subPath, "/attempts/2/") {
			attemptNum = 2
		}
		job2Status, job2Conc := "completed", any("failure")
		job3Status, job3Conc := "completed", any("timed_out")
		switch runsMode {
		case "in_progress", "job_in_progress":
			job2Status, job2Conc = "in_progress", nil
		case "success":
			job2Conc = "success"
			job3Conc = "success"
		}
		lintName, unitName, setUpName, runTestsName := ghFixtureJobNames(logArchive)
		e2eName := "e2e"
		if logArchive == "control_names" {
			e2eName = ghFixtureControlE2EName
		}
		jobs := []any{
			map[string]any{
				"id": 201, "run_id": 100, "run_attempt": attemptNum, "name": lintName,
				"status": "completed", "conclusion": "success",
				// GitHub's documented job and step timestamp shape:
				// milliseconds and a UTC offset (the same instants as the
				// other fixtures' UTC times).
				"started_at": "2024-01-31T16:01:00.000-08:00", "completed_at": "2024-02-01T00:01:10.500Z",
				"html_url": "https://github.com/Acme/widgets/actions/runs/100/job/201",
				"steps": []any{
					map[string]any{"number": 1, "name": "Run linter", "status": "completed", "conclusion": "success", "started_at": "2024-01-31T16:01:00.000-08:00", "completed_at": "2024-02-01T00:01:10.000Z"},
				},
			},
			map[string]any{
				"id": 202, "run_id": 100, "run_attempt": attemptNum, "name": unitName,
				"status": job2Status, "conclusion": job2Conc,
				"started_at": "2024-02-01T00:01:00Z", "completed_at": "2024-02-01T00:01:15Z",
				"html_url": "https://github.com/Acme/widgets/actions/runs/100/job/202",
				"steps": []any{
					map[string]any{"number": 1, "name": setUpName, "status": "completed", "conclusion": "success", "started_at": "2024-02-01T00:01:00Z", "completed_at": "2024-02-01T00:01:05Z"},
					map[string]any{"number": 2, "name": runTestsName, "status": job2Status, "conclusion": job2Conc, "started_at": "2024-02-01T00:01:05Z", "completed_at": "2024-02-01T00:01:15Z"},
				},
			},
			map[string]any{
				"id": 203, "run_id": 100, "run_attempt": attemptNum, "name": e2eName,
				"status": job3Status, "conclusion": job3Conc,
				"started_at": "2024-02-01T00:01:15Z", "completed_at": "2024-02-01T00:03:35Z",
				"html_url": "https://github.com/Acme/widgets/actions/runs/100/job/203",
				"steps": []any{
					map[string]any{"number": 1, "name": "Run e2e", "status": job3Status, "conclusion": job3Conc, "started_at": "2024-02-01T00:01:15Z", "completed_at": "2024-02-01T00:03:35Z"},
				},
			},
		}
		write(http.StatusOK, map[string]any{"total_count": len(jobs), "jobs": jobs})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/jobs/202"):
		job2Status, job2Conc := "completed", any("failure")
		if runsMode == "in_progress" || runsMode == "job_in_progress" {
			job2Status, job2Conc = "in_progress", nil
		} else if runsMode == "success" {
			job2Conc = "success"
		}
		_, unitName, setUpName, runTestsName := ghFixtureJobNames(logArchive)
		write(http.StatusOK, map[string]any{
			"id": 202, "run_id": 100, "run_attempt": 1, "name": unitName,
			"status": job2Status, "conclusion": job2Conc,
			"started_at": "2024-02-01T00:01:00Z", "completed_at": "2024-02-01T00:01:15Z",
			"html_url": "https://github.com/Acme/widgets/actions/runs/100/job/202",
			"steps": []any{
				map[string]any{"number": 1, "name": setUpName, "status": "completed", "conclusion": "success", "started_at": "2024-02-01T00:01:00Z", "completed_at": "2024-02-01T00:01:05Z"},
				map[string]any{"number": 2, "name": runTestsName, "status": job2Status, "conclusion": job2Conc, "started_at": "2024-02-01T00:01:05Z", "completed_at": "2024-02-01T00:01:15Z"},
			},
		})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/runs/100/artifacts"):
		if runsMode == "empty" || runsMode == "workflow_fail" {
			write(http.StatusOK, map[string]any{"total_count": 0, "artifacts": []any{}})
			return
		}
		// GitHub keeps listing an artifact past its retention period,
		// marked expired.
		write(http.StatusOK, map[string]any{
			"total_count": 2,
			"artifacts": []any{
				map[string]any{"id": 501, "name": "coverage-report", "size_in_bytes": 4096, "expired": false},
				map[string]any{"id": 500, "name": "old-coverage-report", "size_in_bytes": 4096, "expired": true},
			},
		})

	case r.Method == http.MethodGet && checksForbidden && strings.HasPrefix(strings.ToLower(subPath), "/check-runs/"):
		// GitHub's answer to a token without Checks read access.
		write(http.StatusForbidden, map[string]any{"message": "Resource not accessible by personal access token",
			"documentation_url": "https://docs.github.com/rest/checks/runs#list-check-run-annotations", "status": "403"})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/check-runs/201/annotations") ||
		strings.EqualFold(subPath, "/check-runs/203/annotations") ||
		strings.EqualFold(subPath, "/check-runs/205/annotations")):
		write(http.StatusOK, []any{})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/check-runs/202/annotations"):
		if runsMode == "success" || runsMode == "in_progress" {
			write(http.StatusOK, []any{})
			return
		}
		write(http.StatusOK, []any{
			map[string]any{
				"path":             "widget_test.go",
				"blob_href":        "https://github.com/Acme/widgets/blob/main/widget_test.go",
				"start_line":       19,
				"end_line":         19,
				"annotation_level": "failure",
				"message":          "unexpected nil",
				"title":            "",
			},
		})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/runs/100/logs") ||
		strings.EqualFold(subPath, "/actions/runs/100/attempts/1/logs") ||
		strings.EqualFold(subPath, "/actions/runs/100/attempts/2/logs")):
		st.mu.Lock()
		expired := st.logArchive == "expired"
		st.mu.Unlock()
		if expired {
			// GitHub's answer for a run whose logs are past retention.
			write(http.StatusGone, map[string]any{"message": "Server Error",
				"documentation_url": "https://docs.github.com/rest/actions/workflow-runs#download-workflow-run-logs", "status": "410"})
			return
		}
		redirectToLogStorage(w, r, "/step-archive.zip")

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/runs/102") ||
		strings.EqualFold(subPath, "/actions/runs/102/attempts/1")):
		write(http.StatusOK, map[string]any{
			"id": 102, "workflow_id": 88, "name": "CI Build", "display_title": "Large log run",
			"run_number": 14, "run_attempt": 1,
			"event": "push", "status": "completed", "conclusion": "failure",
			"head_branch": headRef, "head_sha": headSHA,
			"html_url":   "https://github.com/Acme/widgets/actions/runs/102",
			"created_at": "2024-02-01T00:00:00Z", "updated_at": "2024-02-01T00:02:00Z",
			"repository": baseRepo, "head_repository": baseRepo,
		})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/runs/102/jobs") ||
		strings.EqualFold(subPath, "/actions/runs/102/attempts/1/jobs")):
		write(http.StatusOK, map[string]any{"total_count": 1, "jobs": []any{
			map[string]any{
				"id": 204, "run_id": 102, "run_attempt": 1, "name": "archive-build",
				"status": "completed", "conclusion": "failure",
				"started_at": "2024-02-01T00:01:00Z", "completed_at": "2024-02-01T00:02:00Z",
				"html_url": "https://github.com/Acme/widgets/actions/runs/102/job/204",
				"steps": []any{
					map[string]any{"number": 1, "name": "Build", "status": "completed", "conclusion": "failure"},
					map[string]any{"number": 2, "name": "Publish", "status": "completed", "conclusion": "failure"},
				},
			},
		}})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/runs/102/logs") ||
		strings.EqualFold(subPath, "/actions/runs/102/attempts/1/logs")):
		redirectToLogStorage(w, r, "/archive.zip")

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/runs/105"):
		// Complete on the next run lookup after the host has fetched the
		// first frame's jobs. Both clients see the initial run and jobs
		// in progress, regardless of how long either process takes to start.
		st.mu.Lock()
		st.watchCompleted = st.watchFrameFetched && runsMode != "watch_forever"
		done := st.watchCompleted
		st.mu.Unlock()
		wStatus, wConc := "in_progress", any(nil)
		if done {
			wStatus = "completed"
			wConc = "success"
			if runsMode == "watch_fail" {
				wConc = "failure"
			}
		}
		write(http.StatusOK, map[string]any{
			"id": 105, "workflow_id": 88, "name": "CI Build", "display_title": "Watch build",
			"run_number": 15, "run_attempt": 1,
			"event": "pull_request", "status": wStatus, "conclusion": wConc,
			"head_branch": headRef, "head_sha": headSHA,
			"actor":            map[string]any{"login": "alice"},
			"triggering_actor": map[string]any{"login": "alice"},
			"html_url":         "https://github.com/Acme/widgets/actions/runs/105",
			"jobs_url":         fmt.Sprintf("https://api.github.com/repos/%s/actions/runs/105/jobs", testGHRepo),
			"artifacts_url":    fmt.Sprintf("https://api.github.com/repos/%s/actions/runs/105/artifacts", testGHRepo),
			"created_at":       "2024-02-01T00:00:00Z",
			"run_started_at":   "2024-02-01T00:01:00Z",
			"updated_at":       "2024-02-01T00:01:25Z",
			"repository":       baseRepo, "head_repository": baseRepo,
			"pull_requests": []any{restPR(42)},
		})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/runs/105/jobs") ||
		strings.EqualFold(subPath, "/actions/runs/105/attempts/1/jobs")):
		st.mu.Lock()
		done := st.watchCompleted
		st.watchFrameFetched = true
		st.mu.Unlock()
		wStatus, wConc := "in_progress", any(nil)
		var compAt any
		if done {
			wStatus = "completed"
			wConc = "success"
			if runsMode == "watch_fail" {
				wConc = "failure"
			}
			compAt = "2024-02-01T00:01:25Z"
		}
		write(http.StatusOK, map[string]any{"total_count": 1, "jobs": []any{
			map[string]any{
				"id": 205, "run_id": 105, "run_attempt": 1, "name": "build",
				"status": wStatus, "conclusion": wConc,
				"started_at": "2024-02-01T00:01:00Z", "completed_at": compAt,
				"html_url": "https://github.com/Acme/widgets/actions/runs/105/job/205",
				"steps": []any{
					map[string]any{"number": 1, "name": "Compile", "status": wStatus, "conclusion": wConc, "started_at": "2024-02-01T00:01:00Z", "completed_at": compAt},
				},
			},
		}})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/runs/105/artifacts"):
		write(http.StatusOK, map[string]any{"total_count": 0, "artifacts": []any{}})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/jobs/202/logs") && logArchive == "unit_log_404":
		write(http.StatusNotFound, map[string]any{"message": "Not Found",
			"documentation_url": "https://docs.github.com/rest/actions/workflow-jobs#download-job-logs-for-a-workflow-run", "status": "404"})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/jobs/202/logs") && logArchive == "unit_log_storage_404":
		redirectToLogStorage(w, r, "/missing-job-log")

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/jobs/202/logs") && logArchive == "unit_log_429":
		// GitHub's secondary rate limit, with the wait it asks for.
		w.Header().Set("Retry-After", "42")
		write(http.StatusTooManyRequests, map[string]any{"message": "You have exceeded a secondary rate limit. Please wait a few minutes before you try again."})

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/jobs/202/logs") && logArchive == "unit_log_500":
		write(http.StatusInternalServerError, map[string]any{"message": "Server Error"})

	case r.Method == http.MethodGet && (strings.EqualFold(subPath, "/actions/jobs/202/logs") || strings.EqualFold(subPath, "/actions/jobs/203/logs") ||
		strings.EqualFold(subPath, "/actions/jobs/201/logs") && logArchive == "control_names"):
		// GitHub redirects a job log download to its log storage.
		redirectToLogStorage(w, r, "/job-logs/"+strings.Split(subPath, "/")[3])

	case r.Method == http.MethodGet && strings.EqualFold(subPath, "/actions/jobs/204/logs"):
		redirectToLogStorage(w, r, "/archive.zip")

	default:
		t.Errorf("unexpected fake GitHub REST request: %s %s", r.Method, r.URL.RequestURI())
		write(http.StatusNotFound, map[string]any{"message": "Not Found"})
	}
}

func (st *ghFixtureState) serveGraphQL(w http.ResponseWriter, rawBody []byte) {
	var req struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}
	_ = json.Unmarshal(rawBody, &req)
	q := req.Query

	st.mu.Lock()
	prMode := st.prMode
	issMode := st.issueMode
	checksMode := st.checksMode
	repoMode := st.repoMode
	projectsMode := st.projectsMode
	multiPage := st.multiPage
	issueLinks := st.issueLinks
	customBodyActive := st.customBodyActive
	customBody := st.customBody
	headRef := st.prHeadRef
	headSHA := st.prHeadSHA
	st.mu.Unlock()

	if projectsMode == "no_scope" || projectsMode == "repo_workflow" {
		granted := githubscopes.NoProject
		if projectsMode == "repo_workflow" {
			granted = githubscopes.RepoWorkflow
		}
		if answer, refused := githubscopes.Refusal(q, granted...); refused {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(answer)
			return
		}
	}

	cursor, _ := req.Variables["cursor"].(string)
	if cursor == "" {
		cursor, _ = req.Variables["endCursor"].(string)
	}

	if ownerVar, ok := req.Variables["owner"].(string); ok && ownerVar != "" && !strings.EqualFold(ownerVar, "Acme") {
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []any{map[string]any{"type": "NOT_FOUND", "message": "unexpected owner " + ownerVar}}})
		return
	}
	for _, rk := range []string{"repo", "name"} {
		if repoVar, ok := req.Variables[rk].(string); ok && repoVar != "" && !strings.EqualFold(repoVar, "widgets") {
			_ = json.NewEncoder(w).Encode(map[string]any{"errors": []any{map[string]any{"type": "NOT_FOUND", "message": "unexpected repo " + repoVar}}})
			return
		}
	}

	// GatewayCreateIssue / gh IssueCreate / PR mutations via GraphQL (for gh oracle).
	switch {
	case strings.Contains(q, "GatewayCreateIssue"):
		st.writes.Add(1)
		inMap, _ := req.Variables["input"].(map[string]any)
		st.mu.Lock()
		st.lastCreatedIss = inMap
		st.mu.Unlock()
		title, _ := inMap["title"].(string)
		labelIDs, _ := inMap["labelIds"].([]any)
		var labelNodes []any
		for _, id := range labelIDs {
			if id == "UNKNOWN" {
				_ = json.NewEncoder(w).Encode(map[string]any{"errors": []any{map[string]any{"type": "NOT_FOUND"}}})
				return
			}
			labelNodes = append(labelNodes, map[string]any{"id": id})
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"createIssue": map[string]any{"issue": map[string]any{
			"number": 7, "state": "OPEN", "title": title,
			"url":        "https://github.com/Acme/widgets/issues/7",
			"repository": map[string]any{"databaseId": testGHRepoID},
			"labels":     map[string]any{"nodes": labelNodes},
		}}}})
		return

	case strings.Contains(q, "GatewayIssueLabels"):
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"repository": map[string]any{
			"databaseId": testGHRepoID, "id": "REPO_123", "nameWithOwner": testGHRepo, "viewerPermission": "WRITE",
			"labels": map[string]any{
				"nodes": []any{
					map[string]any{"id": "L_alpha", "name": "Alpha"},
					map[string]any{"id": "L_bug", "name": "bug"},
					map[string]any{"id": "L_docs", "name": "docs"},
					map[string]any{"id": "L_zeta", "name": "Zeta"},
				},
				"pageInfo": map[string]any{"hasNextPage": false, "endCursor": ""},
			},
		}}})
		return

	case strings.Contains(q, "GatewayMergeGuard"):
		inQ := prMode == "queue"
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"repository": map[string]any{
			"databaseId": strconv.FormatInt(testGHRepoID, 10), "nameWithOwner": testGHRepo,
			"defaultBranchRef": map[string]any{"name": "main"},
			"item": map[string]any{
				"number": 42, "headRefName": headRef, "headRefOid": headSHA, "baseRefName": "main",
				"isInMergeQueue": inQ, "isMergeQueueEnabled": inQ,
				"baseRepository": map[string]any{"databaseId": testGHRepoID},
				"headRepository": map[string]any{"databaseId": testGHRepoID},
			},
		}}})
		return
	}

	// GitHub refuses a blank comment body (addComment, as gh sends it) and
	// a blank comment or request-changes review body (addPullRequestReview).
	for _, mut := range []string{"addComment", "addPullRequestReview"} {
		if !strings.Contains(q, mut) {
			continue
		}
		inMap, _ := req.Variables["input"].(map[string]any)
		body, _ := inMap["body"].(string)
		if event, _ := inMap["event"].(string); event == "APPROVE" || !githubBlankBody(body) {
			break
		}
		st.writes.Add(1)
		st.mu.Lock()
		if mut == "addComment" {
			st.lastCommentBody = body
		} else {
			st.lastReviewedPR = map[string]any{"event": inMap["event"], "body": body}
		}
		st.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(githubBlankBodyGraphQL(mut))
		return
	}

	// Record GraphQL mutations issued directly by the `gh 2.107.0` oracle (and `GatewayDraft`).
	for _, mut := range []string{
		"createPullRequest", "updatePullRequest", "closePullRequest", "reopenPullRequest",
		"mergePullRequest", "markPullRequestReadyForReview", "convertPullRequestToDraft",
		"addPullRequestReview", "addComment", "createIssue", "closeIssue", "reopenIssue",
	} {
		if strings.Contains(q, mut) {
			st.writes.Add(1)
			switch mut {
			case "closePullRequest":
				st.mu.Lock()
				st.prMode = "closed"
				prMode = "closed"
				st.mu.Unlock()
			case "reopenPullRequest", "markPullRequestReadyForReview":
				st.mu.Lock()
				st.prMode = "populated"
				prMode = "populated"
				st.mu.Unlock()
			case "convertPullRequestToDraft":
				st.mu.Lock()
				st.prMode = "draft"
				prMode = "draft"
				st.mu.Unlock()
			case "addPullRequestReview":
				// Recorded like the REST review (event and body), so the
				// oracle suite compares what gh and bx gh submit.
				inMap, _ := req.Variables["input"].(map[string]any)
				st.mu.Lock()
				st.lastReviewedPR = map[string]any{"event": inMap["event"], "body": inMap["body"]}
				st.mu.Unlock()
			case "mergePullRequest":
				inMap, _ := req.Variables["input"].(map[string]any)
				mm, _ := inMap["mergeMethod"].(string)
				st.mu.Lock()
				st.lastMergeMethod = strings.ToLower(mm)
				st.mu.Unlock()
			case "closeIssue":
				inMap, _ := req.Variables["input"].(map[string]any)
				rsn, _ := inMap["stateReason"].(string)
				st.mu.Lock()
				st.issueMode = "closed"
				issMode = "closed"
				st.lastCloseReason = strings.ToLower(rsn)
				st.mu.Unlock()
			case "reopenIssue":
				st.mu.Lock()
				st.issueMode = "populated"
				issMode = "populated"
				st.mu.Unlock()
			}
			break
		}
	}

	page := func(total int, nextCursor string, nodes ...any) map[string]any {
		if nodes == nil {
			nodes = []any{}
		}
		return map[string]any{
			"nodes":      nodes,
			"totalCount": total,
			"pageInfo":   map[string]any{"hasNextPage": nextCursor != "", "endCursor": nextCursor},
		}
	}

	labelCatalog := map[string]map[string]any{
		"Alpha": {"id": "L_alpha", "name": "Alpha", "description": "First", "color": "112233"},
		"bug":   {"id": "L_bug", "name": "bug", "description": "Bug report", "color": "d73a4a"},
		"docs":  {"id": "L_docs", "name": "docs", "description": nil, "color": "0075ca"},
		"Zeta":  {"id": "L_zeta", "name": "Zeta", "description": "Last", "color": "eeeeee"},
	}
	labelAliases := map[string]string{}
	for _, m := range fakeLabelAliasRe.FindAllStringSubmatch(q, -1) {
		labelAliases[m[1]] = m[2]
	}

	mkComment := func(idx int, authorLogin, assoc, body string, edited, minimized bool) map[string]any {
		var author any
		if authorLogin != "" {
			author = map[string]any{"__typename": "User", "id": "U_" + authorLogin, "login": authorLogin, "name": strings.ToUpper(authorLogin[:1]) + authorLogin[1:]}
		}
		minReason := any(nil)
		if minimized {
			minReason = "OUTDATED"
		}
		ts := time.Date(2024, 2, 1, 2, 0, 0, 0, time.UTC).Add(time.Duration(idx) * time.Minute).Format(time.RFC3339)
		return map[string]any{
			"id":                  fmt.Sprintf("C_%03d", idx),
			"author":              author,
			"authorAssociation":   assoc,
			"body":                body,
			"createdAt":           ts,
			"includesCreatedEdit": edited,
			"isMinimized":         minimized,
			"minimizedReason":     minReason,
			"reactionGroups":      []any{},
			"url":                 fmt.Sprintf("https://github.com/%s/pull/42#issuecomment-%d", testGHRepo, idx),
			"viewerDidAuthor":     false,
		}
	}

	var allComments []any
	if multiPage {
		// 105 comments across 2 pages of 100 + 5, including a minimized comment and ghost author.
		for idx := 1; idx <= 105; idx++ {
			author := "frank"
			if idx == 3 {
				author = ""
			}
			allComments = append(allComments, mkComment(idx, author, "CONTRIBUTOR", fmt.Sprintf("Comment #%d body", idx), idx == 2, idx == 4))
		}
	} else {
		cBody1 := "First conversation comment"
		if customBodyActive {
			cBody1 = customBody
		} else if prMode == "scrub" || issMode == "scrub" {
			cBody1 = "Secret gwd_0123456789abcdef0123456789abcdef0123456789A and \x1b[32mgreen\x1b[0m\u202e"
		}
		allComments = []any{
			mkComment(1, "frank", "CONTRIBUTOR", cBody1, false, false),
			mkComment(2, "grace", "NONE", "Second conversation comment", true, false),
			mkComment(3, "mallory", "NONE", "Hidden comment", false, true),
		}
	}

	commentConn := func() map[string]any {
		if prMode == "empty" && strings.Contains(q, "pullRequest") || issMode == "empty" && !strings.Contains(q, "pullRequest") {
			return page(0, "")
		}
		total := len(allComments)
		if !multiPage {
			return page(total, "", allComments...)
		}
		if cursor == "" {
			return page(total, "cursor-p2", allComments[:100]...)
		}
		return page(total, "", allComments[100:]...)
	}()

	prState := "OPEN"
	prClosed := false
	var prClosedAt any
	prDraft := false
	prMerged := false
	var prMergedAt, prMergedBy, prMergeCommit any
	switch prMode {
	case "draft":
		prDraft = true
	case "closed":
		prState = "CLOSED"
		prClosed = true
		prClosedAt = "2024-02-02T00:00:00Z"
	case "merged":
		prState = "MERGED"
		prClosed = true
		prClosedAt = "2024-02-02T00:00:00Z"
		prMerged = true
		prMergedAt = "2024-02-02T00:00:00Z"
		prMergedBy = map[string]any{"__typename": "Bot", "login": "merge-bot"}
		prMergeCommit = map[string]any{"oid": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}
	}

	prBody := "PR line 1\nPR line 2"
	prTitle := "Fix widget rendering"
	if customBodyActive {
		prBody = customBody
	} else if prMode == "scrub" {
		prTitle = "PR \x1b[31mtitle\x1b[0m \x1b[31\x18Error \u009b32mC1 \u009d0;osc\u009c \u202eBIDI \U000e0001TAG"
		prBody = "line1\r\n\tline2\nToken gwh_" + strings.Repeat("a", 60) +
			"\nSplit gwc_0123456789\u200babcdef0123456789abcdef0123456789A" +
			"\n-----BEGIN PRIVATE KEY-----\n\x1b]0;-----END PRIVATE KEY-----\x07\nINERT_PR_KEY_LINE_ONE==\nINERT_PR_KEY_LINE_TWO=="
	}

	checksNodes := []any{
		map[string]any{
			"id": "CHK_1", "__typename": "CheckRun", "name": "unit-tests",
			"status": "COMPLETED", "conclusion": "SUCCESS",
			"startedAt": "2024-02-01T00:01:00Z", "completedAt": "2024-02-01T00:02:00Z",
			"detailsUrl": "https://github.com/Acme/widgets/actions/runs/100/job/202",
			"checkSuite": map[string]any{"workflowRun": map[string]any{"event": "push", "workflow": map[string]any{"name": "CI Build"}}},
		},
		map[string]any{
			"id": "CHK_2", "__typename": "CheckRun", "name": "pending-lint",
			"status": "IN_PROGRESS", "conclusion": nil,
			"startedAt": "2024-02-01T00:01:10Z", "completedAt": nil, "detailsUrl": nil,
			"checkSuite": nil,
		},
		map[string]any{
			"id": "CHK_3", "__typename": "StatusContext", "context": "external/cla",
			"state": "SUCCESS", "targetUrl": "https://cla.example.com/42",
			"createdAt": "2024-02-01T00:01:05Z", "description": "CLA signed",
		},
	}

	switch checksMode {
	case "all_pass":
		checksNodes = []any{
			map[string]any{
				"id": "CHK_1", "__typename": "CheckRun", "name": "unit-tests",
				"status": "COMPLETED", "conclusion": "SUCCESS",
				"startedAt": "2024-02-01T00:01:00Z", "completedAt": "2024-02-01T00:02:00Z",
				"detailsUrl": "https://github.com/Acme/widgets/actions/runs/100/job/202",
				"checkSuite": map[string]any{"workflowRun": map[string]any{"event": "push", "workflow": map[string]any{"name": "CI Build"}}},
			},
			map[string]any{
				"id": "CHK_2", "__typename": "CheckRun", "name": "optional-bench",
				"status": "COMPLETED", "conclusion": "SKIPPED",
				"startedAt": "2024-02-01T00:01:05Z", "completedAt": "2024-02-01T00:01:06Z",
				"detailsUrl": "https://github.com/Acme/widgets/actions/runs/100/job/203",
				"checkSuite": map[string]any{"workflowRun": map[string]any{"event": "push", "workflow": map[string]any{"name": "CI Build"}}},
			},
			map[string]any{
				"id": "CHK_3", "__typename": "StatusContext", "context": "external/cla",
				"state": "SUCCESS", "targetUrl": "https://cla.example.com/42",
				"createdAt": "2024-02-01T00:01:05Z", "description": "CLA signed",
			},
		}
	case "has_fail":
		checksNodes = []any{
			// Older superseded run of the same CI Build/unit-tests check (tests deduplication by StartedAt).
			map[string]any{
				"id": "CHK_0", "__typename": "CheckRun", "name": "unit-tests",
				"status": "COMPLETED", "conclusion": "SUCCESS",
				"startedAt": "2024-02-01T00:00:10Z", "completedAt": "2024-02-01T00:00:30Z",
				"detailsUrl": "https://github.com/Acme/widgets/actions/runs/99/job/199",
				"checkSuite": map[string]any{"workflowRun": map[string]any{"event": "push", "workflow": map[string]any{"name": "CI Build"}}},
			},
			map[string]any{
				"id": "CHK_1", "__typename": "CheckRun", "name": "unit-tests",
				"status": "COMPLETED", "conclusion": "FAILURE",
				"startedAt": "2024-02-01T00:01:00Z", "completedAt": "2024-02-01T00:01:45Z",
				"detailsUrl": "https://github.com/Acme/widgets/actions/runs/100/job/202",
				"checkSuite": map[string]any{"workflowRun": map[string]any{"event": "push", "workflow": map[string]any{"name": "CI Build"}}},
			},
			map[string]any{
				"id": "CHK_2", "__typename": "CheckRun", "name": "pending-lint",
				"status": "IN_PROGRESS", "conclusion": nil,
				"startedAt": "2024-02-01T00:01:10Z", "completedAt": nil, "detailsUrl": nil,
				"checkSuite": nil,
			},
			map[string]any{
				"id": "CHK_3", "__typename": "CheckRun", "name": "deploy-preview",
				"status": "COMPLETED", "conclusion": "CANCELLED",
				"startedAt": "2024-02-01T00:01:02Z", "completedAt": "2024-02-01T00:01:12Z",
				"detailsUrl": "https://github.com/Acme/widgets/actions/runs/100/job/204",
				"checkSuite": map[string]any{"workflowRun": map[string]any{"workflow": map[string]any{"name": "Deploy"}}},
			},
			map[string]any{
				"id": "CHK_4", "__typename": "StatusContext", "context": "external/cla",
				"state": "SUCCESS", "targetUrl": "https://cla.example.com/42",
				"createdAt": "2024-02-01T00:01:05Z", "description": "CLA signed",
			},
		}
	case "cancelled_only":
		checksNodes = []any{
			map[string]any{
				"id": "CHK_1", "__typename": "CheckRun", "name": "deploy-preview",
				"status": "COMPLETED", "conclusion": "CANCELLED",
				"startedAt": "2024-02-01T00:01:02Z", "completedAt": "2024-02-01T00:01:12Z",
				"detailsUrl": "https://github.com/Acme/widgets/actions/runs/100/job/204",
				"checkSuite": map[string]any{"workflowRun": map[string]any{"workflow": map[string]any{"name": "Deploy"}}},
			},
			map[string]any{
				"id": "CHK_2", "__typename": "StatusContext", "context": "external/cla",
				"state": "SUCCESS", "targetUrl": "https://cla.example.com/42",
				"createdAt": "2024-02-01T00:01:05Z", "description": "CLA signed",
			},
		}
	case "dup_context_oldest_first":
		checksNodes = []any{
			map[string]any{
				"id": "CHK_OLD", "__typename": "StatusContext", "context": "external/cla",
				"state": "FAILURE", "targetUrl": "https://cla.example.com/42/old",
				"createdAt": "2024-02-01T00:01:00Z", "description": "CLA missing",
			},
			map[string]any{
				"id": "CHK_NEW", "__typename": "StatusContext", "context": "external/cla",
				"state": "SUCCESS", "targetUrl": "https://cla.example.com/42/new",
				"createdAt": "2024-02-01T00:02:00Z", "description": "CLA signed",
			},
		}
	case "dup_context_newest_first":
		checksNodes = []any{
			map[string]any{
				"id": "CHK_NEW", "__typename": "StatusContext", "context": "external/cla",
				"state": "SUCCESS", "targetUrl": "https://cla.example.com/42/new",
				"createdAt": "2024-02-01T00:02:00Z", "description": "CLA signed",
			},
			map[string]any{
				"id": "CHK_OLD", "__typename": "StatusContext", "context": "external/cla",
				"state": "FAILURE", "targetUrl": "https://cla.example.com/42/old",
				"createdAt": "2024-02-01T00:01:00Z", "description": "CLA missing",
			},
		}
	case "empty":
		checksNodes = []any{}
	}

	assigneesConn := page(2, "",
		map[string]any{"__typename": "User", "id": "U_zoe", "login": "zoe", "name": "Zoe", "databaseId": 1001},
		map[string]any{"__typename": "User", "id": "U_bob", "login": "bob", "name": nil, "databaseId": 1002},
	)
	labelsConn := page(3, "", labelCatalog["Zeta"], labelCatalog["bug"], labelCatalog["Alpha"])
	projectsConn := page(2, "",
		map[string]any{"id": "PI_1", "project": map[string]any{"id": "PVT_acme1", "title": "Roadmap", "number": 1, "owner": map[string]any{"__typename": "Organization", "login": "Acme"}}, "status": map[string]any{"optionId": "OPT_1", "name": "In Progress"}},
		map[string]any{"id": "PI_2", "project": map[string]any{"id": "PVT_acme2", "title": "Backlog", "number": 2, "owner": map[string]any{"__typename": "Organization", "login": "Acme"}}, "status": nil},
	)
	if projectsMode == "page2_forbidden" {
		// Use the harness's standing project-read rule for largeorg so
		// only pagination, and not authorization, differs between list and view.
		projectItem := func(number int, title string) map[string]any {
			return map[string]any{
				"id": fmt.Sprintf("PI_%03d", number),
				"project": map[string]any{
					"id": fmt.Sprintf("P_%03d", number), "title": title, "number": number,
					"owner": map[string]any{"__typename": "Organization", "login": "largeorg"},
				},
				"status": nil,
			}
		}
		if cursor == "proj-p2" {
			projectsConn = page(101, "", projectItem(101, "Secret"))
		} else {
			nodes := make([]any, 0, 100)
			for i := 1; i <= 100; i++ {
				nodes = append(nodes, projectItem(i, fmt.Sprintf("Project %d", i)))
			}
			projectsConn = page(101, "proj-p2", nodes...)
		}
	}
	milestoneVal := any(map[string]any{"number": 5, "title": "v1.0", "description": nil, "dueOn": nil})
	r1Body := "Ship it"
	if customBodyActive {
		r1Body = customBody
	}
	reviewsConn := page(7, "",
		// Author self-review (excluded from reviewers summary, included in --comments)
		map[string]any{"id": "R_0", "databaseId": 20, "fullDatabaseId": "20", "author": map[string]any{"__typename": "User", "login": "alice"}, "authorAssociation": "OWNER", "state": "COMMENTED", "body": "Self note", "submittedAt": "2024-02-01T01:00:00Z", "commit": map[string]any{"oid": headSHA}, "reactionGroups": []any{}},
		// Approved reviewer
		map[string]any{"id": "R_1", "databaseId": 21, "fullDatabaseId": "21", "author": map[string]any{"__typename": "User", "login": "dave"}, "authorAssociation": "MEMBER", "state": "APPROVED", "body": r1Body, "submittedAt": "2024-02-01T02:01:30Z", "commit": map[string]any{"oid": headSHA}, "reactionGroups": []any{}},
		// Empty COMMENTED review (omitted from --comments)
		map[string]any{"id": "R_2", "databaseId": 22, "fullDatabaseId": "22", "author": map[string]any{"__typename": "User", "login": "carol"}, "authorAssociation": "MEMBER", "state": "COMMENTED", "body": "", "submittedAt": "2024-02-01T02:05:00Z", "commit": nil, "reactionGroups": []any{}},
		// Changes requested with empty body (included in --comments!)
		map[string]any{"id": "R_3", "databaseId": 23, "fullDatabaseId": "23", "author": map[string]any{"__typename": "User", "login": "heidi"}, "authorAssociation": "COLLABORATOR", "state": "CHANGES_REQUESTED", "body": "", "submittedAt": "2024-02-01T02:10:00Z", "commit": nil, "reactionGroups": []any{}},
		// Ghost dismissed review
		map[string]any{"id": "R_4", "databaseId": 24, "fullDatabaseId": "24", "author": nil, "authorAssociation": "NONE", "state": "DISMISSED", "body": "Old feedback", "submittedAt": "2024-02-01T01:30:00Z", "commit": nil, "reactionGroups": []any{}},
		// Reviewer whose earlier APPROVED review is superseded by a newer PENDING review (last-review-wins -> suppressed in text, submittedAt: null in --json!)
		map[string]any{"id": "R_5", "databaseId": 25, "fullDatabaseId": "25", "author": map[string]any{"__typename": "User", "login": "ivan"}, "authorAssociation": "MEMBER", "state": "APPROVED", "body": "Earlier approval", "submittedAt": "2024-02-01T01:45:00Z", "commit": map[string]any{"oid": headSHA}, "reactionGroups": []any{}},
		map[string]any{"id": "R_6", "databaseId": 26, "fullDatabaseId": "26", "author": map[string]any{"__typename": "User", "login": "ivan"}, "authorAssociation": "MEMBER", "state": "PENDING", "body": "", "submittedAt": nil, "commit": nil, "reactionGroups": []any{}},
	)
	requestsConn := page(2, "",
		map[string]any{"id": "REQ_1", "requestedReviewer": map[string]any{"__typename": "User", "login": "erin"}},
		map[string]any{"id": "REQ_2", "requestedReviewer": map[string]any{"__typename": "Team", "name": "Core", "slug": "core", "organization": map[string]any{"login": "Acme"}}},
	)
	if prMode == "bot_reviewers" {
		requestsConn = page(4, "",
			map[string]any{"id": "REQ_1", "requestedReviewer": map[string]any{"__typename": "User", "login": "erin"}},
			map[string]any{"id": "REQ_2", "requestedReviewer": map[string]any{"__typename": "Bot", "login": "copilot-swe-agent"}},
			map[string]any{"id": "REQ_3", "requestedReviewer": map[string]any{"__typename": "Mannequin", "login": "manny"}},
			map[string]any{"id": "REQ_4", "requestedReviewer": map[string]any{"__typename": "EnterpriseTeam", "name": "Ent Core", "slug": "ent-core"}},
		)
	}
	reactionsVal := []any{
		map[string]any{"content": "THUMBS_UP", "users": map[string]any{"totalCount": 3}},
		map[string]any{"content": "HEART", "users": map[string]any{"totalCount": 0}},
	}
	reviewDecision := any("APPROVED")
	autoMergeVal := any(map[string]any{
		"authorEmail": "enabler@example.com", "commitBody": nil, "commitHeadline": "Merge #42",
		"mergeMethod": "SQUASH", "enabledAt": "2024-02-01T03:00:00Z",
		"enabledBy": map[string]any{"__typename": "User", "id": "U_enabler", "login": "enabler", "name": "Enabler"},
	})
	potentialMerge := any(map[string]any{"oid": "cccccccccccccccccccccccccccccccccccccccc"})
	repoIdentObj := map[string]any{
		"id":             "REPO_123",
		"name":           "widgets",
		"nameWithOwner":  testGHRepo,
		"owner":          map[string]any{"id": "ORG_1", "login": "Acme"},
		"databaseId":     testGHRepoID,
		"fullDatabaseId": strconv.FormatInt(testGHRepoID, 10),
	}
	headRepoVal := any(repoIdentObj)
	latestReviewsConn := page(2, "",
		map[string]any{"id": "R_1", "databaseId": 21, "fullDatabaseId": "21", "author": map[string]any{"__typename": "User", "login": "dave"}, "authorAssociation": "MEMBER", "state": "APPROVED", "body": r1Body, "submittedAt": "2024-02-01T02:01:30Z", "commit": map[string]any{"oid": headSHA}, "reactionGroups": []any{}},
		map[string]any{"id": "R_3", "databaseId": 23, "fullDatabaseId": "23", "author": map[string]any{"__typename": "User", "login": "heidi"}, "authorAssociation": "COLLABORATOR", "state": "CHANGES_REQUESTED", "body": "", "submittedAt": "2024-02-01T02:10:00Z", "commit": nil, "reactionGroups": []any{}},
	)
	filesNodes := []any{
		map[string]any{"path": "cmd/widget/main.go", "additions": 10, "deletions": 1, "changeType": "MODIFIED"},
		map[string]any{"path": "widget.go", "additions": 15, "deletions": 2, "changeType": "MODIFIED"},
		map[string]any{"path": "widget_test.go", "additions": 6, "deletions": 1, "changeType": "ADDED"},
	}
	if prMode == "quoted_paths" {
		filesNodes = []any{
			map[string]any{"path": "cmd/widget/café.go", "additions": 1, "deletions": 0},
			map[string]any{"path": "dir/tab\there.go", "additions": 1, "deletions": 0},
			map[string]any{"path": `dir/with"quote.go`, "additions": 1, "deletions": 0},
			map[string]any{"path": "dir/space name.go", "additions": 1, "deletions": 0},
			map[string]any{"path": "widget.go", "additions": 1, "deletions": 1},
			map[string]any{"path": "widget_test.go", "additions": 1, "deletions": 0},
		}
	}
	filesConn := page(len(filesNodes), "", filesNodes...)
	prChangedFiles := len(filesNodes)

	if prMode == "empty" {
		prBody = ""
		assigneesConn = page(0, "")
		labelsConn = page(0, "")
		projectsConn = page(0, "")
		milestoneVal = nil
		reviewsConn = page(0, "")
		latestReviewsConn = page(0, "")
		requestsConn = page(0, "")
		reactionsVal = []any{map[string]any{"content": "HEART", "users": map[string]any{"totalCount": 0}}}
		checksNodes = []any{}
		filesConn = page(0, "")
		prChangedFiles = 0
		reviewDecision = nil
		autoMergeVal = nil
		potentialMerge = nil
		headRepoVal = nil
	}

	commitNode := map[string]any{"commit": map[string]any{
		"oid":             headSHA,
		"messageHeadline": "Fix widget rendering",
		"messageBody":     "Detailed commit explanation",
		"committedDate":   "2024-02-01T00:00:30Z",
		"authoredDate":    "2024-02-01T00:00:10Z",
		"authors": page(1, "", map[string]any{
			"name":  "Alice",
			"email": "alice@example.com",
			"user":  map[string]any{"id": "U_alice", "login": "alice"},
		}),
		"statusCheckRollup": map[string]any{
			"contexts": page(len(checksNodes), "", checksNodes...),
			"page":     page(len(checksNodes), "", checksNodes...),
		},
	}}
	commitsConn := page(1, "", commitNode)

	prObj := map[string]any{
		"__typename": "PullRequest",
		"id":         "PR_42", "number": 42, "title": prTitle, "body": prBody,
		"state": prState, "closed": prClosed, "closedAt": prClosedAt,
		"url":               "https://github.com/Acme/widgets/pull/42",
		"author":            map[string]any{"__typename": "User", "id": "U_alice", "login": "alice", "name": "Alice"},
		"authorAssociation": "OWNER",
		"createdAt":         "2024-02-01T00:00:00Z", "updatedAt": "2024-02-01T04:00:00Z",
		"additions": 31, "deletions": 4, "changedFiles": prChangedFiles,
		"isDraft": prDraft, "merged": prMerged, "mergedAt": prMergedAt, "mergedBy": prMergedBy,
		"baseRefName": "main", "baseRefOid": headSHA,
		"headRefName": headRef, "headRefOid": headSHA,
		"repository":          repoIdentObj,
		"baseRepository":      repoIdentObj,
		"headRepository":      headRepoVal,
		"headRepositoryOwner": map[string]any{"__typename": "Organization", "id": "ORG_1", "login": "Acme"},
		"isCrossRepository":   false, "maintainerCanModify": true,
		"mergeable": "MERGEABLE", "mergeStateStatus": "CLEAN",
		"reviewDecision":       reviewDecision,
		"mergeCommit":          prMergeCommit,
		"potentialMergeCommit": potentialMerge,
		"autoMergeRequest":     autoMergeVal,
		"reactionGroups":       reactionsVal,
		"milestone":            milestoneVal,
		// Both gh-native field names and Bxtion connection aliases:
		"assignees":      assigneesConn,
		"assigneePage":   assigneesConn,
		"labels":         labelsConn,
		"labelPage":      labelsConn,
		"projectCards":   page(0, ""),
		"projectItems":   projectsConn,
		"projectPage":    projectsConn,
		"reviews":        reviewsConn,
		"reviewPage":     reviewsConn,
		"latestReviews":  latestReviewsConn,
		"latestPage":     latestReviewsConn,
		"reviewRequests": requestsConn,
		"requestPage":    requestsConn,
		"comments":       commentConn,
		"commentPage":    commentConn,
		"page": func() map[string]any {
			if strings.Contains(q, "page: projectItems") {
				return projectsConn
			}
			return commentConn
		}(),
		"files":      filesConn,
		"filePage":   filesConn,
		"filesPage":  filesConn,
		"commits":    commitsConn,
		"commitPage": commitsConn,
		"checks": map[string]any{
			"nodes": []any{map[string]any{"commit": map[string]any{
				"oid": headSHA,
				"statusCheckRollup": map[string]any{
					"page": page(len(checksNodes), "", checksNodes...),
				},
			}}},
		},
	}

	issState := "OPEN"
	issClosed := false
	var issClosedAt, issReason any
	if issMode == "closed" {
		issState = "CLOSED"
		issClosed = true
		issClosedAt = "2024-02-02T00:00:00Z"
		issReason = "NOT_PLANNED"
	}
	issBody := "Issue line 1\nIssue line 2"
	issTitle := "Widget crash on startup"
	if customBodyActive {
		issBody = customBody
	} else if issMode == "scrub" {
		issTitle = "Issue \x1b[33mwarn\x1b[0m \u009b31\x1aError"
		issBody = "Intro before key\nBootstrap gwc_0123456789abcdef0123456789abcdef0123456789A\n" +
			"-----BEGIN\u200b " + strings.Repeat("L", 72) + " PRIVATE KEY-----\nINERT_ISS_KEY_\u200cLINE_ONE==\nINERT_ISS_KEY_LINE_TWO=="
	}
	issAssignees := assigneesConn
	issLabels := labelsConn
	issProjects := projectsConn
	issMilestone := milestoneVal
	issReactions := reactionsVal
	if issMode == "empty" {
		issBody = ""
		issAssignees = page(0, "")
		issLabels = page(0, "")
		issProjects = page(0, "")
		issMilestone = nil
		issReactions = []any{}
	}
	issObj := map[string]any{
		"__typename": "Issue",
		"id":         "ISS_7", "number": 7, "title": issTitle, "body": issBody,
		"state": issState, "closed": issClosed, "closedAt": issClosedAt, "stateReason": issReason,
		"url":               "https://github.com/Acme/widgets/issues/7",
		"author":            map[string]any{"__typename": "User", "id": "U_alice", "login": "alice", "name": "Alice"},
		"authorAssociation": "OWNER",
		"createdAt":         "2024-02-01T00:00:00Z", "updatedAt": "2024-02-01T04:00:00Z",
		"repository":     repoIdentObj,
		"reactionGroups": issReactions,
		"milestone":      issMilestone,
		"assignees":      issAssignees,
		"assigneePage":   issAssignees,
		"labels":         issLabels,
		"labelPage":      issLabels,
		"projectCards":   page(0, ""),
		"projectItems":   issProjects,
		"projectPage":    issProjects,
		"comments":       commentConn,
		"commentPage":    commentConn,
		"page": func() map[string]any {
			if strings.Contains(q, "page: projectItems") {
				return issProjects
			}
			return commentConn
		}(),
	}
	if issueLinks {
		link := func(repo string, n int) map[string]any {
			return map[string]any{"number": n, "repository": map[string]any{"nameWithOwner": repo}}
		}
		issObj["issueType"] = map[string]any{"name": "Bug"}
		issObj["parent"] = link("Acme/secret-project", 3)
		issObj["subIssues"] = map[string]any{"nodes": []any{link("Acme/widgets", 8), nil, link("Acme/docs", 9), link("Acme/secret-project", 4)}}
		issObj["subIssuesSummary"] = map[string]any{"total": 3, "completed": 1}
		issObj["blockedBy"] = map[string]any{"nodes": []any{link("Other/private", 1)}}
		issObj["blocking"] = map[string]any{"nodes": []any{link("Acme/docs", 10), link("Acme/widgets", 11)}}
	}

	selectedItem := issObj
	if strings.Contains(q, "pullRequest(") {
		selectedItem = prObj
	}

	stateAllowed := func(stName string) bool {
		rawStates, ok := req.Variables["states"].([]any)
		if !ok || len(rawStates) == 0 {
			return true
		}
		for _, sv := range rawStates {
			if s, _ := sv.(string); strings.EqualFold(s, stName) {
				return true
			}
		}
		return false
	}

	reqLimit := 30
	if lv, ok := req.Variables["limit"].(float64); ok && lv > 0 {
		reqLimit = int(lv)
	}

	cloneMap := func(src map[string]any, overrides map[string]any) map[string]any {
		cp := make(map[string]any, len(src)+len(overrides))
		for k, v := range src {
			cp[k] = v
		}
		for k, v := range overrides {
			cp[k] = v
		}
		return cp
	}

	prListConn := page(1, "", prObj)
	if prMode == "list_many" && stateAllowed(prState) {
		manyPRs := []any{
			cloneMap(prObj, map[string]any{"id": "PR_44", "number": 44, "title": "Third widget PR", "url": "https://github.com/Acme/widgets/pull/44"}),
			cloneMap(prObj, map[string]any{"id": "PR_43", "number": 43, "title": "Second widget PR", "url": "https://github.com/Acme/widgets/pull/43"}),
			prObj,
		}
		shown := manyPRs
		nextCur := ""
		if reqLimit < len(manyPRs) {
			shown = manyPRs[:reqLimit]
			nextCur = "pr-next"
		}
		prListConn = page(len(manyPRs), nextCur, shown...)
	} else if prMode == "list_empty" || !stateAllowed(prState) {
		prListConn = page(0, "")
	} else {
		for _, hk := range []string{"headRefName", "head"} {
			if hv, ok := req.Variables[hk].(string); ok && hv != "" && hv != headRef {
				prListConn = page(0, "")
			}
		}
		for _, bk := range []string{"baseRefName", "base"} {
			if bv, ok := req.Variables[bk].(string); ok && bv != "" && bv != "main" {
				prListConn = page(0, "")
			}
		}
	}

	issListConn := page(1, "", issObj)
	if issMode == "list_many" && stateAllowed(issState) {
		manyIssues := []any{
			cloneMap(issObj, map[string]any{"id": "ISS_9", "number": 9, "title": "Third widget issue", "url": "https://github.com/Acme/widgets/issues/9"}),
			cloneMap(issObj, map[string]any{"id": "ISS_8", "number": 8, "title": "Second widget issue", "url": "https://github.com/Acme/widgets/issues/8"}),
			issObj,
		}
		shown := manyIssues
		nextCur := ""
		if reqLimit < len(manyIssues) {
			shown = manyIssues[:reqLimit]
			nextCur = "iss-next"
		}
		issListConn = page(len(manyIssues), nextCur, shown...)
	} else if issMode == "list_empty" || !stateAllowed(issState) {
		issListConn = page(0, "")
	}

	repoDesc := "Widget toolkit for Go"
	repoHomepage := any("https://widgets.example.com")
	repoDefaultBranch := any(map[string]any{"name": "main"})
	if repoMode == "empty" {
		repoDesc = ""
		repoHomepage = nil
		repoDefaultBranch = nil
	}

	repoObj := map[string]any{
		"id": "REPO_123", "databaseId": testGHRepoID,
		"fullDatabaseId": strconv.FormatInt(testGHRepoID, 10),
		"name":           "widgets", "nameWithOwner": testGHRepo,
		"owner":            map[string]any{"id": "ORG_1", "login": "Acme"},
		"url":              "https://github.com/Acme/widgets",
		"sshUrl":           "git@github.com:Acme/widgets.git",
		"homepageUrl":      repoHomepage,
		"isPrivate":        false,
		"isArchived":       false,
		"isFork":           false,
		"isEmpty":          false,
		"visibility":       "PUBLIC",
		"stargazerCount":   14,
		"forkCount":        3,
		"hasIssuesEnabled": true, "description": repoDesc, "hasWikiEnabled": false,
		"viewerPermission":   "WRITE",
		"defaultBranchRef":   repoDefaultBranch,
		"parent":             nil,
		"mergeCommitAllowed": true, "rebaseMergeAllowed": true, "squashMergeAllowed": true,
		"milestone":          milestoneVal,
		"pullRequest":        prObj,
		"pullRequests":       prListConn,
		"ref":                map[string]any{"associatedPullRequests": prListConn},
		"issue":              issObj,
		"issues":             issListConn,
		"issueOrPullRequest": issObj,
		"item":               selectedItem,
		// gh 2.107.0 resolves label names through RepositoryLabelList
		// (labels(first: 100, orderBy: {field: NAME, direction: ASC})).
		"labels": page(4, "", labelCatalog["Alpha"], labelCatalog["bug"], labelCatalog["docs"], labelCatalog["Zeta"]),
		"__resolve_label": func(alias, _ string) any {
			return labelCatalog[labelAliases[alias]]
		},
	}

	commentURL := "https://github.com/Acme/widgets/issues/7#issuecomment-99"
	if inMap, ok := req.Variables["input"].(map[string]any); ok {
		if sid, _ := inMap["subjectId"].(string); sid == "PR_42" {
			commentURL = "https://github.com/Acme/widgets/pull/42#issuecomment-99"
		}
	}

	nodeObj := issObj
	if idVar, _ := req.Variables["id"].(string); idVar == "PR_42" {
		nodeObj = prObj
	}

	searchQueryStr, _ := req.Variables["query"].(string)
	if searchQueryStr == "" {
		searchQueryStr, _ = req.Variables["q"].(string)
	}
	if searchQueryStr == "" {
		searchQueryStr, _ = req.Variables["search"].(string)
	}
	var searchNodes []any
	if strings.Contains(searchQueryStr, "type:pr") || strings.Contains(searchQueryStr, "is:pr") {
		if prMode != "list_empty" {
			searchNodes = []any{prObj}
		}
	} else {
		if issMode != "list_empty" {
			searchNodes = []any{issObj}
		}
	}
	if searchNodes == nil {
		searchNodes = []any{}
	}
	searchConn := map[string]any{
		"issueCount": len(searchNodes),
		"totalCount": len(searchNodes),
		"nodes":      searchNodes,
		"pageInfo":   map[string]any{"hasNextPage": false, "endCursor": ""},
	}

	rootData := map[string]any{
		"repository": repoObj,
		"node":       nodeObj,
		"search":     searchConn,
		"PullRequest": map[string]any{"fields": []any{
			map[string]any{"name": "statusCheckRollup"},
			map[string]any{"name": "isInMergeQueue"},
		}},
		"StatusCheckRollupContextConnection": map[string]any{"fields": []any{map[string]any{"name": "checkRunCount"}}},
		"WorkflowRun":                        map[string]any{"fields": []any{map[string]any{"name": "url"}, map[string]any{"name": "event"}}},
		"createPullRequest":                  map[string]any{"pullRequest": prObj},
		"updatePullRequest":                  map[string]any{"__typename": "UpdatePullRequestPayload", "pullRequest": prObj},
		"closePullRequest":                   map[string]any{"pullRequest": prObj},
		"reopenPullRequest":                  map[string]any{"pullRequest": prObj},
		"mergePullRequest":                   map[string]any{"clientMutationId": "", "pullRequest": prObj},
		"markPullRequestReadyForReview":      map[string]any{"pullRequest": prObj},
		"convertPullRequestToDraft":          map[string]any{"pullRequest": prObj},
		"addComment":                         map[string]any{"commentEdge": map[string]any{"node": map[string]any{"id": "IC_99", "url": commentURL}}},
		"createIssue":                        map[string]any{"issue": issObj},
		"closeIssue":                         map[string]any{"issue": issObj},
		"reopenIssue":                        map[string]any{"issue": issObj},
	}

	frags, sel := parseTestGQLSelection(q)
	proj := projectTestGQL(rootData, sel, frags)
	var errs []any
	if projectsMode == "forbidden" {
		errs = append(errs, forbidProjectItems(proj, nil, false)...)
	} else if projectsMode == "page2_forbidden" && cursor == "proj-p2" {
		errs = append(errs, forbidProjectItems(proj, nil, true)...)
	}
	if checksMode == "forbidden" {
		errs = append(errs, forbidStatusCheckRollup(proj, nil)...)
	}
	if len(errs) > 0 {
		_ = json.NewEncoder(w).Encode(map[string]any{"data": proj, "errors": errs})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"data": proj})
}

// forbidStatusCheckRollup nulls every commit's statusCheckRollup field in a
// projected response and returns the FORBIDDEN errors GitHub sends for them,
// each at its actual response path (repository.item.checks... for Bxtion,
// repository.pullRequest.statusCheckRollup... for gh).
func forbidStatusCheckRollup(v any, path []any) []any {
	var errs []any
	switch node := v.(type) {
	case map[string]any:
		for key, child := range node {
			if key == "statusCheckRollup" {
				if m, ok := child.(map[string]any); ok {
					// gh aliases commits(last:1) as statusCheckRollup (a
					// connection with "nodes"); recurse into it and null only
					// the inner commit's statusCheckRollup field.
					if _, isConn := m["nodes"]; !isConn {
						node[key] = nil
						errs = append(errs, map[string]any{
							"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
							"path": append(slices.Clone(path), key),
						})
						continue
					}
				}
			}
			errs = append(errs, forbidStatusCheckRollup(child, append(slices.Clone(path), key))...)
		}
	case []any:
		for i, child := range node {
			errs = append(errs, forbidStatusCheckRollup(child, append(slices.Clone(path), i))...)
		}
	}
	return errs
}

// forbidProjectItems nulls every project item node in a projected response
// (under projectItems, Bxtion's projectPage alias, or page when
// includePageAlias is true) and returns the FORBIDDEN errors GitHub sends for
// them, each at its response path.
func forbidProjectItems(v any, path []any, includePageAlias bool) []any {
	var errs []any
	switch node := v.(type) {
	case map[string]any:
		for key, child := range node {
			conn, ok := child.(map[string]any)
			isProjectConn := key == "projectItems" || key == "projectPage" || (includePageAlias && key == "page")
			if nodes, isList := conn["nodes"].([]any); ok && isList && isProjectConn {
				for i := range nodes {
					nodes[i] = nil
					errs = append(errs, map[string]any{
						"type": "FORBIDDEN", "message": "Resource not accessible by personal access token",
						"path": append(append(slices.Clone(path), key, "nodes"), i),
					})
				}
				continue
			}
			errs = append(errs, forbidProjectItems(child, append(slices.Clone(path), key), includePageAlias)...)
		}
	case []any:
		for i, child := range node {
			errs = append(errs, forbidProjectItems(child, append(slices.Clone(path), i), includePageAlias)...)
		}
	}
	return errs
}

type ghGatewayHarness struct {
	stateDir     string // BX_DIR for enrollment and commands; empty uses a workspace .gw
	origin       string
	pinFile      string
	token        string
	mgr          *credservice.Manager
	ghSvc        *ghsvc.Service
	upstream     *fakeGitHubUpstream
	gatewayHits  atomic.Int64
	renewHits    atomic.Int64
	failRenew503 atomic.Bool

	clockMu sync.Mutex
	now     time.Time
}

func (h *ghGatewayHarness) Now() time.Time {
	h.clockMu.Lock()
	defer h.clockMu.Unlock()
	return h.now
}

func (h *ghGatewayHarness) SetNow(ts time.Time) {
	h.clockMu.Lock()
	h.now = ts
	h.clockMu.Unlock()
}

func startGHGatewayHarness(t *testing.T, baseNow time.Time, certLifetime, maxAge time.Duration) *ghGatewayHarness {
	t.Helper()
	dir := t.TempDir()
	nsDir := filepath.Join(dir, "ns")
	if err := os.Mkdir(nsDir, 0o700); err != nil {
		t.Fatal(err)
	}
	rep, err := namestore.Init(nsDir)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := agentpki.GenerateCA("gh-test CA", baseNow, 365*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvTLSCert, pinFile := sshTestServerCert(t, dir, baseNow)

	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	origin := "https://" + rawLn.Addr().String()
	token := "gwc_gh_test_bootstrap_secret_token____________A"

	// Enrolled slug "agent" gets name "agent", so owned branch prefix is "agent/agent/".
	state := newGHFixtureState(t, "agent/agent/fix")
	upstream := startFakeGitHubUpstream(t, state)

	h := &ghGatewayHarness{
		origin:   origin,
		pinFile:  pinFile,
		token:    token,
		upstream: upstream,
		now:      baseNow,
	}

	cfg := &config.Config{
		Instance: "gh-test-gw",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			Cert:    "/tmp/status.crt",
			Key:     "/tmp/status.key",
			BaseURL: "https://approve.example.internal",
		},
		Agent:     config.AgentConfig{HTTPSOrigin: origin},
		IDP:       config.IDPConfig{Issuer: "https://idp.example.com", ClientID: "gw"},
		Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(2 * time.Hour))}},
		GitHub: githubpolicy.GitHubConfig{
			Token:      secret.New(testGHGatewayToken),
			APIBaseURL: upstream.apiURL,
			Repos: map[string]githubpolicy.RepoPolicy{
				"acme/widgets": {AllowedBases: []string{"main"}},
			},
		},
		CredentialGroups: map[string][]string{
			"standing-projects": {"github:projects:read largeorg/*"},
			"auto-github": {"github:* acme/widgets", "github:contents:write acme/widgets@main", "github:issues:read acme/docs",
				"github:projects:read acme/*", "github:projects:write acme/*", "github:projects:read octo/*", "github:projects:write octo/*"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:admin"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:admin"}},
			// Approved grants, not standing access: tests cover refusals
			// before a grant exists and after it ends.
			"standing-projects": {None: true},
			"auto-github":       {Principals: []string{"user:admin"}},
		},
		Clients: map[string]config.ClientConfig{
			"dev": {TokenHash: config.HashClientToken(token)},
		},
		AgentIdentity: &config.AgentIdentityConfig{
			NameStateDir:    nsDir,
			NamespaceID:     rep.NamespaceID,
			CACert:          string(ca.CertPEM),
			CAKey:           string(ca.KeyPEM),
			CertLifetime:    config.Duration(certLifetime),
			MaxIdentityAge:  config.Duration(maxAge),
			EnrollRateLimit: 100,
		},
	}

	mgr, err := credservice.NewUnlocked(
		cfg,
		auditlog.New(io.Discard, 50),
		credservice.WithClock(h.Now),
		credservice.WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
			switch {
			case strings.EqualFold(slug, testGHRepo):
				return testGHRepoID, nil
			case strings.EqualFold(slug, testGHDocsRepo):
				return testGHDocsRepoID, nil
			}
			return 0, githubpolicy.ErrRepoNotFound
		}),
	)
	if err != nil {
		t.Fatal(err)
	}
	h.mgr = mgr
	h.ghSvc = ghsvc.NewService(mgr, nil, ghsvc.WithBaseURL(upstream.apiURL), ghsvc.WithHTTPClient(upstream.apiClient))
	agentHandler := mgr.AgentHandler(h.ghSvc.AgentOperations())

	agentOpts := mgr.AgentTLSOptions()
	agentOpts.Time = h.Now
	tlsCfg, err := tlsutil.AgentServerConfig(srvTLSCert, agentOpts)
	if err != nil {
		_ = rawLn.Close()
		_ = mgr.Close()
		t.Fatal(err)
	}
	agentLn := tls.NewListener(rawLn, tlsCfg)

	wrapped := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if version, ok := strings.CutPrefix(r.UserAgent(), "bx/"); !ok || version == "" {
			t.Errorf("%s %s: unexpected User-Agent %q", r.Method, r.URL.Path, r.UserAgent())
		}
		h.gatewayHits.Add(1)
		if r.URL.Path == "/gw/v1/renew" {
			h.renewHits.Add(1)
			if h.failRenew503.Load() {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":{"code":"unavailable","message":"renew unavailable"}}`))
				return
			}
		}
		agentHandler.ServeHTTP(w, r)
	})

	srv := &http.Server{Handler: wrapped}
	go func() { _ = srv.Serve(agentLn) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = mgr.Close()
	})
	return h
}

func (h *ghGatewayHarness) enrollWorkspace(t *testing.T, wsDir, slug string) gwclient.InitResult {
	t.Helper()
	res, err := gwclient.Init(t.Context(), gwclient.InitOptions{
		Cwd: wsDir,
		Getenv: func(k string) string {
			env := map[string]string{
				gwclient.EnvOrigin:      h.origin,
				gwclient.EnvServerCert:  h.pinFile,
				gwclient.EnvClientToken: h.token,
			}
			// Name the state directory: bx init otherwise reuses any .bx
			// above the test's directory.
			env[gwclient.EnvDir] = filepath.Join(wsDir, ".bx")
			if h.stateDir != "" {
				env[gwclient.EnvDir] = h.stateDir
			}
			return env[k]
		},
		Now: h.Now,
	})
	if err != nil {
		t.Fatalf("gwclient.Init: %v", err)
	}
	return res
}

func (h *ghGatewayHarness) getenvMap(extra map[string]string) gwclient.GetenvFunc {
	base := map[string]string{
		"PATH":                 "/usr/bin:/bin",
		gwclient.EnvOrigin:     h.origin,
		gwclient.EnvServerCert: h.pinFile,
	}
	if h.stateDir != "" {
		base[gwclient.EnvDir] = h.stateDir
	}
	for k, v := range extra {
		base[k] = v
	}
	return func(k string) string { return base[k] }
}

func (h *ghGatewayHarness) grantPairs(t *testing.T, wsDir string, pairs ...string) {
	t.Helper()
	var out, errOut bytes.Buffer
	argv := append([]string{"add"}, pairs...)
	code := run(t.Context(), argv, wsDir, h.getenvMap(nil), &out, &errOut, h.Now)
	if code == exitOK {
		return
	}
	_, rest, _ := strings.Cut(out.String(), "request_id: ")
	id, _, _ := strings.Cut(rest, "\n")
	if code != exitPending || id == "" {
		t.Fatalf("grant %v failed: code=%d out=%q err=%q", pairs, code, out.String(), errOut.String())
	}
	approvePending(t, h.mgr, id, "admin")
}

// approvePending approves a pending request as an approver would on the
// approval page.
func approvePending(t *testing.T, mgr *credservice.Manager, requestID, approver string) {
	t.Helper()
	view, err := mgr.ApprovePageView(t.Context(), requestID)
	if err != nil {
		t.Fatalf("ApprovePageView(%s): %v", requestID, err)
	}
	ctx := credservice.WithApprovalTerms(credservice.WithRequestNonce(t.Context(), view.RequestNonce), view.Terms)
	if _, err := mgr.ApproveRequest(ctx, requestID, approver, nil); err != nil {
		t.Fatalf("ApproveRequest(%s): %v", requestID, err)
	}
}

func installPoisonGH(t *testing.T, binDir string) string {
	t.Helper()
	marker := filepath.Join(binDir, "real-gh-was-invoked")
	script := fmt.Sprintf("#!/bin/sh\necho invoked > %q\nexit 99\n", marker)
	ghPath := filepath.Join(binDir, "gh")
	if err := os.WriteFile(ghPath, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return marker
}

// TestGHOfflineAndDispatchGroup1 covers §8 Group 1 across all four workspace
// states (no state, stale valid leaf with renewal offline, expired leaf, and
// healthy enrolled workspace), verifying offline nested help, zero Bxtion
// requests on parse/unsupported/validation errors, poison `gh` PATH immunity,
// literal `gw` verb operands, and wrapper-mode warning suppression.
func TestGHOfflineAndDispatchGroup1(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	home := filepath.Join(root, "home")
	if err := os.Mkdir(home, 0o700); err != nil {
		t.Fatal(err)
	}
	poisonBinDir := filepath.Join(root, "poison-bin")
	if err := os.Mkdir(poisonBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	poisonMarker := installPoisonGH(t, poisonBinDir)
	safePATH := poisonBinDir + ":/usr/bin:/bin"

	now := time.Now().UTC().Truncate(time.Second)

	// 1. No .bx state
	noStateDir := filepath.Join(root, "no-state")
	if err := os.Mkdir(noStateDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// 2. Healthy setup
	healthyGW := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	healthyDir := filepath.Join(root, "healthy")
	if err := os.Mkdir(healthyDir, 0o755); err != nil {
		t.Fatal(err)
	}
	healthyGW.enrollWorkspace(t, healthyDir, "agent")

	// 3. Stale valid leaf (36h old) with renewal endpoint unreachable
	staleTime := now.Add(-36 * time.Hour)
	staleGW := startGHGatewayHarness(t, staleTime, 7*24*time.Hour, 30*24*time.Hour)
	staleDir := filepath.Join(root, "stale")
	if err := os.Mkdir(staleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	staleGW.enrollWorkspace(t, staleDir, "agent")
	_ = staleGW.mgr.Close()

	// 4. Expired leaf (enrolled 10d ago with 48h cert lifetime)
	expiredTime := now.Add(-10 * 24 * time.Hour)
	expiredGW := startGHGatewayHarness(t, expiredTime, 48*time.Hour, 30*24*time.Hour)
	expiredDir := filepath.Join(root, "expired")
	if err := os.Mkdir(expiredDir, 0o755); err != nil {
		t.Fatal(err)
	}
	expiredGW.enrollWorkspace(t, expiredDir, "agent")
	expiredGW.SetNow(now)

	type wsCase struct {
		name string
		dir  string
		env  []string
	}
	workspaces := []wsCase{
		{
			name: "no_state",
			dir:  noStateDir,
			env:  []string{"HOME=" + home, "PATH=" + safePATH, "LC_ALL=C"},
		},
		{
			name: "stale_renewal_offline",
			dir:  staleDir,
			env: []string{
				"HOME=" + home, "PATH=" + safePATH, "LC_ALL=C",
				gwclient.EnvOrigin + "=https://127.0.0.1:1",
				gwclient.EnvServerCert + "=" + staleGW.pinFile,
			},
		},
		{
			name: "expired_leaf",
			dir:  expiredDir,
			env: []string{
				"HOME=" + home, "PATH=" + safePATH, "LC_ALL=C",
				gwclient.EnvOrigin + "=" + expiredGW.origin,
				gwclient.EnvServerCert + "=" + expiredGW.pinFile,
			},
		},
		{
			name: "healthy",
			dir:  healthyDir,
			env: []string{
				"HOME=" + home, "PATH=" + safePATH, "LC_ALL=C",
				gwclient.EnvOrigin + "=" + healthyGW.origin,
				gwclient.EnvServerCert + "=" + healthyGW.pinFile,
			},
		},
	}

	helpArgvs := [][]string{
		{"--help"},
		{"help", "gh"},
		{"gh"},
		{"gh", "--help"},
		{"gh", "-h"},
		{"gh", "help"},
		{"gh", "pr"},
		{"gh", "issue"},
		{"gh", "run"},
		{"gh", "repo"},
		{"gh", "pr", "--help"},
		{"gh", "pr", "list", "--help"},
		{"gh", "pr", "ls", "--help"},
		{"gh", "pr", "view", "--help"},
		{"gh", "pr", "checks", "--help"},
		{"gh", "pr", "diff", "--help"},
		{"gh", "pr", "ready", "--help"},
		{"gh", "pr", "new", "--help"},
		{"gh", "-R", "Acme/widgets", "pr", "view", "--help"},
		{"gh", "pr", "--repo", "Acme/widgets", "view", "--help"},
		{"gh", "pr", "view", "-R", "Acme/widgets", "--help"},
		{"gh", "issue", "list", "--help"},
		{"gh", "issue", "ls", "--help"},
		{"gh", "run", "view", "--help"},
		{"gh", "run", "watch", "--help"},
		{"gh", "repo", "view", "--help"},
		{"gh", "help", "pr", "merge"},
		{"gh", "help", "pr", "checks"},
		{"gh", "help", "pr", "diff"},
		{"gh", "help", "pr", "ready"},
		{"gh", "help", "issue", "new"},
		{"gh", "help", "issue", "ls"},
		{"gh", "help", "run", "ls"},
		{"gh", "help", "run", "view"},
		{"gh", "help", "run", "watch"},
		{"gh", "help", "repo", "view"},
	}

	// Bxtion-only local bounds (never touch Bxtion or native PATH gh).
	offlineLocalRejects := [][]string{
		{"gh", "run", "watch", "100", "--interval", "0"},
		{"gh", "run", "watch", "100", "--interval", "-2"},
		{"gh", "pr", "merge", "42", "--squash", "--match-head-commit", "badsha"},
	}

	// CLI syntax, flag, or argument combinations that pflag or gh 2.107.0 rejects
	// before its credential check, or that need GitHub: these delegate unchanged
	// to native gh with zero Bxtion hits across all four workspace states
	// (including unenrolled, offline-renewal, and expired-leaf).
	nativeDelegatedRejects := [][]string{
		{"gh", "pr", "view", "42", "--json"},
		{"gh", "pr", "list", "--json"},
		{"gh", "pr", "list", "--state", "bogus"},
		{"gh", "pr", "list", "--state", "bogus", "--state", "open"},
		{"gh", "pr", "diff", "42", "--color", "bogus"},
		{"gh", "issue", "view", "7", "--json", "stateReason"},
		{"gh", "issue", "list", "--state", "merged"},
		{"gh", "issue", "close", "7", "--reason", "invalid", "--reason", "completed"},
		{"gh", "run", "view", "100", "--attempt", "bogus"},
		{"gh", "run", "watch", "100", "--interval", "bogus"},
		{"gh", "run", "watch", "105", "--interval", "9223372037"},
		{"gh", "repo", "view", "Acme/widgets", "extra"},
		{"gh", "pr", "merge", "42", "--match-head-commit", testGHHeadSHA},
		{"gh", "run", "list", "--status", "bogus"},
		// Literal gw verb names passed after -- as operands to gh issue view fail in native gh (not gw's parser).
		{"gh", "-R", "Acme/widgets", "issue", "view", "--", "doctor"},
		{"gh", "-R", "Acme/widgets", "issue", "view", "--", "--help"},
		{"gh", "pr", "view", "--help", "-R"},
		{"gh", "issue", "create", "-t", "T", "-b", "B", "-l", `a"b`},
	}
	// Flag combinations gh 2.107.0 rejects only after requiring credentials:
	// bx gh refuses them itself (checkGHUsage), without native gh, with
	// zero Bxtion hits across all four workspace states.
	localUsageRejects := [][]string{
		{"gh", "pr", "view", "42", "--json", "bogusField"},
		{"gh", "pr", "list", "--json", "bogusField"},
		{"gh", "pr", "list", "--limit", "0"},
		{"gh", "pr", "list", "--limit", "-1"},
		{"gh", "pr", "checks", "-R", "Acme/widgets"},
		{"gh", "pr", "diff", "-R", "Acme/widgets"},
		{"gh", "pr", "diff", "42", "--color", "always", "--color", "ALWAYS"},
		{"gh", "pr", "ready", "-R", "Acme/widgets"},
		{"gh", "issue", "list", "--json", "bogusField"},
		{"gh", "issue", "list", "--limit", "0"},
		{"gh", "issue", "list", "--limit", "-1"},
		{"gh", "run", "list", "--json", "bogusField"},
		{"gh", "run", "view"},
		{"gh", "run", "view", "100", "--json", "bogusField"},
		{"gh", "run", "view", "100", "--log", "--log-failed"},
		{"gh", "run", "watch"},
		{"gh", "repo", "view", "Acme/widgets", "--json", "bogusField"},
		{"gh", "issue", "create", "--title", "Only title"},
		{"gh", "pr", "create", "--title", "Only title"},
		{"gh", "pr", "edit", "42"},
		{"gh", "pr", "comment", "42"},
		{"gh", "issue", "comment", "7"},
		{"gh", "run", "list", "--limit", "0"},
		{"gh", "run", "list", "--limit", "-1"},
		{"gh", "pr", "view", "42", "--json", "title,"},
		{"gh", "pr", "view", "42", "--json", " title"},
		{"gh", "pr", "view", "42", "--json", "bogus", "--json", "title"},
	}

	fakeRejectBinDir := filepath.Join(root, "fake-reject-bin")
	if err := os.Mkdir(fakeRejectBinDir, 0o700); err != nil {
		t.Fatal(err)
	}
	fakeRejectScript := "#!/bin/sh\nprintf 'native-gh-reject:%s\\n' \"$*\" >&2\nexit 1\n"
	if err := os.WriteFile(filepath.Join(fakeRejectBinDir, "gh"), []byte(fakeRejectScript), 0o755); err != nil {
		t.Fatal(err)
	}
	withFakeRejectGH := func(base []string) []string {
		out := make([]string, 0, len(base))
		for _, kv := range base {
			if strings.HasPrefix(kv, "PATH=") {
				out = append(out, "PATH="+fakeRejectBinDir+":/usr/bin:/bin")
			} else {
				out = append(out, kv)
			}
		}
		return out
	}

	healthyBaseline := healthyGW.gatewayHits.Load()
	expiredBaseline := expiredGW.gatewayHits.Load()

	for _, ws := range workspaces {
		t.Run(ws.name, func(t *testing.T) {
			for _, argv := range helpArgvs {
				code, out, errOut := runSubprocess(t, ws.dir, ws.env, nil, gwBin, argv...)
				if code != 0 || len(out) == 0 || len(errOut) != 0 {
					t.Fatalf("offline help %v in %s: code=%d out=%q err=%q", argv, ws.name, code, out, errOut)
				}
			}
			for _, argv := range offlineLocalRejects {
				code, out, errOut := runSubprocess(t, ws.dir, ws.env, nil, gwBin, argv...)
				if code != 1 || len(out) != 0 || len(errOut) == 0 {
					t.Fatalf("offline local reject %v in %s: code=%d out=%q err=%q", argv, ws.name, code, out, errOut)
				}
			}
			// Removed `gw ci-log` command exits 2 as an unknown command without contacting Bxtion.
			for _, argv := range [][]string{
				{"ci-log"},
				{"ci-log", "--help"},
				{"help", "ci-log"},
				{"ci-log", "--run", "100", "-R", "Acme/widgets"},
			} {
				code, out, errOut := runSubprocess(t, ws.dir, ws.env, nil, gwBin, argv...)
				if code != 2 || len(out) != 0 || len(errOut) == 0 {
					t.Fatalf("removed ci-log reject %v in %s: code=%d out=%q err=%q", argv, ws.name, code, out, errOut)
				}
			}
		})
	}

	if _, err := os.Stat(poisonMarker); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("real/PATH gh binary was executed on offline help/local-bound path")
	}

	for _, ws := range workspaces {
		t.Run(ws.name+"_local_usage_rejects", func(t *testing.T) {
			delegatedEnv := withFakeRejectGH(ws.env)
			for _, argv := range localUsageRejects {
				code, out, errOut := runSubprocess(t, ws.dir, delegatedEnv, nil, gwBin, argv...)
				if code != 1 || len(out) != 0 || len(errOut) == 0 || bytes.HasPrefix(errOut, []byte("native-gh-reject:")) {
					t.Fatalf("local usage reject %v in %s: code=%d out=%q err=%q", argv, ws.name, code, out, errOut)
				}
			}
		})
		t.Run(ws.name+"_native_delegated_rejects", func(t *testing.T) {
			delegatedEnv := withFakeRejectGH(ws.env)
			for _, argv := range nativeDelegatedRejects {
				code, out, errOut := runSubprocess(t, ws.dir, delegatedEnv, nil, gwBin, argv...)
				wantPrefix := "native-gh-reject:" + strings.Join(argv[1:], " ") + "\n"
				if code != 1 || len(out) != 0 || string(errOut) != wantPrefix {
					t.Fatalf("native delegated reject %v in %s: code=%d out=%q err=%q (want err=%q)",
						argv, ws.name, code, out, errOut, wantPrefix)
				}
			}
		})
	}

	if healthyGW.gatewayHits.Load() != healthyBaseline || expiredGW.gatewayHits.Load() != expiredBaseline {
		t.Fatalf("offline/rejected paths contacted Bxtion: healthy=%d->%d expired=%d->%d",
			healthyBaseline, healthyGW.gatewayHits.Load(), expiredBaseline, expiredGW.gatewayHits.Load())
	}

	// Wrapper mode suppresses <=3d enrollment-expiry and advisory 503 renewal warnings on `bx gh`.
	t.Run("wrapper_suppresses_renewal_and_expiry_warnings", func(t *testing.T) {
		enrolledAt := now.Add(-36 * time.Hour)
		// CertLifetime = 48h (12h left at `now`), MaxIdentityAge = 96h (60h <= 3d left at `now`):
		// NeedsRenewal is true (leaf is 36h old and ceiling > NotAfter) AND <=3d enrollment warning is active.
		warnGW := startGHGatewayHarness(t, enrolledAt, 48*time.Hour, 96*time.Hour)
		warnDir := filepath.Join(root, "warn-ws")
		if err := os.Mkdir(warnDir, 0o755); err != nil {
			t.Fatal(err)
		}
		warnGW.enrollWorkspace(t, warnDir, "agent")
		warnGW.failRenew503.Store(true)
		warnGW.SetNow(now)
		warnGW.grantPairs(t, warnDir,
			"github:contents:read=Acme/widgets",
			"github:pull-requests:read=Acme/widgets",
			"github:issues:read=Acme/widgets",
			"github:actions:read=Acme/widgets",
		)
		warnGW.renewHits.Store(0)

		env := []string{
			"HOME=" + home, "PATH=" + safePATH, "LC_ALL=C",
			gwclient.EnvOrigin + "=" + warnGW.origin,
			gwclient.EnvServerCert + "=" + warnGW.pinFile,
		}
		code, out, errOut := runSubprocess(t, warnDir, env, nil, gwBin, "gh", "-R", "Acme/widgets", "issue", "view", "7", "--json", "number")
		if code != 0 || string(out) != "{\"number\":7}\n" || len(errOut) != 0 {
			t.Fatalf("wrapper emitted warnings or wrong output: code=%d out=%q err=%q", code, out, errOut)
		}
		if warnGW.renewHits.Load() == 0 {
			t.Fatal("expected advisory renewal attempt on 36h-old leaf")
		}
	})
}

// TestGHNativePassthrough verifies that any `bx gh` command, subcommand,
// selector, or flag combination not implemented by `gw` execs native `gh`
// unchanged with bootstrap credentials stripped, skipping any `gh -> gw`
// symlink earlier in `PATH` via `os.SameFile`, while non-github.com hosts fail
// with exitGHUnsupportedHost and local gh config files never alter routing.
func TestGHNativePassthrough(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	wsDir := filepath.Join(root, "ws")
	if err := os.Mkdir(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	h.enrollWorkspace(t, wsDir, "agent")

	// Directory 1 in PATH: `gh` symlink pointing to `gwBin` itself (must be skipped!).
	selfLinkDir := filepath.Join(root, "self-bin")
	if err := os.Mkdir(selfLinkDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(gwBin, filepath.Join(selfLinkDir, "gh")); err != nil {
		t.Fatal(err)
	}

	// Directory 2 in PATH: fake native `gh` binary that dumps argv0, args, stdin, and env.
	nativeDir := filepath.Join(root, "native-bin")
	if err := os.Mkdir(nativeDir, 0o755); err != nil {
		t.Fatal(err)
	}
	captureDir := filepath.Join(root, "cap")
	if err := os.Mkdir(captureDir, 0o755); err != nil {
		t.Fatal(err)
	}
	fakeGH := filepath.Join(nativeDir, "gh")
	fakeScript := fmt.Sprintf(`#!/bin/sh
CAP=%q
printf '%%s' "$0" > "$CAP/argv0"
: > "$CAP/args"
for a in "$@"; do
  printf '%%s\n' "$a" >> "$CAP/args"
done
if [ ! -t 0 ]; then
  cat > "$CAP/stdin"
else
  : > "$CAP/stdin"
fi
printf '%%s' "${GH_TOKEN-}" > "$CAP/gh_token"
printf '%%s' "${BX_CLIENT_TOKEN-}" > "$CAP/gw_token"
printf '%%s' "${BX_CLIENT_TOKEN_FILE-}" > "$CAP/gw_token_file"
printf 'native-gh-stdout\n'
printf 'native-gh-stderr\n' >&2
exit 23
`, captureDir)
	if err := os.WriteFile(fakeGH, []byte(fakeScript), 0o755); err != nil {
		t.Fatal(err)
	}

	env := []string{
		"PATH=" + selfLinkDir + ":" + nativeDir + ":/usr/bin:/bin",
		"HOME=" + root,
		"GH_TOKEN=ghp_caller_own_token_preserved",
		gwclient.EnvOrigin + "=" + h.origin,
		gwclient.EnvServerCert + "=" + h.pinFile,
		gwclient.EnvClientToken + "=gwc_bootstrap_secret_must_be_stripped_______A",
		gwclient.EnvClientTokenFile + "=/tmp/secret-token-file",
	}

	// Set up a github.com git workspace (`wsDir`) and a non-github.com git workspace (`gheRepoDir`).
	if out, err := exec.Command("git", "-C", wsDir, "init", "-b", "agent/agent/fix").CombinedOutput(); err != nil {
		t.Fatalf("git init wsDir: %v (%s)", err, out)
	}
	if out, err := exec.Command("git", "-C", wsDir, "remote", "add", "origin", "https://github.com/Acme/widgets.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add wsDir: %v (%s)", err, out)
	}

	gheRepoDir := filepath.Join(root, "ghe-ws")
	if err := os.Mkdir(gheRepoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", gheRepoDir, "init", "-b", "main").CombinedOutput(); err != nil {
		t.Fatalf("git init gheRepoDir: %v (%s)", err, out)
	}
	if out, err := exec.Command("git", "-C", gheRepoDir, "remote", "add", "origin", "https://ghe.example.com/Acme/widgets.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add gheRepoDir: %v (%s)", err, out)
	}
	// Anti-steering: adding a github.com pushurl or gh-resolved marker onto a
	// non-github.com fetch remote must still delegate to native `gh` rather than
	// steering Bxtion calls to github.com/Acme/widgets.
	if out, err := exec.Command("git", "-C", gheRepoDir, "config", "--add", "remote.origin.pushurl", "https://github.com/Acme/widgets.git").CombinedOutput(); err != nil {
		t.Fatalf("git config pushurl gheRepoDir: %v (%s)", err, out)
	}
	if out, err := exec.Command("git", "-C", gheRepoDir, "config", "remote.origin.gh-resolved", "Acme/widgets").CombinedOutput(); err != nil {
		t.Fatalf("git config gh-resolved gheRepoDir: %v (%s)", err, out)
	}

	pipedBody := []byte("piped-body-18bytes")

	passthroughCases := []struct {
		name     string
		dir      string
		extraEnv []string
		args     []string
		stdin    []byte
	}{
		{
			name: "release_download",
			args: []string{"release", "download", "v1.2.3", "-p", "*.tar.gz", "-D", "/tmp/out"},
		},
		{
			name:  "release_create_with_stdin",
			args:  []string{"release", "create", "v1.2.3", "--notes-file", "-"},
			stdin: []byte("{\"event_type\":\"build\"}\nsecond line\x00binary"),
		},
		{
			name: "pr_view_web_flag",
			args: []string{"pr", "view", "42", "--web"},
		},
		{
			name: "pr_view_jq_flag",
			args: []string{"pr", "view", "42", "--json", "title", "--jq", ".title"},
		},
		{
			name: "pr_view_url_selector",
			args: []string{"-R", "Acme/widgets", "pr", "view", "https://github.com/Acme/widgets/pull/42"},
		},
		{
			name:     "pr_view_github_item_url_overrides_foreign_gh_host",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"pr", "view", "https://github.com/Acme/widgets/pull/42"},
		},
		{
			name: "pr_view_github_item_url_in_foreign_remote_repo",
			dir:  gheRepoDir,
			args: []string{"pr", "view", "https://github.com/Acme/widgets/pull/42"},
		},
		{
			name:     "pr_view_www_github_item_url_overrides_foreign_gh_host",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"pr", "view", "https://www.github.com/Acme/widgets/pull/42"},
		},
		{
			name:     "issue_view_upper_https_github_item_url_overrides_foreign_gh_host",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"issue", "view", "HTTPS://github.com/Acme/widgets/issues/7"},
		},
		{
			name: "pr_view_branch_selector",
			args: []string{"-R", "Acme/widgets", "pr", "view", "feat/widget"},
		},
		{
			name: "pr_checks_watch_flag",
			args: []string{"pr", "checks", "42", "--watch"},
		},
		{
			name: "pr_diff_patch_flag",
			args: []string{"pr", "diff", "42", "--patch"},
		},
		{
			name: "run_rerun_job_flag",
			args: []string{"run", "rerun", "100", "--job", "202"},
		},
		{
			name: "repo_view_bare_name",
			args: []string{"repo", "view", "widgets"},
		},
		// Stdin preservation before fallback for cross-owner head.
		{
			name:  "pr_create_cross_owner_head_preserves_stdin",
			args:  []string{"pr", "create", "--head", "forkowner:feat", "-t", "Fork PR", "-F", "-"},
			stdin: pipedBody,
		},
		// Non-exact or gh-rejected explicit selectors delegate before mutating or reading stdin.
		{
			name: "upper_https_repo_flag_mutation_delegates_zero_hits",
			args: []string{"issue", "close", "7", "-R", "HTTPS://github.com/Acme/widgets"},
		},
		{
			name:  "upper_https_repo_flag_pr_create_preserves_stdin",
			stdin: []byte("stdin preserved on rejected -R"),
			args:  []string{"pr", "create", "-R", "HTTPS://github.com/Acme/widgets", "-t", "T", "-F", "-"},
		},
		{
			name: "trailing_slash_nwo_repo_flag_mutation_delegates",
			args: []string{"issue", "close", "7", "-R", "Acme/widgets/"},
		},
		{
			name: "dot_git_nwo_repo_flag_mutation_delegates",
			args: []string{"issue", "close", "7", "-R", "Acme/widgets.git"},
		},
		{
			name: "extra_segment_https_repo_flag_mutation_delegates",
			args: []string{"issue", "close", "7", "-R", "https://github.com/Acme/widgets/extra"},
		},
		{
			name: "extra_segment_positional_repo_view_delegates",
			args: []string{"repo", "view", "https://github.com/Acme/widgets/extra"},
		},
		// Limits > 100, search qualifiers/operators, @me, and native-only JSON fields.
		{
			name: "pr_list_limit_over_100",
			args: []string{"pr", "list", "-L", "101"},
		},
		{
			name: "issue_list_limit_over_100",
			args: []string{"issue", "list", "--limit", "150"},
		},
		{
			name: "run_list_limit_over_100",
			args: []string{"run", "list", "-L", "200"},
		},
		{
			name: "pr_list_search_qualifier",
			args: []string{"pr", "list", "--search", "is:open"},
		},
		{
			name: "pr_list_search_boolean_operator",
			args: []string{"pr", "list", "--search", "foo OR bar"},
		},
		{
			name: "issue_list_search_qualifier",
			args: []string{"issue", "list", "-S", "label:bug"},
		},
		{
			name: "pr_list_assignee_at_me",
			args: []string{"pr", "list", "--assignee", "@me"},
		},
		{
			name: "issue_list_author_at_me",
			args: []string{"issue", "list", "--author", "@ME"},
		},
		{
			name: "issue_list_mention_at_me",
			args: []string{"issue", "list", "--mention", "@me"},
		},
		{
			name: "run_list_user_at_me",
			args: []string{"run", "list", "--user", "@me"},
		},
		{
			name: "repo_view_json_uses_custom_opengraph_image",
			args: []string{"repo", "view", "Acme/widgets", "--json", "usesCustomOpenGraphImage"},
		},
		{
			name: "pr_list_head_branch_invalid_ref",
			args: []string{"pr", "list", "--head", "foo..bar"},
		},
		{
			name: "pr_list_base_branch_invalid_ref",
			args: []string{"pr", "list", "--base", "foo..bar"},
		},
		{
			name: "run_list_branch_invalid_ref",
			args: []string{"run", "list", "--branch", "foo..bar"},
		},
		{
			name: "run_list_workflow_257_bytes",
			args: []string{"run", "list", "--workflow", strings.Repeat("w", 257)},
		},
		{
			name: "pr_list_head_invalid_utf8",
			args: []string{"pr", "list", "--head", "work-\xff"},
		},
		{
			name: "run_list_branch_invalid_utf8",
			args: []string{"run", "list", "--branch", "work-\xff"},
		},
		{
			name: "issue_list_milestone_zero",
			args: []string{"issue", "list", "-m", "0"},
		},
		{
			name:     "gh_force_tty_zero_passthrough",
			extraEnv: []string{"GH_FORCE_TTY=0"},
			args:     []string{"pr", "list"},
		},
		{
			name:     "clicolor_force_passthrough",
			extraEnv: []string{"NO_COLOR=1", "CLICOLOR_FORCE=1"},
			args:     []string{"pr", "list", "--json", "title"},
		},
	}

	gwHitsBefore := h.gatewayHits.Load()
	for _, tc := range passthroughCases {
		t.Run(tc.name, func(t *testing.T) {
			_ = os.Remove(filepath.Join(captureDir, "args"))
			_ = os.Remove(filepath.Join(captureDir, "stdin"))

			runDir := wsDir
			if tc.dir != "" {
				runDir = tc.dir
			}
			caseEnv := slices.Concat(env, tc.extraEnv)
			cap := runCapturedSubprocess(t, runDir, caseEnv, tc.stdin, gwBin, append([]string{"gh"}, tc.args...)...)
			code, out, errOut := cap.code, cap.stdout, cap.stderr
			if code != 23 {
				t.Fatalf("code = %d, want 23 (out=%q err=%q)", code, out, errOut)
			}
			if string(out) != "native-gh-stdout\n" || string(errOut) != "native-gh-stderr\n" {
				t.Fatalf("unexpected stdio: out=%q err=%q", out, errOut)
			}
			gotArgv0, err := os.ReadFile(filepath.Join(captureDir, "argv0"))
			if err != nil {
				t.Fatal(err)
			}
			if filepath.Base(string(gotArgv0)) != "gh" {
				t.Fatalf("argv0 = %q, want base 'gh'", gotArgv0)
			}
			rawArgs, err := os.ReadFile(filepath.Join(captureDir, "args"))
			if err != nil {
				t.Fatal(err)
			}
			gotArgs := strings.Split(strings.TrimSuffix(string(rawArgs), "\n"), "\n")
			if !slices.Equal(gotArgs, tc.args) {
				t.Fatalf("args = %q, want %q", gotArgs, tc.args)
			}
			gotStdin, err := os.ReadFile(filepath.Join(captureDir, "stdin"))
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotStdin, tc.stdin) {
				t.Fatalf("stdin = %q, want %q", gotStdin, tc.stdin)
			}
			gotGHToken, _ := os.ReadFile(filepath.Join(captureDir, "gh_token"))
			if string(gotGHToken) != "ghp_caller_own_token_preserved" {
				t.Fatalf("GH_TOKEN = %q, want caller token preserved", gotGHToken)
			}
			gotGWToken, _ := os.ReadFile(filepath.Join(captureDir, "gw_token"))
			gotGWTokenFile, _ := os.ReadFile(filepath.Join(captureDir, "gw_token_file"))
			if len(gotGWToken) != 0 || len(gotGWTokenFile) != 0 {
				t.Fatalf("bootstrap env leaked to native gh: token=%q file=%q", gotGWToken, gotGWTokenFile)
			}
		})
	}
	if h.gatewayHits.Load() != gwHitsBefore {
		t.Fatalf("native passthrough contacted Bxtion: %d -> %d", gwHitsBefore, h.gatewayHits.Load())
	}

	// Interactive PTY omitted-ID/flag passthrough and TTY rendering passthrough
	// (TTY pr/issue/repo view and color-TTY --json) must also delegate to native
	// `gh` without contacting Bxtion.
	ptyPassthroughArgs := [][]string{
		{"run", "view"},
		{"run", "rerun"},
		{"run", "watch"},
		{"issue", "create", "--title", "Only"},
		{"pr", "create", "--title", "Only"},
		{"pr", "edit", "42"},
		{"pr", "comment", "42"},
		{"pr", "merge", "42"},
		{"pr", "view", "42"},
		{"issue", "view", "7"},
		{"repo", "view", "Acme/widgets"},
		{"pr", "list", "--json", "title,number"},
	}
	for _, pArgs := range ptyPassthroughArgs {
		t.Run("pty_"+strings.Join(pArgs, "_"), func(t *testing.T) {
			_ = os.Remove(filepath.Join(captureDir, "args"))
			ptm, pts, err := openTestPTY()
			if err != nil {
				t.Fatalf("openTestPTY: %v", err)
			}
			defer ptm.Close()

			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, gwBin, append([]string{"gh"}, pArgs...)...)
			cmd.Dir = wsDir
			cmd.Env = slices.Concat(env, []string{"TERM=xterm-256color"})
			cmd.Stdin = pts
			cmd.Stdout = pts
			cmd.Stderr = pts
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			if err := cmd.Start(); err != nil {
				_ = pts.Close()
				t.Fatalf("start PTY passthrough %v: %v", pArgs, err)
			}
			_ = pts.Close()
			_, _ = io.ReadAll(ptm)
			wErr := cmd.Wait()
			var ee *exec.ExitError
			if !errors.As(wErr, &ee) || ee.ExitCode() != 23 {
				t.Fatalf("PTY passthrough %v: err=%v (want exit 23)", pArgs, wErr)
			}
			rawArgs, err := os.ReadFile(filepath.Join(captureDir, "args"))
			if err != nil {
				t.Fatal(err)
			}
			gotArgs := strings.Split(strings.TrimSuffix(string(rawArgs), "\n"), "\n")
			if !slices.Equal(gotArgs, pArgs) {
				t.Fatalf("PTY passthrough args = %q, want %q", gotArgs, pArgs)
			}
		})
	}
	if h.gatewayHits.Load() != gwHitsBefore {
		t.Fatalf("PTY native passthrough contacted Bxtion: %d -> %d", gwHitsBefore, h.gatewayHits.Load())
	}

	// Any Bxtion-routed command targeting a host other than github.com (via
	// GH_HOST, -R host/owner/repo, URLs, or non-github.com-only git remotes)
	// fails with exitGHUnsupportedHost without executing native gh or contacting
	// Bxtion.
	nonGitHubHostCases := []struct {
		name     string
		dir      string
		extraEnv []string
		stdin    []byte
		args     []string
		wantHost string
	}{
		{
			name:     "explicit_repo_flag_ghe",
			args:     []string{"-R", "ghe.example.com/Acme/widgets", "pr", "view", "42"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "explicit_https_url_repo_flag",
			args:     []string{"-R", "https://ghe.example.com/Acme/widgets", "pr", "view", "42"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "explicit_scp_url_repo_flag",
			args:     []string{"-R", "git@ghe.example.com:Acme/widgets.git", "pr", "view", "42"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "pr_view_ghe_item_url",
			args:     []string{"pr", "view", "https://ghe.example.com/Acme/widgets/pull/42"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "pr_view_upper_https_ghe_item_url",
			args:     []string{"pr", "view", "HTTPS://ghe.example.com/Acme/widgets/pull/42"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "issue_view_mixed_http_ghe_item_url",
			args:     []string{"issue", "view", "Http://ghe.example.com/Acme/widgets/issues/7"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "repo_view_ghe_https_url",
			args:     []string{"repo", "view", "https://ghe.example.com/Acme/widgets"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "pr_create_ghe_repo",
			args:     []string{"pr", "create", "-R", "ghe.example.com/Acme/widgets", "-t", "GHE PR", "-F", "-"},
			stdin:    pipedBody,
			wantHost: "ghe.example.com",
		},
		{
			name:     "pr_create_gh_host_env",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"pr", "create", "-R", "Acme/widgets", "-t", "GHE Host PR", "-F", "-"},
			stdin:    pipedBody,
			wantHost: "ghe.example.com",
		},
		{
			name:     "pr_edit_ghe_repo",
			args:     []string{"pr", "edit", "42", "-R", "ghe.example.com/Acme/widgets", "-F", "-"},
			stdin:    pipedBody,
			wantHost: "ghe.example.com",
		},
		{
			name:     "pr_comment_ghe_repo",
			args:     []string{"pr", "comment", "42", "-R", "ghe.example.com/Acme/widgets", "-F", "-"},
			stdin:    pipedBody,
			wantHost: "ghe.example.com",
		},
		{
			name:     "issue_create_ghe_repo",
			args:     []string{"issue", "create", "-R", "ghe.example.com/Acme/widgets", "-t", "GHE Issue", "-F", "-"},
			stdin:    pipedBody,
			wantHost: "ghe.example.com",
		},
		{
			name:     "issue_comment_ghe_repo",
			args:     []string{"issue", "comment", "7", "-R", "ghe.example.com/Acme/widgets", "-F", "-"},
			stdin:    pipedBody,
			wantHost: "ghe.example.com",
		},
		{
			name:     "ghe_only_git_remote_mutation",
			dir:      gheRepoDir,
			args:     []string{"pr", "create", "-t", "GHE Remote PR", "-F", "-"},
			stdin:    pipedBody,
			wantHost: "ghe.example.com",
		},
		{
			name:     "pr_merge_ghe_without_match_head_commit",
			args:     []string{"pr", "merge", "42", "--squash", "-R", "ghe.example.com/Acme/widgets"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_unqualified_repo_flag",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"pr", "list", "-R", "Acme/widgets"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_unqualified_gh_repo_env",
			extraEnv: []string{"GH_HOST=ghe.example.com", "GH_REPO=Acme/widgets"},
			args:     []string{"issue", "list"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_positional_repo_view",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"repo", "view", "Acme/widgets"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_bare_repo_view",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"repo", "view", "widgets"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_local_remote",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"pr", "list"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "non_github_only_git_remote_issue_view",
			dir:      gheRepoDir,
			args:     []string{"issue", "view", "7"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_api_subcommand",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"api", "/user"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_pr_checkout_subcommand",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"pr", "checkout", "1"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_unknown_flag",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"pr", "view", "42", "--unknown-flag"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_web_flag",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"pr", "view", "42", "--web"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_unknown_root_flag",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"--unknown-flag"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_repo_view_extra_args",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"repo", "view", "foo", "bar"},
			wantHost: "ghe.example.com",
		},
		{
			// gh treats a github.com URL that is not a pull request URL as a
			// branch name, so GH_HOST still selects the host.
			name:     "gh_host_pr_view_github_issue_url",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"pr", "view", "https://github.com/Acme/widgets/issues/5"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_pr_diff_github_root_url",
			extraEnv: []string{"GH_HOST=ghe.example.com"},
			args:     []string{"pr", "diff", "https://github.com/x"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "non_github_only_git_remote_pr_view_github_issue_url",
			dir:      gheRepoDir,
			args:     []string{"pr", "view", "https://github.com/Acme/widgets/issues/5"},
			wantHost: "ghe.example.com",
		},
		{
			name:     "gh_host_trailing_dot_github_com",
			extraEnv: []string{"GH_HOST=github.com."},
			args:     []string{"pr", "list"},
			wantHost: "github.com.",
		},
	}
	for _, tc := range nonGitHubHostCases {
		t.Run("non_github_"+tc.name, func(t *testing.T) {
			_ = os.Remove(filepath.Join(captureDir, "args"))
			runDir := wsDir
			if tc.dir != "" {
				runDir = tc.dir
			}
			caseEnv := slices.Concat(env, tc.extraEnv)
			cap := runCapturedSubprocess(t, runDir, caseEnv, tc.stdin, gwBin, append([]string{"gh"}, tc.args...)...)
			wantErr := fmt.Sprintf("bx gh: Bxtion supports github.com only; run gh directly for %s\n", tc.wantHost)
			if exitCode(cap.code) != exitGHUnsupportedHost || len(cap.stdout) != 0 || string(cap.stderr) != wantErr {
				t.Fatalf("code=%d out=%q err=%q, want code=%d out=\"\" err=%q",
					cap.code, cap.stdout, cap.stderr, exitGHUnsupportedHost, wantErr)
			}
			if _, statErr := os.Stat(filepath.Join(captureDir, "args")); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("non-github.com command unexpectedly executed native gh")
			}
		})
	}
	if h.gatewayHits.Load() != gwHitsBefore {
		t.Fatalf("non-github.com host rejection contacted Bxtion: %d -> %d", gwHitsBefore, h.gatewayHits.Load())
	}

	// Existing ~/.config/gh/hosts.yml and config.yml never change routing:
	// unqualified github.com targets still go through Bxtion.
	h.grantPairs(t, wsDir,
		"github:contents:read=Acme/widgets",
		"github:pull-requests:read=Acme/widgets",
		"github:issues:read=Acme/widgets",
		"github:actions:read=Acme/widgets",
	)
	homeWithGHConfig := filepath.Join(root, "home-with-gh-config")
	if err := os.MkdirAll(filepath.Join(homeWithGHConfig, ".config", "gh"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeWithGHConfig, ".config", "gh", "hosts.yml"), []byte("ghe.example.com:\n    user: octocat\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(homeWithGHConfig, ".config", "gh", "config.yml"), []byte("version: \"1\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	envWithHomeGHConfig := make([]string, 0, len(env))
	for _, kv := range env {
		if strings.HasPrefix(kv, "HOME=") {
			envWithHomeGHConfig = append(envWithHomeGHConfig, "HOME="+homeWithGHConfig)
			continue
		}
		envWithHomeGHConfig = append(envWithHomeGHConfig, kv)
	}
	for _, gwArgv := range [][]string{
		{"gh", "pr", "view", "42"},
		{"gh", "-R", "Acme/widgets", "pr", "view", "42"},
		{"gh", "repo", "view", "Acme/widgets"},
	} {
		_ = os.Remove(filepath.Join(captureDir, "args"))
		hitsBefore := h.gatewayHits.Load()
		code, out, errOut := runSubprocess(t, wsDir, envWithHomeGHConfig, nil, gwBin, gwArgv...)
		if code != 0 || len(out) == 0 || len(errOut) != 0 || h.gatewayHits.Load() <= hitsBefore {
			t.Fatalf("existing ~/.config/gh/hosts.yml altered routing for %v: code=%d out=%q err=%q hitsDelta=%d",
				gwArgv, code, out, errOut, h.gatewayHits.Load()-hitsBefore)
		}
		if _, statErr := os.Stat(filepath.Join(captureDir, "args")); !errors.Is(statErr, os.ErrNotExist) {
			t.Fatalf("existing ~/.config/gh/hosts.yml fell back to native gh for %v", gwArgv)
		}
	}

	// Explicit `github.com/OWNER/REPO` (and normalized `www.github.com`) overrides
	// `GH_HOST=ghe.example.com` and routes through Bxtion (never executing native `gh`).
	ghHostOverrideEnv := slices.Concat(env, []string{"GH_HOST=ghe.example.com"})
	for _, gwArgv := range [][]string{
		{"gh", "-R", "github.com/Acme/widgets", "pr", "view", "42"},
		{"gh", "-R", "www.github.com/Acme/widgets", "pr", "view", "42"},
		{"gh", "-R", "https://www.github.com/Acme/widgets", "pr", "view", "42"},
		{"gh", "repo", "view", "github.com/Acme/widgets"},
		{"gh", "repo", "view", "www.github.com/Acme/widgets"},
	} {
		code, out, errOut := runSubprocess(t, wsDir, ghHostOverrideEnv, nil, gwBin, gwArgv...)
		if code != 0 || len(out) == 0 || len(errOut) != 0 {
			t.Fatalf("explicit github.com override %v with GH_HOST: code=%d out=%q err=%q", gwArgv, code, out, errOut)
		}
	}
	// Normalized GH_HOST=www.github.com routes through Bxtion as github.com.
	wwwGHHostEnv := slices.Concat(env, []string{"GH_HOST=www.github.com"})
	if code, out, errOut := runSubprocess(t, wsDir, wwwGHHostEnv, nil, gwBin, "gh", "pr", "view", "42", "-R", "Acme/widgets"); code != 0 || len(out) == 0 || len(errOut) != 0 {
		t.Fatalf("GH_HOST=www.github.com: code=%d out=%q err=%q", code, out, errOut)
	}
	// Help invocations do not contact any host and still succeed when GH_HOST is non-github.com.
	if code, out, errOut := runSubprocess(t, wsDir, ghHostOverrideEnv, nil, gwBin, "gh", "--help"); code != 0 || len(out) == 0 || len(errOut) != 0 {
		t.Fatalf("bx gh --help with GH_HOST: code=%d out=%q err=%q", code, out, errOut)
	}

	// Only `gh -> gwBin` symlink in PATH (no real native `gh`) exits 127 without infinite recursion.
	onlySelfEnv := []string{"PATH=" + selfLinkDir, "HOME=" + root}
	code, out, errOut := runSubprocess(t, wsDir, onlySelfEnv, nil, gwBin, "gh", "release", "list")
	if code != 127 || len(out) != 0 || !strings.Contains(string(errOut), "gh not found in PATH") {
		t.Fatalf("self-only PATH: code=%d out=%q err=%q (want 127)", code, out, errOut)
	}

	// Non-executable `gh` in PATH exits 126.
	nonExecDir := filepath.Join(root, "nonexec-bin")
	if err := os.Mkdir(nonExecDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nonExecDir, "gh"), []byte("#!/bin/sh\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runSubprocess(t, wsDir, []string{"PATH=" + nonExecDir, "HOME=" + root}, nil, gwBin, "gh", "release", "list")
	if code != 126 || len(out) != 0 || len(errOut) == 0 {
		t.Fatalf("non-executable gh PATH: code=%d out=%q err=%q (want 126)", code, out, errOut)
	}
}

// TestGHInputMutationsStatusesAndSanitizationGroup5 exercises every §5.1 matrix
// row in-process end-to-end through `/gw/v1/github/*`, covering statuses 0/1/2/4,
// exact 256 KiB JSON-escaped cap, stale head, merge queue, unowned/fork PR
// denials, grant hints, literal gw-verb payloads, #94 sanitization/scrubbing,
// and checked output writes.
func TestGHInputMutationsStatusesAndSanitizationGroup5(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	st := h.upstream.state

	root := t.TempDir()
	wsDir := filepath.Join(root, "repo")
	if err := os.Mkdir(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Set up a local git repo on branch `agent/agent/fix` with a wired `insteadOf` rule.
	if out, err := exec.Command("git", "-C", wsDir, "init", "-b", "agent/agent/fix").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, out)
	}
	if out, err := exec.Command("git", "-C", wsDir, "remote", "add", "origin", "https://github.com/Acme/widgets.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, out)
	}
	if out, err := exec.Command("git", "-C", wsDir, "config", "url.ssh://git@bx.invalid/.insteadOf", "https://github.com/").CombinedOutput(); err != nil {
		t.Fatalf("git config insteadOf: %v (%s)", err, out)
	}
	// Keep gw state outside the repository, as recommended, so the
	// repository stays clean for pr create.
	h.stateDir = filepath.Join(root, "gw-state")

	runCLI := func(ctx context.Context, stdin string, extraEnv map[string]string, args ...string) (exitCode, string, string) {
		var out, errOut bytes.Buffer
		var in io.Reader = strings.NewReader(stdin)
		code := runWithOptions(ctx, args, cliOptions{
			cwd:    wsDir,
			getenv: h.getenvMap(extraEnv),
			stdin:  in,
			stdout: &out,
			stderr: &errOut,
			nowFn:  h.Now,
		})
		return code, out.String(), errOut.String()
	}

	// 1. Before enrollment: authentication required -> exit 4!
	code, out, errOut := runCLI(t.Context(), "", nil, "gh", "pr", "view", "42")
	if code != 4 || out != "" || errOut == "" {
		t.Fatalf("unenrolled bx gh: code=%d out=%q err=%q (want 4)", code, out, errOut)
	}

	// Enroll workspace (`agent`).
	h.enrollWorkspace(t, wsDir, "agent")

	// 2. Enrolled with zero grants: policy/grant refusal -> exit 1 with shell-quoted `bx add` hint (NOT exit 4!).
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "view", "42")
	if code != 1 || out != "" || !strings.Contains(errOut, `run: bx add 'github:pull-requests:read=Acme/widgets'`) {
		t.Fatalf("missing grant bx gh: code=%d out=%q err=%q (want exit 1 with shell-quoted hint)", code, out, errOut)
	}
	// Run list requests repo-wide actions:read even when filtered by branch.
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "run", "list", "-b", "agent/agent/fix$(id);it's")
	if code != 1 || out != "" || !strings.Contains(errOut, `run: bx add 'github:actions:read=Acme/widgets'`) {
		t.Fatalf("run list grant hint unexpected: code=%d out=%q err=%q", code, out, errOut)
	}

	// 3. Cancellation -> exit 2 (including during local git discovery and blocked FIFO --body-file open)!
	canceledCtx, cancelNow := context.WithCancel(t.Context())
	cancelNow()
	code, out, _ = runCLI(canceledCtx, "stdin body", nil, "gh", "issue", "create", "-t", "T", "-F", "-")
	if code != 2 || out != "" {
		t.Fatalf("canceled bx gh stdin: code=%d out=%q (want 2)", code, out)
	}
	code, out, _ = runCLI(canceledCtx, "", nil, "gh", "pr", "view", "42")
	if code != 2 || out != "" {
		t.Fatalf("canceled bx gh repo discovery: code=%d out=%q (want 2)", code, out)
	}
	fifoPath := filepath.Join(root, "body.fifo")
	if err := syscall.Mkfifo(fifoPath, 0o600); err != nil {
		t.Fatalf("mkfifo: %v", err)
	}
	fifoCtx, fifoCancel := context.WithTimeout(t.Context(), 40*time.Millisecond)
	defer fifoCancel()
	t.Cleanup(func() {
		// Unblock the background os.Open goroutine cleanly on test exit.
		if wf, err := os.OpenFile(fifoPath, os.O_RDWR|syscall.O_NONBLOCK, 0); err == nil {
			_ = wf.Close()
		}
	})
	// Convert deadline/cancel: cancel explicitly after 30ms so errors.Is(err, context.Canceled) holds.
	fifoCancelCtx, cancelFifo := context.WithCancel(fifoCtx)
	time.AfterFunc(25*time.Millisecond, cancelFifo)
	code, out, _ = runCLI(fifoCancelCtx, "", nil, "gh", "-R", "Acme/widgets", "issue", "create", "-t", "T", "-F", fifoPath)
	if code != 2 || out != "" {
		t.Fatalf("canceled FIFO --body-file open: code=%d out=%q (want 2)", code, out)
	}

	// Grant all GitHub permissions on Acme/widgets.
	h.grantPairs(t, wsDir,
		"github:contents:read=Acme/widgets",
		"github:contents:write=Acme/widgets@main",
		"github:pull-requests:write=Acme/widgets",
		"github:issues:write=Acme/widgets",
		"github:actions:write=Acme/widgets",
	)

	// 4. Exact 256 KiB JSON-escaped request cap on `issue create`.
	st.resetCounters()
	gwBefore := h.gatewayHits.Load()
	const jsonPrefix = `{"repo":"Acme/widgets","title":"CapTest","body":"`
	const jsonSuffix = `"}`
	budget := githubapi.MaxRequestBytes - len(jsonPrefix) - len(jsonSuffix)
	exactEscapedBody := strings.Repeat("\x01", budget/6) + strings.Repeat("z", budget%6)

	code, out, _ = runCLI(t.Context(), exactEscapedBody+"x", nil, "gh", "issue", "create", "-t", "CapTest", "-F", "-")
	if code != 1 || out != "" || h.gatewayHits.Load() != gwBefore || st.writes.Load() != 0 {
		t.Fatalf("oversized escaped JSON was not rejected before Bxtion call: code=%d gwHits=%d->%d writes=%d",
			code, gwBefore, h.gatewayHits.Load(), st.writes.Load())
	}

	code, out, errOut = runCLI(t.Context(), exactEscapedBody, nil, "gh", "issue", "create", "-t", "CapTest", "-F", "-")
	if code != 0 || out != "https://github.com/Acme/widgets/issues/7\n" || errOut != "" || st.writes.Load() != 1 {
		t.Fatalf("exact 256 KiB escaped JSON failed: code=%d out=%q err=%q writes=%d", code, out, errOut, st.writes.Load())
	}

	// 5. `pr create` using default current local branch, literal gw-verb operands, and `pr new` alias.
	st.resetCounters()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "new", "-dt", "release", "-b", "--wait")
	if code != 0 || out != "https://github.com/Acme/widgets/pull/42\n" || errOut != "" || st.writes.Load() != 1 {
		t.Fatalf("pr new: code=%d out=%q err=%q writes=%d", code, out, errOut, st.writes.Load())
	}
	st.mu.Lock()
	gotHead, _ := st.lastCreatedPR["head"].(string)
	gotDraft, _ := st.lastCreatedPR["draft"].(bool)
	gotTitle, _ := st.lastCreatedPR["title"].(string)
	gotBody, _ := st.lastCreatedPR["body"].(string)
	st.mu.Unlock()
	if gotHead != "agent/agent/fix" || !gotDraft || gotTitle != "release" || gotBody != "--wait" {
		t.Fatalf("unexpected pr create payload: head=%q draft=%v title=%q body=%q", gotHead, gotDraft, gotTitle, gotBody)
	}

	// Non-default base branch rejected by Bxtion policy (exit 1).
	code, _, _ = runCLI(t.Context(), "", nil, "gh", "pr", "create", "-t", "Bad base", "-b", "", "-B", "develop")
	if code != 1 {
		t.Fatalf("expected non-default --base to fail with exit 1, got %d", code)
	}

	// 6. `github:pull-requests:write` covers editing any PR on the repo (`#42`, `#43` other branch, `#44` fork).
	bodyFile := filepath.Join(wsDir, "edit-body.txt")
	if err := os.WriteFile(bodyFile, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "edit", "#42", "-F", "edit-body.txt")
	if code != 0 || out != "https://github.com/Acme/widgets/pull/42\n" || errOut != "" {
		t.Fatalf("pr edit #42: code=%d out=%q err=%q", code, out, errOut)
	}
	for _, other := range []string{"43", "44"} {
		code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "edit", other, "-t", "Updated")
		if code != 0 || out != "https://github.com/Acme/widgets/pull/"+other+"\n" || errOut != "" {
			t.Fatalf("PR %s edit with pull-requests:write failed: code=%d out=%q err=%q", other, code, out, errOut)
		}
	}

	// 7. `pr merge`: stale head SHA & merge queue refused with 0 merge writes; exact SHA succeeds silently.
	st.resetCounters()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "merge", "42", "--squash", "--match-head-commit", strings.Repeat("f", 40))
	if code != 1 || out != "" || !strings.Contains(errOut, "head_changed") || st.writes.Load() != 0 {
		t.Fatalf("stale head merge: code=%d out=%q err=%q writes=%d", code, out, errOut, st.writes.Load())
	}

	st.mu.Lock()
	st.prMode = "queue"
	st.mu.Unlock()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "merge", "42", "--squash", "--match-head-commit", testGHHeadSHA)
	if code != 1 || out != "" || !strings.Contains(errOut, "merge_queue") || st.writes.Load() != 0 {
		t.Fatalf("merge queue refusal: code=%d out=%q err=%q writes=%d", code, out, errOut, st.writes.Load())
	}

	st.mu.Lock()
	st.prMode = "populated"
	st.mu.Unlock()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "merge", "42", "--squash", "--match-head-commit", testGHHeadSHA)
	if code != 0 || out != "" || errOut != "" || st.writes.Load() != 1 {
		t.Fatalf("valid pr merge: code=%d out=%q err=%q writes=%d", code, out, errOut, st.writes.Load())
	}

	// `pr merge` without `--match-head-commit` auto-fetches headRefOid via pr-view and merges atomically.
	st.resetCounters()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "merge", "42", "--squash")
	st.mu.Lock()
	mergedSHA, _ := st.lastMergedPR["sha"].(string)
	st.mu.Unlock()
	if code != 0 || out != "" || errOut != "" || st.writes.Load() != 1 || mergedSHA != testGHHeadSHA {
		t.Fatalf("pr merge without --match-head-commit: code=%d out=%q err=%q writes=%d sha=%q", code, out, errOut, st.writes.Load(), mergedSHA)
	}

	// `pr checks` with duplicate StatusContext entries (older FAILURE first, newer SUCCESS second)
	// deduplicates by CreatedAt so the latest SUCCESS wins (exit 0).
	st.mu.Lock()
	st.checksMode = "dup_context_oldest_first"
	st.mu.Unlock()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "checks", "42")
	if code != 0 || errOut != "" || !strings.Contains(out, "external/cla\tpass\t0\thttps://cla.example.com/42/new\tCLA signed\n") {
		t.Fatalf("pr checks duplicate StatusContext dedup: code=%d out=%q err=%q", code, out, errOut)
	}
	// a Bxtion credential that cannot read checks fails reads that select
	// statusCheckRollup (pr view text/-c, pr checks, --json statusCheckRollup)
	// with checks_forbidden, matching gh 2.107.0; --json reads without
	// statusCheckRollup keep working.
	st.mu.Lock()
	st.checksMode = "forbidden"
	st.mu.Unlock()
	for _, args := range [][]string{{"pr", "view", "42", "--json", "number,headRefOid"}} {
		code, out, errOut = runCLI(t.Context(), "", nil, append([]string{"gh"}, args...)...)
		if code != 0 || errOut != "" || out == "" {
			t.Fatalf("%v with checks forbidden: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}
	for _, args := range [][]string{{"pr", "view", "42"}, {"pr", "view", "42", "-c"}, {"pr", "checks", "42"}, {"pr", "view", "42", "--json", "number,statusCheckRollup"}} {
		code, out, errOut = runCLI(t.Context(), "", nil, append([]string{"gh"}, args...)...)
		if code != 1 || out != "" || !strings.Contains(errOut, "checks_forbidden") {
			t.Fatalf("%v with checks forbidden: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}
	st.mu.Lock()
	st.checksMode = ""
	st.mu.Unlock()

	// `run watch`: rejects interval <= 0 before polling, supports context cancellation,
	// and bounds indefinitely pending runs at maxGHWatchPolls.
	for _, badInterval := range []string{"0", "-1"} {
		st.resetCounters()
		code, out, errOut = runCLI(t.Context(), "", nil, "gh", "run", "watch", "105", "-i", badInterval)
		if code != 1 || out != "" || errOut != "interval cannot be zero or negative\n" || st.calls.Load() != 0 {
			t.Fatalf("run watch -i %s: code=%d out=%q err=%q calls=%d", badInterval, code, out, errOut, st.calls.Load())
		}
	}
	st.mu.Lock()
	st.runsMode = "watch_forever"
	st.mu.Unlock()
	st.resetCounters()
	watchCancelCtx, watchCancel := context.WithCancel(t.Context())
	go func() {
		for st.calls.Load() == 0 && watchCancelCtx.Err() == nil {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(20 * time.Millisecond)
		watchCancel()
	}()
	code, _, errOut = runCLI(watchCancelCtx, "", nil, "gh", "run", "watch", "105", "-i", "10")
	watchCancel()
	if code != 2 || !strings.Contains(errOut, "canceled") {
		t.Fatalf("run watch cancel: code=%d err=%q (want exit 2)", code, errOut)
	}
	prevMaxPolls := maxGHWatchPolls
	maxGHWatchPolls = 2
	code, _, errOut = runCLI(t.Context(), "", nil, "gh", "run", "watch", "105", "-i", "1")
	maxGHWatchPolls = prevMaxPolls
	if code != 1 || !strings.Contains(errOut, "exceeded maximum 2 status polls") {
		t.Fatalf("run watch max polls bound: code=%d err=%q", code, errOut)
	}
	st.mu.Lock()
	st.runsMode = "populated"
	st.mu.Unlock()

	// 8. `issue comment` on PR #42 rejected by Bxtion (`ErrPolicyDenied` -> exit 1).
	code, out, _ = runCLI(t.Context(), "", nil, "gh", "issue", "comment", "42", "-b", "wrong kind")
	if code != 1 || out != "" {
		t.Fatalf("issue comment on PR #42: code=%d out=%q (want 1)", code, out)
	}

	// 9. #94 terminal sanitizer & checked output writes!
	st.mu.Lock()
	st.prMode = "scrub"
	st.issueMode = "scrub"
	st.mu.Unlock()

	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "view", "42")
	if code != 0 || errOut != "" {
		t.Fatalf("sanitized pr view: code=%d err=%q", code, errOut)
	}
	for _, forbidden := range []string{"\x1b", "\u009b", "\u009d", "\u202e", "\U000e0001"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("pr view leaked %q in output:\n%s", forbidden, out)
		}
	}
	if !strings.Contains(out, `PR \x1b[31mtitle\x1b[0m \x1b[31\x18Error \u009b32mC1`) {
		t.Fatalf("expected visibly escaped title in pr view:\n%s", out)
	}

	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "issue", "view", "7")
	if code != 0 || errOut != "" {
		t.Fatalf("sanitized issue view: code=%d err=%q", code, errOut)
	}
	for _, forbidden := range []string{"\x1b", "\u202e"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("issue view leaked %q in output:\n%s", forbidden, out)
		}
	}
	if !strings.Contains(out, "Intro before key") || !strings.Contains(out, `Issue \x1b[33mwarn\x1b[0m \u009b31\x1aError`) {
		t.Fatalf("expected leading prose and visibly escaped title in issue view:\n%s", out)
	}

	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "issue", "view", "7", "--comments")
	if code != 0 || errOut != "" {
		t.Fatalf("sanitized issue comments: code=%d err=%q", code, errOut)
	}
	for _, forbidden := range []string{"\x1b", "\u202e"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("issue view --comments leaked %q in output:\n%s", forbidden, out)
		}
	}

	// JSON view terminal-safety: raw bytes contain no literal ESC, C1 controls
	// (U+0080..U+009F), or Unicode Cf/BiDi runes, and escaped \uXXXX sequences
	// and CRLF+TAB multiline content decode losslessly.
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "view", "42", "--json", "title,body,comments")
	if code != 0 || errOut != "" {
		t.Fatalf("sanitized pr view --json: code=%d err=%q", code, errOut)
	}
	for _, r := range strings.TrimSuffix(out, "\n") {
		if r == 0x7f || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			t.Fatalf("pr view --json emitted raw control/Cf rune U+%04X in:\n%q", r, out)
		}
	}
	for _, wantEsc := range []string{`\u001b`, `\u009b`, `\u009d`, `\u202e`, `\udb40\udc01`, `\r\n\t`} {
		if !strings.Contains(out, wantEsc) {
			t.Fatalf("pr view --json missing expected escape %q in:\n%s", wantEsc, out)
		}
	}
	var decodedJSON struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}
	if err := json.Unmarshal([]byte(out), &decodedJSON); err != nil {
		t.Fatalf("pr view --json produced invalid JSON: %v\nraw: %s", err, out)
	}
	if !strings.HasPrefix(decodedJSON.Body, "line1\r\n\tline2\n") || !strings.Contains(decodedJSON.Title, "\U000e0001TAG") {
		t.Fatalf("decoded JSON altered multiline or astral Cf value: title=%q body=%q", decodedJSON.Title, decodedJSON.Body)
	}

	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "issue", "view", "7", "--json", "title,body")
	if code != 0 || errOut != "" {
		t.Fatalf("sanitized issue view --json: code=%d err=%q", code, errOut)
	}
	var decodedIssJSON struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}
	if err := json.Unmarshal([]byte(out), &decodedIssJSON); err != nil {
		t.Fatalf("issue view --json produced invalid JSON: %v\nraw: %s", err, out)
	}
	if !strings.HasPrefix(decodedIssJSON.Body, "Intro before key\n") {
		t.Fatalf("decoded issue view --json body missing leading prose: %q", decodedIssJSON.Body)
	}

	st.mu.Lock()
	st.prMode = "populated"
	st.issueMode = "populated"
	st.multiPage = true
	st.mu.Unlock()
	// gh 2.107.0 refuses `--comments --json` before any request.
	st.resetCounters()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "view", "42", "--comments", "--json", "number")
	if code != 1 || out != "" || errOut != "specify only one of --comments or --json\n" || st.calls.Load() != 0 {
		t.Fatalf("pr view --comments --json number: code=%d out=%q err=%q calls=%d (want 0)", code, out, errOut, st.calls.Load())
	}
	st.mu.Lock()
	st.multiPage = false
	st.prMode = "bot_reviewers"
	st.mu.Unlock()
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "pr", "view", "42")
	if code != 0 || errOut != "" {
		t.Fatalf("bot_reviewers pr view: code=%d err=%q", code, errOut)
	}
	// gh 2.107.0 shows Copilot as "Copilot (AI)" and selects no login for
	// Mannequin or EnterpriseTeam reviewers, which share an empty name.
	for _, wantRev := range []string{"Copilot (AI) (Requested)", ",  (Requested),", "erin (Requested)"} {
		if !strings.Contains(out, wantRev) {
			t.Fatalf("pr view missing requested reviewer %q in:\n%s", wantRev, out)
		}
	}
	if strings.Contains(out, "manny") || strings.Contains(out, "ent-core") {
		t.Fatalf("pr view showed a login gh does not select:\n%s", out)
	}
	if strings.Contains(out, "ivan") {
		t.Fatalf("pr view did not suppress reviewer superseded by PENDING review:\n%s", out)
	}
	st.mu.Lock()
	st.prMode = "populated"
	st.mu.Unlock()

	// Checked stdout write failure on a committed mutation reports recovery note on stderr and exits 1.
	var failStderr bytes.Buffer
	code = runWithOptions(t.Context(), []string{"gh", "pr", "comment", "42", "-b", "hello"}, cliOptions{
		cwd:    wsDir,
		getenv: h.getenvMap(nil),
		stdin:  strings.NewReader(""),
		stdout: failingWriter{err: syscall.EPIPE},
		stderr: &failStderr,
		nowFn:  h.Now,
	})
	if code != 1 || !strings.Contains(failStderr.String(), "comment was posted on GitHub") {
		t.Fatalf("checked write failure: code=%d stderr=%q", code, failStderr.String())
	}

	// Checked stdout write failure on offline help prints a fixed message without echoing raw writer errors.
	for _, argv := range [][]string{{"gh", "--help"}, {"gh", "pr", "view", "--help"}, {"gh", "run", "view", "--help"}} {
		var helpErr bytes.Buffer
		unsafe := "broken \x1b[31mpipe"
		hCode := run(t.Context(), argv, wsDir, h.getenvMap(nil), failingWriter{err: errors.New(unsafe)}, &helpErr, h.Now)
		if hCode != 1 || strings.Contains(helpErr.String(), "\x1b") || strings.Contains(helpErr.String(), "broken") || !strings.Contains(helpErr.String(), "could not write output") {
			t.Fatalf("help checked output %v: code=%d stderr=%q", argv, hCode, helpErr.String())
		}
	}

	// 10. Advance clock past leaf expiry -> exit 4 authentication required!
	h.SetNow(now.Add(8 * 24 * time.Hour))
	code, out, errOut = runCLI(t.Context(), "", nil, "gh", "issue", "view", "7")
	if code != 4 || out != "" || !strings.Contains(errOut, "expired") {
		t.Fatalf("expired leaf bx gh: code=%d out=%q err=%q (want 4)", code, out, errOut)
	}
}

// TestGHRunViewLogsEndToEndGroup6 verifies `bx gh run view --log` / `--log-failed`
// end-to-end through `/gw/v1/github/ci-log`, including missing-grant exit 1 + hint,
// single-job logs, failed-only vs full step logs, in-progress run/job errors,
// and 256 KiB truncated excerpts returning exit 0 with a one-line stderr notice.
func TestGHRunViewLogsEndToEndGroup6(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	wsDir := t.TempDir()
	h.enrollWorkspace(t, wsDir, "agent")

	runLog := func(args ...string) (exitCode, string, string) {
		var out, errOut bytes.Buffer
		code := run(t.Context(), append([]string{"gh", "run", "view"}, args...), wsDir, h.getenvMap(nil), &out, &errOut, h.Now)
		return code, out.String(), errOut.String()
	}

	// Missing grant -> exit 1 with shell-quoted `bx add` hint.
	code, out, errOut := runLog("--job", "202", "--log", "-R", "Acme/widgets")
	if code != 1 || out != "" || !strings.Contains(errOut, `run: bx add 'github:actions:read=Acme/widgets'`) {
		t.Fatalf("run view --log missing grant: code=%d out=%q err=%q", code, out, errOut)
	}

	// Missing repo outside git worktree -> exit 1.
	code, out, _ = runLog("--job", "202", "--log")
	if code != 1 || out != "" {
		t.Fatalf("run view --log missing repo outside git: code=%d out=%q (want 1)", code, out)
	}

	h.grantPairs(t, wsDir,
		"github:contents:read=Acme/widgets",
		"github:pull-requests:read=Acme/widgets",
		"github:issues:read=Acme/widgets",
		"github:actions:read=Acme/widgets",
	)

	// Single job untruncated with ANSI -> gh's caret notation for control characters, exit 0, empty stderr.
	h.upstream.state.mu.Lock()
	origStepZip := h.upstream.state.stepLogZip
	h.upstream.state.stepLogZip = buildStepLogZip(t, map[string]string{
		"lint/1_Run linter.txt": "2024-02-01T00:01:05.0000000Z Lint clean\n",
		"unit/1_Set up job.txt": "2024-02-01T00:01:01.0000000Z Setup ok\n",
		"unit/2_Run tests.txt":  "2024-02-01T00:01:10.0000000Z --- FAIL: TestUnit\n2024-02-01T00:01:11.0000000Z detail \x1b[31mred\x1b[0m\n",
		"e2e/1_Run e2e.txt":     "2024-02-01T00:01:20.0000000Z Error: timed out\n",
	})
	h.upstream.state.mu.Unlock()

	code, out, errOut = runLog("--job", "202", "--log", "-R", "Acme/widgets")
	if code != 0 || errOut != "" || !strings.Contains(out, "unit\tSet up job\t") || !strings.Contains(out, "unit\tRun tests\t") || strings.Contains(out, "lint\t") || strings.Contains(out, "\x1b") || !strings.Contains(out, "detail ^[[31mred^[[0m\n") {
		t.Fatalf("run view --job 202 --log: code=%d out=%q err=%q", code, out, errOut)
	}

	// Failed-only run log (excludes passing `lint` and passing `Set up job` step, includes failed `Run tests` and `Run e2e`).
	code, out, errOut = runLog("100", "--log-failed", "-R", "Acme/widgets")
	if code != 0 || errOut != "" || !strings.Contains(out, "unit\tRun tests\t") || !strings.Contains(out, "e2e\tRun e2e\t") || strings.Contains(out, "Set up job") || strings.Contains(out, "lint\t") {
		t.Fatalf("run view 100 --log-failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// Full run log includes passing `lint` job too.
	code, out, errOut = runLog("100", "--log", "-R", "Acme/widgets")
	if code != 0 || errOut != "" || !strings.Contains(out, "lint\tRun linter\t") || !strings.Contains(out, "unit\tSet up job\t") {
		t.Fatalf("run view 100 --log: code=%d out=%q err=%q", code, out, errOut)
	}

	h.upstream.state.mu.Lock()
	h.upstream.state.stepLogZip = origStepZip
	h.upstream.state.runsMode = "in_progress"
	h.upstream.state.mu.Unlock()

	code, out, errOut = runLog("100", "--log", "-R", "Acme/widgets")
	if code != 1 || out != "" || errOut != "run 100 is still in progress; logs will be available when it is complete\n" {
		t.Fatalf("in-progress run log: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runLog("--job", "202", "--log", "-R", "Acme/widgets")
	if code != 1 || out != "" || errOut != "job 202 is still in progress; logs will be available when it is complete\n" {
		t.Fatalf("in-progress job log: code=%d out=%q err=%q", code, out, errOut)
	}

	h.upstream.state.mu.Lock()
	h.upstream.state.runsMode = "populated"
	h.upstream.state.logArchive = "expired"
	h.upstream.state.mu.Unlock()

	// GitHub answers 410 Gone for logs past their retention period;
	// retrying cannot help, so gw does not say to retry.
	code, out, errOut = runLog("100", "--log", "-R", "Acme/widgets")
	if code != 1 || out != "" || !strings.Contains(errOut, "(410 upstream_gone)") || strings.Contains(errOut, "retry") {
		t.Fatalf("expired run log: code=%d out=%q err=%q", code, out, errOut)
	}

	h.upstream.state.mu.Lock()
	h.upstream.state.logArchive = ""
	h.upstream.state.mu.Unlock()

	// Truncated run log (run 102 -> archive exceeds 256 KiB excerpt cap) -> exit 0 + one-line stderr notice!
	code, out, errOut = runLog("102", "--log-failed", "-R", "Acme/widgets")
	if code != 0 || !strings.Contains(out, "archive-build\tBuild\t") || !strings.Contains(out, "assertion failed in TestWidget") || errOut != "bx gh: log output truncated to 256 KiB Bxtion limit\n" {
		t.Fatalf("run view --log-failed truncated: code=%d out_len=%d err=%q", code, len(out), errOut)
	}

	// GitHub refuses annotations to a credential without Checks read
	// access; like gh, the run view notes it under ANNOTATIONS.
	h.upstream.state.mu.Lock()
	h.upstream.state.checksMode = "forbidden"
	h.upstream.state.mu.Unlock()
	for _, args := range [][]string{{"100", "-R", "Acme/widgets"}, {"--job", "202", "-R", "Acme/widgets"}} {
		code, out, errOut = runLog(args...)
		if code != 0 || errOut != "" || !strings.Contains(out, "\nANNOTATIONS\nrequesting annotations returned 403 Forbidden as the token does not have sufficient permissions. Note that it is not currently possible to create a fine-grained PAT with the `checks:read` permission.\n") || strings.Contains(out, "widget_test.go") {
			t.Fatalf("run view %v with annotations forbidden: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}
	// gh 2.107.0's run watch frames end with the same note and no final
	// newline, so in a pipe the next frame follows it directly.
	const forbiddenNote = "\nANNOTATIONS\nrequesting annotations returned 403 Forbidden as the token does not have sufficient permissions. Note that it is not currently possible to create a fine-grained PAT with the `checks:read` permission."
	h.upstream.state.resetCounters()
	var watchOut, watchErr bytes.Buffer
	code = run(t.Context(), []string{"gh", "run", "watch", "105", "-i", "1", "-R", "Acme/widgets"}, wsDir, h.getenvMap(nil), &watchOut, &watchErr, h.Now)
	out, errOut = watchOut.String(), watchErr.String()
	if code != 0 || errOut != "" || !strings.Contains(out, forbiddenNote+"\u2713 agent/agent/fix CI Build") || !strings.HasSuffix(out, forbiddenNote) {
		t.Fatalf("run watch with annotations forbidden: code=%d out=%q err=%q", code, out, errOut)
	}
}

type procCapture struct {
	code      int
	signaled  bool
	stdout    []byte
	stderr    []byte
	stdinRead int
	writes    int64
}

func runCapturedSubprocess(t *testing.T, dir string, env []string, stdin []byte, bin string, args ...string) procCapture {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Dir = dir
	cmd.Env = env
	var r *bytes.Reader
	if stdin != nil {
		r = bytes.NewReader(stdin)
		cmd.Stdin = r
	}
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()

	var cap procCapture
	cap.stdout = outBuf.Bytes()
	cap.stderr = errBuf.Bytes()
	if r != nil {
		cap.stdinRead = len(stdin) - r.Len()
	}
	if err != nil {
		var ee *exec.ExitError
		if !errors.As(err, &ee) {
			t.Fatalf("%s %v failed: %v", bin, args, err)
		}
		ws := ee.Sys().(syscall.WaitStatus)
		cap.signaled = ws.Signaled()
		cap.code = ee.ExitCode()
	}
	return cap
}

// TestGHOracleDifferentialGroup5And6 runs paired CLI-fidelity golden comparisons
// between the pinned `gh 2.107.0` oracle binary and `bx gh` in a resettable twin
// workspace at the SAME visible filesystem path, comparing exit codes, waitpid
// signal state, stdout bytes, stderr bytes, stdin consumption, mutation counts,
// every `--json` field, multi-page comments, and PTY vs pipe behavior.
// ghSpinnerFrames matches gh's progress spinner on a terminal: hide the
// cursor, frames, show the cursor and clear the line.
var ghSpinnerFrames = regexp.MustCompile(`\x1b\[\?25l(?s:.*?)\x1b\[\?25h\r\x1b\[K`)

// reviewSummary is the event and body of a recorded review. An absent body
// (REST omits an empty one) and an empty one (GraphQL sends it) are the same
// review on GitHub.
func reviewSummary(in map[string]any) string {
	if in == nil {
		return ""
	}
	body, _ := in["body"].(string)
	return fmt.Sprint(in["event"], "|", body)
}

func TestGHOracleDifferentialGroup5And6(t *testing.T) {
	t.Parallel()
	testGHOracleDifferentialGroup5And6(t, false)
}

func TestGHOracleTerminalDifferentialGroup5And6(t *testing.T) {
	t.Parallel()
	testGHOracleDifferentialGroup5And6(t, true)
}

// Each suite owns its harness, workspace and homes. Comparison pairs still
// run in order so both sides see the same reset fixture.
func testGHOracleDifferentialGroup5And6(t *testing.T, terminals bool) {
	t.Helper()
	ghOracle := requireGHOracle(t)

	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	st := h.upstream.state

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)

	// Enroll in an isolated external BX_DIR so the twin workspace at `twinPath`
	// stays byte-for-byte identical on disk for both `gh` and `bx gh`.
	gwStateDir := filepath.Join(root, "gw-state")
	if err := os.Mkdir(gwStateDir, 0o700); err != nil {
		t.Fatal(err)
	}
	enrollEnv := func(k string) string {
		return map[string]string{
			gwclient.EnvDir:         gwStateDir,
			gwclient.EnvOrigin:      h.origin,
			gwclient.EnvServerCert:  h.pinFile,
			gwclient.EnvClientToken: h.token,
		}[k]
	}
	if _, err := gwclient.Init(t.Context(), gwclient.InitOptions{
		Cwd:    root,
		Getenv: enrollEnv,
		Now:    h.Now,
	}); err != nil {
		t.Fatalf("init external BX_DIR: %v", err)
	}
	var reqOut, reqErr bytes.Buffer
	if code := run(t.Context(), []string{
		"add",
		"github:contents:read=Acme/widgets",
		"github:contents:write=Acme/widgets@main",
		"github:pull-requests:write=Acme/widgets",
		"github:issues:write=Acme/widgets",
		"github:actions:write=Acme/widgets",
		"github:projects:read=Acme/1",
		"github:projects:read=Acme/2",
	}, root, enrollEnv, &reqOut, &reqErr, h.Now); code != exitPending {
		t.Fatalf("grant all: code=%d err=%s", code, reqErr.String())
	}
	// The harness's GitHub rules need an approver (grants, not standing
	// access).
	_, rest, _ := strings.Cut(reqOut.String(), "request_id: ")
	requestID, _, _ := strings.Cut(rest, "\n")
	approvePending(t, h.mgr, requestID, "admin")

	twinPath := filepath.Join(root, "twin-workspace")
	homeOracle := filepath.Join(root, "home-oracle")
	homeGW := filepath.Join(root, "home-gw")
	poisonDir := filepath.Join(root, "poison")
	for _, d := range []string{homeOracle, homeGW, poisonDir} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	requireNoGHTelemetry(t, homeOracle)
	poisonMarker := installPoisonGH(t, poisonDir)

	// Build each Git configuration once. Both sides still start with an
	// independent copy at the same path, including any worktree config.
	workspaceTemplates := make(map[string]string)
	resetTwinWorkspace := func(remoteName, remoteURL string, cleanTree bool, extraGit [][]string) {
		t.Helper()
		gitCommands := append([][]string{
			{"init", "-b", "agent/agent/fix"},
			{"remote", "add", remoteName, remoteURL},
		}, extraGit...)
		key, err := json.Marshal(gitCommands)
		if err != nil {
			t.Fatal(err)
		}
		template := workspaceTemplates[string(key)]
		if template == "" {
			template = t.TempDir()
			for _, gitArgs := range gitCommands {
				if out, err := exec.Command("git", append([]string{"-C", template}, gitArgs...)...).CombinedOutput(); err != nil {
					t.Fatalf("git %v: %v (%s)", gitArgs, err, out)
				}
			}
			workspaceTemplates[string(key)] = template
		}
		if err := os.RemoveAll(twinPath); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(twinPath, os.DirFS(template)); err != nil {
			t.Fatal(err)
		}
		if cleanTree {
			return
		}
		if err := os.WriteFile(filepath.Join(twinPath, "body.md"), []byte("Body from file\nsecond line"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(twinPath, "empty.md"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	oracleTmp := filepath.Join(root, "oracle-tmp")
	if err := os.MkdirAll(oracleTmp, 0o700); err != nil {
		t.Fatal(err)
	}
	oracleEnv := func(extra ...string) []string {
		return append([]string{
			"PATH=/usr/bin:/bin",
			"GOMAXPROCS=2",
			"TMPDIR=" + oracleTmp,
			"HOME=" + homeOracle,
			"XDG_CONFIG_HOME=" + filepath.Join(homeOracle, "xdg"),
			"GH_CONFIG_DIR=" + filepath.Join(homeOracle, "ghcfg"),
			"GH_TOKEN=" + testGHOracleToken,
			ghTelemetryOff,
			ghNoUpdateNotifier,
			"HTTPS_PROXY=" + h.upstream.proxyURL,
			"HTTP_PROXY=" + h.upstream.proxyURL,
			"SSL_CERT_FILE=" + h.upstream.caFile,
			"LC_ALL=C",
			"TZ=UTC",
			"COLUMNS=80",
		}, extra...)
	}

	gwEnv := func(extra ...string) []string {
		return append([]string{
			"PATH=" + poisonDir + ":/usr/bin:/bin",
			"GOMAXPROCS=2",
			"HOME=" + homeGW,
			"XDG_CONFIG_HOME=" + filepath.Join(homeGW, "xdg"),
			gwclient.EnvDir + "=" + gwStateDir,
			gwclient.EnvOrigin + "=" + h.origin,
			gwclient.EnvServerCert + "=" + h.pinFile,
			"LC_ALL=C",
			"TZ=UTC",
			"COLUMNS=80",
		}, extra...)
	}

	type pairedCase struct {
		name            string
		prMode          string
		issueMode       string
		runsMode        string
		rerunMode       string
		checksMode      string
		repoMode        string
		projectsMode    string
		logArchive      string
		multiPage       bool
		cleanTree       bool
		remoteName      string
		remoteURL       string
		gitSetup        [][]string
		extraEnv        []string
		stdin           []byte
		args            []string
		wantCode        int
		wantWrites      int64
		wantCloseReason string
		wantRunsBranch  string
		wantLocalErr    bool // assert zero Bxtion requests on local parse/validation/repo errors
		compareErrs     bool // true when stderr string itself is identical (not just non-empty on exit 1)
		// ghFlagErr: bx gh prints the message of gh's flag error, which gh
		// follows with a blank line and usage (or full help under an
		// agent); see checkGHUsage.
		ghFlagErr bool
		// When the messages differ by design (gh prints GitHub's GraphQL
		// error, bx gh Bxtion's refusal), each side's stderr must
		// contain these.
		oracleErrHas, gwErrHas string
	}

	allPRJSON := strings.Join(prViewJSONFields, ",")
	allPRListJSON := strings.Join(prListJSONFields, ",")
	allIssueJSON := strings.Join(issueViewJSONFields, ",")
	allRunJSON := strings.Join(runListJSONFields, ",")
	allRunViewJSON := strings.Join(runViewJSONFields, ",")
	allRepoViewJSON := strings.Join(repoViewJSONFields, ",")
	longBranch := strings.Repeat("x", 257)

	cases := []pairedCase{
		// Views: default text, --comments (multi-page & empty), and complete --json allowlists.
		{name: "pr_view_populated_origin", prMode: "populated", args: []string{"pr", "view", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_hash_number_and_renamed_remote", prMode: "populated", remoteName: "upstream", remoteURL: "git@github.com:Acme/widgets.git", args: []string{"pr", "view", "#42"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_draft", prMode: "draft", args: []string{"-R", "Acme/widgets", "pr", "view", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_bot_reviewers", prMode: "bot_reviewers", args: []string{"-R", "Acme/widgets", "pr", "view", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_merged", prMode: "merged", args: []string{"pr", "-R", "Acme/widgets", "view", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_empty", prMode: "empty", args: []string{"pr", "view", "42", "-R", "Acme/widgets"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_comments_multipage", prMode: "populated", multiPage: true, args: []string{"pr", "view", "42", "--comments"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_comments_empty", prMode: "empty", args: []string{"pr", "view", "42", "-c"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_json_all_39_populated", prMode: "populated", multiPage: true, args: []string{"pr", "view", "42", "--json", allPRJSON}, wantCode: 0, compareErrs: true},
		{name: "pr_view_json_all_39_merged_bot", prMode: "merged", args: []string{"pr", "view", "42", "--json=" + allPRJSON}, wantCode: 0, compareErrs: true},
		{name: "pr_view_json_all_39_empty_nulls", prMode: "empty", args: []string{"pr", "view", "42", "--json", allPRJSON}, wantCode: 0, compareErrs: true},
		{name: "pr_view_json_repeatable_flags", prMode: "populated", args: []string{"pr", "view", "42", "--json", "title", "--json", "number,state,reviews"}, wantCode: 0, compareErrs: true},

		// Repository resolution parity against gh 2.107.0 (www.github.com, ssh.github.com:443, orphan gh-resolved, non-GitHub gh-resolved, fork named gh-resolved, worktree config, pushurl).
		{
			name: "sel_www_github_com", prMode: "populated",
			args: []string{"pr", "view", "42", "-R", "www.github.com/Acme/widgets"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "sel_https_www_github_com", prMode: "populated",
			args: []string{"pr", "view", "42", "-R", "https://www.github.com/Acme/widgets"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "remote_ssh_github_com_443", prMode: "populated",
			remoteName: "origin", remoteURL: "ssh://git@ssh.github.com:443/Acme/widgets.git",
			args: []string{"pr", "view", "42"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "remote_www_github_com", prMode: "populated",
			remoteName: "origin", remoteURL: "https://www.github.com/Acme/widgets.git",
			args: []string{"pr", "view", "42"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "gh_host_www_github_com", prMode: "populated",
			extraEnv: []string{"GH_HOST=www.github.com"},
			args:     []string{"pr", "view", "42", "-R", "Acme/widgets"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "repo_orphan_gh_resolved_ignored", issueMode: "populated",
			gitSetup: [][]string{{"config", "remote.ghost.gh-resolved", "Other/victim"}},
			args:     []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "repo_non_github_remote_gh_resolved_ignored", issueMode: "populated",
			gitSetup: [][]string{
				{"remote", "add", "gitlab", "https://gitlab.com/Other/victim.git"},
				{"config", "remote.gitlab.gh-resolved", "Other/victim"},
				{"remote", "add", "localbak", "../backup"},
				{"config", "remote.localbak.gh-resolved", "Other/local"},
			},
			args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "repo_fork_named_gh_resolved_preserved", issueMode: "populated",
			remoteName: "origin", remoteURL: "https://github.com/myfork/widgets.git",
			gitSetup: [][]string{{"config", "remote.origin.gh-resolved", "Acme/widgets"}},
			args:     []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "repo_worktree_config_gh_resolved", issueMode: "populated",
			remoteName: "origin", remoteURL: "https://github.com/myfork/widgets.git",
			gitSetup: [][]string{
				{"config", "extensions.worktreeConfig", "true"},
				{"config", "--worktree", "remote.origin.gh-resolved", "Acme/widgets"},
			},
			args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "repo_same_repo_ssh_pushurl_and_gw_pushurl", issueMode: "populated",
			gitSetup: [][]string{
				{"config", "--add", "remote.origin.pushurl", "git@github.com:Acme/widgets.git"},
				{"config", "--add", "remote.origin.pushurl", "ssh://git@bx.invalid/Acme/widgets.git"},
			},
			args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},
		{
			name: "repo_conflicting_pushurl_disambiguated_by_gh_resolved_base", issueMode: "populated",
			gitSetup: [][]string{
				{"config", "--add", "remote.origin.pushurl", "https://github.com/Other/victim.git"},
				{"config", "remote.origin.gh-resolved", "base"},
			},
			args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true,
		},

		{name: "issue_view_populated", issueMode: "populated", args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_closed_GH_REPO", issueMode: "closed", remoteName: "origin", remoteURL: "https://github.com/Other/unused.git", extraEnv: []string{"GH_REPO=Acme/widgets"}, args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_empty", issueMode: "empty", args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_comments_multipage", issueMode: "populated", multiPage: true, args: []string{"issue", "view", "7", "--comments"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_comments_empty", issueMode: "empty", args: []string{"issue", "view", "7", "-c"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_json_all_17_populated", issueMode: "populated", args: []string{"issue", "view", "7", "--json", allIssueJSON}, wantCode: 0, compareErrs: true},
		{name: "issue_view_json_all_17_empty", issueMode: "empty", args: []string{"issue", "view", "7", "--json", allIssueJSON}, wantCode: 0, compareErrs: true},
		// A credential that cannot read the projects: gh shows the item
		// without its projects (cli/cli api.ProjectsV2IgnorableError).
		{name: "issue_view_projects_forbidden", issueMode: "populated", projectsMode: "forbidden", args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_json_projects_forbidden", issueMode: "populated", projectsMode: "forbidden", args: []string{"issue", "view", "7", "--json", "number,title,projectItems"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_projects_forbidden", prMode: "populated", projectsMode: "forbidden", args: []string{"pr", "view", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_json_projects_forbidden", prMode: "populated", projectsMode: "forbidden", args: []string{"pr", "view", "42", "--json", "number,projectItems"}, wantCode: 0, compareErrs: true},
		// Page 1 has 100 visible projects and page 2 is FORBIDDEN: views follow
		// the cursor and discard partial projects (matching gh), while lists
		// fetch only the first 100 without following the cursor and keep all 100.
		{name: "issue_view_json_projects_page2_forbidden", issueMode: "populated", projectsMode: "page2_forbidden", args: []string{"issue", "view", "7", "--json", "number,projectItems"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_json_projects_page2_forbidden", prMode: "populated", projectsMode: "page2_forbidden", args: []string{"pr", "view", "42", "--json", "number,projectItems"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_json_projects_page2_forbidden", prMode: "populated", projectsMode: "page2_forbidden", args: []string{"pr", "list", "--json", "number,projectItems"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_search_json_projects_page2_forbidden", prMode: "populated", projectsMode: "page2_forbidden", args: []string{"pr", "list", "--search", "bug", "--json", "number,projectItems"}, wantCode: 0, compareErrs: true},
		{name: "issue_list_json_projects_page2_forbidden", issueMode: "populated", projectsMode: "page2_forbidden", args: []string{"issue", "list", "--json", "number,projectItems"}, wantCode: 0, compareErrs: true},
		{name: "issue_list_search_json_projects_page2_forbidden", issueMode: "populated", projectsMode: "page2_forbidden", args: []string{"issue", "list", "--search", "bug", "--json", "number,projectItems"}, wantCode: 0, compareErrs: true},
		// A fine-grained token without Checks read access: gh selects
		// statusCheckRollup for pr view (text and -c), pr checks and --json
		// statusCheckRollup and exits 1 with FORBIDDEN; bx gh fails with
		// checks_forbidden, including when projectItems is also FORBIDDEN.
		{name: "pr_view_checks_forbidden", prMode: "populated", checksMode: "forbidden", args: []string{"pr", "view", "42"}, wantCode: 1,
			oracleErrHas: "Resource not accessible by personal access token", gwErrHas: "(502 checks_forbidden)"},
		{name: "pr_view_comments_checks_forbidden", prMode: "populated", checksMode: "forbidden", args: []string{"pr", "view", "42", "-c"}, wantCode: 1,
			oracleErrHas: "Resource not accessible by personal access token", gwErrHas: "(502 checks_forbidden)"},
		{name: "pr_view_projects_and_checks_forbidden", prMode: "populated", projectsMode: "forbidden", checksMode: "forbidden", args: []string{"pr", "view", "42"}, wantCode: 1,
			oracleErrHas: "Resource not accessible by personal access token", gwErrHas: "(502 checks_forbidden)"},
		{name: "pr_checks_projects_and_checks_forbidden", prMode: "populated", projectsMode: "forbidden", checksMode: "forbidden", args: []string{"pr", "checks", "42"}, wantCode: 1,
			oracleErrHas: "Resource not accessible by personal access token", gwErrHas: "(502 checks_forbidden)"},
		{name: "pr_view_json_checks_projects_and_checks_forbidden", prMode: "populated", projectsMode: "forbidden", checksMode: "forbidden", args: []string{"pr", "view", "42", "--json", "number,statusCheckRollup"}, wantCode: 1,
			oracleErrHas: "Resource not accessible by personal access token", gwErrHas: "(502 checks_forbidden)"},
		{name: "pr_view_json_no_checks_projects_and_checks_forbidden", prMode: "populated", projectsMode: "forbidden", checksMode: "forbidden", args: []string{"pr", "view", "42", "--json", "number,title,projectItems"}, wantCode: 0, compareErrs: true},
		// A classic token without the read:project scope: GitHub refuses
		// every query that selects project items. gh reads them with a
		// query of its own and ignores the refusal; pr view, pr checks and
		// pr merge (which reads the pull request first) work as without
		// projects.
		{name: "issue_view_no_project_scope", issueMode: "populated", projectsMode: "no_scope", args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true},
		{name: "issue_view_json_no_project_scope", issueMode: "populated", projectsMode: "no_scope", args: []string{"issue", "view", "7", "--json", allIssueJSON}, wantCode: 0, compareErrs: true},
		{name: "pr_view_no_project_scope", prMode: "populated", projectsMode: "no_scope", args: []string{"pr", "view", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_comments_no_project_scope", prMode: "populated", projectsMode: "no_scope", args: []string{"pr", "view", "42", "-c"}, wantCode: 0, compareErrs: true},
		{name: "pr_view_json_no_project_scope", prMode: "populated", projectsMode: "no_scope", args: []string{"pr", "view", "42", "--json", allPRJSON}, wantCode: 0, compareErrs: true},
		{name: "pr_checks_no_project_scope", prMode: "populated", checksMode: "all_pass", projectsMode: "no_scope", args: []string{"pr", "checks", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_merge_auto_head_no_project_scope", prMode: "populated", projectsMode: "no_scope", args: []string{"pr", "merge", "42", "--squash", "-R", "Acme/widgets"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		// gh selects project items in the list query itself and fails
		// with GitHub's message; bx gh fails with the typed refusal.
		{name: "pr_list_json_projects_no_project_scope", prMode: "populated", projectsMode: "no_scope", args: []string{"pr", "list", "--json", "number,projectItems"}, wantCode: 1,
			oracleErrHas: "GraphQL: Your token has not been granted the required scopes to execute this query.", gwErrHas: "(403 upstream_forbidden)"},
		// A classic token with scopes repo and workflow only, without
		// read:org: gh selects review requests, whose team reviewers GitHub
		// refuses, for pr view and --json reviewRequests and fails; bx gh
		// fails with the typed refusal naming read:org. pr checks, pr merge
		// and other --json reads leave review requests out, as gh does.
		{name: "pr_view_no_org_scope", prMode: "populated", projectsMode: "repo_workflow", args: []string{"pr", "view", "42"}, wantCode: 1,
			oracleErrHas: "GraphQL: Your token has not been granted the required scopes to execute this query.", gwErrHas: "(403 upstream_forbidden): GitHub refused the query: Bxtion's GitHub token lacks the read:org scope that this read needs."},
		{name: "pr_view_json_review_requests_no_org_scope", prMode: "populated", projectsMode: "repo_workflow", args: []string{"pr", "view", "42", "--json", "number,reviewRequests"}, wantCode: 1,
			oracleErrHas: "GraphQL: Your token has not been granted the required scopes to execute this query.", gwErrHas: "(403 upstream_forbidden): GitHub refused the query: Bxtion's GitHub token lacks the read:org scope that this read needs."},
		{name: "pr_view_json_no_org_scope", prMode: "populated", projectsMode: "repo_workflow", args: []string{"pr", "view", "42", "--json", "number,title,headRefOid,reviews,projectItems"}, wantCode: 0, compareErrs: true},
		{name: "pr_checks_no_org_scope", prMode: "populated", checksMode: "all_pass", projectsMode: "repo_workflow", args: []string{"pr", "checks", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_merge_auto_head_no_org_scope", prMode: "populated", projectsMode: "repo_workflow", args: []string{"pr", "merge", "42", "--squash", "-R", "Acme/widgets"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "issue_view_no_org_scope", issueMode: "populated", projectsMode: "repo_workflow", args: []string{"issue", "view", "7"}, wantCode: 0, compareErrs: true},
		{name: "issue_list_json_projects_no_project_scope", issueMode: "populated", projectsMode: "no_scope", args: []string{"issue", "list", "--json", "number,projectItems"}, wantCode: 1,
			oracleErrHas: "GraphQL: Your token has not been granted the required scopes to execute this query.", gwErrHas: "(403 upstream_forbidden)"},

		// Pull request mutations (`list_empty` so `gh pr create`'s preflight branch query sees no existing open PR).
		{name: "pr_create_inline_empty_body", prMode: "list_empty", cleanTree: true, args: []string{"pr", "create", "--title", "Fix widget", "--body", "", "--head", "agent/agent/fix", "--base", "main", "--draft"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_new_alias_stdin_body", prMode: "list_empty", cleanTree: true, stdin: []byte("PR stdin body\n"), args: []string{"-RAcme/widgets", "pr", "new", "-t", "From stdin", "-F", "-", "-H", "agent/agent/fix"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_edit_file_body", prMode: "populated", args: []string{"pr", "edit", "42", "-t", "Updated", "-F", "body.md"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_edit_clear_body", prMode: "populated", args: []string{"pr", "edit", "42", "--body="}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_comment_stdin", prMode: "populated", stdin: []byte("Looks good!"), args: []string{"pr", "comment", "42", "-F", "-"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_close_open", prMode: "populated", args: []string{"pr", "close", "42"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_close_already_closed_idempotent", prMode: "closed", args: []string{"pr", "close", "42"}, wantCode: 0, wantWrites: 0, compareErrs: true},
		{name: "pr_close_already_merged_fails", prMode: "merged", args: []string{"pr", "close", "42"}, wantCode: 1, wantWrites: 0, compareErrs: true},
		{name: "pr_reopen_closed", prMode: "closed", args: []string{"pr", "reopen", "42"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_reopen_already_open_idempotent", prMode: "populated", args: []string{"pr", "reopen", "42"}, wantCode: 0, wantWrites: 0, compareErrs: true},
		{name: "pr_reopen_already_merged_fails", prMode: "merged", args: []string{"pr", "reopen", "42"}, wantCode: 1, wantWrites: 0, compareErrs: true},
		// Pull request reviews: every variant bx gh handles (one of
		// --approve/--comment/--request-changes, a number selector, -b or -F).
		{name: "pr_review_approve", prMode: "populated", args: []string{"pr", "review", "42", "--approve"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_review_approve_short_body", prMode: "populated", args: []string{"pr", "review", "42", "-a", "-b", "LGTM"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_review_approve_hash_repo_flag", prMode: "populated", args: []string{"-R", "Acme/widgets", "pr", "review", "#42", "--approve=true"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_review_comment_body", prMode: "populated", args: []string{"pr", "review", "42", "--comment", "--body", "Looks good"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		// gh sends a whitespace body (it refuses only an empty one) and
		// GitHub refuses it as blank; so does bx gh.
		{name: "pr_review_comment_whitespace_body", prMode: "populated", args: []string{"pr", "review", "42", "-c", "-b", "  "}, wantCode: 1, wantWrites: 1,
			oracleErrHas: "GraphQL: Body cannot be blank (addPullRequestReview)\n", gwErrHas: "(422 upstream_rejected)"},
		{name: "pr_review_comment_file", prMode: "populated", args: []string{"pr", "review", "42", "-c", "-F", "body.md"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_review_request_changes_stdin", prMode: "populated", stdin: []byte("Please fix line 10\n"), args: []string{"pr", "review", "42", "-r", "-F", "-"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_review_request_changes_body", prMode: "populated", args: []string{"pr", "review", "42", "--request-changes", "-b", "Needs tests"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_review_approve_empty_file", prMode: "populated", args: []string{"pr", "review", "42", "-a", "-F", "empty.md"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		// gh refuses an empty comment or request-changes body with a flag
		// error (message, blank line, usage; full help under an agent);
		// bx gh refuses these itself with gh's message line.
		{name: "pr_review_comment_empty_body_fails", prMode: "populated", args: []string{"pr", "review", "42", "-c", "-b", ""}, wantCode: 1, wantWrites: 0, wantLocalErr: true, ghFlagErr: true},
		{name: "pr_review_request_changes_empty_file_fails", prMode: "populated", args: []string{"pr", "review", "42", "-r", "-F", "empty.md"}, wantCode: 1, wantWrites: 0, wantLocalErr: true, ghFlagErr: true},
		{name: "pr_review_request_changes_empty_stdin_fails", prMode: "populated", stdin: []byte{}, args: []string{"pr", "review", "42", "-r", "-F", "-"}, wantCode: 1, wantWrites: 0, wantLocalErr: true, ghFlagErr: true},
		{name: "pr_review_comment_empty_body_agent_full_help", prMode: "populated", extraEnv: []string{"CLAUDECODE=1"}, args: []string{"pr", "review", "42", "--comment", "--body="}, wantCode: 1, wantWrites: 0, wantLocalErr: true, ghFlagErr: true},
		{name: "pr_merge_squash", prMode: "populated", args: []string{"pr", "merge", "42", "--squash", "--match-head-commit", testGHHeadSHA}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_merge_squash_auto_head", prMode: "populated", args: []string{"pr", "merge", "42", "--squash", "-R", "Acme/widgets"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_merge_merge", prMode: "populated", args: []string{"pr", "merge", "42", "-m", "--match-head-commit=" + testGHHeadSHA}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_merge_rebase", prMode: "populated", args: []string{"pr", "merge", "42", "-r", "--match-head-commit", testGHHeadSHA}, wantCode: 0, wantWrites: 1, compareErrs: true},

		// Issue mutations (including gh 2.107.0 exact --reason case & repeated-flag semantics).
		{name: "issue_create_comma_and_repeated_labels", issueMode: "populated", args: []string{"issue", "create", "-t", "Bug", "-b", "", "-l", "bug,docs", "-l", "Zeta"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "issue_new_alias_empty_file", issueMode: "populated", args: []string{"issue", "new", "--title=EmptyFile", "-F", "empty.md"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "issue_comment_inline", issueMode: "populated", args: []string{"issue", "comment", "7", "--body", "Reproduced on Linux"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		// gh sends an empty or blank comment body and GitHub refuses it;
		// bx gh sends it too (one refused write each). The messages differ:
		// gh prints GitHub's GraphQL error, bx gh Bxtion's 422.
		{name: "issue_comment_empty_body_refused_by_github", issueMode: "populated", args: []string{"issue", "comment", "7", "--body", ""}, wantCode: 1, wantWrites: 1,
			oracleErrHas: "GraphQL: Body cannot be blank (addComment)\n", gwErrHas: "(422 upstream_rejected)"},
		{name: "pr_comment_whitespace_body_refused_by_github", prMode: "populated", args: []string{"pr", "comment", "42", "-b", "  "}, wantCode: 1, wantWrites: 1,
			oracleErrHas: "GraphQL: Body cannot be blank (addComment)\n", gwErrHas: "(422 upstream_rejected)"},
		{name: "issue_close_not_planned", issueMode: "populated", args: []string{"issue", "close", "7", "--reason", "not planned"}, wantCode: 0, wantWrites: 1, wantCloseReason: "not_planned", compareErrs: true},
		{name: "issue_close_not_planned_mixed_case_maps_completed", issueMode: "populated", args: []string{"issue", "close", "7", "--reason", "Not Planned"}, wantCode: 0, wantWrites: 1, wantCloseReason: "completed", compareErrs: true},
		{name: "issue_close_not_planned_uppercase_maps_completed", issueMode: "populated", args: []string{"issue", "close", "7", "--reason", "NOT PLANNED"}, wantCode: 0, wantWrites: 1, wantCloseReason: "completed", compareErrs: true},
		{name: "issue_close_repeated_upper_then_exact_not_planned", issueMode: "populated", args: []string{"issue", "close", "7", "--reason", "NOT PLANNED", "--reason", "not planned"}, wantCode: 0, wantWrites: 1, wantCloseReason: "not_planned", compareErrs: true},
		{name: "issue_close_repeated_not_planned_then_completed", issueMode: "populated", args: []string{"issue", "close", "7", "-r", "not planned", "-r", "COMPLETED"}, wantCode: 0, wantWrites: 1, wantCloseReason: "completed", compareErrs: true},
		{name: "issue_close_completed", issueMode: "populated", args: []string{"issue", "close", "7", "-r", "completed"}, wantCode: 0, wantWrites: 1, wantCloseReason: "completed", compareErrs: true},
		{name: "issue_close_completed_uppercase", issueMode: "populated", args: []string{"issue", "close", "7", "-r", "COMPLETED"}, wantCode: 0, wantWrites: 1, wantCloseReason: "completed", compareErrs: true},
		{name: "issue_close_already_closed", issueMode: "closed", args: []string{"issue", "close", "7"}, wantCode: 0, wantWrites: 0, compareErrs: true},
		{name: "issue_reopen_closed", issueMode: "closed", args: []string{"issue", "reopen", "7"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "issue_reopen_already_open", issueMode: "populated", args: []string{"issue", "reopen", "7"}, wantCode: 0, wantWrites: 0, compareErrs: true},

		// Workflow runs.
		{name: "run_list_populated_pipe_columns", runsMode: "populated", args: []string{"run", "list"}, wantCode: 0, compareErrs: true},
		{name: "run_list_branch_257", runsMode: "empty", args: []string{"run", "list", "--branch", longBranch}, wantCode: 0, compareErrs: true, wantRunsBranch: longBranch},
		{name: "run_ls_alias_filtered", runsMode: "populated", args: []string{"run", "ls", "-b", "main", "-e", "pull_request", "-s", "failure", "-u", "alice", "-w", "ci.yml", "-c", testGHHeadSHA, "--created", ">=2024-01-01", "-L1"}, wantCode: 0, compareErrs: true},
		{name: "run_list_uppercase_status_and_hex_limit", runsMode: "populated", args: []string{"run", "list", "-s", "FAILURE", "-L", "0x1"}, wantCode: 0, compareErrs: true},
		{name: "run_list_octal_limit", runsMode: "populated", args: []string{"run", "list", "-L", "010"}, wantCode: 0, compareErrs: true},
		{name: "run_list_empty", runsMode: "empty", args: []string{"run", "list"}, wantCode: 0, compareErrs: true},
		{name: "run_list_json_all_15", runsMode: "populated", args: []string{"run", "list", "--json", allRunJSON}, wantCode: 0, compareErrs: true},
		{name: "run_list_json_empty", runsMode: "empty", args: []string{"run", "list", "--json", allRunJSON}, wantCode: 0, compareErrs: true},
		{name: "run_rerun", runsMode: "populated", args: []string{"run", "rerun", "100"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "run_rerun_failed", runsMode: "populated", args: []string{"run", "rerun", "100", "--failed"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		// GitHub refuses (403) re-runs of a run created more than 30 days
		// ago, of a run re-run the maximum number of times, and of a run
		// still in progress; gh and gw both fail with exit 1.
		{name: "run_rerun_expired", runsMode: "populated", rerunMode: "expired", args: []string{"run", "rerun", "100"}, wantCode: 1},
		{name: "run_rerun_failed_expired", runsMode: "populated", rerunMode: "expired", args: []string{"run", "rerun", "100", "--failed"}, wantCode: 1},
		{name: "run_rerun_attempt_limit", runsMode: "populated", rerunMode: "attempt_limit", args: []string{"run", "rerun", "100"}, wantCode: 1},
		{name: "run_rerun_in_progress", runsMode: "in_progress", args: []string{"run", "rerun", "100"}, wantCode: 1},

		// New coverage commands: pr list, pr checks, pr diff, pr ready, issue list, run view (incl. --log*), run watch, repo view.
		{name: "pr_list_open_pipe", prMode: "populated", args: []string{"pr", "list"}, wantCode: 0, compareErrs: true},
		{name: "pr_ls_alias_draft", prMode: "draft", args: []string{"pr", "ls", "-B", "main", "-H", "agent/agent/fix", "-l", "bug", "-L", "10"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_merged_state", prMode: "merged", args: []string{"pr", "list", "--state", "merged"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_merged_state_uppercase", prMode: "merged", args: []string{"pr", "list", "--state", "MERGED"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_closed_state", prMode: "closed", args: []string{"pr", "list", "-s", "closed"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_open_state_uppercase", prMode: "populated", args: []string{"pr", "list", "-s", "OPEN"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_search_and_author", prMode: "draft", args: []string{"pr", "list", "-A", "alice", "-a", "zoe", "-d", "-S", "widget"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_empty_pipe", prMode: "list_empty", args: []string{"pr", "list"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_json_all_42_populated", prMode: "populated", args: []string{"pr", "list", "--json", allPRListJSON}, wantCode: 0, compareErrs: true},
		{name: "pr_list_json_all_42_empty_fields", prMode: "empty", args: []string{"pr", "list", "--json", allPRListJSON}, wantCode: 0, compareErrs: true},
		{name: "pr_list_json_empty_array", prMode: "list_empty", args: []string{"pr", "list", "--json", "number,title"}, wantCode: 0, compareErrs: true},

		{name: "pr_checks_all_pass_pipe", checksMode: "all_pass", args: []string{"pr", "checks", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_checks_pending_exit_8_pipe", checksMode: "", args: []string{"pr", "checks", "42"}, wantCode: 8, compareErrs: true},
		{name: "pr_checks_failed_dedup_pipe", checksMode: "has_fail", args: []string{"pr", "checks", "42"}, wantCode: 1, compareErrs: true},
		{name: "pr_checks_cancelled_only_pipe", checksMode: "cancelled_only", args: []string{"pr", "checks", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_checks_dup_status_context_pipe", checksMode: "dup_context_newest_first", args: []string{"pr", "checks", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_checks_empty_fails", checksMode: "empty", args: []string{"pr", "checks", "42"}, wantCode: 1, compareErrs: true},

		{name: "pr_diff_unified_pipe", prMode: "populated", args: []string{"pr", "diff", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_diff_quoted_paths_pipe", prMode: "quoted_paths", args: []string{"pr", "diff", "42"}, wantCode: 0, compareErrs: true},
		{name: "pr_diff_color_always_pipe", prMode: "populated", args: []string{"pr", "diff", "42", "--color", "always"}, wantCode: 0, compareErrs: true},
		{name: "pr_diff_color_never_pipe", prMode: "populated", args: []string{"pr", "diff", "42", "--color=never"}, wantCode: 0, compareErrs: true},
		{name: "pr_diff_name_only", prMode: "populated", args: []string{"pr", "diff", "42", "--name-only"}, wantCode: 0, compareErrs: true},
		{name: "pr_diff_name_only_quoted_paths", prMode: "quoted_paths", args: []string{"pr", "diff", "42", "--name-only"}, wantCode: 0, compareErrs: true},
		{name: "pr_diff_escape_refused_pipe", prMode: "escape_diff", args: []string{"pr", "diff", "42"}, wantCode: 1, compareErrs: true},
		{name: "pr_diff_escape_allowed_pipe", prMode: "escape_diff", args: []string{"pr", "diff", "42", "--allow-escape-sequences"}, wantCode: 0, compareErrs: true},
		{name: "pr_diff_escape_allowed_false_refused_pipe", prMode: "escape_diff", args: []string{"pr", "diff", "42", "--allow-escape-sequences=false"}, wantCode: 1, compareErrs: true},
		{name: "pr_diff_escape_allowed_name_only_pipe", prMode: "escape_diff", args: []string{"pr", "diff", "42", "--allow-escape-sequences", "--name-only"}, wantCode: 0, compareErrs: true},
		{name: "pr_diff_escape_allowed_color_always_pipe", prMode: "escape_diff", args: []string{"pr", "diff", "42", "--allow-escape-sequences", "--color", "always"}, wantCode: 0, compareErrs: true},
		{name: "pr_diff_escape_color_always_pipe", prMode: "escape_diff", args: []string{"pr", "diff", "42", "--color", "always"}, wantCode: 0, compareErrs: true},
		{name: "pr_diff_escape_invalid_utf8_color_always_pipe", prMode: "escape_invalid_utf8_diff", args: []string{"pr", "diff", "42", "--color", "always"}, wantCode: 1, compareErrs: true},
		{name: "pr_diff_escape_invalid_utf8_allowed_pipe", prMode: "escape_invalid_utf8_diff", args: []string{"pr", "diff", "42", "--allow-escape-sequences"}, wantCode: 0, compareErrs: true},

		{name: "pr_ready_draft_to_ready", prMode: "draft", args: []string{"pr", "ready", "42"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_ready_already_ready", prMode: "populated", args: []string{"pr", "ready", "42"}, wantCode: 0, wantWrites: 0, compareErrs: true},
		{name: "pr_ready_undo_to_draft", prMode: "populated", args: []string{"pr", "ready", "42", "--undo"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_ready_undo_already_draft", prMode: "draft", args: []string{"pr", "ready", "42", "--undo"}, wantCode: 0, wantWrites: 0, compareErrs: true},
		{name: "pr_ready_closed_fails", prMode: "closed", args: []string{"pr", "ready", "42"}, wantCode: 1, wantWrites: 0, compareErrs: true},

		{name: "issue_list_open_pipe", issueMode: "populated", args: []string{"issue", "list"}, wantCode: 0, compareErrs: true},
		{name: "issue_ls_alias_closed", issueMode: "closed", args: []string{"issue", "ls", "-s", "closed", "-l", "bug,Alpha", "-L", "5"}, wantCode: 0, compareErrs: true},
		{name: "issue_list_closed_uppercase", issueMode: "closed", args: []string{"issue", "list", "--state", "CLOSED"}, wantCode: 0, compareErrs: true},
		{name: "issue_list_milestone_number_and_search", issueMode: "populated", args: []string{"issue", "list", "-m", "5", "-A", "alice", "-a", "zoe", "--mention", "bob", "-S", "crash"}, wantCode: 0, compareErrs: true},
		{name: "issue_list_milestone_title", issueMode: "populated", args: []string{"issue", "list", "--milestone", "v1.0"}, wantCode: 0, compareErrs: true},
		{name: "issue_list_empty_pipe", issueMode: "list_empty", args: []string{"issue", "list"}, wantCode: 0, compareErrs: true},
		{name: "issue_list_json_all_17", issueMode: "populated", args: []string{"issue", "list", "--json", allIssueJSON}, wantCode: 0, compareErrs: true},
		{name: "issue_list_json_empty_array", issueMode: "list_empty", args: []string{"issue", "list", "--json", "number,title"}, wantCode: 0, compareErrs: true},

		{name: "run_view_summary_failed_pipe", runsMode: "populated", args: []string{"run", "view", "100"}, wantCode: 0, compareErrs: true},
		{name: "run_view_summary_verbose_pipe", runsMode: "populated", args: []string{"run", "view", "100", "--verbose"}, wantCode: 0, compareErrs: true},
		{name: "run_view_summary_success_pipe", runsMode: "success", args: []string{"run", "view", "100"}, wantCode: 0, compareErrs: true},
		{name: "run_view_exit_status_failed", runsMode: "populated", args: []string{"run", "view", "100", "--exit-status"}, wantCode: 1, compareErrs: true},
		{name: "run_view_exit_status_success", runsMode: "success", args: []string{"run", "view", "100", "--exit-status"}, wantCode: 0, compareErrs: true},
		{name: "run_view_attempt_2", runsMode: "populated", args: []string{"run", "view", "100", "--attempt", "2"}, wantCode: 0, compareErrs: true},
		{name: "run_view_single_job_202", runsMode: "populated", args: []string{"run", "view", "--job", "202"}, wantCode: 0, compareErrs: true},
		// A token without Checks read access (any fine-grained token):
		// gh notes the refused annotations instead of failing.
		{name: "run_view_annotations_forbidden", runsMode: "populated", checksMode: "forbidden", args: []string{"run", "view", "100"}, wantCode: 0, compareErrs: true},
		{name: "run_view_job_annotations_forbidden", runsMode: "populated", checksMode: "forbidden", args: []string{"run", "view", "--job", "202"}, wantCode: 0, compareErrs: true},
		{name: "run_view_both_run_and_job_warning_pipe", runsMode: "populated", args: []string{"run", "view", "100", "--job", "202"}, wantCode: 0, compareErrs: true},
		{name: "run_view_workflow_file_failure", runsMode: "workflow_fail", args: []string{"run", "view", "100"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_all_steps", runsMode: "populated", args: []string{"run", "view", "100", "--log"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_failed_only", runsMode: "populated", args: []string{"run", "view", "100", "--log-failed"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_single_job", runsMode: "populated", args: []string{"run", "view", "--job", "202", "--log"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_attempt_2", runsMode: "populated", args: []string{"run", "view", "100", "--attempt", "2", "--log-failed"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_in_progress_run_err", runsMode: "in_progress", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		// GitHub drops per-step log files about an hour after a run ends;
		// gh then prints each job's whole log under UNKNOWN STEP.
		{name: "run_view_log_aged_archive", runsMode: "populated", logArchive: "aged", args: []string{"run", "view", "100", "--log"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_failed_aged_archive", runsMode: "populated", logArchive: "aged", args: []string{"run", "view", "100", "--log-failed"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_job_aged_archive", runsMode: "populated", logArchive: "aged", args: []string{"run", "view", "--job", "202", "--log"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_failed_job_aged_archive", runsMode: "populated", logArchive: "aged", args: []string{"run", "view", "--job", "202", "--log-failed"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_success_aged_archive", runsMode: "success", logArchive: "aged", args: []string{"run", "view", "100", "--log"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_failed_success_aged_archive", runsMode: "success", logArchive: "aged", args: []string{"run", "view", "100", "--log-failed"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_mixed_archive", runsMode: "populated", logArchive: "mixed", args: []string{"run", "view", "100", "--log"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_failed_mixed_archive", runsMode: "populated", logArchive: "mixed", args: []string{"run", "view", "100", "--log-failed"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_missing_job_archive", runsMode: "populated", logArchive: "missing_job", args: []string{"run", "view", "100", "--log"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_failed_missing_job_archive", runsMode: "populated", logArchive: "missing_job", args: []string{"run", "view", "100", "--log-failed"}, wantCode: 0, compareErrs: true},
		// gh prints a log up to an invalid UTF-8 byte, then fails.
		{name: "run_view_log_invalid_utf8", runsMode: "populated", logArchive: "invalid_utf8", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_failed_invalid_utf8_long", runsMode: "populated", logArchive: "invalid_utf8_long", args: []string{"run", "view", "100", "--log-failed"}, wantCode: 1, compareErrs: true},
		// gh's 4096-byte transform buffer: a remainder of exactly 4096
		// bytes from the invalid byte on still fits it if the source
		// reports its end with its last bytes (a deflated zip entry, a job
		// log from the HTTP/1.1 log storage), not if it reports it only
		// after them (a stored entry, a deflated one of 32 KiB, a diff
		// from api.github.com over HTTP/2).
		{name: "run_view_log_invalid_utf8_4095", runsMode: "populated", logArchive: "invalid_utf8_4095", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_invalid_utf8_4096", runsMode: "populated", logArchive: "invalid_utf8_4096", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_job_invalid_utf8_4096", runsMode: "populated", logArchive: "invalid_utf8_4096", args: []string{"run", "view", "--job", "202", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_invalid_utf8_4097", runsMode: "populated", logArchive: "invalid_utf8_4097", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_invalid_utf8_4096_stored", runsMode: "populated", logArchive: "invalid_utf8_4096_stored", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_invalid_utf8_4096_window", runsMode: "populated", logArchive: "invalid_utf8_4096_window", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_job_log_invalid_utf8_4095", runsMode: "populated", logArchive: "job_log_invalid_utf8_4095", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_job_log_invalid_utf8_4096", runsMode: "populated", logArchive: "job_log_invalid_utf8_4096", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_job_log_invalid_utf8_4097", runsMode: "populated", logArchive: "job_log_invalid_utf8_4097", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		{name: "pr_diff_color_invalid_utf8_4095", prMode: "invalid_utf8_diff_4095", args: []string{"pr", "diff", "42", "--color", "always"}, wantCode: 1, compareErrs: true},
		{name: "pr_diff_color_invalid_utf8_4096", prMode: "invalid_utf8_diff_4096", args: []string{"pr", "diff", "42", "--color", "always"}, wantCode: 1, compareErrs: true},
		{name: "pr_diff_color_invalid_utf8_4097", prMode: "invalid_utf8_diff_4097", args: []string{"pr", "diff", "42", "--color", "always"}, wantCode: 1, compareErrs: true},
		// gh prints the logs before one it cannot read, then fails.
		{name: "run_view_log_job_log_404", runsMode: "populated", logArchive: "unit_log_404", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_failed_job_log_404", runsMode: "populated", logArchive: "unit_log_404", args: []string{"run", "view", "100", "--log-failed"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_job_log_storage_404", runsMode: "populated", logArchive: "unit_log_storage_404", args: []string{"run", "view", "100", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_failed_job_log_storage_404", runsMode: "populated", logArchive: "unit_log_storage_404", args: []string{"run", "view", "100", "--log-failed"}, wantCode: 1, compareErrs: true},
		{name: "run_view_log_job_log_500", runsMode: "populated", logArchive: "unit_log_500", args: []string{"run", "view", "100", "--log"}, wantCode: 1},
		// gh prints GitHub's message; bx gh the rate limit with GitHub's wait.
		{name: "run_view_log_job_log_429", runsMode: "populated", logArchive: "unit_log_429", args: []string{"run", "view", "100", "--log"}, wantCode: 1,
			oracleErrHas: "HTTP 429", gwErrHas: "(429 rate_limited): rate limit exceeded; retry later (retry after 42s)"},
		// Job and step names as gh's API transport reads them.
		{name: "run_view_log_control_names", runsMode: "populated", logArchive: "control_names", args: []string{"run", "view", "100", "--log"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_job_control_names", runsMode: "populated", logArchive: "control_names", args: []string{"run", "view", "--job", "202", "--log"}, wantCode: 0, compareErrs: true},
		{name: "run_view_log_expired_err", runsMode: "populated", logArchive: "expired", args: []string{"run", "view", "100", "--log"}, wantCode: 1},
		{name: "run_view_log_job_expired_err", runsMode: "populated", logArchive: "expired", args: []string{"run", "view", "--job", "202", "--log"}, wantCode: 1},
		{name: "run_view_log_in_progress_job_err", runsMode: "job_in_progress", args: []string{"run", "view", "--job", "202", "--log"}, wantCode: 1, compareErrs: true},
		{name: "run_view_json_all_16", runsMode: "populated", args: []string{"run", "view", "100", "--json", allRunViewJSON}, wantCode: 0, compareErrs: true},
		{name: "run_view_json_metadata_only", runsMode: "populated", args: []string{"run", "view", "100", "--json", "databaseId,status,conclusion,url"}, wantCode: 0, compareErrs: true},

		{name: "run_watch_already_completed_pipe", runsMode: "populated", args: []string{"run", "watch", "100"}, wantCode: 0, compareErrs: true},
		{name: "run_watch_already_completed_exit_status_fail", runsMode: "populated", args: []string{"run", "watch", "100", "--exit-status"}, wantCode: 1, compareErrs: true},
		{name: "run_watch_polls_to_completion_pipe", runsMode: "populated", args: []string{"run", "watch", "105", "-i", "1"}, wantCode: 0, compareErrs: true},
		// gh notes refused annotations in each watch frame too.
		{name: "run_watch_annotations_forbidden_pipe", runsMode: "populated", checksMode: "forbidden", args: []string{"run", "watch", "105", "-i", "1"}, wantCode: 0, compareErrs: true},
		{name: "run_watch_polls_to_failure_exit_status", runsMode: "watch_fail", args: []string{"run", "watch", "105", "-i", "1", "--exit-status"}, wantCode: 1, compareErrs: true},

		{name: "repo_view_inferred_pipe", repoMode: "populated", args: []string{"repo", "view"}, wantCode: 0, compareErrs: true},
		{name: "repo_view_inferred_ignores_invalid_GH_REPO", repoMode: "populated", extraEnv: []string{"GH_REPO=HTTPS://github.com/Acme/widgets"}, args: []string{"repo", "view"}, wantCode: 0, compareErrs: true},
		{name: "repo_view_readme_md_pipe", repoMode: "readme_md", args: []string{"repo", "view", "Acme/widgets"}, wantCode: 0, compareErrs: true},
		{name: "repo_view_readme_percent_pipe", repoMode: "readme_percent", args: []string{"repo", "view", "Acme/widgets"}, wantCode: 0, compareErrs: true},
		{name: "repo_view_explicit_arg_and_branch", repoMode: "populated", args: []string{"repo", "view", "Acme/widgets", "-b", "main"}, wantCode: 0, compareErrs: true},
		{name: "repo_view_no_readme_pipe", repoMode: "no_readme", args: []string{"repo", "view", "Acme/widgets"}, wantCode: 0, compareErrs: true},
		{name: "repo_view_mixed_case_selector_preserves_arg", repoMode: "populated", args: []string{"repo", "view", "acme/WIDGETS"}, wantCode: 0, compareErrs: true},
		{name: "repo_view_mixed_case_https_url_preserves_arg", repoMode: "populated", args: []string{"repo", "view", "https://github.com/acme/WIDGETS.git"}, wantCode: 0, compareErrs: true},
		{name: "repo_view_mixed_case_json_canonical_nameWithOwner", repoMode: "populated", args: []string{"repo", "view", "acme/WIDGETS", "--json", "nameWithOwner"}, wantCode: 0, compareErrs: true},
		{name: "repo_view_json_all_16_populated", repoMode: "populated", args: []string{"repo", "view", "Acme/widgets", "--json", allRepoViewJSON}, wantCode: 0, compareErrs: true},
		{name: "repo_view_json_all_16_empty_nulls", repoMode: "empty", args: []string{"repo", "view", "Acme/widgets", "--json", allRepoViewJSON}, wantCode: 0, compareErrs: true},

		// Repeated flags, enum/case variants, NilBoolFlag, and Cobra interspersed flags across issue/pr/run commands.
		{name: "issue_list_repeated_state_open_then_closed", issueMode: "closed", args: []string{"issue", "list", "--state", "OPEN", "--state", "CLOSED"}, wantCode: 0, compareErrs: true},
		{name: "issue_list_repeated_limit_1_then_2", issueMode: "list_many", args: []string{"issue", "list", "-L", "1", "-L", "2"}, wantCode: 0, compareErrs: true},
		{name: "issue_list_repeated_search", issueMode: "populated", args: []string{"issue", "list", "--search", "first", "--search", "crash"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_repeated_state_closed_then_merged", prMode: "merged", args: []string{"pr", "list", "--state", "CLOSED", "--state", "MERGED"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_repeated_draft_true_then_false", prMode: "populated", args: []string{"pr", "list", "--draft=true", "--draft=false"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_repeated_draft_false_then_bare_draft", prMode: "draft", args: []string{"pr", "list", "--draft=false", "--draft"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_repeated_limit_hex_then_decimal", prMode: "list_many", args: []string{"pr", "list", "-L", "0x1", "-L", "2"}, wantCode: 0, compareErrs: true},
		{name: "pr_list_interspersed_flag_before_subcommand", prMode: "merged", args: []string{"pr", "--state", "MERGED", "list"}, wantCode: 0, compareErrs: true},
		{name: "pr_merge_repeated_merge_false_then_squash", prMode: "populated", args: []string{"pr", "merge", "42", "--merge", "--merge=false", "--squash"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_merge_repeated_squash_twice", prMode: "populated", args: []string{"pr", "merge", "42", "--squash", "--squash"}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_merge_repeated_match_head_bad_then_valid", prMode: "populated", args: []string{"pr", "merge", "42", "--squash", "--match-head-commit", "badsha", "--match-head-commit", testGHHeadSHA}, wantCode: 0, wantWrites: 1, compareErrs: true},
		{name: "pr_diff_repeated_color_upper_then_lower_always", prMode: "populated", args: []string{"pr", "diff", "42", "--color", "ALWAYS", "--color", "always"}, wantCode: 0, compareErrs: true},
		{name: "pr_diff_repeated_color_always_then_never", prMode: "populated", args: []string{"pr", "diff", "42", "--color=always", "--color=never"}, wantCode: 0, compareErrs: true},
		{name: "run_list_repeated_status_queued_then_upper_FAILURE", runsMode: "populated", args: []string{"run", "list", "-s", "QUEUED", "-s", "FAILURE"}, wantCode: 0, compareErrs: true},
		{name: "run_list_repeated_limit_1_then_0x2", runsMode: "populated", args: []string{"run", "list", "-L", "1", "-L", "0x2"}, wantCode: 0, compareErrs: true},
		{name: "run_view_repeated_attempt_1_then_2", runsMode: "populated", args: []string{"run", "view", "100", "--attempt", "1", "--attempt", "2"}, wantCode: 0, compareErrs: true},
		{name: "run_view_hex_attempt_0x2", runsMode: "populated", args: []string{"run", "view", "100", "-a", "0x2"}, wantCode: 0, compareErrs: true},
		{name: "run_view_repeated_verbose_true_then_false", runsMode: "populated", args: []string{"run", "view", "100", "--verbose", "--verbose=false"}, wantCode: 0, compareErrs: true},
		{name: "run_watch_repeated_interval_9_then_1", runsMode: "populated", args: []string{"run", "watch", "105", "-i", "9", "-i", "1"}, wantCode: 0, compareErrs: true},
		{name: "run_watch_max_valid_duration_completed", runsMode: "populated", args: []string{"run", "watch", "100", "-i=9223372036"}, wantCode: 0, compareErrs: true},
		{name: "run_watch_repeated_overflow_then_valid_interval", runsMode: "populated", args: []string{"run", "watch", "105", "-i=9223372037", "-i=1"}, wantCode: 0, compareErrs: true},
		{name: "run_watch_repeated_exit_status_true_then_false", runsMode: "populated", args: []string{"run", "watch", "100", "--exit-status", "--exit-status=false"}, wantCode: 0, compareErrs: true},

		// Exact gh-accepted github.com repository selector spellings stay Bxtion-routed.
		{name: "selector_gateway_upper_host_flag", prMode: "populated", args: []string{"pr", "view", "42", "-R", "GITHUB.COM/Acme/widgets"}, wantCode: 0, compareErrs: true},
		{name: "selector_gateway_upper_host_https", prMode: "populated", args: []string{"pr", "view", "42", "-R", "https://GITHUB.COM/Acme/widgets"}, wantCode: 0, compareErrs: true},
		{name: "selector_gateway_https_trailing_slash", prMode: "populated", args: []string{"pr", "view", "42", "-R", "https://github.com/Acme/widgets/"}, wantCode: 0, compareErrs: true},
		{name: "selector_gateway_https_dot_git_slash", prMode: "populated", args: []string{"pr", "view", "42", "-R", "https://github.com/Acme/widgets.git/"}, wantCode: 0, compareErrs: true},
		{name: "selector_gateway_scp_git", prMode: "populated", args: []string{"pr", "view", "42", "-R", "git@github.com:Acme/widgets.git"}, wantCode: 0, compareErrs: true},
		{name: "selector_gateway_ssh_port_git", prMode: "populated", args: []string{"pr", "view", "42", "-R", "ssh://git@github.com:22/Acme/widgets.git"}, wantCode: 0, compareErrs: true},
		{name: "selector_gateway_repo_view_https_slash", repoMode: "populated", args: []string{"repo", "view", "https://GITHUB.COM/Acme/widgets/"}, wantCode: 0, compareErrs: true},

		// TTY-only paging/color/styling env vars have no effect in pipe mode and stay Bxtion-routed.
		{name: "pipe_env_pager_cat", prMode: "populated", extraEnv: []string{"PAGER=cat"}, args: []string{"pr", "list"}, wantCode: 0, compareErrs: true},
		{name: "pipe_env_pager_less", prMode: "populated", extraEnv: []string{"PAGER=less", "GH_PAGER=less"}, args: []string{"pr", "list"}, wantCode: 0, compareErrs: true},
		{name: "pipe_env_no_color_1", prMode: "populated", extraEnv: []string{"NO_COLOR=1"}, args: []string{"pr", "list"}, wantCode: 0, compareErrs: true},
		{name: "pipe_env_no_color_empty", prMode: "populated", extraEnv: []string{"NO_COLOR="}, args: []string{"pr", "list", "--json", "number,title"}, wantCode: 0, compareErrs: true},
		{name: "pipe_env_clicolor_zero", prMode: "populated", extraEnv: []string{"CLICOLOR=0"}, args: []string{"pr", "list"}, wantCode: 0, compareErrs: true},
		{name: "pipe_env_colorterm_truecolor", issueMode: "populated", extraEnv: []string{"COLORTERM=truecolor"}, args: []string{"issue", "list"}, wantCode: 0, compareErrs: true},
		{name: "pipe_env_term_dumb", prMode: "populated", extraEnv: []string{"TERM=dumb"}, args: []string{"pr", "list"}, wantCode: 0, compareErrs: true},
		{name: "pipe_env_glamour_style", repoMode: "readme_md", extraEnv: []string{"GLAMOUR_STYLE=dark"}, args: []string{"repo", "view", "Acme/widgets"}, wantCode: 0, compareErrs: true},
		{name: "pipe_env_spinner_accessible_24bit", runsMode: "populated", extraEnv: []string{
			"GH_SPINNER_DISABLED=1", "GH_ACCESSIBLE_PROMPTS=1", "ACCESSIBLE_PROMPTS=1", "TERM=xterm-24bit",
		}, args: []string{"run", "view", "100"}, wantCode: 0, compareErrs: true},
		{name: "pipe_env_agent_harness_bundle", prMode: "populated", extraEnv: []string{
			"PAGER=cat", "GH_PAGER=", "NO_COLOR=1", "CLICOLOR=0", "COLORTERM=truecolor",
			"TERM=dumb", "GLAMOUR_STYLE=dark", "GH_PROMPT_DISABLED=1",
			"GH_SPINNER_DISABLED=1", "GH_ACCESSIBLE_PROMPTS=1", "ACCESSIBLE_PROMPTS=1",
			"GH_NO_UPDATE_NOTIFIER=1", "FORCE_COLOR=1",
		}, args: []string{"pr", "view", "42"}, wantCode: 0, compareErrs: true},

		// Offline local repo-discovery failures: both exit 1 with empty stdout, non-empty stderr, 0 writes, and 0 Bxtion hits.
		{
			name:       "err_repo_local_path_only_with_gh_resolved",
			remoteName: "origin", remoteURL: "../local-backup",
			gitSetup: [][]string{{"config", "remote.origin.gh-resolved", "Acme/widgets"}},
			args:     []string{"issue", "view", "7"}, wantCode: 1, wantWrites: 0, wantLocalErr: true,
		},
		{
			name:     "err_repo_malformed_gh_resolved",
			gitSetup: [][]string{{"config", "remote.origin.gh-resolved", "not_a_valid_repo"}},
			args:     []string{"issue", "view", "7"}, wantCode: 1, wantWrites: 0, wantLocalErr: true,
		},
	}

	if terminals {
		cases = nil
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			remName := tc.remoteName
			if remName == "" {
				remName = "origin"
			}
			remURL := tc.remoteURL
			if remURL == "" {
				remURL = "https://github.com/Acme/widgets.git"
			}
			configureState := func() {
				st.mu.Lock()
				st.prMode = "populated"
				if tc.prMode != "" {
					st.prMode = tc.prMode
				}
				st.issueMode = "populated"
				if tc.issueMode != "" {
					st.issueMode = tc.issueMode
				}
				st.runsMode = "populated"
				if tc.runsMode != "" {
					st.runsMode = tc.runsMode
				}
				st.checksMode = tc.checksMode
				st.rerunMode = tc.rerunMode
				st.repoMode = tc.repoMode
				st.projectsMode = tc.projectsMode
				st.logArchive = tc.logArchive
				// gh caches a run's log archive in ~/.cache/gh by run ID and
				// start time; gw keeps no cache, so every case starts cold.
				if err := os.RemoveAll(filepath.Join(homeOracle, ".cache", "gh")); err != nil {
					t.Fatal(err)
				}
				st.multiPage = tc.multiPage
				st.mu.Unlock()
				st.resetCounters()
			}

			// 1. Run pinned `gh 2.107.0` oracle at `twinPath`.
			resetTwinWorkspace(remName, remURL, tc.cleanTree, tc.gitSetup)
			configureState()
			oracleRes := runCapturedSubprocess(t, twinPath, oracleEnv(tc.extraEnv...), tc.stdin, ghOracle, tc.args...)
			oracleRes.writes = st.writes.Load()
			st.mu.Lock()
			oracleCloseReason := st.lastCloseReason
			oracleMergeMethod := st.lastMergeMethod
			oracleRunsStatus := st.lastRunsStatus
			oracleReview := reviewSummary(st.lastReviewedPR)
			st.lastReviewedPR = nil
			st.mu.Unlock()

			// 2. Reset `twinPath` at the exact same visible directory path and run `bx gh`.
			resetTwinWorkspace(remName, remURL, tc.cleanTree, tc.gitSetup)
			configureState()
			gwHitsBefore := h.gatewayHits.Load()
			gwRes := runCapturedSubprocess(t, twinPath, gwEnv(tc.extraEnv...), tc.stdin, gwBin, append([]string{"gh"}, tc.args...)...)
			gwRes.writes = st.writes.Load()
			gwHitsDelta := h.gatewayHits.Load() - gwHitsBefore
			st.mu.Lock()
			gwCloseReason := st.lastCloseReason
			gwMergeMethod := st.lastMergeMethod
			gwRunsStatus, gwRunsQuery := st.lastRunsStatus, st.lastRunsQuery
			gwReview := reviewSummary(st.lastReviewedPR)
			st.lastReviewedPR = nil
			st.mu.Unlock()

			if oracleRes.signaled || gwRes.signaled {
				t.Fatalf("unexpected signal termination: oracle=%v gw=%v", oracleRes.signaled, gwRes.signaled)
			}
			if tc.wantLocalErr && gwHitsDelta != 0 {
				t.Fatalf("expected 0 Bxtion requests on local error, got %d", gwHitsDelta)
			}
			if !tc.wantLocalErr && gwHitsDelta == 0 {
				t.Fatalf("expected Bxtion request, got 0")
			}
			if oracleRes.code != tc.wantCode || gwRes.code != oracleRes.code {
				t.Fatalf("exit code mismatch: got gw=%d, oracle=%d, want=%d\ngw stderr: %q\noracle stderr: %q",
					gwRes.code, oracleRes.code, tc.wantCode, gwRes.stderr, oracleRes.stderr)
			}
			if !bytes.Equal(gwRes.stdout, oracleRes.stdout) {
				t.Fatalf("stdout mismatch:\n  gw (%dB):     %q\n  oracle (%dB): %q",
					len(gwRes.stdout), gwRes.stdout, len(oracleRes.stdout), oracleRes.stdout)
			}
			if len(tc.args) >= 3 && slices.Equal(tc.args[:3], []string{"run", "watch", "105"}) &&
				!bytes.Contains(gwRes.stdout, []byte("Refreshing run status")) {
				t.Fatal("run 105 must start in progress and be polled")
			}
			if tc.compareErrs && !bytes.Equal(gwRes.stderr, oracleRes.stderr) {
				t.Fatalf("stderr mismatch:\n  gw:     %q\n  oracle: %q", gwRes.stderr, oracleRes.stderr)
			}
			if tc.ghFlagErr {
				requireGHFlagErrMessage(t, gwRes.stderr, oracleRes.stderr)
			}
			if !tc.compareErrs && (len(gwRes.stderr) == 0) != (len(oracleRes.stderr) == 0) {
				t.Fatalf("stderr presence mismatch: gw=%q oracle=%q", gwRes.stderr, oracleRes.stderr)
			}
			if !bytes.Contains(oracleRes.stderr, []byte(tc.oracleErrHas)) || !bytes.Contains(gwRes.stderr, []byte(tc.gwErrHas)) {
				t.Fatalf("stderr content mismatch:\n  gw:     %q, want it to contain %q\n  oracle: %q, want it to contain %q", gwRes.stderr, tc.gwErrHas, oracleRes.stderr, tc.oracleErrHas)
			}
			if tc.stdin != nil && gwRes.stdinRead != oracleRes.stdinRead {
				t.Fatalf("stdin bytes consumed mismatch: gw=%d oracle=%d", gwRes.stdinRead, oracleRes.stdinRead)
			}
			if gwRes.writes != tc.wantWrites || oracleRes.writes != tc.wantWrites {
				t.Fatalf("upstream mutation count mismatch: gw=%d oracle=%d want=%d", gwRes.writes, oracleRes.writes, tc.wantWrites)
			}
			if gwCloseReason != oracleCloseReason || (tc.wantCloseReason != "" && gwCloseReason != tc.wantCloseReason) {
				t.Fatalf("issue close reason mismatch: gw=%q oracle=%q want=%q", gwCloseReason, oracleCloseReason, tc.wantCloseReason)
			}
			if gwReview != oracleReview {
				t.Fatalf("PR review event|body mismatch: gw=%q oracle=%q", gwReview, oracleReview)
			}
			if gwMergeMethod != oracleMergeMethod {
				t.Fatalf("PR merge method mismatch: gw=%q oracle=%q", gwMergeMethod, oracleMergeMethod)
			}
			if gwRunsStatus != oracleRunsStatus {
				t.Fatalf("run list status query param mismatch: gw=%q oracle=%q", gwRunsStatus, oracleRunsStatus)
			}
			if tc.wantRunsBranch != "" {
				query, err := url.ParseQuery(gwRunsQuery)
				if err != nil || query.Get("branch") != tc.wantRunsBranch {
					t.Fatalf("run list branch query param = %q, want %q (parse error: %v)", query.Get("branch"), tc.wantRunsBranch, err)
				}
			}
		})
	}

	if !terminals {
		if _, err := os.Stat(poisonMarker); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("real/PATH gh binary was executed during oracle suite")
		}
		return
	}

	// Controlling PTY with GH_PROMPT_DISABLED=1 on a non-prompting command:
	// GH_PROMPT_DISABLED does not change behaviour, so it stays Bxtion-routed
	// without invoking PATH/gh.
	t.Run("controlling_pty_prompt_disabled_non_prompting", func(t *testing.T) {
		resetTwinWorkspace("origin", "https://github.com/Acme/widgets.git", false, nil)
		st.mu.Lock()
		st.prMode = "populated"
		st.runsMode = "populated"
		st.multiPage = false
		st.mu.Unlock()
		st.resetCounters()

		ptm, pts, err := openTestPTY()
		if err != nil {
			t.Fatalf("openTestPTY: %v", err)
		}
		defer ptm.Close()

		ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, gwBin, "gh", "run", "view", "100")
		cmd.Dir = twinPath
		cmd.Env = gwEnv("TERM=xterm-256color", "GH_PROMPT_DISABLED=1")
		cmd.Stdin = pts
		cmd.Stdout = pts
		var stderrPipe bytes.Buffer
		cmd.Stderr = &stderrPipe
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}

		if termios, tErr := unix.IoctlGetTermios(int(pts.Fd()), ioctlReadTermios); tErr == nil {
			termios.Oflag &^= unix.ONLCR
			_ = unix.IoctlSetTermios(int(pts.Fd()), ioctlWriteTermios, termios)
		}

		if err := cmd.Start(); err != nil {
			_ = pts.Close()
			t.Fatalf("start PTY bx gh: %v", err)
		}
		_ = pts.Close()
		ptyOut := serveTestTerminal(ptm, testTermDarkBackground)
		if err := cmd.Wait(); err != nil {
			t.Fatalf("PTY bx gh run view failed: %v (stderr=%q)", err, stderrPipe.String())
		}
		if len(ptyOut) == 0 || stderrPipe.Len() != 0 {
			t.Fatalf("unexpected PTY run view output: out=%q err=%q", ptyOut, stderrPipe.String())
		}
	})

	// Paired PTY TTY oracle comparisons across all TTY-aware commands (both full
	// ANSI color `TERM=xterm-256color` and `NO_COLOR=1`).
	t.Run("paired_pty_tty_oracle", func(t *testing.T) {
		// runOnPTY runs bin on a fresh PTY whose terminal answers gh's
		// background query with background.
		// runOnPTYOpts runs bin on a fresh PTY; with stderrOnPTY its stderr
		// goes to the PTY too, so both streams are terminals.
		runOnPTYOpts := func(background string, stderrOnPTY bool, dir string, env []string, bin string, args ...string) (int, []byte, []byte) {
			t.Helper()
			ptm, pts, err := openTestPTY()
			if err != nil {
				t.Fatalf("openTestPTY: %v", err)
			}
			defer ptm.Close()

			_ = unix.IoctlSetWinsize(int(pts.Fd()), unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 80})
			if termios, tErr := unix.IoctlGetTermios(int(pts.Fd()), ioctlReadTermios); tErr == nil {
				termios.Oflag &^= unix.ONLCR
				_ = unix.IoctlSetTermios(int(pts.Fd()), ioctlWriteTermios, termios)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, bin, args...)
			cmd.Dir = dir
			cmd.Env = env
			cmd.Stdin = pts
			cmd.Stdout = pts
			var errBuf bytes.Buffer
			cmd.Stderr = &errBuf
			if stderrOnPTY {
				cmd.Stderr = pts
			}
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
			if err := cmd.Start(); err != nil {
				_ = pts.Close()
				t.Fatalf("start PTY %s %v: %v", bin, args, err)
			}
			_ = pts.Close()
			out := serveTestTerminal(ptm, background)
			wErr := cmd.Wait()
			code := 0
			if wErr != nil {
				var ee *exec.ExitError
				if !errors.As(wErr, &ee) {
					t.Fatalf("wait PTY %s %v: %v", bin, args, wErr)
				}
				code = ee.ExitCode()
			}
			return code, out, errBuf.Bytes()
		}
		runOnPTYWith := func(background, dir string, env []string, bin string, args ...string) (int, []byte, []byte) {
			t.Helper()
			return runOnPTYOpts(background, false, dir, env, bin, args...)
		}
		runOnPTY := func(dir string, env []string, bin string, args ...string) (int, []byte, []byte) {
			t.Helper()
			return runOnPTYWith(testTermDarkBackground, dir, env, bin, args...)
		}

		ttyCases := []struct {
			name       string
			prMode     string
			issueMode  string
			runsMode   string
			checksMode string
			repoMode   string
			light      bool // the terminal reports a light background
			stderrTTY  bool // stderr is the PTY too
			extraEnv   []string
			args       []string
			wantCode   int
		}{
			{name: "pr_list_tty_color", prMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "list"}, wantCode: 0},
			{name: "pr_list_tty_color_light", prMode: "populated", light: true, extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "list"}, wantCode: 0},
			{name: "issue_list_tty_color_light", issueMode: "populated", light: true, extraEnv: []string{"TERM=xterm-256color"}, args: []string{"issue", "list"}, wantCode: 0},
			{name: "run_list_tty_color_light", runsMode: "populated", light: true, extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "list"}, wantCode: 0},
			{name: "pr_checks_fail_tty_light", checksMode: "has_fail", light: true, extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "checks", "42"}, wantCode: 1},
			{name: "pr_list_limit1_of_3_tty_color", prMode: "list_many", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "list", "-L", "1"}, wantCode: 0},
			{name: "pr_list_filtered_limit1_of_3_tty_color", prMode: "list_many", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "list", "--state", "OPEN", "-L", "1"}, wantCode: 0},
			{name: "pr_list_draft_tty_color", prMode: "draft", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "list", "--draft"}, wantCode: 0},
			{name: "pr_list_draft_false_limit1_of_3_tty_color", prMode: "list_many", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "list", "--draft=false", "-L", "1"}, wantCode: 0},
			{name: "pr_list_empty_tty", prMode: "list_empty", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "list"}, wantCode: 0},
			{name: "pr_list_draft_empty_tty", prMode: "list_empty", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "list", "--draft"}, wantCode: 0},
			{name: "pr_list_draft_false_empty_tty", prMode: "list_empty", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "list", "--draft=false"}, wantCode: 0},
			{name: "issue_list_tty_color", issueMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"issue", "list"}, wantCode: 0},
			{name: "issue_list_limit1_of_3_tty_color", issueMode: "list_many", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"issue", "list", "-L", "1"}, wantCode: 0},
			{name: "issue_list_empty_tty", issueMode: "list_empty", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"issue", "list", "-l", "bug"}, wantCode: 0},
			{name: "run_list_tty_color", runsMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "list"}, wantCode: 0},
			{name: "run_list_empty_tty", runsMode: "empty", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "list"}, wantCode: 0},
			{name: "pr_checks_pass_tty", checksMode: "all_pass", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "checks", "42"}, wantCode: 0},
			{name: "pr_checks_dup_context_tty", checksMode: "dup_context_newest_first", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "checks", "42"}, wantCode: 0},
			{name: "pr_checks_pending_tty", checksMode: "", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "checks", "42"}, wantCode: 8},
			{name: "pr_checks_fail_tty", checksMode: "has_fail", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "checks", "42"}, wantCode: 1},
			{name: "pr_diff_tty_color", prMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "diff", "42"}, wantCode: 0},
			{name: "pr_diff_name_only_quoted_paths_tty", prMode: "quoted_paths", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "diff", "42", "--name-only"}, wantCode: 0},
			{name: "pr_diff_escape_allowed_uncolored_tty", prMode: "escape_diff", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "diff", "42", "--allow-escape-sequences", "--color", "never"}, wantCode: 0},
			{name: "pr_review_approve_tty_color", prMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "review", "42", "--approve"}, wantCode: 0},
			{name: "pr_review_comment_tty_color", prMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "review", "42", "--comment", "-b", "Looks good"}, wantCode: 0},
			{name: "pr_review_comment_tty_8color", prMode: "populated", extraEnv: []string{"TERM=xterm"}, args: []string{"pr", "review", "42", "--comment", "-b", "Looks good"}, wantCode: 0},
			{name: "pr_review_request_changes_tty_color", prMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "review", "42", "-r", "-b", "Needs tests"}, wantCode: 0},
			{name: "pr_review_approve_both_tty", prMode: "populated", stderrTTY: true, extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "review", "42", "--approve"}, wantCode: 0},
			{name: "pr_review_comment_both_tty", prMode: "populated", stderrTTY: true, extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "review", "42", "--comment", "-b", "Looks good"}, wantCode: 0},
			{name: "pr_review_comment_both_tty_8color", prMode: "populated", stderrTTY: true, extraEnv: []string{"TERM=xterm"}, args: []string{"pr", "review", "42", "-c", "-b", "Looks good"}, wantCode: 0},
			{name: "pr_review_request_changes_both_tty", prMode: "populated", stderrTTY: true, extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "review", "42", "-r", "-b", "Needs tests"}, wantCode: 0},
			{name: "pr_ready_tty_color", prMode: "draft", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "ready", "42"}, wantCode: 0},
			{name: "pr_ready_undo_tty_color", prMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"pr", "ready", "42", "--undo"}, wantCode: 0},
			{name: "run_view_tty_color", runsMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "view", "100"}, wantCode: 0},
			{name: "run_view_verbose_tty_color", runsMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "view", "100", "--verbose"}, wantCode: 0},
			{name: "run_view_job_tty_color", runsMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "view", "--job", "202"}, wantCode: 0},
			{name: "run_view_both_run_and_job_tty_color", runsMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "view", "100", "--job", "202"}, wantCode: 0},
			{name: "run_view_both_run_and_job_tty_no_prompt", runsMode: "populated", extraEnv: []string{"TERM=xterm-256color", "GH_PROMPT_DISABLED=1"}, args: []string{"run", "view", "100", "--job", "202"}, wantCode: 0},
			{name: "run_rerun_tty_color", runsMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "rerun", "100"}, wantCode: 0},
			{name: "run_rerun_failed_tty_color", runsMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "rerun", "100", "--failed"}, wantCode: 0},
			{name: "run_watch_completed_tty_color", runsMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "watch", "100"}, wantCode: 0},
			{name: "run_watch_live_tty_color", runsMode: "populated", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "watch", "105", "-i", "1"}, wantCode: 0},
			{name: "run_watch_live_annotations_forbidden_tty_color", runsMode: "populated", checksMode: "forbidden", extraEnv: []string{"TERM=xterm-256color"}, args: []string{"run", "watch", "105", "-i", "1"}, wantCode: 0},
		}

		for _, tc := range ttyCases {
			t.Run(tc.name, func(t *testing.T) {
				configure := func() {
					st.mu.Lock()
					st.prMode = "populated"
					if tc.prMode != "" {
						st.prMode = tc.prMode
					}
					st.issueMode = "populated"
					if tc.issueMode != "" {
						st.issueMode = tc.issueMode
					}
					st.runsMode = "populated"
					if tc.runsMode != "" {
						st.runsMode = tc.runsMode
					}
					st.checksMode = tc.checksMode
					st.repoMode = tc.repoMode
					st.multiPage = false
					st.mu.Unlock()
					st.resetCounters()
				}

				background := testTermDarkBackground
				if tc.light {
					background = testTermLightBackground
				}
				resetTwinWorkspace("origin", "https://github.com/Acme/widgets.git", true, nil)
				configure()
				oCode, oOut, oErr := runOnPTYOpts(background, tc.stderrTTY, twinPath, oracleEnv(tc.extraEnv...), ghOracle, tc.args...)

				resetTwinWorkspace("origin", "https://github.com/Acme/widgets.git", true, nil)
				configure()
				gCode, gOut, gErr := runOnPTYOpts(background, tc.stderrTTY, twinPath, gwEnv(tc.extraEnv...), gwBin, append([]string{"gh"}, tc.args...)...)

				if tc.stderrTTY {
					// gh draws a progress spinner on a terminal stderr
					// while it waits for GitHub; bx gh draws none.
					oOut = ghSpinnerFrames.ReplaceAll(oOut, nil)
				}
				if oCode != tc.wantCode || gCode != oCode {
					t.Fatalf("TTY exit code mismatch: gw=%d oracle=%d want=%d\ngw err: %q\noracle err: %q", gCode, oCode, tc.wantCode, gErr, oErr)
				}
				if !bytes.Equal(gOut, oOut) {
					t.Fatalf("TTY stdout mismatch:\n  gw (%dB):     %q\n  oracle (%dB): %q", len(gOut), gOut, len(oOut), oOut)
				}
				if len(tc.args) >= 3 && slices.Equal(tc.args[:3], []string{"run", "watch", "105"}) &&
					!bytes.Contains(gOut, []byte("Refreshing run status")) {
					t.Fatal("run 105 must start in progress and be polled")
				}
				if !bytes.Equal(gErr, oErr) {
					t.Fatalf("TTY stderr mismatch:\n  gw:     %q\n  oracle: %q", gErr, oErr)
				}
				// Table headers take their style from the reported
				// background: gh's "black+hu" on light, "white+du" on dark.
				header := "\x1b[0;2;4;37m"
				if tc.light {
					header = "\x1b[0;4;90m"
				}
				if bytes.Contains(oOut, []byte("\x1b[0;4;")) || bytes.Contains(oOut, []byte("\x1b[0;2;4;")) {
					if !bytes.Contains(gOut, []byte(header)) {
						t.Fatalf("TTY table header lacks the %s background style %q:\n%q", background, header, gOut)
					}
				}
			})
		}
		if _, err := os.Stat(poisonMarker); !errors.Is(err, os.ErrNotExist) {
			t.Fatal("real/PATH gh binary was executed during PTY oracle suite")
		}

		// Paired color-PTY oracle comparisons with real `ghOracle` in PATH for
		// native-delegated TTY rendering modes (colorized --json across all 7
		// exporters, glamour README.md/README.txt repo view, and TTY pr/issue view).
		oracleBinDir := filepath.Join(root, "oracle-path")
		if err := os.Mkdir(oracleBinDir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(ghOracle, filepath.Join(oracleBinDir, "gh")); err != nil {
			t.Fatal(err)
		}
		gwWithOracleEnv := func(extra ...string) []string {
			base := oracleEnv(extra...)
			out := make([]string, 0, len(base)+4)
			for _, kv := range base {
				if strings.HasPrefix(kv, "PATH=") {
					continue
				}
				out = append(out, kv)
			}
			out = append(out,
				"PATH="+oracleBinDir+":/usr/bin:/bin",
				gwclient.EnvDir+"="+gwStateDir,
				gwclient.EnvOrigin+"="+h.origin,
				gwclient.EnvServerCert+"="+h.pinFile,
			)
			return out
		}

		colorNativeCases := []struct {
			name     string
			repoMode string
			args     []string
		}{
			{name: "pr_list_json_color_pty", args: []string{"pr", "list", "--json", "title,number"}},
			{name: "pr_view_json_color_pty", args: []string{"pr", "view", "42", "--json", "title,number"}},
			{name: "issue_list_json_color_pty", args: []string{"issue", "list", "--json", "title,number"}},
			{name: "issue_view_json_color_pty", args: []string{"issue", "view", "7", "--json", "title,number"}},
			{name: "run_list_json_color_pty", args: []string{"run", "list", "--json", "name,databaseId"}},
			{name: "run_view_json_color_pty", args: []string{"run", "view", "100", "--json", "name,databaseId"}},
			{name: "repo_view_json_color_pty", args: []string{"repo", "view", "Acme/widgets", "--json", "name,description"}},
			{name: "repo_view_readme_txt_color_pty", repoMode: "populated", args: []string{"repo", "view", "Acme/widgets"}},
			{name: "repo_view_readme_md_color_pty", repoMode: "readme_md", args: []string{"repo", "view", "Acme/widgets"}},
			{name: "pr_view_text_color_pty", args: []string{"pr", "view", "42"}},
			{name: "issue_view_text_color_pty", args: []string{"issue", "view", "7"}},
		}
		for _, tc := range colorNativeCases {
			t.Run(tc.name, func(t *testing.T) {
				st.mu.Lock()
				st.prMode = "populated"
				st.issueMode = "populated"
				st.runsMode = "populated"
				st.checksMode = ""
				st.repoMode = tc.repoMode
				st.multiPage = false
				st.mu.Unlock()

				extra := []string{"TERM=xterm-256color", "GLAMOUR_STYLE=dark"}
				resetTwinWorkspace("origin", "https://github.com/Acme/widgets.git", true, nil)
				oCode, oOut, oErr := runOnPTY(twinPath, oracleEnv(extra...), ghOracle, tc.args...)
				resetTwinWorkspace("origin", "https://github.com/Acme/widgets.git", true, nil)
				gCode, gOut, gErr := runOnPTY(twinPath, gwWithOracleEnv(extra...), gwBin, append([]string{"gh"}, tc.args...)...)
				if oCode != 0 || gCode != oCode || !bytes.Equal(gOut, oOut) || !bytes.Equal(gErr, oErr) {
					t.Fatalf("color PTY passthrough mismatch (%s): gw=(%d, %dB, err=%q) oracle=(%d, %dB, err=%q)",
						tc.name, gCode, len(gOut), gErr, oCode, len(oOut), oErr)
				}
			})
		}

		// Paired `gh -> gw` symlink help oracle comparisons against native gh 2.107.0
		// across both pipe and PTY execution.
		ghLinkDir := filepath.Join(root, "gh-link-bin")
		if err := os.Mkdir(ghLinkDir, 0o755); err != nil {
			t.Fatal(err)
		}
		ghLink := filepath.Join(ghLinkDir, "gh")
		if err := os.Symlink(gwBin, ghLink); err != nil {
			t.Fatal(err)
		}
		ghLinkEnv := func(extra ...string) []string {
			base := gwWithOracleEnv(extra...)
			out := make([]string, 0, len(base))
			for _, kv := range base {
				if strings.HasPrefix(kv, "PATH=") {
					out = append(out, "PATH="+ghLinkDir+":"+oracleBinDir+":/usr/bin:/bin")
					continue
				}
				out = append(out, kv)
			}
			return out
		}
		for _, tc := range []struct {
			name     string
			args     []string
			wantCode int
		}{
			{name: "bare_gh", args: nil, wantCode: 0},
			{name: "root_help_flag", args: []string{"--help"}, wantCode: 0},
			{name: "root_short_help", args: []string{"-h"}, wantCode: 0},
			{name: "help_cmd", args: []string{"help"}, wantCode: 0},
			{name: "help_group_pr", args: []string{"help", "pr"}, wantCode: 0},
			{name: "help_sub_pr_list", args: []string{"help", "pr", "list"}, wantCode: 0},
			{name: "help_api", args: []string{"help", "api"}, wantCode: 0},
			{name: "bare_group_pr", args: []string{"pr"}, wantCode: 0},
			{name: "group_pr_help", args: []string{"pr", "--help"}, wantCode: 0},
			{name: "group_pr_short_help", args: []string{"pr", "-h"}, wantCode: 0},
			{name: "sub_pr_list_help", args: []string{"pr", "list", "--help"}, wantCode: 0},
			{name: "sub_pr_view_short_help", args: []string{"pr", "view", "-h"}, wantCode: 0},
			{name: "sub_short_help_with_unknown_flag", args: []string{"pr", "view", "-h", "--bogus"}, wantCode: 0},
			{name: "sub_long_help_with_unknown_flag", args: []string{"pr", "view", "--help", "--bogus"}, wantCode: 1},
			{name: "sub_help_with_dangling_repo_flag", args: []string{"pr", "view", "--help", "-R"}, wantCode: 1},
		} {
			t.Run("gh_link_"+tc.name, func(t *testing.T) {
				oCode, oOut, oErr := runSubprocess(t, twinPath, oracleEnv(), nil, ghOracle, tc.args...)
				gCode, gOut, gErr := runSubprocess(t, twinPath, ghLinkEnv(), nil, ghLink, tc.args...)
				if oCode != tc.wantCode || gCode != oCode || !bytes.Equal(gOut, oOut) || !bytes.Equal(gErr, oErr) {
					t.Fatalf("gh symlink pipe help mismatch (%s): link=(%d, %dB, err=%q) oracle=(%d, %dB, err=%q)",
						tc.name, gCode, len(gOut), gErr, oCode, len(oOut), oErr)
				}

				ptyExtra := []string{"TERM=xterm-256color"}
				oPCode, oPOut, oPErr := runOnPTY(twinPath, oracleEnv(ptyExtra...), ghOracle, tc.args...)
				gPCode, gPOut, gPErr := runOnPTY(twinPath, ghLinkEnv(ptyExtra...), ghLink, tc.args...)
				if oPCode != tc.wantCode || gPCode != oPCode || !bytes.Equal(gPOut, oPOut) || !bytes.Equal(gPErr, oPErr) {
					t.Fatalf("gh symlink PTY help mismatch (%s): link=(%d, %dB, err=%q) oracle=(%d, %dB, err=%q)",
						tc.name, gPCode, len(gPOut), gPErr, oPCode, len(oPOut), oPErr)
				}
			})
		}

		// Paired oracle checks verifying local gh config files (`hosts.yml` /
		// `config.yml`, including `null` YAML and unopened FIFOs) do not alter
		// Bxtion routing, non-github.com hosts fail with exitGHUnsupportedHost,
		// shared list/branch/milestone filter fallbacks, terminal-override env
		// combinations, and independently attached TTY/pipe descriptors.
		t.Run("paired_enterprise_hosts_filters_and_tty_overrides", func(t *testing.T) {
			entHostsDir := filepath.Join(root, "ent-hosts-ghcfg")
			entConfigOnlyDir := filepath.Join(root, "ent-config-only-ghcfg")
			nullHostsDir := filepath.Join(root, "null-hosts-ghcfg")
			fifoCfgDir := filepath.Join(root, "fifo-ghcfg")
			for _, d := range []string{entHostsDir, entConfigOnlyDir, nullHostsDir, fifoCfgDir} {
				if err := os.MkdirAll(d, 0o700); err != nil {
					t.Fatal(err)
				}
			}
			entHostsYML := "enterprise.example:\n" +
				"    oauth_token: " + testGHOracleToken + "\n" +
				"    user: reviewer\n" +
				"    git_protocol: https\n" +
				"    users:\n" +
				"        reviewer:\n" +
				"            oauth_token: " + testGHOracleToken + "\n"
			if err := os.WriteFile(filepath.Join(entHostsDir, "hosts.yml"), []byte(entHostsYML), 0o600); err != nil {
				t.Fatal(err)
			}
			// Enterprise default under top-level `hosts:` in `config.yml` with NO `hosts.yml` present.
			entConfigYML := "version: \"1\"\nhosts:\n  " + strings.ReplaceAll(strings.TrimSuffix(entHostsYML, "\n"), "\n", "\n  ") + "\n"
			if err := os.WriteFile(filepath.Join(entConfigOnlyDir, "config.yml"), []byte(entConfigYML), 0o600); err != nil {
				t.Fatal(err)
			}
			// Malformed `null` hosts.yml.
			if err := os.WriteFile(filepath.Join(nullHostsDir, "hosts.yml"), []byte("null\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			// Unopened FIFO `hosts.yml` (no writer attached).
			if err := syscall.Mkfifo(filepath.Join(fifoCfgDir, "hosts.yml"), 0o600); err != nil {
				t.Fatalf("mkfifo hosts.yml: %v", err)
			}

			withCustomCfgDir := func(cfgDir string, base []string) []string {
				out := make([]string, 0, len(base)+1)
				for _, kv := range base {
					if strings.HasPrefix(kv, "GH_CONFIG_DIR=") || strings.HasPrefix(kv, "GH_TOKEN=") {
						continue
					}
					out = append(out, kv)
				}
				return append(out, "GH_CONFIG_DIR="+cfgDir)
			}

			// Local gh config files (enterprise hosts.yml, config.yml, null hosts.yml,
			// or unopened FIFO hosts.yml) never alter routing or get opened: both
			// unqualified and explicit github.com commands route through Bxtion.
			for _, tc := range []struct {
				name       string
				cfgDir     string
				remoteName string
				remoteURL  string
				gitSetup   [][]string
				extraEnv   []string
				args       []string
				wantWrites int64
			}{
				{
					name:   "ent_hosts_yml_pr_list_unqualified_flag",
					cfgDir: entHostsDir,
					args:   []string{"gh", "pr", "list", "-R", "Acme/widgets"},
				},
				{
					name:       "ent_hosts_yml_issue_close_unqualified_flag",
					cfgDir:     entHostsDir,
					args:       []string{"gh", "issue", "close", "7", "-R", "Acme/widgets"},
					wantWrites: 1,
				},
				{
					name:   "ent_config_yml_no_hosts_yml_pr_list_unqualified_flag",
					cfgDir: entConfigOnlyDir,
					args:   []string{"gh", "pr", "list", "-R", "Acme/widgets"},
				},
				{
					name:   "ent_hosts_yml_repo_view_unqualified_positional",
					cfgDir: entHostsDir,
					args:   []string{"gh", "repo", "view", "Acme/widgets"},
				},
				{
					name:     "ent_hosts_yml_gh_repo_env_unqualified",
					cfgDir:   entHostsDir,
					extraEnv: []string{"GH_REPO=Acme/widgets"},
					args:     []string{"gh", "issue", "list"},
				},
				{
					name:   "null_hosts_yml_pr_list_unqualified_flag",
					cfgDir: nullHostsDir,
					args:   []string{"gh", "pr", "list", "-R", "Acme/widgets"},
				},
				{
					name:   "fifo_hosts_yml_pr_list_unqualified_flag",
					cfgDir: fifoCfgDir,
					args:   []string{"gh", "pr", "list", "-R", "Acme/widgets"},
				},
				{
					name:   "fifo_hosts_yml_explicit_github_com_flag",
					cfgDir: fifoCfgDir,
					args:   []string{"gh", "-R", "github.com/Acme/widgets", "pr", "view", "42"},
				},
				{
					name:   "fifo_hosts_yml_explicit_https_repo_view",
					cfgDir: fifoCfgDir,
					args:   []string{"gh", "repo", "view", "https://github.com/Acme/widgets"},
				},
				{
					name:      "ent_hosts_yml_mixed_checkout_inferred_github_remote",
					cfgDir:    entHostsDir,
					remoteURL: "https://enterprise.example/Team/one.git",
					gitSetup: [][]string{
						{"config", "remote.origin.gh-resolved", "base"},
						{"remote", "add", "upstream", "https://github.com/Acme/widgets.git"},
					},
					args: []string{"gh", "pr", "list"},
				},
			} {
				t.Run(tc.name, func(t *testing.T) {
					remName := "origin"
					if tc.remoteName != "" {
						remName = tc.remoteName
					}
					remURL := "https://github.com/Acme/widgets.git"
					if tc.remoteURL != "" {
						remURL = tc.remoteURL
					}
					resetTwinWorkspace(remName, remURL, true, tc.gitSetup)
					st.mu.Lock()
					st.prMode = "populated"
					st.issueMode = "populated"
					st.runsMode = "populated"
					st.repoMode = "populated"
					st.lastHost = ""
					st.mu.Unlock()
					st.resetCounters()

					ctx, cancel := context.WithTimeout(t.Context(), 20*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, gwBin, tc.args...)
					cmd.Dir = twinPath
					cmd.Env = withCustomCfgDir(tc.cfgDir, gwEnv(tc.extraEnv...))
					var outBuf, errBuf bytes.Buffer
					cmd.Stdout = &outBuf
					cmd.Stderr = &errBuf
					hitsBefore := h.gatewayHits.Load()
					if err := cmd.Run(); err != nil {
						t.Fatalf("%s failed or blocked: %v (err=%q)", tc.name, err, errBuf.String())
					}
					if h.gatewayHits.Load() <= hitsBefore {
						t.Fatalf("%s did not route through Bxtion: hitsDelta=%d out=%q err=%q",
							tc.name, h.gatewayHits.Load()-hitsBefore, outBuf.String(), errBuf.String())
					}
					if st.writes.Load() != tc.wantWrites {
						t.Fatalf("%s writes = %d, want %d", tc.name, st.writes.Load(), tc.wantWrites)
					}
				})
			}

			// Non-github.com hosts fail with exitGHUnsupportedHost (0 Bxtion hits, 0 writes, never invoking native gh).
			for _, tc := range []struct {
				name      string
				remoteURL string
				extraEnv  []string
				args      []string
				wantHost  string
			}{
				{name: "reject_ghe_repo_flag", args: []string{"issue", "close", "7", "-R", "ghe.example.com/Acme/widgets"}, wantHost: "ghe.example.com"},
				{name: "reject_trailing_dot_github_com", args: []string{"pr", "view", "42", "-R", "github.com./Acme/widgets"}, wantHost: "github.com."},
				{name: "reject_upper_https_ghe_item_url", args: []string{"pr", "view", "HTTPS://ghe.example.com/Acme/widgets/pull/42"}, wantHost: "ghe.example.com"},
				{name: "reject_gh_host_env", extraEnv: []string{"GH_HOST=ghe.example.com"}, args: []string{"issue", "close", "7", "-R", "Acme/widgets"}, wantHost: "ghe.example.com"},
				{name: "reject_gh_host_api", extraEnv: []string{"GH_HOST=ghe.example.com"}, args: []string{"api", "/user"}, wantHost: "ghe.example.com"},
				{name: "reject_gh_host_pr_checkout", extraEnv: []string{"GH_HOST=ghe.example.com"}, args: []string{"pr", "checkout", "42"}, wantHost: "ghe.example.com"},
				{name: "reject_enterprise_only_remote", remoteURL: "https://enterprise.example/Acme/widgets.git", args: []string{"pr", "list"}, wantHost: "enterprise.example"},
			} {
				t.Run(tc.name, func(t *testing.T) {
					remURL := "https://github.com/Acme/widgets.git"
					if tc.remoteURL != "" {
						remURL = tc.remoteURL
					}
					resetTwinWorkspace("origin", remURL, true, nil)
					st.resetCounters()
					hitsBefore := h.gatewayHits.Load()
					gRes := runCapturedSubprocess(t, twinPath, gwWithOracleEnv(tc.extraEnv...), nil, gwBin, append([]string{"gh"}, tc.args...)...)
					wantErr := fmt.Sprintf("bx gh: Bxtion supports github.com only; run gh directly for %s\n", tc.wantHost)
					if exitCode(gRes.code) != exitGHUnsupportedHost || len(gRes.stdout) != 0 || string(gRes.stderr) != wantErr {
						t.Fatalf("%s: got (%d, out=%q, err=%q), want (%d, \"\", %q)",
							tc.name, gRes.code, gRes.stdout, gRes.stderr, exitGHUnsupportedHost, wantErr)
					}
					if h.gatewayHits.Load() != hitsBefore || st.writes.Load() != 0 {
						t.Fatalf("%s unexpectedly contacted gateway/upstream: hitsDelta=%d writes=%d",
							tc.name, h.gatewayHits.Load()-hitsBefore, st.writes.Load())
					}
				})
			}

			// Shared filter fallbacks, non-exact/rejected explicit selectors (including negative mutation probes), and pipe output-override environment variables.
			nativePipeCases := []struct {
				name       string
				extraEnv   []string
				args       []string
				debugTrace bool
				wantFail   bool
				// ghFlagErr: bx gh refuses locally with the message of
				// gh's flag error (see checkGHUsage); gh follows it with
				// a blank line and usage.
				ghFlagErr bool
				// runsMode, when set, replaces "populated": "watch_forever"
				// keeps run 105 in progress however long the case takes.
				runsMode string
			}{
				{name: "run_list_branch_invalid_ref", args: []string{"run", "list", "--branch", "foo..bar"}},
				{name: "pr_list_head_invalid_ref", args: []string{"pr", "list", "--head", "foo..bar"}},
				{name: "pr_list_base_invalid_ref", args: []string{"pr", "list", "--base", "foo..bar"}},
				{name: "repo_view_branch_invalid_ref", args: []string{"repo", "view", "Acme/widgets", "--branch", "foo..bar"}},
				{name: "issue_list_milestone_zero", args: []string{"issue", "list", "-m", "0"}},
				{name: "issue_list_milestone_negative", args: []string{"issue", "list", "-m", "-1"}},
				// gh 2.107.0 accepts stateReason for issue view --json; gw leaves it to native gh.
				{name: "issue_view_json_stateReason_native", args: []string{"issue", "view", "7", "--json", "stateReason"}},
				{name: "legacy_debug_1", extraEnv: []string{"DEBUG=1"}, args: []string{"pr", "list"}, debugTrace: true},
				{name: "gh_debug_1", extraEnv: []string{"GH_DEBUG=1"}, args: []string{"pr", "list"}, debugTrace: true},
				{name: "gh_force_tty_zero", extraEnv: []string{"GH_FORCE_TTY=0", "TERM=xterm"}, args: []string{"pr", "list"}},
				{name: "gh_force_tty_false", extraEnv: []string{"GH_FORCE_TTY=false", "TERM=xterm"}, args: []string{"pr", "list"}},
				{name: "gh_force_tty_80", extraEnv: []string{"GH_FORCE_TTY=80", "TERM=xterm-256color"}, args: []string{"pr", "list"}},
				{name: "no_color_with_clicolor_force", extraEnv: []string{"NO_COLOR=1", "CLICOLOR_FORCE=1", "TERM=xterm"}, args: []string{"pr", "list", "--json", "title"}},
				{name: "clicolor_force_pipe", extraEnv: []string{"CLICOLOR_FORCE=1", "TERM=xterm-256color"}, args: []string{"pr", "list"}},
				{name: "sel_reject_upper_https_issue_close", args: []string{"issue", "close", "7", "-R", "HTTPS://github.com/Acme/widgets"}, wantFail: true},
				{name: "sel_reject_mixed_http_pr_close", args: []string{"pr", "close", "42", "-R", "Http://github.com/Acme/widgets"}, wantFail: true},
				{name: "sel_reject_upper_git_at_issue_close", args: []string{"issue", "close", "7", "-R", "GIT@github.com:Acme/widgets.git"}, wantFail: true},
				{name: "sel_reject_user_at_scp_issue_close", args: []string{"issue", "close", "7", "-R", "user@github.com:Acme/widgets.git"}, wantFail: true},
				{name: "sel_reject_trailing_slash_nwo_issue_close", args: []string{"issue", "close", "7", "-R", "Acme/widgets/"}, wantFail: true},
				{name: "sel_reject_trailing_slash_host_nwo_issue_close", args: []string{"issue", "close", "7", "-R", "github.com/Acme/widgets/"}, wantFail: true},
				{name: "sel_reject_nwo_dot_git_issue_close", args: []string{"issue", "close", "7", "-R", "Acme/widgets.git"}, wantFail: true},
				{name: "sel_reject_host_nwo_dot_git_issue_close", args: []string{"issue", "close", "7", "-R", "github.com/Acme/widgets.git"}, wantFail: true},
				{name: "sel_reject_https_upper_dot_GIT_issue_close", args: []string{"issue", "close", "7", "-R", "https://github.com/Acme/widgets.GIT"}, wantFail: true},
				{name: "sel_reject_https_extra_segment_issue_close", args: []string{"issue", "close", "7", "-R", "https://github.com/Acme/widgets/extra"}, wantFail: true},
				{name: "sel_reject_host_nwo_extra_segment_issue_close", args: []string{"issue", "close", "7", "-R", "github.com/Acme/widgets/extra"}, wantFail: true},
				{name: "sel_reject_repo_view_extra_segment", args: []string{"repo", "view", "https://github.com/Acme/widgets/tree/main"}, wantFail: true},
				{name: "sel_reject_gh_repo_env_upper_https_issue_close", extraEnv: []string{"GH_REPO=HTTPS://github.com/Acme/widgets"}, args: []string{"issue", "close", "7"}, wantFail: true},

				// pflag and gh 2.107.0 flag/arg rejections (including repeated flags and enum/case variants): 0 Bxtion hits, 0 writes. Those gh raises before its credential check delegate to native gh (byte-identical stderr + Usage); the rest bx gh refuses itself (ghFlagErr).
				{name: "err_issue_create_title_only_in_pipe", args: []string{"issue", "create", "--title", "NoBody"}, wantFail: true, ghFlagErr: true},
				{name: "err_pr_create_title_only_in_pipe", args: []string{"pr", "create", "--title", "NoBody"}, wantFail: true, ghFlagErr: true},
				{name: "err_pr_view_json_no_fields", args: []string{"pr", "view", "42", "--json"}, wantFail: true},
				{name: "err_repo_view_json_no_fields", args: []string{"repo", "view", "--json"}, wantFail: true},
				{name: "err_pr_view_json_unknown_field", args: []string{"pr", "view", "42", "--json", "notAField"}, wantFail: true},
				{name: "err_pr_view_json_repeatable_first_invalid", args: []string{"pr", "view", "42", "--json", "bogus", "--json", "title"}, wantFail: true},
				{name: "err_run_list_json_unknown_field", args: []string{"run", "list", "--json", "notAField"}, wantFail: true},
				{name: "err_run_list_json_trailing_comma", args: []string{"run", "list", "--json", "status,"}, wantFail: true},
				{name: "err_run_list_json_leading_comma", args: []string{"run", "list", "--json", ",status"}, wantFail: true},
				{name: "err_run_list_json_leading_space", args: []string{"run", "list", "--json", " status"}, wantFail: true},
				{name: "err_pr_view_json_malformed_csv", args: []string{"pr", "view", "42", "--json", `a"b`}, wantFail: true},
				{name: "err_issue_create_label_malformed_csv", args: []string{"issue", "create", "-t", "T", "-b", "B", "-l", `a"b`}, wantFail: true},
				{name: "err_run_list_limit_zero", args: []string{"run", "list", "--limit", "0"}, wantFail: true, ghFlagErr: true},
				{name: "err_run_list_limit_bad_octal_08", args: []string{"run", "list", "-L", "08"}, wantFail: true},
				{name: "err_run_list_invalid_status", args: []string{"run", "list", "--status", "bogus"}, wantFail: true},
				{name: "err_pr_list_limit_zero", args: []string{"pr", "list", "--limit", "0"}, wantFail: true, ghFlagErr: true},
				{name: "err_pr_list_invalid_state", args: []string{"pr", "list", "--state", "bogus"}, wantFail: true},
				{name: "err_issue_list_limit_zero", args: []string{"issue", "list", "--limit", "0"}, wantFail: true, ghFlagErr: true},
				{name: "err_issue_list_invalid_state", args: []string{"issue", "list", "--state", "merged"}, wantFail: true},
				{name: "err_pr_diff_invalid_color", args: []string{"pr", "diff", "42", "--color", "bogus"}, wantFail: true},
				{name: "err_run_view_both_logs", args: []string{"run", "view", "100", "--log", "--log-failed"}, wantFail: true, ghFlagErr: true},
				{name: "err_run_view_no_args_pipe", args: []string{"run", "view"}, wantFail: true, ghFlagErr: true},
				{name: "err_run_watch_no_args_pipe", args: []string{"run", "watch"}, wantFail: true, ghFlagErr: true},
				{name: "err_issue_close_invalid_reason", args: []string{"issue", "close", "7", "--reason", "wontfix"}, wantFail: true},
				{name: "err_pr_edit_no_changes", args: []string{"pr", "edit", "42"}, wantFail: true, ghFlagErr: true},
				{name: "err_pr_edit_both_body_and_file", args: []string{"pr", "edit", "42", "-b", "x", "-F", "body.md"}, wantFail: true, ghFlagErr: true},
				{name: "err_pr_comment_no_body", args: []string{"pr", "comment", "42"}, wantFail: true, ghFlagErr: true},
				{name: "err_issue_comment_no_body", args: []string{"issue", "comment", "7"}, wantFail: true, ghFlagErr: true},
				{name: "err_pr_merge_no_method", args: []string{"pr", "merge", "42", "--match-head-commit", testGHHeadSHA}, wantFail: true},
				{name: "err_pr_merge_two_methods", args: []string{"pr", "merge", "42", "-m", "-s", "--match-head-commit", testGHHeadSHA}, wantFail: true, ghFlagErr: true},
				{name: "err_help_with_dangling_repo_flag", args: []string{"pr", "view", "--help", "-R"}, wantFail: true},
				{name: "err_invalid_bool_help_flag", args: []string{"--help=invalid", "pr", "view", "42"}, wantFail: true},

				// Repeated-flag and enum/case rejections across issue close/list, pr list/merge/diff, and run list/view/watch.
				{name: "reject_issue_close_invalid_then_completed", args: []string{"issue", "close", "7", "--reason", "invalid", "--reason", "completed"}, wantFail: true},
				{name: "reject_issue_close_completed_then_invalid", args: []string{"issue", "close", "7", "--reason", "completed", "--reason", "invalid"}, wantFail: true},
				{name: "reject_issue_close_empty_reason", args: []string{"issue", "close", "7", "--reason", ""}, wantFail: true},
				{name: "reject_issue_list_invalid_then_valid_state", args: []string{"issue", "list", "--state", "merged", "--state", "open"}, wantFail: true},
				{name: "reject_issue_list_valid_then_invalid_state", args: []string{"issue", "list", "--state", "open", "--state", "merged"}, wantFail: true},
				{name: "reject_pr_list_invalid_then_valid_state", args: []string{"pr", "list", "--state", "bogus", "--state", "open"}, wantFail: true},
				{name: "reject_pr_list_draft_invalid_then_true", args: []string{"pr", "list", "--draft=bogus", "--draft=true"}, wantFail: true},
				{name: "reject_pr_list_limit_invalid_then_valid", args: []string{"pr", "list", "-L", "bogus", "-L", "5"}, wantFail: true},
				{name: "reject_pr_merge_squash_invalid_bool_then_true", args: []string{"pr", "merge", "42", "--squash=bogus", "--squash"}, wantFail: true},
				{name: "reject_pr_merge_squash_then_squash_false_no_method", args: []string{"pr", "merge", "42", "--squash", "--squash=false"}, wantFail: true},
				{name: "reject_pr_diff_color_lower_then_UPPER_ALWAYS", args: []string{"pr", "diff", "42", "--color", "always", "--color", "ALWAYS"}, wantFail: true},
				{name: "reject_pr_diff_color_invalid_then_always", args: []string{"pr", "diff", "42", "--color", "bogus", "--color", "always"}, wantFail: true},
				{name: "reject_run_list_status_invalid_then_valid", args: []string{"run", "list", "-s", "bogus", "-s", "failure"}, wantFail: true},
				{name: "reject_run_list_limit_invalid_then_valid", args: []string{"run", "list", "-L", "bogus", "-L", "5"}, wantFail: true},
				{name: "reject_run_view_attempt_invalid_then_valid", args: []string{"run", "view", "100", "--attempt", "bogus", "--attempt", "2"}, wantFail: true},
				{name: "reject_run_view_attempt_negative_then_valid", args: []string{"run", "view", "100", "--attempt", "-1", "--attempt", "1"}, wantFail: true},
				{name: "reject_run_watch_interval_invalid_then_valid", args: []string{"run", "watch", "100", "-i", "bogus", "-i", "1"}, wantFail: true},
				// gh 2.107.0 parses the interval only for a run still in
				// progress (pkg/cmd/run/watch/watch.go: a completed run is
				// reported first), so keep this fixture in progress.
				{name: "reject_run_watch_interval_duration_overflow_active", runsMode: "watch_forever", args: []string{"run", "watch", "105", "-i=9223372037"}, wantFail: true},
				{name: "reject_run_watch_interval_valid_then_duration_overflow_active", runsMode: "watch_forever", args: []string{"run", "watch", "105", "-i=1", "-i=9223372037"}, wantFail: true},
				{name: "native_run_watch_interval_duration_overflow_completed", args: []string{"run", "watch", "100", "-i=9223372037"}},
				{name: "reject_interspersed_short_bool_before_subcommand", args: []string{"pr", "-d", "list"}, wantFail: true},
				{name: "reject_root_short_h_before_group", args: []string{"-h", "pr", "list"}, wantFail: true},
			}
			for _, tc := range nativePipeCases {
				t.Run(tc.name, func(t *testing.T) {
					resetTwinWorkspace("origin", "https://github.com/Acme/widgets.git", true, nil)
					st.mu.Lock()
					st.prMode = "populated"
					st.issueMode = "populated"
					st.runsMode = "populated"
					if tc.runsMode != "" {
						st.runsMode = tc.runsMode
					}
					st.repoMode = "populated"
					st.mu.Unlock()
					st.resetCounters()

					oRes := runCapturedSubprocess(t, twinPath, oracleEnv(tc.extraEnv...), nil, ghOracle, tc.args...)
					oracleWrites := st.writes.Load()
					st.resetCounters()

					hitsBefore := h.gatewayHits.Load()
					gRes := runCapturedSubprocess(t, twinPath, gwWithOracleEnv(tc.extraEnv...), nil, gwBin, append([]string{"gh"}, tc.args...)...)
					gwWrites := st.writes.Load()
					if h.gatewayHits.Load() != hitsBefore {
						t.Fatalf("%s unexpectedly contacted Bxtion", tc.name)
					}
					if oracleWrites != 0 || gwWrites != 0 {
						t.Fatalf("%s unexpected writes: gw=%d oracle=%d", tc.name, gwWrites, oracleWrites)
					}
					badCode := (!tc.wantFail && oRes.code != 0) || (tc.wantFail && oRes.code == 0)
					if badCode || gRes.code != oRes.code || !bytes.Equal(gRes.stdout, oRes.stdout) {
						t.Fatalf("%s stdout/code mismatch:\n  gw=(%d, %dB out=%q, err=%q)\n  oracle=(%d, %dB out=%q, err=%q)",
							tc.name, gRes.code, len(gRes.stdout), gRes.stdout, gRes.stderr, oRes.code, len(oRes.stdout), oRes.stdout, oRes.stderr)
					}
					if tc.debugTrace {
						if !strings.Contains(string(gRes.stderr), "* Request to https://api.github.com/graphql") ||
							!strings.Contains(string(oRes.stderr), "* Request to https://api.github.com/graphql") {
							t.Fatalf("%s missing debug HTTP trace:\n  gw err=%q\n  oracle err=%q", tc.name, gRes.stderr, oRes.stderr)
						}
					} else if tc.ghFlagErr {
						requireGHFlagErrMessage(t, gRes.stderr, oRes.stderr)
					} else if !bytes.Equal(gRes.stderr, oRes.stderr) {
						t.Fatalf("%s stderr mismatch:\n  gw=%q\n  oracle=%q", tc.name, gRes.stderr, oRes.stderr)
					}
				})
			}

			// TTY-only env overrides (NO_COLOR, CLICOLOR, PAGER, GH_PAGER, COLORTERM, TERM=dumb) and GH_PROMPT_DISABLED on PTY commands delegate to native gh with 0 Bxtion hits.
			for _, tc := range []struct {
				name     string
				prMode   string
				extraEnv []string
				args     []string
				wantCode int
				// ghFlagErr: gh cannot prompt, and bx gh refuses locally
				// with the message of gh's flag error (see checkGHUsage).
				ghFlagErr bool
			}{
				{name: "clicolor_zero_pty", extraEnv: []string{"TERM=xterm-256color", "CLICOLOR=0"}, args: []string{"pr", "list"}, wantCode: 0},
				{name: "pager_cat_pty", extraEnv: []string{"TERM=xterm-256color", "PAGER=cat"}, args: []string{"pr", "list"}, wantCode: 0},
				{name: "gh_pager_empty_pty", extraEnv: []string{"TERM=xterm-256color", "GH_PAGER="}, args: []string{"pr", "list"}, wantCode: 0},
				{name: "colorterm_truecolor_pty", extraEnv: []string{"TERM=xterm-256color", "COLORTERM=truecolor"}, args: []string{"pr", "list"}, wantCode: 0},
				{name: "no_color_pr_list_pty", prMode: "draft", extraEnv: []string{"TERM=xterm-256color", "NO_COLOR=1"}, args: []string{"pr", "list"}, wantCode: 0},
				{name: "no_color_pr_list_json_pty", extraEnv: []string{"TERM=xterm-256color", "NO_COLOR=1"}, args: []string{"pr", "list", "--json", "title,number"}, wantCode: 0},
				{name: "no_color_pr_view_json_pty", extraEnv: []string{"TERM=xterm-256color", "NO_COLOR=1"}, args: []string{"pr", "view", "42", "--json", "title,number"}, wantCode: 0},
				{name: "no_color_issue_list_json_pty", extraEnv: []string{"TERM=xterm-256color", "NO_COLOR=1"}, args: []string{"issue", "list", "--json", "title,number"}, wantCode: 0},
				{name: "no_color_issue_view_json_pty", extraEnv: []string{"TERM=xterm-256color", "NO_COLOR=1"}, args: []string{"issue", "view", "7", "--json", "title,number"}, wantCode: 0},
				{name: "no_color_run_list_json_pty", extraEnv: []string{"TERM=xterm-256color", "NO_COLOR=1"}, args: []string{"run", "list", "--json", "name,databaseId"}, wantCode: 0},
				{name: "no_color_run_view_json_pty", extraEnv: []string{"TERM=xterm-256color", "NO_COLOR=1"}, args: []string{"run", "view", "100", "--json", "name,databaseId"}, wantCode: 0},
				{name: "no_color_repo_view_json_pty", extraEnv: []string{"TERM=xterm-256color", "NO_COLOR=1"}, args: []string{"repo", "view", "Acme/widgets", "--json", "name,description"}, wantCode: 0},
				{name: "term_dumb_pr_list_pty", extraEnv: []string{"TERM=dumb"}, args: []string{"pr", "list"}, wantCode: 0},
				{name: "prompt_disabled_pty_issue_create", extraEnv: []string{"TERM=xterm-256color", "GH_PROMPT_DISABLED=1"}, args: []string{"issue", "create", "--title", "Only"}, wantCode: 1, ghFlagErr: true},
				{name: "prompt_disabled_pty_run_view", extraEnv: []string{"TERM=xterm-256color", "GH_PROMPT_DISABLED=1"}, args: []string{"run", "view"}, wantCode: 1, ghFlagErr: true},
			} {
				t.Run(tc.name, func(t *testing.T) {
					resetTwinWorkspace("origin", "https://github.com/Acme/widgets.git", true, nil)
					st.mu.Lock()
					st.prMode = "populated"
					if tc.prMode != "" {
						st.prMode = tc.prMode
					}
					st.issueMode = "populated"
					st.runsMode = "populated"
					st.repoMode = "populated"
					st.mu.Unlock()
					st.resetCounters()

					oCode, oOut, oErr := runOnPTY(twinPath, oracleEnv(tc.extraEnv...), ghOracle, tc.args...)
					hitsBefore := h.gatewayHits.Load()
					gCode, gOut, gErr := runOnPTY(twinPath, gwWithOracleEnv(tc.extraEnv...), gwBin, append([]string{"gh"}, tc.args...)...)
					if h.gatewayHits.Load() != hitsBefore {
						t.Fatalf("%s unexpectedly contacted Bxtion", tc.name)
					}
					if tc.ghFlagErr && oCode == tc.wantCode && gCode == oCode && len(gOut) == 0 {
						requireGHFlagErrMessage(t, gErr, oErr)
						return
					}
					if oCode != tc.wantCode || gCode != oCode || !bytes.Equal(gOut, oOut) || !bytes.Equal(gErr, oErr) {
						t.Fatalf("%s PTY mismatch:\n  gw=(%d, out=%q, err=%q)\n  oracle=(%d, out=%q, err=%q)",
							tc.name, gCode, gOut, gErr, oCode, oOut, oErr)
					}
				})
			}

			// Independently attached descriptors: terminal stdin + piped stdout,
			// with and without GH_FORCE_TTY=80, on `run view` (omitted ID).
			t.Run("independent_tty_stdin_piped_stdout_run_view", func(t *testing.T) {
				resetTwinWorkspace("origin", "https://github.com/Acme/widgets.git", true, nil)
				st.mu.Lock()
				st.runsMode = "empty" // empty runs list makes gh's picker return immediately without waiting for keypress
				st.mu.Unlock()

				runTTYStdinPipeStdout := func(env []string, bin string, args ...string) (int, []byte, []byte) {
					ptm, pts, err := openTestPTY()
					if err != nil {
						t.Fatalf("openTestPTY: %v", err)
					}
					defer ptm.Close()
					ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
					defer cancel()
					cmd := exec.CommandContext(ctx, bin, args...)
					cmd.Dir = twinPath
					cmd.Env = env
					cmd.Stdin = pts
					var outBuf, errBuf bytes.Buffer
					cmd.Stdout = &outBuf
					cmd.Stderr = &errBuf
					cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
					if err := cmd.Start(); err != nil {
						_ = pts.Close()
						t.Fatalf("start %s: %v", bin, err)
					}
					_ = pts.Close()
					_, _ = io.ReadAll(ptm)
					wErr := cmd.Wait()
					code := 0
					if wErr != nil {
						var ee *exec.ExitError
						if !errors.As(wErr, &ee) {
							t.Fatalf("wait %s: %v", bin, wErr)
						}
						code = ee.ExitCode()
					}
					return code, outBuf.Bytes(), errBuf.Bytes()
				}

				// 1. Without GH_FORCE_TTY: neither prompts; bx gh refuses locally (0 Bxtion hits)
				// with gh's message, which gh follows with Cobra Usage; both exit 1 with empty stdout.
				oCode, oOut, oErr := runTTYStdinPipeStdout(oracleEnv(), ghOracle, "run", "view")
				hitsBefore1 := h.gatewayHits.Load()
				gCode, gOut, gErr := runTTYStdinPipeStdout(gwWithOracleEnv(), gwBin, "gh", "run", "view")
				if h.gatewayHits.Load() != hitsBefore1 {
					t.Fatalf("tty-stdin/pipe-stdout run view unexpectedly contacted Bxtion")
				}
				if oCode == 1 && gCode == 1 && len(gOut) == 0 && len(oOut) == 0 {
					requireGHFlagErrMessage(t, gErr, oErr)
				} else {
					t.Fatalf("tty-stdin/pipe-stdout without force mismatch:\n  gw=(%d, out=%q, err=%q)\n  oracle=(%d, out=%q, err=%q)",
						gCode, gOut, gErr, oCode, oOut, oErr)
				}

				// 2. With GH_FORCE_TTY=80: gh attempts to load runs for the picker (exiting 1
				// on empty runs with "no runs found"); gw routes to native gh (0 Bxtion hits).
				forceExtra := []string{"GH_FORCE_TTY=80", "TERM=xterm-256color"}
				oCode2, oOut2, oErr2 := runTTYStdinPipeStdout(oracleEnv(forceExtra...), ghOracle, "run", "view")
				hitsBefore := h.gatewayHits.Load()
				gCode2, gOut2, gErr2 := runTTYStdinPipeStdout(gwWithOracleEnv(forceExtra...), gwBin, "gh", "run", "view")
				if h.gatewayHits.Load() != hitsBefore {
					t.Fatalf("GH_FORCE_TTY=80 unexpectedly contacted Bxtion")
				}
				if gCode2 != oCode2 || !bytes.Equal(gOut2, oOut2) || !bytes.Equal(gErr2, oErr2) {
					t.Fatalf("tty-stdin/pipe-stdout with GH_FORCE_TTY=80 mismatch:\n  gw=(%d, out=%q, err=%q)\n  oracle=(%d, out=%q, err=%q)",
						gCode2, gOut2, gErr2, oCode2, oOut2, oErr2)
				}
			})
		})
	})
}

func TestGHAndCILogVersionCheck426(t *testing.T) {
	t.Parallel()
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	st := h.upstream.state

	root := t.TempDir()
	wsDir := filepath.Join(root, "repo")
	if err := os.Mkdir(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("git", "-C", wsDir, "init", "-b", "agent/agent/fix").CombinedOutput(); err != nil {
		t.Fatalf("git init: %v (%s)", err, out)
	}
	if out, err := exec.Command("git", "-C", wsDir, "remote", "add", "origin", "https://github.com/Acme/widgets.git").CombinedOutput(); err != nil {
		t.Fatalf("git remote add: %v (%s)", err, out)
	}
	h.enrollWorkspace(t, wsDir, "agent")

	oldGW := buildOutdatedFixtureGW(t, filepath.Join(root, "gw-old"))

	env := []string{
		"PATH=/usr/bin:/bin",
		"HOME=" + root,
		gwclient.EnvOrigin + "=" + h.origin,
		gwclient.EnvServerCert + "=" + h.pinFile,
	}

	// Offline help remains offline and succeeds even on an outdated gw binary.
	gwHitsBefore := h.gatewayHits.Load()
	for _, helpArgv := range [][]string{{"gh", "--help"}, {"gh", "run", "view", "--help"}} {
		code, out, errOut := runSubprocess(t, wsDir, env, nil, oldGW, helpArgv...)
		if code != 0 || len(out) == 0 || len(errOut) != 0 {
			t.Fatalf("offline help %v on outdated gw: code=%d out=%q err=%q", helpArgv, code, out, errOut)
		}
	}
	if h.gatewayHits.Load() != gwHitsBefore {
		t.Fatal("offline help on outdated gw contacted Bxtion")
	}

	// Without a grant, outdated gw receives 403 grant_missing (exit 1) without disclosing 426.
	st.resetCounters()
	code, out, errOut := runSubprocess(t, wsDir, env, nil, oldGW, "gh", "pr", "view", "42")
	if code != 1 || len(out) != 0 || !strings.Contains(string(errOut), "grant_missing") || strings.Contains(string(errOut), "Upgrade gw") || st.calls.Load() != 0 {
		t.Fatalf("ungranted outdated bx gh: code=%d out=%q err=%q upstreamCalls=%d", code, out, errOut, st.calls.Load())
	}

	// Once authorized, outdated bx gh exits 1 with the 426 upgrade notice and zero upstream writes.
	h.grantPairs(t, wsDir,
		"github:contents:read=Acme/widgets",
		"github:pull-requests:read=Acme/widgets",
		"github:issues:read=Acme/widgets",
		"github:actions:read=Acme/widgets",
		"github:issues:write=Acme/widgets",
	)
	st.resetCounters()

	for _, tc := range []struct {
		argv []string
		want string
	}{
		{[]string{"gh", "pr", "view", "42"}, "bx gh: bx v0.1.0 is too old. Upgrade bx to " + gwcompat.Minimum + " or later.\n"},
		{[]string{"gh", "issue", "create", "-t", "Title", "-b", "Body"}, "bx gh: bx v0.1.0 is too old. Upgrade bx to " + gwcompat.Minimum + " or later.\n"},
		{[]string{"gh", "run", "view", "100", "--log-failed", "-R", "Acme/widgets"}, "bx gh: bx v0.1.0 is too old. Upgrade bx to " + gwcompat.Minimum + " or later.\n"},
	} {
		code, out, errOut := runSubprocess(t, wsDir, env, nil, oldGW, tc.argv...)
		if code != 1 || len(out) != 0 || string(errOut) != tc.want || st.calls.Load() != 0 || st.writes.Load() != 0 {
			t.Fatalf("outdated %v: code=%d out=%q err=%q (want %q) calls=%d writes=%d",
				tc.argv, code, out, errOut, tc.want, st.calls.Load(), st.writes.Load())
		}
	}
}

// TestGHCommentBlankBody pins that bx gh pr comment and issue comment send
// an empty or whitespace-only body to GitHub, as gh 2.107.0 does (its
// commentable.go has no blank check), and report GitHub's refusal as the
// Bxtion's 422 upstream_rejected.
func TestGHCommentBlankBody(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	st := h.upstream.state
	wsDir := t.TempDir()
	h.enrollWorkspace(t, wsDir, "agent")
	h.grantPairs(t, wsDir, "github:pull-requests:write=Acme/widgets", "github:issues:write=Acme/widgets")

	for _, tc := range []struct {
		name string
		args []string
		body string
	}{
		{"pr_empty", []string{"pr", "comment", "42"}, ""},
		{"pr_whitespace", []string{"pr", "comment", "42"}, "  "},
		{"issue_empty", []string{"issue", "comment", "7"}, ""},
		{"issue_newlines", []string{"issue", "comment", "7"}, "\n\t\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			st.resetCounters()
			st.mu.Lock()
			st.lastCommentBody = "unset"
			st.mu.Unlock()
			var out, errOut bytes.Buffer
			args := append(append([]string{"gh"}, tc.args...), "-R", "Acme/widgets", "--body", tc.body)
			code := runWithOptions(t.Context(), args, cliOptions{
				cwd:    wsDir,
				getenv: h.getenvMap(nil),
				stdout: &out,
				stderr: &errOut,
				nowFn:  h.Now,
			})
			st.mu.Lock()
			sent := st.lastCommentBody
			st.mu.Unlock()
			if code != 1 || out.Len() != 0 || !strings.Contains(errOut.String(), "(422 upstream_rejected)") || st.writes.Load() != 1 || sent != tc.body {
				t.Fatalf("%v --body %q: code=%d out=%q err=%q writes=%d sent=%q, want 1, GitHub's 422 and the body sent",
					tc.args, tc.body, code, out.String(), errOut.String(), st.writes.Load(), sent)
			}
		})
	}
}

func TestGHPRReviewEndToEnd(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	st := h.upstream.state
	wsDir := t.TempDir()
	h.enrollWorkspace(t, wsDir, "agent")

	runCLI := func(stdin string, args ...string) (exitCode, string, string) {
		var out, errOut bytes.Buffer
		var in io.Reader
		if stdin != "" {
			in = strings.NewReader(stdin)
		}
		code := runWithOptions(t.Context(), args, cliOptions{
			cwd:    wsDir,
			getenv: h.getenvMap(nil),
			stdin:  in,
			stdout: &out,
			stderr: &errOut,
			nowFn:  h.Now,
		})
		return code, out.String(), errOut.String()
	}

	// 1. Offline help includes pr review.
	code, out, errOut := runCLI("", "gh", "pr", "review", "--help")
	if code != 0 || errOut != "" || !strings.Contains(out, "--approve") || !strings.Contains(out, "--request-changes") {
		t.Fatalf("pr review --help: code=%d out=%q err=%q", code, out, errOut)
	}

	// 2. Missing grant -> exit 1 with shell-quoted github:pull-requests:write hint.
	code, out, errOut = runCLI("", "gh", "pr", "review", "42", "--approve", "-R", "Acme/widgets")
	if code != 1 || out != "" || !strings.Contains(errOut, `run: bx add 'github:pull-requests:write=Acme/widgets'`) {
		t.Fatalf("pr review without grant: code=%d out=%q err=%q", code, out, errOut)
	}

	// Grant github:pull-requests:write on Acme/widgets.
	h.grantPairs(t, wsDir, "github:pull-requests:write=Acme/widgets")

	// 3. Approve without body.
	st.resetCounters()
	code, out, errOut = runCLI("", "gh", "pr", "review", "42", "--approve", "-R", "Acme/widgets")
	// Like gh, no confirmation when stdout and stderr are not terminals.
	if code != 0 || out != "" || errOut != "" || st.writes.Load() != 1 {
		t.Fatalf("pr review --approve: code=%d out=%q err=%q writes=%d", code, out, errOut, st.writes.Load())
	}
	st.mu.Lock()
	gotEvent, _ := st.lastReviewedPR["event"].(string)
	gotBody, _ := st.lastReviewedPR["body"].(string)
	st.mu.Unlock()
	if gotEvent != "APPROVE" || gotBody != "" {
		t.Fatalf("unexpected approve payload: event=%q body=%q", gotEvent, gotBody)
	}

	// 4. Comment with -b and request-changes with -F -.
	code, out, errOut = runCLI("", "gh", "pr", "review", "42", "--comment", "-b", "Looks good", "-R", "Acme/widgets")
	if code != 0 || out != "" || errOut != "" {
		t.Fatalf("pr review --comment: code=%d out=%q err=%q", code, out, errOut)
	}
	code, out, errOut = runCLI("Please fix line 10", "gh", "pr", "review", "42", "--request-changes", "-F", "-", "-R", "Acme/widgets")
	if code != 0 || out != "" || errOut != "" {
		t.Fatalf("pr review --request-changes: code=%d out=%q err=%q", code, out, errOut)
	}
	st.mu.Lock()
	gotEvent, _ = st.lastReviewedPR["event"].(string)
	gotBody, _ = st.lastReviewedPR["body"].(string)
	st.mu.Unlock()
	if gotEvent != "REQUEST_CHANGES" || gotBody != "Please fix line 10" {
		t.Fatalf("unexpected request-changes payload: event=%q body=%q", gotEvent, gotBody)
	}

	// 5. A whitespace body goes to GitHub, as with gh, and GitHub refuses
	// it as blank: 422 upstream_rejected. (gh refuses an empty one
	// locally; bx gh hands that to native gh, see TestGHNativePassthrough.)
	st.resetCounters()
	code, out, errOut = runCLI("", "gh", "pr", "review", "42", "--comment", "-b", "   ", "-R", "Acme/widgets")
	st.mu.Lock()
	gotBody, _ = st.lastReviewedPR["body"].(string)
	st.mu.Unlock()
	if code != 1 || out != "" || !strings.Contains(errOut, "(422 upstream_rejected)") || st.writes.Load() != 1 || gotBody != "   " {
		t.Fatalf("whitespace comment review: code=%d out=%q err=%q writes=%d body=%q", code, out, errOut, st.writes.Load(), gotBody)
	}

	// 6. GitHub's 422 refusals of approving or requesting changes on one's
	// own pull request surface as 422 upstream_rejected (no prose
	// branching); a comment review on it is accepted.
	for _, args := range [][]string{{"--approve"}, {"--request-changes", "-b", "Please fix"}} {
		code, out, errOut = runCLI("", append([]string{"gh", "pr", "review", "43", "-R", "Acme/widgets"}, args...)...)
		if code != 1 || out != "" || !strings.Contains(errOut, "422 upstream_rejected") {
			t.Fatalf("upstream 422 refusal %v: code=%d out=%q err=%q", args, code, out, errOut)
		}
	}
	if code, out, errOut = runCLI("", "gh", "pr", "review", "43", "--comment", "-b", "Noted", "-R", "Acme/widgets"); code != 0 || out != "" || errOut != "" {
		t.Fatalf("comment review on own pull request: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestMarshalCompactJSONLineKeepsJSONValidAroundCredentialPrefixes(t *testing.T) {
	for _, tail := range []string{"ghp_", "gwc_", "github_pat_", "AGE-SECRET-KEY-", "ghp_\n", "gwc_\t"} {
		in := map[string]any{"title": "token " + tail, "number": 42, "state": "OPEN"}
		line, err := marshalCompactJSONLine(in)
		if err != nil {
			t.Fatalf("marshal %q: %v", tail, err)
		}
		var out map[string]any
		if err := json.Unmarshal(line, &out); err != nil {
			t.Fatalf("tail %q produced invalid JSON %q: %v", tail, line, err)
		}
		if out["number"] != float64(42) || out["state"] != "OPEN" {
			t.Fatalf("tail %q dropped fields: %q", tail, line)
		}
	}
}

type failOnReadStdin struct {
	readCalled bool
}

func (f *failOnReadStdin) Read([]byte) (int, error) {
	f.readCalled = true
	return 0, errors.New("unexpected stdin read")
}

func TestGHPRCreateValidatesBranchesBeforeReadingStdin(t *testing.T) {
	cases := []struct {
		name string
		args []string
	}{
		{
			name: "invalid_head_double_dot",
			args: []string{"gh", "pr", "create", "-R", "Acme/widgets", "-t", "Title", "-H", "foo..bar", "-F", "-"},
		},
		{
			name: "reserved_head_HEAD",
			args: []string{"gh", "pr", "create", "-R", "Acme/widgets", "-t", "Title", "-H", "HEAD", "-F", "-"},
		},
		{
			name: "invalid_same_owner_head",
			args: []string{"gh", "pr", "create", "-R", "Acme/widgets", "-t", "Title", "-H", "Acme:foo..bar", "-F", "-"},
		},
		{
			name: "invalid_base_double_dot",
			args: []string{"gh", "pr", "create", "-R", "Acme/widgets", "-t", "Title", "-H", "feature/ok", "-B", "foo..bar", "-F", "-"},
		},
		{
			name: "reserved_base_leading_dash",
			args: []string{"gh", "pr", "create", "-R", "Acme/widgets", "-t", "Title", "-H", "feature/ok", "-B", "-main", "-F", "-"},
		},
		{
			name: "empty_explicit_base",
			args: []string{"gh", "pr", "create", "-R", "Acme/widgets", "-t", "Title", "-H", "feature/ok", "-B", "", "-F", "-"},
		},
		{
			name: "invalid_utf8_head",
			args: []string{"gh", "pr", "create", "-R", "Acme/widgets", "-t", "Title", "-H", "work-\xff", "-F", "-"},
		},
		{
			name: "invalid_utf8_same_owner_head",
			args: []string{"gh", "pr", "create", "-R", "Acme/widgets", "-t", "Title", "-H", "Acme:work-\xff", "-F", "-"},
		},
		{
			name: "invalid_utf8_base",
			args: []string{"gh", "pr", "create", "-R", "Acme/widgets", "-t", "Title", "-H", "feature/ok", "-B", "work-\xff", "-F", "-"},
		},
	}

	dir := t.TempDir()
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			stdin := &failOnReadStdin{}
			var out, errOut bytes.Buffer
			code := runWithOptions(t.Context(), tc.args, cliOptions{
				cwd:    dir,
				getenv: func(string) string { return "" },
				stdin:  stdin,
				stdout: &out,
				stderr: &errOut,
				nowFn:  time.Now,
			})
			if code != exitGHError {
				t.Fatalf("code = %d, want %d (out=%q err=%q)", code, exitGHError, out.String(), errOut.String())
			}
			if stdin.readCalled {
				t.Fatalf("stdin was read before validating branch names")
			}
		})
	}
}

func TestGHPRCreateHelpDocumentsBaseBranchPolicy(t *testing.T) {
	for _, argv := range [][]string{
		{"gh", "pr", "create", "--help"},
		{"gh", "pr", "new", "--help"},
		{"gh", "help", "pr", "create"},
	} {
		var out, errOut bytes.Buffer
		code := run(t.Context(), argv, t.TempDir(), func(string) string { return "" }, &out, &errOut, time.Now)
		if code != exitOK || errOut.Len() != 0 {
			t.Fatalf("gw %v: code=%d err=%q", argv, code, errOut.String())
		}
		helpText := out.String()
		if strings.Contains(helpText, "must match repository default branch") {
			t.Errorf("gw %v still contains stale default-branch requirement:\n%s", argv, helpText)
		}
		for _, want := range []string{
			"default: repository default branch",
			"Without --base, the repository's default branch is used.",
			"allowed-bases",
			"github:contents:write",
		} {
			if !strings.Contains(helpText, want) {
				t.Errorf("gw %v missing %q:\n%s", argv, want, helpText)
			}
		}
	}
}

func TestSanitizeDiffForTTYEscapesBareCRAndDistinguishesCRLF(t *testing.T) {
	bare := sanitizeDiffForTTY([]byte("+safe\r+spoof\n"))
	if bytes.Contains(bare, []byte{'\r'}) {
		t.Fatalf("sanitizeDiffForTTY passed bare CR through: %q", bare)
	}
	if !bytes.Contains(bare, []byte(`\r`)) {
		t.Fatalf("sanitizeDiffForTTY did not visibly escape bare CR: %q", bare)
	}

	crlf := sanitizeDiffForTTY([]byte("+line1\r\n+line2\n"))
	lf := sanitizeDiffForTTY([]byte("+line1\n+line2\n"))
	lit := sanitizeDiffForTTY([]byte("+line1\\r\n+line2\n"))
	if bytes.Contains(crlf, []byte{'\r'}) {
		t.Fatalf("sanitizeDiffForTTY emitted raw CR for CRLF: %q", crlf)
	}
	if bytes.Equal(crlf, lf) {
		t.Fatalf("sanitizeDiffForTTY mapped CRLF and LF identically: %q", crlf)
	}
	if bytes.Equal(crlf, lit) {
		t.Fatalf("sanitizeDiffForTTY collided CRLF with literal \\r+LF: %q", crlf)
	}
}

func TestRenderPRAndIssueListTitlesPreserveDistinctWhitespace(t *testing.T) {
	now := time.Date(2026, 7, 10, 9, 0, 0, 0, time.UTC)
	ioState := ghIO{stdoutTTY: false, cs: ghColorScheme{enabled: false}}
	titles := []string{"fix a b", "fix  a b", " fix a b ", "fix\ta b"}

	prSeen := make(map[string]string)
	for i, title := range titles {
		out := renderPRListOutput([]githubapi.PRListItem{{
			Number:      i + 1,
			Title:       title,
			HeadRefName: "branch",
			State:       "OPEN",
			CreatedAt:   now.Format(time.RFC3339),
		}}, 1, "acme/widgets", false, now, ioState)
		fields := strings.Split(strings.TrimSuffix(out, "\n"), "\t")
		if len(fields) < 2 {
			t.Fatalf("unexpected PR list row %q", out)
		}
		rendered := fields[1]
		if prev, dup := prSeen[rendered]; dup {
			t.Fatalf("PR list collapsed distinct titles %q and %q to %q", prev, title, rendered)
		}
		prSeen[rendered] = title
	}

	issSeen := make(map[string]string)
	for i, title := range titles {
		out := renderIssueListOutput([]githubapi.IssueViewResult{{
			Number:    i + 1,
			Title:     title,
			State:     "OPEN",
			UpdatedAt: now.Format(time.RFC3339),
		}}, 1, "acme/widgets", false, now, ioState)
		fields := strings.Split(strings.TrimSuffix(out, "\n"), "\t")
		if len(fields) < 3 {
			t.Fatalf("unexpected issue list row %q", out)
		}
		rendered := fields[2]
		if prev, dup := issSeen[rendered]; dup {
			t.Fatalf("issue list collapsed distinct titles %q and %q to %q", prev, title, rendered)
		}
		issSeen[rendered] = title
	}
}
