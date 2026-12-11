package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/sys/unix"
)

const exitGHPending = 8

var (
	prListJSONFields = []string{
		"additions",
		"assignees",
		"author",
		"autoMergeRequest",
		"baseRefName",
		"body",
		"changedFiles",
		"closed",
		"closedAt",
		"comments",
		"commits",
		"createdAt",
		"deletions",
		"files",
		"headRefName",
		"headRefOid",
		"headRepository",
		"headRepositoryOwner",
		"id",
		"isCrossRepository",
		"isDraft",
		"labels",
		"latestReviews",
		"maintainerCanModify",
		"mergeCommit",
		"mergeStateStatus",
		"mergeable",
		"mergedAt",
		"mergedBy",
		"milestone",
		"number",
		"potentialMergeCommit",
		"projectItems",
		"reactionGroups",
		"reviewDecision",
		"reviewRequests",
		"reviews",
		"state",
		"statusCheckRollup",
		"title",
		"updatedAt",
		"url",
	}

	runViewJSONFields = []string{
		"conclusion",
		"createdAt",
		"databaseId",
		"displayTitle",
		"event",
		"headBranch",
		"headSha",
		"jobs",
		"name",
		"number",
		"startedAt",
		"status",
		"updatedAt",
		"url",
		"workflowDatabaseId",
		"workflowName",
	}

	repoViewJSONFields = []string{
		"defaultBranchRef",
		"description",
		"forkCount",
		"homepageUrl",
		"id",
		"isArchived",
		"isEmpty",
		"isFork",
		"isPrivate",
		"name",
		"nameWithOwner",
		"owner",
		"sshUrl",
		"stargazerCount",
		"url",
		"visibility",
	}
)

// Terminal & color scheme matching `gh 2.107.0` (`go-gh/v2/pkg/term` + `mgutz/ansi`).

type ghColorScheme struct {
	enabled bool
	is256   bool
	// theme reports the terminal background ("dark" or "light"); nil when
	// color is disabled, which gh treats as theme "none".
	theme *ghThemeProbe
}

func (c ghColorScheme) wrap(code, reset, s string) string {
	if !c.enabled || s == "" {
		return s
	}
	return code + s + reset
}

func (c ghColorScheme) bold(s string) string    { return c.wrap("\x1b[0;1;39m", "\x1b[0m", s) }
func (c ghColorScheme) red(s string) string     { return c.wrap("\x1b[0;31m", "\x1b[0m", s) }
func (c ghColorScheme) green(s string) string   { return c.wrap("\x1b[0;32m", "\x1b[0m", s) }
func (c ghColorScheme) yellow(s string) string  { return c.wrap("\x1b[0;33m", "\x1b[0m", s) }
func (c ghColorScheme) blue(s string) string    { return c.wrap("\x1b[0;34m", "\x1b[0m", s) }
func (c ghColorScheme) magenta(s string) string { return c.wrap("\x1b[0;35m", "\x1b[0m", s) }
func (c ghColorScheme) cyan(s string) string    { return c.wrap("\x1b[0;36m", "\x1b[0m", s) }

func (c ghColorScheme) gray(s string) string {
	if !c.enabled || s == "" {
		return s
	}
	if c.is256 {
		return "\x1b[38;5;242m" + s + "\x1b[0m"
	}
	return "\x1b[0;90m" + s + "\x1b[0m"
}

// tableHeader ports cli/cli v2.107.0 pkg/iostreams/color.go
// ColorScheme.TableHeader: "white+du" on a dark background, "black+hu" on a
// light one, and "default+u" without a theme.
func (c ghColorScheme) tableHeader(s string) string {
	if !c.enabled || s == "" {
		return s
	}
	switch c.theme.resolve() {
	case ghThemeDark:
		return "\x1b[0;2;4;37m" + s + "\x1b[0m"
	case ghThemeLight:
		return "\x1b[0;4;90m" + s + "\x1b[0m"
	default:
		return "\x1b[0;4;39m" + s + "\x1b[0m"
	}
}

func (c ghColorScheme) colorFromString(name string) func(string) string {
	switch strings.ToLower(name) {
	case "bold":
		return c.bold
	case "red":
		return c.red
	case "yellow":
		return c.yellow
	case "green":
		return c.green
	case "gray":
		return c.gray
	case "magenta":
		return c.magenta
	case "cyan":
		return c.cyan
	case "blue":
		return c.blue
	default:
		return func(s string) string { return s }
	}
}

func (c ghColorScheme) successIcon() string { return c.green("✓") }
func (c ghColorScheme) warningIcon() string { return c.yellow("!") }
func (c ghColorScheme) failureIcon() string { return c.red("X") }

type ghIO struct {
	stdinTTY  bool
	stdoutTTY bool
	stderrTTY bool
	canPrompt bool
	altScreen bool
	width     int
	cs        ghColorScheme
}

type fdProvider interface {
	Fd() uintptr
}

func detectGHIO(opts cliOptions) ghIO {
	getenv := opts.getenv
	if getenv == nil {
		getenv = func(string) string { return "" }
	}

	width := 80
	stdoutTTY := false
	if f, ok := opts.stdout.(fdProvider); ok {
		fd := int(f.Fd())
		if _, err := unix.IoctlGetTermios(fd, unix.TCGETS); err == nil {
			stdoutTTY = true
			if ws, wErr := unix.IoctlGetWinsize(fd, unix.TIOCGWINSZ); wErr == nil && ws.Col > 0 {
				width = int(ws.Col)
			}
		}
	}

	stderrTTY := false
	if f, ok := opts.stderr.(fdProvider); ok {
		if _, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS); err == nil {
			stderrTTY = true
		}
	}

	stdinTTY := false
	if f, ok := opts.stdin.(fdProvider); ok {
		if _, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS); err == nil {
			stdinTTY = true
		}
	}

	termEnv := getenv("TERM")
	isDumb := termEnv == "dumb"
	is256 := strings.Contains(termEnv, "256")
	colorEnabled := stdoutTTY && !isDumb

	return ghIO{
		stdinTTY:  stdinTTY,
		stdoutTTY: stdoutTTY,
		stderrTTY: stderrTTY,
		canPrompt: stdinTTY && stdoutTTY && !opts.envPresent("GH_PROMPT_DISABLED"),
		altScreen: stdoutTTY && !isDumb,
		width:     width,
		cs: ghColorScheme{
			enabled: colorEnabled,
			is256:   is256,
			theme:   opts.ghTheme,
		},
	}
}

// ghPipeAndTTYOverrideEnvVars lists environment variables read by `gh 2.107.0`
// that change output formatting or stderr diagnostics even when stdout is piped.
var ghPipeAndTTYOverrideEnvVars = []string{
	"CLICOLOR_FORCE",
	"DEBUG",
	"GH_DEBUG",
	"GH_FORCE_TTY",
}

// ghTTYOnlyOverrideEnvVars lists environment variables read by `gh` that affect
// paging, color, or styling only when stdout is a terminal, and are ignored by
// `gh 2.107.0` when stdout is piped (so headless agent harnesses exporting
// `PAGER=cat`, `NO_COLOR=1`, `COLORTERM`, etc. still route piped calls through
// the gateway).
var ghTTYOnlyOverrideEnvVars = []string{
	"ACCESSIBLE_PROMPTS",
	"CLICOLOR",
	"COLORFGBG",
	"COLORTERM",
	"GH_ACCESSIBLE_COLORS",
	"GH_ACCESSIBLE_PROMPTER",
	"GH_ACCESSIBLE_PROMPTS",
	"GH_COLOR_LABELS",
	"GH_EXPERIMENTAL_PROMPTER",
	"GH_PAGER",
	"GH_SPINNER_DISABLED",
	"GLAMOUR_STYLE",
	"NO_COLOR",
	"PAGER",
}

func hasGHTerminalOverrideEnv(opts cliOptions, ioState ghIO) bool {
	for _, k := range ghPipeAndTTYOverrideEnvVars {
		if opts.envPresent(k) {
			return true
		}
	}
	if !ioState.stdoutTTY {
		return false
	}
	for _, k := range ghTTYOnlyOverrideEnvVars {
		if opts.envPresent(k) {
			return true
		}
	}
	if opts.getenv != nil {
		term := strings.ToLower(opts.getenv("TERM"))
		if term == "dumb" || strings.Contains(term, "24bit") || strings.Contains(term, "truecolor") {
			return true
		}
	}
	return false
}

func ghPluralize(num int, thing string) string {
	if num == 1 {
		return fmt.Sprintf("%d %s", num, thing)
	}
	return fmt.Sprintf("%d %ss", num, thing)
}

func ghFuzzyAgo(now, t time.Time) string {
	ago := now.Sub(t)
	if ago < time.Minute {
		return "less than a minute ago"
	}
	if ago < time.Hour {
		return fmt.Sprintf("about %s ago", ghPluralize(int(ago.Minutes()), "minute"))
	}
	if ago < 24*time.Hour {
		return fmt.Sprintf("about %s ago", ghPluralize(int(ago.Hours()), "hour"))
	}
	if ago < 30*24*time.Hour {
		return fmt.Sprintf("about %s ago", ghPluralize(int(ago.Hours())/24, "day"))
	}
	if ago < 365*24*time.Hour {
		return fmt.Sprintf("about %s ago", ghPluralize(int(ago.Hours())/24/30, "month"))
	}
	return fmt.Sprintf("about %s ago", ghPluralize(int(ago.Hours()/24/365), "year"))
}

// Display width, truncation, padding, and table printer matching `go-gh/v2`.

func ghRuneWidth(r rune) int {
	if r < 0x20 || (r >= 0x7f && r < 0xa0) || unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	// East Asian Wide / Fullwidth and emoji blocks.
	if (r >= 0x1100 && r <= 0x115f) ||
		r == 0x2329 || r == 0x232a ||
		(r >= 0x2e80 && r <= 0x303e) ||
		(r >= 0x3040 && r <= 0xa4cf && r != 0x303f) ||
		(r >= 0xac00 && r <= 0xd7a3) ||
		(r >= 0xf900 && r <= 0xfaff) ||
		(r >= 0xfe10 && r <= 0xfe19) ||
		(r >= 0xfe30 && r <= 0xfe6f) ||
		(r >= 0xff00 && r <= 0xff60) ||
		(r >= 0xffe0 && r <= 0xffe6) ||
		(r >= 0x1f300 && r <= 0x1f64f) ||
		(r >= 0x1f900 && r <= 0x1f9ff) ||
		(r >= 0x20000 && r <= 0x3fffd) {
		return 2
	}
	return 1
}

func ghDisplayWidth(s string) int {
	w := 0
	for _, r := range s {
		w += ghRuneWidth(r)
	}
	return w
}

func ghPadRight(maxWidth int, s string) string {
	if pad := maxWidth - ghDisplayWidth(s); pad > 0 {
		return s + strings.Repeat(" ", pad)
	}
	return s
}

func ghTruncate(maxWidth int, s string) string {
	if maxWidth <= 0 {
		return ""
	}
	if ghDisplayWidth(s) <= maxWidth {
		return s
	}
	const ellipsis = "..."
	tail := ""
	if maxWidth >= len(ellipsis)+2 {
		tail = ellipsis
	}
	limit := maxWidth - len(tail)
	var b strings.Builder
	used := 0
	for _, r := range s {
		rw := ghRuneWidth(r)
		if used+rw > limit {
			break
		}
		b.WriteRune(r)
		used += rw
	}
	b.WriteString(tail)
	res := b.String()
	if ghDisplayWidth(res) < maxWidth {
		res += " "
	}
	return res
}

type ghTableField struct {
	text         string
	truncateFunc func(int, string) string
	paddingFunc  func(int, string) string
	colorFunc    func(string) string
}

type ghTable struct {
	isTTY    bool
	maxWidth int
	cs       ghColorScheme
	rows     [][]ghTableField
	tsvBuf   strings.Builder
	tsvCol   int
}

func newGHTable(ioState ghIO, headers ...string) *ghTable {
	t := &ghTable{
		isTTY:    ioState.stdoutTTY,
		maxWidth: ioState.width,
		cs:       ioState.cs,
	}
	if t.isTTY && len(headers) > 0 {
		var padFn func(int, string) string
		if t.cs.enabled {
			padFn = ghPadRight
		}
		for _, h := range headers {
			t.addFieldRaw(strings.ToUpper(h), ghTruncate, padFn, t.cs.tableHeader)
		}
		t.endRow()
	}
	return t
}

func (t *ghTable) addField(text string, colorFn func(string) string) {
	t.addFieldRaw(text, ghTruncate, nil, colorFn)
}

func (t *ghTable) addTimeField(now time.Time, iso string, colorFn func(string) string) {
	ts, err := time.Parse(time.RFC3339Nano, iso)
	var val string
	if err != nil {
		val = gwclient.SanitizeDisplayText(iso)
	} else if t.isTTY {
		val = ghFuzzyAgo(now, ts)
	} else {
		val = ts.Format(time.RFC3339)
	}
	t.addField(val, colorFn)
}

func (t *ghTable) addFieldRaw(text string, truncFn, padFn func(int, string) string, colorFn func(string) string) {
	if !t.isTTY {
		if t.tsvCol > 0 {
			t.tsvBuf.WriteByte('\t')
		}
		t.tsvBuf.WriteString(text)
		t.tsvCol++
		return
	}
	if t.rows == nil {
		t.rows = make([][]ghTableField, 1)
	}
	rowIdx := len(t.rows) - 1
	t.rows[rowIdx] = append(t.rows[rowIdx], ghTableField{
		text:         text,
		truncateFunc: truncFn,
		paddingFunc:  padFn,
		colorFunc:    colorFn,
	})
}

func (t *ghTable) endRow() {
	if !t.isTTY {
		t.tsvBuf.WriteByte('\n')
		t.tsvCol = 0
		return
	}
	t.rows = append(t.rows, nil)
}

func (t *ghTable) render() string {
	if !t.isTTY {
		return t.tsvBuf.String()
	}
	if len(t.rows) == 0 || len(t.rows[0]) == 0 {
		return ""
	}
	const delim = "  "
	numCols := len(t.rows[0])
	colWidths := t.calculateColumnWidths(len(delim))

	var out strings.Builder
	for _, row := range t.rows {
		if len(row) == 0 {
			continue
		}
		for col, field := range row {
			if col > 0 {
				out.WriteString(delim)
			}
			val := field.text
			if field.truncateFunc != nil {
				val = field.truncateFunc(colWidths[col], val)
			}
			if field.paddingFunc != nil {
				val = field.paddingFunc(colWidths[col], val)
			} else if col < numCols-1 {
				val = ghPadRight(colWidths[col], val)
			}
			if field.colorFunc != nil {
				val = field.colorFunc(val)
			}
			out.WriteString(val)
		}
		out.WriteByte('\n')
	}
	return out.String()
}

func (t *ghTable) calculateColumnWidths(delimSize int) []int {
	numCols := len(t.rows[0])
	maxColWidths := make([]int, numCols)
	colWidths := make([]int, numCols)

	for _, row := range t.rows {
		for col, field := range row {
			w := ghDisplayWidth(field.text)
			if w > maxColWidths[col] {
				maxColWidths[col] = w
			}
			if field.truncateFunc == nil && w > colWidths[col] {
				colWidths[col] = w
			}
		}
	}

	availWidth := func() int {
		setWidths := 0
		for col := 0; col < numCols; col++ {
			setWidths += colWidths[col]
		}
		return t.maxWidth - delimSize*(numCols-1) - setWidths
	}
	numFixedCols := func() int {
		fixed := 0
		for col := 0; col < numCols; col++ {
			if colWidths[col] > 0 {
				fixed++
			}
		}
		return fixed
	}

	if w := availWidth(); w > 0 {
		if flex := numCols - numFixedCols(); flex > 0 {
			perCol := w / flex
			for col := 0; col < numCols; col++ {
				if mx := maxColWidths[col]; mx < perCol {
					colWidths[col] = mx
				}
			}
		}
	}

	if flex := numCols - numFixedCols(); flex > 0 {
		perCol := availWidth() / flex
		for col := 0; col < numCols; col++ {
			if colWidths[col] == 0 {
				if mx := maxColWidths[col]; mx < perCol {
					colWidths[col] = mx
				} else if perCol > 0 {
					colWidths[col] = perCol
				}
			}
		}
	}

	if w := availWidth(); w > 0 {
		for col := 0; col < numCols; col++ {
			d := maxColWidths[col] - colWidths[col]
			toAdd := min(d, w)
			if toAdd > 0 {
				colWidths[col] += toAdd
				w -= toAdd
			}
			if w <= 0 {
				break
			}
		}
	}
	return colWidths
}

// List headers & renderers for `pr list`, `issue list`, and `run list`.

func ghListNoResultsMessage(repo, itemName string, hasFilters bool) string {
	cleanRepo := gwclient.SanitizeDisplayText(repo)
	if hasFilters {
		return fmt.Sprintf("no %ss match your search in %s", itemName, cleanRepo)
	}
	return fmt.Sprintf("no open %ss in %s", itemName, cleanRepo)
}

func ghListHeader(repo, itemName string, count, totalCount int, hasFilters bool) string {
	cleanRepo := gwclient.SanitizeDisplayText(repo)
	if totalCount <= 0 {
		if hasFilters {
			verb := "match"
			if count == 1 {
				verb = "matches"
			}
			return fmt.Sprintf("Showing %s in %s that %s your search", ghPluralize(count, itemName), cleanRepo, verb)
		}
		return fmt.Sprintf("Showing %s in %s", ghPluralize(count, "open "+itemName), cleanRepo)
	}
	total := max(totalCount, count)
	if hasFilters {
		verb := "match"
		if total == 1 {
			verb = "matches"
		}
		return fmt.Sprintf("Showing %d of %s in %s that %s your search", count, ghPluralize(total, itemName), cleanRepo, verb)
	}
	return fmt.Sprintf("Showing %d of %s in %s", count, ghPluralize(total, "open "+itemName), cleanRepo)
}

func ghColorForPRState(state string, isDraft bool) string {
	switch state {
	case "OPEN":
		if isDraft {
			return "gray"
		}
		return "green"
	case "CLOSED":
		return "red"
	case "MERGED":
		return "magenta"
	default:
		return ""
	}
}

func ghColorForIssueState(state string, stateReason *string) string {
	switch state {
	case "OPEN":
		return "green"
	case "CLOSED":
		if stateReason != nil && *stateReason == "NOT_PLANNED" {
			return "gray"
		}
		return "magenta"
	default:
		return ""
	}
}

func renderPRListOutput(prs []githubapi.PRListItem, totalCount int, repo string, hasFilters bool, now time.Time, ioState ghIO) string {
	var b strings.Builder
	if ioState.stdoutTTY {
		fmt.Fprintf(&b, "\n%s\n\n", ghListHeader(repo, "pull request", len(prs), totalCount, hasFilters))
	}
	headers := []string{"ID", "TITLE", "BRANCH"}
	if !ioState.stdoutTTY {
		headers = append(headers, "STATE")
	}
	headers = append(headers, "CREATED AT")

	tbl := newGHTable(ioState, headers...)
	for _, pr := range prs {
		idStr := strconv.Itoa(pr.Number)
		if ioState.stdoutTTY {
			idStr = "#" + idStr
		}
		title := gwclient.SanitizeDisplayText(pr.Title)
		branch := gwclient.SanitizeDisplayText(pr.HeadRefName)
		if pr.IsCrossRepository {
			ownerLogin := ""
			if pr.HeadRepositoryOwner != nil {
				ownerLogin = gwclient.SanitizeDisplayText(pr.HeadRepositoryOwner.Login)
			}
			branch = ownerLogin + ":" + branch
		}
		stateStr := gwclient.SanitizeDisplayText(pr.State)
		if pr.IsDraft && pr.State == "OPEN" {
			stateStr = "DRAFT"
		}

		tbl.addField(idStr, ioState.cs.colorFromString(ghColorForPRState(pr.State, pr.IsDraft)))
		tbl.addField(title, nil)
		tbl.addField(branch, ioState.cs.cyan)
		if !ioState.stdoutTTY {
			tbl.addField(stateStr, nil)
		}
		tbl.addTimeField(now, pr.CreatedAt, ioState.cs.gray)
		tbl.endRow()
	}
	b.WriteString(tbl.render())
	return b.String()
}

func renderIssueListOutput(issues []githubapi.IssueViewResult, totalCount int, repo string, hasFilters bool, now time.Time, ioState ghIO) string {
	var b strings.Builder
	if ioState.stdoutTTY {
		fmt.Fprintf(&b, "\n%s\n\n", ghListHeader(repo, "issue", len(issues), totalCount, hasFilters))
	}
	headers := []string{"ID"}
	if !ioState.stdoutTTY {
		headers = append(headers, "STATE")
	}
	headers = append(headers, "TITLE", "LABELS", "UPDATED")

	tbl := newGHTable(ioState, headers...)
	for _, iss := range issues {
		idStr := strconv.Itoa(iss.Number)
		if ioState.stdoutTTY {
			idStr = "#" + idStr
		}
		title := gwclient.SanitizeDisplayText(iss.Title)
		labelParts := make([]string, len(iss.Labels))
		for i, l := range iss.Labels {
			// cli/cli v2.107.0 ColorScheme.Label colors labels only with
			// color_labels enabled (GH_COLOR_LABELS or gh config), and gw
			// hands GH_COLOR_LABELS to native gh.
			labelParts[i] = gwclient.SanitizeDisplayText(l.Name)
		}
		labelStr := strings.Join(labelParts, ", ")

		tbl.addField(idStr, ioState.cs.colorFromString(ghColorForIssueState(iss.State, iss.StateReason)))
		if !ioState.stdoutTTY {
			tbl.addField(gwclient.SanitizeDisplayText(iss.State), nil)
		}
		tbl.addField(title, nil)
		tbl.addField(labelStr, nil)
		tbl.addTimeField(now, iss.UpdatedAt, ioState.cs.gray)
		tbl.endRow()
	}
	b.WriteString(tbl.render())
	return b.String()
}

func renderRunListOutput(runs []githubapi.CIRunItem, now time.Time, ioState ghIO) string {
	if !ioState.stdoutTTY {
		return renderRunListText(runs, now)
	}
	tbl := newGHTable(ioState, "STATUS", "TITLE", "WORKFLOW", "BRANCH", "EVENT", "ID", "ELAPSED", "AGE")
	for _, r := range runs {
		sym, symColor := ghRunSymbol(ioState.cs, r.Status, r.Conclusion)
		title := ghRunTitle(r)
		ageStr := r.CreatedAt
		if r.StartedAt != nil && *r.StartedAt != "" {
			ageStr = *r.StartedAt
		}
		dur := ghRunDuration(r, ageStr, now)

		tbl.addField(sym, symColor)
		tbl.addField(title, ioState.cs.bold)
		tbl.addField(gwclient.SanitizeDisplayText(r.WorkflowName), nil)
		tbl.addField(gwclient.SanitizeDisplayText(r.HeadBranch), ioState.cs.bold)
		tbl.addField(gwclient.SanitizeDisplayText(r.Event), nil)
		tbl.addField(strconv.FormatInt(r.ID, 10), ioState.cs.cyan)
		tbl.addField(dur.String(), nil)
		tbl.addTimeField(now, ageStr, ioState.cs.gray)
		tbl.endRow()
	}
	return tbl.render()
}

func ghRunTitle(r githubapi.CIRunItem) string {
	if r.DisplayTitle != "" {
		return gwclient.SanitizeDisplayText(r.DisplayTitle)
	}
	if r.HeadCommitMessage != "" {
		firstLine, _, _ := strings.Cut(r.HeadCommitMessage, "\n")
		firstLine = strings.TrimSuffix(firstLine, "\r")
		return gwclient.SanitizeDisplayText(firstLine)
	}
	if len(r.HeadSHA) >= 8 {
		return gwclient.SanitizeDisplayText(r.HeadSHA[:8])
	}
	return ""
}

func ghRunDuration(r githubapi.CIRunItem, startedISO string, now time.Time) time.Duration {
	started, sErr := time.Parse(time.RFC3339Nano, startedISO)
	var end time.Time
	var eErr error
	if strings.EqualFold(r.Status, "completed") {
		end, eErr = time.Parse(time.RFC3339Nano, r.UpdatedAt)
	} else {
		end = now.UTC()
	}
	if sErr != nil || eErr != nil || started.IsZero() || end.IsZero() {
		return 0
	}
	d := end.Sub(started).Round(time.Second)
	if d < 0 {
		return 0
	}
	return d
}

// JSON renderers for `pr list`, `issue list`, `run view`, and `repo view`.

type ghJSONCommitAuthor struct {
	Email string `json:"email"`
	ID    string `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name"`
}

type ghJSONPRCommit struct {
	AuthoredDate    string               `json:"authoredDate"`
	Authors         []ghJSONCommitAuthor `json:"authors"`
	CommittedDate   string               `json:"committedDate"`
	MessageBody     string               `json:"messageBody"`
	MessageHeadline string               `json:"messageHeadline"`
	OID             string               `json:"oid"`
}

// ghJSONPRFile is cli/cli v2.107.0 api/queries_pr.go PullRequestFile.
type ghJSONPRFile struct {
	Path       string `json:"path"`
	Additions  int    `json:"additions"`
	Deletions  int    `json:"deletions"`
	ChangeType string `json:"changeType"`
}

func exportPRCommits(in []githubapi.PRCommit) []ghJSONPRCommit {
	out := make([]ghJSONPRCommit, len(in))
	for i, c := range in {
		authors := make([]ghJSONCommitAuthor, len(c.Authors))
		for j, a := range c.Authors {
			var uid, ulogin string
			if a.User != nil {
				uid = derefStr(a.User.ID)
				ulogin = a.User.Login
			}
			authors[j] = ghJSONCommitAuthor{
				Email: a.Email,
				ID:    uid,
				Login: ulogin,
				Name:  a.Name,
			}
		}
		out[i] = ghJSONPRCommit{
			AuthoredDate:    c.AuthoredDate,
			Authors:         authors,
			CommittedDate:   c.CommittedDate,
			MessageBody:     c.MessageBody,
			MessageHeadline: c.MessageHeadline,
			OID:             c.OID,
		}
	}
	return out
}

func exportPRFiles(in []githubapi.PRFile) []ghJSONPRFile {
	out := make([]ghJSONPRFile, len(in))
	for i, f := range in {
		out[i] = ghJSONPRFile{
			Path:       f.Path,
			Additions:  f.Additions,
			Deletions:  f.Deletions,
			ChangeType: f.ChangeType,
		}
	}
	return out
}

func exportPRViewMap(pr *githubapi.PRViewResult, fields []string) map[string]any {
	m := make(map[string]any, len(fields))
	for _, f := range fields {
		switch f {
		case "additions":
			m[f] = pr.Additions
		case "autoMergeRequest":
			if pr.AutoMergeRequest == nil {
				m[f] = nil
			} else {
				m[f] = ghJSONAutoMerge{
					AuthorEmail:    pr.AutoMergeRequest.AuthorEmail,
					CommitBody:     pr.AutoMergeRequest.CommitBody,
					CommitHeadline: pr.AutoMergeRequest.CommitHeadline,
					MergeMethod:    pr.AutoMergeRequest.MergeMethod,
					EnabledAt:      pr.AutoMergeRequest.EnabledAt,
					EnabledBy:      exportGHAuthor(pr.AutoMergeRequest.EnabledBy),
				}
			}
		case "baseRefName":
			m[f] = pr.BaseRefName
		case "changedFiles":
			m[f] = pr.ChangedFiles
		case "deletions":
			m[f] = pr.Deletions
		case "headRefName":
			m[f] = pr.HeadRefName
		case "headRefOid":
			m[f] = pr.HeadRefOID
		case "headRepository":
			if pr.HeadRepository == nil {
				m[f] = nil
			} else {
				m[f] = ghJSONRepository{
					ID:            pr.HeadRepository.ID,
					Name:          pr.HeadRepository.Name,
					NameWithOwner: pr.HeadRepository.NameWithOwner,
				}
			}
		case "headRepositoryOwner":
			var owner ghJSONRepoOwner
			if pr.HeadRepositoryOwner != nil {
				owner = ghJSONRepoOwner{
					ID:    derefStr(pr.HeadRepositoryOwner.ID),
					Name:  derefStr(pr.HeadRepositoryOwner.Name),
					Login: pr.HeadRepositoryOwner.Login,
				}
			}
			m[f] = owner
		case "isCrossRepository":
			m[f] = pr.IsCrossRepository
		case "isDraft":
			m[f] = pr.IsDraft
		case "maintainerCanModify":
			m[f] = pr.MaintainerCanModify
		case "mergeCommit":
			if pr.MergeCommit == nil {
				m[f] = nil
			} else {
				m[f] = ghJSONCommit{OID: pr.MergeCommit.OID}
			}
		case "mergeStateStatus":
			m[f] = pr.MergeStateStatus
		case "mergeable":
			m[f] = pr.Mergeable
		case "mergedAt":
			m[f] = pr.MergedAt
		case "mergedBy":
			if pr.MergedBy == nil {
				m[f] = nil
			} else {
				m[f] = exportGHAuthor(pr.MergedBy)
			}
		case "potentialMergeCommit":
			if pr.PotentialMergeCommit == nil {
				m[f] = nil
			} else {
				m[f] = ghJSONCommit{OID: pr.PotentialMergeCommit.OID}
			}
		case "reviewDecision":
			m[f] = derefStr(pr.ReviewDecision)
		case "reviewRequests":
			m[f] = exportReviewRequests(pr.ReviewRequests)
		case "reviews":
			m[f] = exportReviews(pr.Reviews)
		case "statusCheckRollup":
			m[f] = exportStatusCheckRollup(pr.StatusCheckRollup)
		default:
			m[f] = exportItemField(&pr.ItemView, f)
		}
	}
	return m
}

func renderPRListJSON(prs []githubapi.PRListItem, fields []string) ([]byte, error) {
	out := make([]map[string]any, len(prs))
	for i := range prs {
		pr := &prs[i]
		m := exportPRViewMap(&pr.PRViewResult, fields)
		for _, f := range fields {
			switch f {
			case "commits":
				m[f] = exportPRCommits(pr.Commits)
			case "files":
				m[f] = exportPRFiles(pr.Files)
			case "latestReviews":
				revs := exportReviews(pr.LatestReviews)
				for k := range revs {
					revs[k].ID = ""
					revs[k].Commit.OID = ""
				}
				m[f] = revs
			}
		}
		out[i] = m
	}
	return marshalCompactJSONLine(out)
}

func renderIssueListJSON(issues []githubapi.IssueViewResult, fields []string) ([]byte, error) {
	out := make([]map[string]any, len(issues))
	for i := range issues {
		m := make(map[string]any, len(fields))
		for _, f := range fields {
			m[f] = exportItemField(&issues[i].ItemView, f)
		}
		out[i] = m
	}
	return marshalCompactJSONLine(out)
}

// ghJSONRunStep mirrors the step map of cli/cli v2.107.0
// pkg/cmd/run/shared/shared.go Run.ExportData (keys in encoding order).
type ghJSONRunStep struct {
	CompletedAt string `json:"completedAt"`
	Conclusion  string `json:"conclusion"`
	Name        string `json:"name"`
	Number      int    `json:"number"`
	StartedAt   string `json:"startedAt"`
	Status      string `json:"status"`
}

type ghJSONRunJob struct {
	CompletedAt string          `json:"completedAt"`
	Conclusion  string          `json:"conclusion"`
	DatabaseID  int64           `json:"databaseId"`
	Name        string          `json:"name"`
	StartedAt   string          `json:"startedAt"`
	Status      string          `json:"status"`
	Steps       []ghJSONRunStep `json:"steps"`
	URL         string          `json:"url"`
}

func renderRunViewJSON(res *githubapi.CIRunViewResult, fields []string) ([]byte, error) {
	r := res.Run
	m := make(map[string]any, len(fields))
	var timeErr error
	restTime := func(p *string) string {
		v, err := ghRESTTime(p)
		if err != nil && timeErr == nil {
			timeErr = err
		}
		return v
	}
	for _, f := range fields {
		switch f {
		case "conclusion":
			m[f] = r.Conclusion
		case "createdAt":
			m[f] = restTime(&r.CreatedAt)
		case "databaseId":
			m[f] = r.ID
		case "displayTitle":
			m[f] = r.DisplayTitle
		case "event":
			m[f] = r.Event
		case "headBranch":
			m[f] = r.HeadBranch
		case "headSha":
			m[f] = r.HeadSHA
		case "jobs":
			jobs := make([]ghJSONRunJob, len(res.Jobs))
			for i, j := range res.Jobs {
				steps := make([]ghJSONRunStep, len(j.Steps))
				for k, s := range j.Steps {
					steps[k] = ghJSONRunStep{
						CompletedAt: restTime(s.CompletedAt),
						Name:        s.Name,
						Status:      s.Status,
						Conclusion:  derefStr(s.Conclusion),
						Number:      s.Number,
						StartedAt:   restTime(s.StartedAt),
					}
				}
				jobs[i] = ghJSONRunJob{
					CompletedAt: restTime(j.CompletedAt),
					Conclusion:  derefStr(j.Conclusion),
					DatabaseID:  j.ID,
					Name:        j.Name,
					StartedAt:   restTime(j.StartedAt),
					Status:      j.Status,
					Steps:       steps,
					URL:         j.HTMLURL,
				}
			}
			m[f] = jobs
		case "name":
			m[f] = r.Name
		case "number":
			m[f] = r.Number
		case "startedAt":
			m[f] = restTime(r.StartedAt)
		case "status":
			m[f] = r.Status
		case "updatedAt":
			m[f] = restTime(&r.UpdatedAt)
		case "url":
			m[f] = r.HTMLURL
		case "workflowDatabaseId":
			m[f] = r.WorkflowID
		case "workflowName":
			m[f] = r.WorkflowName
		}
	}
	if timeErr != nil {
		return nil, timeErr
	}
	return marshalCompactJSONLine(m)
}

type ghJSONRef struct {
	Name string `json:"name"`
}

type ghJSONRepoViewOwner struct {
	ID    string `json:"id"`
	Login string `json:"login"`
}

func renderRepoViewJSON(repo *githubapi.RepoViewResult, fields []string) ([]byte, error) {
	m := make(map[string]any, len(fields))
	for _, f := range fields {
		switch f {
		case "defaultBranchRef":
			name := ""
			if repo.DefaultBranchRef != nil {
				name = repo.DefaultBranchRef.Name
			}
			m[f] = ghJSONRef{Name: name}
		case "description":
			m[f] = derefStr(repo.Description)
		case "forkCount":
			m[f] = repo.ForkCount
		case "homepageUrl":
			m[f] = derefStr(repo.HomepageURL)
		case "id":
			m[f] = repo.ID
		case "isArchived":
			m[f] = repo.IsArchived
		case "isEmpty":
			m[f] = repo.IsEmpty
		case "isFork":
			m[f] = repo.IsFork
		case "isPrivate":
			m[f] = repo.IsPrivate
		case "name":
			m[f] = repo.Name
		case "nameWithOwner":
			m[f] = repo.NameWithOwner
		case "owner":
			m[f] = ghJSONRepoViewOwner{
				ID:    derefStr(repo.Owner.ID),
				Login: repo.Owner.Login,
			}
		case "sshUrl":
			m[f] = repo.SSHURL
		case "stargazerCount":
			m[f] = repo.StargazerCount
		case "url":
			m[f] = repo.URL
		case "visibility":
			m[f] = repo.Visibility
		}
	}
	return marshalCompactJSONLine(m)
}

// `pr checks` aggregation & rendering matching `gh 2.107.0`.

type ghAggregatedCheck struct {
	name        string
	state       string
	startedAt   time.Time
	completedAt time.Time
	link        string
	bucket      string
	workflow    string
	description string
	isContext   bool
}

type ghCheckCounts struct {
	failed   int
	passed   int
	pending  int
	skipping int
	canceled int
}

func aggregateGHPRChecks(contexts []githubapi.CheckContext) ([]ghAggregatedCheck, ghCheckCounts) {
	type rawCheck struct {
		isContext   bool
		name        string
		contextName string
		workflow    string
		status      string
		conclusion  string
		state       string
		startedAt   time.Time
		completedAt time.Time
		createdAt   time.Time
		link        string
		description string
	}

	raw := make([]rawCheck, 0, len(contexts))
	for _, c := range contexts {
		switch c.Type {
		case "CheckRun":
			if c.CheckRun == nil {
				continue
			}
			var started, completed time.Time
			if c.CheckRun.StartedAt != nil {
				started, _ = time.Parse(time.RFC3339Nano, *c.CheckRun.StartedAt)
			}
			if c.CheckRun.CompletedAt != nil {
				completed, _ = time.Parse(time.RFC3339Nano, *c.CheckRun.CompletedAt)
			}
			raw = append(raw, rawCheck{
				name:        gwclient.SanitizeDisplayText(derefStr(c.CheckRun.Name)),
				workflow:    gwclient.SanitizeDisplayText(derefStr(c.CheckRun.WorkflowName)),
				status:      gwclient.SanitizeDisplayText(derefStr(c.CheckRun.Status)),
				conclusion:  gwclient.SanitizeDisplayText(derefStr(c.CheckRun.Conclusion)),
				startedAt:   started,
				completedAt: completed,
				link:        gwclient.SanitizeDisplayText(derefStr(c.CheckRun.DetailsURL)),
			})
		case "StatusContext":
			if c.StatusContext == nil {
				continue
			}
			var created time.Time
			if c.StatusContext.CreatedAt != nil {
				created, _ = time.Parse(time.RFC3339Nano, *c.StatusContext.CreatedAt)
			}
			ctxName := gwclient.SanitizeDisplayText(derefStr(c.StatusContext.Context))
			raw = append(raw, rawCheck{
				isContext:   true,
				contextName: ctxName,
				name:        ctxName,
				state:       gwclient.SanitizeDisplayText(derefStr(c.StatusContext.State)),
				createdAt:   created,
				link:        gwclient.SanitizeDisplayText(derefStr(c.StatusContext.TargetURL)),
				description: gwclient.SanitizeDisplayText(derefStr(c.StatusContext.Description)),
			})
		}
	}

	// Match `gh 2.107.0` `eliminateDuplicates`: CheckRuns sort ahead of
	// StatusContexts by StartedAt descending, while duplicate StatusContexts
	// tie-break by CreatedAt descending so the latest status wins.
	sort.Slice(raw, func(i, j int) bool {
		if !raw[i].startedAt.Equal(raw[j].startedAt) {
			return raw[i].startedAt.After(raw[j].startedAt)
		}
		return raw[i].createdAt.After(raw[j].createdAt)
	})
	seenChecks := make(map[string]struct{})
	seenContexts := make(map[string]struct{})
	var counts ghCheckCounts
	checks := make([]ghAggregatedCheck, 0, len(raw))

	for _, rc := range raw {
		if rc.isContext {
			if _, ok := seenContexts[rc.contextName]; ok {
				continue
			}
			seenContexts[rc.contextName] = struct{}{}
		} else {
			key := rc.name + "/" + rc.workflow + "/"
			if _, ok := seenChecks[key]; ok {
				continue
			}
			seenChecks[key] = struct{}{}
		}

		st := rc.state
		if st == "" {
			if rc.status == "COMPLETED" {
				st = rc.conclusion
			} else {
				st = rc.status
			}
		}

		item := ghAggregatedCheck{
			name:        rc.name,
			state:       st,
			startedAt:   rc.startedAt,
			completedAt: rc.completedAt,
			link:        rc.link,
			workflow:    rc.workflow,
			description: rc.description,
			isContext:   rc.isContext,
		}
		switch st {
		case "SUCCESS":
			item.bucket = "pass"
			counts.passed++
		case "SKIPPED", "NEUTRAL":
			item.bucket = "skipping"
			counts.skipping++
		case "ERROR", "FAILURE", "TIMED_OUT", "ACTION_REQUIRED":
			item.bucket = "fail"
			counts.failed++
		case "CANCELLED":
			item.bucket = "cancel"
			counts.canceled++
		default:
			item.bucket = "pending"
			counts.pending++
		}
		checks = append(checks, item)
	}

	// Match `gh 2.107.0` `output.go:388` sort order verbatim.
	sort.Slice(checks, func(i, j int) bool {
		b0, n0, l0 := checks[i].bucket, checks[i].name, checks[i].link
		b1, n1, l1 := checks[j].bucket, checks[j].name, checks[j].link
		if b0 == b1 {
			if n0 == n1 {
				return l0 < l1
			}
			return n0 < n1
		}
		return (b0 == "fail") || (b0 == "pending" && b1 == "success")
	})

	return checks, counts
}

func renderPRChecksOutput(checks []ghAggregatedCheck, counts ghCheckCounts, ioState ghIO) string {
	var b strings.Builder
	if ioState.stdoutTTY {
		summary := ""
		if counts.failed+counts.passed+counts.skipping+counts.pending+counts.canceled > 0 {
			switch {
			case counts.failed > 0:
				summary = "Some checks were not successful"
			case counts.pending > 0:
				summary = "Some checks are still pending"
			case counts.canceled > 0:
				summary = "Some checks were cancelled"
			default:
				summary = "All checks were successful"
			}
			tallies := fmt.Sprintf("%d cancelled, %d failing, %d successful, %d skipped, and %d pending checks",
				counts.canceled, counts.failed, counts.passed, counts.skipping, counts.pending)
			summary = fmt.Sprintf("%s\n%s", ioState.cs.bold(summary), tallies)
		}
		b.WriteString(summary)
		b.WriteString("\n\n")
	}

	var headers []string
	if ioState.stdoutTTY {
		headers = []string{"", "NAME", "DESCRIPTION", "ELAPSED", "URL"}
	} else {
		headers = []string{"NAME", "STATUS", "ELAPSED", "URL", "DESCRIPTION"}
	}
	tbl := newGHTable(ioState, headers...)

	for _, o := range checks {
		elapsed := ""
		if !o.startedAt.IsZero() && !o.completedAt.IsZero() {
			if e := o.completedAt.Sub(o.startedAt); e > 0 {
				elapsed = e.String()
			}
		}
		mark := "✓"
		markColor := ioState.cs.green
		switch o.bucket {
		case "fail":
			mark = "X"
			markColor = ioState.cs.red
		case "pending":
			mark = "*"
			markColor = ioState.cs.yellow
		case "skipping", "cancel":
			mark = "-"
			markColor = ioState.cs.gray
		}

		if ioState.stdoutTTY {
			name := o.name
			if o.workflow != "" {
				name = o.workflow + "/" + name
			}
			tbl.addField(mark, markColor)
			tbl.addField(name, nil)
			tbl.addField(o.description, nil)
			tbl.addField(elapsed, nil)
			tbl.addField(o.link, nil)
		} else {
			tbl.addField(o.name, nil)
			if o.bucket == "cancel" {
				tbl.addField("fail", nil)
			} else {
				tbl.addField(o.bucket, nil)
			}
			if elapsed == "" {
				tbl.addField("0", nil)
			} else {
				tbl.addField(elapsed, nil)
			}
			tbl.addField(o.link, nil)
			tbl.addField(o.description, nil)
		}
		tbl.endRow()
	}

	b.WriteString(tbl.render())
	return b.String()
}

// `pr diff` sanitization and ANSI coloring matching `gh 2.107.0`.

func sanitizeDiffForTTY(raw []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(raw))
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && size == 1 {
			fmt.Fprintf(&out, "\\x%02x", raw[i])
			i++
			continue
		}
		if r == '\\' {
			out.WriteString(`\\`)
			i += size
			continue
		}
		if r == '\r' {
			out.WriteString(`\r`)
			i += size
			continue
		}
		if r == '\n' || r == '\t' ||
			(unicode.IsPrint(r) && !unicode.Is(unicode.Cf, r) && !unicode.Is(unicode.Variation_Selector, r) && !unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r)) {
			out.Write(raw[i : i+size])
		} else if r < 0x80 {
			fmt.Fprintf(&out, `\x%02x`, r)
		} else if r <= 0xFFFF {
			fmt.Fprintf(&out, `\u%04x`, r)
		} else {
			fmt.Fprintf(&out, `\U%08x`, r)
		}
		i += size
	}
	return out.Bytes()
}

// escapeGHDiffTTYLines applies gw's terminal escaping (sanitizeDiffForTTY)
// to lines that still carry control, format or invisible runes, leaving
// other lines as gh prints them.
func escapeGHDiffTTYLines(b []byte) []byte {
	lines := bytes.SplitAfter(b, []byte{'\n'})
	var out bytes.Buffer
	out.Grow(len(b))
	for _, line := range lines {
		body := bytes.TrimSuffix(line, []byte{'\n'})
		if !utf8.Valid(body) || bytes.ContainsFunc(body, ghUnsafeTTYRune) {
			out.Write(sanitizeDiffForTTY(body))
			out.Write(line[len(body):])
			continue
		}
		out.Write(line)
	}
	return out.Bytes()
}

func ghUnsafeTTYRune(r rune) bool {
	return r != '\t' && (!unicode.IsPrint(r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Variation_Selector, r) || unicode.Is(unicode.Other_Default_Ignorable_Code_Point, r))
}

var ghDiffHeaderPrefixes = []string{"+++", "---", "diff", "index"}

func colorizeGHDiff(raw []byte) []byte {
	var out bytes.Buffer
	out.Grow(len(raw) + 256)
	br := bufio.NewReaderSize(bytes.NewReader(raw), 4096)
	wasPrefix := false
	needsReset := false

	for {
		line, isPrefix, err := br.ReadLine()
		if err != nil {
			if err == io.EOF {
				break
			}
			break
		}
		// Escape any untrusted control/format/invisible runes before wrapping trusted SGR codes.
		if bytes.ContainsFunc(line, ghUnsafeTTYRune) {
			line = sanitizeDiffForTTY(line)
		}

		var color []byte
		if !wasPrefix {
			s := string(line)
			isHdr := false
			for _, p := range ghDiffHeaderPrefixes {
				if strings.HasPrefix(s, p) {
					isHdr = true
					break
				}
			}
			switch {
			case isHdr:
				color = []byte("\x1b[1;37m")
			case len(line) > 0 && line[0] == '+':
				color = []byte("\x1b[32m")
			case len(line) > 0 && line[0] == '-':
				color = []byte("\x1b[31m")
			}
		}

		if color != nil {
			out.Write(color)
			needsReset = true
		}
		out.Write(line)
		if !isPrefix {
			if needsReset {
				out.WriteString("\x1b[m")
				needsReset = false
			}
			out.WriteByte('\n')
		}
		wasPrefix = isPrefix
	}
	return out.Bytes()
}

// ghDiffChangedFilesRE and extractGHDiffChangedFileNames are ported verbatim
// from cli/cli v2.107.0 pkg/cmd/pr/diff/diff.go (changedFilesNames and
// diffHeaderRegexp): the optional opening quote of a Git-quoted
// `"a/..." "b/..."` header is kept in front of the path after `b/`.
var ghDiffChangedFilesRE = regexp.MustCompile(`(?:^|\n)diff\s--git.*\s("?)b/(.*)`)

func extractGHDiffChangedFileNames(diff []byte) []byte {
	matches := ghDiffChangedFilesRE.FindAllStringSubmatch(string(diff), -1)
	var out bytes.Buffer
	for _, val := range matches {
		name := strings.TrimSpace(val[1] + val[2])
		out.WriteString(name)
		out.WriteByte('\n')
	}
	return out.Bytes()
}

// ghDiffContainsEscapeSequence ports cli/cli v2.107.0
// pkg/iostreams/content.go ContainsEscapeSequence: an ESC byte or a
// UTF-8-encoded C1 control character (U+0080 to U+009F).
func ghDiffContainsEscapeSequence(b []byte) bool {
	if bytes.IndexByte(b, 0x1B) >= 0 {
		return true
	}
	for len(b) > 0 {
		r, size := utf8.DecodeRune(b)
		if r >= 0x80 && r <= 0x9F {
			return true
		}
		b = b[size:]
	}
	return false
}

// errGHDiffEscapeSequence is the refusal cli/cli v2.107.0
// pkg/cmd/pr/diff/diff.go returns when piped, uncolored output would carry
// terminal escape sequences.
var errGHDiffEscapeSequence = errors.New("the diff contains terminal escape sequences; pass --allow-escape-sequences to output it anyway")

// ghTransformBufSize is golang.org/x/text/transform's internal buffer size.
const ghTransformBufSize = 4096

// errGHTransformShortSrc mirrors transform.ErrShortSrc, which gh's
// sanitizing content writer reports when an invalid UTF-8 remainder no
// longer fits its buffer.
var errGHTransformShortSrc = errors.New("transform: short source buffer")

// ghContentOutSanitize reproduces what gh 2.107.0 writes through its
// sanitizing IOStreams.ContentOut (a golang.org/x/text/transform.Writer
// around go-gh v2.17.1 pkg/asciisanitizer.Sanitizer that is never closed):
// C0 and C1 control characters other than \t, \n, \v and \r become caret
// notation. An invalid UTF-8 sequence stops the transform; the writer keeps
// the remainder buffered and never flushes it, or fails once the remainder
// no longer fits its buffer.
func ghContentOutSanitize(raw []byte) ([]byte, error) {
	var out bytes.Buffer
	out.Grow(len(raw))
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && size < 2 {
			if len(raw)-i >= ghTransformBufSize {
				return out.Bytes(), errGHTransformShortSrc
			}
			return out.Bytes(), nil
		}
		if repl, ok := ghASCIISanitizerCaret(r); ok {
			out.WriteString(repl)
		} else {
			out.Write(raw[i : i+size])
		}
		i += size
	}
	return out.Bytes(), nil
}

// errGHInvalidUTF8 is go-gh v2.17.1 pkg/asciisanitizer's error for an
// invalid UTF-8 sequence at the end of its input.
var errGHInvalidUTF8 = errors.New("invalid UTF-8 string")

// ghSanitizedReaderBytes reproduces reading raw through gh 2.107.0
// pkg/cmd/pr/diff/diff.go sanitizedReader (a golang.org/x/text/transform
// Reader around the same sanitizer as ContentOut): the sanitized bytes before
// the first invalid UTF-8 sequence, then the read error there. The sanitizer
// waits for more input at an invalid sequence, so the reader fails with
// "invalid UTF-8 string" at EOF, or with a short source buffer once the
// remainder no longer fits its buffer.
func ghSanitizedReaderBytes(raw []byte) ([]byte, error) {
	var out bytes.Buffer
	out.Grow(len(raw))
	for i := 0; i < len(raw); {
		r, size := utf8.DecodeRune(raw[i:])
		if r == utf8.RuneError && size < 2 {
			if len(raw)-i >= ghTransformBufSize {
				return out.Bytes(), errGHTransformShortSrc
			}
			return out.Bytes(), errGHInvalidUTF8
		}
		if repl, ok := ghASCIISanitizerCaret(r); ok {
			out.WriteString(repl)
		} else {
			out.Write(raw[i : i+size])
		}
		i += size
	}
	return out.Bytes(), nil
}

// ghASCIISanitizerCaret ports go-gh v2.17.1 pkg/asciisanitizer
// mapControlToCaret (the map values are Go raw strings, so 28 and 156 map
// to a caret followed by two backslashes).
func ghASCIISanitizerCaret(r rune) (string, bool) {
	switch {
	case r == 9 || r == 10 || r == 11 || r == 13:
		return "", false
	case r >= 0 && r <= 31:
		return ghCaretNotation(r), true
	case r >= 128 && r <= 159:
		return ghCaretNotation(r - 128), true
	default:
		return "", false
	}
}

func ghCaretNotation(c rune) string {
	if c == 28 {
		return `^\\`
	}
	return "^" + string(rune('@'+c))
}

// `repo view` text rendering matching `gh 2.107.0`.

func renderRepoViewOutput(selectedRepo string, res *githubapi.RepoViewResult, branch string, ioState ghIO) string {
	// Match cli/cli v2.107.0 pkg/cmd/repo/view/view.go#L151 (`fullName := ghrepo.FullName(toView)`),
	// preserving the resolved repository selector spelling rather than GraphQL `nameWithOwner`.
	fullName := gwclient.SanitizeDisplayText(selectedRepo)
	if fullName == "" {
		fullName = gwclient.SanitizeDisplayText(res.NameWithOwner)
	}
	desc := ""
	if res.Description != nil {
		desc = gwclient.SanitizeDisplayText(*res.Description)
	}
	if !ioState.stdoutTTY {
		var b strings.Builder
		fmt.Fprintf(&b, "name:\t%s\n", fullName)
		fmt.Fprintf(&b, "description:\t%s\n", desc)
		if res.Readme != nil {
			b.WriteString("--\n")
			// cli/cli v2.107.0 pkg/cmd/repo/view/view.go#L159 (`fmt.Fprint(stdout, readme.Content)`).
			b.WriteString(gwclient.SanitizeMultilineDisplayText(*res.Readme))
			b.WriteByte('\n')
		}
		return b.String()
	}

	ttyDesc := desc
	if ttyDesc == "" {
		ttyDesc = ioState.cs.gray("No description provided")
	}
	var readmeContent string
	if res.Readme == nil {
		readmeContent = ioState.cs.gray("This repository does not have a README")
	} else {
		readmeContent = gwclient.SanitizeMultilineDisplayText(*res.Readme)
	}
	openURL := "https://github.com/" + fullName
	if branch != "" {
		openURL += "/tree/" + url.QueryEscape(gwclient.SanitizeDisplayText(branch))
	}
	viewLine := ioState.cs.gray("View this repository on GitHub: " + openURL)
	return fmt.Sprintf("%s\n%s\n\n%s\n\n%s\n", ioState.cs.bold(fullName), ttyDesc, readmeContent, viewLine)
}

// `run view` & `run watch` text rendering matching `gh 2.107.0`.

func isGHRunFailureState(conclusion string) bool {
	switch conclusion {
	case "action_required", "failure", "startup_failure", "timed_out":
		return true
	default:
		return false
	}
}

func ghRunSymbol(cs ghColorScheme, status, conclusion string) (string, func(string) string) {
	if status == "completed" {
		switch conclusion {
		case "success":
			return "✓", cs.green
		case "skipped", "neutral":
			return "-", cs.gray
		default:
			return "X", cs.red
		}
	}
	return "*", cs.yellow
}

func renderGHRunHeader(cs ghColorScheme, run githubapi.CIRunItem, ago, prSuffix string, attempt int) string {
	branch := gwclient.SanitizeDisplayText(run.HeadBranch)
	wfName := gwclient.SanitizeDisplayText(run.WorkflowName)
	event := gwclient.SanitizeDisplayText(run.Event)
	title := fmt.Sprintf("%s %s%s", cs.bold(branch), wfName, prSuffix)
	sym, symColor := ghRunSymbol(cs, run.Status, run.Conclusion)
	idStr := cs.cyan(strconv.FormatInt(run.ID, 10))
	attemptLabel := ""
	if attempt > 0 {
		attemptLabel = fmt.Sprintf(" (Attempt #%d)", attempt)
	}
	return fmt.Sprintf("%s %s · %s%s\nTriggered via %s %s", symColor(sym), title, idStr, attemptLabel, event, ago)
}

func renderGHJobs(cs ghColorScheme, jobs []githubapi.CIJob, verbose bool) string {
	lines := make([]string, 0, len(jobs))
	for _, job := range jobs {
		var started, completed time.Time
		if job.StartedAt != nil {
			started, _ = time.Parse(time.RFC3339Nano, *job.StartedAt)
		}
		if job.CompletedAt != nil {
			completed, _ = time.Parse(time.RFC3339Nano, *job.CompletedAt)
		}
		elapsed := completed.Sub(started)
		elapsedStr := fmt.Sprintf(" in %s", elapsed)
		if elapsed < 0 {
			elapsedStr = ""
		}
		conc := derefStr(job.Conclusion)
		sym, symColor := ghRunSymbol(cs, job.Status, conc)
		idStr := cs.cyan(strconv.FormatInt(job.ID, 10))
		name := gwclient.SanitizeDisplayText(job.Name)
		lines = append(lines, fmt.Sprintf("%s %s%s (ID %s)", symColor(sym), cs.bold(name), elapsedStr, idStr))
		if verbose || isGHRunFailureState(conc) {
			for _, step := range job.Steps {
				stepConc := derefStr(step.Conclusion)
				stepSym, stepSymColor := ghRunSymbol(cs, step.Status, stepConc)
				stepName := gwclient.SanitizeDisplayText(step.Name)
				lines = append(lines, fmt.Sprintf("  %s %s", stepSymColor(stepSym), stepName))
			}
		}
	}
	return strings.Join(lines, "\n")
}

func renderGHAnnotations(cs ghColorScheme, annotations []githubapi.CIAnnotation, jobs []githubapi.CIJob) string {
	jobNames := make(map[int64]string, len(jobs))
	for _, j := range jobs {
		jobNames[j.ID] = gwclient.SanitizeDisplayText(j.Name)
	}
	lines := make([]string, 0, len(annotations)*2)
	for _, a := range annotations {
		var sym string
		switch a.Level {
		case "failure":
			sym = cs.failureIcon()
		case "warning":
			sym = cs.warningIcon()
		default:
			sym = "-"
		}
		msg := gwclient.SanitizeMultilineDisplayText(a.Message)
		jobName := jobNames[a.JobID]
		path := gwclient.SanitizeDisplayText(a.Path)
		lines = append(lines, fmt.Sprintf("%s %s", sym, msg))
		lines = append(lines, cs.gray(fmt.Sprintf("%s: %s#%d\n", jobName, path, a.StartLine)))
	}
	return strings.Join(lines, "\n")
}

func ghRunStartedTime(run githubapi.CIRunItem) time.Time {
	if run.StartedAt != nil && *run.StartedAt != "" {
		if t, err := time.Parse(time.RFC3339Nano, *run.StartedAt); err == nil && !t.IsZero() {
			return t
		}
	}
	t, _ := time.Parse(time.RFC3339Nano, run.CreatedAt)
	return t
}

func renderRunViewSummary(res *githubapi.CIRunViewResult, repo string, requestedAttempt int, singleJob, verbose bool, now time.Time, cs ghColorScheme) (string, bool) {
	var b strings.Builder
	prSuffix := ""
	if res.Details != nil && res.Details.PullRequest > 0 {
		prSuffix = fmt.Sprintf(" %s#%d", gwclient.SanitizeDisplayText(repo), res.Details.PullRequest)
	}
	ago := ghFuzzyAgo(now, ghRunStartedTime(res.Run))
	runURL := gwclient.SanitizeDisplayText(res.Run.HTMLURL)

	b.WriteByte('\n')
	b.WriteString(renderGHRunHeader(cs, res.Run, ago, prSuffix, requestedAttempt))
	b.WriteString("\n\n")

	if (len(res.Jobs) == 0 && res.Run.Conclusion == "failure") || res.Run.Conclusion == "startup_failure" {
		fmt.Fprintf(&b, "%s %s\n\nFor more information, see: %s\n",
			cs.failureIcon(),
			cs.bold("This run likely failed because of a workflow file issue."),
			cs.bold(runURL))
		return b.String(), true
	}

	if !singleJob {
		b.WriteString(cs.bold("JOBS"))
		b.WriteByte('\n')
		b.WriteString(renderGHJobs(cs, res.Jobs, verbose))
		b.WriteByte('\n')
	} else {
		b.WriteString(renderGHJobs(cs, res.Jobs, true))
		b.WriteByte('\n')
	}

	if res.Details != nil && res.Details.AnnotationsForbidden {
		b.WriteByte('\n')
		b.WriteString(cs.bold("ANNOTATIONS"))
		b.WriteByte('\n')
		b.WriteString(ghAnnotationsForbiddenNote + "\n")
	} else if res.Details != nil && len(res.Details.Annotations) > 0 {
		b.WriteByte('\n')
		b.WriteString(cs.bold("ANNOTATIONS"))
		b.WriteByte('\n')
		b.WriteString(renderGHAnnotations(cs, res.Details.Annotations, res.Jobs))
		b.WriteByte('\n')
	}

	if !singleJob {
		if res.Details != nil && len(res.Details.Artifacts) > 0 {
			b.WriteByte('\n')
			b.WriteString(cs.bold("ARTIFACTS"))
			b.WriteByte('\n')
			for _, a := range res.Details.Artifacts {
				badge := ""
				if a.Expired {
					badge = cs.gray(" (expired)")
				}
				fmt.Fprintf(&b, "%s%s\n", gwclient.SanitizeDisplayText(a.Name), badge)
			}
		}

		b.WriteByte('\n')
		if isGHRunFailureState(res.Run.Conclusion) {
			fmt.Fprintf(&b, "To see what failed, try: gh run view %d --log-failed\n", res.Run.ID)
		} else if len(res.Jobs) == 1 {
			fmt.Fprintf(&b, "For more information about the job, try: gh run view --job=%d\n", res.Jobs[0].ID)
		} else {
			b.WriteString("For more information about a job, try: gh run view --job=<job-id>\n")
		}
		b.WriteString(cs.gray("View this run on GitHub: "+runURL) + "\n")
		return b.String(), isGHRunFailureState(res.Run.Conclusion)
	}

	var sel githubapi.CIJob
	if len(res.Jobs) > 0 {
		sel = res.Jobs[0]
	}
	selConc := derefStr(sel.Conclusion)
	b.WriteByte('\n')
	if isGHRunFailureState(selConc) {
		fmt.Fprintf(&b, "To see the logs for the failed steps, try: gh run view --log-failed --job=%d\n", sel.ID)
	} else {
		fmt.Fprintf(&b, "To see the full job log, try: gh run view --log --job=%d\n", sel.ID)
	}
	b.WriteString(cs.gray("View this run on GitHub: "+runURL) + "\n")
	return b.String(), isGHRunFailureState(selConc)
}

func renderRunWatchFrame(res *githubapi.CIRunViewResult, repo string, now time.Time, cs ghColorScheme) string {
	var b strings.Builder
	prSuffix := ""
	if res.Details != nil && res.Details.PullRequest > 0 {
		prSuffix = fmt.Sprintf(" %s#%d", gwclient.SanitizeDisplayText(repo), res.Details.PullRequest)
	}
	ago := ghFuzzyAgo(now, ghRunStartedTime(res.Run))
	b.WriteString(renderGHRunHeader(cs, res.Run, ago, prSuffix, 0))
	b.WriteString("\n\n")
	if len(res.Jobs) == 0 {
		return b.String()
	}
	b.WriteString(cs.bold("JOBS"))
	b.WriteByte('\n')
	b.WriteString(renderGHJobs(cs, res.Jobs, true))
	b.WriteByte('\n')
	if res.Details != nil && res.Details.AnnotationsForbidden {
		// gh's watch frame prints the note without a final newline.
		b.WriteByte('\n')
		b.WriteString(cs.bold("ANNOTATIONS"))
		b.WriteByte('\n')
		b.WriteString(ghAnnotationsForbiddenNote)
	} else if res.Details != nil && len(res.Details.Annotations) > 0 {
		b.WriteByte('\n')
		b.WriteString(cs.bold("ANNOTATIONS"))
		b.WriteByte('\n')
		b.WriteString(renderGHAnnotations(cs, res.Details.Annotations, res.Jobs))
		b.WriteByte('\n')
	}
	return b.String()
}

// ghAnnotationsForbiddenNote is what gh 2.107.0 prints under ANNOTATIONS
// when GitHub answers the annotation request with 403.
const ghAnnotationsForbiddenNote = "requesting annotations returned 403 Forbidden as the token does not have sufficient permissions. Note that it is not currently possible to create a fine-grained PAT with the `checks:read` permission."

func derefStr(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}
