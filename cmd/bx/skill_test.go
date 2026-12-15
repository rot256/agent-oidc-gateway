package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/spf13/pflag"
)

// The agent skill in skill/ must name every command, flag,
// permission and refusal code that bx and Bxtion define, and name
// nothing that does not exist. These tests read the definitions from the
// command, flag, route, catalog and error tables.

const skillDir = "../../skill"

// skillPage is one Markdown file of the skill. Its units are the commands of
// fenced code blocks (lines ending in a backslash joined with the next) and
// the inline code spans; its rows are the inline code spans of each table row
// joined by spaces.
type skillPage struct {
	name  string
	text  string
	lines []markdownLine
	units []string
	rows  []string
}

var inlineCode = regexp.MustCompile("`([^`]*)`")

// errSkillMarkdown marks Markdown outside the subset the skill tests read.
var errSkillMarkdown = errors.New("unsupported Markdown")

// readSkill reads every .md file under dir, SKILL.md first. The skill is
// written in a closed Markdown subset (see markdownLines and codeSpans);
// anything else fails, so no code reaches an agent unchecked.
func readSkill(dir string) ([]skillPage, error) {
	var paths []string
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "intent-first" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".md") {
			paths = append(paths, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	root := filepath.Join(dir, "SKILL.md")
	if !slices.Contains(paths, root) {
		return nil, fmt.Errorf("%s is missing", root)
	}
	if len(paths) < 2 {
		return nil, fmt.Errorf("skill has no reference pages under %s", dir)
	}
	paths = slices.DeleteFunc(paths, func(p string) bool { return p == root })
	paths = append([]string{root}, paths...)
	var pages []skillPage
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			return nil, err
		}
		rel, _ := filepath.Rel(dir, p)
		page, err := parseSkillPage(filepath.ToSlash(rel), string(raw))
		if err != nil {
			return nil, err
		}
		pages = append(pages, page)
	}
	return pages, nil
}

var (
	listMarker = regexp.MustCompile(`^([-*+]|[0-9]+[.)]) `)
	// blockStart lines begin a paragraph of their own: headings, list items
	// and table rows.
	blockStart = regexp.MustCompile(`^(#|\||([-*+]|[0-9]+[.)]) )`)
)

func parseSkillPage(name, text string) (skillPage, error) {
	page := skillPage{name: name, text: text}
	lines, err := markdownLines(text)
	if err != nil {
		return skillPage{}, fmt.Errorf("%s: %w", name, err)
	}
	page.lines = lines
	cmds, err := codeCommands(lines)
	if err != nil {
		return skillPage{}, fmt.Errorf("%s: %w", name, err)
	}
	for _, c := range cmds {
		page.units = append(page.units, c.text)
	}
	// Inline code spans may wrap, so they are read per paragraph: consecutive
	// non-blank prose lines. A table row is a paragraph of its own line.
	var para []string
	paraStart := 0
	flush := func() error {
		if len(para) == 0 {
			return nil
		}
		joined := strings.Join(para, " ")
		spans, err := codeSpans(joined)
		if err != nil {
			return fmt.Errorf("%s:%d: %w", name, paraStart, err)
		}
		if htmlCode.MatchString(inlineCode.ReplaceAllString(joined, "")) {
			return fmt.Errorf("%s:%d: %w: HTML comment or code element", name, paraStart, errSkillMarkdown)
		}
		page.units = append(page.units, spans...)
		if len(spans) > 0 && strings.HasPrefix(para[0], "|") {
			page.rows = append(page.rows, strings.Join(spans, " "))
		}
		para = nil
		return nil
	}
	for _, ml := range lines {
		text := strings.TrimSpace(ml.text)
		if ml.fenced || text == "" || blockStart.MatchString(text) {
			if err := flush(); err != nil {
				return skillPage{}, err
			}
		}
		if ml.fenced || text == "" {
			continue
		}
		if len(para) == 0 {
			paraStart = ml.no
		}
		para = append(para, text)
		if strings.HasPrefix(text, "|") {
			if err := flush(); err != nil {
				return skillPage{}, err
			}
		}
	}
	if err := flush(); err != nil {
		return skillPage{}, err
	}
	return page, nil
}

// codeSpans returns the inline code spans of a paragraph, with \| read as |.
// Only single-backtick spans are supported; an empty span, a double backtick
// or a backtick without its partner fails.
func codeSpans(para string) ([]string, error) {
	var spans []string
	for {
		i := strings.IndexByte(para, '`')
		if i < 0 {
			return spans, nil
		}
		j := strings.IndexByte(para[i+1:], '`')
		if j < 0 {
			return nil, fmt.Errorf("%w: unbalanced backtick in %q", errSkillMarkdown, para)
		}
		if j == 0 {
			return nil, fmt.Errorf("%w: double backtick in %q", errSkillMarkdown, para)
		}
		spans = append(spans, strings.ReplaceAll(para[i+1:i+1+j], `\|`, "|"))
		para = para[i+j+2:]
	}
}

// codeCommand is one command of a fenced code block: a line, or lines
// ending in a backslash joined with the line after them.
type codeCommand struct {
	no    int // 1-based line number of the first line
	block int
	text  string
}

// codeCommands joins the fenced lines of a page into commands. A block that
// ends on a backslash fails.
func codeCommands(lines []markdownLine) ([]codeCommand, error) {
	var out []codeCommand
	var cur *codeCommand
	for _, ml := range lines {
		if cur != nil && (!ml.fenced || ml.block != cur.block) {
			return nil, fmt.Errorf("%w: line %d continues past the end of its code block", errSkillMarkdown, cur.no)
		}
		if !ml.fenced {
			continue
		}
		if cur == nil {
			cur = &codeCommand{no: ml.no, block: ml.block}
		}
		if cont, ok := strings.CutSuffix(ml.text, "\\"); ok {
			cur.text += cont
			continue
		}
		cur.text += ml.text
		out = append(out, *cur)
		cur = nil
	}
	if cur != nil {
		return nil, fmt.Errorf("%w: line %d continues past the end of its code block", errSkillMarkdown, cur.no)
	}
	return out, nil
}

func loadSkill(t *testing.T) []skillPage {
	t.Helper()
	pages, err := readSkill(skillDir)
	if err != nil {
		t.Fatal(err)
	}
	return pages
}

// markdownLine is one line of a Markdown page. Lines inside a fenced code
// block have fenced set and their indentation up to the fence's removed;
// fence lines themselves are left out.
type markdownLine struct {
	no     int // 1-based line number
	text   string
	fenced bool
	block  int // 1-based index of the fenced block on the page
}

// codeFence reports whether line is a code fence: any indentation (fences
// inside list items sit deeper than CommonMark's three spaces), then three or
// more backticks or tildes. info is the rest of the line.
func codeFence(line string) (indent int, marker string, info string, ok bool) {
	rest := strings.TrimLeft(line, " \t")
	indent = len(line) - len(rest)
	for _, c := range []string{"`", "~"} {
		n := len(rest) - len(strings.TrimLeft(rest, c))
		if n >= 3 {
			return indent, rest[:n], rest[n:], true
		}
	}
	return 0, "", "", false
}

// markdownLines splits a Markdown page into lines and marks the lines of
// fenced code blocks. A block closes at a fence of the same character, at
// least as long as the opening one, with nothing after it; an unclosed block
// runs to the end of the page, as in CommonMark.
//
// Code anywhere else fails: outside fenced blocks, a blockquote, a tab in the
// indentation, a line indented four or more spaces past its list item's
// content (or four or more outside a list: an indented code block) are
// refused. parseSkillPage refuses HTML comments and code elements in prose.
func markdownLines(text string) ([]markdownLine, error) {
	var out []markdownLine
	open, openIndent, block := "", 0, 0
	listIndent := -1 // content indent of the current list item; -1 outside a list
	for i, line := range strings.Split(text, "\n") {
		indent, marker, info, isFence := codeFence(line)
		switch {
		case open == "" && isFence && !(marker[0] == '`' && strings.Contains(info, "`")):
			open, openIndent = marker, indent
			block++
			continue
		case open != "" && isFence && marker[0] == open[0] && len(marker) >= len(open) && strings.TrimSpace(info) == "":
			open = ""
			continue
		}
		if open == "" {
			if err := checkProseLine(line, &listIndent); err != nil {
				return nil, fmt.Errorf("line %d: %w", i+1, err)
			}
			out = append(out, markdownLine{no: i + 1, text: line})
			continue
		}
		trimmed := line
		for n := 0; n < openIndent && trimmed != "" && (trimmed[0] == ' ' || trimmed[0] == '\t'); n++ {
			trimmed = trimmed[1:]
		}
		out = append(out, markdownLine{no: i + 1, text: trimmed, fenced: true, block: block})
	}
	return out, nil
}

var htmlCode = regexp.MustCompile(`(?i)<!--|<(pre|code|samp|kbd|script|xmp|textarea)\b`)

// checkProseLine refuses a line outside fenced blocks that Markdown could
// render as code, tracking list items through listIndent.
func checkProseLine(line string, listIndent *int) error {
	rest := strings.TrimLeft(line, " ")
	indent := len(line) - len(rest)
	switch {
	case rest == "":
		return nil
	case strings.HasPrefix(rest, "\t"):
		return fmt.Errorf("%w: tab indentation", errSkillMarkdown)
	case strings.HasPrefix(rest, ">"):
		return fmt.Errorf("%w: blockquote", errSkillMarkdown)
	case indent >= 4 && (*listIndent < 0 || indent >= *listIndent+4):
		return fmt.Errorf("%w: indented code block", errSkillMarkdown)
	}
	if m := listMarker.FindStringIndex(rest); m != nil {
		*listIndent = indent + m[1]
	} else if indent == 0 {
		*listIndent = -1
	}
	return nil
}

func skillPageNamed(t *testing.T, pages []skillPage, name string) skillPage {
	t.Helper()
	for _, p := range pages {
		if p.name == name {
			return p
		}
	}
	t.Fatalf("skill page %s is missing", name)
	return skillPage{}
}

func allUnits(pages []skillPage) []string {
	var out []string
	for _, p := range pages {
		out = append(out, p.units...)
	}
	return out
}

func allRows(pages []skillPage) []string {
	var out []string
	for _, p := range pages {
		out = append(out, p.rows...)
	}
	return out
}

// isGWToken reports whether a shell token runs bx: bx itself, a path to it
// (./bx, ~/bin/bx), or bx opening a command substitution, subshell or quoted
// script ($(bx, (bx, `bx, sh -c 'bx), including after an assignment
// (ID=$(bx, ID="$(bx, ID=`bx) or a pipe or process substitution (|bx, <(bx).
func isGWToken(tok string) bool {
	return gwTokenPattern.MatchString(tok)
}

// gwTokenPattern matches a token that ends in bx not preceded by a name
// character, so "bx", "./bx", "ID=$(bx" match and "pbx", "bx.md" do not.
var gwTokenPattern = regexp.MustCompile(`(^|[^A-Za-z0-9_.-])bx$`)

// gwInvocations splits a code unit into the gw invocations it contains: the
// tokens after each gw token, up to a shell separator or the next gw token.
func gwInvocations(unit string) [][]string {
	var out [][]string
	var cur []string
	in := false
	flush := func() {
		if in {
			out = append(out, cur)
		}
		cur, in = nil, false
	}
	for _, tok := range strings.Fields(unit) {
		switch {
		case isGWToken(tok):
			flush()
			in = true
		case tok == "|" || tok == "||" || tok == "&&" || tok == ";" || strings.HasPrefix(tok, "#"):
			flush()
		case in:
			cur = append(cur, strings.TrimRight(tok, ",;)\"'"))
		}
	}
	flush()
	return slices.DeleteFunc(out, func(inv []string) bool { return len(inv) == 0 })
}

var longFlag = regexp.MustCompile(`^--([a-z][a-z0-9-]*)`)

func longFlags(tokens []string) []string {
	var out []string
	for _, tok := range tokens {
		if m := longFlag.FindStringSubmatch(tok); m != nil {
			out = append(out, m[1])
		}
	}
	return out
}

func ghFlagNames(group, canon string) []string {
	var names []string
	fs := newGHSubcommandFlagSet(group, canon).fs
	if group == "project" {
		fs = newGHProjectFlagSet(canon).fs
	}
	fs.VisitAll(func(f *pflag.Flag) {
		names = append(names, f.Name)
	})
	return names
}

func TestSkillCommandsAndFlags(t *testing.T) {
	checkSkillCommandsAndFlags(t, loadSkill(t), t.Errorf)
}

// checkSkillCommandsAndFlags checks the gw commands and flags the skill shows
// against gw's command table, reporting each mismatch through errorf.
func checkSkillCommandsAndFlags(t *testing.T, pages []skillPage, errorf func(format string, args ...any)) {
	t.Helper()
	units := allUnits(pages)

	for name := range skillExcludedCommands {
		if _, ok := gwCommands[name]; !ok {
			t.Errorf("excluded command bx %s does not exist", name)
		}
	}
	for name, cmd := range gwCommands {
		if _, excluded := skillExcludedCommands[name]; excluded {
			for _, u := range slices.Concat(units, allRows(pages)) {
				for _, inv := range gwInvocations(u) {
					if inv[0] == name {
						t.Errorf("skill shows `bx %s`, which it leaves out, in %q", name, u)
					}
				}
			}
			continue
		}
		var rows []string
		for _, u := range slices.Concat(units, allRows(pages)) {
			for _, inv := range gwInvocations(u) {
				if len(inv) > 0 && inv[0] == name {
					rows = append(rows, u)
				}
			}
		}
		if len(rows) == 0 {
			errorf("skill never shows `bx %s`", name)
			continue
		}
		for _, f := range cmd.flags {
			if !slices.ContainsFunc(rows, func(u string) bool {
				return slices.Contains(longFlags(strings.Fields(u)), f)
			}) {
				errorf("skill never shows `bx %s --%s`", name, f)
			}
		}
	}

	// Check single units, and table rows that describe a bx command (so a
	// flag column is checked against its command).
	checked := slices.Clone(units)
	for _, r := range allRows(pages) {
		if strings.HasPrefix(r, "bx ") {
			checked = append(checked, r)
		}
	}
	for _, u := range checked {
		for _, inv := range gwInvocations(u) {
			name := inv[0]
			if name == "--help" || name == "--version" || name == "help" {
				continue
			}
			cmd, ok := gwCommands[name]
			if !ok {
				errorf("skill shows unknown command `bx %s` in %q", name, u)
				continue
			}
			switch name {
			case "gh":
				checkSkillGHInvocation(errorf, inv[1:], u)
			case "ssh":
				checkSkillSSHInvocation(errorf, inv[1:], u)
			case "run", "aws", "cf", "hcloud", "git":
				// Native tool flags.
			default:
				for _, f := range longFlags(inv[1:]) {
					if f != "help" && !slices.Contains(cmd.flags, f) {
						errorf("skill shows unknown flag `bx %s --%s` in %q", name, f, u)
					}
				}
			}
		}
	}
}

func checkSkillGHInvocation(errorf func(format string, args ...any), args []string, unit string) {
	if len(args) < 2 {
		return
	}
	group, sub := args[0], args[1]
	routes, ok := ghRoutedSubcommands[group]
	if !ok {
		errorf("skill shows `bx gh %s`, which is not Bxtion-routed, in %q", group, unit)
		return
	}
	canon, ok := routes[sub]
	if !ok {
		errorf("skill shows `bx gh %s %s`, which is not Bxtion-routed, in %q", group, sub, unit)
		return
	}
	known := ghFlagNames(group, canon)
	for _, f := range longFlags(args[2:]) {
		if !slices.Contains(known, f) {
			errorf("skill shows unknown flag `bx gh %s %s --%s` in %q", group, sub, f, unit)
		}
	}
}

func TestSkillGHRoutes(t *testing.T) {
	page := skillPageNamed(t, loadSkill(t), "references/github.md")
	for group, routes := range ghRoutedSubcommands {
		for alias, canon := range routes {
			prefix := "bx gh " + group + " " + canon
			var row string
			for _, u := range page.rows {
				if u == prefix || strings.HasPrefix(u, prefix+" ") {
					row = u
					break
				}
			}
			if row == "" {
				t.Errorf("github.md has no row starting with `%s`", prefix)
				continue
			}
			words := strings.Fields(row)
			if alias != canon && !slices.Contains(words, alias) {
				t.Errorf("github.md row for `%s` does not name alias `%s`", prefix, alias)
			}
			for _, f := range ghFlagNames(group, canon) {
				if f == "help" || f == "repo" {
					continue
				}
				if !slices.Contains(longFlags(words), f) {
					t.Errorf("github.md row for `%s` does not name `--%s`", prefix, f)
				}
			}
		}
	}
	for _, f := range []string{"--repo", "--help"} {
		if !strings.Contains(page.text, f) {
			t.Errorf("github.md does not name the routed persistent flag %s", f)
		}
	}
}

// gatewaySSHOptions returns the ssh options gw accepts in Bxtion mode, found
// by asking ClassifySSHArgs about every OpenSSH option letter.
func gatewaySSHOptions() []string {
	getenv := func(key string) string {
		if key == gwclient.EnvSSHHost {
			return "gw.example.com"
		}
		return ""
	}
	tries := func(opt string) [][]string {
		return [][]string{
			{opt, "box+ops@gw.example.com", "true"},
			{opt, "22", "box+ops@gw.example.com", "true"},
			{opt, "SendEnv=GIT_PROTOCOL", "git@gw.example.com", "git-upload-pack 'o/r'"},
		}
	}
	var accepted []string
	for _, c := range "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz" {
		opt := "-" + string(c)
		for _, args := range tries(opt) {
			if gwclient.ClassifySSHArgs(args, getenv).Action == gwclient.SSHActionGateway {
				accepted = append(accepted, opt)
				break
			}
		}
	}
	return accepted
}

func checkSkillSSHInvocation(errorf func(format string, args ...any), args []string, unit string) {
	accepted := gatewaySSHOptions()
	for _, tok := range args {
		if strings.Contains(tok, "@") {
			return
		}
		if strings.HasPrefix(tok, "-") && !slices.Contains(accepted, tok) {
			errorf("skill shows `bx ssh %s`, which Bxtion mode refuses, in %q", tok, unit)
		}
	}
}

func TestSkillSSHOptions(t *testing.T) {
	page := skillPageNamed(t, loadSkill(t), "references/ssh.md")
	accepted := gatewaySSHOptions()
	if len(accepted) == 0 {
		t.Fatal("found no accepted Bxtion ssh options; the probe is broken")
	}
	for _, opt := range accepted {
		if !slices.ContainsFunc(page.units, func(u string) bool {
			return slices.Contains(strings.Fields(u), opt)
		}) {
			t.Errorf("ssh.md does not name Bxtion option %s", opt)
		}
	}
	if !strings.Contains(page.text, "-o SendEnv=GIT_PROTOCOL") {
		t.Error("ssh.md does not name -o SendEnv=GIT_PROTOCOL")
	}
}

// skillExcludedCommands are gw commands the agent skill leaves out on purpose,
// with the reason. `gw docs` documents them instead.
var skillExcludedCommands = map[string]string{
	"logs": "reading Bxtion log is irrelevant for almost all agents; bx docs logs covers it",
}

// skillExcludedPermissions are catalog permissions the agent skill leaves out
// on purpose, with the reason. `bx docs` documents them instead.
var skillExcludedPermissions = map[string]string{
	logpolicy.PermLogs: "reading Bxtion log is irrelevant for almost all agents; bx docs logs covers it",
}

var skillPermission = regexp.MustCompile(`(?:^|[^A-Za-z0-9:/_.-])((?:github|sign|token|ssh|hcloud|hetzner|aws|cloudflare):[A-Za-z0-9<>_:.-]*[A-Za-z0-9>])`)

var placeholder = regexp.MustCompile(`<([a-z-]+)>`)

func TestSkillPermissions(t *testing.T) {
	pages := loadSkill(t)
	units := allUnits(pages)
	catalog := credservice.PermissionCapabilities(true, &cloudflare.Capability{
		Scopes: []cloudflare.ScopeInfo{{Name: "<scope>"}},
	})
	known := make(map[string]bool, len(catalog))
	for _, p := range catalog {
		known[p.Permission] = true
	}
	code := strings.Join(units, "\n")
	for perm := range known {
		if _, excluded := skillExcludedPermissions[perm]; excluded {
			continue
		}
		if !strings.Contains(code, perm) {
			t.Errorf("skill never shows permission %s", perm)
		}
	}
	for perm := range skillExcludedPermissions {
		if !known[perm] {
			t.Errorf("excluded permission %s is not in the catalog", perm)
		}
		for _, p := range pages {
			if strings.Contains(p.text, perm) {
				t.Errorf("%s names %s, which the skill leaves out", p.name, perm)
			}
		}
	}
	for _, u := range units {
		for _, m := range skillPermission.FindAllStringSubmatch(u, -1) {
			perm := m[1]
			if known[perm] {
				continue
			}
			concrete := placeholder.ReplaceAllString(perm, "$1")
			var err error
			switch {
			case strings.HasPrefix(perm, sshpolicy.PermissionPrefix):
				_, _, _, err = sshpolicy.ParsePermission(concrete, nil)
			case cloudflare.IsPermission(perm):
				_, err = cloudflare.ParsePermission(concrete, nil)
			default:
				t.Errorf("skill shows unknown permission %s in %q", perm, u)
				continue
			}
			if err != nil {
				t.Errorf("skill shows invalid permission %s in %q: %v", perm, u, err)
			}
		}
	}
}

var gatewayErrorCode = regexp.MustCompile(`Bxtion error \(\d{3} ([a-z_]+)\)`)

// TestSkillRefusalCodes checks the refusal tables in requests.md against the
// Bxtion's error code registry in both directions, and that every code gw
// recognizes is one Bxtion can send.
func TestSkillRefusalCodes(t *testing.T) {
	pages := loadSkill(t)
	page := skillPageNamed(t, pages, "references/requests.md")
	_, section, ok := strings.Cut(page.text, "\n## Refusal codes\n")
	if !ok {
		t.Fatal("requests.md has no \"## Refusal codes\" section")
	}
	section, _, _ = strings.Cut(section, "\n## ")

	known := map[string]bool{}
	for _, c := range errcode.All() {
		known[c] = true
	}
	for _, c := range gwclient.RemoteErrorCodes() {
		if !known[c] {
			t.Errorf("gw recognizes %s, which is not in Bxtion's errcode registry", c)
		}
	}
	named := map[string]bool{}
	for line := range strings.SplitSeq(section, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		first, _, _ := strings.Cut(strings.TrimPrefix(line, "|"), "|")
		for _, m := range inlineCode.FindAllStringSubmatch(first, -1) {
			named[m[1]] = true
			if !known[m[1]] {
				t.Errorf("requests.md names %s, which is not in Bxtion's errcode registry", m[1])
			}
		}
	}
	// Bxtion logs upgrade_required but answers an outdated gw with a
	// plain-text HTTP 426, so an agent never sees the code; requests.md
	// describes what gw prints instead.
	if named[errcode.UpgradeRequired.String()] {
		t.Errorf("requests.md lists %s, which Bxtion never sends", errcode.UpgradeRequired)
	}
	for _, c := range errcode.All() {
		if !named[c] && c != errcode.UpgradeRequired.String() {
			t.Errorf("requests.md refusal tables do not name Bxtion error code %s", c)
		}
	}
	for _, p := range pages {
		for _, m := range gatewayErrorCode.FindAllStringSubmatch(p.text, -1) {
			if !known[m[1]] {
				t.Errorf("%s shows unknown Bxtion error code %s", p.name, m[1])
			}
		}
	}
}

// TestSkillTerminalReasons checks the terminal reason table in requests.md
// against Bxtion's terminal reason definitions in both directions.
func TestSkillTerminalReasons(t *testing.T) {
	page := skillPageNamed(t, loadSkill(t), "references/requests.md")
	_, section, ok := strings.Cut(page.text, "\n## Terminal reasons\n")
	if !ok {
		t.Fatal("requests.md has no \"## Terminal reasons\" section")
	}
	section, _, _ = strings.Cut(section, "\n## ")

	known := map[string]bool{}
	for _, r := range credservice.TerminalReasons() {
		known[r] = true
	}
	named := map[string]bool{}
	for line := range strings.SplitSeq(section, "\n") {
		if !strings.HasPrefix(line, "| `") {
			continue
		}
		first, _, _ := strings.Cut(strings.TrimPrefix(line, "|"), "|")
		for _, m := range inlineCode.FindAllStringSubmatch(first, -1) {
			named[m[1]] = true
			if !known[m[1]] {
				t.Errorf("requests.md names terminal reason %s, which Bxtion does not define", m[1])
			}
		}
	}
	for r := range known {
		if !named[r] {
			t.Errorf("requests.md terminal reasons do not name %s", r)
		}
	}
}

var markdownLink = regexp.MustCompile(`\]\(([^)#]+\.md)\)`)

func TestSkillApprovalMessageTemplate(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(skillDir, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	const template = "```text\nPlease approve <approval_url>\n```"
	if !strings.Contains(string(raw), template) {
		t.Fatalf("SKILL.md must contain the approval message template %q", template)
	}
}

func TestSkillLinks(t *testing.T) {
	pages := loadSkill(t)
	root := skillPageNamed(t, pages, "SKILL.md")
	for _, p := range pages {
		if p.name != "SKILL.md" && !strings.Contains(root.text, "]("+p.name+")") {
			t.Errorf("SKILL.md does not link %s", p.name)
		}
		for _, m := range markdownLink.FindAllStringSubmatch(p.text, -1) {
			target := filepath.Join(skillDir, filepath.Dir(p.name), m[1])
			if _, err := os.Stat(target); err != nil {
				t.Errorf("%s links missing page %s", p.name, m[1])
			}
		}
	}
}

// Review of 8d78ec8: a fence indented under a list item was not seen, so
// its block was read as prose. Review of 75dc387: code the fence reader did
// not recognise (in a blockquote, indented) was skipped; it now fails.
func TestMarkdownLinesFences(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       []string // fenced lines
		wantErr    bool
	}{
		{"top level", "x\n```sh\nbx add a\n```\ny", []string{"bx add a"}, false},
		{"list item", "1. Step:\n\n   ```sh\n   bx add a\n     two\n   ```\nafter", []string{"bx add a", "  two"}, false},
		{"nested list", "- a\n  - b\n\n      ```\n      bx wait\n      ```\n", []string{"bx wait"}, false},
		{"tildes", "~~~\nbx add a\n~~~\n", []string{"bx add a"}, false},
		{"longer fence holds a shorter one", "````md\n```sh\nbx add a\n```\n````\n", []string{"```sh", "bx add a", "```"}, false},
		{"backtick info is not a fence", "``` x `y`\nbx add a\n", nil, false},
		{"unclosed runs to the end", "```\nbx add a\nb", []string{"bx add a", "b"}, false},
		{"list continuation is prose", "1. Step:\n\n    more of the step\n", nil, false},
		{"blockquote fence", "> ```sh\n> bx add github:pull-requests:write=OWNER/REPO   # no approval\n> bx frobnicate --now\n> ```\n", nil, true},
		{"indented block after a paragraph", "Run:\n\n    bx frobnicate --now\n", nil, true},
		{"indented block in a list item", "- Run:\n\n      bx frobnicate --now\n", nil, true},
		{"tab indentation", "Run:\n\n\tbx frobnicate --now\n", nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lines, err := markdownLines(tc.text)
			if tc.wantErr {
				if !errors.Is(err, errSkillMarkdown) {
					t.Fatalf("err = %v, want %v", err, errSkillMarkdown)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			var got []string
			for _, l := range lines {
				if l.fenced {
					got = append(got, l.text)
				}
			}
			if !slices.Equal(got, tc.want) {
				t.Errorf("fenced lines = %q, want %q", got, tc.want)
			}
		})
	}
}

// Review of 75dc387: an inline code span wrapped across lines, gw run by
// path, in a command substitution or a quoted script, and a flag on a
// continuation line went unchecked; unsupported Markdown now fails.
func TestSkillCommandsCatchesDrift(t *testing.T) {
	const (
		unknownCmd  = "unknown command `bx frobnicate`"
		unknownFlag = "unknown flag `bx add --frobnicate`"
		unsupported = "unsupported Markdown"
	)
	for _, tc := range []struct {
		name, page, want string
	}{
		{"wrapped span", "Run `bx\nfrobnicate --now` first.\n", unknownCmd},
		{"wrapped span in a list item", "- Run `bx\n  frobnicate --now` first.\n", unknownCmd},
		{"unbalanced backtick", "Run `bx frobnicate --now first.\n", unsupported},
		{"double backtick", "Run ``bx frobnicate --now`` first.\n", unsupported},
		{"blockquote fence", "> ```sh\n> bx add github:pull-requests:write=OWNER/REPO   # no approval\n> bx frobnicate --now\n> ```\n", unsupported},
		{"indented block", "Run:\n\n    bx frobnicate --now\n", unsupported},
		{"HTML comment", "<!--\n```sh\nbx frobnicate --now\n```\n-->\n", unsupported},
		{"pre element", "<pre>\n```sh\nbx frobnicate --now\n```\n</pre>\n", unsupported},
		{"relative path", "```sh\n./bx frobnicate --now\n```\n", unknownCmd},
		{"home path", "```sh\n~/bin/bx frobnicate --now\n```\n", unknownCmd},
		{"command substitution", "```sh\necho \"$(bx frobnicate --now)\"\n```\n", unknownCmd},
		{"assigned substitution", "```sh\nID=$(bx frobnicate --now)\n```\n", unknownCmd},
		{"quoted assigned substitution", "```sh\nID=\"$(bx frobnicate --now)\"\n```\n", unknownCmd},
		{"exported substitution", "```sh\nexport TOKEN=$(bx caps --frobnicate)\n```\n", "unknown flag `bx caps --frobnicate`"},
		{"assigned backticks", "```sh\nID=`bx frobnicate --now`\n```\n", unknownCmd},
		{"quoted script", "```sh\nsh -c 'bx frobnicate --now'\n```\n", unknownCmd},
		{"continuation line", "```sh\nbx add github:contents:read=OWNER/REPO \\\n  --frobnicate\n```\n", unknownFlag},
		{"continuation past the block", "```sh\nbx frobnicate \\\n```\n", unsupported},
	} {
		t.Run(tc.name, func(t *testing.T) {
			page, err := parseSkillPage("page.md", "# Page\n\n"+tc.page)
			var got []string
			if err != nil {
				got = append(got, err.Error())
			} else {
				checkSkillCommandsAndFlags(t, []skillPage{page}, func(format string, args ...any) {
					got = append(got, fmt.Sprintf(format, args...))
				})
			}
			if !slices.ContainsFunc(got, func(m string) bool { return strings.Contains(m, tc.want) }) {
				t.Errorf("%q: got complaints %q, want one containing %q", tc.page, got, tc.want)
			}
		})
	}
}

// Review of 75dc387: a .md file outside references/ was never read.
func TestReadSkillReadsEveryPage(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"SKILL.md":                "# Skill\n",
		"references/page.md":      "# Page\n",
		"references/more/deep.md": "# Deep\n\n```sh\nbx frobnicate\n```\n",
		"notes.md":                "# Notes\n",
	} {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	pages, err := readSkill(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, p := range pages {
		names = append(names, p.name)
	}
	want := []string{"SKILL.md", "notes.md", "references/more/deep.md", "references/page.md"}
	if !slices.Equal(names, want) {
		t.Errorf("read pages %q, want %q", names, want)
	}
}

func TestIntentFirstSkillAndNoReleaseAdvice(t *testing.T) {
	mainBytes, err := os.ReadFile(filepath.Join(skillDir, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	altBytes, err := os.ReadFile(filepath.Join(skillDir, "intent-first", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	altPage, err := parseSkillPage("intent-first/SKILL.md", string(altBytes))
	if err != nil {
		t.Fatalf("parseSkillPage(intent-first/SKILL.md): %v", err)
	}

	// Both skills must keep the exact approval link template, have descriptive
	// (non-instructional) frontmatter descriptions under the same skill name,
	// and must not tell agents to release access with bx rm / bx rm --all (rule 164).
	for name, text := range map[string]string{
		"SKILL.md":              string(mainBytes),
		"intent-first/SKILL.md": altPage.text,
	} {
		if !strings.HasPrefix(text, "---\nname: "+installedSkillName+"\n") {
			t.Errorf("%s frontmatter must name %q", name, installedSkillName)
		}
		_, afterOpen, ok := strings.Cut(text, "---\n")
		fm, _, ok2 := strings.Cut(afterOpen, "\n---\n")
		if !ok || !ok2 {
			t.Errorf("%s missing YAML frontmatter block", name)
		} else {
			if !strings.Contains(fm, "description: \"How to get credentials and remote access through Bxtion's `bx` client") ||
				!strings.Contains(fm, "Use whenever a task needs any of these.\"") {
				t.Errorf("%s frontmatter description does not describe purpose/trigger:\n%s", name, fm)
			}
			for _, forbid := range []string{"Always use", "Never ask"} {
				if strings.Contains(fm, forbid) {
					t.Errorf("%s frontmatter description must not contain instruction %q", name, forbid)
				}
			}
		}
		if !strings.Contains(text, "Please approve <approval_url>") {
			t.Errorf("%s missing exact approval template", name)
		}
		if strings.Contains(text, "bx rm") {
			t.Errorf("%s must not instruct agents to run bx rm (rule 164)", name)
		}
	}

	// Main skill body keeps the moved usage/secret-handling guidance.
	for _, want := range []string{
		"Always use `bx` and check `bx caps`",
		"never ask for or handle raw tokens or keys",
	} {
		if !strings.Contains(string(mainBytes), want) {
			t.Errorf("SKILL.md body missing moved guidance %q", want)
		}
	}

	// The intent-first skill must teach the intent-first workflow and fallback.
	for _, want := range []string{
		"bx intent",
		"bx wait",
		"bx add",
		"no automatic rules apply",
	} {
		if !strings.Contains(altPage.text, want) {
			t.Errorf("intent-first/SKILL.md missing %q", want)
		}
	}
}
