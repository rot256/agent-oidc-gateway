package main

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/spf13/pflag"
)

// The agent skill in examples/skills/gw must name every command, flag,
// permission and refusal code that gw and the gateway define, and name
// nothing that does not exist. These tests read the definitions from the
// command, flag, route, catalog and error tables.

const skillDir = "../../examples/skills/gw"

// skillPage is one Markdown file of the skill. Its units are the lines of
// fenced code blocks and the inline code spans; its rows are the inline code
// spans of each table row joined by spaces.
type skillPage struct {
	name  string
	text  string
	units []string
	rows  []string
}

var inlineCode = regexp.MustCompile("`([^`]*)`")

func loadSkill(t *testing.T) []skillPage {
	t.Helper()
	paths := []string{filepath.Join(skillDir, "SKILL.md")}
	refs, err := filepath.Glob(filepath.Join(skillDir, "references", "*.md"))
	if err != nil {
		t.Fatal(err)
	}
	paths = append(paths, refs...)
	var pages []skillPage
	for _, p := range paths {
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		rel, _ := filepath.Rel(skillDir, p)
		page := skillPage{name: filepath.ToSlash(rel), text: string(raw)}
		for _, ml := range markdownLines(page.text) {
			line := ml.text
			if ml.fenced {
				page.units = append(page.units, line)
				continue
			}
			var spans []string
			for _, m := range inlineCode.FindAllStringSubmatch(line, -1) {
				spans = append(spans, strings.ReplaceAll(m[1], `\|`, "|"))
			}
			page.units = append(page.units, spans...)
			if len(spans) > 0 && strings.HasPrefix(line, "|") {
				page.rows = append(page.rows, strings.Join(spans, " "))
			}
		}
		pages = append(pages, page)
	}
	if len(pages) < 2 {
		t.Fatalf("skill has no reference pages under %s", skillDir)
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
func markdownLines(text string) []markdownLine {
	var out []markdownLine
	open, openIndent, block := "", 0, 0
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
			out = append(out, markdownLine{no: i + 1, text: line})
			continue
		}
		trimmed := line
		for n := 0; n < openIndent && trimmed != "" && (trimmed[0] == ' ' || trimmed[0] == '\t'); n++ {
			trimmed = trimmed[1:]
		}
		out = append(out, markdownLine{no: i + 1, text: trimmed, fenced: true, block: block})
	}
	return out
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

// gwInvocations splits a code unit into the gw invocations it contains: the
// tokens after each "gw", up to a shell separator or the next "gw".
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
		case tok == "gw":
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
	newGHSubcommandFlagSet(group, canon).fs.VisitAll(func(f *pflag.Flag) {
		names = append(names, f.Name)
	})
	return names
}

func TestSkillCommandsAndFlags(t *testing.T) {
	pages := loadSkill(t)
	units := allUnits(pages)

	for name, cmd := range gwCommands {
		var rows []string
		for _, u := range slices.Concat(units, allRows(pages)) {
			for _, inv := range gwInvocations(u) {
				if len(inv) > 0 && inv[0] == name {
					rows = append(rows, u)
				}
			}
		}
		if len(rows) == 0 {
			t.Errorf("skill never shows `gw %s`", name)
			continue
		}
		for _, f := range cmd.flags {
			if !slices.ContainsFunc(rows, func(u string) bool {
				return slices.Contains(longFlags(strings.Fields(u)), f)
			}) {
				t.Errorf("skill never shows `gw %s --%s`", name, f)
			}
		}
	}

	// Check single units, and table rows that describe a gw command (so a
	// flag column is checked against its command).
	checked := slices.Clone(units)
	for _, r := range allRows(pages) {
		if strings.HasPrefix(r, "gw ") {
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
				t.Errorf("skill shows unknown command `gw %s` in %q", name, u)
				continue
			}
			switch name {
			case "gh":
				checkSkillGHInvocation(t, inv[1:], u)
			case "ssh":
				checkSkillSSHInvocation(t, inv[1:], u)
			case "run", "aws", "hcloud", "git":
				// Native tool flags.
			default:
				for _, f := range longFlags(inv[1:]) {
					if f != "help" && !slices.Contains(cmd.flags, f) {
						t.Errorf("skill shows unknown flag `gw %s --%s` in %q", name, f, u)
					}
				}
			}
		}
	}
}

func checkSkillGHInvocation(t *testing.T, args []string, unit string) {
	t.Helper()
	if len(args) < 2 {
		return
	}
	group, sub := args[0], args[1]
	routes, ok := ghRoutedSubcommands[group]
	if !ok {
		t.Errorf("skill shows `gw gh %s`, which is not gateway-routed, in %q", group, unit)
		return
	}
	canon, ok := routes[sub]
	if !ok {
		t.Errorf("skill shows `gw gh %s %s`, which is not gateway-routed, in %q", group, sub, unit)
		return
	}
	known := ghFlagNames(group, canon)
	for _, f := range longFlags(args[2:]) {
		if !slices.Contains(known, f) {
			t.Errorf("skill shows unknown flag `gw gh %s %s --%s` in %q", group, sub, f, unit)
		}
	}
}

func TestSkillGHRoutes(t *testing.T) {
	page := skillPageNamed(t, loadSkill(t), "references/github.md")
	for group, routes := range ghRoutedSubcommands {
		for alias, canon := range routes {
			prefix := "gw gh " + group + " " + canon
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

// gatewaySSHOptions returns the ssh options gw accepts in gateway mode, found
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

func checkSkillSSHInvocation(t *testing.T, args []string, unit string) {
	t.Helper()
	accepted := gatewaySSHOptions()
	for _, tok := range args {
		if strings.Contains(tok, "@") {
			return
		}
		if strings.HasPrefix(tok, "-") && !slices.Contains(accepted, tok) {
			t.Errorf("skill shows `gw ssh %s`, which gateway mode refuses, in %q", tok, unit)
		}
	}
}

func TestSkillSSHOptions(t *testing.T) {
	page := skillPageNamed(t, loadSkill(t), "references/ssh.md")
	accepted := gatewaySSHOptions()
	if len(accepted) == 0 {
		t.Fatal("found no accepted gateway ssh options; the probe is broken")
	}
	for _, opt := range accepted {
		if !slices.ContainsFunc(page.units, func(u string) bool {
			return slices.Contains(strings.Fields(u), opt)
		}) {
			t.Errorf("ssh.md does not name gateway option %s", opt)
		}
	}
	if !strings.Contains(page.text, "-o SendEnv=GIT_PROTOCOL") {
		t.Error("ssh.md does not name -o SendEnv=GIT_PROTOCOL")
	}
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
		if !strings.Contains(code, perm) {
			t.Errorf("skill never shows permission %s", perm)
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

var gatewayErrorCode = regexp.MustCompile(`gateway error \(\d{3} ([a-z_]+)\)`)

// TestSkillRefusalCodes checks the refusal tables in requests.md against the
// gateway's error code registry in both directions, and that every code gw
// recognizes is one the gateway can send.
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
			t.Errorf("gw recognizes %s, which is not in the gateway's errcode registry", c)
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
				t.Errorf("requests.md names %s, which is not in the gateway's errcode registry", m[1])
			}
		}
	}
	// The gateway logs upgrade_required but answers an outdated gw with a
	// plain-text HTTP 426, so an agent never sees the code; requests.md
	// describes what gw prints instead.
	if named[errcode.UpgradeRequired.String()] {
		t.Errorf("requests.md lists %s, which the gateway never sends", errcode.UpgradeRequired)
	}
	for _, c := range errcode.All() {
		if !named[c] && c != errcode.UpgradeRequired.String() {
			t.Errorf("requests.md refusal tables do not name gateway error code %s", c)
		}
	}
	for _, p := range pages {
		for _, m := range gatewayErrorCode.FindAllStringSubmatch(p.text, -1) {
			if !known[m[1]] {
				t.Errorf("%s shows unknown gateway error code %s", p.name, m[1])
			}
		}
	}
}

// TestSkillTerminalReasons checks the terminal reason table in requests.md
// against the gateway's terminal reason definitions in both directions.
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
				t.Errorf("requests.md names terminal reason %s, which the gateway does not define", m[1])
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
// its block was read as prose.
func TestMarkdownLinesFences(t *testing.T) {
	for _, tc := range []struct {
		name, text string
		want       []string // fenced lines
	}{
		{"top level", "x\n```sh\ngw add a\n```\ny", []string{"gw add a"}},
		{"list item", "1. Step:\n\n   ```sh\n   gw add a\n     two\n   ```\nafter", []string{"gw add a", "  two"}},
		{"nested list", "- a\n  - b\n\n      ```\n      gw wait\n      ```\n", []string{"gw wait"}},
		{"tildes", "~~~\ngw add a\n~~~\n", []string{"gw add a"}},
		{"longer fence holds a shorter one", "````md\n```sh\ngw add a\n```\n````\n", []string{"```sh", "gw add a", "```"}},
		{"backtick info is not a fence", "``` x `y`\ngw add a\n", nil},
		{"unclosed runs to the end", "```\ngw add a\nb", []string{"gw add a", "b"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []string
			for _, l := range markdownLines(tc.text) {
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
