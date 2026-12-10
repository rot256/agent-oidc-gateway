package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// cfExampleZone stands in for the zone ID placeholders of the examples.
const cfExampleZone = "023e105f4ecef8ad9ca31a8372d0c353"

// cfExampleDocs are the pages with cf examples: the skill and gw docs.
var cfExampleDocs = []string{
	skillDir + "/SKILL.md",
	skillDir + "/references/cloudflare.md",
	"../../internal/docs/content/cloudflare.md",
}

// cfExamplesNeedingProject run only in a cf project directory; their dry run
// fails without one, so the test checks that cf accepts them with --help.
var cfExamplesNeedingProject = [][]string{{"deploy"}}

// TestCFExamplesDryRun runs every cf command in the code blocks of the skill
// and gw docs with --dry-run against the pinned cf, so examples cf would
// refuse (unknown commands, flags or arguments) fail here.
func TestCFExamplesDryRun(t *testing.T) {
	cf := os.Getenv("GW_CF_ORACLE")
	if cf == "" {
		if os.Getenv("GW_REQUIRE_CF_ORACLE") != "" {
			t.Fatal("GW_CF_ORACLE is required")
		}
		t.Skip("set GW_CF_ORACLE to the pinned cf")
	}
	examples := cfExamples(t)
	t.Logf("%d cf examples", len(examples))
	if len(examples) < 5 {
		t.Fatalf("found only %d cf examples", len(examples))
	}
	dir := t.TempDir()
	env := []string{"PATH=" + filepath.Dir(cf) + ":/usr/bin:/bin", "HOME=" + dir, "CF_SEND_TELEMETRY=false"}
	for _, ex := range examples {
		args := append(slices.Clone(ex.args), "--dry-run")
		if slices.ContainsFunc(cfExamplesNeedingProject, func(p []string) bool { return slices.Equal(p, ex.args) }) {
			args = append(slices.Clone(ex.args), "--help")
		}
		cmd := exec.Command(cf, args...)
		cmd.Dir, cmd.Env = dir, env
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Errorf("%s: cf %q: %v\n%s", ex.where, args, err, out)
		}
	}
}

type cfExample struct {
	where string
	args  []string
}

func cfExamples(t *testing.T) []cfExample {
	t.Helper()
	var out []cfExample
	for _, path := range cfExampleDocs {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		lines, err := markdownLines(string(raw))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		cmds, err := codeCommands(lines)
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		for _, c := range cmds {
			command, _ := splitShellComment(c.text)
			command = strings.NewReplacer("<zone-id>", cfExampleZone, "ZONE_ID", cfExampleZone).Replace(command)
			words, ok := shellWords(command)
			if !ok {
				// Pipes, substitutions and the like: no cf example is written so.
				if strings.Contains(command, "cf ") && !strings.Contains(command, "gw run") {
					t.Fatalf("%s:%d: cannot read %q", path, c.no, command)
				}
				continue
			}
			if args, ok := cfInvocation(words); ok {
				out = append(out, cfExample{where: fmt.Sprintf("%s:%d", path, c.no), args: args})
			}
		}
	}
	return out
}

// cfInvocation returns the cf arguments of a command line that runs cf
// directly (after environment assignments) or through gw cf.
func cfInvocation(words []string) ([]string, bool) {
	for len(words) > 0 && strings.Contains(words[0], "=") && !strings.HasPrefix(words[0], "-") {
		words = words[1:]
	}
	switch {
	case len(words) >= 2 && words[0] == "gw" && words[1] == "cf":
		return words[2:], true
	case len(words) >= 1 && words[0] == "cf":
		return words[1:], true
	}
	return nil, false
}
