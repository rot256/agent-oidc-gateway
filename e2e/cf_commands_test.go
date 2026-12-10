//go:build e2e

package e2e_test

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/cfcli"
)

// cfOracle returns the pinned cf launcher and its package directory, or
// skips when they are not provisioned and not required.
func cfOracle(t *testing.T) (launcher, pkg string) {
	t.Helper()
	launcher, pkg = os.Getenv("GW_CF_ORACLE"), os.Getenv("GW_CF_ORACLE_PACKAGE")
	if launcher == "" && pkg == "" && os.Getenv("GW_REQUIRE_CF_ORACLE") == "" {
		t.Skip("set GW_CF_ORACLE and GW_CF_ORACLE_PACKAGE")
	}
	if !filepath.IsAbs(launcher) || !filepath.IsAbs(pkg) {
		t.Fatal("GW_CF_ORACLE and GW_CF_ORACLE_PACKAGE must be absolute paths to the pinned cf launcher and package")
	}
	return launcher, pkg
}

// TestCFCommandTable regenerates internal/cfcli/commands_gen.go from the
// pinned cf package and checks it matches the checked-in table, and that the
// package is the release the launcher runs: the same version, the same API
// commands as `cf schema --list`, and the same value-taking global options.
func TestCFCommandTable(t *testing.T) {
	cf, pkg := cfOracle(t)
	want, err := cfcli.Generate(pkg)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(filepath.Join("..", "internal", "cfcli", cfcli.GeneratedFile))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("internal/cfcli/%s is out of date for the pinned cf; run: go run ./internal/cfcli/gen %s", cfcli.GeneratedFile, pkg)
	}

	home := t.TempDir()
	env := []string{"PATH=/usr/bin:/bin", "HOME=" + home, "CF_SEND_TELEMETRY=false"}
	if res := runCommand(t, home, env, cf, "--version"); res.code != 0 || strings.TrimSpace(res.out) != cfcli.Version {
		t.Fatalf("cf --version = %+v, table is for %s", res, cfcli.Version)
	}

	res := runCommand(t, home, env, cf, "schema", "--list")
	if res.code != 0 {
		t.Fatalf("cf schema --list: %+v", res)
	}
	var schemas []struct {
		Command string `json:"command"`
	}
	if err := json.Unmarshal([]byte(res.out), &schemas); err != nil {
		t.Fatal(err)
	}
	var listed []string
	for _, s := range schemas {
		path, ok := strings.CutPrefix(s.Command, "cf ")
		if !ok {
			t.Fatalf("cf schema --list names %q", s.Command)
		}
		listed = append(listed, path)
	}
	slices.Sort(listed)
	if api := cfcli.APICommands(); !slices.Equal(listed, api) {
		t.Fatalf("cf schema --list has %d commands, the table %d API commands", len(listed), len(api))
	}

	// Global options: cf --help lists the visible ones with their type.
	res = runCommand(t, home, env, cf, "--help")
	_, section, ok := strings.Cut(res.out, "\nGlobal flags\n")
	if res.code != 0 || !ok {
		t.Fatalf("cf --help: %+v", res)
	}
	section, _, _ = strings.Cut(section, "\n\n")
	entry := regexp.MustCompile(`(?m)^\s+(?:-[a-z], )?\s*--([a-z-]+)`)
	starts := entry.FindAllStringSubmatchIndex(section, -1)
	var visible []string
	for i, m := range starts {
		end := len(section)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		text := section[m[0]:end]
		if strings.Contains(text, "[string]") || strings.Contains(text, "[number]") || strings.Contains(text, "[array]") {
			visible = append(visible, section[m[2]:m[3]])
		}
	}
	slices.Sort(visible)
	// --event-code is a hidden global option that takes a value.
	values := slices.DeleteFunc(cfcli.GlobalValueOptions(), func(name string) bool { return name == "event-code" })
	slices.Sort(values)
	if !slices.Equal(visible, values) {
		t.Fatalf("cf global options taking a value = %q, cfcli knows %q", visible, values)
	}
}
