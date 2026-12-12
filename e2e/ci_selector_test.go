package e2e_test

import (
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// workflowE2ESelector is one `go test ... ./e2e` command of a workflow.
type workflowE2ESelector struct {
	where string
	run   *regexp.Regexp // nil: every test
	skip  *regexp.Regexp // nil: none
}

func (s workflowE2ESelector) selects(name string) bool {
	return (s.run == nil || s.run.MatchString(name)) && (s.skip == nil || !s.skip.MatchString(name))
}

var (
	goTestE2ELine = regexp.MustCompile(`go test [^\n]*\./e2e`)
	goTestRunFlag = regexp.MustCompile(`-run '([^']+)'`)
	goTestSkip    = regexp.MustCompile(`-skip '([^']+)'`)
	goTestE2ETag  = regexp.MustCompile(`-tags[= ]e2e\b`)
)

// workflowE2ESelectors returns every `go test ... ./e2e` selector of the
// repository's workflows. A command without the e2e build tag compiles none
// of the tagged tests, so it fails the test instead of counting.
func workflowE2ESelectors(t *testing.T) []workflowE2ESelector {
	t.Helper()
	files, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("glob workflows: %v (%d files)", err, len(files))
	}
	var out []workflowE2ESelector
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range goTestE2ELine.FindAllString(string(raw), -1) {
			where := filepath.Base(f) + ": " + strings.TrimSpace(line)
			if !goTestE2ETag.MatchString(line) {
				t.Errorf("%s: runs ./e2e without -tags e2e", where)
				continue
			}
			sel := workflowE2ESelector{where: where}
			if m := goTestRunFlag.FindStringSubmatch(line); m != nil {
				sel.run = regexp.MustCompile(m[1])
			}
			if m := goTestSkip.FindStringSubmatch(line); m != nil {
				sel.skip = regexp.MustCompile(m[1])
			}
			out = append(out, sel)
		}
	}
	return out
}

// ciBuildContext is the build context of the workflows' go test commands:
// GitHub's Ubuntu runners, linux/amd64.
func ciBuildContext(tags ...string) build.Context {
	ctx := build.Default
	ctx.GOOS, ctx.GOARCH = "linux", "amd64"
	ctx.BuildTags = tags
	return ctx
}

// e2eTagged reports whether the file name in dir builds in CI only with the
// e2e tag. It applies the go toolchain's own rules (go/build), so compound
// constraints such as "e2e && linux" or "e2e || integration", legacy
// "+build" lines and GOOS/GOARCH file name suffixes count as they do for go
// test. Files that build without the tag run in the verify job's plain
// `go test ./...`; files that never build run nowhere and are not counted.
func e2eTagged(dir, name string) (bool, error) {
	with, without := ciBuildContext("e2e"), ciBuildContext()
	tagged, err := with.MatchFile(dir, name)
	if err != nil || !tagged {
		return false, err
	}
	untagged, err := without.MatchFile(dir, name)
	return !untagged, err
}

// e2eTestNames returns every top-level Test function in this directory's
// e2e-tagged files.
func e2eTestNames(t *testing.T) []string {
	t.Helper()
	return e2eTestNamesIn(t, ".")
}

// e2eTestNamesIn returns every top-level Test function in dir's e2e-tagged
// test files.
func e2eTestNamesIn(t *testing.T, dir string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var names []string
	for _, p := range paths {
		tagged, err := e2eTagged(dir, filepath.Base(p))
		if err != nil {
			t.Fatal(err)
		}
		if !tagged {
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Test") {
				names = append(names, fn.Name.Name)
			}
		}
	}
	slices.Sort(names)
	return names
}

// TestCISelectorsCoverEveryE2ETest checks that some workflow runs every e2e
// test, so a new test cannot silently run nowhere.
func TestCISelectorsCoverEveryE2ETest(t *testing.T) {
	sels := workflowE2ESelectors(t)
	names := e2eTestNames(t)
	if len(names) == 0 {
		t.Fatal("no e2e tests found")
	}
	for _, name := range names {
		if !slices.ContainsFunc(sels, func(s workflowE2ESelector) bool { return s.selects(name) }) {
			t.Errorf("no workflow go test ./e2e command selects %s", name)
		}
	}
}

func TestCISelectorCheckSeesUnselectedTest(t *testing.T) {
	only := workflowE2ESelector{run: regexp.MustCompile(`^TestA$`)}
	skipping := workflowE2ESelector{skip: regexp.MustCompile(`^TestB`)}
	if !only.selects("TestA") || only.selects("TestAB") {
		t.Fatal("-run selector matched wrongly")
	}
	if skipping.selects("TestBC") || !skipping.selects("TestC") {
		t.Fatal("-skip selector matched wrongly")
	}
}

// TestE2ETestNamesCompoundConstraints checks which test files count as
// e2e-tagged: those go test builds with -tags e2e and not without it,
// whatever the shape of their build constraint.
func TestE2ETestNamesCompoundConstraints(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []struct{ name, header, test string }{
		{"plain_test.go", "//go:build e2e\n", "TestPlain"},
		{"and_linux_test.go", "//go:build e2e && linux\n", "TestAndLinux"},
		{"not_windows_os_test.go", "//go:build e2e && !windows\n", "TestAndNotWindows"},
		{"or_test.go", "//go:build e2e || integration\n", "TestOr"},
		{"paren_test.go", "//go:build (e2e && amd64) || (e2e && arm64)\n", "TestParen"},
		{"legacy_test.go", "// +build e2e\n", "TestLegacy"},
		{"suffix_linux_test.go", "//go:build e2e\n", "TestSuffixLinux"},
		{"untagged_test.go", "", "TestUntagged"},
		{"not_e2e_test.go", "//go:build !e2e\n", "TestNotE2E"},
		{"linux_only_test.go", "//go:build linux\n", "TestLinuxOnly"},
		{"e2e_or_linux_test.go", "//go:build e2e || linux\n", "TestE2EOrLinux"},
		{"windows_only_test.go", "//go:build e2e && windows\n", "TestWindowsOnly"},
		{"suffix_darwin_test.go", "//go:build e2e\n", "TestSuffixDarwin"},
		{"never_test.go", "//go:build e2e && ignore\n", "TestNever"},
	} {
		src := f.header + "\npackage e2e_test\n\nimport \"testing\"\n\nfunc " + f.test + "(t *testing.T) {}\n"
		if err := os.WriteFile(filepath.Join(dir, f.name), []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want := []string{"TestAndLinux", "TestAndNotWindows", "TestLegacy", "TestOr", "TestParen", "TestPlain", "TestSuffixLinux"}
	if got := e2eTestNamesIn(t, dir); !slices.Equal(got, want) {
		t.Fatalf("e2e-tagged tests = %v, want %v", got, want)
	}
}

// workflowJobRE matches a job's key under a workflow's jobs: map.
var workflowJobRE = regexp.MustCompile(`(?m)^  ([A-Za-z0-9_-]+):[ \t]*$`)

// boxE2ETests returns the e2e tests that call sshtest.TargetBox, which
// fails in CI unless the job started the OpenSSH box container.
func boxE2ETests(t *testing.T, dir string) []string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(dir, "*_test.go"))
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var names []string
	for _, p := range paths {
		if tagged, err := e2eTagged(dir, filepath.Base(p)); err != nil || !tagged {
			if err != nil {
				t.Fatal(err)
			}
			continue
		}
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			fn, ok := d.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !strings.HasPrefix(fn.Name.Name, "Test") || fn.Body == nil {
				continue
			}
			ast.Inspect(fn.Body, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "sshtest" && sel.Sel.Name == "TargetBox" {
					names = append(names, fn.Name.Name)
					return false
				}
				return true
			})
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// TestCIBoxTestsRunWithTheBox checks that every workflow job whose go test
// command selects a test needing the OpenSSH box also starts the box (its
// step exports SSHGW_E2E_HOST).
func TestCIBoxTestsRunWithTheBox(t *testing.T) {
	boxTests := boxE2ETests(t, ".")
	if !slices.Contains(boxTests, "TestIntegrationGWSSHBox") {
		t.Fatalf("box tests = %v, want TestIntegrationGWSSHBox among them", boxTests)
	}
	files, err := filepath.Glob(filepath.Join("..", ".github", "workflows", "*.yml"))
	if err != nil || len(files) == 0 {
		t.Fatalf("glob workflows: %v (%d files)", err, len(files))
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		text := string(raw)
		_, jobsText, ok := strings.Cut(text, "\njobs:\n")
		if !ok {
			continue
		}
		starts := workflowJobRE.FindAllStringSubmatchIndex(jobsText, -1)
		for i, m := range starts {
			end := len(jobsText)
			if i+1 < len(starts) {
				end = starts[i+1][0]
			}
			job, body := jobsText[m[2]:m[3]], jobsText[m[0]:end]
			hasBox := strings.Contains(body, "SSHGW_E2E_HOST=")
			for _, line := range goTestE2ELine.FindAllString(body, -1) {
				sel := workflowE2ESelector{}
				if m := goTestRunFlag.FindStringSubmatch(line); m != nil {
					sel.run = regexp.MustCompile(m[1])
				}
				if m := goTestSkip.FindStringSubmatch(line); m != nil {
					sel.skip = regexp.MustCompile(m[1])
				}
				for _, name := range boxTests {
					if sel.selects(name) && !hasBox {
						t.Errorf("%s job %s runs %s without starting the OpenSSH box", filepath.Base(f), job, name)
					}
				}
			}
		}
	}
}
