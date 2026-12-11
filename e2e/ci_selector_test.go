package e2e_test

import (
	"go/ast"
	"go/build/constraint"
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

// e2eTagged reports whether f builds only with the e2e tag. Untagged files
// run in the verify job's plain `go test ./...`.
func e2eTagged(f *ast.File) bool {
	for _, cg := range f.Comments {
		if cg.Pos() >= f.Package {
			break
		}
		for _, c := range cg.List {
			expr, err := constraint.Parse(c.Text)
			if err != nil {
				continue
			}
			return expr.Eval(func(tag string) bool { return tag == "e2e" }) && !expr.Eval(func(string) bool { return false })
		}
	}
	return false
}

// e2eTestNames returns every top-level Test function in this directory's
// e2e-tagged files.
func e2eTestNames(t *testing.T) []string {
	t.Helper()
	paths, err := filepath.Glob("*_test.go")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	var names []string
	for _, p := range paths {
		f, err := parser.ParseFile(fset, p, nil, parser.SkipObjectResolution|parser.ParseComments)
		if err != nil {
			t.Fatal(err)
		}
		if !e2eTagged(f) {
			continue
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
