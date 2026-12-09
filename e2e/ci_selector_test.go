package e2e_test

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

func TestCISelectorIncludesAddWaitClearRmWorkflow(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	reRun := regexp.MustCompile(`go test [^\n]*-run '([^']+)'[^\n]*\./e2e`)
	matches := reRun.FindAllSubmatch(raw, -1)
	if len(matches) == 0 {
		t.Fatal("no ./e2e go test -run selectors found in .github/workflows/ci.yml")
	}
	const target = "TestIntegrationAddWaitClearRmWorkflow"
	for _, m := range matches {
		sel := string(m[1])
		re, err := regexp.Compile(sel)
		if err != nil {
			t.Fatalf("invalid CI regex %q: %v", sel, err)
		}
		if re.MatchString(target) {
			return
		}
	}
	t.Fatalf("no ./e2e CI selector in .github/workflows/ci.yml matches %s", target)
}
