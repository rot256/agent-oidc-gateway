//go:build gw_gh

package main

import (
	"strings"
	"testing"
)

// runScenarioPRLifecycle runs `gw gh pr create`, `gw gh pr view`, and
// `gw gh pr merge` with `--match-head-commit` once #107 (`gw gh`) has landed.
func runScenarioPRLifecycle(t *testing.T, sc scenarioContext) {
	t.Helper()

	code, out, errOut := runSubprocess(t, sc.cloneDir, sc.env, nil, sc.gwBin, "gh",
		"pr", "create",
		"--title", "Add signed feature",
		"--body", "Signed feature PR",
		"--head", sc.branchName,
		"--base", "main",
	)
	if code != 0 || !strings.Contains(string(out), "/pull/1") {
		t.Fatalf("gw gh pr create failed: code=%d out=%q err=%q", code, out, errOut)
	}

	code, out, errOut = runSubprocess(t, sc.cloneDir, sc.env, nil, sc.gwBin, "gh",
		"pr", "view", "1",
	)
	if code != 0 || !strings.Contains(string(out), "Add signed feature") {
		t.Fatalf("gw gh pr view failed: code=%d out=%q err=%q", code, out, errOut)
	}

	// Merge with wrong head SHA must fail.
	wrongSHA := strings.Repeat("0", 40)
	if wrongSHA == sc.headSHA {
		wrongSHA = strings.Repeat("1", 40)
	}
	if code, _, _ := runSubprocess(t, sc.cloneDir, sc.env, nil, sc.gwBin, "gh",
		"pr", "merge", "1", "--squash", "--match-head-commit", wrongSHA); code == 0 {
		t.Fatal("gw gh pr merge with stale head SHA unexpectedly succeeded")
	}

	code, _, errOut = runSubprocess(t, sc.cloneDir, sc.env, nil, sc.gwBin, "gh",
		"pr", "merge", "1", "--squash", "--match-head-commit", sc.headSHA,
	)
	if code != 0 {
		t.Fatalf("gw gh pr merge failed: code=%d err=%q", code, errOut)
	}
}
