package main

import (
	"strings"
	"testing"
)

// runScenarioPRLifecycle runs the gw binary's `gh pr create`, `gh pr view`
// and `gh pr merge --match-head-commit` against the in-process gateway and
// its fake GitHub API: a stale head SHA is refused and the exact one merges.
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
	code, out, errOut = runSubprocess(t, sc.cloneDir, sc.env, nil, sc.gwBin, "gh",
		"pr", "view", "1", "--json", "headRefName,headRefOid,state",
	)
	want := `{"headRefName":"` + sc.branchName + `","headRefOid":"` + sc.headSHA + `","state":"OPEN"}`
	if code != 0 || strings.TrimSpace(string(out)) != want {
		t.Fatalf("gw gh pr view --json: code=%d out=%q want %q err=%q", code, out, want, errOut)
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
	code, out, errOut = runSubprocess(t, sc.cloneDir, sc.env, nil, sc.gwBin, "gh",
		"pr", "view", "1", "--json", "state",
	)
	if code != 0 || strings.TrimSpace(string(out)) != `{"state":"MERGED"}` {
		t.Fatalf("gw gh pr view after merge: code=%d out=%q err=%q", code, out, errOut)
	}
}
