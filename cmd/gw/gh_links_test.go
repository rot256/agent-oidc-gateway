package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Regression: gw gh issue view printed linked issues from repositories the
// agent holds no grant for (a parent in a private repository).
func TestGHIssueViewLinkedIssuesFollowGrants(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	h := startGHGatewayHarness(t, now, 7*24*time.Hour, 30*24*time.Hour)
	h.upstream.state.mu.Lock()
	h.upstream.state.issueLinks = true
	h.upstream.state.mu.Unlock()

	wsDir := filepath.Join(t.TempDir(), "ws")
	if err := os.Mkdir(wsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	h.enrollWorkspace(t, wsDir, "agent")
	h.grantPairs(t, wsDir, "github:issues:read="+testGHRepo, "github:issues:read="+testGHDocsRepo)

	var out, errOut bytes.Buffer
	code := runWithOptions(t.Context(), []string{"gh", "issue", "view", "7", "-R", testGHRepo}, cliOptions{
		cwd: wsDir, getenv: h.getenvMap(nil), stdin: strings.NewReader(""),
		stdout: &out, stderr: &errOut, nowFn: h.Now,
	})
	if code != 0 || errOut.Len() != 0 {
		t.Fatalf("issue view: code=%d err=%q", code, errOut.String())
	}
	if strings.Contains(out.String(), "secret-project") || strings.Contains(out.String(), "Other/private") {
		t.Errorf("issue view shows a linked issue from an ungranted repository:\n%s", out.String())
	}
	for _, want := range []string{
		"issue-type:\tBug\n",
		"parent:\t\n",
		"sub-issues:\tAcme/widgets#8, Acme/docs#9\n",
		"sub-issues-completed:\t1/3\n",
		"blocked-by:\t\n",
		"blocking:\tAcme/docs#10, Acme/widgets#11\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("issue view output lacks %q:\n%s", want, out.String())
		}
	}
}
