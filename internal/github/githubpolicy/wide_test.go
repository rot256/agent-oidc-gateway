package githubpolicy

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

func TestCoversGitHubPermissions(t *testing.T) {
	mustPair := func(perm, raw string) grantval.Pair {
		t.Helper()
		target, err := ParsePairTarget(perm, raw)
		if err != nil {
			t.Fatalf("ParsePairTarget(%q, %q): %v", perm, raw, err)
		}
		return grantval.Pair{Permission: perm, Target: target}
	}

	// Write implies read across all four categories.
	if !Covers(mustPair(PermContentsWrite, "acme/app"), mustPair(PermContentsWrite, "acme/app@main")) {
		t.Fatal("bare contents:write should cover any branch (@*)")
	}
	if !Covers(mustPair(PermContentsWrite, "acme/app"), mustPair(PermContentsRead, "acme/app")) {
		t.Fatal("bare contents:write should cover contents:read")
	}
	if Covers(mustPair(PermContentsWrite, "acme/app"), mustPair(PermContentsWrite, "acme/app@tag:v1")) {
		t.Fatal("bare contents:write must not cover tags")
	}
	if !Covers(mustPair(PermContentsWrite, "acme/app@agent/bot/*"), mustPair(PermContentsRead, "acme/app")) {
		t.Fatal("contents:write branch pattern should cover contents:read")
	}
	if !Covers(mustPair(PermContentsWrite, "acme/app@tag:v*"), mustPair(PermContentsRead, "acme/app")) {
		t.Fatal("contents:write tag pattern should cover contents:read")
	}
	if !Covers(mustPair(PermPullRequestsWrite, "acme/app"), mustPair(PermPullRequestsRead, "acme/app")) {
		t.Fatal("pull-requests:write should cover pull-requests:read")
	}
	if !Covers(mustPair(PermIssuesWrite, "acme/app"), mustPair(PermIssuesRead, "acme/app")) {
		t.Fatal("issues:write should cover issues:read")
	}
	if !Covers(mustPair(PermActionsWrite, "acme/app"), mustPair(PermActionsRead, "acme/app")) {
		t.Fatal("actions:write should cover actions:read")
	}

	// Cross-category and cross-repo never cover.
	if Covers(mustPair(PermContentsWrite, "acme/app@*"), mustPair(PermPullRequestsRead, "acme/app")) {
		t.Fatal("contents:write must not cover pull-requests:read")
	}
	if Covers(mustPair(PermPullRequestsWrite, "acme/app"), mustPair(PermPullRequestsRead, "acme/other")) {
		t.Fatal("must not cover different repo")
	}

	// Branch pattern and delete option containment.
	if !Covers(mustPair(PermContentsWrite, "acme/app@agent/bot/* delete"), mustPair(PermContentsWrite, "acme/app@agent/bot/feat")) {
		t.Fatal("branch pattern with delete should cover concrete branch without delete")
	}
	if !Covers(mustPair(PermContentsWrite, "acme/app@agent/bot/* delete"), mustPair(PermContentsWrite, "acme/app@agent/bot/feat delete")) {
		t.Fatal("branch pattern with delete should cover concrete branch with delete")
	}
	if Covers(mustPair(PermContentsWrite, "acme/app@agent/bot/*"), mustPair(PermContentsWrite, "acme/app@agent/bot/feat delete")) {
		t.Fatal("branch pattern without delete must not cover delete")
	}
	if Covers(mustPair(PermContentsWrite, "acme/app@* delete"), mustPair(PermContentsWrite, "acme/app@tag:v1")) {
		t.Fatal("branch pattern must not cover tag")
	}

	// Tag pattern and update/delete option containment.
	if !Covers(mustPair(PermContentsWrite, "acme/app@tag:v* update delete"), mustPair(PermContentsWrite, "acme/app@tag:v1.0 update")) {
		t.Fatal("tag pattern with update+delete should cover tag update")
	}
	if Covers(mustPair(PermContentsWrite, "acme/app@tag:v*"), mustPair(PermContentsWrite, "acme/app@tag:v1.0 update")) {
		t.Fatal("immutable tag grant must not cover tag update")
	}
	if Covers(mustPair(PermContentsWrite, "acme/app@tag:* delete update"), mustPair(PermContentsWrite, "acme/app@main")) {
		t.Fatal("tag pattern must not cover branch")
	}
}
