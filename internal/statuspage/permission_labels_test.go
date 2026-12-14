package statuspage

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

// TestGitHubPermissionLabels pins the short GitHub permission labels used
// on the approval and Agents pages: Area:Right badges, and the same with a
// "GitHub " prefix where the permission is named on its own (headings,
// revoke labels).
func TestGitHubPermissionLabels(t *testing.T) {
	for perm, want := range map[string]string{
		githubpolicy.PermContentsRead:      "Contents:Read",
		githubpolicy.PermContentsWrite:     "Contents:Write",
		githubpolicy.PermPullRequestsRead:  "PR:Read",
		githubpolicy.PermPullRequestsWrite: "PR:Write",
		githubpolicy.PermIssuesRead:        "Issues:Read",
		githubpolicy.PermIssuesWrite:       "Issues:Write",
		githubpolicy.PermActionsRead:       "Actions:Read",
		githubpolicy.PermActionsWrite:      "Actions:Write",
	} {
		if got := repoPermissionBadge(perm, permissionAction(perm)).Label; got != want {
			t.Errorf("badge for %s = %q, want %q", perm, got, want)
		}
		if got := permissionAction(perm); got != "GitHub "+want {
			t.Errorf("action for %s = %q, want %q", perm, got, "GitHub "+want)
		}
	}
}
