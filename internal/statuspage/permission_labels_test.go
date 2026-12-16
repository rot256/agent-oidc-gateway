package statuspage

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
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

// TestPermissionLabelsFamilyLevel pins the Family:Level labels of the other
// permissions, shown on the approval and Agents pages and in revoke labels.
func TestPermissionLabelsFamilyLevel(t *testing.T) {
	for perm, want := range map[string]string{
		"aws:s3:GetObject":                             "AWS:s3:GetObject",
		"hcloud:read":                                  "Hetzner Cloud:Read",
		"hcloud:write":                                 "Hetzner Cloud:Write",
		"hcloud:dangerous":                             "Hetzner Cloud:Dangerous",
		"hcloud:dns":                                   "Hetzner Cloud:DNS",
		"hetzner:storage:read":                         "Hetzner Storage:Read",
		"hetzner:storage:write":                        "Hetzner Storage:Write",
		"hetzner:storage:dangerous":                    "Hetzner Storage:Dangerous",
		secretpolicy.PermTokenUse:                      "Secret:Use",
		secretpolicy.PermTokenRaw:                      "Secret:Raw",
		"sign:commit":                                  "Signing:Commit",
		logpolicy.PermLogs:                             "Gateway Logs:Read",
		cloudflare.PermissionPrefix + "dns":            "Cloudflare:dns",
		sshpolicy.PermissionPrefix + "box:deploy":      "SSH:Shell as deploy",
		sshpolicy.PermissionPrefix + "box:deploy:exec": "SSH:Exec as deploy",
	} {
		if got := permissionAction(perm); got != want {
			t.Errorf("action for %s = %q, want %q", perm, got, want)
		}
	}
}
