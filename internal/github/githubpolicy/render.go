package githubpolicy

import "github.com/rot256/agent-oidc-gateway/internal/grants/grantval"

// UILogEvents are the GitHub tool audit event names allowlisted on the
// status page's /log.
var UILogEvents = []string{
	"github_tool_call",
	"github_tool_denied",
}

// ApproveRow returns the canonical repository, branch or PR target.
func ApproveRow(t grantval.Target) string {
	return t.String()
}

// PermLabel returns the approve-page label of a repo-scoped github:*
// permission and whether the approve page marks it private (github:read).
func PermLabel(perm string) (label string, private bool) {
	private = IsPrivateRead(perm)
	switch perm {
	case "github:read":
		label = "read"
	case "github:write":
		label = "write"
	case "github:pr":
		label = "pull requests"
	case "github:comment":
		label = "comment"
	case "github:merge":
		label = "merge"
	case "github:ci-rerun":
		label = "ci re-run"
	case "github:issue":
		label = "issues"
	default:
		label = perm
	}
	return label, private
}
