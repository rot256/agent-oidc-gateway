package githubpolicy

import (
	"fmt"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// RenderTargets writes the GitHub targets section of the capabilities text:
// the scope and the target matching rules.
func RenderTargets(b *strings.Builder, scope string) {
	fmt.Fprintf(b, "\nGitHub targets: %s\n", scope)
	b.WriteString("Target matching: owner/repo covers all branches and PRs; owner/repo@branch covers that branch only (and PRs targeting that base for merge/ci-rerun); owner/repo#123 covers that PR only. Owner/repo is case-insensitive; branch names are exact and case-sensitive. Wildcards are not allowed in request_access.\n")
}

// RenderRepoPolicies writes the configured repo policies section of the
// capabilities text, if there are any policies. Unlike the other sections it
// starts without a blank line.
func RenderRepoPolicies(b *strings.Builder, policies []RepoPolicyCapability) {
	if len(policies) > 0 {
		b.WriteString("Configured repo policies:\n")
		for _, rp := range policies {
			fmt.Fprintf(b, "  - %s (allowed_bases: %s; protected_paths: %s)\n",
				rp.Repo,
				strings.Join(rp.AllowedBases, ", "),
				strings.Join(rp.ProtectedPaths, ", "),
			)
		}
	}
}

// UILogEvents are the GitHub tool audit event names allowlisted on the
// status page's /log.
var UILogEvents = []string{
	"github_tool_call",
	"github_tool_denied",
}

// ApproveRow returns the approve-page target (owner/repo) and detail (the
// branch, or "#N" for a PR) of a repo target.
func ApproveRow(t grantval.Target) (target, detail string) {
	switch t.Kind {
	case grantval.TargetRepo:
		target = t.Owner + "/" + t.Repo
	case grantval.TargetRepoBranch:
		target = t.Owner + "/" + t.Repo
		detail = t.Branch
	case grantval.TargetRepoPR:
		target = t.Owner + "/" + t.Repo
		detail = fmt.Sprintf("#%d", t.PR)
	}
	return target, detail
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
