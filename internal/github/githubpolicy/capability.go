package githubpolicy

import (
	"cmp"
	"slices"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// Scope describes which repositories GitHub targets may name, for the
// capabilities listing.
const Scope = "any repository the owner can reach (exact owner/name; trailing * allowed in github:contents:write branch/tag patterns); github:repos:create names a repository that does not exist yet"

// PermissionCapabilities describes the repo-scoped github:* permissions for
// the capabilities permission list, in listing order. Each call returns a
// new slice.
func PermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{
		{Permission: PermRead, Description: "Shorthand that expands to all four GitHub read permissions (contents, pull requests, issues, actions)", TargetFormat: "owner/name"},
		{Permission: PermContentsRead, Description: "Clone, fetch, and view repository metadata and README", TargetFormat: "owner/name"},
		{Permission: PermContentsWrite, Description: "Push branches or tags matching a pattern (bare owner/name covers any branch @*, never tags; trailing * allowed), merge into matching base branches, and modify workflow files over git; implies contents read; add 'delete' or tag 'update' explicitly", TargetFormat: "owner/name[@<branch-pattern>][ delete] or owner/name@tag:<tag-pattern>[ delete][ update]"},
		{Permission: PermPullRequestsRead, Description: "List, view, diff, and inspect checks on pull requests", TargetFormat: "owner/name"},
		{Permission: PermPullRequestsWrite, Description: "Create, edit, comment on, review, and approve pull requests (merge also requires contents:write on the base branch); implies pull requests read", TargetFormat: "owner/name"},
		{Permission: PermIssuesRead, Description: "List and view issues", TargetFormat: "owner/name"},
		{Permission: PermIssuesWrite, Description: "Create, comment on, close, and reopen issues; implies issues read", TargetFormat: "owner/name"},
		{Permission: PermActionsRead, Description: "List and view workflow runs, jobs, and CI logs", TargetFormat: "owner/name"},
		{Permission: PermActionsWrite, Description: "Rerun workflow runs and failed jobs; implies actions read", TargetFormat: "owner/name"},
		{Permission: PermReposCreate, Description: "Create this one new repository once (private unless public or internal is named; optionally from a template repository the agent can read, or with an initial commit GitHub generates); never changes, renames, transfers or deletes a repository and gives no access to the new one", TargetFormat: "owner/name[ public|private|internal][ template=owner/name][ init]"},
	}
}

// RepoPolicyCapability describes per-repo PR base rules configured on this instance.
type RepoPolicyCapability struct {
	Repo         string   `json:"repo"`
	AllowedBases []string `json:"allowed_bases,omitempty"`
}

// Capabilities describes the configured repo policies for the capabilities
// listing, sorted by repo, with copies of the configured base lists.
func Capabilities(repos map[string]RepoPolicy) []RepoPolicyCapability {
	repoPolicies := make([]RepoPolicyCapability, 0, len(repos))
	for repo, pol := range repos {
		repoPolicies = append(repoPolicies, RepoPolicyCapability{
			Repo:         repo,
			AllowedBases: append([]string(nil), pol.AllowedBases...),
		})
	}
	slices.SortFunc(repoPolicies, func(a, b RepoPolicyCapability) int {
		return cmp.Compare(a.Repo, b.Repo)
	})
	return repoPolicies
}

// IsPrivateRead reports whether perm reads private repository content; the
// approve page marks such requests private.
func IsPrivateRead(perm string) bool {
	return perm == PermRead || IsReadPermission(perm)
}
