package githubpolicy

import (
	"cmp"
	"slices"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// Scope describes which repositories GitHub targets may name, for the
// capabilities listing.
const Scope = "any repository the owner can reach (exact targets only, no wildcards)"

// PermissionCapabilities describes the repo-scoped github:* permissions for
// the capabilities permission list, in listing order. Each call returns a
// new slice.
func PermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{
		{Permission: "github:read", Description: "Fetch and read repositories, PRs, diffs, issues, CI runs, and CI logs", TargetFormat: "owner/name, owner/name@branch, or owner/name#123"},
		{Permission: "github:write", Description: "Push to your enrolled branch prefix (owner/name) or an exact branch (owner/name@branch)", TargetFormat: "owner/name or owner/name@branch"},
		{Permission: "github:pr", Description: "Create PRs from your enrolled branch and edit or comment on your own PRs", TargetFormat: "owner/name, owner/name@branch, or owner/name#123"},
		{Permission: "github:comment", Description: "Comment on issues", TargetFormat: "owner/name or owner/name#123"},
		{Permission: "github:merge", Description: "Merge PRs within the granted target", TargetFormat: "owner/name, owner/name@branch, or owner/name#123"},
		{Permission: "github:ci-rerun", Description: "Rerun workflows for your own pushes or pull requests", TargetFormat: "owner/name, owner/name@branch, or owner/name#123"},
		{Permission: "github:issue", Description: "Create issues and set issue state", TargetFormat: "owner/name or owner/name#123"},
	}
}

// RepoPolicyCapability describes per-repo push rules configured on this instance.
type RepoPolicyCapability struct {
	Repo           string   `json:"repo"`
	ProtectedPaths []string `json:"protected_paths,omitempty"`
	AllowedBases   []string `json:"allowed_bases,omitempty"`
}

// Capabilities describes the configured repo policies for the capabilities
// listing, sorted by repo, with copies of the configured path and base lists.
func Capabilities(repos map[string]RepoPolicy) []RepoPolicyCapability {
	repoPolicies := make([]RepoPolicyCapability, 0, len(repos))
	for repo, pol := range repos {
		repoPolicies = append(repoPolicies, RepoPolicyCapability{
			Repo:           repo,
			ProtectedPaths: append([]string(nil), pol.ProtectedPaths...),
			AllowedBases:   append([]string(nil), pol.AllowedBases...),
		})
	}
	slices.SortFunc(repoPolicies, func(a, b RepoPolicyCapability) int {
		return cmp.Compare(a.Repo, b.Repo)
	})
	return repoPolicies
}

// IsPrivateRead reports whether perm reads private repository content
// (github:read); the approve page marks such requests private.
func IsPrivateRead(perm string) bool {
	return perm == "github:read"
}
