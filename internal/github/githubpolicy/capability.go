package githubpolicy

import (
	"cmp"
	"slices"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// Scope describes which repositories GitHub targets may name, for the
// capabilities listing.
const Scope = "any repository the owner can reach (exact owner/name; trailing * allowed in github:contents:write branch/tag patterns); projects by owner/number"

const (
	TokenLabel   = "GitHub:Full"
	TokenWarning = "Gives full access to everything Bxtion’s GitHub token can reach, as that account."
)

// PermissionCapabilities describes the GitHub permissions for
// the capabilities permission list, in listing order. Each call returns a
// new slice.
func PermissionCapabilities() []grantval.PermissionCapability {
	return []grantval.PermissionCapability{
		{
			Permission:  PermFull,
			Label:       TokenLabel,
			Dangerous:   true,
			Description: TokenWarning,
			TargetKind:  grantval.CapabilityTargetKindNone,
		},
		{
			Permission:   PermContentsRead,
			Description:  "Clone, fetch, and view repository metadata and README",
			TargetFormat: "owner/name",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<owner>/<repo>",
		},
		{
			Permission:   PermContentsWrite,
			Description:  "Push branches or tags matching a pattern (bare owner/name covers any branch @*, never tags; trailing * allowed), merge into matching base branches, and modify workflow files over git; implies contents read; add 'delete' or tag 'update' explicitly",
			TargetFormat: "owner/name[@<branch-pattern>][ delete] or owner/name@tag:<tag-pattern>[ delete][ update]",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<owner>/<repo>@<branch-pattern>",
			TargetNote:   "owner/name[@<branch-pattern>][ delete] or owner/name@tag:<tag-pattern>[ delete][ update]",
		},
		{
			Permission:   PermPullRequestsRead,
			Description:  "List, view, diff, and inspect checks on pull requests",
			TargetFormat: "owner/name",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<owner>/<repo>",
		},
		{
			Permission:   PermPullRequestsWrite,
			Description:  "Create, edit, comment on, review, and approve pull requests (merge also requires contents:write on the base branch); implies pull requests read",
			TargetFormat: "owner/name",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<owner>/<repo>",
		},
		{
			Permission:   PermIssuesRead,
			Description:  "List and view issues",
			TargetFormat: "owner/name",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<owner>/<repo>",
		},
		{
			Permission:   PermIssuesWrite,
			Description:  "Create, comment on, close, and reopen issues; implies issues read",
			TargetFormat: "owner/name",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<owner>/<repo>",
		},
		{
			Permission:   PermActionsRead,
			Description:  "List and view workflow runs, jobs, and CI logs",
			TargetFormat: "owner/name",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<owner>/<repo>",
		},
		{
			Permission:   PermActionsWrite,
			Description:  "Rerun workflows and failed jobs, dispatch operator-approved workflows, and read Actions",
			TargetFormat: "owner/name",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<owner>/<repo>",
		},
		{
			Permission:   PermProjectsRead,
			Description:  "List, view, and list the fields and items of a GitHub project (items from repositories without a read grant are redacted)",
			TargetFormat: "owner/number",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<owner>/<project-number>",
		},
		{
			Permission:   PermProjectsWrite,
			Description:  "Add, create, edit, archive, and delete project items, edit and close the project, and add issues and pull requests to it with --project; implies projects read",
			TargetFormat: "owner/number",
			TargetKind:   grantval.CapabilityTargetKindRequired,
			TargetSyntax: "<owner>/<project-number>",
		},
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
	return IsReadPermission(perm) || perm == PermProjectsRead
}
