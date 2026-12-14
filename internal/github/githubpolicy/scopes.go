package githubpolicy

import (
	"slices"
	"strings"
)

// RecognizedClassicScopes lists the documented classic GitHub personal access
// token scopes (and their GitHub scope-hierarchy alternatives) that the
// gateway inspects and may record in logs. Unknown X-OAuth-Scopes entries are
// never echoed into logs.
var recognizedClassicScopes = []string{
	"admin:org",
	"project",
	"read:discussion",
	"read:org",
	"read:project",
	"repo",
	"workflow",
	"write:discussion",
	"write:org",
}

// ParseClassicScopesHeader parses one or more X-OAuth-Scopes header values
// into a sorted, deduplicated slice of non-empty scope names.
func ParseClassicScopesHeader(header []string) []string {
	var scopes []string
	for part := range strings.SplitSeq(strings.Join(header, ","), ",") {
		if part = strings.TrimSpace(part); part != "" && !slices.Contains(scopes, part) {
			scopes = append(scopes, part)
		}
	}
	slices.Sort(scopes)
	return scopes
}

// RecognizedClassicScopes returns the sorted subset of scopes that belong to
// the gateway's fixed allowlist of documented classic OAuth scope names.
func RecognizedClassicScopes(scopes []string) []string {
	var out []string
	for _, s := range scopes {
		if slices.Contains(recognizedClassicScopes, s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	return out
}

// ClassicTokenCoversRepo reports whether scopes grant private repository access.
func ClassicTokenCoversRepo(scopes []string) bool {
	return slices.Contains(scopes, "repo")
}

// ClassicTokenCoversTeamReviewers reports whether scopes satisfy GitHub's
// GraphQL requirement for reading Team fields on pull request review requests
// (read:org, write:org, admin:org, read:discussion, or write:discussion).
func ClassicTokenCoversTeamReviewers(scopes []string) bool {
	return slices.ContainsFunc(scopes, func(s string) bool {
		switch s {
		case "read:org", "write:org", "admin:org", "read:discussion", "write:discussion":
			return true
		default:
			return false
		}
	})
}

// ClassicTokenCoversProject reports whether scopes grant Projects v2 read access.
func ClassicTokenCoversProject(scopes []string) bool {
	return slices.Contains(scopes, "read:project") || slices.Contains(scopes, "project")
}

// ClassicTokenCoversWorkflow reports whether scopes grant workflow-file updates.
func ClassicTokenCoversWorkflow(scopes []string) bool {
	return slices.Contains(scopes, "workflow")
}
