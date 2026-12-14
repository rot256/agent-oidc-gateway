package policy

import (
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
)

// Read projections intentionally avoid unrestricted schema edges. Fields
// below are keyed by their schema parent and name, regardless of aliases.
var fieldsByType = map[string]string{
	"Repository":                          "id databaseId name nameWithOwner description url sshUrl homepageUrl isPrivate isArchived isFork isEmpty isInOrganization visibility stargazerCount forkCount hasIssuesEnabled hasWikiEnabled hasDiscussionsEnabled hasProjectsEnabled viewerPermission defaultBranchRef owner parent issue issues pullRequest pullRequests release",
	"Release":                             "databaseId isDraft",
	"RepositoryOwner":                     "id login",
	"User":                                "id login name databaseId",
	"Bot":                                 "id login",
	"Organization":                        "id login",
	"Team":                                "organization name slug",
	"Actor":                               "login",
	"Ref":                                 "name",
	"Issue":                               "id number url state stateReason createdAt updatedAt closedAt closed title body author milestone assignees labels reactionGroups comments issueType parent subIssues subIssuesSummary blockedBy blocking projectItems projectCards repository",
	"PullRequest":                         "id number url state createdAt updatedAt closedAt closed mergedAt merged title body author autoMergeRequest isDraft maintainerCanModify mergeable mergeStateStatus additions deletions commits baseRefName headRefName headRepositoryOwner headRepository isCrossRepository reviewRequests reviews assignees labels projectCards projectItems milestone comments reactionGroups",
	"IssueConnection":                     "nodes totalCount pageInfo",
	"PullRequestConnection":               "nodes totalCount pageInfo",
	"PageInfo":                            "hasNextPage endCursor",
	"UserConnection":                      "nodes totalCount",
	"LabelConnection":                     "nodes totalCount",
	"Label":                               "id name description color",
	"Milestone":                           "number title description dueOn",
	"ReactionGroup":                       "content users",
	"ReactingUserConnection":              "totalCount",
	"IssueCommentConnection":              "nodes pageInfo totalCount",
	"IssueComment":                        "id author authorAssociation body createdAt includesCreatedEdit isMinimized minimizedReason reactionGroups url viewerDidAuthor",
	"IssueType":                           "id name description color",
	"SubIssuesSummary":                    "total completed percentCompleted",
	"ProjectCardConnection":               "nodes totalCount",
	"ProjectCard":                         "project column",
	"Project":                             "name",
	"ProjectColumn":                       "name",
	"ProjectV2ItemConnection":             "nodes totalCount pageInfo",
	"ProjectV2Item":                       "id project fieldValueByName",
	"ProjectV2":                           "id title",
	"ProjectV2ItemFieldSingleSelectValue": "optionId name",
	"AutoMergeRequest":                    "authorEmail commitBody commitHeadline mergeMethod enabledAt enabledBy",
	"ReviewRequestConnection":             "nodes",
	"ReviewRequest":                       "requestedReviewer",
	"PullRequestReviewConnection":         "nodes totalCount pageInfo",
	"PullRequestReview":                   "id author authorAssociation submittedAt body state commit reactionGroups",
	"PullRequestCommitConnection":         "nodes totalCount",
	"PullRequestCommit":                   "commit",
	"Commit":                              "oid statusCheckRollup",
	"StatusCheckRollup":                   "contexts",
	"StatusCheckRollupContextConnection":  "nodes pageInfo",
	"StatusContext":                       "context state targetUrl createdAt description",
	"CheckRun":                            "name checkSuite status conclusion startedAt completedAt detailsUrl",
	"CheckSuite":                          "workflowRun",
	"WorkflowRun":                         "workflow",
	"Workflow":                            "name",
}

type fieldKey struct{ parent, name string }

var relatedFields = map[fieldKey]RelatedScope{
	{"Repository", "parent"}:               ForkParent,
	{"Issue", "parent"}:                    LinkedIssues,
	{"Issue", "subIssues"}:                 LinkedIssues,
	{"Issue", "subIssuesSummary"}:          LinkedIssues,
	{"Issue", "blockedBy"}:                 LinkedIssues,
	{"Issue", "blocking"}:                  LinkedIssues,
	{"Issue", "repository"}:                LinkedIssues,
	{"Issue", "projectItems"}:              Projects,
	{"Issue", "projectCards"}:              Projects,
	{"PullRequest", "projectItems"}:        Projects,
	{"PullRequest", "projectCards"}:        Projects,
	{"PullRequest", "headRepository"}:      HeadRepository,
	{"PullRequest", "headRepositoryOwner"}: HeadRepository,
	{"Commit", "statusCheckRollup"}:        StatusChecks,
}

func (p *GraphQL) walk(set ast.SelectionSet, vars map[string]any, visited map[string]bool, rootRepository bool) error {
	for _, sel := range set {
		switch s := sel.(type) {
		case *ast.Field:
			typ := s.ObjectDefinition.Name
			fields := fieldsByType[typ]
			if typ == "Repository" && !rootRepository {
				fields = "id databaseId name nameWithOwner owner"
			}
			if s.Name != "__typename" && !slices.Contains(strings.Fields(fields), s.Name) {
				return ErrUnmapped
			}
			args := s.ArgumentMap(vars)
			for _, name := range []string{"first", "last"} {
				if size, ok := args[name]; ok && !positiveGraphInt(size, maxGraphPageSize) {
					return ErrInvalid
				}
			}
			if scope := relatedFields[fieldKey{typ, s.Name}]; scope != "" && !slices.Contains(p.Related, scope) {
				p.Related = append(p.Related, scope)
			}
			if err := p.walk(s.SelectionSet, vars, visited, false); err != nil {
				return err
			}
		case *ast.FragmentSpread:
			if !visited[s.Name] {
				visited[s.Name] = true
				if err := p.walk(s.Definition.SelectionSet, vars, visited, rootRepository); err != nil {
					return err
				}
			}
		case *ast.InlineFragment:
			if err := p.walk(s.SelectionSet, vars, visited, rootRepository); err != nil {
				return err
			}
		}
	}
	return nil
}
