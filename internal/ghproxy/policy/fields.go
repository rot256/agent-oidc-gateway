package policy

import (
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
)

// Read projections intentionally avoid unrestricted schema edges. Fields
// below are keyed by their schema parent and name, regardless of aliases.
var fieldsByType = map[string]string{
	"Repository":                          "id databaseId name nameWithOwner description url sshUrl homepageUrl isPrivate isArchived isFork isEmpty isInOrganization visibility stargazerCount forkCount hasIssuesEnabled hasWikiEnabled hasDiscussionsEnabled hasProjectsEnabled viewerPermission mergeCommitAllowed rebaseMergeAllowed squashMergeAllowed defaultBranchRef owner parent issue issues pullRequest pullRequests release",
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

func (p *GraphQL) walk(schema *ast.Schema, set ast.SelectionSet, parents []string, vars map[string]any, rootRepository bool) error {
	for _, sel := range set {
		switch s := sel.(type) {
		case *ast.Field:
			typ := s.ObjectDefinition.Name
			fields := fieldsByType[typ]
			if typ == "Repository" && !rootRepository {
				fields = "id databaseId name nameWithOwner owner sshUrl hasIssuesEnabled description hasWikiEnabled viewerPermission defaultBranchRef"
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
			if len(s.SelectionSet) != 0 {
				types := scopedObjectTypes(schema, s.Definition.Type.Name())
				if len(types) == 0 {
					return ErrUnmapped
				}
				if err := p.walk(schema, s.SelectionSet, types, vars, false); err != nil {
					return err
				}
			}
		case *ast.FragmentSpread:
			types := narrowObjectTypes(schema, parents, s.Definition.TypeCondition)
			if len(types) == 0 {
				return ErrUnmapped
			}
			if err := p.walk(schema, s.Definition.SelectionSet, types, vars, rootRepository); err != nil {
				return err
			}
		case *ast.InlineFragment:
			types := narrowObjectTypes(schema, parents, s.TypeCondition)
			if len(types) == 0 {
				return ErrUnmapped
			}
			if err := p.walk(schema, s.SelectionSet, types, vars, rootRepository); err != nil {
				return err
			}
		}
	}
	return nil
}

// scopedObjectTypes admits abstract fields only if all their concrete types
// have a scope that follows from the enclosing field. Repository-bearing
// objects need their explicit repository evidence and cannot arrive via an
// abstract field.
func scopedObjectTypes(schema *ast.Schema, name string) []string {
	def := schema.Types[name]
	if def == nil {
		return nil
	}
	if def.Kind == ast.Object {
		return []string{name}
	}
	var types []string
	for _, concrete := range schema.GetPossibleTypes(def) {
		switch concrete.Name {
		case "Issue", "PullRequest", "Repository":
			return nil
		}
		if concrete.Kind != ast.Object {
			return nil
		}
		types = append(types, concrete.Name)
	}
	return types
}

func narrowObjectTypes(schema *ast.Schema, parents []string, condition string) []string {
	if condition == "" {
		return parents
	}
	types := scopedObjectTypes(schema, condition)
	for _, name := range types {
		if !slices.Contains(parents, name) {
			return nil
		}
	}
	return types
}
