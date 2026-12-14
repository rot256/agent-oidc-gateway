package ghproxy

import (
	"bytes"
	_ "embed"
	"net/http"
	"slices"
	"strings"

	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/vektah/gqlparser/v2/validator"
	_ "github.com/vektah/gqlparser/v2/validator/rules"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

//go:embed schema.docs.graphql
var githubSchema string

type schema = ast.Schema

func loadSchema() (*schema, error) {
	doc, err := parser.ParseSchemas(validator.Prelude, &ast.Source{Name: "GitHub public schema", Input: githubSchema})
	if err != nil {
		return nil, err
	}
	// The published schema deprecates Project.id while leaving Node.id
	// current. gqlparser enforces matching deprecation. These annotations
	// have no effect on operation validation or policy.
	for _, def := range doc.Definitions {
		for _, field := range def.Fields {
			field.Directives = slices.DeleteFunc(field.Directives, func(d *ast.Directive) bool {
				return d.Name == "deprecated"
			})
		}
	}
	return validator.ValidateSchemaDocument(doc)
}

type graphRequest struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName,omitempty"`
	Variables     map[string]any `json:"variables,omitempty"`
}

func (p *proxy) graphql(r *http.Request, held []grantval.Pair) (string, []grantval.Pair, error) {
	category := "graphql"
	var body graphRequest
	if err := bufferJSON(r, &body); err != nil {
		return category, nil, err
	}
	if p.inspect != nil {
		p.inspect(body.Query)
	}
	doc, err := parser.ParseQueryWithTokenLimit(&ast.Source{Input: body.Query}, 12000)
	if err != nil || len(doc.Operations) != 1 {
		return category, nil, errInvalid
	}
	op := doc.Operations[0]
	if body.OperationName != "" && body.OperationName != op.Name {
		return category, nil, errInvalid
	}
	if errs := validator.Validate(p.schema, doc); len(errs) != 0 {
		return category, nil, errInvalid
	}
	vars, err := validator.VariableValues(p.schema, op, body.Variables)
	if err != nil {
		return category, nil, errInvalid
	}
	var needs []grantval.Pair
	switch op.Operation {
	case ast.Query:
		for _, sel := range op.SelectionSet {
			f, ok := sel.(*ast.Field)
			if !ok {
				return category, nil, errUnmapped
			}
			args := f.ArgumentMap(vars)
			if f.Name == "__type" {
				name, _ := args["name"].(string)
				if !slices.Contains([]string{"Release", "PullRequest", "StatusCheckRollupContextConnection", "WorkflowRun"}, name) {
					return category, nil, errUnmapped
				}
				fields := fieldPolicy{add: func(string) {}, visited: map[string]bool{}}
				if err := fields.walk(f.SelectionSet); err != nil {
					return category, nil, err
				}
				continue
			}
			// Single repository per operation. All public schema-only
			// introspection roots are composable with one another.
			if f.Name != "repository" || len(op.SelectionSet) != 1 {
				return category, nil, errUnmapped
			}
			owner, _ := args["owner"].(string)
			name, _ := args["name"].(string)
			repo, err := githubpolicy.ParseRepoTarget(owner + "/" + name)
			if err != nil {
				return category, nil, errInvalid
			}
			add := func(perm string) { needs = append(needs, require(perm, repo)) }
			fields := fieldPolicy{add: add, visited: map[string]bool{}}
			if err := fields.walk(f.SelectionSet); err != nil {
				return category, nil, err
			}
			// A stale repo name may otherwise resolve to a different target.
			f.Arguments = slices.DeleteFunc(f.Arguments, func(a *ast.Argument) bool { return a.Name == "followRenames" })
			f.Arguments = append(f.Arguments, &ast.Argument{Name: "followRenames", Value: &ast.Value{Kind: ast.BooleanValue, Raw: "false"}})
		}
		if len(needs) == 0 {
			category = "graphql.schema"
		}
	case ast.Mutation:
		needs, err = p.mutation(r, op, vars, held)
		if err != nil {
			return category, nil, err
		}
	default:
		return category, nil, errUnmapped
	}
	// Canonicalize both layers so the upstream receives what we checked.
	// Keep any caller-owned followRenames variable in the document by
	// refusing it when replacing the argument would make it unused.
	if errs := validator.Validate(p.schema, doc); len(errs) != 0 {
		return category, nil, errInvalid
	}
	var formatted bytes.Buffer
	formatter.NewFormatter(&formatted).FormatQueryDocument(doc)
	body.Query = formatted.String()
	return category, needs, replaceJSON(r, body)
}

type fieldPolicy struct {
	add     func(string)
	visited map[string]bool
}

// The keys are schema types, never aliases. Each allowed object edge leads
// back through this table. Unlisted joins (including Node and search) fail.
var graphFields = map[string]string{
	"Repository":        "__typename id databaseId name nameWithOwner description descriptionHTML url sshUrl homepageUrl isPrivate isArchived isFork isEmpty isInOrganization visibility stargazerCount forkCount hasIssuesEnabled hasWikiEnabled hasDiscussionsEnabled hasProjectsEnabled viewerPermission defaultBranchRef owner mergeCommitAllowed rebaseMergeAllowed squashMergeAllowed parent issue issues issueOrPullRequest pullRequest pullRequests release releases",
	"__Type":            "__typename fields",
	"__Field":           "__typename name",
	"Release":           "__typename id name tagName url isDraft isPrerelease immutable isLatest createdAt publishedAt",
	"ReleaseConnection": "__typename nodes edges pageInfo totalCount",
	"ReleaseEdge":       "__typename node cursor",

	"RepositoryOwner":             "__typename id login",
	"User":                        "__typename id login name",
	"Organization":                "__typename id login",
	"Ref":                         "__typename name",
	"Issue":                       "__typename id number title url state body createdAt updatedAt closed closedAt",
	"IssueOrPullRequest":          "__typename",
	"IssueConnection":             "__typename nodes edges pageInfo totalCount",
	"IssueEdge":                   "__typename node cursor",
	"PullRequest":                 "__typename id number title url state body merged isDraft isCrossRepository mergeStateStatus headRefName baseRefName headRefOid baseRefOid commits isInMergeQueue isMergeQueueEnabled headRepositoryOwner",
	"PullRequestConnection":       "__typename nodes edges pageInfo totalCount",
	"PullRequestEdge":             "__typename node cursor",
	"PullRequestCommitConnection": "__typename nodes edges pageInfo totalCount",
	"PullRequestCommitEdge":       "__typename node cursor",
	"PullRequestCommit":           "__typename commit",
	"Commit":                      "__typename oid",
	"PageInfo":                    "__typename hasNextPage hasPreviousPage startCursor endCursor",
	"CreatePullRequestPayload":    "__typename pullRequest clientMutationId",
	"MergePullRequestPayload":     "__typename clientMutationId",
}

func (s fieldPolicy) walk(set ast.SelectionSet) error {
	for i, sel := range set {
		switch field := sel.(type) {
		case *ast.Field:
			typ := field.ObjectDefinition.Name
			if !slices.Contains(strings.Fields(graphFields[typ]), field.Name) {
				return errUnmapped
			}
			if typ == "Repository" {
				switch field.Name {
				case "issue", "issues", "hasIssuesEnabled":
					s.add(issuesRead)
				case "issueOrPullRequest":
					s.add(issuesRead)
					s.add(prRead)
				case "pullRequest", "pullRequests":
					s.add(prRead)
				case "parent":
					// Native repository discovery asks about a possible
					// parent. Omit the edge entirely; it can cross a grant.
					set[i] = &ast.Field{Alias: field.Alias, Name: "__typename", Directives: ast.DirectiveList{
						&ast.Directive{Name: "skip", Arguments: ast.ArgumentList{
							&ast.Argument{Name: "if", Value: &ast.Value{Kind: ast.BooleanValue, Raw: "true"}},
						}},
					}}
					s.add(contentsRead)
					continue
				default:
					s.add(contentsRead)
				}
			}
			if err := s.walk(field.SelectionSet); err != nil {
				return err
			}
		case *ast.FragmentSpread:
			if s.visited[field.Name] {
				continue
			}
			s.visited[field.Name] = true
			if err := s.walk(field.Definition.SelectionSet); err != nil {
				return err
			}
		case *ast.InlineFragment:
			if err := s.walk(field.SelectionSet); err != nil {
				return err
			}
		}
	}
	return nil
}

func (p *proxy) mutation(r *http.Request, op *ast.OperationDefinition, vars map[string]any, held []grantval.Pair) ([]grantval.Pair, error) {
	if len(op.SelectionSet) != 1 {
		return nil, errUnmapped
	}
	f, ok := op.SelectionSet[0].(*ast.Field)
	if !ok {
		return nil, errUnmapped
	}
	fields := fieldPolicy{add: func(string) {}, visited: map[string]bool{}}
	if err := fields.walk(f.SelectionSet); err != nil {
		return nil, err
	}
	input, _ := f.ArgumentMap(vars)["input"].(map[string]any)
	pr := require(prWrite, p.repoTarget)
	switch f.Name {
	case "createPullRequest":
		for k := range input {
			switch k {
			case "repositoryId", "baseRefName", "headRefName", "title", "body", "draft", "maintainerCanModify", "clientMutationId":
			default:
				return nil, errUnmapped
			}
		}
		if input["repositoryId"] != p.repoNodeID {
			return nil, errUnmapped
		}
		for _, key := range []string{"baseRefName", "headRefName"} {
			branch, _ := input[key].(string)
			if err := githubpolicy.ValidateUTF8BranchName(branch); err != nil {
				return nil, errInvalid
			}
		}
		return []grantval.Pair{pr}, nil
	case "mergePullRequest":
		if err := authorize(held, []grantval.Pair{pr}); err != nil {
			return nil, err
		}
		id, _ := input["pullRequestId"].(string)
		sha, _ := input["expectedHeadOid"].(string)
		if id == "" || sha == "" || p.mergeTarget == nil {
			return nil, errUnmapped
		}
		target, err := p.mergeTarget(r.Context(), id)
		if err != nil {
			return nil, err
		}
		return []grantval.Pair{pr, require(contentsWrite, target)}, nil
	default:
		return nil, errUnmapped
	}
}
