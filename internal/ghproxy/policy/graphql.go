// Package policy registers the scoped native GitHub reads. Registration is
// independent of transport, grant admission and response authorization.
package policy

import (
	"bytes"
	_ "embed"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"sync"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"
	"github.com/vektah/gqlparser/v2/validator"
)

var (
	ErrInvalid        = errors.New("invalid GitHub request")
	ErrUnmapped       = errors.New("unmapped GitHub operation")
	ErrDispatchDenied = errors.New("workflow dispatch outside the configured rules")
)

//go:embed schema.docs.graphql
var githubSchema string

var loadSchema = sync.OnceValues(func() (*ast.Schema, error) {
	doc, err := parser.ParseSchemas(validator.Prelude, &ast.Source{Name: "GitHub public schema", Input: githubSchema})
	if err != nil {
		return nil, err
	}
	// GitHub deprecates Project.id independently of Node.id. gqlparser
	// requires deprecation annotations to agree on interface fields.
	for _, def := range doc.Definitions {
		for _, field := range def.Fields {
			field.Directives = slices.DeleteFunc(field.Directives, func(d *ast.Directive) bool {
				return d.Name == "deprecated"
			})
		}
	}
	return validator.ValidateSchemaDocument(doc)
})

// Request is the GraphQL JSON envelope emitted by gh.
type Request struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName,omitempty"`
	Variables     map[string]any `json:"variables,omitempty"`
}

// Operation names a registered read. It comes from the field shape, not the
// client-supplied GraphQL operation name.
type Operation string

const (
	IssueView        Operation = "issue.view"
	IssueList        Operation = "issue.list"
	PullRequestView  Operation = "pr.view"
	PullRequestList  Operation = "pr.list"
	RepositoryView   Operation = "repo.view"
	RepositoryREADME Operation = "repo.readme"
	ReleaseView      Operation = "release.view"
	RunList          Operation = "run.list"
	RunView          Operation = "run.view"
	RunJobs          Operation = "run.jobs"
	RunJob           Operation = "run.job"
	RunAnnotations   Operation = "run.annotations"
	RunArtifacts     Operation = "run.artifacts"
	WorkflowView     Operation = "workflow.view"
	WorkflowList     Operation = "workflow.list"
)

// RelatedScope lists additional checks required before exposing data from
// GraphQL fields whose access does not follow from a grant on the root repo.
type RelatedScope string

const (
	LinkedIssues   RelatedScope = "linked_issues"
	Projects       RelatedScope = "projects"
	HeadRepository RelatedScope = "head_repository"
	StatusChecks   RelatedScope = "status_checks"
	ForkParent     RelatedScope = "fork_parent"
)

// Read describes the root grant and any additional response policy needed.
// A root grant by itself does not admit a plan with Related entries.
type Read struct {
	Operation Operation
	Grant     grantval.Pair
	Related   []RelatedScope
}

// GraphQL is a schema-valid request and its policy registration. Only the
// canonical Request produced here should be sent to a provider.
type GraphQL struct {
	Read
	Request         Request
	restoreTeamName bool
	ItemNumber      string
}

const maxGraphPageSize = 100

func PlanGraphQL(request Request) (*GraphQL, error) {
	schema, err := loadSchema()
	if err != nil {
		return nil, err
	}
	if len(request.Query) == 0 || len(request.Query) > 64*1024 {
		return nil, ErrInvalid
	}
	doc, err := parser.ParseQueryWithTokenLimit(&ast.Source{Input: request.Query}, 12000)
	if err != nil || len(doc.Operations) != 1 {
		return nil, ErrInvalid
	}
	op := doc.Operations[0]
	for _, variable := range op.VariableDefinitions {
		if strings.HasPrefix(variable.Variable, reservedPrefix) {
			return nil, ErrUnmapped
		}
	}
	if request.OperationName != "" && request.OperationName != op.Name {
		return nil, ErrInvalid
	}
	if op.Operation != ast.Query || len(op.SelectionSet) != 1 || len(op.Directives) != 0 {
		return nil, ErrUnmapped
	}
	if !withinGraphLimits(doc, op.SelectionSet) {
		return nil, ErrInvalid
	}
	repo, ok := op.SelectionSet[0].(*ast.Field)
	if !ok || repo.Name != "repository" || repo.Alias != "repository" || len(repo.Directives) != 0 || repo.Arguments.ForName("followRenames") != nil {
		return nil, ErrUnmapped
	}
	if usesReservedAlias(repo.SelectionSet) {
		return nil, ErrUnmapped
	}
	for _, fragment := range doc.Fragments {
		if usesReservedAlias(fragment.SelectionSet) {
			return nil, ErrUnmapped
		}
	}
	for _, sel := range repo.SelectionSet {
		f, ok := sel.(*ast.Field)
		if ok && f.Name == "issueOrPullRequest" {
			if !normalizeIssue(f) {
				return nil, ErrUnmapped
			}
		}
	}
	plan := &GraphQL{}
	if len(repo.SelectionSet) == 1 {
		if pr, ok := repo.SelectionSet[0].(*ast.Field); ok && pr.Name == "pullRequest" && pr.Alias == "pullRequest" {
			plan.restoreTeamName = normalizeReviewers(pr.SelectionSet)
		}
	}
	repo.Arguments = append(repo.Arguments, &ast.Argument{Name: "followRenames", Value: &ast.Value{Kind: ast.BooleanValue, Raw: "false"}})
	if errs := validator.ValidateWithRules(schema, doc, nil); len(errs) != 0 {
		return nil, ErrInvalid
	}
	vars, err := validator.VariableValues(schema, op, request.Variables)
	if err != nil {
		return nil, ErrInvalid
	}
	args := repo.ArgumentMap(vars)
	owner, _ := args["owner"].(string)
	name, _ := args["name"].(string)
	target, err := githubpolicy.ParseRepoTarget(owner + "/" + name)
	if err != nil {
		return nil, ErrInvalid
	}
	// Native PR creation shares the repository fragment with its parent.
	// Expand only the root spread so the projection can check both separately.
	if spread, ok := repo.SelectionSet[0].(*ast.FragmentSpread); ok && len(repo.SelectionSet) > 1 && len(spread.Directives) == 0 && len(spread.Definition.Directives) == 0 && spread.Definition.TypeCondition == "Repository" {
		repo.SelectionSet = append(slices.Clone(spread.Definition.SelectionSet), repo.SelectionSet[1:]...)
	}
	if err := plan.register(schema, repo.SelectionSet, vars); err != nil {
		return nil, err
	}
	plan.Grant.Target = target
	var query bytes.Buffer
	formatter.NewFormatter(&query).FormatQueryDocument(doc)
	request.Query = query.String()
	request.Variables = vars
	plan.Request = request
	return plan, nil
}

func withinGraphLimits(doc *ast.QueryDocument, root ast.SelectionSet) bool {
	const maxDepth, maxExpandedSelections = 24, 2048
	remaining := maxExpandedSelections
	var check func(ast.SelectionSet, int) bool
	check = func(set ast.SelectionSet, depth int) bool {
		if depth > maxDepth || len(set) > remaining {
			return false
		}
		remaining -= len(set)
		for _, selection := range set {
			var nested ast.SelectionSet
			switch s := selection.(type) {
			case *ast.Field:
				nested = s.SelectionSet
			case *ast.InlineFragment:
				nested = s.SelectionSet
			case *ast.FragmentSpread:
				if fragment := doc.Fragments.ForName(s.Name); fragment != nil {
					nested = fragment.SelectionSet
				}
			}
			if len(nested) != 0 && !check(nested, depth+1) {
				return false
			}
		}
		return true
	}
	return check(root, 1)
}

func (p *GraphQL) register(schema *ast.Schema, fields ast.SelectionSet, vars map[string]any) error {
	var operation Operation
	var issueSetting bool
	for _, sel := range fields {
		f, ok := sel.(*ast.Field)
		if !ok {
			return ErrUnmapped
		}
		var item Operation
		switch f.Name {
		case "issue", "pullRequest":
			if !positiveGraphInt(f.ArgumentMap(vars)["number"], math.MaxInt32) {
				return ErrInvalid
			}
			p.ItemNumber = fmt.Sprint(f.ArgumentMap(vars)["number"])
			item = IssueView
			if f.Name == "pullRequest" {
				item = PullRequestView
			}
		case "issues", "pullRequests":
			args := f.ArgumentMap(vars)
			if !positiveGraphInt(args["first"], maxGraphPageSize) {
				return ErrInvalid
			}
			item = IssueList
			if f.Name == "pullRequests" {
				if head, ok := args["headRefName"].(string); ok && head == "" {
					return ErrInvalid
				}
				item = PullRequestList
			}
		case "release":
			tag, _ := f.ArgumentMap(vars)["tagName"].(string)
			if len(tag) > 256 || githubpolicy.ValidateUTF8TagName(tag) != nil {
				return ErrInvalid
			}
			item = ReleaseView
		case "defaultBranchRef":
			if operation == PullRequestList && len(f.SelectionSet) == 1 {
				if name, ok := f.SelectionSet[0].(*ast.Field); ok && name.Name == "name" {
					continue
				}
			}
			item = RepositoryView
		case "hasIssuesEnabled":
			issueSetting = true
			continue
		default:
			item = RepositoryView
		}
		if operation != "" && (item != RepositoryView || operation != RepositoryView) {
			return ErrUnmapped
		}
		operation = item
	}
	if operation == "" {
		operation = RepositoryView
	}
	if issueSetting && operation != IssueView && operation != IssueList && operation != RepositoryView {
		return ErrUnmapped
	}
	p.Operation = operation
	switch operation {
	case IssueView, IssueList:
		p.Grant.Permission = githubpolicy.PermIssuesRead
	case PullRequestView, PullRequestList:
		p.Grant.Permission = githubpolicy.PermPullRequestsRead
	case RepositoryView, ReleaseView:
		p.Grant.Permission = githubpolicy.PermContentsRead
	}
	return p.walk(schema, fields, []string{"Repository"}, vars, true)
}

func positiveGraphInt(value any, max int64) bool {
	// gqlparser preserves integral Go variable types. JSON decoded with
	// UseNumber and integer literals resolve to int64.
	switch n := value.(type) {
	case int64:
		return n > 0 && n <= max
	case int:
		return n > 0 && int64(n) <= max
	case int32:
		return n > 0 && int64(n) <= max
	case float64:
		return n > 0 && n <= float64(max) && math.Trunc(n) == n
	default:
		return false
	}
}
