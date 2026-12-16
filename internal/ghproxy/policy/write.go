package policy

import (
	"bytes"
	jsonv2 "encoding/json/v2"
	"maps"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/vektah/gqlparser/v2/ast"
	"github.com/vektah/gqlparser/v2/formatter"
	"github.com/vektah/gqlparser/v2/parser"
)

const (
	RunRerun           Operation = "run.rerun"
	WorkflowDispatch   Operation = "workflow.dispatch"
	IssueCreate        Operation = "issue.create"
	PullRequestCreate  Operation = "pr.create"
	IssueComment       Operation = "issue.comment"
	PullRequestComment Operation = "pr.comment"
)

type Write struct {
	Read
	Suffix   []string
	Input    map[string]any
	Number   string
	Query    string
	Dispatch *Dispatch
}

type Dispatch struct {
	Ref           string            `json:"ref"`
	Inputs        map[string]string `json:"inputs"`
	ReturnDetails bool              `json:"return_run_details,omitempty"`
}

func PlanAction(path string, body []byte, repos map[string]githubpolicy.RepoPolicy) (*Write, error) {
	parts := strings.Split(path, "/")
	if len(parts) != 8 || parts[0] != "" || parts[1] != "repos" {
		return nil, ErrUnmapped
	}
	target, err := githubpolicy.ParseRepoTarget(parts[2] + "/" + parts[3])
	if err != nil {
		return nil, ErrInvalid
	}
	p := &Write{Suffix: parts[4:]}
	p.Grant = grantval.Pair{Permission: githubpolicy.PermActionsWrite, Target: target}
	switch {
	case restPath(p.Suffix, "actions", "runs", ":id", "rerun"), restPath(p.Suffix, "actions", "runs", ":id", "rerun-failed-jobs"):
		if len(body) != 0 {
			return nil, ErrUnmapped
		}
		p.Operation = RunRerun
		return p, nil
	case restPath(p.Suffix, "actions", "workflows", ":id", "dispatches"):
		var d Dispatch
		if strictjson.Unmarshal(body, &d, jsonv2.RejectUnknownMembers(true)) != nil || githubpolicy.ValidateBranchName(d.Ref) != nil {
			return nil, ErrInvalid
		}
		if d.Allowed(repos[target.String()], parts[6]) {
			p.Operation, p.Dispatch = WorkflowDispatch, &d
			return p, nil
		}
		return nil, ErrDispatchDenied
	}
	return nil, ErrUnmapped
}

func (d Dispatch) Allowed(repo githubpolicy.RepoPolicy, id string) bool {
	for _, rule := range repo.Dispatches {
		if strconv.FormatInt(rule.WorkflowID, 10) == id && d.Ref == rule.Ref && maps.Equal(rule.Inputs, d.Inputs) {
			return true
		}
	}
	return false
}

// Match parsed selection and argument shapes, independent of whitespace or
// operation name. Only these fixed documents can be sent upstream.
const createIssue = "mutation($input: CreateIssueInput!) { createIssue(input:$input) { issue { id url } } }"
const createPR = "mutation($input: CreatePullRequestInput!) { createPullRequest(input:$input) { pullRequest { id url } } }"
const addComment = "mutation($input: AddCommentInput!) { addComment(input:$input) { commentEdge { node { url } } } }"

func normalized(doc *ast.QueryDocument) string {
	var b bytes.Buffer
	formatter.NewFormatter(&b).FormatQueryDocument(doc)
	return b.String()
}

var mutationShapes = func() map[string]string {
	shapes := make(map[string]string)
	for _, document := range []string{createIssue, createPR, addComment} {
		doc, err := parser.ParseQuery(&ast.Source{Input: document})
		if err != nil {
			panic(err)
		}
		shapes[normalized(doc)] = document
	}
	return shapes
}()

func PlanMutation(q Request, hint string) (*Write, error) {
	parts := strings.Split(hint, ":")
	if len(parts) != 3 || len(q.Query) > 64<<10 || len(q.Variables) != 1 {
		return nil, ErrUnmapped
	}
	target, err := githubpolicy.ParseRepoTarget(parts[0])
	if err != nil {
		return nil, ErrUnmapped
	}
	doc, err := parser.ParseQueryWithTokenLimit(&ast.Source{Input: q.Query}, 12000)
	if err != nil || len(doc.Operations) != 1 || len(doc.Fragments) != 0 {
		return nil, ErrUnmapped
	}
	op := doc.Operations[0]
	if op.Operation != ast.Mutation || q.OperationName != "" && op.Name != q.OperationName || !withinGraphLimits(doc, op.SelectionSet) {
		return nil, ErrUnmapped
	}
	op.Name = ""
	shape := normalized(doc)
	input, ok := q.Variables["input"].(map[string]any)
	if !ok {
		return nil, ErrInvalid
	}
	p := &Write{Input: input}
	p.Grant.Target = target
	p.Query = mutationShapes[shape]
	switch p.Query {
	case createIssue:
		p.Operation, p.Grant.Permission = IssueCreate, githubpolicy.PermIssuesWrite
	case createPR:
		p.Operation, p.Grant.Permission = PullRequestCreate, githubpolicy.PermPullRequestsWrite
	case addComment:
		n, err := strconv.ParseInt(parts[2], 10, 32)
		if err != nil || n <= 0 || strconv.FormatInt(n, 10) != parts[2] {
			return nil, ErrInvalid
		}
		p.Number = parts[2]
		switch Operation(parts[1]) {
		case IssueView:
			p.Operation, p.Grant.Permission = IssueComment, githubpolicy.PermIssuesWrite
		case PullRequestView:
			p.Operation, p.Grant.Permission = PullRequestComment, githubpolicy.PermPullRequestsWrite
		default:
			return nil, ErrUnmapped
		}
	default:
		return nil, ErrUnmapped
	}
	return p, nil
}
