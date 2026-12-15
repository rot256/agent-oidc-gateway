package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

const (
	maxCollectionPages = 10
	collectionPageSize = 100
	actorFields        = `__typename login ... on User { id name }`
	reactionFields     = `reactionGroups { content users { totalCount } }`
	itemBaseFields     = `id number title state closed url authorAssociation createdAt updatedAt closedAt
		author { ` + actorFields + ` } milestone { number title description dueOn } ` + reactionFields
	itemFields = itemBaseFields + " body"
	prFields   = `additions deletions changedFiles isDraft merged mergedAt mergedBy { ` + actorFields + ` }
		baseRefName baseRefOid headRefName headRefOid headRepository { id name nameWithOwner }
		headRepositoryOwner { __typename id login ... on User { name } }
		isCrossRepository maintainerCanModify mergeable mergeStateStatus reviewDecision
		mergeCommit { oid } potentialMergeCommit { oid }
		autoMergeRequest { authorEmail commitBody commitHeadline mergeMethod enabledAt enabledBy { ` + actorFields + ` } }`
	commentFields = `id author { ` + actorFields + ` } authorAssociation body createdAt includesCreatedEdit
		isMinimized minimizedReason reactionGroups { content users { totalCount } } url viewerDidAuthor`
	reviewFields = `id databaseId: fullDatabaseId author { ` + actorFields + ` } authorAssociation submittedAt body state commit { oid }
		reactionGroups { content users { totalCount } }`
)

var errResultLimit = errors.New("GitHub result exceeds limit")

type graphConnection[T any] struct {
	Nodes []*T `json:"nodes"`
	Total *int `json:"totalCount"`
	Page  *struct {
		Next   *bool   `json:"hasNextPage"`
		Cursor *string `json:"endCursor"`
	} `json:"pageInfo"`
}

// graphNodes is a connection read as a single page, for the issue
// relationships gh shows without paging. GitHub returns null for a node the
// token cannot see; such nodes are skipped.
type graphNodes[T any] struct {
	Nodes []*T `json:"nodes"`
}

type graphRepo[T any] struct {
	DatabaseID json.Number `json:"databaseId"`
	Name       string      `json:"nameWithOwner"`
	Item       *T          `json:"item"`
}

type viewQuery struct {
	api.PRViewResult
	Body                *string                                  `json:"body"`
	Closed              *bool                                    `json:"closed"`
	Additions           *int                                     `json:"additions"`
	Deletions           *int                                     `json:"deletions"`
	ChangedFiles        *int                                     `json:"changedFiles"`
	Draft               *bool                                    `json:"isDraft"`
	Merged              *bool                                    `json:"merged"`
	CrossRepository     *bool                                    `json:"isCrossRepository"`
	MaintainerCanModify *bool                                    `json:"maintainerCanModify"`
	Reactions           json.RawMessage                          `json:"reactionGroups"`
	Checks              headChecks                               `json:"checks"`
	StateReason         *string                                  `json:"stateReason"`
	IssueType           *api.IssueType                           `json:"issueType"`
	Parent              *api.LinkedIssue                         `json:"parent"`
	SubIssuePage        *graphNodes[api.LinkedIssue]             `json:"subIssues"`
	SubIssuesSummary    *api.SubIssuesSummary                    `json:"subIssuesSummary"`
	BlockedByPage       *graphNodes[api.LinkedIssue]             `json:"blockedBy"`
	BlockingPage        *graphNodes[api.LinkedIssue]             `json:"blocking"`
	AssigneePage        graphConnection[api.Actor]               `json:"assigneePage"`
	LabelPage           graphConnection[api.Label]               `json:"labelPage"`
	ProjectPage         graphConnection[api.ProjectItem]         `json:"projectPage"`
	CommentPage         graphConnection[api.ConversationComment] `json:"commentPage"`
	ReviewPage          graphConnection[api.Review]              `json:"reviewPage"`
	RequestPage         graphConnection[viewReviewRequest]       `json:"requestPage"`
}

// Only fixed, provider-owned GraphQL selections reach GitHub. All selectors
// and cursors are data variables, and a partial GraphQL response is an error.
func (s *Service) graphQL(ctx context.Context, auth *credservice.AuthorizationResult, tool, owner, repo, query string, vars map[string]any, out any) error {
	notFound, err := s.graphQLNotFound(ctx, auth, tool, query, vars, out)
	if err != nil {
		return err
	}
	if notFound != nil {
		// Not found is an expected outcome, answered with 404 like a REST
		// read; the github_tool_call line already records the request.
		return &APIError{StatusCode: http.StatusNotFound}
	}
	return nil
}

// graphQLNotFound is graphQL for a query where some selections may not
// resolve: when every error GitHub returned is NOT_FOUND, it returns them
// (the paths say which selections) with the data that did resolve, and no
// error.
func (s *Service) graphQLNotFound(ctx context.Context, auth *credservice.AuthorizationResult, tool, query string, vars map[string]any, out any) (*GraphQLError, error) {
	return s.graphQLWith(auth.Client, auth.SessionID, auth.GrantID, tool, query, vars, out,
		func(payload, envelope any, header *http.Header) error {
			_, err := s.doAPI(ctx, auth, tool, http.MethodPost, []string{"graphql"}, nil, payload, envelope, nil, "application/vnd.github+json", maxAPIResponseBytes, header)
			return err
		})
}

func (s *Service) graphQLWith(client, session, grant, tool, query string, vars map[string]any, out any, send func(payload, envelope any, header *http.Header) error) (*GraphQLError, error) {
	envelope := struct {
		Data   any `json:"data"`
		Errors []struct {
			Type      string            `json:"type"`
			Message   string            `json:"message"`
			Path      []json.RawMessage `json:"path"`
			Locations []GraphQLLocation `json:"locations"`
		} `json:"errors"`
	}{Data: out}
	payload := struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}{query, vars}
	var header http.Header
	if err := send(payload, &envelope, &header); err != nil {
		return nil, err
	}
	if len(envelope.Errors) > 0 {
		names := queryNames(query)
		wait, _ := githubpolicy.RateLimitWait(http.StatusTooManyRequests, header, time.Now())
		gqlErr := &GraphQLError{
			Errors:        make([]GraphQLErrorEntry, 0, len(envelope.Errors)),
			rateLimitWait: wait,
		}
		for _, e := range envelope.Errors {
			var scope string
			if e.Type == "INSUFFICIENT_SCOPES" {
				scope = errorScope(query, e.Locations)
				if scope == "" && len(e.Locations) == 0 {
					scope = diagnosticScope(query, e.Message)
				}
			}
			gqlErr.Errors = append(gqlErr.Errors, GraphQLErrorEntry{
				Type: graphQLErrorType(e.Type), Path: graphQLErrorPath(e.Path, names), Scope: scope,
			})
		}
		if gqlErr.allOfType("NOT_FOUND") {
			return gqlErr, nil
		}
		if classified := gqlErr.classify(); classified != gqlErr {
			return nil, classified
		}
		types, paths, omitted := gqlErr.logValues()
		s.logWarn(client, "github_graphql_error",
			"session", session,
			"grant", grant,
			"tool", tool,
			"types", types,
			"paths", paths,
			"omitted", omitted,
		)
		return nil, gqlErr
	}
	if envelope.Data == nil {
		return nil, ErrUpstream
	}
	return nil, nil
}

// issueRelationshipFields selects what cli/cli v2.107.0 api/query_builder.go
// requests for `issue view` (issueType, parent, subIssues, subIssuesSummary,
// blockedBy, blocking), limited to the fields gh prints.
const issueRelationshipFields = `issueType { name } parent { number repository { nameWithOwner } }
	subIssues(first:100) { nodes { number repository { nameWithOwner } } } subIssuesSummary { total completed }
	blockedBy(first:50) { nodes { number repository { nameWithOwner } } }
	blocking(first:50) { nodes { number repository { nameWithOwner } } }`

const (
	assigneeSelection = `assignees { nodes { id login name databaseId } }`
	labelSelection    = `labels { nodes { id name description color } }`
	projectSelection  = `projectItems { nodes { id project { id title number owner { __typename ... on User { login } ... on Organization { login } } }
		status: fieldValueByName(name: "Status") { ... on ProjectV2ItemFieldSingleSelectValue { optionId name } } } }`
	commentSelection = `comments { nodes { ` + commentFields + ` } }`
	reviewSelection  = `reviews { nodes { ` + reviewFields + ` } }`
	requestSelection = `reviewRequests { nodes { id requestedReviewer { __typename ... on User { login name }
		... on Team { name slug organization { login } } ... on Mannequin { login } ... on Bot { login } ... on EnterpriseTeam { name slug } } } }`
)

// connectionSelection adds our paging bounds to a fixed connection selection.
// alias and cursorVar are also chosen by Bxtion, never by the client.
func connectionSelection(alias, selection, cursorVar string) string {
	field, nodes, _ := strings.Cut(selection, "{")
	args := fmt.Sprintf("(first:%d)", collectionPageSize)
	if cursorVar != "" {
		args = fmt.Sprintf("(first:%d,after:$%s)", collectionPageSize, cursorVar)
	}
	return alias + ": " + strings.TrimSpace(field) + args + " { totalCount pageInfo { hasNextPage endCursor } " + nodes
}

type viewReader struct {
	service                 *Service
	ctx                     context.Context
	auth                    *credservice.AuthorizationResult
	tool, owner, repo, item string
	number                  int
	itemID                  string
	bytes                   int
	listRequests            *int
}

func (r *viewReader) graph(query string, vars map[string]any, out any) error {
	if r.listRequests != nil {
		if *r.listRequests == 0 {
			return errResultLimit
		}
		*r.listRequests--
	}
	return r.service.graphQL(r.ctx, r.auth, r.tool, r.owner, r.repo, query, vars, out)
}

// viewQueryText is the query viewGraph sends for fields.
func (r *viewReader) viewQueryText(fields, cursor string) string {
	decl := ""
	if cursor != "" {
		decl = ", $cursor: String!"
	}
	return `query GatewayView($owner:String!, $repo:String!, $number:Int!` + decl + `) {
		repository(owner:$owner,name:$repo) { databaseId: fullDatabaseId nameWithOwner item:` + r.item + `(number:$number) { ` + fields + ` } } }`
}

func viewGraph[T any](r *viewReader, fields, cursor string) (*T, error) {
	vars := map[string]any{"owner": r.owner, "repo": r.repo, "number": r.number}
	if cursor != "" {
		vars["cursor"] = cursor
	}
	query := r.viewQueryText(fields, cursor)
	var response struct {
		Repository *graphRepo[T] `json:"repository"`
	}
	if err := r.graph(query, vars, &response); err != nil {
		return nil, err
	}
	if response.Repository == nil || !repoIDEquals(response.Repository.DatabaseID, r.auth.RepoID) ||
		!strings.EqualFold(response.Repository.Name, r.owner+"/"+r.repo) {
		return nil, repositoryChanged(r.owner + "/" + r.repo)
	}
	if response.Repository.Item == nil {
		return nil, &APIError{StatusCode: http.StatusNotFound}
	}
	return response.Repository.Item, nil
}

func (r *viewReader) countBytes(items any) error {
	body, err := strictjson.Marshal(items)
	if err != nil {
		return err
	}
	r.bytes += len(body)
	if r.bytes > api.MaxResultBytes {
		return errResultLimit
	}
	return nil
}

// firstPage validates and returns the first page of a connection without
// following endCursor, matching gh list queries that only read first:100.
func firstPage[T any](r *viewReader, page graphConnection[T], key func(T) string) ([]T, error) {
	if page.Total == nil || *page.Total < 0 || page.Page == nil || page.Page.Next == nil || page.Nodes == nil ||
		len(page.Nodes) > collectionPageSize || len(page.Nodes) > *page.Total {
		return nil, ErrUpstream
	}
	if *page.Page.Next {
		if len(page.Nodes) == 0 || *page.Total <= len(page.Nodes) || page.Page.Cursor == nil || *page.Page.Cursor == "" || len(*page.Page.Cursor) > 1024 {
			return nil, ErrUpstream
		}
	} else if len(page.Nodes) != *page.Total {
		return nil, ErrUpstream
	}
	out := make([]T, 0, len(page.Nodes))
	seenNodes := make(map[string]bool, len(page.Nodes))
	for _, node := range page.Nodes {
		if node == nil {
			return nil, ErrUpstream
		}
		id := key(*node)
		if id == "" || seenNodes[id] {
			return nil, ErrUpstream
		}
		seenNodes[id] = true
		out = append(out, *node)
	}
	if len(page.Nodes) > 0 {
		if err := r.countBytes(page.Nodes); err != nil {
			return nil, err
		}
		r.bytes--
	}
	return out, nil
}

func projectItemKey(p api.ProjectItem) string {
	if p.Project.ID == "" || p.Project.Title == "" {
		return ""
	}
	return p.ID
}

func viewPages[T any](r *viewReader, page graphConnection[T], key func(T) string, next func(string) (graphConnection[T], error)) ([]T, error) {
	if page.Total == nil || *page.Total < 0 {
		return nil, ErrUpstream
	}
	total := *page.Total
	if total > collectionPageSize*maxCollectionPages {
		return nil, errResultLimit
	}
	out := make([]T, 0, total)
	seenNodes := make(map[string]bool)
	seenCursors := make(map[string]bool)
	for n := 1; ; n++ {
		if page.Page == nil || page.Page.Next == nil || page.Total == nil || *page.Total != total || page.Nodes == nil ||
			len(page.Nodes) > collectionPageSize || len(out)+len(page.Nodes) > total {
			return nil, ErrUpstream
		}
		for _, node := range page.Nodes {
			if node == nil {
				return nil, ErrUpstream
			}
			id := key(*node)
			if id == "" || seenNodes[id] {
				return nil, ErrUpstream
			}
			seenNodes[id] = true
			out = append(out, *node)
		}
		if len(page.Nodes) > 0 {
			if err := r.countBytes(page.Nodes); err != nil {
				return nil, err
			}
			// A repeated opening bracket is not part of the final result.
			r.bytes--
		}
		if !*page.Page.Next {
			if len(out) != total {
				return nil, ErrUpstream
			}
			return out, nil
		}
		if n == maxCollectionPages {
			return nil, errResultLimit
		}
		if page.Page.Cursor == nil || *page.Page.Cursor == "" || len(*page.Page.Cursor) > 1024 || seenCursors[*page.Page.Cursor] || len(page.Nodes) == 0 {
			return nil, ErrUpstream
		}
		cursor := *page.Page.Cursor
		seenCursors[cursor] = true
		var err error
		page, err = next(cursor)
		if err != nil {
			return nil, err
		}
	}
}

var errPRRevision = errors.New("pull request revision changed")

func itemPages[T any](r *viewReader, page graphConnection[T], selection string, key func(T) string) ([]T, error) {
	return itemRevisionPages(r, page, selection, key, "", "")
}

func itemRevisionPages[T any](r *viewReader, page graphConnection[T], selection string, key func(T) string, head, base string) ([]T, error) {
	type response struct {
		ID         string             `json:"id"`
		HeadRefOID string             `json:"headRefOid"`
		BaseRefOID string             `json:"baseRefOid"`
		Page       graphConnection[T] `json:"page"`
	}
	fields := "id " + connectionSelection("page", selection, "cursor")
	if head != "" {
		fields += " headRefOid baseRefOid"
	}
	return viewPages(r, page, key, func(cursor string) (graphConnection[T], error) {
		out, err := viewGraph[response](r, fields, cursor)
		if err != nil {
			return graphConnection[T]{}, err
		}
		if head != "" && (!strings.EqualFold(out.HeadRefOID, head) || !strings.EqualFold(out.BaseRefOID, base) || out.ID != r.itemID) {
			return graphConnection[T]{}, errPRRevision
		}
		if out.ID != r.itemID {
			return graphConnection[T]{}, ErrUpstream
		}
		return out.Page, nil
	})
}

type viewReviewRequest struct {
	api.ReviewRequest
	ID string `json:"id"`
}

// IssueView projects one issue. Its linked issues (parent, sub-issues,
// blocked-by, blocking) are returned only where the identity may read
// issues in the linked issue's repository; the others are left out.
func (s *Service) IssueView(ctx context.Context, in IssueViewInput) (*api.IssueViewResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if in.IncludeChecks || in.OmitReviewRequests {
		return nil, ErrInvalidInput
	}
	out, err := s.readView(ctx, in.Identity, api.ViewInput{Repo: in.Repo, Number: in.Number, IncludeComments: in.IncludeComments}, false)
	if err != nil {
		return nil, err
	}
	return out.issueResult(), nil
}

// PRView projects one pull request and its review data, and the head
// commit's checks when asked for them.
func (s *Service) PRView(ctx context.Context, in IssueViewInput) (*api.PRViewResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	out, err := s.readView(ctx, in.Identity, api.ViewInput{Repo: in.Repo, Number: in.Number, IncludeComments: in.IncludeComments, IncludeChecks: in.IncludeChecks, OmitReviewRequests: in.OmitReviewRequests}, true)
	if err != nil {
		return nil, err
	}
	return &out.PRViewResult, nil
}

func (s *Service) readView(ctx context.Context, identity credservice.Identity, in api.ViewInput, pr bool) (*viewQuery, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if in.Number <= 0 || in.Number > 2147483647 {
		return nil, ErrInvalidInput
	}
	item, tool, fields := "issue", "issue_view", itemFields+" stateReason "+issueRelationshipFields
	if pr {
		item, tool, fields = "pullRequest", "pr_view", itemFields+" "+prFields
		if in.IncludeChecks {
			fields += " " + checkSelection("")
		}
		fields += " " + connectionSelection("reviewPage", reviewSelection, "")
		if !in.OmitReviewRequests {
			fields += " " + connectionSelection("requestPage", requestSelection, "")
		}
	}
	projects := " " + connectionSelection("projectPage", projectSelection, "")
	fields += " " + connectionSelection("assigneePage", assigneeSelection, "") + " " + connectionSelection("labelPage", labelSelection, "") + projects
	if in.IncludeComments {
		fields += " " + connectionSelection("commentPage", commentSelection, "")
	} else {
		fields += " commentPage: comments { totalCount }"
	}
	perm := githubpolicy.PermIssuesRead
	if pr {
		perm = githubpolicy.PermPullRequestsRead
	}
	pair := grants.Pair{Permission: perm, Target: grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo}}
	auth, err := s.authorizePair(ctx, identity, tool, pair)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	r := &viewReader{service: s, ctx: ctx, auth: auth, tool: tool, owner: owner, repo: repo, item: item, number: in.Number}
	out, err := viewGraph[viewQuery](r, fields, "")
	readProjects := true
	if gqlErr := (*GraphQLError)(nil); errors.As(err, &gqlErr) {
		if remaining, ignored := gqlErr.withoutIgnorableProjectErrors("repository", "item", "projectPage"); ignored {
			// GitHub refuses project items to a credential that may not read
			// the projects. A fine-grained token or GitHub App without the
			// Projects permission gets FORBIDDEN errors under them with the
			// rest of the data; a classic token without the read:project
			// scope gets the whole query refused, with INSUFFICIENT_SCOPES
			// pointing into them. gh reads project items with a query of
			// their own, ignores both refusals and shows the rest (cli/cli
			// v2.107.0 api.ProjectsV2IgnorableError). When only ignorable
			// project errors were returned, read the view again without
			// project items; when other errors were also returned (such as
			// statusCheckRollup FORBIDDEN or a missing read:org scope),
			// classify the remaining first-response errors directly so a
			// second query cannot replace them with a different outcome.
			if len(remaining) == 0 {
				readProjects = false
				out, err = viewGraph[viewQuery](r, strings.Replace(fields, projects, "", 1), "")
			} else {
				err = (&GraphQLError{Errors: remaining, rateLimitWait: gqlErr.rateLimitWait}).classify()
			}
		}
	}
	if err != nil {
		return nil, err
	}
	if err := out.finishItem(in.Number, pr); err != nil {
		return nil, err
	}
	if !pr {
		if err := s.keepReadableLinks(ctx, identity, owner, repo, out); err != nil {
			return nil, err
		}
	}
	r.itemID = out.ID
	var itemResult any = &out.PRViewResult
	if !pr {
		itemResult = out.issueResult()
	}
	if err := r.countBytes(itemResult); err != nil {
		return nil, err
	}
	collections := map[string]bool{
		"assignees": true, "labels": true, "comments": in.IncludeComments,
		"reviews": pr, "reviewRequests": pr && !in.OmitReviewRequests, "statusCheckRollup": pr && in.IncludeChecks,
	}
	if err := r.completeCollections(out, collections); err != nil {
		return nil, err
	}
	if readProjects {
		out.ProjectItems, err = itemPages(r, out.ProjectPage, projectSelection, projectItemKey)
		if gqlErr := (*GraphQLError)(nil); errors.As(err, &gqlErr) {
			if remaining, ignored := gqlErr.withoutIgnorableProjectErrors("repository", "item", "page"); ignored {
				// Apply the same ignorable-project rule on subsequent project
				// pages, discarding any partial project items from earlier
				// pages so the view matches gh (empty projectItems).
				if len(remaining) == 0 {
					out.ProjectItems = []api.ProjectItem{}
					err = nil
				} else {
					err = (&GraphQLError{Errors: remaining, rateLimitWait: gqlErr.rateLimitWait}).classify()
				}
			}
		}
		if err != nil {
			return nil, err
		}
		out.ProjectItems, err = s.newProjectReader(ctx, identity).keepReadableProjects(out.ProjectItems)
		if err != nil {
			return nil, err
		}
	} else {
		out.ProjectItems = []api.ProjectItem{}
	}
	if pr && in.IncludeComments {
		if out.ReviewComments, err = r.reviewComments(); err != nil {
			return nil, err
		}
	}
	if isAuthEnded(auth) {
		return nil, credservice.ErrAccessDenied
	}
	return out, nil
}

func (out *viewQuery) issueResult() *api.IssueViewResult {
	res := &api.IssueViewResult{ItemView: out.ItemView, StateReason: out.StateReason,
		IssueType: out.IssueType, Parent: out.Parent}
	res.SubIssues = linkedNodes(out.SubIssuePage)
	if out.SubIssuesSummary != nil {
		res.SubIssuesSummary = *out.SubIssuesSummary
	}
	res.BlockedBy = linkedNodes(out.BlockedByPage)
	res.Blocking = linkedNodes(out.BlockingPage)
	return res
}

// linkedNodes returns the non-null nodes of a relationship, nil when none.
func linkedNodes(page *graphNodes[api.LinkedIssue]) []api.LinkedIssue {
	if page == nil {
		return nil
	}
	var out []api.LinkedIssue
	for _, n := range page.Nodes {
		if n != nil {
			out = append(out, *n)
		}
	}
	return out
}

// keepReadableLinks drops every linked issue whose repository the identity
// may not read issues in. A link can name any repository Bxtion's
// token sees, so the viewed repository's grant says nothing about it: each
// other repository is checked with the same authorization as a direct
// `issue view` there. Null nodes are dropped too.
func (s *Service) keepReadableLinks(ctx context.Context, identity credservice.Identity, owner, repo string, out *viewQuery) error {
	viewed := strings.ToLower(owner + "/" + repo)
	readable := map[string]bool{viewed: true}
	var authErr error
	allowed := func(n *api.LinkedIssue) bool {
		if n == nil || authErr != nil {
			return false
		}
		name := strings.ToLower(n.Repository.NameWithOwner)
		if ok, seen := readable[name]; seen {
			return ok
		}
		linkOwner, linkRepo, err := ValidateRepo(n.Repository.NameWithOwner)
		if err != nil {
			readable[name] = false
			return false
		}
		pair := grants.Pair{Permission: githubpolicy.PermIssuesRead,
			Target: grants.Target{Kind: grants.TargetRepo, Owner: linkOwner, Repo: linkRepo}}
		_, err = s.auth.Authorize(credservice.WithoutAutoDecide(ctx), identity, pair)
		var missing *credservice.MissingGrantError
		switch {
		case err == nil:
			readable[name] = true
		case errors.As(err, &missing):
			readable[name] = false
		default:
			authErr = err
		}
		return readable[name]
	}
	if !allowed(out.Parent) {
		out.Parent = nil
	}
	for _, page := range []*graphNodes[api.LinkedIssue]{out.SubIssuePage, out.BlockedByPage, out.BlockingPage} {
		if page != nil {
			page.Nodes = slices.DeleteFunc(page.Nodes, func(n *api.LinkedIssue) bool { return !allowed(n) })
		}
	}
	return authErr
}

func (r *viewReader) completeCollections(out *viewQuery, fields map[string]bool) error {
	var err error
	if fields["assignees"] {
		out.Assignees, err = itemPages(r, out.AssigneePage, assigneeSelection, func(a api.Actor) string {
			if a.ID == nil || a.Login == "" {
				return ""
			}
			return *a.ID
		})
		if err != nil {
			return err
		}
	}
	if fields["labels"] {
		out.Labels, err = itemPages(r, out.LabelPage, labelSelection, func(l api.Label) string {
			if l.Name == "" || l.Color == "" {
				return ""
			}
			return l.ID
		})
		if err != nil {
			return err
		}
	}
	if fields["reviews"] {
		if out.Reviews, err = itemPages(r, out.ReviewPage, reviewSelection, reviewKey); err != nil {
			return err
		}
	}
	if fields["reviewRequests"] {
		requests, err := itemPages(r, out.RequestPage, requestSelection, func(v viewReviewRequest) string { return v.ID })
		if err != nil {
			return err
		}
		out.ReviewRequests = make([]api.ReviewRequest, 0, len(requests))
		for _, req := range requests {
			out.ReviewRequests = append(out.ReviewRequests, req.ReviewRequest)
		}
	}
	if fields["statusCheckRollup"] {
		if out.StatusCheckRollup, err = r.statusChecks(out.Checks, out.HeadRefOID); err != nil {
			return err
		}
	}
	if fields["comments"] {
		var comments []api.ConversationComment
		comments, err = itemPages(r, out.CommentPage, commentSelection, func(c api.ConversationComment) string {
			if c.CreatedAt == "" || c.URL == "" || c.AuthorAssociation == "" {
				return ""
			}
			return c.ID
		})
		if err == nil {
			out.Comments = &comments
		}
	}
	return err
}

func reviewKey(v api.Review) string {
	if v.State == "" || v.AuthorAssociation == "" {
		return ""
	}
	return v.ID
}

func (out *viewQuery) finishItem(number int, pr bool) error {
	if out.Number != number || out.ID == "" || out.Title == "" || out.Body == nil || out.Closed == nil ||
		out.State == "" || out.URL == "" || out.AuthorAssociation == "" || out.CreatedAt == "" || out.UpdatedAt == "" ||
		len(out.Reactions) == 0 || out.CommentPage.Total == nil || *out.CommentPage.Total < 0 {
		return ErrUpstream
	}
	if err := strictjson.Unmarshal(out.Reactions, &out.ReactionGroups); err != nil {
		return ErrUpstream
	}
	for _, reaction := range out.ReactionGroups {
		if reaction.Content == "" || reaction.Users.TotalCount < 0 {
			return ErrUpstream
		}
	}
	out.ItemView.Body, out.ItemView.Closed = *out.Body, *out.Closed
	out.CommentsCount = *out.CommentPage.Total
	if !pr {
		return nil
	}
	if out.Additions == nil || out.Deletions == nil || out.ChangedFiles == nil ||
		*out.Additions < 0 || *out.Deletions < 0 || *out.ChangedFiles < 0 ||
		out.Draft == nil || out.Merged == nil || out.CrossRepository == nil || out.MaintainerCanModify == nil ||
		out.BaseRefName == "" || out.HeadRefName == "" || ValidateSHA(out.BaseRefOID) != nil ||
		ValidateSHA(out.HeadRefOID) != nil || out.Mergeable == "" || out.MergeStateStatus == "" {
		return ErrUpstream
	}
	prView := &out.PRViewResult
	prView.Additions, prView.Deletions, prView.ChangedFiles = *out.Additions, *out.Deletions, *out.ChangedFiles
	prView.IsDraft, prView.Merged = *out.Draft, *out.Merged
	prView.IsCrossRepository, prView.MaintainerCanModify = *out.CrossRepository, *out.MaintainerCanModify
	return nil
}

func (r *viewReader) reviewComments() ([]api.ReviewComment, error) {
	out := []api.ReviewComment{}
	seen := make(map[int64]bool)
	for page := 1; page <= maxCollectionPages; page++ {
		query := url.Values{"per_page": {strconv.Itoa(collectionPageSize)}, "page": {strconv.Itoa(page)}}
		var items []api.ReviewComment
		var more bool
		_, err := r.service.doJSONPage(r.ctx, r.auth, r.tool, r.owner, r.repo, http.MethodGet,
			append(repositoryPath(r.auth.RepoID), "pulls", strconv.Itoa(r.number), "comments"), query, nil, &items, &more)
		if err != nil {
			return nil, err
		}
		if items == nil || len(items) > collectionPageSize || more && len(items) == 0 {
			return nil, ErrUpstream
		}
		fresh := items[:0]
		for _, item := range items {
			if item.ID <= 0 || item.NodeID == "" || item.HTMLURL == "" || item.CreatedAt == "" || item.UpdatedAt == "" {
				return nil, ErrUpstream
			}
			// Offset paging repeats a comment when the list shifts while
			// the pages are read; each comment is listed once.
			if seen[item.ID] {
				continue
			}
			seen[item.ID] = true
			fresh = append(fresh, item)
		}
		if len(fresh) > 0 {
			if err := r.countBytes(fresh); err != nil {
				return nil, err
			}
			r.bytes--
		}
		out = append(out, fresh...)
		if !more {
			return out, nil
		}
	}
	return nil, errResultLimit
}
