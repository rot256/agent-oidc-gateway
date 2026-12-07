package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

const (
	maxCollectionPages = 10
	collectionPageSize = 100
	actorFields        = `__typename login ... on User { id name }`
	itemFields         = `id number title body state closed url authorAssociation createdAt updatedAt closedAt
		author { ` + actorFields + ` } milestone { number title description dueOn }`
	prFields = `additions deletions changedFiles isDraft merged mergedAt mergedBy { ` + actorFields + ` }
		baseRefName baseRefOid headRefName headRefOid headRepository { id name }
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
	Nodes []T  `json:"nodes"`
	Total *int `json:"totalCount"`
	Page  *struct {
		Next   bool    `json:"hasNextPage"`
		Cursor *string `json:"endCursor"`
	} `json:"pageInfo"`
}

type graphRepo[T any] struct {
	DatabaseID json.Number `json:"databaseId"`
	Name       string      `json:"nameWithOwner"`
	Item       *T          `json:"item"`
}

type viewQuery struct {
	api.PRViewResult
	StateReason  *string                                  `json:"stateReason"`
	AssigneePage graphConnection[api.Actor]               `json:"assigneePage"`
	LabelPage    graphConnection[api.Label]               `json:"labelPage"`
	ProjectPage  graphConnection[api.ProjectItem]         `json:"projectPage"`
	CommentPage  graphConnection[api.ConversationComment] `json:"commentPage"`
	ReviewPage   graphConnection[api.Review]              `json:"reviewPage"`
	RequestPage  graphConnection[api.ReviewRequest]       `json:"requestPage"`
}

// Only fixed, provider-owned GraphQL selections reach GitHub. All selectors
// and cursors are data variables, and a partial GraphQL response is an error.
func (s *Service) graphQL(ctx context.Context, auth *credservice.AuthorizationResult, tool, owner, repo, query string, vars map[string]any, out any) error {
	envelope := struct {
		Data   any `json:"data"`
		Errors []struct {
			Type string `json:"type"`
		} `json:"errors"`
	}{Data: out}
	payload := struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}{query, vars}
	_, err := s.doJSON(ctx, auth, tool, owner, repo, http.MethodPost, []string{"graphql"}, nil, payload, &envelope)
	if err != nil {
		return err
	}
	if len(envelope.Errors) > 0 {
		for _, e := range envelope.Errors {
			if e.Type != "NOT_FOUND" {
				return ErrUpstream
			}
		}
		return &APIError{StatusCode: http.StatusNotFound}
	}
	if envelope.Data == nil {
		return ErrUpstream
	}
	return nil
}

const (
	assigneeSelection = `assignees { nodes { id login name } }`
	labelSelection    = `labels { nodes { id name description color } }`
	projectSelection  = `projectItems { nodes { id project { id title }
		status: fieldValueByName(name: "Status") { ... on ProjectV2ItemFieldSingleSelectValue { optionId name } } } }`
	commentSelection = `comments { nodes { ` + commentFields + ` } }`
	reviewSelection  = `reviews { nodes { ` + reviewFields + ` } }`
	requestSelection = `reviewRequests { nodes { requestedReviewer { __typename ... on User { login }
		... on Team { name slug organization { login } } ... on Mannequin { login } ... on Bot { login } ... on EnterpriseTeam { name slug } } } }`
)

// connectionSelection adds our paging bounds to a fixed connection selection.
// alias and cursorVar are also chosen by the gateway, never by the client.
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
	bytes                   int
}

func viewGraph[T any](r *viewReader, fields, cursor string) (*T, error) {
	vars := map[string]any{"owner": r.owner, "repo": r.repo, "number": r.number}
	decl := ""
	if cursor != "" {
		decl = ", $cursor: String!"
		vars["cursor"] = cursor
	}
	query := `query GatewayView($owner:String!, $repo:String!, $number:Int!` + decl + `) {
		repository(owner:$owner,name:$repo) { databaseId: fullDatabaseId nameWithOwner item:` + r.item + `(number:$number) { ` + fields + ` } } }`
	var response struct {
		Repository *graphRepo[T] `json:"repository"`
	}
	if err := r.service.graphQL(r.ctx, r.auth, r.tool, r.owner, r.repo, query, vars, &response); err != nil {
		return nil, err
	}
	if response.Repository == nil || !repoIDEquals(response.Repository.DatabaseID, r.auth.RepoID) ||
		!strings.EqualFold(response.Repository.Name, r.owner+"/"+r.repo) {
		return nil, credservice.ErrRepositoryIdentity
	}
	if response.Repository.Item == nil {
		return nil, &APIError{StatusCode: http.StatusNotFound}
	}
	return response.Repository.Item, nil
}

func (r *viewReader) countBytes(items any) error {
	body, err := json.Marshal(items)
	if err != nil {
		return err
	}
	r.bytes += len(body)
	if r.bytes > api.MaxResultBytes {
		return errResultLimit
	}
	return nil
}

func viewPages[T any](r *viewReader, page graphConnection[T], selection string) ([]T, error) {
	if page.Total == nil || *page.Total < 0 {
		return nil, ErrUpstream
	}
	total := *page.Total
	if total > collectionPageSize*maxCollectionPages {
		return nil, errResultLimit
	}
	out := make([]T, 0, total)
	seenCursors := make(map[string]bool)
	for n := 1; ; n++ {
		if page.Page == nil || page.Total == nil || *page.Total != total || page.Nodes == nil || len(page.Nodes) > collectionPageSize || len(out)+len(page.Nodes) > total {
			return nil, ErrUpstream
		}
		// An empty page contributes no result bytes. For other pages, excluding
		// one array delimiter keeps this a lower bound on the final JSON size.
		if len(page.Nodes) > 0 {
			if err := r.countBytes(page.Nodes); err != nil {
				return nil, err
			}
			r.bytes--
		}
		out = append(out, page.Nodes...)
		if !page.Page.Next {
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
		var result *struct {
			Page graphConnection[T] `json:"page"`
		}
		var err error
		result, err = viewGraph[struct {
			Page graphConnection[T] `json:"page"`
		}](r, connectionSelection("page", selection, "cursor"), cursor)
		if err != nil {
			return nil, err
		}
		page = result.Page
	}
}

// IssueView projects one issue without querying other numbered resources.
func (s *Service) IssueView(ctx context.Context, in IssueViewInput) (*api.IssueViewResult, error) {
	out, err := s.readView(ctx, in.Identity, api.ViewInput{Repo: in.Repo, Number: in.Number, IncludeComments: in.IncludeComments}, false)
	if err != nil {
		return nil, err
	}
	return &api.IssueViewResult{ItemView: out.ItemView, StateReason: out.StateReason}, nil
}

// PRView projects one pull request and its review data.
func (s *Service) PRView(ctx context.Context, in PRViewInput) (*api.PRViewResult, error) {
	out, err := s.readView(ctx, in.Identity, api.ViewInput{Repo: in.Repo, Number: in.Number, IncludeComments: in.IncludeComments}, true)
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
	item, tool, fields := "issue", "issue_view", itemFields+" stateReason"
	if pr {
		item, tool, fields = "pullRequest", "pr_view", itemFields+" "+prFields
		fields += " " + connectionSelection("reviewPage", reviewSelection, "") + " " + connectionSelection("requestPage", requestSelection, "")
	}
	fields += " " + connectionSelection("assigneePage", assigneeSelection, "") + " " + connectionSelection("labelPage", labelSelection, "") + " " + connectionSelection("projectPage", projectSelection, "")
	if in.IncludeComments {
		fields += " " + connectionSelection("commentPage", commentSelection, "")
	} else {
		fields += " commentPage: comments { totalCount }"
	}
	pair := grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepoPR, Owner: owner, Repo: repo, PR: in.Number}}
	auth, err := s.authorizePair(ctx, identity, tool, strings.ToLower(in.Repo), pair)
	if err != nil {
		return nil, err
	}
	r := &viewReader{service: s, ctx: ctx, auth: auth, tool: tool, owner: owner, repo: repo, item: item, number: in.Number}
	out, err := viewGraph[viewQuery](r, fields, "")
	if err != nil {
		return nil, err
	}
	if out.Number != in.Number || out.ID == "" || out.CommentPage.Total == nil || *out.CommentPage.Total < 0 || out.Title == "" || out.State == "" {
		return nil, ErrUpstream
	}
	out.CommentsCount = *out.CommentPage.Total
	if out.Assignees, err = viewPages(r, out.AssigneePage, assigneeSelection); err != nil {
		return nil, err
	}
	if out.Labels, err = viewPages(r, out.LabelPage, labelSelection); err != nil {
		return nil, err
	}
	if out.ProjectItems, err = viewPages(r, out.ProjectPage, projectSelection); err != nil {
		return nil, err
	}
	if pr {
		if out.Reviews, err = viewPages(r, out.ReviewPage, reviewSelection); err != nil {
			return nil, err
		}
		if out.ReviewRequests, err = viewPages(r, out.RequestPage, requestSelection); err != nil {
			return nil, err
		}
	}
	if in.IncludeComments {
		if out.Comments, err = viewPages(r, out.CommentPage, commentSelection); err != nil {
			return nil, err
		}
		if pr {
			if out.ReviewComments, err = r.reviewComments(); err != nil {
				return nil, err
			}
		}
	}
	if isAuthEnded(auth) {
		return nil, credservice.ErrAccessDenied
	}
	return out, nil
}

func (r *viewReader) reviewComments() ([]api.ReviewComment, error) {
	out := []api.ReviewComment{}
	seen := make(map[int64]bool)
	for page := 1; page <= maxCollectionPages; page++ {
		query := url.Values{"per_page": {strconv.Itoa(collectionPageSize)}, "page": {strconv.Itoa(page)}}
		var items []api.ReviewComment
		var more bool
		_, err := r.service.doJSONPage(r.ctx, r.auth, r.tool, r.owner, r.repo, http.MethodGet,
			[]string{"repos", r.owner, r.repo, "pulls", strconv.Itoa(r.number), "comments"}, query, nil, &items, &more)
		if err != nil {
			return nil, err
		}
		if items == nil || len(items) > collectionPageSize || more && len(items) == 0 {
			return nil, ErrUpstream
		}
		for _, item := range items {
			if item.ID <= 0 || seen[item.ID] {
				return nil, ErrUpstream
			}
			seen[item.ID] = true
		}
		if len(items) > 0 {
			if err := r.countBytes(items); err != nil {
				return nil, err
			}
			r.bytes--
		}
		out = append(out, items...)
		if !more {
			return out, nil
		}
	}
	return nil, errResultLimit
}
