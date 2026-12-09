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
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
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
	Nodes []*T `json:"nodes"`
	Total *int `json:"totalCount"`
	Page  *struct {
		Next   *bool   `json:"hasNextPage"`
		Cursor *string `json:"endCursor"`
	} `json:"pageInfo"`
}

type graphRepo[T any] struct {
	DatabaseID json.Number `json:"databaseId"`
	Name       string      `json:"nameWithOwner"`
	Item       *T          `json:"item"`
	Scope      *struct {
		ID          string
		HeadRefName string
		Head        *repoIdentity `json:"scope"`
	} `json:"scope"`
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
	requestSelection = `reviewRequests { nodes { id requestedReviewer { __typename ... on User { login }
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
	itemID, scopeHead       string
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

func viewGraph[T any](r *viewReader, fields, cursor string) (*T, error) {
	vars := map[string]any{"owner": r.owner, "repo": r.repo, "number": r.number}
	decl := ""
	if cursor != "" {
		decl = ", $cursor: String!"
		vars["cursor"] = cursor
	}
	scope := ""
	if r.scopeHead != "" {
		scope = `scope:pullRequest(number:$number) { id headRefName ` + prIdentityFields + ` }`
	}
	query := `query GatewayView($owner:String!, $repo:String!, $number:Int!` + decl + `) {
		repository(owner:$owner,name:$repo) { databaseId: fullDatabaseId nameWithOwner item:` + r.item + `(number:$number) { ` + fields + ` }` + scope + ` } }`
	var response struct {
		Repository *graphRepo[T] `json:"repository"`
	}
	if err := r.graph(query, vars, &response); err != nil {
		if r.scopeHead != "" && isGitHubNotFound(err) {
			return nil, credservice.ErrAccessDenied
		}
		return nil, err
	}
	if response.Repository == nil || !repoIDEquals(response.Repository.DatabaseID, r.auth.RepoID) ||
		!strings.EqualFold(response.Repository.Name, r.owner+"/"+r.repo) {
		return nil, credservice.ErrRepositoryIdentity
	}
	if r.scopeHead != "" {
		scope := response.Repository.Scope
		if scope == nil || scope.ID != r.itemID || scope.HeadRefName != r.scopeHead ||
			!scope.Head.matches(r.auth.RepoID, r.owner+"/"+r.repo) {
			return nil, credservice.ErrAccessDenied
		}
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
		ID         string
		HeadRefOID string
		BaseRefOID string
		Page       graphConnection[T]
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

// IssueView projects one issue without querying other numbered resources.
func (s *Service) IssueView(ctx context.Context, in IssueViewInput) (*api.IssueViewResult, error) {
	out, err := s.readView(ctx, in.Identity, api.ViewInput{Repo: in.Repo, Number: in.Number, IncludeComments: in.IncludeComments}, false)
	if err != nil {
		return nil, err
	}
	return &api.IssueViewResult{ItemView: out.ItemView, StateReason: out.StateReason}, nil
}

// PRView projects one pull request and its review data.
func (s *Service) PRView(ctx context.Context, in IssueViewInput) (*api.PRViewResult, error) {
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
		item, tool, fields = "pullRequest", "pr_view", itemFields+" "+prFields+" "+checkSelection("")
		fields += " " + connectionSelection("reviewPage", reviewSelection, "") + " " + connectionSelection("requestPage", requestSelection, "")
	}
	fields += " " + connectionSelection("assigneePage", assigneeSelection, "") + " " + connectionSelection("labelPage", labelSelection, "") + " " + connectionSelection("projectPage", projectSelection, "")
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
	if err != nil {
		return nil, err
	}
	if err := out.finishItem(in.Number, pr); err != nil {
		return nil, err
	}
	r.itemID = out.ID
	var itemResult any = &out.PRViewResult
	if !pr {
		itemResult = &api.IssueViewResult{ItemView: out.ItemView, StateReason: out.StateReason}
	}
	if err := r.countBytes(itemResult); err != nil {
		return nil, err
	}
	collections := map[string]bool{
		"assignees": true, "labels": true, "projectItems": true, "comments": in.IncludeComments,
		"reviews": pr, "reviewRequests": pr, "statusCheckRollup": pr,
	}
	if err := r.completeCollections(out, collections); err != nil {
		return nil, err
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
	if fields["projectItems"] {
		out.ProjectItems, err = itemPages(r, out.ProjectPage, projectSelection, func(p api.ProjectItem) string {
			if p.Project.ID == "" || p.Project.Title == "" {
				return ""
			}
			return p.ID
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
		out.Comments, err = itemPages(r, out.CommentPage, commentSelection, func(c api.ConversationComment) string {
			if c.CreatedAt == "" || c.URL == "" || c.AuthorAssociation == "" {
				return ""
			}
			return c.ID
		})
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
	if err := json.Unmarshal(out.Reactions, &out.ReactionGroups); err != nil {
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
		for _, item := range items {
			if item.ID <= 0 || item.NodeID == "" || item.HTMLURL == "" || item.CreatedAt == "" || item.UpdatedAt == "" || seen[item.ID] {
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
