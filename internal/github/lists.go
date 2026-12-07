package github

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

type listFilters struct {
	state, head, base, author, assignee, milestone, mention, search string
	labels, fields                                                  []string
	draft                                                           *bool
	limit                                                           int
}

func (s *Service) PRList(ctx context.Context, identity credservice.Identity, in api.PRListInput) (*api.PRListResult, error) {
	f := listFilters{state: in.State, head: in.Head, base: in.Base, author: in.Author, assignee: in.Assignee,
		labels: in.Labels, draft: in.Draft, search: in.Search, limit: in.Limit, fields: in.Fields}
	rows, err := s.readList(ctx, identity, in.Repo, f, true)
	if err != nil {
		return nil, err
	}
	out := &api.PRListResult{PullRequests: make([]api.PRListItem, 0, len(rows))}
	for _, row := range rows {
		out.PullRequests = append(out.PullRequests, api.PRListItem{PRViewResult: row.PRViewResult,
			Files: row.files, Commits: row.commits, LatestReviews: row.latestReviews})
	}
	return out, nil
}

func (s *Service) IssueList(ctx context.Context, identity credservice.Identity, in api.IssueListInput) (*api.IssueListResult, error) {
	f := listFilters{state: in.State, author: in.Author, assignee: in.Assignee, labels: in.Labels,
		milestone: in.Milestone, mention: in.Mention, search: in.Search, limit: in.Limit, fields: in.Fields}
	rows, err := s.readList(ctx, identity, in.Repo, f, false)
	if err != nil {
		return nil, err
	}
	out := &api.IssueListResult{Issues: make([]api.IssueViewResult, 0, len(rows))}
	for _, row := range rows {
		out.Issues = append(out.Issues, api.IssueViewResult{ItemView: row.ItemView, StateReason: row.StateReason})
	}
	return out, nil
}

const (
	prIdentityFields = `scope:headRepository { databaseId:fullDatabaseId nameWithOwner }`
	listRepoFields   = `databaseId:fullDatabaseId nameWithOwner`
	fileSelection    = `files { nodes { path additions deletions } }`
	latestSelection  = `latestReviews { nodes { ` + reviewFields + ` } }`
	commitSelection  = `commits { nodes { commit { oid messageHeadline messageBody committedDate authoredDate
		authors(first:100) { nodes { name email user { id login } } totalCount pageInfo { hasNextPage } } } } }`
)

type repoIdentity struct {
	ID   json.Number `json:"databaseId"`
	Name string      `json:"nameWithOwner"`
}

func (r *repoIdentity) matches(id int64, slug string) bool {
	return r != nil && repoIDEquals(r.ID, id) && strings.EqualFold(r.Name, slug)
}

type listItem struct {
	viewQuery
	Repository *repoIdentity
	Scope      *repoIdentity

	FilePage   graphConnection[api.PRFile]
	CommitPage graphConnection[listCommit]
	LatestPage graphConnection[api.Review]

	files         []api.PRFile
	commits       []api.PRCommit
	latestReviews []api.Review
}

type listCommit struct {
	Commit struct {
		api.PRCommit
		Authors graphConnection[api.CommitAuthor] `json:"authors"`
	}
}

// A repository grant can list fork PRs. If authorization falls back to a
// branch grant, only same-repository heads on that exact branch are visible.
func (s *Service) readList(ctx context.Context, identity credservice.Identity, slug string, f listFilters, pr bool) ([]*listItem, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	owner, repo, err := ValidateRepo(slug)
	if err != nil {
		return nil, err
	}
	if f.limit == 0 {
		f.limit = 30
	}
	if f.state == "" {
		f.state = "open"
	}
	states := listStates(f.state, pr)
	fields, err := listSelection(f.fields, pr)
	if err != nil || len(states) == 0 || f.limit < 1 || f.limit > collectionPageSize ||
		f.head != "" && ValidateBranch(owner, repo, f.head) != nil ||
		f.base != "" && ValidateBranch(owner, repo, f.base) != nil {
		return nil, ErrInvalidInput
	}

	tool, item := "issue_list", "issue"
	if pr {
		tool, item = "pr_list", "pullRequest"
	}
	search, err := scopedListSearch(slug, f, pr)
	if err != nil {
		return nil, err
	}
	target := grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo}
	auth, err := s.authorizeForTool(ctx, identity, grants.Pair{Permission: "github:read", Target: target})
	scopeHead := ""
	if errors.Is(err, credservice.ErrAccessDenied) && f.head != "" {
		target.Kind, target.Branch = grants.TargetRepoBranch, f.head
		auth, err = s.authorizePair(ctx, identity, tool, grants.Pair{Permission: "github:read", Target: target})
		scopeHead = f.head
	}
	if err != nil {
		return nil, err
	}
	r := &viewReader{service: s, ctx: ctx, auth: auth, tool: tool, owner: owner, repo: repo, item: item, scopeHead: scopeHead}
	if n, err := strconv.Atoi(f.milestone); err == nil {
		if !validNumber(n) {
			return nil, ErrInvalidInput
		}
		f.milestone, err = r.milestoneTitle(n)
		if err != nil {
			return nil, err
		}
		search, err = scopedListSearch(slug, f, pr)
		if err != nil {
			return nil, ErrUpstream
		}
	}
	return r.listPages(f, states, fields, search, pr)
}

func (r *viewReader) milestoneTitle(number int) (string, error) {
	const query = `query GatewayMilestone($owner:String!, $repo:String!, $number:Int!) {
		repository(owner:$owner,name:$repo) { ` + listRepoFields + ` milestone(number:$number) { number title } } }`
	var out struct {
		Repository *struct {
			repoIdentity
			Milestone *api.Milestone
		}
	}
	vars := map[string]any{"owner": r.owner, "repo": r.repo, "number": number}
	if err := r.service.graphQL(r.ctx, r.auth, r.tool, r.owner, r.repo, query, vars, &out); err != nil {
		return "", err
	}
	if out.Repository == nil || !out.Repository.repoIdentity.matches(r.auth.RepoID, r.owner+"/"+r.repo) {
		return "", credservice.ErrRepositoryIdentity
	}
	milestone := out.Repository.Milestone
	if milestone == nil {
		return "", &APIError{StatusCode: http.StatusNotFound}
	}
	if milestone.Number != number || milestone.Title == "" {
		return "", ErrUpstream
	}
	return milestone.Title, nil
}

func listStates(state string, pr bool) []string {
	switch state {
	case "open":
		return []string{"OPEN"}
	case "closed":
		if pr {
			return []string{"CLOSED", "MERGED"}
		}
		return []string{"CLOSED"}
	case "merged":
		if pr {
			return []string{"MERGED"}
		}
	case "all":
		if pr {
			return []string{"OPEN", "CLOSED", "MERGED"}
		}
		return []string{"OPEN", "CLOSED"}
	}
	return nil
}

type listFields struct {
	selection string
	fields    map[string]bool
}

func listSelection(requested []string, pr bool) (listFields, error) {
	out := listFields{fields: make(map[string]bool)}
	if len(requested) == 0 && !pr {
		requested = []string{"labels"}
	}
	collections := map[string]string{
		"assignees":    connectionSelection("assigneePage", assigneeSelection, ""),
		"labels":       connectionSelection("labelPage", labelSelection, ""),
		"projectItems": connectionSelection("projectPage", projectSelection, ""),
		"comments":     connectionSelection("commentPage", commentSelection, ""),
	}
	common := strings.Fields("author body closed closedAt createdAt id milestone number reactionGroups state title updatedAt url stateReason commentsCount")
	if pr {
		common = append(common, strings.Fields(`additions autoMergeRequest baseRefName baseRefOid changedFiles deletions headRefName
			headRefOid headRepository headRepositoryOwner isCrossRepository isDraft maintainerCanModify mergeable mergeCommit merged
			mergedAt mergedBy mergeStateStatus potentialMergeCommit reviewDecision`)...)
		collections["reviews"] = connectionSelection("reviewPage", reviewSelection, "")
		collections["reviewRequests"] = connectionSelection("requestPage", requestSelection, "")
		collections["latestReviews"] = connectionSelection("latestPage", latestSelection, "")
		collections["statusCheckRollup"] = checkSelection("")
		collections["files"] = connectionSelection("filePage", fileSelection, "")
		collections["commits"] = connectionSelection("commitPage", commitSelection, "")
	}
	if len(requested) > len(common)+len(collections) {
		return out, ErrInvalidInput
	}
	var selected strings.Builder
	selected.WriteString(itemBaseFields)
	if pr {
		selected.WriteString(" " + prFields + " " + prIdentityFields)
	} else {
		selected.WriteString(" stateReason")
	}
	for _, field := range requested {
		if out.fields[field] {
			continue
		}
		out.fields[field] = true
		if selection, ok := collections[field]; ok {
			selected.WriteString(" " + selection)
		} else if !slices.Contains(common, field) || pr && field == "stateReason" {
			return out, ErrInvalidInput
		}
	}
	if out.fields["body"] {
		selected.WriteString(" body")
	}
	if !out.fields["comments"] {
		selected.WriteString(" commentPage:comments { totalCount }")
	}
	selected.WriteString(" repository { " + listRepoFields + " }")
	out.selection = selected.String()
	return out, nil
}

func (r *viewReader) listPages(f listFilters, states []string, fields listFields, search string, pr bool) ([]*listItem, error) {
	vars := map[string]any{"owner": r.owner, "repo": r.repo}
	query := listQuery(vars, f, states, fields.selection, search, pr)
	out := make([]*listItem, 0, f.limit)
	seen := make(map[int]bool)
	cursors := make(map[string]bool)
	total := -1
	for page := 1; page <= maxCollectionPages; page++ {
		size := f.limit - len(out)
		if fields.fields["commits"] {
			size = min(size, 10)
		}
		vars["limit"] = size
		var response struct {
			Repository *struct {
				repoIdentity
				List graphConnection[listItem]
			}
			Search graphConnection[listItem]
		}
		if err := r.service.graphQL(r.ctx, r.auth, r.tool, r.owner, r.repo, query, vars, &response); err != nil {
			return nil, err
		}
		slug := r.owner + "/" + r.repo
		if response.Repository == nil || !response.Repository.repoIdentity.matches(r.auth.RepoID, slug) {
			return nil, credservice.ErrRepositoryIdentity
		}
		list := response.Repository.List
		if search != "" {
			list = response.Search
		}
		if page == 1 && list.Total != nil {
			total = *list.Total
		}
		if total < 0 || list.Total == nil || *list.Total != total || list.Nodes == nil ||
			list.Page == nil || list.Page.Next == nil || len(list.Nodes) > size ||
			len(seen)+len(list.Nodes) > total || *list.Page.Next && len(list.Nodes) == 0 {
			return nil, ErrUpstream
		}
		for _, row := range list.Nodes {
			if row == nil || !row.Repository.matches(r.auth.RepoID, slug) {
				return nil, credservice.ErrRepositoryIdentity
			}
			if !validNumber(row.Number) || seen[row.Number] {
				return nil, ErrUpstream
			}
			seen[row.Number] = true
			if f.head != "" && row.HeadRefName != f.head || r.scopeHead != "" && !row.Scope.matches(r.auth.RepoID, slug) {
				continue
			}
			if !slices.Contains(states, row.State) || f.base != "" && row.BaseRefName != f.base ||
				f.draft != nil && (row.Draft == nil || *row.Draft != *f.draft) {
				return nil, ErrUpstream
			}
			if err := r.completeListItem(row, fields.fields, pr); err != nil {
				return nil, err
			}
			out = append(out, row)
		}
		if len(out) == f.limit || !*list.Page.Next {
			if !*list.Page.Next && len(seen) != total {
				return nil, ErrUpstream
			}
			return out, nil
		}
		cursor := list.Page.Cursor
		if cursor == nil || *cursor == "" || len(*cursor) > 1024 || cursors[*cursor] {
			return nil, ErrUpstream
		}
		cursors[*cursor] = true
		vars["cursor"] = *cursor
	}
	return nil, errResultLimit
}

func listQuery(vars map[string]any, f listFilters, states []string, fields, search string, pr bool) string {
	const header = `query GatewayList($owner:String!, $repo:String!, $limit:Int!, $cursor:String`
	const page = `pageInfo { hasNextPage endCursor }`
	const repository = `repository(owner:$owner,name:$repo) { ` + listRepoFields
	if search != "" {
		vars["search"] = search
		kind := "Issue"
		if pr {
			kind = "PullRequest"
		}
		return header + `, $search:String!) { ` + repository + ` }
			search(query:$search,type:ISSUE,first:$limit,after:$cursor) { totalCount:issueCount ` + page + `
			nodes { ... on ` + kind + ` { ` + fields + ` } } } }`
	}
	vars["states"] = states
	stateType, connection := "IssueState", "issues"
	decl, filters := "", ""
	if pr {
		stateType, connection = "PullRequestState", "pullRequests"
		decl, filters = ", $head:String, $base:String", ", headRefName:$head, baseRefName:$base"
		if f.head != "" {
			vars["head"] = f.head
		}
		if f.base != "" {
			vars["base"] = f.base
		}
	}
	return header + `, $states:[` + stateType + `!]` + decl + `) { ` + repository + `
		list:` + connection + `(first:$limit,after:$cursor,states:$states,orderBy:{field:CREATED_AT,direction:DESC}` + filters + `) {
			totalCount ` + page + ` nodes { ` + fields + ` } } } }`
}

func (r *viewReader) completeListItem(row *listItem, fields map[string]bool, pr bool) error {
	if !fields["body"] {
		row.Body = new(string)
	}
	if err := row.finishItem(row.Number, pr); err != nil {
		return err
	}
	r.number, r.itemID = row.Number, row.ID
	var result any = &row.PRViewResult
	if !pr {
		result = &row.ItemView
	}
	if err := r.countBytes(result); err != nil {
		return err
	}
	if err := r.completeCollections(&row.viewQuery, fields); err != nil {
		return err
	}
	if fields["files"] {
		if row.FilePage.Total == nil || *row.FilePage.Total != row.PRViewResult.ChangedFiles {
			return ErrUpstream
		}
		files, err := itemPages(r, row.FilePage, fileSelection, fileKey)
		if err != nil {
			return err
		}
		row.files = files
	}
	if fields["latestReviews"] {
		reviews, err := itemPages(r, row.LatestPage, latestSelection, reviewKey)
		if err != nil {
			return err
		}
		row.latestReviews = reviews
	}
	if fields["commits"] {
		commits, err := itemPages(r, row.CommitPage, commitSelection, func(c listCommit) string {
			if ValidateSHA(c.Commit.OID) != nil || c.Commit.CommittedDate == "" || c.Commit.AuthoredDate == "" {
				return ""
			}
			return c.Commit.OID
		})
		if err != nil {
			return err
		}
		row.commits = make([]api.PRCommit, 0, len(commits))
		for _, c := range commits {
			authors := c.Commit.Authors
			if authors.Page != nil && authors.Page.Next != nil && *authors.Page.Next {
				return errResultLimit
			}
			if authors.Total == nil || authors.Nodes == nil || authors.Page == nil || authors.Page.Next == nil ||
				*authors.Total != len(authors.Nodes) || len(authors.Nodes) > collectionPageSize {
				return ErrUpstream
			}
			c.Commit.PRCommit.Authors = make([]api.CommitAuthor, 0, len(authors.Nodes))
			for _, author := range authors.Nodes {
				if author == nil {
					return ErrUpstream
				}
				c.Commit.PRCommit.Authors = append(c.Commit.PRCommit.Authors, *author)
			}
			row.commits = append(row.commits, c.Commit.PRCommit)
		}
	}
	return nil
}

func fileKey(f api.PRFile) string {
	if f.Additions < 0 || f.Deletions < 0 {
		return ""
	}
	return f.Path
}
