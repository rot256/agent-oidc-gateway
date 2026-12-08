package github

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

var (
	errIssuesDisabled  = errors.New("issues disabled")
	defaultPRFields    = strings.Fields("number title state url headRefName headRepositoryOwner isCrossRepository isDraft createdAt")
	defaultIssueFields = strings.Fields("number title url state updatedAt labels")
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
	if len(f.fields) == 0 {
		f.fields = defaultPRFields
	}
	rows, totalCount, err := s.readList(ctx, identity, in.Repo, f, true)
	if err != nil {
		return nil, err
	}
	out := &api.PRListResult{PullRequests: make([]api.PRListItem, 0, len(rows)), TotalCount: totalCount, Fields: f.fields}
	for _, row := range rows {
		out.PullRequests = append(out.PullRequests, api.PRListItem{PRViewResult: row.PRViewResult,
			Files: row.files, Commits: row.commits, LatestReviews: row.latestReviews})
	}
	return out, nil
}

func (s *Service) IssueList(ctx context.Context, identity credservice.Identity, in api.IssueListInput) (*api.IssueListResult, error) {
	f := listFilters{state: in.State, author: in.Author, assignee: in.Assignee, labels: in.Labels,
		milestone: in.Milestone, mention: in.Mention, search: in.Search, limit: in.Limit, fields: in.Fields}
	if len(f.fields) == 0 {
		f.fields = defaultIssueFields
	}
	rows, totalCount, err := s.readList(ctx, identity, in.Repo, f, false)
	if err != nil {
		return nil, err
	}
	out := &api.IssueListResult{Issues: make([]api.IssueViewResult, 0, len(rows)), TotalCount: totalCount, Fields: f.fields}
	for _, row := range rows {
		out.Issues = append(out.Issues, api.IssueViewResult{ItemView: row.ItemView, StateReason: row.StateReason})
	}
	return out, nil
}

const (
	prIdentityFields   = `scope:headRepository { databaseId:fullDatabaseId nameWithOwner }`
	listRepoFields     = `databaseId:fullDatabaseId nameWithOwner`
	listIdentityFields = "id number state repository { " + listRepoFields + " }"
	prListIdentity     = listIdentityFields + " headRefName baseRefName isDraft " + prIdentityFields
	fileSelection      = `files { nodes { path additions deletions } }`
	latestSelection    = `latestReviews { nodes { ` + reviewFields + ` } }`
	commitSelection    = `commits { nodes { commit { oid messageHeadline messageBody committedDate authoredDate
		authors(first:100) { nodes { name email user { id login } } totalCount pageInfo { hasNextPage } } } } }`
)

type repoIdentity struct {
	ID   json.Number `json:"databaseId"`
	Name string      `json:"nameWithOwner"`
}

func (r *repoIdentity) matches(id int64, slug string) bool {
	return r != nil && repoIDEquals(r.ID, id) && strings.EqualFold(r.Name, slug)
}

func (r *repoIdentity) isOtherRepository(id int64, slug string) bool {
	if r == nil || strings.TrimSpace(r.Name) == "" || strings.EqualFold(r.Name, slug) {
		return false
	}
	otherID, err := r.ID.Int64()
	return err == nil && otherID > 0 && otherID != id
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

func (f listFilters) policyFilters() githubpolicy.ListFilters {
	return githubpolicy.ListFilters{
		State:     f.state,
		Head:      f.head,
		Base:      f.base,
		Author:    f.author,
		Assignee:  f.assignee,
		Milestone: f.milestone,
		Mention:   f.mention,
		Search:    f.search,
		Labels:    f.labels,
		Draft:     f.draft,
		Limit:     f.limit,
	}
}

// A repository grant can list fork PRs. If authorization falls back to a
// branch grant, only same-repository heads on that exact branch are visible.
func (s *Service) readList(ctx context.Context, identity credservice.Identity, slug string, f listFilters, pr bool) ([]*listItem, int, error) {
	if err := s.checkReady(); err != nil {
		return nil, 0, err
	}
	owner, repo, err := ValidateRepo(slug)
	if err != nil {
		return nil, 0, err
	}
	if f.limit == 0 {
		f.limit = 30
	}
	if f.state == "" {
		f.state = "open"
	}
	fields, err := listSelection(f.fields, pr)
	if err != nil {
		return nil, 0, ErrInvalidInput
	}
	states, search, milestoneNumber, hasMilestoneNum, err := githubpolicy.ValidateListFilters(owner, repo, slug, f.policyFilters(), pr)
	if err != nil {
		return nil, 0, ErrInvalidInput
	}

	tool, item := "issue_list", "issue"
	if pr {
		tool, item = "pr_list", "pullRequest"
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
		if scopeHead == "" {
			s.logWarn(identity.Client(), "github_tool_denied", "tool", tool, "reason", "access_denied")
		}
		return nil, 0, err
	}

	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, 0, err
	}
	// Bound list pages, per-PR hydration and collection continuations together.
	requests := 2*collectionPageSize + maxCollectionPages
	r := &viewReader{service: s, ctx: ctx, auth: auth, tool: tool, owner: owner, repo: repo, item: item,
		scopeHead: scopeHead, listRequests: &requests}
	if hasMilestoneNum {
		f.milestone, err = r.milestoneTitle(milestoneNumber)
		if err != nil {
			return nil, 0, err
		}
		search, err = scopedListSearch(slug, f, pr)
		if err != nil {
			return nil, 0, ErrUpstream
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
	if err := r.graph(query, vars, &out); err != nil {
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

type listFields struct {
	selection string
	fields    map[string]bool
}

func listSelection(requested []string, pr bool) (listFields, error) {
	out := listFields{fields: make(map[string]bool)}
	selections := map[string]string{
		"author": "author { " + actorFields + " }", "body": "body", "closed": "closed", "closedAt": "closedAt",
		"commentsCount": "", "createdAt": "createdAt", "id": "", "number": "", "state": "",
		"milestone": "milestone { number title description dueOn }", "reactionGroups": reactionFields,
		"title": "title", "updatedAt": "updatedAt", "url": "url",
		"assignees":    connectionSelection("assigneePage", assigneeSelection, ""),
		"labels":       connectionSelection("labelPage", labelSelection, ""),
		"projectItems": connectionSelection("projectPage", projectSelection, ""),
		"comments":     connectionSelection("commentPage", commentSelection, ""),
	}
	identity := listIdentityFields
	if pr {
		identity = prListIdentity
		for _, field := range strings.Fields(`additions baseRefOid changedFiles deletions headRefOid isCrossRepository
			maintainerCanModify mergeable merged mergedAt mergeStateStatus reviewDecision`) {
			selections[field] = field
		}
		for _, field := range []string{"headRefName", "baseRefName", "isDraft"} {
			selections[field] = ""
		}
		selections["headRepository"] = "headRepository { id name }"
		selections["headRepositoryOwner"] = "headRepositoryOwner { __typename id login ... on User { name } }"
		selections["mergeCommit"] = "mergeCommit { oid }"
		selections["potentialMergeCommit"] = "potentialMergeCommit { oid }"
		selections["mergedBy"] = "mergedBy { " + actorFields + " }"
		selections["autoMergeRequest"] = "autoMergeRequest { authorEmail commitBody commitHeadline mergeMethod enabledAt enabledBy { " + actorFields + " } }"
		selections["reviews"] = connectionSelection("reviewPage", reviewSelection, "")
		selections["reviewRequests"] = connectionSelection("requestPage", requestSelection, "")
		selections["latestReviews"] = connectionSelection("latestPage", latestSelection, "")
		selections["statusCheckRollup"] = checkSelection("")
		selections["files"] = connectionSelection("filePage", fileSelection, "")
		selections["commits"] = connectionSelection("commitPage", commitSelection, "")
	} else {
		selections["stateReason"] = "stateReason"
	}
	if len(requested) > len(selections) {
		return out, ErrInvalidInput
	}
	var selected strings.Builder
	selected.WriteString(identity)
	for _, field := range requested {
		selection, ok := selections[field]
		if !ok {
			return out, ErrInvalidInput
		}
		if !out.fields[field] && selection != "" {
			selected.WriteString(" " + selection)
		}
		out.fields[field] = true
	}
	if out.fields["commentsCount"] && !out.fields["comments"] {
		selected.WriteString(" commentPage:comments { totalCount }")
	}
	if (out.fields["files"] || out.fields["commits"] || out.fields["statusCheckRollup"]) && !out.fields["headRefOid"] {
		selected.WriteString(" headRefOid")
	}
	if (out.fields["files"] || out.fields["commits"]) && !out.fields["baseRefOid"] {
		selected.WriteString(" baseRefOid")
	}
	if out.fields["files"] && !out.fields["changedFiles"] {
		selected.WriteString(" changedFiles")
	}
	out.selection = selected.String()
	return out, nil
}

func (r *viewReader) listPages(f listFilters, states []string, fields listFields, search string, pr bool) ([]*listItem, int, error) {
	vars := map[string]any{"owner": r.owner, "repo": r.repo}
	selection := fields.selection
	if r.scopeHead != "" {
		selection = prListIdentity
	}
	byRef := r.scopeHead != "" && search == ""
	query := listQuery(vars, f, states, selection, search, pr, byRef)
	out := make([]*listItem, 0, f.limit)
	totalCount := 0
	seen := make(map[int]bool)
	cursors := make(map[string]bool)
	for page := 1; page <= maxCollectionPages; page++ {
		size := f.limit - len(out)
		switch {
		case r.scopeHead != "":
			size = collectionPageSize
		case fields.fields["commits"]:
			size = min(size, 10)
		}
		vars["limit"] = size
		var response struct {
			Repository *struct {
				repoIdentity
				HasIssuesEnabled *bool
				List             graphConnection[listItem]
				Ref              *struct{ List graphConnection[listItem] }
			}
			Search graphConnection[listItem]
		}
		if err := r.graph(query, vars, &response); err != nil {
			return nil, 0, err
		}
		slug := r.owner + "/" + r.repo
		if response.Repository == nil || !response.Repository.repoIdentity.matches(r.auth.RepoID, slug) {
			return nil, 0, credservice.ErrRepositoryIdentity
		}
		if !pr {
			if response.Repository.HasIssuesEnabled == nil {
				return nil, 0, ErrUpstream
			}
			if !*response.Repository.HasIssuesEnabled {
				return nil, 0, errIssuesDisabled
			}
		}

		list := response.Repository.List
		switch {
		case search != "":
			list = response.Search
		case byRef && response.Repository.Ref != nil:
			list = response.Repository.Ref.List
		case byRef:
			// A deleted ref can still have closed pull requests.
			byRef = false
			delete(vars, "ref")
			query = listQuery(vars, f, states, selection, "", pr, false)
			continue
		}
		if list.Total == nil || *list.Total < 0 || list.Nodes == nil ||
			list.Page == nil || list.Page.Next == nil || len(list.Nodes) > size {
			return nil, 0, ErrUpstream
		}
		// Only expose upstream totalCount under a full repository grant; a
		// branch-scoped grant filters out non-matching PRs and must not leak
		// ungranted PR counts.
		if r.scopeHead == "" {
			totalCount = *list.Total
		}
		for _, row := range list.Nodes {
			if row == nil {
				return nil, 0, credservice.ErrRepositoryIdentity
			}
			validItem := validNumber(row.Number) && row.ID != ""
			if !row.Repository.matches(r.auth.RepoID, slug) {
				// The ref connection also includes PRs targeting a different
				// base repository. Their numbers are local to that repository.
				if byRef && validItem && row.Repository.isOtherRepository(r.auth.RepoID, slug) {
					continue
				}
				return nil, 0, credservice.ErrRepositoryIdentity
			}
			if !validItem {
				return nil, 0, ErrUpstream
			}
			if seen[row.Number] {
				continue
			}
			if !row.matchesFilters(f, states) || r.scopeHead != "" && !row.Scope.matches(r.auth.RepoID, slug) {
				continue
			}
			if r.scopeHead != "" {
				r.number, r.itemID = row.Number, row.ID
				loaded, err := viewGraph[listItem](r, fields.selection, "")
				if err != nil {
					return nil, 0, err
				}
				if loaded.ID != row.ID || loaded.Number != row.Number || !loaded.Repository.matches(r.auth.RepoID, slug) {
					return nil, 0, credservice.ErrAccessDenied
				}
				if !loaded.matchesFilters(f, states) {
					continue
				}
				row = loaded
			}
			if err := r.completeListItem(row, fields.fields); err != nil {
				return nil, 0, err
			}
			seen[row.Number] = true
			out = append(out, row)
			if len(out) == f.limit {
				if r.scopeHead == "" && totalCount < len(out) {
					totalCount = len(out)
				}
				return out, totalCount, nil
			}
		}
		if !*list.Page.Next {
			if r.scopeHead == "" && totalCount < len(out) {
				totalCount = len(out)
			}
			return out, totalCount, nil
		}
		cursor := list.Page.Cursor
		if cursor == nil || *cursor == "" || len(*cursor) > 1024 || cursors[*cursor] {
			return nil, 0, ErrUpstream
		}
		cursors[*cursor] = true
		vars["cursor"] = *cursor
	}
	return nil, 0, errResultLimit
}

func (row *listItem) matchesFilters(f listFilters, states []string) bool {
	return slices.Contains(states, row.State) && (f.head == "" || row.HeadRefName == f.head) &&
		(f.base == "" || row.BaseRefName == f.base) && (f.draft == nil || row.Draft != nil && *row.Draft == *f.draft)
}

func listQuery(vars map[string]any, f listFilters, states []string, fields, search string, pr, byRef bool) string {
	const header = `query GatewayList($owner:String!, $repo:String!, $limit:Int!, $cursor:String`
	const page = `pageInfo { hasNextPage endCursor }`
	repository := `repository(owner:$owner,name:$repo) { ` + listRepoFields
	if !pr {
		repository += " hasIssuesEnabled"
	}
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
	closing := ""
	if byRef {
		// Looking up the ref in this repository excludes identically named
		// fork refs at the provider, before spending any result budget.
		vars["ref"] = "refs/heads/" + f.head
		decl += ", $ref:String!"
		repository += " ref(qualifiedName:$ref) {"
		connection = "associatedPullRequests"
		closing = " }"
	}
	return header + `, $states:[` + stateType + `!]` + decl + `) { ` + repository + `
		list:` + connection + `(first:$limit,after:$cursor,states:$states,orderBy:{field:CREATED_AT,direction:DESC}` + filters + `) {
			totalCount ` + page + ` nodes { ` + fields + ` } }` + closing + ` } }`
}

func (r *viewReader) completeListItem(row *listItem, fields map[string]bool) error {
	if err := row.finishProjection(fields); err != nil {
		return err
	}
	r.number, r.itemID = row.Number, row.ID
	if err := r.countBytes(&row.PRViewResult); err != nil {
		return err
	}
	if err := r.completeCollections(&row.viewQuery, fields); err != nil {
		return err
	}
	if fields["files"] {
		if err := validateFileCount(row.ChangedFiles, row.FilePage.Total); err != nil {
			return err
		}
		files, err := itemRevisionPages(r, row.FilePage, fileSelection, fileKey, row.HeadRefOID, row.BaseRefOID)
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
		commits, err := itemRevisionPages(r, row.CommitPage, commitSelection, func(c listCommit) string {
			if ValidateSHA(c.Commit.OID) != nil || c.Commit.CommittedDate == "" || c.Commit.AuthoredDate == "" {
				return ""
			}
			return c.Commit.OID
		}, row.HeadRefOID, row.BaseRefOID)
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

func (row *listItem) finishProjection(fields map[string]bool) error {
	out := &row.PRViewResult
	for _, text := range []struct{ field, value string }{
		{"title", out.Title}, {"url", out.URL}, {"createdAt", out.CreatedAt}, {"updatedAt", out.UpdatedAt},
		{"mergeable", out.Mergeable}, {"mergeStateStatus", out.MergeStateStatus},
		{"headRefName", out.HeadRefName}, {"baseRefName", out.BaseRefName},
	} {
		if fields[text.field] && text.value == "" {
			return ErrUpstream
		}
	}
	if (fields["headRefOid"] || fields["files"] || fields["commits"] || fields["statusCheckRollup"]) && ValidateSHA(out.HeadRefOID) != nil ||
		(fields["baseRefOid"] || fields["files"] || fields["commits"]) && ValidateSHA(out.BaseRefOID) != nil {
		return ErrUpstream
	}
	for _, scalar := range []struct {
		field string
		src   *bool
		dst   *bool
	}{
		{"closed", row.Closed, &out.Closed}, {"isDraft", row.Draft, &out.IsDraft},
		{"isCrossRepository", row.CrossRepository, &out.IsCrossRepository},
		{"maintainerCanModify", row.MaintainerCanModify, &out.MaintainerCanModify}, {"merged", row.Merged, &out.Merged},
	} {
		if fields[scalar.field] {
			if scalar.src == nil {
				return ErrUpstream
			}
			*scalar.dst = *scalar.src
		}
	}
	for _, scalar := range []struct {
		field string
		src   *int
		dst   *int
	}{
		{"additions", row.Additions, &out.Additions}, {"deletions", row.Deletions, &out.Deletions},
		{"changedFiles", row.ChangedFiles, &out.ChangedFiles}, {"commentsCount", row.CommentPage.Total, &out.CommentsCount},
	} {
		if fields[scalar.field] {
			if scalar.src == nil || *scalar.src < 0 {
				return ErrUpstream
			}
			*scalar.dst = *scalar.src
		}
	}
	if fields["body"] {
		if row.Body == nil {
			return ErrUpstream
		}
		out.Body = *row.Body
	}
	if fields["reactionGroups"] {
		if err := json.Unmarshal(row.Reactions, &out.ReactionGroups); err != nil {
			return ErrUpstream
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
