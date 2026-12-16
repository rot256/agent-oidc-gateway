package github

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// --project on issue and pull request writes. gh 2.107.0 names projects by
// title and looks the titles up (case-insensitively) among the open
// projects linked to the repository, owned by its organization and owned
// by the viewer (api.RepoMetadata). Baxter looks among the first two:
// the viewer is Baxter's own account, which grants do not name. Each
// project an issue or pull request is added to or removed from needs
// github:projects:write, on top of the issue or pull request write.

// maxItemProjectTitles bounds the project titles of one request.
const maxItemProjectTitles = 100

// projectTitleNotFoundError: no open project linked to the repository or
// owned by its organization has the title.
type projectTitleNotFoundError struct {
	Title string
	// ItemURL is the issue or pull request being edited, if any.
	ItemURL string
}

func (e *projectTitleNotFoundError) Error() string { return "github: project title not found" }

func validProjectTitles(titles []string) bool {
	if len(titles) > maxItemProjectTitles {
		return false
	}
	for _, t := range titles {
		if !utf8.ValidString(t) || len(t) > 1024 {
			return false
		}
	}
	return true
}

// itemProject is a project an item is added to or removed from, with the
// github:projects:write authorization the change is dispatched under.
type itemProject struct {
	id   string
	auth *credservice.AuthorizationResult
}

type gqlTitledProject struct {
	ID     string          `json:"id"`
	Title  string          `json:"title"`
	Number int             `json:"number"`
	Closed bool            `json:"closed"`
	Owner  gqlProjectOwner `json:"owner"`
}

const titledProjectSelection = `projectsV2(first: 100, after: $after, query: "is:open") { pageInfo { hasNextPage endCursor }
	nodes { id title number closed owner { __typename ... on User { login } ... on Organization { login } } } }`

// maxTitledProjectPages bounds the pages of open projects read for one
// connection (100 each).
const maxTitledProjectPages = 50

// titledProjects reads every open project linked to owner/repo (linked) or
// owned by its organization (none for a user-owned repository).
func (s *Service) titledProjects(ctx context.Context, repoAuth *credservice.AuthorizationResult, tool, owner, repo string, linked bool) ([]*gqlTitledProject, error) {
	name, selection := "GatewayItemProjectsLinked", "list: "+titledProjectSelection
	if !linked {
		name, selection = "GatewayItemProjectsOwned", "owner { __typename ... on Organization { list: "+titledProjectSelection+" } }"
	}
	var out []*gqlTitledProject
	var cursor any
	for page := 0; page < maxTitledProjectPages; page++ {
		query := `query ` + name + `($owner: String!, $repo: String!, $after: String) { repository(owner: $owner, name: $repo) {
			databaseId: fullDatabaseId ` + selection + ` } }`
		var resp struct {
			Repository *struct {
				DatabaseID json.Number `json:"databaseId"`
				List       *struct {
					Page *struct {
						Next   *bool   `json:"hasNextPage"`
						Cursor *string `json:"endCursor"`
					} `json:"pageInfo"`
					Nodes []*gqlTitledProject `json:"nodes"`
				} `json:"list"`
				Owner *struct {
					List *struct {
						Page *struct {
							Next   *bool   `json:"hasNextPage"`
							Cursor *string `json:"endCursor"`
						} `json:"pageInfo"`
						Nodes []*gqlTitledProject `json:"nodes"`
					} `json:"list"`
				} `json:"owner"`
			} `json:"repository"`
		}
		vars := map[string]any{"owner": owner, "repo": repo, "after": cursor}
		if err := s.graphQL(ctx, repoAuth, tool, owner, repo, query, vars, &resp); err != nil {
			return nil, err
		}
		r := resp.Repository
		if r == nil || !repoIDEquals(r.DatabaseID, repoAuth.RepoID) {
			return nil, repositoryChanged(owner + "/" + repo)
		}
		list := r.List
		if !linked {
			if r.Owner == nil {
				return nil, ErrUpstream
			}
			if r.Owner.List == nil {
				return out, nil // a user-owned repository
			}
			list = r.Owner.List
		}
		if list == nil || list.Page == nil || list.Page.Next == nil || len(list.Nodes) > collectionPageSize {
			return nil, ErrUpstream
		}
		for _, p := range list.Nodes {
			if p == nil || p.ID == "" {
				return nil, ErrUpstream
			}
			out = append(out, p)
		}
		if !*list.Page.Next {
			return out, nil
		}
		if list.Page.Cursor == nil || *list.Page.Cursor == "" || len(list.Nodes) == 0 {
			return nil, ErrUpstream
		}
		cursor = *list.Page.Cursor
	}
	return nil, errResultLimit
}

// resolveItemProjects maps project titles to projects of owner/repo the
// identity may write, in the order given. repoAuth is the issue or pull
// request write the operation runs under. A title no candidate has is a
// *projectTitleNotFoundError; a title only projects the identity may not
// write have is the missing grant for the first of them.
func (s *Service) resolveItemProjects(ctx context.Context, identity credservice.Identity, repoAuth *credservice.AuthorizationResult, tool, owner, repo string, titles []string) ([]itemProject, error) {
	if len(titles) == 0 {
		return nil, nil
	}
	if !validProjectTitles(titles) {
		return nil, ErrInvalidInput
	}
	var candidates []*gqlTitledProject
	seen := map[string]bool{}
	// gh reads every page of both connections (api.RepoProjectsV2 and
	// api.OrganizationProjectsV2).
	for _, linked := range []bool{true, false} {
		list, err := s.titledProjects(ctx, repoAuth, tool, owner, repo, linked)
		if err != nil {
			return nil, err
		}
		for _, p := range list {
			if !seen[p.ID] && !p.Closed {
				seen[p.ID] = true
				candidates = append(candidates, p)
			}
		}
	}
	out := make([]itemProject, 0, len(titles))
	resolved := map[string]bool{}
	for _, title := range titles {
		var firstMissing error
		var found *itemProject
		for _, p := range candidates {
			if !strings.EqualFold(title, p.Title) {
				continue
			}
			if !githubpolicy.ValidOwnerLogin(p.Owner.Login) || p.Number <= 0 || p.Number > githubpolicy.MaxProjectNumber {
				return nil, ErrUpstream
			}
			auth, err := s.auth.Authorize(ctx, identity, githubpolicy.ProjectPair(githubpolicy.PermProjectsWrite, p.Owner.Login, p.Number))
			var missing *credservice.MissingGrantError
			switch {
			case err == nil:
				if auth.SessionID != repoAuth.SessionID {
					return nil, credservice.ErrAccessDenied
				}
				found = &itemProject{id: p.ID, auth: auth}
			case errors.As(err, &missing):
				if firstMissing == nil {
					firstMissing = err
				}
				continue
			default:
				return nil, err
			}
			break
		}
		switch {
		case found != nil:
			// gh adds or removes each project once, however many titles
			// name it (a map keyed by project ID in UpdateProjectV2Items).
			if !resolved[found.id] {
				resolved[found.id] = true
				out = append(out, *found)
			}
		case firstMissing != nil:
			s.logWarn(identity.Client(), "github_tool_denied", "tool", tool, "reason", auditlog.DenialAccessDenied)
			return nil, firstMissing
		default:
			return nil, &projectTitleNotFoundError{Title: title}
		}
	}
	return out, nil
}

// editItemProjects adds the issue or pull request number (item is "issue"
// or "pullRequest") of owner/repo to add and removes it from remove, as
// gh's UpdateProjectV2Items does. Each change is dispatched under its
// project write, with the repository write kept live beside it.
func (s *Service) editItemProjects(ctx context.Context, repoAuth *credservice.AuthorizationResult, tool, owner, repo, item string, number int, add, remove []itemProject) error {
	query := `query GatewayItemProjectItems($owner: String!, $repo: String!, $number: Int!) { repository(owner: $owner, name: $repo) {
		databaseId: fullDatabaseId item: ` + item + `(number: $number) { id number projectItems(first: 100) { pageInfo { hasNextPage } nodes { id project { id } } } } } }`
	var resp struct {
		Repository *struct {
			DatabaseID json.Number `json:"databaseId"`
			Item       *struct {
				ID           string `json:"id"`
				Number       int    `json:"number"`
				ProjectItems *struct {
					Page *struct {
						Next *bool `json:"hasNextPage"`
					} `json:"pageInfo"`
					Nodes []*struct {
						ID      string `json:"id"`
						Project *struct {
							ID string `json:"id"`
						} `json:"project"`
					} `json:"nodes"`
				} `json:"projectItems"`
			} `json:"item"`
		} `json:"repository"`
	}
	vars := map[string]any{"owner": owner, "repo": repo, "number": number}
	if err := s.graphQL(ctx, repoAuth, tool, owner, repo, query, vars, &resp); err != nil {
		return err
	}
	r := resp.Repository
	if r == nil || !repoIDEquals(r.DatabaseID, repoAuth.RepoID) {
		return repositoryChanged(owner + "/" + repo)
	}
	if r.Item == nil || r.Item.ID == "" || r.Item.Number != number || r.Item.ProjectItems == nil ||
		r.Item.ProjectItems.Page == nil || r.Item.ProjectItems.Page.Next == nil {
		return ErrUpstream
	}
	if *r.Item.ProjectItems.Page.Next {
		return errResultLimit
	}
	items := map[string]string{}
	for _, n := range r.Item.ProjectItems.Nodes {
		if n != nil && n.Project != nil {
			items[n.Project.ID] = n.ID
		}
	}
	guarded := context.WithValue(ctx, companionAuthKey{}, repoAuth)
	for _, p := range add {
		const mutation = `mutation GatewayItemProjectAdd($input: AddProjectV2ItemByIdInput!) { addProjectV2ItemById(input: $input) { item { id } } }`
		var out struct {
			Result *struct {
				Item *struct {
					ID string `json:"id"`
				} `json:"item"`
			} `json:"addProjectV2ItemById"`
		}
		if err := s.graphQL(guarded, p.auth, tool, owner, repo, mutation, map[string]any{"input": map[string]any{"projectId": p.id, "contentId": r.Item.ID}}, &out); err != nil {
			return err
		}
		if out.Result == nil || out.Result.Item == nil || out.Result.Item.ID == "" {
			return ErrUpstream
		}
	}
	for _, p := range remove {
		itemID, ok := items[p.id]
		if !ok {
			// gh sends an empty item ID, which GitHub refuses.
			return &APIError{StatusCode: http.StatusUnprocessableEntity}
		}
		const mutation = `mutation GatewayItemProjectRemove($input: DeleteProjectV2ItemInput!) { deleteProjectV2Item(input: $input) { deletedItemId } }`
		var out struct {
			Result *struct {
				DeletedItemID string `json:"deletedItemId"`
			} `json:"deleteProjectV2Item"`
		}
		if err := s.graphQL(guarded, p.auth, tool, owner, repo, mutation, map[string]any{"input": map[string]any{"projectId": p.id, "itemId": itemID}}, &out); err != nil {
			return err
		}
		if out.Result == nil || out.Result.DeletedItemID == "" {
			return ErrUpstream
		}
	}
	return nil
}

// IssueEdit adds an issue to, or removes it from, projects named by title
// (github:issues:write on the repository and github:projects:write on each
// project). Pull requests are refused, as by the other issue writes.
func (s *Service) IssueEdit(ctx context.Context, identity credservice.Identity, in api.IssueEditInput) (*api.IssueMutationResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	const tool = "issue_edit"
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	auth, err := s.authorizePair(ctx, identity, tool, grants.Pair{
		Permission: githubpolicy.PermIssuesWrite,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	})
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	var issue ghIssue
	_, err = s.doJSON(ctx, auth, tool, owner, repo, http.MethodGet,
		append(repositoryPath(auth.RepoID), "issues", strconv.Itoa(in.Number)), nil, nil, &issue)
	if err != nil {
		return nil, s.issueCallError(ctx, auth, tool, owner, repo, err)
	}
	if issue.Number != in.Number || issue.HTMLURL == "" {
		return nil, ErrUpstream
	}
	if issue.isPullRequest() {
		return nil, pullRequestNotIssue(in.Number, owner, repo, "edit")
	}
	withURL := func(err error) error {
		var nf *projectTitleNotFoundError
		if errors.As(err, &nf) {
			nf.ItemURL = issue.HTMLURL
		}
		return err
	}
	add, err := s.resolveItemProjects(ctx, identity, auth, tool, owner, repo, in.AddProjects)
	if err != nil {
		return nil, withURL(err)
	}
	remove, err := s.resolveItemProjects(ctx, identity, auth, tool, owner, repo, in.RemoveProjects)
	if err != nil {
		return nil, withURL(err)
	}
	if err := s.editItemProjects(ctx, auth, tool, owner, repo, "issue", in.Number, add, remove); err != nil {
		return nil, err
	}
	return &api.IssueMutationResult{Number: issue.Number, Title: issue.Title, State: issue.State,
		StateReason: issue.StateReason, HTMLURL: issue.HTMLURL}, nil
}
