package github

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

var (
	errLabelNotFound      = errors.New("issue label not found")
	errIssueLabelsRefused = errors.New("GitHub refused issue labels")
)

func (s *Service) createLabeledIssue(ctx context.Context, auth *credservice.AuthorizationResult, owner, repo string, in IssueCreateInput) (*api.IssueMutationResult, error) {
	const tool = "issue_create"
	if len(in.Labels) > collectionPageSize {
		return nil, ErrInvalidInput
	}

	id, ids, err := s.issueLabelIDs(ctx, auth, owner, repo, in.Labels)
	if err != nil {
		return nil, err
	}
	want := make(map[string]bool, len(ids))
	for _, id := range ids {
		want[id] = true
	}

	const mutation = `mutation GatewayCreateIssue($input:CreateIssueInput!) {
		createIssue(input:$input) { issue { number title state stateReason url
			repository { databaseId: fullDatabaseId }
			labels(first:100) { nodes { id } }
		} }
	}`
	var result struct {
		CreateIssue struct {
			Issue *struct {
				Number      int    `json:"number"`
				Title       string `json:"title"`
				State       string `json:"state"`
				StateReason string `json:"stateReason"`
				URL         string `json:"url"`
				Repository  struct {
					ID json.Number `json:"databaseId"`
				} `json:"repository"`
				Labels struct {
					Nodes []struct {
						ID string `json:"id"`
					} `json:"nodes"`
				} `json:"labels"`
			} `json:"issue"`
		} `json:"createIssue"`
	}
	vars := map[string]any{"input": map[string]any{"repositoryId": id, "title": in.Title, "body": in.Body, "labelIds": ids}}
	if err := s.graphQL(ctx, auth, tool, owner, repo, mutation, vars, &result); err != nil {
		return nil, err
	}
	issue := result.CreateIssue.Issue
	if issue == nil || issue.Number <= 0 || issue.URL == "" || !repoIDEquals(issue.Repository.ID, auth.RepoID) {
		return nil, ErrUpstream
	}
	for _, label := range issue.Labels.Nodes {
		delete(want, label.ID)
	}
	if len(want) != 0 {
		return nil, errIssueLabelsRefused
	}
	return &api.IssueMutationResult{Number: issue.Number, Title: issue.Title, State: strings.ToLower(issue.State),
		StateReason: strings.ToLower(issue.StateReason), HTMLURL: issue.URL}, nil
}

// issueLabelIDs applies gh's case-insensitive label matching within the pinned
// repository. No mutation is dispatched until every requested label resolves.
func (s *Service) issueLabelIDs(ctx context.Context, auth *credservice.AuthorizationResult, owner, repo string, names []string) (string, []string, error) {
	const query = `query GatewayIssueLabels($owner:String!,$repo:String!,$cursor:String) {
		repository(owner:$owner,name:$repo) { id databaseId: fullDatabaseId nameWithOwner viewerPermission
			labels(first:100,after:$cursor) { nodes { id name } pageInfo { hasNextPage endCursor } }
		}
	}`
	var repoNode string
	var cursor *string
	seenCursors := make(map[string]bool)
	selected := make([]string, len(names))
	remaining := len(names)
	for page := 1; page <= maxCollectionPages; page++ {
		var out struct {
			Repository *struct {
				ID               string      `json:"id"`
				NameWithOwner    string      `json:"nameWithOwner"`
				ViewerPermission string      `json:"viewerPermission"`
				DatabaseID       json.Number `json:"databaseId"`
				Labels           graphConnection[struct {
					ID   string `json:"id"`
					Name string `json:"name"`
				}] `json:"labels"`
			} `json:"repository"`
		}
		vars := map[string]any{"owner": owner, "repo": repo, "cursor": cursor}
		if err := s.graphQL(ctx, auth, "issue_create", owner, repo, query, vars, &out); err != nil {
			if isGitHubNotFound(err) {
				return "", nil, repositoryChanged(owner + "/" + repo)
			}
			return "", nil, err
		}
		up := out.Repository
		if up == nil || up.ID == "" || !repoIDEquals(up.DatabaseID, auth.RepoID) ||
			!strings.EqualFold(up.NameWithOwner, owner+"/"+repo) || repoNode != "" && up.ID != repoNode {
			return "", nil, repositoryChanged(owner + "/" + repo)
		}
		repoNode = up.ID
		switch up.ViewerPermission {
		case "TRIAGE", "WRITE", "MAINTAIN", "ADMIN":
		default:
			return "", nil, errIssueLabelsRefused
		}
		if up.Labels.Nodes == nil || len(up.Labels.Nodes) > collectionPageSize || up.Labels.Page == nil || up.Labels.Page.Next == nil {
			return "", nil, ErrUpstream
		}
		for _, label := range up.Labels.Nodes {
			if label == nil || label.ID == "" || label.Name == "" {
				return "", nil, ErrUpstream
			}
			for i, name := range names {
				if selected[i] == "" && strings.EqualFold(name, label.Name) {
					selected[i] = label.ID
					remaining--
				}
			}
		}
		if remaining == 0 {
			seen := make(map[string]bool)
			ids := make([]string, 0, len(selected))
			for _, id := range selected {
				if !seen[id] {
					ids = append(ids, id)
					seen[id] = true
				}
			}
			return repoNode, ids, nil
		}
		if !*up.Labels.Page.Next {
			return "", nil, errLabelNotFound
		}
		cursor = up.Labels.Page.Cursor
		if cursor == nil || *cursor == "" || len(*cursor) > 1024 || seenCursors[*cursor] || len(up.Labels.Nodes) == 0 {
			return "", nil, ErrUpstream
		}
		seenCursors[*cursor] = true
	}
	return "", nil, errResultLimit
}
