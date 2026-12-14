package github

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

var errPRClosed = errors.New("pull request is closed")

func (s *Service) setPRDraft(ctx context.Context, auth *credservice.AuthorizationResult, owner, repo string, pr ghPullRequest, draft bool) (*api.PRMutationResult, error) {
	out := &api.PRMutationResult{Number: pr.Number, Title: pr.Title, State: pr.State,
		Draft: pr.Draft, HeadRef: pr.Head.Ref, HeadSHA: pr.Head.SHA,
		BaseRef: pr.Base.Ref, HTMLURL: pr.HTMLURL, Outcome: api.StateUnchanged}
	if pr.Merged || pr.State == "closed" {
		return nil, errPRClosed
	}
	if pr.State != "open" {
		return nil, ErrUpstream
	}
	if pr.Draft == draft {
		return out, nil
	}
	if pr.NodeID == "" {
		return nil, ErrUpstream
	}
	action, inputType := "markPullRequestReadyForReview", "MarkPullRequestReadyForReviewInput"
	if draft {
		action, inputType = "convertPullRequestToDraft", "ConvertPullRequestToDraftInput"
	}
	query := `mutation GatewayDraft($input:` + inputType + `!) {
		change:` + action + `(input:$input) { pullRequest {
			id number title url state isDraft headRefName headRefOid baseRefName
			baseRepository { databaseId: fullDatabaseId }
		} } }`
	var response struct {
		Change struct {
			PullRequest *struct {
				ID          string `json:"id"`
				Number      int    `json:"number"`
				Title       string `json:"title"`
				URL         string `json:"url"`
				State       string `json:"state"`
				IsDraft     *bool  `json:"isDraft"`
				HeadRefName string `json:"headRefName"`
				HeadRefOID  string `json:"headRefOid"`
				BaseRefName string `json:"baseRefName"`
				BaseRepo    *struct {
					DatabaseID json.Number `json:"databaseId"`
				} `json:"baseRepository"`
			} `json:"pullRequest"`
		} `json:"change"`
	}
	vars := map[string]any{"input": map[string]string{"pullRequestId": pr.NodeID}}
	if err := s.graphQL(ctx, auth, "pr_edit", owner, repo, query, vars, &response); err != nil {
		return nil, err
	}
	changed := response.Change.PullRequest
	if changed == nil || changed.ID != pr.NodeID || changed.Number != pr.Number ||
		changed.BaseRepo == nil || !repoIDEquals(changed.BaseRepo.DatabaseID, auth.RepoID) {
		return nil, repositoryChanged(owner + "/" + repo)
	}
	if changed.IsDraft == nil || *changed.IsDraft != draft || changed.Title == "" || changed.URL == "" ||
		changed.State != "OPEN" || ValidateSHA(changed.HeadRefOID) != nil {
		return nil, ErrUpstream
	}
	out.Draft, out.Outcome = draft, api.StateChanged
	out.Title, out.HTMLURL, out.HeadSHA, out.State = changed.Title, changed.URL, changed.HeadRefOID, "open"
	out.HeadRef, out.BaseRef = changed.HeadRefName, changed.BaseRefName
	return out, nil
}
