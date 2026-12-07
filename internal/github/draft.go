package github

import (
	"context"
	"encoding/json"
	"errors"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

var errPRClosed = errors.New("pull request is closed")

func (s *Service) setPRDraft(ctx context.Context, auth *credservice.AuthorizationResult, owner, repo string, meta ownedPR, draft bool) (*api.PRMutationResult, error) {
	pr := meta.pr
	out := &api.PRMutationResult{Number: pr.Number, Title: pr.Title, State: pr.State,
		Draft: pr.Draft, HeadRef: meta.HeadRef, HeadSHA: pr.Head.SHA,
		BaseRef: meta.BaseRef, HTMLURL: pr.HTMLURL, Outcome: api.StateUnchanged}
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
			headRepository { databaseId: fullDatabaseId }
			baseRepository { databaseId: fullDatabaseId }
		} } }`
	var response struct {
		Change struct {
			PullRequest *struct {
				ID          string
				Number      int
				Title       string
				URL         string
				State       string
				IsDraft     *bool
				HeadRefName string
				HeadRefOID  string
				BaseRefName string
				HeadRepo    *struct{ DatabaseID json.Number } `json:"headRepository"`
				BaseRepo    *struct{ DatabaseID json.Number } `json:"baseRepository"`
			}
		}
	}
	vars := map[string]any{"input": map[string]string{"pullRequestId": pr.NodeID}}
	if err := s.graphQL(ctx, auth, "pr_edit", owner, repo, query, vars, &response); err != nil {
		return nil, rerunLookupError(err)
	}
	changed := response.Change.PullRequest
	if changed == nil || changed.ID != pr.NodeID || changed.Number != pr.Number ||
		changed.HeadRefName != meta.HeadRef || changed.BaseRefName != meta.BaseRef ||
		changed.HeadRepo == nil || !repoIDEquals(changed.HeadRepo.DatabaseID, meta.HeadRepoID) ||
		changed.BaseRepo == nil || !repoIDEquals(changed.BaseRepo.DatabaseID, meta.BaseRepoID) {
		return nil, ownedPRDenied(pr.Number)
	}
	if changed.IsDraft == nil || *changed.IsDraft != draft || changed.Title == "" || changed.URL == "" ||
		changed.State != "OPEN" || ValidateSHA(changed.HeadRefOID) != nil {
		return nil, ErrUpstream
	}
	out.Draft, out.Outcome = draft, api.StateChanged
	out.Title, out.HTMLURL, out.HeadSHA, out.State = changed.Title, changed.URL, changed.HeadRefOID, "open"
	return out, nil
}
