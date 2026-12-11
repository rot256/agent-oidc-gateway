package github

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

// PRReviewInput are the arguments for pr_review (github:pull-requests:write).
type PRReviewInput struct {
	Identity credservice.Identity
	Repo     string
	Number   int
	Event    string
	Body     string
}

// PRReviewResult is the structured output of pr_review.
type PRReviewResult = api.PRReviewResult

type ghReviewResponse struct {
	ID      int64  `json:"id"`
	State   string `json:"state"`
	HTMLURL string `json:"html_url"`
}

// PRReview submits a pull request review (APPROVE, COMMENT, or REQUEST_CHANGES)
// using the gateway's main GitHub token (requires github:pull-requests:write).
func (s *Service) PRReview(ctx context.Context, in PRReviewInput) (*PRReviewResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if in.Number <= 0 {
		return nil, fmt.Errorf("%w: pull request number must be a positive integer", ErrInvalidInput)
	}
	switch in.Event {
	case api.PRReviewEventApprove:
		// Body is optional for approvals.
	case api.PRReviewEventComment, api.PRReviewEventRequestChanges:
		// As gh: only an empty body is refused; GitHub judges the rest.
		if in.Body == "" {
			return nil, fmt.Errorf("%w: review body is required for %s", ErrInvalidInput, in.Event)
		}
	default:
		return nil, fmt.Errorf("%w: invalid review event %q", ErrInvalidInput, in.Event)
	}

	auth, _, err := s.authorizePRWrite(ctx, in.Identity, "pr_review", owner, repo, in.Number)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}

	payload := struct {
		Event string `json:"event"`
		Body  string `json:"body,omitempty"`
	}{
		Event: in.Event,
		Body:  in.Body,
	}

	var created ghReviewResponse
	_, err = s.doJSON(ctx, auth, "pr_review", owner, repo, http.MethodPost,
		append(repositoryPath(auth.RepoID), "pulls", strconv.Itoa(in.Number), "reviews"),
		nil, payload, &created)
	if err != nil {
		return nil, err
	}
	if created.ID <= 0 || strings.TrimSpace(created.State) == "" {
		return nil, ErrUpstream
	}
	return &PRReviewResult{
		ID:      created.ID,
		State:   created.State,
		HTMLURL: created.HTMLURL,
	}, nil
}
