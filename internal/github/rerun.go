package github

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// CIRerun reruns a workflow run (or its failed jobs) in the repository.
// Requires github:actions:write on the repository.
func (s *Service) CIRerun(ctx context.Context, in CIRerunInput) (*api.CIRerunResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if in.RunID <= 0 {
		return nil, ErrInvalidInput
	}

	const tool = "ci_rerun"
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	pair := grants.Pair{
		Permission: githubpolicy.PermActionsWrite,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	}
	auth, err := s.authorizePair(ctx, in.Identity, tool, pair)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}

	base := append(repositoryPath(auth.RepoID), "actions", "runs", strconv.FormatInt(in.RunID, 10))
	action := "rerun"
	if in.FailedOnly {
		action = "rerun-failed-jobs"
	}
	_, err = s.doJSON(ctx, auth, tool, owner, repo, http.MethodPost, append(base, action), nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return &api.CIRerunResult{RunID: in.RunID, RerunRequested: true}, nil
}

func matchesRunRepo(repo *ghRunRepo, id int64, slug string) bool {
	return repo != nil && id > 0 && repo.ID == id && strings.EqualFold(strings.TrimSpace(repo.FullName), slug)
}

func isGitHubNotFound(err error) bool {
	return isGitHubStatus(err, http.StatusNotFound)
}

// isGitHubForbidden reports whether GitHub refused a REST request with 403
// for a reason other than a rate limit.
func isGitHubForbidden(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusForbidden && !apiErr.RateLimited
}

func isGitHubStatus(err error, status int) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == status
}

// GitHub's numeric repository routes keep every page on the same repository,
// including pages such as review comments and workflows that omit repo IDs.
func repositoryPath(id int64) []string {
	return []string{"repositories", strconv.FormatInt(id, 10)}
}
