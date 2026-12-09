package github

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

// CIRerun admits only same-repository push and owned-PR runs under captured
// rerun authority. The preliminary metadata reads do not refresh grants.
func (s *Service) CIRerun(ctx context.Context, in CIRerunInput) (*api.CIRerunResult, error) {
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

	cand, err := s.auth.CaptureCIRerun(ctx, in.Identity, owner, repo)
	if err != nil {
		return nil, err
	}
	const tool = "ci_rerun"
	base := append(repositoryPath(cand.RepoID), "actions", "runs", strconv.FormatInt(in.RunID, 10))
	var run ghWorkflowRun
	_, err = s.fetchWithCandidate(ctx, cand, tool, owner, repo, base, &run)
	if err != nil {
		return nil, rerunLookupError(err)
	}
	slug := owner + "/" + repo
	if run.ID != in.RunID || !matchesRunRepo(run.Repository, cand.RepoID, slug) ||
		!matchesRunRepo(run.HeadRepository, cand.RepoID, slug) ||
		!cand.BranchPrefix.OwnsBranch(run.HeadBranch) || ValidateBranch(owner, repo, run.HeadBranch) != nil ||
		strings.EqualFold(run.RefType, "tag") || strings.HasPrefix(run.Ref, "refs/tags/") {
		return nil, credservice.ErrAccessDenied
	}

	meta := credservice.OwnedPRMetadata{HeadRepoID: cand.RepoID, HeadRef: run.HeadBranch}
	number := 0
	switch run.Event {
	case "push":
		// GitHub reports bare ref names. Reject a same-named tag even when
		// the run has no explicit ref type.
	case "pull_request", "pull_request_target":
		if len(run.PullRequests) != 1 {
			return nil, credservice.ErrAccessDenied
		}
		pr := run.PullRequests[0]
		if pr.Number <= 0 || pr.Head.Repo == nil || pr.Head.Repo.ID != cand.RepoID ||
			pr.Base.Repo == nil || pr.Base.Repo.ID != cand.RepoID ||
			pr.Head.Ref != run.HeadBranch || ValidateBranch(owner, repo, pr.Base.Ref) != nil {
			return nil, credservice.ErrAccessDenied
		}
		number, meta.BaseRef, meta.BaseRepoID = pr.Number, pr.Base.Ref, cand.RepoID
	default:
		return nil, credservice.ErrAccessDenied
	}

	auth, err := s.auth.VerifyCIRerun(credservice.WithoutGrantActivity(ctx), in.Identity, cand, number, meta)
	if err != nil {
		return nil, rerunLookupError(err)
	}
	if number == 0 {
		_, err := s.doJSON(ctx, auth, tool, owner, repo, http.MethodGet,
			append(repositoryPath(cand.RepoID), "git", "ref", "tags", run.HeadBranch), nil, nil, nil)
		if err == nil {
			return nil, credservice.ErrAccessDenied
		}
		if !isGitHubNotFound(err) {
			return nil, err
		}
	} else if err := s.verifyRerunPR(ctx, auth, owner, repo, number, meta); err != nil {
		return nil, rerunLookupError(err)
	}

	auth, err = s.auth.VerifyCIRerun(ctx, in.Identity, cand, number, meta)
	if err != nil {
		return nil, rerunLookupError(err)
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	action := "rerun"
	if in.FailedOnly {
		action = "rerun-failed-jobs"
	}
	_, err = s.doJSON(ctx, auth, tool, owner, repo, http.MethodPost, append(base, action), nil, nil, nil)
	if err != nil {
		return nil, rerunLookupError(err)
	}
	return &api.CIRerunResult{RunID: in.RunID, RerunRequested: true}, nil
}

func (s *Service) verifyRerunPR(ctx context.Context, auth *credservice.AuthorizationResult, owner, repo string, number int, meta credservice.OwnedPRMetadata) error {
	const tool = "ci_rerun"
	var repository ghRepo
	base := repositoryPath(auth.RepoID)
	slug := owner + "/" + repo
	if _, err := s.doJSON(ctx, auth, tool, owner, repo, http.MethodGet, base, nil, nil, &repository); err != nil {
		return err
	}
	if repository.ID != auth.RepoID || !strings.EqualFold(repository.FullName, slug) {
		return credservice.ErrAccessDenied
	}
	if err := s.checkPRBaseAllowed(auth, tool, strings.ToLower(slug), meta.BaseRef, repository.DefaultBranch); err != nil {
		if errors.Is(err, ErrPolicyDenied) {
			return credservice.ErrAccessDenied
		}
		return err
	}

	var pr ghPullRequest
	if _, err := s.doJSON(ctx, auth, tool, owner, repo, http.MethodGet,
		append(base, "pulls", strconv.Itoa(number)), nil, nil, &pr); err != nil {
		return err
	}
	if pr.Number != number || pr.Head.Ref != meta.HeadRef || pr.Base.Ref != meta.BaseRef ||
		!matchesRunRepo(pr.Head.Repo, auth.RepoID, slug) || !matchesRunRepo(pr.Base.Repo, auth.RepoID, slug) {
		return credservice.ErrAccessDenied
	}
	return nil
}

func matchesRunRepo(repo *ghRunRepo, id int64, slug string) bool {
	return repo != nil && id > 0 && repo.ID == id && strings.EqualFold(strings.TrimSpace(repo.FullName), slug)
}

func rerunLookupError(err error) error {
	if isGitHubNotFound(err) || errors.Is(err, credservice.ErrPRNotOwned) {
		return credservice.ErrAccessDenied
	}
	return err
}

func isGitHubNotFound(err error) bool {
	var apiErr *APIError
	return errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound
}

// GitHub's numeric repository routes keep every page on the same repository,
// including pages such as review comments and workflows that omit repo IDs.
func repositoryPath(id int64) []string {
	return []string{"repositories", strconv.FormatInt(id, 10)}
}
