package github

import (
	"context"
	"net/http"
	"net/url"
	"strconv"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

func (s *Service) CIRunView(ctx context.Context, identity credservice.Identity, in api.CIRunViewInput) (*api.CIRunViewResult, error) {
	if in.RunID <= 0 || in.Attempt < 0 || in.Attempt > 2147483647 {
		return nil, ErrInvalidInput
	}
	r, err := s.readRepository(ctx, identity, "ci_run_view", in.Repo, 0)
	if err != nil {
		return nil, err
	}
	action := append(repositoryPath(r.auth.RepoID), "actions")
	base := append(action, "runs", strconv.FormatInt(in.RunID, 10))
	runPath := base
	if in.Attempt != 0 {
		runPath = append(base, "attempts", strconv.Itoa(in.Attempt))
	}
	var raw ghWorkflowRun
	query := url.Values{"exclude_pull_requests": {"true"}}
	if _, err := s.doJSON(ctx, r.auth, r.tool, r.owner, r.repo, http.MethodGet, runPath, query, nil, &raw); err != nil {
		return nil, err
	}
	if !matchesRunRepo(raw.Repository, r.auth.RepoID, in.Repo) {
		return nil, credservice.ErrRepositoryIdentity
	}
	if raw.ID != in.RunID || !validNumber(raw.Attempt) || in.Attempt != 0 && raw.Attempt != in.Attempt ||
		raw.WorkflowID <= 0 || raw.Number <= 0 || raw.Status == "" || raw.Event == "" ||
		raw.HTMLURL == "" || raw.CreatedAt == "" || raw.UpdatedAt == "" || ValidateSHA(raw.HeadSHA) != nil {
		return nil, ErrUpstream
	}
	out := &api.CIRunViewResult{Run: raw.item(), Attempt: raw.Attempt}
	if in.Attempt != 0 {
		out.Run.HTMLURL, err = url.JoinPath(out.Run.HTMLURL, "attempts", strconv.Itoa(in.Attempt))
		if err != nil {
			return nil, ErrUpstream
		}
	}
	wf, err := s.getWorkflow(ctx, r.auth, r.tool, r.owner, r.repo, append(action, "workflows"), strconv.FormatInt(raw.WorkflowID, 10))
	switch {
	case err == nil:
		out.Run.WorkflowName = wf.Name
	case isGitHubNotFound(err) && raw.Name != "":
		out.Run.WorkflowName = raw.Name
	default:
		return nil, err
	}

	// Pin the attempt from the run response even when the caller asked for the
	// latest run, so a concurrent rerun cannot mix jobs from another attempt.
	jobsPath := append(base, "attempts", strconv.Itoa(raw.Attempt), "jobs")
	out.Jobs, err = r.runJobs(jobsPath, in.RunID, raw.Attempt)
	if err != nil {
		return nil, err
	}
	return out, nil
}

func (r *viewReader) runJobs(path []string, runID int64, attempt int) ([]api.CIJob, error) {
	out := []api.CIJob{}
	seen := make(map[int64]bool)
	total := -1
	for page := 1; page <= maxCollectionPages; page++ {
		q := url.Values{"per_page": {strconv.Itoa(collectionPageSize)}, "page": {strconv.Itoa(page)}}
		var payload struct {
			Total *int `json:"total_count"`
			Jobs  []struct {
				api.CIJob
				RunID   int64 `json:"run_id"`
				Attempt *int  `json:"run_attempt"`
			} `json:"jobs"`
		}
		var more bool
		_, err := r.service.doJSONPage(r.ctx, r.auth, r.tool, r.owner, r.repo, http.MethodGet, path, q, nil, &payload, &more)
		if err != nil {
			return nil, err
		}
		if page == 1 && payload.Total != nil {
			total = *payload.Total
		}
		if total > maxCollectionPages*collectionPageSize {
			return nil, errResultLimit
		}
		if total < 0 || payload.Total == nil || *payload.Total != total || payload.Jobs == nil ||
			len(payload.Jobs) > collectionPageSize || more && len(payload.Jobs) == 0 || len(out)+len(payload.Jobs) > total {
			return nil, ErrUpstream
		}
		for _, raw := range payload.Jobs {
			job := raw.CIJob
			if raw.RunID != runID || raw.Attempt != nil && *raw.Attempt != attempt || job.ID <= 0 || seen[job.ID] ||
				job.Status == "" || job.Name == "" || job.HTMLURL == "" {
				return nil, ErrUpstream
			}
			seen[job.ID] = true
			if job.Steps == nil {
				job.Steps = []api.CIStep{}
			}
			seenSteps := make(map[int]bool, len(job.Steps))
			for _, step := range job.Steps {
				if step.Number <= 0 || seenSteps[step.Number] || step.Name == "" || step.Status == "" {
					return nil, ErrUpstream
				}
				seenSteps[step.Number] = true
			}
			if err := r.countBytes(&job); err != nil {
				return nil, err
			}
			out = append(out, job)
		}
		if !more {
			if len(out) != total {
				return nil, ErrUpstream
			}
			return out, nil
		}
	}
	return nil, errResultLimit
}
