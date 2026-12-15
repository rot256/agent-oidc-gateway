package github

import (
	"context"
	"net/http"
	"net/url"
	"slices"
	"strconv"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

func (s *Service) CIRunView(ctx context.Context, identity credservice.Identity, in api.CIRunViewInput) (*api.CIRunViewResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if (in.RunID > 0) == (in.JobID > 0) || in.RunID < 0 || in.JobID < 0 ||
		in.Attempt < 0 || in.Attempt > 2147483647 || in.MetadataOnly && in.IncludeDetails ||
		in.ExcludeArtifacts && !in.IncludeDetails {
		return nil, ErrInvalidInput
	}
	r, err := s.authorizeRepositoryRead(ctx, identity, githubpolicy.PermActionsRead, "ci_run_view", in.Repo, 0)
	if err != nil {
		return nil, err
	}
	action := append(repositoryPath(r.auth.RepoID), "actions")
	runID := in.RunID
	effectiveAttempt := in.Attempt
	var selectedJob *api.CIJob
	if in.JobID > 0 {
		job, jobRunID, jobAttempt, err := r.singleJob(action, in.JobID)
		if err != nil {
			return nil, err
		}
		if in.Attempt != 0 && in.Attempt != jobAttempt {
			return nil, &APIError{StatusCode: http.StatusNotFound, Message: "job does not belong to run attempt"}
		}
		selectedJob = &job
		runID = jobRunID
		effectiveAttempt = jobAttempt
	}
	base := slices.Concat(action, []string{"runs", strconv.FormatInt(runID, 10)})
	runPath := base
	if effectiveAttempt != 0 {
		runPath = slices.Concat(base, []string{"attempts", strconv.Itoa(effectiveAttempt)})
	}
	var raw ghWorkflowRun
	query := url.Values{"exclude_pull_requests": {strconv.FormatBool(!in.IncludeDetails)}}
	if _, err := s.doJSON(ctx, r.auth, r.tool, r.owner, r.repo, http.MethodGet, runPath, query, nil, &raw); err != nil {
		if isGitHubNotFound(err) {
			return nil, credservice.ErrAccessDenied
		}
		return nil, err
	}
	if !matchesRunRepo(raw.Repository, r.auth.RepoID, in.Repo) || !matchesRunRepo(raw.HeadRepository, r.auth.RepoID, in.Repo) {
		return nil, credservice.ErrAccessDenied
	}
	if err := credservice.AdmitAgentOperation(ctx, r.auth); err != nil {
		return nil, err
	}
	if raw.ID != runID || !validNumber(raw.Attempt) || effectiveAttempt != 0 && raw.Attempt != effectiveAttempt ||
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
	wf, err := s.getWorkflow(ctx, r.auth, r.tool, r.owner, r.repo, slices.Concat(action, []string{"workflows"}), strconv.FormatInt(raw.WorkflowID, 10))
	switch {
	case err == nil:
		out.Run.WorkflowName = wf.Name
	case isGitHubNotFound(err) && raw.Name != "":
		out.Run.WorkflowName = raw.Name
	default:
		return nil, err
	}

	if in.MetadataOnly {
		return out, nil
	}

	if selectedJob != nil && in.IncludeDetails {
		out.Jobs = []api.CIJob{*selectedJob}
		out.Details, err = r.runDetails(identity, base, raw, out.Jobs, false)
		if err != nil {
			return nil, err
		}
		return out, nil
	}

	// Pin the attempt from the run response even when the caller asked for the
	// latest run, so a concurrent rerun cannot mix jobs from another attempt.
	jobsPath := slices.Concat(base, []string{"attempts", strconv.Itoa(raw.Attempt), "jobs"})
	out.Jobs, err = r.runJobs(jobsPath, runID, raw.Attempt)
	if err != nil {
		return nil, err
	}
	if in.IncludeDetails {
		out.Details, err = r.runDetails(identity, base, raw, out.Jobs, !in.ExcludeArtifacts)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (r *viewReader) singleJob(action []string, jobID int64) (api.CIJob, int64, int, error) {
	var raw struct {
		api.CIJob
		RunID   int64 `json:"run_id"`
		Attempt int   `json:"run_attempt"`
	}
	path := slices.Concat(action, []string{"jobs", strconv.FormatInt(jobID, 10)})
	if _, err := r.service.doJSON(r.ctx, r.auth, r.tool, r.owner, r.repo, http.MethodGet, path, nil, nil, &raw); err != nil {
		if isGitHubNotFound(err) {
			return api.CIJob{}, 0, 0, credservice.ErrAccessDenied
		}
		return api.CIJob{}, 0, 0, err
	}
	job := raw.CIJob
	if job.ID != jobID || raw.RunID <= 0 || !validNumber(raw.Attempt) || job.Status == "" || job.Name == "" || job.HTMLURL == "" {
		return api.CIJob{}, 0, 0, ErrUpstream
	}
	if job.Steps == nil {
		job.Steps = []api.CIStep{}
	}
	seenSteps := make(map[int]bool, len(job.Steps))
	for _, step := range job.Steps {
		if step.Number <= 0 || seenSteps[step.Number] || step.Name == "" || step.Status == "" {
			return api.CIJob{}, 0, 0, ErrUpstream
		}
		seenSteps[step.Number] = true
	}
	if err := r.countBytes(&job); err != nil {
		return api.CIJob{}, 0, 0, err
	}
	return job, raw.RunID, raw.Attempt, nil
}

func (r *viewReader) runJobs(path []string, runID int64, attempt int) ([]api.CIJob, error) {
	out := []api.CIJob{}
	seen := make(map[int64]bool)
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
		if payload.Total == nil || *payload.Total < 0 || payload.Jobs == nil ||
			len(payload.Jobs) > collectionPageSize {
			return nil, ErrUpstream
		}
		if *payload.Total > maxCollectionPages*collectionPageSize {
			return nil, errResultLimit
		}
		for _, raw := range payload.Jobs {
			job := raw.CIJob
			if raw.RunID != runID || raw.Attempt != nil && *raw.Attempt != attempt || job.ID <= 0 ||
				job.Status == "" || job.Name == "" || job.HTMLURL == "" {
				return nil, ErrUpstream
			}
			if seen[job.ID] {
				continue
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
			return out, nil
		}
	}
	return nil, errResultLimit
}
