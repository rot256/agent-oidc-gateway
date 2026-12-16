package github

import (
	"fmt"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/policy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

type scopedRun struct {
	ID             int64                `json:"id"`
	Name           string               `json:"name"`
	DisplayTitle   string               `json:"display_title"`
	Number         int64                `json:"run_number"`
	Attempt        int                  `json:"run_attempt"`
	WorkflowID     int64                `json:"workflow_id"`
	CreatedAt      string               `json:"created_at"`
	UpdatedAt      string               `json:"updated_at"`
	StartedAt      *string              `json:"run_started_at"`
	Event          string               `json:"event"`
	Status         string               `json:"status"`
	Conclusion     string               `json:"conclusion"`
	HeadBranch     string               `json:"head_branch"`
	HeadSHA        string               `json:"head_sha"`
	HeadCommit     *runCommit           `json:"head_commit,omitempty"`
	HTMLURL        string               `json:"html_url"`
	JobsURL        string               `json:"jobs_url"`
	Repository     *ghRunRepo           `json:"repository,omitempty"`
	HeadRepository *scopedRunRepository `json:"head_repository,omitempty"`
}

type runCommit struct {
	Message string `json:"message"`
}

type scopedRunRepository struct {
	ghRunRepo
	Name  string `json:"name"`
	Owner struct {
		Login string `json:"login"`
	} `json:"owner"`
}

type scopedJobStep struct {
	Number      int     `json:"number"`
	Name        string  `json:"name"`
	Status      string  `json:"status"`
	Conclusion  string  `json:"conclusion"`
	StartedAt   *string `json:"started_at"`
	CompletedAt *string `json:"completed_at"`
}

type scopedJob struct {
	ID          int64           `json:"id"`
	RunID       int64           `json:"run_id"`
	Name        string          `json:"name"`
	Status      string          `json:"status"`
	Conclusion  string          `json:"conclusion"`
	StartedAt   *string         `json:"started_at"`
	CompletedAt *string         `json:"completed_at"`
	Steps       []scopedJobStep `json:"steps"`
	HTMLURL     string          `json:"html_url"`
	RunURL      string          `json:"run_url,omitempty"`
}

type scopedWorkflow struct {
	Path string `json:"path,omitempty"`
	workflow
	APIURL string `json:"url,omitempty"`
}

type scopedArtifact struct {
	ID          int64  `json:"id,omitzero"`
	Name        string `json:"name"`
	Size        uint64 `json:"size_in_bytes"`
	Expired     bool   `json:"expired"`
	APIURL      string `json:"url,omitempty"`
	WorkflowRun *struct {
		ID           int64 `json:"id"`
		RepositoryID int64 `json:"repository_id"`
	} `json:"workflow_run,omitempty"`
}

func projectScopedActions(body []byte, plan policy.REST, id int64, authorize policy.RelatedAuthorizer) ([]byte, error) {
	slug := plan.Grant.Target.String()
	switch plan.Operation {
	case policy.RunList:
		var result struct {
			TotalCount   int         `json:"total_count"`
			WorkflowRuns []scopedRun `json:"workflow_runs"`
		}
		if strictjson.Unmarshal(body, &result) != nil || result.WorkflowRuns == nil || result.TotalCount < len(result.WorkflowRuns) || len(result.WorkflowRuns) > 100 {
			return nil, policy.ErrUpstreamResponse
		}
		for i := range result.WorkflowRuns {
			if plan.ID != 0 && result.WorkflowRuns[i].WorkflowID != plan.ID {
				return nil, policy.ErrRepositoryChanged
			}
			if err := result.WorkflowRuns[i].project(slug, id, authorize); err != nil {
				return nil, err
			}
		}
		// A filter on source metadata must never identify a redacted head.
		if plan.Query.Has("branch") || plan.Query.Has("head_sha") {
			visible := result.WorkflowRuns[:0]
			for _, run := range result.WorkflowRuns {
				if run.HeadRepository == nil {
					continue
				}
				if plan.Query.Has("branch") && plan.Query.Get("branch") != run.HeadBranch || plan.Query.Has("head_sha") && !strings.EqualFold(plan.Query.Get("head_sha"), run.HeadSHA) {
					return nil, policy.ErrUpstreamResponse
				}
				visible = append(visible, run)
			}
			result.WorkflowRuns = visible
			result.TotalCount = len(visible)
		}
		return strictjson.Marshal(result)
	case policy.RunView:
		var run scopedRun
		if strictjson.Unmarshal(body, &run) != nil || run.ID != plan.ID {
			return nil, policy.ErrUpstreamResponse
		}
		if err := run.project(slug, id, authorize); err != nil {
			return nil, err
		}
		return strictjson.Marshal(run)
	case policy.RunAnnotations:
		var entries []api.CIAnnotation
		if strictjson.Unmarshal(body, &entries) != nil || entries == nil || len(entries) > 100 {
			return nil, policy.ErrUpstreamResponse
		}
		for i := range entries {
			if entries[i].Path == "" || entries[i].Level == "" || entries[i].StartLine < 0 {
				return nil, policy.ErrUpstreamResponse
			}
			entries[i].JobID = plan.ID
		}
		return strictjson.Marshal(entries)
	case policy.RunJob:
		var job scopedJob
		if strictjson.Unmarshal(body, &job) != nil || job.ID != plan.ID || job.RunID <= 0 {
			return nil, policy.ErrUpstreamResponse
		}
		if err := job.project(slug, id); err != nil {
			return nil, err
		}
		return strictjson.Marshal(job)
	case policy.RunJobs:
		var result struct {
			TotalCount int         `json:"total_count"`
			Jobs       []scopedJob `json:"jobs"`
		}
		if strictjson.Unmarshal(body, &result) != nil || result.Jobs == nil || result.TotalCount < len(result.Jobs) || len(result.Jobs) > 100 {
			return nil, policy.ErrUpstreamResponse
		}
		for i := range result.Jobs {
			job := &result.Jobs[i]
			if job.ID <= 0 || job.RunID != plan.ID {
				return nil, policy.ErrUpstreamResponse
			}
			if err := job.project(slug, id); err != nil {
				return nil, err
			}
		}
		return strictjson.Marshal(result)
	case policy.WorkflowView:
		var result scopedWorkflow
		if strictjson.Unmarshal(body, &result) != nil || (plan.ID != 0 && result.ID != plan.ID) || (plan.ID == 0 && result.Path != ".github/workflows/"+plan.Suffix[2]) {
			return nil, policy.ErrUpstreamResponse
		}
		if err := result.project(slug, id); err != nil {
			return nil, err
		}
		return strictjson.Marshal(result)
	case policy.WorkflowList:
		var result struct {
			TotalCount int              `json:"total_count"`
			Workflows  []scopedWorkflow `json:"workflows"`
		}
		if strictjson.Unmarshal(body, &result) != nil || result.Workflows == nil || result.TotalCount < len(result.Workflows) || len(result.Workflows) > 100 {
			return nil, policy.ErrUpstreamResponse
		}
		for i := range result.Workflows {
			if err := result.Workflows[i].project(slug, id); err != nil {
				return nil, err
			}
		}
		return strictjson.Marshal(result)
	case policy.RunArtifacts:
		var result struct {
			TotalCount int              `json:"total_count"`
			Artifacts  []scopedArtifact `json:"artifacts"`
		}
		if strictjson.Unmarshal(body, &result) != nil || result.Artifacts == nil || result.TotalCount < len(result.Artifacts) || len(result.Artifacts) > 100 {
			return nil, policy.ErrUpstreamResponse
		}
		for i := range result.Artifacts {
			if err := result.Artifacts[i].project(slug, id, plan.ID); err != nil {
				return nil, err
			}
		}
		return strictjson.Marshal(result)
	default:
		return nil, policy.ErrUnmapped
	}
}

func (w *scopedWorkflow) project(slug string, repoID int64) error {
	if w.ID <= 0 || w.Name == "" {
		return policy.ErrUpstreamResponse
	}
	if !matchesScopedResourceURL(w.APIURL, slug, repoID, fmt.Sprintf("/actions/workflows/%d", w.ID)) {
		return policy.ErrRepositoryChanged
	}
	w.APIURL = ""
	return nil
}

func (a *scopedArtifact) project(slug string, repoID, runID int64) error {
	if a.ID <= 0 {
		return policy.ErrUpstreamResponse
	}
	if a.WorkflowRun != nil && (a.WorkflowRun.ID != runID || a.WorkflowRun.RepositoryID != repoID) {
		return policy.ErrRepositoryChanged
	}
	if a.APIURL == "" {
		if a.WorkflowRun == nil {
			return policy.ErrRepositoryChanged
		}
	} else if !matchesScopedResourceURL(a.APIURL, slug, repoID, fmt.Sprintf("/actions/artifacts/%d", a.ID)) {
		return policy.ErrRepositoryChanged
	}
	a.ID, a.APIURL, a.WorkflowRun = 0, "", nil
	return nil
}

func (r *scopedRun) project(slug string, id int64, authorize policy.RelatedAuthorizer) error {
	if !matchesRunRepo(r.Repository, id, slug) {
		return policy.ErrRepositoryChanged
	}
	if r.ID <= 0 || r.WorkflowID <= 0 || r.Number <= 0 || r.CreatedAt == "" || r.UpdatedAt == "" {
		return policy.ErrUpstreamResponse
	}
	head := r.HeadRepository
	headReadable := head != nil && matchesRunRepo(&head.ghRunRepo, id, slug)
	if !headReadable && head != nil && head.ID > 0 && authorize != nil {
		target, err := githubpolicy.ParseRepoTarget(head.FullName)
		if err == nil && !strings.EqualFold(target.String(), slug) {
			headReadable, err = authorize(grants.Pair{Permission: githubpolicy.PermContentsRead, Target: target}, head.ID)
			if err != nil {
				return err
			}
		}
	}
	if !headReadable {
		r.HeadBranch, r.HeadSHA, r.HeadCommit = "", "", nil
		r.HeadRepository = nil
	} else {
		head.Owner.Login, head.Name, _ = strings.Cut(head.FullName, "/")
	}
	r.Repository = nil
	r.HTMLURL = fmt.Sprintf("https://%s/%s/actions/runs/%d", wire.GitHost, slug, r.ID)
	r.JobsURL = fmt.Sprintf("https://%s/repos/%s/actions/runs/%d/jobs", wire.APIHost, slug, r.ID)
	return nil
}

func (job *scopedJob) project(slug string, id int64) error {
	if !matchesScopedResourceURL(job.RunURL, slug, id, fmt.Sprintf("/actions/runs/%d", job.RunID)) {
		return policy.ErrRepositoryChanged
	}
	job.RunURL = ""
	job.HTMLURL = fmt.Sprintf("https://%s/%s/actions/runs/%d/job/%d", wire.GitHost, slug, job.RunID, job.ID)
	return nil
}
