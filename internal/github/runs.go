package github

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

var errWorkflowAmbiguous = errors.New("workflow selector matches more than one workflow")

type workflow struct {
	ID    int64  `json:"id"`
	Name  string `json:"name"`
	State string `json:"state"`
}

// CIRuns returns the selected run rows, resolving workflow names separately
// from the REST run's name and display title.
func (s *Service) CIRuns(ctx context.Context, in CIRunsInput) (*api.CIRunsResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	limit := in.PerPage
	if limit == 0 {
		limit = 20
	}
	if err := githubpolicy.ValidateCIRunsFilters(api.CIRunsInput{
		Repo:     in.Repo,
		Branch:   in.Branch,
		Event:    in.Event,
		Status:   in.Status,
		Workflow: in.Workflow,
		Actor:    in.Actor,
		Created:  in.Created,
		Commit:   in.Commit,
		Limit:    limit,
	}); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	target := grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo}
	filters := url.Values{"per_page": {strconv.Itoa(limit)}, "exclude_pull_requests": {"true"}}
	for k, v := range map[string]string{"branch": in.Branch, "actor": in.Actor, "status": in.Status, "event": in.Event, "created": in.Created, "head_sha": in.Commit} {
		if v != "" {
			filters.Set(k, v)
		}
	}
	auth, err := s.authorizePair(ctx, in.Identity, "ci_runs", grants.Pair{Permission: githubpolicy.PermActionsRead, Target: target})
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	base := append(repositoryPath(auth.RepoID), "actions")
	slug := owner + "/" + repo
	workflowBase := append(append([]string(nil), base...), "workflows")
	segments := append(base, "runs")
	names := make(map[int64]string)
	if in.Workflow != "" {
		selected, err := s.resolveWorkflow(ctx, auth, owner, repo, workflowBase, in.Workflow)
		if err != nil {
			return nil, err
		}
		names[selected.ID] = selected.Name
		segments = append(workflowBase, strconv.FormatInt(selected.ID, 10), "runs")
	}

	out := &api.CIRunsResult{Runs: make([]api.CIRunItem, 0, limit)}
	seen := make(map[int64]bool)
	for page := 1; page <= maxCollectionPages; page++ {
		filters.Set("page", strconv.Itoa(page))
		var raw ghWorkflowRunsResp
		var more bool
		_, err := s.doJSONPage(ctx, auth, "ci_runs", owner, repo, http.MethodGet, segments, filters, nil, &raw, &more)
		if err != nil {
			return nil, err
		}
		if raw.WorkflowRuns == nil || raw.TotalCount < 0 || len(raw.WorkflowRuns) > limit || more && len(raw.WorkflowRuns) == 0 {
			return nil, ErrUpstream
		}
		if page == 1 {
			out.TotalCount = raw.TotalCount
		}
		for _, r := range raw.WorkflowRuns {
			if !matchesRunRepo(r.Repository, auth.RepoID, slug) {
				return nil, credservice.ErrRepositoryIdentity
			}
			if r.ID <= 0 || r.WorkflowID <= 0 || r.Number <= 0 || r.CreatedAt == "" || r.UpdatedAt == "" {
				return nil, ErrUpstream
			}
			// GitHub pages by offset: a run created while the pages are
			// read shifts the list, and the next page repeats the end of
			// this one. Each run is listed once.
			if seen[r.ID] {
				continue
			}
			seen[r.ID] = true
			if len(out.Runs) == limit || in.Branch != "" &&
				(r.HeadBranch != in.Branch || !matchesRunRepo(r.HeadRepository, auth.RepoID, slug)) {
				continue
			}
			out.Runs = append(out.Runs, r.item())
		}
		if len(out.Runs) == limit || !more {
			break
		}
		if page == maxCollectionPages {
			return nil, errResultLimit
		}
	}
	if in.Branch != "" {
		out.TotalCount = len(out.Runs)
	}
	if len(out.Runs) != 0 && len(names) == 0 {
		workflows, err := s.listWorkflows(ctx, auth, owner, repo, workflowBase)
		if err != nil && !errors.Is(err, errResultLimit) {
			return nil, err
		}
		for _, wf := range workflows {
			names[wf.ID] = wf.Name
		}
	}
	for i := range out.Runs {
		run := &out.Runs[i]
		if name, ok := names[run.WorkflowID]; ok {
			run.WorkflowName = name
			continue
		}
		if in.Workflow != "" {
			return nil, ErrUpstream
		}
		// When a historical workflow is absent from the bounded catalog,
		// use the name retained on the run, including for deleted workflows.
		run.WorkflowName = run.Name
	}
	if isAuthEnded(auth) {
		return nil, credservice.ErrAccessDenied
	}
	return out, nil
}

func (s *Service) getWorkflow(ctx context.Context, auth *credservice.AuthorizationResult, tool, owner, repo string, base []string, selector string) (workflow, error) {
	var wf workflow
	_, err := s.doJSON(ctx, auth, tool, owner, repo, http.MethodGet, append(base, selector), nil, nil, &wf)
	if err != nil {
		return wf, err
	}
	if wf.ID <= 0 || wf.Name == "" {
		return workflow{}, ErrUpstream
	}
	if id, err := strconv.ParseInt(selector, 10, 64); err == nil && id != wf.ID {
		return workflow{}, ErrUpstream
	}
	return wf, nil
}

func (s *Service) resolveWorkflow(ctx context.Context, auth *credservice.AuthorizationResult, owner, repo string, base []string, selector string) (workflow, error) {
	lower := strings.ToLower(selector)
	id, err := strconv.ParseInt(selector, 10, 64)
	if err == nil || strings.HasSuffix(lower, ".yaml") || strings.HasSuffix(lower, ".yml") {
		if err == nil && id <= 0 || strings.ContainsAny(selector, `/\%`) {
			return workflow{}, ErrInvalidInput
		}
		return s.getWorkflow(ctx, auth, "ci_runs", owner, repo, base, selector)
	}
	workflows, err := s.listWorkflows(ctx, auth, owner, repo, base)
	if err != nil {
		return workflow{}, err
	}
	var match workflow
	for _, wf := range workflows {
		if wf.State == "active" && strings.EqualFold(wf.Name, selector) {
			if match.ID != 0 {
				return workflow{}, errWorkflowAmbiguous
			}
			match = wf
		}
	}
	if match.ID == 0 {
		return workflow{}, &APIError{StatusCode: http.StatusNotFound}
	}
	return match, nil
}

func (s *Service) listWorkflows(ctx context.Context, auth *credservice.AuthorizationResult, owner, repo string, base []string) ([]workflow, error) {
	var out []workflow
	seen := make(map[int64]bool)
	for page := 1; page <= maxCollectionPages; page++ {
		q := url.Values{"per_page": {strconv.Itoa(collectionPageSize)}, "page": {strconv.Itoa(page)}}
		var payload struct {
			Workflows  []workflow `json:"workflows"`
			TotalCount *int       `json:"total_count"`
		}
		var more bool
		_, err := s.doJSONPage(ctx, auth, "ci_runs", owner, repo, http.MethodGet, base, q, nil, &payload, &more)
		if err != nil {
			return nil, err
		}
		if payload.TotalCount == nil || payload.Workflows == nil || len(payload.Workflows) > collectionPageSize || more && len(payload.Workflows) == 0 {
			return nil, ErrUpstream
		}
		for _, wf := range payload.Workflows {
			if wf.ID <= 0 || wf.Name == "" {
				return nil, ErrUpstream
			}
			// Offset paging repeats a workflow when one is added while
			// the pages are read; each is listed once.
			if seen[wf.ID] {
				continue
			}
			seen[wf.ID] = true
			out = append(out, wf)
		}
		if !more {
			return out, nil
		}
	}
	return out, errResultLimit
}

func (r ghWorkflowRun) item() api.CIRunItem {
	var message string
	if r.HeadCommit != nil {
		message = r.HeadCommit.Message
	}
	return api.CIRunItem{ID: r.ID, Name: r.Name, DisplayTitle: r.DisplayTitle, HeadCommitMessage: message,
		WorkflowID: r.WorkflowID, Number: r.Number, Event: r.Event, Status: r.Status, Conclusion: r.Conclusion,
		HeadBranch: r.HeadBranch, HeadSHA: r.HeadSHA, HTMLURL: r.HTMLURL, CreatedAt: r.CreatedAt,
		UpdatedAt: r.UpdatedAt, StartedAt: r.StartedAt}
}
