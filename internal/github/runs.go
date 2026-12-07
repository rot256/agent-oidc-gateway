package github

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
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
func (s *Service) CIRuns(ctx context.Context, in CIRunsInput) (*CIRunsResult, error) {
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
	if limit < 1 || limit > 100 {
		return nil, ErrInvalidInput
	}
	target := grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo}
	if in.Branch != "" {
		if err := ValidateBranch(owner, repo, in.Branch); err != nil {
			return nil, err
		}
		target.Kind, target.Branch = grants.TargetRepoBranch, in.Branch
	}
	filters := url.Values{"per_page": {strconv.Itoa(limit)}, "exclude_pull_requests": {"true"}}
	for k, v := range map[string]string{"branch": in.Branch, "actor": in.Actor, "status": in.Status, "event": in.Event, "created": in.Created, "head_sha": in.Commit} {
		if len(v) > 256 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
			return nil, ErrInvalidInput
		}
		if v != "" {
			filters.Set(k, v)
		}
	}
	if len(in.Workflow) > 256 || strings.IndexFunc(in.Workflow, unicode.IsControl) >= 0 {
		return nil, ErrInvalidInput
	}
	auth, err := s.authorizePair(ctx, in.Identity, "ci_runs", strings.ToLower(in.Repo), grants.Pair{Permission: "github:read", Target: target})
	if err != nil {
		return nil, err
	}
	base := []string{"repos", owner, repo, "actions"}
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

	out := &CIRunsResult{Runs: make([]CIRunItem, 0, limit)}
	seen := make(map[int64]bool)
	for page := 1; page <= maxCollectionPages; page++ {
		filters.Set("page", strconv.Itoa(page))
		var raw ghWorkflowRunsResp
		var more bool
		_, err := s.doJSONPage(ctx, auth, "ci_runs", owner, repo, http.MethodGet, segments, filters, nil, &raw, &more)
		if err != nil {
			return nil, err
		}
		if raw.WorkflowRuns == nil || raw.TotalCount < len(raw.WorkflowRuns) || len(raw.WorkflowRuns) > limit || more && len(raw.WorkflowRuns) == 0 {
			return nil, ErrUpstream
		}
		if page == 1 {
			out.TotalCount = raw.TotalCount
		}
		for _, r := range raw.WorkflowRuns {
			if len(out.Runs) == limit {
				break
			}
			if r.ID <= 0 || seen[r.ID] || r.WorkflowID <= 0 || r.Number <= 0 || r.CreatedAt == "" || r.UpdatedAt == "" ||
				(in.Branch != "" && r.HeadBranch != in.Branch) {
				return nil, ErrUpstream
			}
			seen[r.ID] = true
			var message string
			if r.HeadCommit != nil {
				message = r.HeadCommit.Message
			}
			out.Runs = append(out.Runs, CIRunItem{ID: r.ID, Name: r.Name, DisplayTitle: r.DisplayTitle, HeadCommitMessage: message,
				WorkflowID: r.WorkflowID, Number: r.Number, Event: r.Event, Status: r.Status, Conclusion: r.Conclusion,
				HeadBranch: r.HeadBranch, HeadSHA: r.HeadSHA, HTMLURL: r.HTMLURL, CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt, StartedAt: r.StartedAt})
		}
		if len(out.Runs) == limit || !more && len(out.Runs) >= out.TotalCount {
			break
		}
		if !more || page == maxCollectionPages {
			return nil, errResultLimit
		}
	}
	if len(out.Runs) != 0 && len(names) == 0 {
		workflows, err := s.listWorkflows(ctx, auth, owner, repo, workflowBase)
		if err != nil {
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
		wf, err := s.getWorkflow(ctx, auth, owner, repo, workflowBase, strconv.FormatInt(run.WorkflowID, 10))
		if err != nil {
			return nil, err
		}
		names[wf.ID], run.WorkflowName = wf.Name, wf.Name
	}
	if isAuthEnded(auth) {
		return nil, credservice.ErrAccessDenied
	}
	return out, nil
}

func (s *Service) getWorkflow(ctx context.Context, auth *credservice.AuthorizationResult, owner, repo string, base []string, selector string) (workflow, error) {
	var wf workflow
	_, err := s.doJSON(ctx, auth, "ci_runs", owner, repo, http.MethodGet, append(base, selector), nil, nil, &wf)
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
		return s.getWorkflow(ctx, auth, owner, repo, base, selector)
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
		if *payload.TotalCount > collectionPageSize*maxCollectionPages {
			return nil, errResultLimit
		}
		for _, wf := range payload.Workflows {
			if wf.ID <= 0 || wf.Name == "" || seen[wf.ID] {
				return nil, ErrUpstream
			}
			seen[wf.ID] = true
		}
		out = append(out, payload.Workflows...)
		if !more {
			if *payload.TotalCount != len(out) {
				return nil, ErrUpstream
			}
			return out, nil
		}
	}
	return nil, errResultLimit
}
