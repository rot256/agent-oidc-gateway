package github

import (
	"context"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/policy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

func validWrite(p *policy.Write) bool {
	in := p.Input
	for k, v := range in {
		switch k {
		case "body", "title", "repositoryId", "subjectId", "headRefName", "baseRefName":
			if _, ok := v.(string); !ok {
				return false
			}
		case "draft", "maintainerCanModify":
			if _, ok := v.(bool); !ok {
				return false
			}
		default:
			return false
		}
	}
	text, _ := in["body"].(string)
	title, _ := in["title"].(string)
	repo, _ := in["repositoryId"].(string)
	switch p.Operation {
	case policy.IssueCreate:
		return len(in) == 3 && validTitle(title) && repo != "" && in["body"] != nil
	case policy.PullRequestCreate:
		head, _ := in["headRefName"].(string)
		base, _ := in["baseRefName"].(string)
		return validTitle(title) && repo != "" && in["subjectId"] == nil && ValidateBranch(head) == nil && ValidateBranch(base) == nil
	case policy.IssueComment, policy.PullRequestComment:
		subject, _ := in["subjectId"].(string)
		return len(in) == 2 && subject != "" && strings.TrimSpace(text) != ""
	case policy.WorkflowDispatch, policy.RunRerun:
		return true
	}
	return false
}

// GraphTargetHeader is a routing hint, never evidence. Verify the node against
// the numeric repository before sending a mutation. Comments use the pinned
// issue route so a transferred issue cannot carry the write to another repo.
func (s *Service) serveScopedWrite(ctx context.Context, w http.ResponseWriter, base, token string, auth *credservice.AuthorizationResult, p *policy.Write, audit *scopedAudit) int {
	root := repositoryPath(auth.RepoID)
	slug := p.Grant.Target.String()
	fail := func() int {
		audit.result = "upstream_error"
		return proxyRefusal(w, http.StatusBadGateway, errcode.UpstreamError, "GitHub write could not be confirmed. Check GitHub before retrying.")
	}
	mismatch := func() int {
		return proxyRefusal(w, http.StatusForbidden, errcode.RepositoryIdentityChanged, "GitHub write target could not be verified.")
	}
	path := append(root, p.Suffix...)
	status := http.StatusCreated
	var payload any
	switch p.Operation {
	case policy.WorkflowDispatch:
		current, _, err := s.githubConfig()
		if err != nil || !p.Dispatch.Allowed(current.Repos[slug], p.Suffix[2]) {
			return scopedPlanRefusal(w, policy.ErrUnmapped)
		}
		payload = p.Dispatch
		status = http.StatusNoContent
		if p.Dispatch.ReturnDetails {
			status = http.StatusOK
		}
	case policy.RunRerun:
	case policy.IssueCreate, policy.PullRequestCreate:
		if p.Operation == policy.PullRequestCreate {
			if err := s.checkPRBaseAllowed(auth, "pr_create", slug, p.Input["baseRefName"].(string)); err != nil {
				return scopedPlanRefusal(w, policy.ErrUnmapped)
			}
		}
		meta, _, err := s.scopedUpstream(ctx, base, token, http.MethodGet, root, nil, nil)
		var repo struct {
			ID   int64  `json:"id"`
			Name string `json:"full_name"`
			Node string `json:"node_id"`
		}
		if err != nil || strictjson.Unmarshal(meta, &repo) != nil || repo.ID != auth.RepoID || !strings.EqualFold(repo.Name, slug) || repo.Node != p.Input["repositoryId"] {
			return mismatch()
		}
		path = []string{"graphql"}
		payload = policy.Request{Query: p.Query, Variables: map[string]any{"input": p.Input}}
		status = http.StatusOK
	case policy.IssueComment, policy.PullRequestComment:
		path = append(root, "issues", p.Number)
		meta, _, err := s.scopedUpstream(ctx, base, token, http.MethodGet, path, nil, nil)
		var item struct {
			ghIssue
			Node string `json:"node_id"`
		}
		if err != nil || strictjson.Unmarshal(meta, &item) != nil || strconv.Itoa(item.Number) != p.Number || item.Node != p.Input["subjectId"] || item.isPullRequest() != (p.Operation == policy.PullRequestComment) {
			return mismatch()
		}
		path = append(path, "comments")
		payload = map[string]any{"body": p.Input["body"]}
	default:
		return scopedPlanRefusal(w, policy.ErrUnmapped)
	}
	var body []byte
	if payload != nil {
		var err error
		body, err = strictjson.Marshal(payload)
		if err != nil {
			return scopedPlanRefusal(w, policy.ErrInvalid)
		}
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return proxyGrantRefusal(w, err)
	}
	data, _, err := s.scopedExchange(ctx, base, token, http.MethodPost, path, nil, body, status)
	if err != nil || isAuthEnded(auth) {
		return fail()
	}
	switch p.Operation {
	case policy.IssueComment, policy.PullRequestComment:
		var c ghComment
		if strictjson.Unmarshal(data, &c) != nil || c.HTMLURL == "" {
			return fail()
		}
		data, err = strictjson.Marshal(map[string]any{"data": map[string]any{"addComment": map[string]any{"commentEdge": map[string]any{"node": map[string]string{"url": c.HTMLURL}}}}})
		status = http.StatusOK
	case policy.IssueCreate, policy.PullRequestCreate:
		key, item := "createIssue", "issue"
		if p.Operation == policy.PullRequestCreate {
			key, item = "createPullRequest", "pullRequest"
		}
		var reply struct {
			Data map[string]map[string]struct {
				ID  string `json:"id"`
				URL string `json:"url"`
			} `json:"data"`
			Errors []any `json:"errors"`
		}
		if strictjson.Unmarshal(data, &reply) != nil || len(reply.Errors) > 0 {
			return fail()
		}
		result := reply.Data[key][item]
		if result.ID == "" || result.URL == "" {
			return fail()
		}
		data, err = strictjson.Marshal(map[string]any{"data": map[string]any{key: map[string]any{item: result}}})
	case policy.RunRerun:
		data = []byte("{}")
	case policy.WorkflowDispatch:
		if status == http.StatusOK {
			var details struct {
				ID      int64  `json:"workflow_run_id"`
				RunURL  string `json:"run_url"`
				HTMLURL string `json:"html_url"`
			}
			if strictjson.Unmarshal(data, &details) != nil || details.ID <= 0 {
				return fail()
			}
			endpoint := fmt.Sprintf("%s/actions/runs/%d", slug, details.ID)
			details.HTMLURL = "https://github.com/" + endpoint
			details.RunURL = "https://api.github.com/repos/" + endpoint
			data, err = strictjson.Marshal(details)
		} else {
			data = nil
		}
	}
	if err != nil {
		return fail()
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	audit.status, audit.result = status, "complete"
	if len(data) > 0 {
		if _, err = fmt.Fprint(w, wire.NewRedactor(token).String(string(data))); err != nil {
			audit.result = "interrupted"
		}
	}
	return status
}
