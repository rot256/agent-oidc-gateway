package github

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/policy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/logtext"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

const (
	maxScopedRequestBytes  = 128 << 10
	maxRelatedRepositories = 128
)

type scopedAudit struct {
	status                                  int
	repoID                                  int64
	related                                 []scopedRelatedAudit
	session, grant, path, result, operation string
}

type scopedRelatedAudit struct {
	RepoID int64  `json:"repo_id"`
	Grant  string `json:"grant"`
}

func (s *Service) serveScopedProxy(w http.ResponseWriter, r *http.Request, identity credservice.Identity, host, method string, target *url.URL, audit *scopedAudit, full func(*credservice.AuthorizationResult) int) int {
	ctx, cancel := context.WithTimeout(r.Context(), defaultHTTPTimeout)
	defer cancel()
	ctx, end := credservice.WithOperation(ctx)
	defer end()
	if gwcompat.Check(ctx) != nil {
		return gwcompat.Reject(w)
	}
	cfg, status := s.proxyConfig(w)
	if status != 0 {
		return status
	}
	apiBase := cfg.EffectiveAPIBaseURL()
	token := strings.TrimSpace(cfg.Token.Reveal())
	redactor := wire.NewRedactor(token)
	audit.path = logtext.EscapeHashed(redactor.String(target.EscapedPath()), 512)
	tryFull := func(allowAuto bool) (*credservice.AuthorizationResult, error) {
		if full == nil {
			return nil, nil
		}
		authCtx := ctx
		if !allowAuto {
			authCtx = credservice.WithoutAutoDecide(ctx)
		}
		return s.proxyAuthorization(authCtx, identity, method, host, audit.path)
	}
	planRefusal := func(err error) int {
		// An unmapped operation can need account-wide access. A malformed
		// request or refusal of a scoped operation must never initiate it.
		auth, authErr := tryFull(errors.Is(err, policy.ErrUnmapped))
		if auth != nil {
			return full(auth)
		}
		var missing *credservice.MissingGrantError
		if authErr != nil && (!errors.As(authErr, &missing) || missing.AdviceFor(0).RequiresIntent) {
			return proxyGrantRefusal(w, authErr)
		}
		return scopedPlanRefusal(w, err)
	}
	if host != wire.APIHost || target.ForceQuery {
		return planRefusal(policy.ErrUnmapped)
	}

	var read policy.Read
	var graph *policy.ScopedRead
	var hint string
	var write *policy.Write
	var rest policy.REST
	var err error
	if method == http.MethodPost {
		if target.RawPath != "" || target.RawQuery != "" {
			return planRefusal(policy.ErrUnmapped)
		}
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now().Add(defaultHTTPTimeout))
		defer controller.SetReadDeadline(time.Time{})
		input, err := io.ReadAll(io.LimitReader(r.Body, maxScopedRequestBytes+1))
		if err != nil {
			return scopedPlanRefusal(w, policy.ErrInvalid)
		}
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(input), r.Body))
		if len(input) > maxScopedRequestBytes {
			return planRefusal(policy.ErrInvalid)
		}
		if target.Path != "/graphql" {
			write, err = policy.PlanAction(target.EscapedPath(), input, cfg.Repos)
		} else {
			var request policy.Request
			if err := strictjson.Unmarshal(input, &request, jsonv2.RejectUnknownMembers(true)); err != nil {
				return planRefusal(policy.ErrInvalid)
			}
			plan, planErr := policy.PlanGraphQL(request)
			if planErr == nil {
				graph, err = plan.Scoped()
				read = plan.Read
				hint = fmt.Sprintf("%s:%s:%s", read.Grant.Target.String(), read.Operation, plan.ItemNumber)
			} else if errors.Is(planErr, policy.ErrUnmapped) && len(r.Header.Values(wire.GraphTargetHeader)) == 1 {
				write, err = policy.PlanMutation(request, r.Header.Get(wire.GraphTargetHeader))
			} else {
				err = planErr
			}
		}
		if err != nil {
			return planRefusal(err)
		}
		if write != nil {
			if !validWrite(write) {
				return planRefusal(policy.ErrUnmapped)
			}
			read = write.Read
		}
	} else {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			return planRefusal(policy.ErrUnmapped)
		}
		rest, err = policy.PlanREST(method, target.EscapedPath(), target.RawQuery)
		if err != nil {
			return planRefusal(err)
		}
		read = rest.Read
	}
	audit.operation = string(read.Operation)

	var workflow *decider.Workflow
	if read.Operation == policy.WorkflowDispatch {
		workflow = &decider.Workflow{ID: write.Suffix[2], Ref: write.Dispatch.Ref, Inputs: write.Dispatch.Inputs}
	}
	authCtx := credservice.WithGitHubOperation(ctx, string(read.Operation), workflow)
	if write != nil && workflow == nil {
		target := decider.GitHubTarget{Number: write.Number}
		switch write.Operation {
		case policy.PullRequestCreate:
			target.Head = write.Input["headRefName"].(string)
			target.Base = write.Input["baseRefName"].(string)
		case policy.RunRerun:
			target.Number = write.Suffix[2]
			target.Jobs = "all"
			if write.Suffix[3] == "rerun-failed-jobs" {
				target.Jobs = "failed"
			}
		}
		authCtx = credservice.WithGitHubWrite(ctx, string(write.Operation), target)
	}
	root, err := s.auth.Authorize(authCtx, identity, read.Grant)
	if err != nil {
		if _, missing := err.(*credservice.MissingGrantError); missing {
			if auth, _ := tryFull(false); auth != nil {
				return full(auth)
			}
		}
		return scopedGrantRefusal(w, err, read.Grant)
	}
	if root.RepoID <= 0 {
		return proxyRefusal(w, http.StatusBadGateway, errcode.RepositoryIdentityChanged, "GitHub did not resolve the authorized repository.")
	}
	audit.session, audit.grant = root.SessionID, root.GrantID
	audit.repoID = root.RepoID
	ctx, unbindRoot := root.BindContext(ctx)
	defer unbindRoot()
	ctx, cancelDelivery := context.WithCancel(ctx)
	defer cancelDelivery()
	var companionUnbinds []func()
	var companionGrants []*credservice.AuthorizationResult
	defer func() {
		for _, unbind := range companionUnbinds {
			unbind()
		}
	}()
	type relatedGrant struct {
		pair grants.Pair
		id   int64
	}
	checked := make(map[relatedGrant]bool)
	authorizeRelated := func(pair grants.Pair, repoID int64) (bool, error) {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		key := relatedGrant{pair, repoID}
		if allowed, ok := checked[key]; ok {
			return allowed, nil
		}
		if len(checked) >= maxRelatedRepositories {
			return false, nil
		}
		companion, err := s.auth.Authorize(credservice.WithoutAutoDecide(ctx), identity, pair)
		var missing *credservice.MissingGrantError
		var identityChange *credservice.RepositoryError
		if errors.As(err, &missing) || errors.As(err, &identityChange) {
			checked[key] = false
			return false, nil
		}
		if err != nil {
			return false, err
		}
		if companion.RepoID != repoID || companion.SessionID != root.SessionID {
			checked[key] = false
			return false, nil
		}
		unbind, err := companion.BindRequestCancellation(cancelDelivery)
		if err != nil {
			return false, err
		}
		companionUnbinds = append(companionUnbinds, unbind)
		companionGrants = append(companionGrants, companion)
		audit.related = append(audit.related, scopedRelatedAudit{RepoID: repoID, Grant: companion.GrantID})
		checked[key] = true
		return true, nil
	}

	if override := s.proxyOrigins[host]; override != "" {
		apiBase = override
	}
	if write != nil {
		return s.serveScopedWrite(ctx, w, apiBase, token, root, write, audit)
	}
	var data []byte
	var nextQuery string
	if graph != nil {
		data, err = s.scopedGraph(ctx, apiBase, token, root.RepoID, read.Grant.Target.String(), graph)
		if err == nil {
			data, err = graph.Project(data, root.RepoID, authorizeRelated)
		}
	} else {
		var more bool
		data, more, err = s.scopedUpstream(ctx, apiBase, token, http.MethodGet, append(repositoryPath(root.RepoID), rest.Suffix...), rest.Query, nil)
		if err == nil {
			data, err = projectScopedREST(data, rest, root.RepoID, redactor, authorizeRelated)
		}
		if err == nil && more {
			nextQuery, err = rest.NextQuery()
		}
	}
	authorityEnded := func() bool {
		if isAuthEnded(root) {
			return true
		}
		for _, auth := range companionGrants {
			if isAuthEnded(auth) {
				return true
			}
		}
		return false
	}
	if authorityEnded() {
		audit.result = "revoked"
		return proxyRefusal(w, http.StatusForbidden, errcode.PermissionDenied, "The GitHub repository grant ended before delivery.")
	}
	if ctx.Err() != nil {
		audit.result = "interrupted"
		return proxyRefusal(w, http.StatusGatewayTimeout, errcode.UpstreamError, "The scoped GitHub read was interrupted.")
	}
	if err != nil {
		audit.result = "upstream_error"
		switch {
		case errors.Is(err, policy.ErrRepositoryChanged):
			return proxyRefusal(w, http.StatusBadGateway, errcode.RepositoryIdentityChanged, policy.ErrRepositoryChanged.Error())
		case errors.Is(err, policy.ErrNotFound):
			return proxyRefusal(w, http.StatusNotFound, errcode.NotFound, policy.ErrNotFound.Error())
		default:
			return proxyRefusal(w, http.StatusBadGateway, errcode.UpstreamError, "GitHub scoped read failed.")
		}
	}
	controller := http.NewResponseController(w)
	_ = controller.SetWriteDeadline(time.Now().Add(defaultHTTPTimeout))
	stop := context.AfterFunc(ctx, func() { _ = controller.SetWriteDeadline(time.Now()) })
	defer stop()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if nextQuery != "" {
		next := url.URL{Scheme: "https", Host: wire.APIHost, Path: target.Path, RawQuery: nextQuery}
		w.Header().Set("Link", redactor.String("<"+next.String()+`>; rel="next"`))
	}
	if hint != "" {
		w.Header().Set(wire.GraphTargetHeader, hint)
	}
	audit.status = http.StatusOK
	w.WriteHeader(audit.status)
	if redactor.Copy(wire.FlushWriter{Context: ctx, ResponseWriter: w, ResponseController: controller}, bytes.NewReader(data)) != nil || controller.Flush() != nil || ctx.Err() != nil {
		audit.result = "interrupted"
		if authorityEnded() {
			audit.result = "revoked"
		}
		panic(http.ErrAbortHandler)
	}
	if stop() {
		_ = controller.SetWriteDeadline(time.Time{})
	}
	audit.result = "complete"
	return audit.status
}

func (s *Service) scopedGraph(ctx context.Context, base, token string, id int64, name string, graph *policy.ScopedRead) ([]byte, error) {
	metadata, _, err := s.scopedUpstream(ctx, base, token, http.MethodGet, repositoryPath(id), nil, nil)
	if err != nil {
		return nil, err
	}
	var repository struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
		NodeID   string `json:"node_id"`
	}
	if strictjson.Unmarshal(metadata, &repository) != nil {
		return nil, policy.ErrUpstreamResponse
	}
	if repository.ID != id || !strings.EqualFold(repository.FullName, name) {
		return nil, policy.ErrRepositoryChanged
	}
	query, err := graph.ForRepository(repository.NodeID)
	if err != nil {
		return nil, err
	}
	payload, err := strictjson.Marshal(query)
	if err != nil {
		return nil, err
	}
	data, _, err := s.scopedUpstream(ctx, base, token, http.MethodPost, []string{"graphql"}, nil, payload)
	return data, err
}

func scopedPlanRefusal(w http.ResponseWriter, err error) int {
	switch {
	case errors.Is(err, policy.ErrInvalid):
		return proxyRefusal(w, http.StatusBadRequest, errcode.InvalidRequest, policy.ErrInvalid.Error())
	case errors.Is(err, policy.ErrUnmapped), errors.Is(err, policy.ErrDispatchDenied):
		return proxyRefusal(w, http.StatusForbidden, errcode.GithubProxyOperation, "This GitHub operation is not supported with scoped grants.")
	default:
		return proxyRefusal(w, http.StatusInternalServerError, errcode.InternalError, "Could not plan the scoped GitHub request.")
	}
}

func scopedGrantRefusal(w http.ResponseWriter, err error, pair grants.Pair) int {
	var missing *credservice.MissingGrantError
	var repoProblem *credservice.RepositoryError
	switch {
	case errors.As(err, &repoProblem):
		return proxyRefusal(w, http.StatusForbidden, errcode.RepositoryIdentityChanged, "The GitHub repository could not be verified.")
	case errors.As(err, &missing):
		advice := missing.AdviceFor(0)
		if advice.RequiresIntent {
			return proxyRefusal(w, http.StatusForbidden, errcode.GrantMissing, credservice.MissingGrantMessage(pair, advice))
		}
		if advice.Refused {
			p := missing.Pair
			if p.Permission == "" {
				p = pair
			}
			return proxyRefusal(w, http.StatusForbidden, errcode.PermissionDenied, credservice.MissingGrantMessage(p, advice))
		}
		return proxyRefusal(w, http.StatusForbidden, errcode.GrantMissing, fmt.Sprintf("Missing GitHub grant. Run bx add %s=%s", pair.Permission, pair.Target.String()))
	default:
		return proxyGrantRefusal(w, err)
	}
}

func (s *Service) scopedUpstream(ctx context.Context, base, token, method string, segments []string, query url.Values, payload []byte) ([]byte, bool, error) {
	return s.scopedExchange(ctx, base, token, method, segments, query, payload, http.StatusOK)
}
func (s *Service) scopedExchange(ctx context.Context, base, token, method string, segments []string, query url.Values, payload []byte, expected int) ([]byte, bool, error) {
	endpoint, err := s.buildEndpointURL(base, segments, query)
	if err != nil {
		return nil, false, err
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, false, err
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("Accept", "application/vnd.github+json")
	request.Header.Set("Accept-Encoding", "identity")
	request.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	request.Header.Set("User-Agent", userAgent)
	if len(payload) != 0 {
		request.Header.Set("Content-Type", "application/json")
	}
	response, err := s.apiClient.Do(request)
	if err != nil {
		return nil, false, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return nil, false, policy.ErrNotFound
	}
	encoding := strings.TrimSpace(response.Header.Get("Content-Encoding"))
	if response.StatusCode != expected || (encoding != "" && !strings.EqualFold(encoding, "identity")) {
		return nil, false, policy.ErrUpstreamResponse
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAPIResponseBytes+1))
	if err != nil || int64(len(body)) > maxAPIResponseBytes {
		return nil, false, policy.ErrUpstreamResponse
	}
	return body, hasNextPage(response.Header), nil
}

func projectScopedREST(body []byte, read policy.REST, id int64, redactor wire.Redactor, authorize policy.RelatedAuthorizer) ([]byte, error) {
	switch read.Operation {
	case policy.RunList, policy.RunView, policy.RunJobs, policy.RunAnnotations, policy.RunJob, policy.RunArtifacts, policy.WorkflowView, policy.WorkflowList:
		return projectScopedActions(body, read, id, authorize)
	case policy.ReleaseView:
		return projectScopedRelease(body, read, id)
	}
	if read.Operation == policy.RepositoryREADME {
		var readme struct {
			Name     string `json:"name"`
			Path     string `json:"path,omitempty"`
			APIURL   string `json:"url,omitempty"`
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
			HTMLURL  string `json:"html_url"`
		}
		if strictjson.Unmarshal(body, &readme) != nil || readme.Encoding != "base64" {
			return nil, policy.ErrUpstreamResponse
		}
		slug := read.Grant.Target.String()
		if !validScopedRepoPath(readme.Path) {
			return nil, policy.ErrUpstreamResponse
		}
		if !matchesScopedREADMEContents(readme.APIURL, slug, id, readme.Path) ||
			(readme.HTMLURL != "" && !matchesScopedREADMEPage(readme.HTMLURL, slug, readme.Path)) {
			return nil, policy.ErrRepositoryChanged
		}
		decoded, err := base64.StdEncoding.DecodeString(readme.Content)
		if err != nil {
			return nil, policy.ErrUpstreamResponse
		}
		readme.Content = base64.StdEncoding.EncodeToString([]byte(redactor.String(string(decoded))))
		readme.Path, readme.APIURL = "", ""
		return strictjson.Marshal(readme)
	}
	var metadata struct {
		ID            int64  `json:"id"`
		Name          string `json:"name"`
		FullName      string `json:"full_name"`
		DefaultBranch string `json:"default_branch"`
		HTMLURL       string `json:"html_url"`
		Description   string `json:"description"`
		Private       bool   `json:"private"`
		Archived      bool   `json:"archived"`
		Fork          bool   `json:"fork"`
	}
	if strictjson.Unmarshal(body, &metadata) != nil {
		return nil, policy.ErrUpstreamResponse
	}
	if metadata.ID != id || !strings.EqualFold(metadata.FullName, read.Grant.Target.String()) {
		return nil, policy.ErrRepositoryChanged
	}
	return json.Marshal(metadata)
}

// matchesScopedResourceURL checks a provider's canonical API URL without
// following it. GitHub may use either a named or a numeric repository path.
func matchesScopedResourceURL(raw, slug string, id int64, suffix string) bool {
	u := scopedEvidenceURL(raw, wire.APIHost)
	return u != nil && u.RawQuery == "" && !u.ForceQuery && matchesScopedResourcePath(u.EscapedPath(), slug, id, suffix)
}

func matchesScopedResourcePath(path, slug string, id int64, suffix string) bool {
	root, ok := strings.CutSuffix(path, suffix)
	return ok && (strings.EqualFold(root, "/repos/"+slug) || root == fmt.Sprintf("/repositories/%d", id))
}

func matchesScopedREADMEContents(raw, slug string, id int64, path string) bool {
	u := scopedEvidenceURL(raw, wire.APIHost)
	if u == nil || u.ForceQuery {
		return false
	}
	// GitHub's contents URL may include the default branch. The ref is
	// unnecessary for repository identity and the URL is never followed.
	if u.RawQuery != "" {
		query, err := url.ParseQuery(u.RawQuery)
		if err != nil || len(query) != 1 || len(query["ref"]) != 1 {
			return false
		}
	}
	contents := url.URL{Path: "/contents/" + path}
	return matchesScopedResourcePath(u.EscapedPath(), slug, id, contents.EscapedPath())
}

func matchesScopedREADMEPage(raw, slug, path string) bool {
	u := scopedEvidenceURL(raw, wire.GitHost)
	if u == nil || u.RawQuery != "" || u.ForceQuery {
		return false
	}
	escaped := u.EscapedPath()
	prefix := "/" + slug + "/blob/"
	if len(escaped) <= len(prefix) || !strings.EqualFold(escaped[:len(prefix)], prefix) {
		return false
	}
	refAndPath := u.Path[len(prefix):]
	return validScopedRepoPath(refAndPath) && strings.HasSuffix(refAndPath, "/"+path)
}

func validScopedRepoPath(path string) bool {
	return path != "." && fs.ValidPath(path) && !strings.ContainsAny(path, "\\\x00")
}

func scopedEvidenceURL(raw, host string) *url.URL {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || !strings.EqualFold(u.Host, host) ||
		u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return nil
	}
	return u
}
