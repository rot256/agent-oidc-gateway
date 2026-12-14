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
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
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
	relatedGrants                           []string
	session, grant, path, result, operation string
}

func (s *Service) serveScopedProxy(w http.ResponseWriter, r *http.Request, identity credservice.Identity, host, method string, target *url.URL, audit *scopedAudit) int {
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
	if host != wire.APIHost || target.RawPath != "" || target.RawQuery != "" || target.ForceQuery {
		return scopedPlanRefusal(w, policy.ErrUnmapped)
	}

	var read policy.Read
	var graph *policy.ScopedRead
	var err error
	if method == http.MethodPost && target.Path == "/graphql" {
		controller := http.NewResponseController(w)
		_ = controller.SetReadDeadline(time.Now().Add(defaultHTTPTimeout))
		defer controller.SetReadDeadline(time.Time{})
		input, err := io.ReadAll(io.LimitReader(r.Body, maxScopedRequestBytes+1))
		if err != nil || len(input) > maxScopedRequestBytes {
			return scopedPlanRefusal(w, policy.ErrInvalid)
		}
		var request policy.Request
		if err := strictjson.Unmarshal(input, &request, jsonv2.RejectUnknownMembers(true)); err != nil {
			return scopedPlanRefusal(w, policy.ErrInvalid)
		}
		plan, err := policy.PlanGraphQL(request)
		if err != nil {
			return scopedPlanRefusal(w, err)
		}
		graph, err = plan.Scoped()
		if err != nil {
			return scopedPlanRefusal(w, err)
		}
		read = plan.Read
	} else {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			return scopedPlanRefusal(w, policy.ErrUnmapped)
		}
		read, err = policy.PlanREST(method, target.Path, "")
		if err != nil {
			return scopedPlanRefusal(w, err)
		}
	}
	audit.operation = string(read.Operation)

	root, err := s.auth.Authorize(ctx, identity, read.Grant)
	if err != nil {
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
			return false, policy.ErrUpstreamResponse
		}
		companion, err := s.auth.Authorize(ctx, identity, pair)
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
		audit.relatedGrants = append(audit.relatedGrants, companion.GrantID)
		checked[key] = true
		return true, nil
	}

	if override := s.proxyOrigins[host]; override != "" {
		apiBase = override
	}
	var data []byte
	if graph != nil {
		data, err = s.scopedGraph(ctx, apiBase, token, root.RepoID, read.Grant.Target.String(), graph)
		if err == nil {
			data, err = graph.Project(data, root.RepoID, authorizeRelated)
		}
	} else {
		data, err = s.scopedREST(ctx, apiBase, token, root.RepoID, read, redactor)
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
	metadata, err := s.scopedUpstream(ctx, base, token, http.MethodGet, repositoryPath(id), nil)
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
	return s.scopedUpstream(ctx, base, token, http.MethodPost, []string{"graphql"}, payload)
}

func scopedPlanRefusal(w http.ResponseWriter, err error) int {
	switch {
	case errors.Is(err, policy.ErrInvalid):
		return proxyRefusal(w, http.StatusBadRequest, errcode.InvalidRequest, policy.ErrInvalid.Error())
	case errors.Is(err, policy.ErrUnmapped):
		return proxyRefusal(w, http.StatusForbidden, errcode.GithubProxyOperation, "This GitHub operation is not supported with scoped grants.")
	default:
		return proxyRefusal(w, http.StatusInternalServerError, errcode.InternalError, "Could not plan the scoped GitHub request.")
	}
}

func scopedGrantRefusal(w http.ResponseWriter, err error, pair grants.Pair) int {
	var missing *credservice.MissingGrantError
	var repoProblem *credservice.RepositoryError
	switch {
	case errors.Is(err, credservice.ErrLocked):
		return proxyRefusal(w, http.StatusServiceUnavailable, errcode.Locked, "The gateway is locked.")
	case errors.As(err, &repoProblem):
		return proxyRefusal(w, http.StatusForbidden, errcode.RepositoryIdentityChanged, "The GitHub repository could not be verified.")
	case errors.As(err, &missing):
		return proxyRefusal(w, http.StatusForbidden, errcode.GrantMissing, fmt.Sprintf("Missing GitHub grant. Run gw add %s=%s", pair.Permission, pair.Target.String()))
	default:
		return proxyRefusal(w, http.StatusForbidden, errcode.PermissionDenied, "GitHub repository access was refused.")
	}
}

func (s *Service) scopedUpstream(ctx context.Context, base, token, method string, segments []string, payload []byte) ([]byte, error) {
	endpoint, err := s.buildEndpointURL(base, segments, nil)
	if err != nil {
		return nil, err
	}
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(payload))
	if err != nil {
		return nil, err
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
		return nil, err
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusNotFound {
		return nil, policy.ErrNotFound
	}
	encoding := strings.TrimSpace(response.Header.Get("Content-Encoding"))
	if response.StatusCode != http.StatusOK || (encoding != "" && !strings.EqualFold(encoding, "identity")) {
		return nil, policy.ErrUpstreamResponse
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, maxAPIResponseBytes+1))
	if err != nil || int64(len(body)) > maxAPIResponseBytes {
		return nil, policy.ErrUpstreamResponse
	}
	return body, nil
}

func (s *Service) scopedREST(ctx context.Context, base, token string, id int64, read policy.Read, redactor wire.Redactor) ([]byte, error) {
	segments := repositoryPath(id)
	if read.Operation == policy.RepositoryREADME {
		segments = append(segments, "readme")
	}
	body, err := s.scopedUpstream(ctx, base, token, http.MethodGet, segments, nil)
	if err != nil {
		return nil, err
	}
	if read.Operation == policy.RepositoryREADME {
		var readme struct {
			Name     string `json:"name"`
			Content  string `json:"content"`
			Encoding string `json:"encoding"`
			HTMLURL  string `json:"html_url"`
		}
		if strictjson.Unmarshal(body, &readme) != nil || readme.Encoding != "base64" {
			return nil, policy.ErrUpstreamResponse
		}
		decoded, err := base64.StdEncoding.DecodeString(readme.Content)
		if err != nil {
			return nil, policy.ErrUpstreamResponse
		}
		readme.Content = base64.StdEncoding.EncodeToString([]byte(redactor.String(string(decoded))))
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
