package github

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

// ServeProxyMetadata admits only GET /repos/OWNER/REPO while the transport
// is being introduced. The upstream request uses the authorized repository
// ID and the existing GitHub service's grant and redirect checks.
func (s *Service) ServeProxyMetadata(w http.ResponseWriter, req *http.Request, identity credservice.Identity) {
	repo, ok := strings.CutPrefix(req.URL.Path, "/repos/")
	if !ok || req.Method != http.MethodGet || req.URL.RawPath != "" ||
		req.URL.RawQuery != "" || req.URL.ForceQuery || req.ContentLength != 0 || len(req.TransferEncoding) != 0 {
		wire.Reject(w, http.StatusForbidden, errcode.GithubProxyOperation, wire.ErrNotMapped.Error())
		return
	}
	ctx, end := credservice.WithOperation(req.Context())
	defer end()

	const op = "proxy_repo_metadata"
	r, err := s.authorizeRepositoryRead(ctx, identity, githubpolicy.PermContentsRead, op, repo, 0)
	if err != nil {
		var missing *credservice.MissingGrantError
		switch {
		case errors.Is(err, ErrInvalidInput):
			wire.Reject(w, http.StatusBadRequest, errcode.InvalidTarget, "Expected a GitHub repository owner and name.")
		case errors.As(err, &missing):
			wire.Reject(w, http.StatusForbidden, errcode.GrantMissing, "Missing GitHub Contents read grant.")
		default:
			wire.Reject(w, http.StatusForbidden, errcode.PermissionDenied, "GitHub repository access was refused.")
		}
		return
	}
	if err := credservice.AdmitAgentOperation(ctx, r.auth); err != nil {
		wire.Reject(w, http.StatusForbidden, errcode.PermissionDenied, "GitHub repository access was refused.")
		return
	}

	var raw rawAPIResponse
	status, err := s.doAPI(ctx, r.auth, op, http.MethodGet, repositoryPath(r.auth.RepoID),
		nil, nil, &raw, nil, "application/vnd.github+json", maxAPIResponseBytes, nil)
	if errors.Is(err, credservice.ErrAccessDenied) {
		wire.Reject(w, http.StatusForbidden, errcode.PermissionDenied, "GitHub repository access was refused.")
		return
	}
	var upstream struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	}
	if err != nil || status != http.StatusOK || json.Unmarshal(raw, &upstream) != nil ||
		upstream.ID != r.auth.RepoID || !strings.EqualFold(upstream.FullName, repo) {
		wire.Reject(w, http.StatusBadGateway, errcode.UpstreamError, "GitHub did not return the authorized repository.")
		return
	}
	if isAuthEnded(r.auth) {
		wire.Reject(w, http.StatusForbidden, errcode.PermissionDenied, "GitHub repository access was refused.")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write(raw)
}
