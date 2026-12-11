package github

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// Log downloads classify GitHub's refusals as the other REST calls do: a
// 403 that carries GitHub's rate limit headers is rate_limited, not
// upstream_forbidden. A failure of the storage GitHub redirects the
// download to (an expired signed URL answers 403) is not GitHub refusing
// the gateway's credential: it is a retryable upstream_unavailable, except
// that a storage 404 or 410 says the log is not there, which a retry does
// not change: upstream_gone.
func TestCILogDownloadRefusalsAreTyped(t *testing.T) {
	const repo = "acme/widgets"
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "logdownload")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{"github:read", repo})
	repoJSON := map[string]any{"id": githubrepo.ID(repo), "full_name": repo}
	refusal := map[string]any{"message": "refused"}

	withHeader := func(resp *http.Response, key, value string) *http.Response {
		resp.Header.Set(key, value)
		return resp
	}
	toStorage := func(r *http.Request) *http.Response {
		return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://blobs.example.com/logs.zip?sig=expired"}},
			Body: http.NoBody, Request: r}
	}
	for _, tc := range []struct {
		name       string
		archive    func(r *http.Request) *http.Response // GitHub's answer for the log archive
		storage    func(r *http.Request) *http.Response // the redirect target's answer
		wantStatus int
		wantCode   string
	}{
		{
			name: "API 403 primary rate limit",
			archive: func(r *http.Request) *http.Response {
				return withHeader(jsonResponse(r, http.StatusForbidden, refusal), "X-RateLimit-Remaining", "0")
			},
			wantStatus: http.StatusTooManyRequests, wantCode: "rate_limited",
		},
		{
			name: "API 403 secondary rate limit",
			archive: func(r *http.Request) *http.Response {
				return withHeader(jsonResponse(r, http.StatusForbidden, refusal), "Retry-After", "60")
			},
			wantStatus: http.StatusTooManyRequests, wantCode: "rate_limited",
		},
		{
			name:       "API 410 logs past retention",
			archive:    func(r *http.Request) *http.Response { return jsonResponse(r, http.StatusGone, refusal) },
			wantStatus: http.StatusGone, wantCode: "upstream_gone",
		},
		{
			name:       "API 403",
			archive:    func(r *http.Request) *http.Response { return jsonResponse(r, http.StatusForbidden, refusal) },
			wantStatus: http.StatusForbidden, wantCode: "upstream_forbidden",
		},
		{
			name:       "storage 403 expired signed URL",
			archive:    toStorage,
			storage:    func(r *http.Request) *http.Response { return jsonResponse(r, http.StatusForbidden, refusal) },
			wantStatus: http.StatusBadGateway, wantCode: "upstream_unavailable",
		},
		{
			name:       "storage 404",
			archive:    toStorage,
			storage:    func(r *http.Request) *http.Response { return jsonResponse(r, http.StatusNotFound, refusal) },
			wantStatus: http.StatusGone, wantCode: "upstream_gone",
		},
		{
			name:       "storage 410",
			archive:    toStorage,
			storage:    func(r *http.Request) *http.Response { return jsonResponse(r, http.StatusGone, refusal) },
			wantStatus: http.StatusGone, wantCode: "upstream_gone",
		},
		{
			name:       "storage 503",
			archive:    toStorage,
			storage:    func(r *http.Request) *http.Response { return jsonResponse(r, http.StatusServiceUnavailable, refusal) },
			wantStatus: http.StatusBadGateway, wantCode: "upstream_unavailable",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				switch p := r.URL.Path; p {
				case concRepoPath + "/actions/runs/100":
					return jsonResponse(r, http.StatusOK, map[string]any{
						"id": 100, "name": "CI", "display_title": "Probe", "workflow_id": 88, "run_number": 12, "run_attempt": 1,
						"event": "push", "status": "completed", "conclusion": "failure", "head_branch": "main", "head_sha": concHeadSHA,
						"html_url":   "https://github.com/acme/widgets/actions/runs/100",
						"created_at": "2024-02-01T00:00:00Z", "updated_at": "2024-02-01T00:03:00Z",
						"repository": repoJSON, "head_repository": repoJSON, "pull_requests": []any{},
					}), nil
				case concRepoPath + "/actions/runs/100/attempts/1/jobs":
					return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 1, "jobs": []any{map[string]any{
						"id": 200, "run_id": 100, "run_attempt": 1, "name": "probe", "status": "completed", "conclusion": "failure",
						"html_url": "https://github.com/acme/widgets/actions/runs/100/job/200",
						"steps":    []any{map[string]any{"number": 1, "name": "Run", "status": "completed", "conclusion": "failure"}},
					}}}), nil
				case concRepoPath + "/actions/runs/100/attempts/1/logs":
					return tc.archive(r), nil
				case "/logs.zip":
					if tc.storage == nil {
						t.Errorf("unexpected storage request")
					}
					return tc.storage(r), nil
				default:
					return jsonResponse(r, http.StatusNotFound, map[string]any{"message": "not found: " + p}), nil
				}
			})
			svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: upstream}))
			raw, err := json.Marshal(api.CILogInput{Repo: repo, RunID: 100, StepLogs: true})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+api.CILog, bytes.NewReader(raw))
			req.TLS = peer.TLS
			w := httptest.NewRecorder()
			mgr.AgentHandler(svc.AgentOperations()).ServeHTTP(w, req)
			var out struct{ Error struct{ Code string } }
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil || w.Code != tc.wantStatus || out.Error.Code != tc.wantCode {
				t.Fatalf("HTTP %d %s (%v), want %d %s", w.Code, w.Body.String(), err, tc.wantStatus, tc.wantCode)
			}
		})
	}
}
