package github

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// blockingBody is a log download that stalls until its request ends.
type blockingBody struct {
	ctx     context.Context
	started func()
}

func (b *blockingBody) Read([]byte) (int, error) {
	if b.started != nil {
		b.started()
		b.started = nil
	}
	<-b.ctx.Done()
	return 0, b.ctx.Err()
}

func (b *blockingBody) Close() error { return nil }

// A job log the run archive has no file for is downloaded by itself. Only
// GitHub's failures end the logs as gh's apiLogFetcher would, with the logs
// before it printed: a download the agent abandons, or one the operation
// deadline cuts off, fails the whole request as an upstream error, and a log
// over the gateway's own size limit fails it as the gateway's limit.
func TestCIStepLogJobFetchFailuresThatAreNotGitHubs(t *testing.T) {
	const repo = "acme/widgets"
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "jobfetch")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{"github:read", repo})
	repoJSON := map[string]any{"id": githubrepo.ID(repo), "full_name": repo}
	// Job 201's whole-job file is in the archive; job 202 has none.
	archive := buildOrderedStepZip(t, []zipEntrySpec{{name: "0_lint.txt", content: "lint ok\n"}})

	for _, tc := range []struct {
		name string
		// jobLog is GitHub's answer for job 202's log; cancel ends the
		// agent's request.
		jobLog     func(r *http.Request, cancel context.CancelFunc) *http.Response
		ctx        func(context.Context) (context.Context, context.CancelFunc)
		limits     Option
		wantStatus int
		wantCode   string
	}{
		{
			name: "agent cancels mid-download",
			jobLog: func(r *http.Request, cancel context.CancelFunc) *http.Response {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}},
					Body: &blockingBody{ctx: r.Context(), started: cancel}, Request: r}
			},
			ctx:        context.WithCancel,
			wantStatus: http.StatusBadGateway, wantCode: "upstream_unavailable",
		},
		{
			name: "operation deadline mid-download",
			jobLog: func(r *http.Request, _ context.CancelFunc) *http.Response {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}},
					Body: &blockingBody{ctx: r.Context()}, Request: r}
			},
			ctx: func(ctx context.Context) (context.Context, context.CancelFunc) {
				return context.WithTimeout(ctx, 300*time.Millisecond)
			},
			wantStatus: http.StatusBadGateway, wantCode: "upstream_unavailable",
		},
		{
			name: "job log over the gateway's compressed limit",
			jobLog: func(r *http.Request, _ context.CancelFunc) *http.Response {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}},
					Body: io.NopCloser(strings.NewReader(strings.Repeat("x", 4096))), Request: r}
			},
			ctx:        context.WithCancel,
			limits:     WithLogLimits(int64(len(archive))+1024, 0, 0),
			wantStatus: http.StatusBadGateway, wantCode: "result_too_large",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := tc.ctx(t.Context())
			defer cancel()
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
					job := func(id int, name, conclusion string) map[string]any {
						return map[string]any{
							"id": id, "run_id": 100, "run_attempt": 1, "name": name, "status": "completed", "conclusion": conclusion,
							"html_url": "https://github.com/acme/widgets/actions/runs/100/job/" + name,
							"steps":    []any{map[string]any{"number": 1, "name": "Run", "status": "completed", "conclusion": conclusion}},
						}
					}
					return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 2, "jobs": []any{
						job(201, "lint", "success"), job(202, "unit", "failure"),
					}}), nil
				case concRepoPath + "/actions/runs/100/attempts/1/logs":
					return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/zip"}},
						Body: io.NopCloser(bytes.NewReader(archive)), Request: r}, nil
				case concRepoPath + "/actions/jobs/202/logs":
					return tc.jobLog(r, cancel), nil
				default:
					return jsonResponse(r, http.StatusNotFound, map[string]any{"message": "not found: " + p}), nil
				}
			})
			svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: upstream}), tc.limits)
			raw, err := json.Marshal(api.CILogInput{Repo: repo, RunID: 100, StepLogs: true})
			if err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequestWithContext(ctx, http.MethodPost, enrolled.Origin+api.Prefix+api.CILog, bytes.NewReader(raw))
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
