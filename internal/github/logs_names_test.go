package github

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// gh 2.107.0 reads job and step names through its sanitizing API
// transport, then looks for the archive files named after them and prints
// them before each line. A job name with ESC or a C1 control therefore
// matches no archive file, so gh downloads that job's log; backspace and
// form feed reach the output as they are.
func TestCIStepLogNamesAsGHReadsThem(t *testing.T) {
	const repo = "acme/widgets"
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "lognames")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{"github:read", repo})
	repoJSON := map[string]any{"id": githubrepo.ID(repo), "full_name": repo}

	const lint, unit = "lint\x1b[1m\u009b", "unit\f\b"
	archive := buildOrderedStepZip(t, []zipEntrySpec{
		{name: "0_" + lint + ".txt", content: "archived lint log\n"},
		{name: lint + "/1_Lint.txt", content: "archived lint step\n"},
		{name: "1_" + unit + ".txt", content: "whole unit log\n"},
		{name: unit + "/1_Set up job.txt", content: "set up\n"},
		{name: unit + "/2_Run tests.txt", content: "tests\n"},
	})
	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch p := r.URL.Path; p {
		case concRepoPath + "/actions/runs/100":
			return jsonResponse(r, http.StatusOK, map[string]any{
				"id": 100, "name": "CI", "display_title": "Names", "workflow_id": 88, "run_number": 12, "run_attempt": 1,
				"event": "push", "status": "completed", "conclusion": "failure", "head_branch": "main", "head_sha": concHeadSHA,
				"html_url":   "https://github.com/acme/widgets/actions/runs/100",
				"created_at": "2024-02-01T00:00:00Z", "updated_at": "2024-02-01T00:03:00Z",
				"repository": repoJSON, "head_repository": repoJSON, "pull_requests": []any{},
			}), nil
		case concRepoPath + "/actions/runs/100/attempts/1/jobs":
			step := func(n int, name string) map[string]any {
				return map[string]any{"number": n, "name": name, "status": "completed", "conclusion": "success"}
			}
			return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 2, "jobs": []any{
				map[string]any{"id": 201, "run_id": 100, "run_attempt": 1, "name": lint, "status": "completed", "conclusion": "success",
					"html_url": "https://github.com/acme/widgets/actions/runs/100/job/201", "steps": []any{step(1, "Lint")}},
				map[string]any{"id": 202, "run_id": 100, "run_attempt": 1, "name": unit, "status": "completed", "conclusion": "success",
					"html_url": "https://github.com/acme/widgets/actions/runs/100/job/202",
					"steps":    []any{step(1, `Set up \u001b job`), step(2, "Run\x1b tests\u0085")}},
			}}), nil
		case concRepoPath + "/actions/runs/100/attempts/1/logs":
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/zip"}},
				Body: io.NopCloser(bytes.NewReader(archive)), Request: r}, nil
		case concRepoPath + "/actions/jobs/201/logs":
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}},
				Body: io.NopCloser(strings.NewReader("downloaded lint log\n")), Request: r}, nil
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

	var res api.CILogResult
	want := "lint^[[1m^[\tUNKNOWN STEP\tdownloaded lint log\n" +
		"unit\f\b\tSet up \\^[ job\tset up\n" +
		"unit\f\b\tRun^[ tests^E\ttests\n"
	if w.Code != http.StatusOK || json.Unmarshal(w.Body.Bytes(), &res) != nil || res.Excerpt != want {
		t.Fatalf("run --log = HTTP %d %s\nwant excerpt %q", w.Code, w.Body.Bytes(), want)
	}
}
