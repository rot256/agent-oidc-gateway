package github

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

type zipEntrySpec struct {
	name    string
	content string
	stored  bool // stored instead of deflated
}

func buildOrderedStepZip(t *testing.T, entries []zipEntrySpec) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, ent := range entries {
		method := zip.Deflate
		if ent.stored {
			method = zip.Store
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: ent.name, Method: method})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, ent.content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func buildStepZip(t *testing.T, entries map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(w, content); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestCIStepLogsAndJobRunView(t *testing.T) {
	const repo = "acme/widgets"
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token)
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, readPairs(repo)...)
	id := githubrepo.ID(repo)

	zipAttempt1 := buildStepZip(t, map[string]string{
		"build  linux/1_Set up job.txt": "2024-02-01T00:01:01Z setup ok\n",
		"build  linux/2_Run tests.txt":  "2024-02-01T00:01:02Z FAIL matrix\n2024-02-01T00:01:03Z detail line\n",
		"lint/1_Run linter.txt":         "2024-02-01T00:01:00Z lint pass\n",
	})
	zipAttempt2 := buildStepZip(t, map[string]string{
		"build  linux/1_Set up job.txt": "2024-02-01T00:05:01Z attempt2 setup\n",
		"build  linux/2_Run tests.txt":  "2024-02-01T00:05:02Z attempt2 FAIL\n",
		"lint/1_Run linter.txt":         "2024-02-01T00:05:00Z attempt2 lint\n",
	})

	latestRunAttempt := 1
	attempt1Status := "completed"
	attempt2Status := "completed"
	jobStatus := "completed"
	headRepo := repo
	headRepoID := id
	activeZip1 := zipAttempt1
	activeZip2 := zipAttempt2
	artifactsCalls := 0
	prHeadID := id
	// annotationsRefusal makes GitHub refuse annotation reads with 403:
	// "forbidden" as for a token without Checks read, "rate_limited" as
	// for a primary rate limit (X-RateLimit-Remaining 0).
	annotationsRefusal := ""

	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		p := r.URL.Path
		switch p {
		case "/graphql":
			return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{
				"repository": map[string]any{"databaseId": id, "nameWithOwner": repo,
					"pullRequests": map[string]any{"nodes": []any{map[string]any{
						"number": 42, "headRefName": "main", "headRepository": map[string]any{"databaseId": prHeadID},
					}}},
				},
			}}), nil
		case concRepoPath + "/actions/jobs/202":
			return jsonResponse(r, http.StatusOK, map[string]any{
				"id": 202, "run_id": 100, "run_attempt": 1, "name": "build / linux", "status": jobStatus, "conclusion": "failure",
				"html_url": "https://github.com/acme/widgets/actions/runs/100/job/202",
				"steps": []any{
					map[string]any{"number": 2, "name": "Run tests", "status": "completed", "conclusion": "failure"},
					map[string]any{"number": 1, "name": "Set up job", "status": "completed", "conclusion": "success"},
				},
			}), nil
		case concRepoPath + "/actions/jobs/302":
			return jsonResponse(r, http.StatusOK, map[string]any{
				"id": 302, "run_id": 100, "run_attempt": 2, "name": "build / linux", "status": attempt2Status, "conclusion": "failure",
				"html_url": "https://github.com/acme/widgets/actions/runs/100/job/302",
				"steps": []any{
					map[string]any{"number": 2, "name": "Run tests", "status": "completed", "conclusion": "failure"},
					map[string]any{"number": 1, "name": "Set up job", "status": "completed", "conclusion": "success"},
				},
			}), nil
		case concRepoPath + "/actions/runs/100", concRepoPath + "/actions/runs/100/attempts/1", concRepoPath + "/actions/runs/100/attempts/2":
			attempt := latestRunAttempt
			rStatus := attempt1Status
			if latestRunAttempt == 2 {
				rStatus = attempt2Status
			}
			if strings.HasSuffix(p, "/attempts/1") {
				attempt = 1
				rStatus = attempt1Status
			} else if strings.HasSuffix(p, "/attempts/2") {
				attempt = 2
				rStatus = attempt2Status
			}
			return jsonResponse(r, http.StatusOK, map[string]any{
				"id": 100, "name": "CI", "display_title": "Test run",
				"workflow_id": 88, "run_number": 12, "run_attempt": attempt,
				"event": "push", "status": rStatus, "conclusion": "failure",
				"head_branch": "main", "head_sha": concHeadSHA,
				"html_url":        "https://github.com/acme/widgets/actions/runs/100",
				"created_at":      "2024-02-01T00:00:00Z",
				"updated_at":      "2024-02-01T00:03:00Z",
				"repository":      map[string]any{"id": id, "full_name": repo},
				"head_repository": map[string]any{"id": headRepoID, "full_name": headRepo},
				"pull_requests":   []any{},
			}), nil
		case concRepoPath + "/actions/workflows/88":
			return jsonResponse(r, http.StatusOK, map[string]any{"id": 88, "name": "CI Build", "path": ".github/workflows/ci.yml"}), nil
		case concRepoPath + "/actions/runs/100/attempts/1/jobs":
			return jsonResponse(r, http.StatusOK, map[string]any{
				"total_count": 2,
				"jobs": []any{
					map[string]any{
						"id": 201, "run_id": 100, "run_attempt": 1, "name": "lint", "status": "completed", "conclusion": "success",
						"html_url": "https://github.com/acme/widgets/actions/runs/100/job/201",
						"steps": []any{
							map[string]any{"number": 1, "name": "Run linter", "status": "completed", "conclusion": "success"},
						},
					},
					map[string]any{
						"id": 202, "run_id": 100, "run_attempt": 1, "name": "build / linux", "status": jobStatus, "conclusion": "failure",
						"html_url": "https://github.com/acme/widgets/actions/runs/100/job/202",
						"steps": []any{
							map[string]any{"number": 2, "name": "Run tests", "status": "completed", "conclusion": "failure"},
							map[string]any{"number": 1, "name": "Set up job", "status": "completed", "conclusion": "success"},
						},
					},
				},
			}), nil
		case concRepoPath + "/actions/runs/100/attempts/2/jobs":
			return jsonResponse(r, http.StatusOK, map[string]any{
				"total_count": 2,
				"jobs": []any{
					map[string]any{
						"id": 301, "run_id": 100, "run_attempt": 2, "name": "lint", "status": "completed", "conclusion": "success",
						"html_url": "https://github.com/acme/widgets/actions/runs/100/job/301",
						"steps": []any{
							map[string]any{"number": 1, "name": "Run linter", "status": "completed", "conclusion": "success"},
						},
					},
					map[string]any{
						"id": 302, "run_id": 100, "run_attempt": 2, "name": "build / linux", "status": attempt2Status, "conclusion": "failure",
						"html_url": "https://github.com/acme/widgets/actions/runs/100/job/302",
						"steps": []any{
							map[string]any{"number": 2, "name": "Run tests", "status": "completed", "conclusion": "failure"},
							map[string]any{"number": 1, "name": "Set up job", "status": "completed", "conclusion": "success"},
						},
					},
				},
			}), nil
		case concRepoPath + "/actions/runs/100/artifacts":
			artifactsCalls++
			return jsonResponse(r, http.StatusOK, map[string]any{"artifacts": []any{}}), nil
		case concRepoPath + "/check-runs/201/annotations", concRepoPath + "/check-runs/202/annotations",
			concRepoPath + "/check-runs/301/annotations", concRepoPath + "/check-runs/302/annotations":
			if annotationsRefusal != "" {
				resp := jsonResponse(r, http.StatusForbidden, map[string]any{"message": "refused"})
				if annotationsRefusal == "rate_limited" {
					resp.Header.Set("X-RateLimit-Remaining", "0")
				}
				return resp, nil
			}
			return jsonResponse(r, http.StatusOK, []any{}), nil
		case concRepoPath + "/actions/runs/100/attempts/1/logs":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/zip"}},
				Body:       io.NopCloser(bytes.NewReader(activeZip1)),
				Request:    r,
			}, nil
		case concRepoPath + "/actions/runs/100/attempts/2/logs":
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": {"application/zip"}},
				Body:       io.NopCloser(bytes.NewReader(activeZip2)),
				Request:    r,
			}, nil
		default:
			return jsonResponse(r, http.StatusNotFound, map[string]any{"message": "not found: " + p}), nil
		}
	})

	svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: upstream}))
	handler := mgr.AgentHandler(svc.AgentOperations())

	callHTTP := func(op string, in any) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+op, bytes.NewReader(raw))
		req.TLS = peer.TLS
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code, w.Body.Bytes()
	}

	// 1. Run --log-failed formats only failed steps with job\tstep\tline.
	code, body := callHTTP(api.CILog, api.CILogInput{Repo: repo, RunID: 100, FailedOnly: true, StepLogs: true})
	if code != http.StatusOK {
		t.Fatalf("run --log-failed HTTP %d: %s", code, body)
	}
	var res api.CILogResult
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	wantFailed := "build / linux\tRun tests\t2024-02-01T00:01:02Z FAIL matrix\nbuild / linux\tRun tests\t2024-02-01T00:01:03Z detail line\n"
	if res.Excerpt != wantFailed || res.Truncated {
		t.Fatalf("run --log-failed excerpt = %q (truncated=%v), want %q", res.Excerpt, res.Truncated, wantFailed)
	}

	// 2. Job --log pins the job's run_attempt (even when latest run has advanced to attempt 2),
	// and rejects mismatched explicit --attempt.
	latestRunAttempt = 2
	code, body = callHTTP(api.CILog, api.CILogInput{Repo: repo, JobID: 202, StepLogs: true})
	if code != http.StatusOK {
		t.Fatalf("job 202 --log while latest=2 HTTP %d: %s", code, body)
	}
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	wantJobAll1 := "build / linux\tSet up job\t2024-02-01T00:01:01Z setup ok\n" + wantFailed
	if res.Excerpt != wantJobAll1 || res.JobName != "build / linux" {
		t.Fatalf("job 202 (attempt 1) --log = %+v, want %q", res, wantJobAll1)
	}

	// Mismatched explicit attempt (job 202 is attempt 1, caller requests attempt 2) must fail.
	code, body = callHTTP(api.CILog, api.CILogInput{Repo: repo, JobID: 202, Attempt: 2, StepLogs: true})
	if code != http.StatusNotFound {
		t.Fatalf("mismatched job/attempt HTTP %d (%s), want 404", code, body)
	}

	// Latest run (attempt 2) without explicit --attempt fetches immutable /attempts/2/logs,
	// never mixing attempt 1 logs even with identical job names.
	code, body = callHTTP(api.CILog, api.CILogInput{Repo: repo, RunID: 100, FailedOnly: true, StepLogs: true})
	if code != http.StatusOK {
		t.Fatalf("run latest=2 --log-failed HTTP %d: %s", code, body)
	}
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	wantAttempt2Failed := "build / linux\tRun tests\t2024-02-01T00:05:02Z attempt2 FAIL\n"
	if res.Excerpt != wantAttempt2Failed {
		t.Fatalf("attempt 2 --log-failed = %q, want %q", res.Excerpt, wantAttempt2Failed)
	}

	// Job 302 with matching explicit --attempt 2 succeeds with attempt 2 logs.
	code, body = callHTTP(api.CILog, api.CILogInput{Repo: repo, JobID: 302, Attempt: 2, StepLogs: true})
	if code != http.StatusOK {
		t.Fatalf("job 302 --attempt 2 --log HTTP %d: %s", code, body)
	}
	if err := json.Unmarshal(body, &res); err != nil {
		t.Fatal(err)
	}
	wantJobAll2 := "build / linux\tSet up job\t2024-02-01T00:05:01Z attempt2 setup\n" + wantAttempt2Failed
	if res.Excerpt != wantJobAll2 {
		t.Fatalf("job 302 --log = %q, want %q", res.Excerpt, wantJobAll2)
	}
	latestRunAttempt = 1

	// 3. CIRunView by JobID and ExcludeArtifacts skip querying /artifacts.
	code, body = callHTTP(api.CIRunView, api.CIRunViewInput{Repo: repo, JobID: 202, IncludeDetails: true})
	if code != http.StatusOK {
		t.Fatalf("ci-run-view by job HTTP %d: %s", code, body)
	}
	var rv api.CIRunViewResult
	if err := json.Unmarshal(body, &rv); err != nil {
		t.Fatal(err)
	}
	if rv.Details == nil || rv.Details.PullRequest != 42 || rv.Run.ID != 100 || len(rv.Jobs) != 1 || rv.Jobs[0].ID != 202 || artifactsCalls != 0 {
		t.Fatalf("unexpected ci-run-view by job (artifactsCalls=%d): %+v", artifactsCalls, rv)
	}
	// A fork can have the same branch name. Do not display its PR.
	prHeadID = id + 1
	code, body = callHTTP(api.CIRunView, api.CIRunViewInput{Repo: repo, RunID: 100, IncludeDetails: true, ExcludeArtifacts: true})
	if code != http.StatusOK || artifactsCalls != 0 {
		t.Fatalf("ExcludeArtifacts ci-run-view HTTP %d (artifactsCalls=%d): %s", code, artifactsCalls, body)
	}

	var forkView api.CIRunViewResult
	if err := json.Unmarshal(body, &forkView); err != nil || forkView.Details == nil || forkView.Details.PullRequest != 0 {
		t.Fatalf("unexpected PR for fork: %s", body)
	}
	prHeadID = id

	// A 403 on annotations means no Checks read access: the view notes it,
	// like gh. A rate-limited 403 is not that; it fails as rate_limited.
	annotationsRefusal = "forbidden"
	code, body = callHTTP(api.CIRunView, api.CIRunViewInput{Repo: repo, RunID: 100, IncludeDetails: true, ExcludeArtifacts: true})
	rv = api.CIRunViewResult{}
	if err := json.Unmarshal(body, &rv); code != http.StatusOK || err != nil || rv.Details == nil || !rv.Details.AnnotationsForbidden {
		t.Fatalf("annotations 403 ci-run-view HTTP %d (%v): %s", code, err, body)
	}
	annotationsRefusal = "rate_limited"
	code, body = callHTTP(api.CIRunView, api.CIRunViewInput{Repo: repo, RunID: 100, IncludeDetails: true, ExcludeArtifacts: true})
	if code != http.StatusTooManyRequests || !strings.Contains(string(body), "rate_limited") {
		t.Fatalf("rate-limited annotations ci-run-view HTTP %d: %s", code, body)
	}
	annotationsRefusal = ""

	// 4. In-progress job and run return 409 job_in_progress / run_in_progress.
	jobStatus = "in_progress"
	code, body = callHTTP(api.CILog, api.CILogInput{Repo: repo, JobID: 202, StepLogs: true})
	if code != http.StatusConflict || !strings.Contains(string(body), "job_in_progress") {
		t.Fatalf("in-progress job: HTTP %d %s", code, body)
	}
	jobStatus = "completed"
	attempt1Status = "in_progress"
	code, body = callHTTP(api.CILog, api.CILogInput{Repo: repo, RunID: 100, FailedOnly: true, StepLogs: true})
	if code != http.StatusConflict || !strings.Contains(string(body), "run_in_progress") {
		t.Fatalf("in-progress run: HTTP %d %s", code, body)
	}
	attempt1Status = "completed"

	// 5. Fork-associated run is refused with 403 grant_missing.
	headRepo = "fork/widgets"
	headRepoID = githubrepo.ID(headRepo)
	code, body = callHTTP(api.CILog, api.CILogInput{Repo: repo, JobID: 202, StepLogs: true})
	if code != http.StatusForbidden || !strings.Contains(string(body), "grant_missing") {
		t.Fatalf("fork job step log: HTTP %d %s", code, body)
	}
	headRepo = repo
	headRepoID = id
}

func TestStepLogFilenameAnchoringAndBoundedMemory(t *testing.T) {
	fail := "failure"
	jobs := []api.CIJob{
		{
			ID: 1, Name: "build", Status: "completed", Conclusion: &fail,
			Steps: []api.CIStep{{Number: 1, Name: "Compile", Status: "completed", Conclusion: &fail}},
		},
		{
			ID: 2, Name: "pre-build", Status: "completed", Conclusion: &fail,
			Steps: []api.CIStep{{Number: 1, Name: "Generate", Status: "completed", Conclusion: &fail}},
		},
	}

	for _, order := range [][]zipEntrySpec{
		{
			{name: "pre-build/1_Generate.txt", content: "from pre-build\n"},
			{name: "build/1_Compile.txt", content: "from build\n"},
		},
		{
			{name: "build/1_Compile.txt", content: "from build\n"},
			{name: "pre-build/1_Generate.txt", content: "from pre-build\n"},
		},
	} {
		rawZip := buildOrderedStepZip(t, order)
		got, truncated, _, err := extractStepLogExcerpt(rawZip, jobs, false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes, noJobLogFetch(t))
		if err != nil || truncated {
			t.Fatalf("anchored match err=%v truncated=%v", err, truncated)
		}
		want := "build\tCompile\tfrom build\npre-build\tGenerate\tfrom pre-build\n"
		if got != want {
			t.Fatalf("anchored match got %q, want %q", got, want)
		}
	}

	// Bounded memory test: 100,000 3-byte lines ("x\n" / numbered tail) with a
	// 200-byte job+step prefix would allocate >20 MiB if all prefixed lines were
	// buffered before truncation. Verify TotalAlloc stays small and bounded.
	longJob := "job-" + strings.Repeat("J", 96)
	longStep := "step-" + strings.Repeat("S", 95)
	const lineCount = 100000
	var rawBuf strings.Builder
	rawBuf.Grow(lineCount*2 + 64)
	for range lineCount - 2 {
		rawBuf.WriteString("x\n")
	}
	rawBuf.WriteString("penultimate-marker-line\n")
	rawBuf.WriteString("final-marker-line\n")
	rawContent := rawBuf.String()

	rawZip := buildOrderedStepZip(t, []zipEntrySpec{
		// GitHub truncates the job name in entry names to 90 characters.
		{name: longJob[:90] + "/1_" + longStep + ".txt", content: rawContent},
	})
	memJobs := []api.CIJob{{
		ID: 10, Name: longJob, Status: "completed", Conclusion: &fail,
		Steps: []api.CIStep{{Number: 1, Name: longStep, Status: "completed", Conclusion: &fail}},
	}}

	const capBytes = 4096
	runtime.GC()
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	excerpt, truncated, _, err := extractStepLogExcerpt(rawZip, memJobs, false, DefaultMaxExpandedLogBytes, capBytes, noJobLogFetch(t))
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatalf("bounded memory extract: %v", err)
	}
	if !truncated || len(excerpt) > capBytes {
		t.Fatalf("expected truncated excerpt <= %d bytes, got truncated=%v len=%d", capBytes, truncated, len(excerpt))
	}
	if !strings.Contains(excerpt, "penultimate-marker-line") || !strings.HasSuffix(excerpt, longJob+"\t"+longStep+"\tfinal-marker-line\n") {
		t.Fatalf("unexpected bounded excerpt tail: %q", excerpt)
	}
	unboundedFormattedBytes := uint64(lineCount) * uint64(len(longJob)+len(longStep)+4)
	allocDelta := after.TotalAlloc - before.TotalAlloc
	// Unbounded formatting would allocate >20 MiB; streaming tail formatting only
	// allocates ~rawContent plus the fixed 8 KiB tail ring.
	if allocDelta > unboundedFormattedBytes/4 {
		t.Fatalf("step log formatting allocated %d bytes (unbounded formatted size %d bytes); expected bounded tail buffer",
			allocDelta, unboundedFormattedBytes)
	}
}
