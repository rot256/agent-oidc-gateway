package github

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// noJobLogFetch fails the test if the extraction downloads a job log.
func noJobLogFetch(t *testing.T) func(int64) ([]byte, error) {
	return func(jobID int64) ([]byte, error) {
		t.Errorf("unexpected job log download for job %d", jobID)
		return nil, errors.New("unexpected job log download")
	}
}

func ciJob(id int64, name, conclusion string, steps ...api.CIStep) api.CIJob {
	return api.CIJob{ID: id, Name: name, Status: "completed", Conclusion: &conclusion, Steps: steps}
}

func ciStep(n int, name, conclusion string) api.CIStep {
	return api.CIStep{Number: n, Name: name, Status: "completed", Conclusion: &conclusion}
}

// GitHub logs start with a UTF-8 byte order mark.
const logBOM = "\uFEFF"

// GitHub drops a run's per-step log files about an hour after the run ends:
// the archive then holds only "<n>_<job>.txt" and "<job>/system.txt". Like
// gh 2.107.0, the whole job log is printed under "UNKNOWN STEP".
func TestStepLogAgedArchivePrintsWholeJobLogs(t *testing.T) {
	jobs := []api.CIJob{
		ciJob(1, "lint", "success", ciStep(1, "Set up job", "success"), ciStep(2, "Run linter", "success")),
		ciJob(2, "build / linux", "failure", ciStep(1, "Set up job", "success"), ciStep(2, "Run tests", "failure")),
		ciJob(3, "docs", "skipped"),
	}
	aged := buildOrderedStepZip(t, []zipEntrySpec{
		{name: "0_lint.txt", content: logBOM + "2024-02-01T00:01:00Z lint setup\r\n2024-02-01T00:01:01Z lint clean\r\n"},
		{name: "lint/system.txt", content: "2024-02-01T00:01:00Z system lint\n"},
		{name: "1_build  linux.txt", content: "2024-02-01T00:02:00Z build setup\n2024-02-01T00:02:01Z FAIL\n"},
		{name: "build  linux/system.txt", content: "2024-02-01T00:02:00Z system build\n"},
		{name: "2_docs.txt", content: "skipped job log\n"},
	})

	got, truncated, _, err := extractStepLogExcerpt(aged, jobs, false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes, noJobLogFetch(t))
	want := "lint\tUNKNOWN STEP\t" + logBOM + "2024-02-01T00:01:00Z lint setup\n" +
		"lint\tUNKNOWN STEP\t2024-02-01T00:01:01Z lint clean\n" +
		"build / linux\tUNKNOWN STEP\t2024-02-01T00:02:00Z build setup\n" +
		"build / linux\tUNKNOWN STEP\t2024-02-01T00:02:01Z FAIL\n"
	if err != nil || truncated || got != want {
		t.Fatalf("--log on an aged archive = %q, %v, %v; want %q", got, truncated, err, want)
	}

	// --log-failed prints the whole log of each failed job.
	got, _, _, err = extractStepLogExcerpt(aged, jobs, true, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes, noJobLogFetch(t))
	want = "build / linux\tUNKNOWN STEP\t2024-02-01T00:02:00Z build setup\n" +
		"build / linux\tUNKNOWN STEP\t2024-02-01T00:02:01Z FAIL\n"
	if err != nil || got != want {
		t.Fatalf("--log-failed on an aged archive = %q, %v; want %q", got, err, want)
	}

	// --job selects one job; the legacy "-<id>_<job>.txt" name also counts.
	legacy := buildOrderedStepZip(t, []zipEntrySpec{
		{name: "-2147483648_build  linux.txt", content: "legacy line\n"},
	})
	got, _, _, err = extractStepLogExcerpt(legacy, jobs[1:2], false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes, noJobLogFetch(t))
	if want := "build / linux\tUNKNOWN STEP\tlegacy line\n"; err != nil || got != want {
		t.Fatalf("--job on a legacy archive = %q, %v; want %q", got, err, want)
	}
}

// Each job is decided on its own: a job with any step file prints its step
// files only, a job without prints its whole log.
func TestStepLogMixedArchive(t *testing.T) {
	jobs := []api.CIJob{
		ciJob(1, "unit", "failure", ciStep(1, "Set up job", "success"), ciStep(2, "Run tests", "failure"), ciStep(3, "Upload", "failure")),
		ciJob(2, "e2e", "timed_out", ciStep(1, "Run e2e", "timed_out")),
		ciJob(3, "lint", "success", ciStep(1, "Lint", "failure")),
	}
	mixed := buildOrderedStepZip(t, []zipEntrySpec{
		{name: "0_unit.txt", content: "whole unit log\n"},
		{name: "unit/1_Set up job.txt", content: "unit setup\n"},
		{name: "unit/2_Run tests.txt", content: "unit FAIL\n"},
		{name: "1_e2e.txt", content: "whole e2e log\n"},
		{name: "2_lint.txt", content: "whole lint log\n"},
		{name: "lint/1_Lint.txt", content: "lint step\n"},
	})
	got, _, _, err := extractStepLogExcerpt(mixed, jobs, false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes, noJobLogFetch(t))
	want := "unit\tSet up job\tunit setup\nunit\tRun tests\tunit FAIL\ne2e\tUNKNOWN STEP\twhole e2e log\nlint\tLint\tlint step\n"
	if err != nil || got != want {
		t.Fatalf("--log on a mixed archive = %q, %v; want %q", got, err, want)
	}
	// With --log-failed, the failed "Upload" step has no file and is left
	// out, and the successful lint job is left out although a step failed.
	got, _, _, err = extractStepLogExcerpt(mixed, jobs, true, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes, noJobLogFetch(t))
	want = "unit\tRun tests\tunit FAIL\ne2e\tUNKNOWN STEP\twhole e2e log\n"
	if err != nil || got != want {
		t.Fatalf("--log-failed on a mixed archive = %q, %v; want %q", got, err, want)
	}
}

// Archive entry names drop "/" and ":" from the job name and truncate it to
// 90 UTF-16 code units, as gh 2.107.0 expects.
func TestStepLogJobFileNames(t *testing.T) {
	long := strings.Repeat("a", 89) + "\U0001F605tail"
	jobs := []api.CIJob{
		ciJob(1, "deploy: prod / eu", "success", ciStep(1, "Ship", "success")),
		ciJob(2, long, "success", ciStep(1, "Build", "success")),
	}
	archive := buildOrderedStepZip(t, []zipEntrySpec{
		{name: "deploy prod  eu/1_Ship.txt", content: "shipped\n"},
		// The 90th code unit is half of a surrogate pair.
		{name: "1_" + strings.Repeat("a", 89) + "\uFFFD.txt", content: "long job\n"},
	})
	got, _, _, err := extractStepLogExcerpt(archive, jobs, false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes, noJobLogFetch(t))
	want := "deploy: prod / eu\tShip\tshipped\n" + long + "\tUNKNOWN STEP\tlong job\n"
	if err != nil || got != want {
		t.Fatalf("sanitized names = %q, %v; want %q", got, err, want)
	}
}

// A job the archive has no file for is read from the job log API; more than
// 25 such jobs fail before any download, as in gh.
func TestStepLogMissingJobUsesJobLogAPI(t *testing.T) {
	jobs := []api.CIJob{
		ciJob(1, "present", "success", ciStep(1, "Build", "success")),
		ciJob(2, "absent", "failure", ciStep(1, "Build", "failure")),
	}
	archive := buildOrderedStepZip(t, []zipEntrySpec{{name: "0_present.txt", content: "present log\n"}})
	var fetched []int64
	fetch := func(id int64) ([]byte, error) {
		fetched = append(fetched, id)
		return []byte("api line 1\napi line 2"), nil
	}
	got, _, _, err := extractStepLogExcerpt(archive, jobs, false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes, fetch)
	want := "present\tUNKNOWN STEP\tpresent log\nabsent\tUNKNOWN STEP\tapi line 1\nabsent\tUNKNOWN STEP\tapi line 2\n"
	if err != nil || got != want || len(fetched) != 1 || fetched[0] != 2 {
		t.Fatalf("missing job = %q, %v (fetched %v); want %q from job 2", got, err, fetched, want)
	}

	fetchErr := errors.New("job log gone")
	if _, _, _, err := extractStepLogExcerpt(archive, jobs, false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes,
		func(int64) ([]byte, error) { return nil, fetchErr }); !errors.Is(err, fetchErr) {
		t.Fatalf("failed job log download = %v, want %v", err, fetchErr)
	}

	for _, n := range []int{25, 26} {
		many := make([]api.CIJob, n)
		for i := range many {
			many[i] = ciJob(int64(100+i), fmt.Sprintf("job%d", i), "failure")
		}
		fetched = nil
		_, _, _, err := extractStepLogExcerpt(archive, many, false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes, fetch)
		if n == 25 && (err != nil || len(fetched) != 25) {
			t.Fatalf("25 missing jobs = %v after %d downloads, want all downloaded", err, len(fetched))
		}
		if n == 26 && (!errors.Is(err, errTooManyJobLogs) || len(fetched) != 0) {
			t.Fatalf("26 missing jobs = %v after %d downloads, want errTooManyJobLogs before any", err, len(fetched))
		}
	}
}

// Through the agent API: an aged archive, a job read from the job log API
// (without credentials on the redirect) and the too_many_job_logs refusal.
func TestCIStepLogAgedArchiveOverHTTP(t *testing.T) {
	const repo = "acme/widgets"
	mgr := newLiveManager(t)
	peer, _ := enrolled.Request(t, mgr.AgentHandler(), enrolled.Origin, enrolled.Token, "agedlog")
	identity, err := mgr.Admit(peer)
	if err != nil {
		t.Fatal(err)
	}
	grantLive(t, mgr, identity, [2]string{"github:read", repo})
	repoJSON := map[string]any{"id": githubrepo.ID(repo), "full_name": repo}

	const marker = logBOM + "2024-02-01T00:01:00Z gw-canary-probe-42\n"
	aged := buildOrderedStepZip(t, []zipEntrySpec{
		{name: "0_probe.txt", content: marker},
		{name: "probe/system.txt", content: "system\n"},
	})
	jobCount := 1
	jobLogAuth := "unset"
	upstream := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		switch p := r.URL.Path; p {
		case concRepoPath + "/actions/runs/100":
			return jsonResponse(r, http.StatusOK, map[string]any{
				"id": 100, "name": "CI", "display_title": "Probe", "workflow_id": 88, "run_number": 12, "run_attempt": 1,
				"event": "push", "status": "completed", "conclusion": "success", "head_branch": "main", "head_sha": concHeadSHA,
				"html_url":   "https://github.com/acme/widgets/actions/runs/100",
				"created_at": "2024-02-01T00:00:00Z", "updated_at": "2024-02-01T00:03:00Z",
				"repository": repoJSON, "head_repository": repoJSON, "pull_requests": []any{},
			}), nil
		case concRepoPath + "/actions/runs/100/attempts/1/jobs":
			jobs := []any{map[string]any{
				"id": 200, "run_id": 100, "run_attempt": 1, "name": "probe", "status": "completed", "conclusion": "success",
				"html_url": "https://github.com/acme/widgets/actions/runs/100/job/200",
				"steps": []any{
					map[string]any{"number": 1, "name": "Set up job", "status": "completed", "conclusion": "success"},
					map[string]any{"number": 2, "name": "Print marker", "status": "completed", "conclusion": "success"},
				},
			}}
			for i := 1; i < jobCount; i++ {
				jobs = append(jobs, map[string]any{
					"id": 200 + i, "run_id": 100, "run_attempt": 1, "name": fmt.Sprintf("extra%d", i),
					"status": "completed", "conclusion": "success", "steps": []any{},
					"html_url": fmt.Sprintf("https://github.com/acme/widgets/actions/runs/100/job/%d", 200+i),
				})
			}
			return jsonResponse(r, http.StatusOK, map[string]any{"total_count": len(jobs), "jobs": jobs}), nil
		case concRepoPath + "/actions/runs/100/attempts/1/logs":
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/zip"}},
				Body: io.NopCloser(bytes.NewReader(aged)), Request: r}, nil
		case concRepoPath + "/actions/jobs/201/logs":
			return &http.Response{StatusCode: http.StatusFound, Header: http.Header{"Location": {"https://blobs.example.com/job-201.txt"}},
				Body: http.NoBody, Request: r}, nil
		case "/job-201.txt":
			jobLogAuth = r.Header.Get("Authorization")
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"text/plain"}},
				Body: io.NopCloser(strings.NewReader("extra job line\n")), Request: r}, nil
		default:
			return jsonResponse(r, http.StatusNotFound, map[string]any{"message": "not found: " + p}), nil
		}
	})
	svc := NewService(mgr, nil, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: upstream}))
	handler := mgr.AgentHandler(svc.AgentOperations())
	call := func(in api.CILogInput) (int, []byte) {
		t.Helper()
		raw, err := json.Marshal(in)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, enrolled.Origin+api.Prefix+api.CILog, bytes.NewReader(raw))
		req.TLS = peer.TLS
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w.Code, w.Body.Bytes()
	}

	var res api.CILogResult
	code, body := call(api.CILogInput{Repo: repo, RunID: 100, StepLogs: true})
	if code != http.StatusOK || json.Unmarshal(body, &res) != nil || res.Excerpt != "probe\tUNKNOWN STEP\t"+marker {
		t.Fatalf("aged run --log = HTTP %d %s", code, body)
	}

	jobCount = 2
	code, body = call(api.CILogInput{Repo: repo, RunID: 100, StepLogs: true})
	if code != http.StatusOK || json.Unmarshal(body, &res) != nil ||
		res.Excerpt != "probe\tUNKNOWN STEP\t"+marker+"extra1\tUNKNOWN STEP\textra job line\n" {
		t.Fatalf("run --log with a job missing from the archive = HTTP %d %s", code, body)
	}
	if jobLogAuth != "" {
		t.Fatalf("job log redirect carried Authorization %q", jobLogAuth)
	}

	jobCount = 27
	code, body = call(api.CILogInput{Repo: repo, RunID: 100, StepLogs: true})
	if code != http.StatusUnprocessableEntity || !strings.Contains(string(body), `"too_many_job_logs"`) {
		t.Fatalf("run --log with 26 jobs missing from the archive = HTTP %d %s, want 422 too_many_job_logs", code, body)
	}
}
