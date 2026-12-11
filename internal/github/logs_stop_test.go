package github

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

// gh 2.107.0 reads each log through go-gh's sanitizer, which fails at an
// invalid UTF-8 byte: gh prints the logs before it, the part of its line
// before it, and exits with the sanitizer's error. Later logs are not
// printed.
func TestStepLogStopsAtInvalidUTF8(t *testing.T) {
	jobs := []api.CIJob{
		ciJob(1, "lint", "success", ciStep(1, "Lint", "success")),
		ciJob(2, "unit", "failure", ciStep(1, "Test", "failure")),
		ciJob(3, "e2e", "failure", ciStep(1, "E2E", "failure")),
	}
	for _, tc := range []struct {
		name, after string
		want        string
	}{
		{"short remainder", "after\n", api.CILogStopInvalidUTF8},
		// The remainder counts from the invalid byte on. A zip entry
		// reports its end with its last bytes, so gh's 4096-byte transform
		// buffer still holds a remainder of exactly 4096 bytes.
		{"remainder fills the transform buffer", strings.Repeat("a", 4095), api.CILogStopInvalidUTF8},
		{"remainder exceeds the transform buffer", strings.Repeat("a", 4096), api.CILogStopShortSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			archive := buildOrderedStepZip(t, []zipEntrySpec{
				{name: "0_lint.txt", content: "lint ok\n"},
				{name: "1_unit.txt", content: "first\n\x1b[31mbad \xff" + tc.after},
				{name: "2_e2e.txt", content: "never printed\n"},
			})
			got, truncated, stop, err := extractStepLogExcerpt(archive, jobs, false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes, noJobLogFetch(t))
			want := "lint\tUNKNOWN STEP\tlint ok\nunit\tUNKNOWN STEP\tfirst\nunit\tUNKNOWN STEP\t^[[31mbad \n"
			if err != nil || truncated || got != want || stop == nil || stop.Reason != tc.want {
				t.Fatalf("got %q, truncated %v, stop %+v, err %v; want %q and stop %q", got, truncated, stop, err, want, tc.want)
			}
		})
	}
}

// gh downloads the log of a job its archive has no file for only when it
// gets to that job: a failed download ends the output after the logs
// before it. GitHub's 404 is gh's "log not found: <job ID>"; failures
// that are not GitHub's fail the whole request.
func TestStepLogStopsAtFailedJobLog(t *testing.T) {
	jobs := []api.CIJob{
		ciJob(1, "lint", "success", ciStep(1, "Lint", "success")),
		ciJob(2, "unit", "failure", ciStep(1, "Test", "failure")),
		ciJob(3, "e2e", "failure", ciStep(1, "E2E", "failure")),
	}
	archive := buildOrderedStepZip(t, []zipEntrySpec{
		{name: "0_lint.txt", content: "lint ok\n"},
		{name: "2_e2e.txt", content: "never printed\n"},
	})
	for _, tc := range []struct {
		name string
		err  error
		want api.CILogStop
	}{
		{"not found", &APIError{StatusCode: http.StatusNotFound}, api.CILogStop{Reason: api.CILogStopLogNotFound, JobID: 2}},
		// gh follows the redirect to the log storage: its 404 is GitHub's.
		{"not found in storage", errLogStorageNotFound, api.CILogStop{Reason: api.CILogStopLogNotFound, JobID: 2}},
		{"gone from storage", errLogStorageMissing,
			api.CILogStop{Reason: api.CILogStopGatewayError, JobID: 2, Status: http.StatusGone, Code: errcode.UpstreamGone.String()}},
		{"server error", &APIError{StatusCode: http.StatusInternalServerError},
			api.CILogStop{Reason: api.CILogStopGatewayError, JobID: 2, Status: http.StatusBadGateway, Code: errcode.UpstreamUnavailable.String()}},
		{"rate limited", &APIError{StatusCode: http.StatusForbidden, RateLimited: true},
			api.CILogStop{Reason: api.CILogStopGatewayError, JobID: 2, Status: http.StatusTooManyRequests, Code: errcode.RateLimited.String()}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, truncated, stop, err := extractStepLogExcerpt(archive, jobs, false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes,
				func(int64) ([]byte, error) { return nil, tc.err })
			if want := "lint\tUNKNOWN STEP\tlint ok\n"; err != nil || truncated || got != want || stop == nil || *stop != tc.want {
				t.Fatalf("got %q, truncated %v, stop %+v, err %v; want %q and stop %+v", got, truncated, stop, err, want, tc.want)
			}
		})
	}

	if got, _, stop, err := extractStepLogExcerpt(archive, jobs, false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes,
		func(int64) ([]byte, error) { return nil, credservice.ErrAccessDenied }); !errors.Is(err, credservice.ErrAccessDenied) || got != "" || stop != nil {
		t.Fatalf("grant ended during the download: got %q, stop %+v, err %v; want ErrAccessDenied and nothing printed", got, stop, err)
	}
}
