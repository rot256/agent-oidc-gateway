package github

import (
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"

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
		// The remainder counts from the invalid byte on. This deflated
		// entry reports its end with its last bytes, so gh's 4096-byte
		// transform buffer still holds a remainder of exactly 4096 bytes.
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

// Whether gh's transform buffer holds a remainder of exactly 4096 bytes
// from the invalid byte on depends on how the log's source reports its
// end (ghtext.ReaderBytes): a deflated zip entry with its last bytes,
// unless its output was all returned before its final block ended (here:
// a size that is a multiple of compress/flate's 32 KiB window); a stored
// entry only after them; a job log from GitHub's log storage (HTTP/1.1
// with a Content-Length) with them.
func TestStepLogInvalidUTF8RemainderBySource(t *testing.T) {
	jobs := []api.CIJob{ciJob(2, "unit", "failure", ciStep(1, "Test", "failure"))}
	// log is size bytes of lines, the last starting with "bad " and
	// ending rest bytes from the end with an invalid byte on.
	log := func(size, rest int) string {
		tail := "bad \xff" + strings.Repeat("a", rest-1)
		var b strings.Builder
		for b.Len() < size-len(tail)-80 {
			b.WriteString(strings.Repeat("v", 79) + "\n")
		}
		b.WriteString(strings.Repeat("w", size-len(tail)-b.Len()-1) + "\n")
		b.WriteString(tail)
		if b.Len() != size {
			t.Fatalf("log size %d, want %d", b.Len(), size)
		}
		return b.String()
	}
	for _, tc := range []struct {
		name      string
		size      int
		rest      int
		stored    bool
		apiJobLog bool
		want      string
	}{
		{"deflated", 9000, 4096, false, false, api.CILogStopInvalidUTF8},
		{"deflated, window multiple", 32768, 4096, false, false, api.CILogStopShortSource},
		{"deflated, window multiple, shorter remainder", 32768, 4095, false, false, api.CILogStopInvalidUTF8},
		{"stored", 9000, 4096, true, false, api.CILogStopShortSource},
		{"stored, shorter remainder", 9000, 4095, true, false, api.CILogStopInvalidUTF8},
		{"job log from the log storage", 9000, 4096, false, true, api.CILogStopInvalidUTF8},
		{"job log from the log storage, longer remainder", 9000, 4097, false, true, api.CILogStopShortSource},
	} {
		t.Run(tc.name, func(t *testing.T) {
			content := log(tc.size, tc.rest)
			var entries []zipEntrySpec
			fetch := noJobLogFetch(t)
			if tc.apiJobLog {
				entries = []zipEntrySpec{{name: "unit/system.txt", content: "system\n"}}
				fetch = func(int64) ([]byte, error) { return []byte(content), nil }
			} else {
				entries = []zipEntrySpec{{name: "0_unit.txt", content: content, stored: tc.stored}}
			}
			archive := buildOrderedStepZip(t, entries)
			got, _, stop, err := extractStepLogExcerpt(archive, jobs, false, DefaultMaxExpandedLogBytes, DefaultMaxStepLogExcerptBytes, fetch)
			if err != nil || !strings.HasSuffix(got, "unit\tUNKNOWN STEP\tbad \n") || stop == nil || stop.Reason != tc.want {
				t.Fatalf("got ...%q, stop %+v, err %v; want stop %q", got[max(0, len(got)-40):], stop, err, tc.want)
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
		{"rate limited", &APIError{StatusCode: http.StatusForbidden, RateLimited: true, RetryAfter: 42 * time.Second},
			api.CILogStop{Reason: api.CILogStopGatewayError, JobID: 2, Status: http.StatusTooManyRequests, Code: errcode.RateLimited.String(), RetryAfter: 42}},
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
