package github

import (
	"strings"
	"testing"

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
		{"remainder fills the transform buffer", strings.Repeat("a", 4095), api.CILogStopShortSource},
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
