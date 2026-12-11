package main

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

// Regression: run view --json passed job and step timestamps through
// verbatim, while gh 2.107.0 decodes them into time.Time and marshals them
// again (checked against the gh oracle's run_view_json_all_16 case).
func TestRunViewJSONRemarshalsRESTTimes(t *testing.T) {
	ts := func(s string) *string { return &s }
	res := &githubapi.CIRunViewResult{
		Run: githubapi.CIRunItem{CreatedAt: "2020-01-20T17:42:00.000Z", UpdatedAt: "2020-01-20T09:43:00+00:00"},
		Jobs: []githubapi.CIJob{{
			StartedAt: ts("2020-01-20T09:42:40.000-08:00"), CompletedAt: ts("2020-01-20T17:43:01.250Z"),
			Steps: []githubapi.CIStep{{StartedAt: ts("2020-01-20T09:42:40.000-08:00"), CompletedAt: nil}},
		}},
	}
	out, err := renderRunViewJSON(res, []string{"createdAt", "updatedAt", "startedAt", "jobs"})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`"createdAt":"2020-01-20T17:42:00Z"`,
		`"updatedAt":"2020-01-20T09:43:00Z"`,
		`"startedAt":"0001-01-01T00:00:00Z"`,
		`"completedAt":"2020-01-20T17:43:01.25Z"`,
		`"startedAt":"2020-01-20T09:42:40-08:00"`,
		`"completedAt":"0001-01-01T00:00:00Z"`,
	} {
		if !strings.Contains(string(out), want) {
			t.Errorf("run view JSON lacks %s:\n%s", want, out)
		}
	}
	if _, err := renderRunViewJSON(&githubapi.CIRunViewResult{Run: githubapi.CIRunItem{CreatedAt: "yesterday"}}, []string{"createdAt"}); err == nil {
		t.Error("an unparsable timestamp rendered without error")
	}
}
