// Package githubactions models GitHub Actions rules that the fake GitHub
// servers in tests apply, so the lower test layers refuse what real GitHub
// refuses.
package githubactions

import (
	"net/http"
	"time"
)

// GitHub's limits on re-running a workflow run
// (https://docs.github.com/actions/managing-workflow-runs/re-running-workflows-and-jobs):
// a run can be re-run up to 30 days after it was created, and at most 50
// times.
const (
	RerunWindow = 30 * 24 * time.Hour
	MaxReruns   = 50
)

// Re-run refusal messages. The 30-day message is the one gh users report
// GitHub returning; the other two are assumed, not yet observed on real
// GitHub. The gateway never shows or matches GitHub's message.
const (
	RerunExpiredMessage     = "Unable to retry this workflow run because it was created over a month ago"
	RerunLimitMessage       = "Unable to retry this workflow run because it has been retried the maximum number of times"
	RerunInProgressMessage  = "This workflow is already running"
	rerunDocumentationURL   = "https://docs.github.com/rest/actions/workflow-runs#re-run-a-workflow"
	rerunRefusalHTTPStatus  = http.StatusForbidden
	rerunRefusalStatusField = "403"
)

// Run is what GitHub's re-run rules look at in a workflow run.
type Run struct {
	CreatedAt time.Time
	// Attempt is the run's run_attempt: 1 for a run never re-run.
	Attempt int
	// Status is the run's status ("completed", "in_progress", ...).
	Status string
}

// RerunRefusal returns the status and JSON body GitHub answers a re-run
// (POST .../actions/runs/{id}/rerun or rerun-failed-jobs) of run at now
// with, or ok false when GitHub accepts it (201). GitHub answers each
// refusal with 403 (as far as is known; the attempt-limit and in-progress
// answers are assumed, not yet observed).
func RerunRefusal(run Run, now time.Time) (status int, body map[string]any, ok bool) {
	var msg string
	switch {
	case run.Status != "" && run.Status != "completed":
		msg = RerunInProgressMessage
	case now.Sub(run.CreatedAt) > RerunWindow:
		msg = RerunExpiredMessage
	case run.Attempt > MaxReruns:
		msg = RerunLimitMessage
	default:
		return 0, nil, false
	}
	return rerunRefusalHTTPStatus, map[string]any{
		"message":           msg,
		"documentation_url": rerunDocumentationURL,
		"status":            rerunRefusalStatusField,
	}, true
}
