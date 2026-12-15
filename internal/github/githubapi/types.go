// Package githubapi defines the typed agent GitHub wire contract.
package githubapi

import (
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

const (
	Prefix          = "/gw/v1/github/"
	PRCreate        = "pr-create"
	PRView          = "pr-view"
	PRList          = "pr-list"
	PRDiff          = "pr-diff"
	PREdit          = "pr-edit"
	PRComment       = "pr-comment"
	PRReview        = "pr-review"
	PRMerge         = "pr-merge"
	IssueView       = "issue-view"
	IssueList       = "issue-list"
	RepoView        = "repo-view"
	IssueCreate     = "issue-create"
	IssueComment    = "issue-comment"
	IssueSetState   = "issue-set-state"
	IssueEdit       = "issue-edit"
	CIRuns          = "ci-runs"
	CIRunView       = "ci-run-view"
	CILog           = "ci-log"
	CIRerun         = "ci-rerun"
	MaxRequestBytes = 256 << 10
	MaxResultBytes  = 1 << 20
)

type ViewInput struct {
	Repo            string `json:"repo"`
	Number          int    `json:"number"`
	IncludeComments bool   `json:"include_comments,omitzero"`
	// IncludeChecks asks for a pull request's statusCheckRollup. Without
	// it the result has none; GitHub serves checks only to credentials that
	// may read them.
	IncludeChecks bool `json:"include_checks,omitzero"`
	// OmitReviewRequests leaves a pull request's review requests out, for
	// reads that do not show them (pr checks, pr merge, pr view --json
	// without reviewRequests). gh selects review requests only for those
	// that show them, and GitHub refuses the team reviewers in them to a
	// classic token without the read:org scope.
	OmitReviewRequests bool `json:"omit_review_requests,omitzero"`
}

type PRCreateInput struct {
	Repo  string  `json:"repo"`
	Title string  `json:"title"`
	Body  *string `json:"body"`
	Head  string  `json:"head"`
	Base  string  `json:"base,omitempty"`
	Draft bool    `json:"draft,omitzero"`
	// Projects are the titles of projects to add the pull request to, as
	// gh's --project names them.
	Projects []string `json:"projects,omitempty"`
}

type PREditInput struct {
	Repo   string  `json:"repo"`
	Number int     `json:"number"`
	Title  *string `json:"title,omitzero"`
	Body   *string `json:"body,omitzero"`
	State  string  `json:"state,omitempty"`
	Draft  *bool   `json:"draft,omitzero"`
	// AddProjects and RemoveProjects are project titles, as gh's
	// --add-project and --remove-project name them.
	AddProjects    []string `json:"add_projects,omitempty"`
	RemoveProjects []string `json:"remove_projects,omitempty"`
}

type CommentInput struct {
	Repo   string `json:"repo"`
	Number int    `json:"number"`
	Body   string `json:"body"`
}

// Pull request review events accepted by pr-review.
const (
	PRReviewEventApprove        = "APPROVE"
	PRReviewEventComment        = "COMMENT"
	PRReviewEventRequestChanges = "REQUEST_CHANGES"
)

type PRReviewInput struct {
	Repo   string `json:"repo"`
	Number int    `json:"number"`
	Event  string `json:"event"`
	Body   string `json:"body,omitempty"`
}

type PRReviewResult struct {
	ID      int64  `json:"id"`
	State   string `json:"state"`
	HTMLURL string `json:"html_url"`
}

type PRMergeInput struct {
	Repo            string `json:"repo"`
	Number          int    `json:"number"`
	Method          string `json:"method"`
	ExpectedHeadSHA string `json:"expected_head_sha"`
}

type IssueCreateInput struct {
	Repo   string   `json:"repo"`
	Title  string   `json:"title"`
	Body   *string  `json:"body"`
	Labels []string `json:"labels,omitempty"`
	// Projects are the titles of projects to add the issue to, as gh's
	// --project names them.
	Projects []string `json:"projects,omitempty"`
}

// IssueEditInput edits the projects of an issue, as gh's issue edit
// --add-project and --remove-project do.
type IssueEditInput struct {
	Repo           string   `json:"repo"`
	Number         int      `json:"number"`
	AddProjects    []string `json:"add_projects,omitempty"`
	RemoveProjects []string `json:"remove_projects,omitempty"`
}

type IssueSetStateInput struct {
	Repo        string `json:"repo"`
	Number      int    `json:"number"`
	State       string `json:"state"`
	StateReason string `json:"state_reason,omitempty"`
}

type CIRunsInput struct {
	Repo     string `json:"repo"`
	Branch   string `json:"branch,omitempty"`
	Event    string `json:"event,omitempty"`
	Status   string `json:"status,omitempty"`
	Workflow string `json:"workflow,omitempty"`
	Actor    string `json:"actor,omitempty"`
	Created  string `json:"created,omitempty"`
	Commit   string `json:"commit,omitempty"`
	Limit    int    `json:"limit,omitzero"`
}

type CILogInput struct {
	Repo       string `json:"repo"`
	RunID      int64  `json:"run_id,omitzero"`
	JobID      int64  `json:"job_id,omitzero"`
	Attempt    int    `json:"attempt,omitzero"`
	FailedOnly bool   `json:"failed_only,omitzero"`
	StepLogs   bool   `json:"step_logs,omitzero"`
}

type CIRerunInput struct {
	Repo       string `json:"repo"`
	RunID      int64  `json:"run_id"`
	FailedOnly bool   `json:"failed_only,omitzero"`
}

// State outcomes describe whether a request wrote to GitHub.
const (
	StateChanged   = "changed"
	StateUnchanged = "unchanged"
	StateMerged    = "merged"
)

type PRMutationResult struct {
	Number  int    `json:"number"`
	Title   string `json:"title"`
	State   string `json:"state"`
	Draft   bool   `json:"draft"`
	HeadRef string `json:"head_ref"`
	HeadSHA string `json:"head_sha"`
	BaseRef string `json:"base_ref"`
	HTMLURL string `json:"html_url"`
	Outcome string `json:"outcome,omitempty"`
}

type IssueMutationResult struct {
	Number      int    `json:"number"`
	Title       string `json:"title"`
	State       string `json:"state"`
	StateReason string `json:"state_reason,omitempty"`
	HTMLURL     string `json:"html_url"`
	Outcome     string `json:"outcome,omitempty"`
}

type CommentResult struct {
	HTMLURL string `json:"html_url"`
}

type PRMergeResult struct {
	Merged bool   `json:"merged"`
	SHA    string `json:"sha"`
}

type CIRunItem struct {
	ID                int64   `json:"id"`
	Name              string  `json:"name"`
	DisplayTitle      string  `json:"display_title"`
	WorkflowName      string  `json:"workflow_name"`
	WorkflowID        int64   `json:"workflow_id"`
	Number            int64   `json:"number"`
	HeadCommitMessage string  `json:"head_commit_message"`
	Event             string  `json:"event"`
	Status            string  `json:"status"`
	Conclusion        string  `json:"conclusion"`
	HeadBranch        string  `json:"head_branch"`
	HeadSHA           string  `json:"head_sha"`
	HTMLURL           string  `json:"html_url"`
	CreatedAt         string  `json:"created_at"`
	UpdatedAt         string  `json:"updated_at"`
	StartedAt         *string `json:"started_at"`
}

type CIRunsResult struct {
	TotalCount int         `json:"total_count"`
	Runs       []CIRunItem `json:"runs"`
}

type CILogResult struct {
	RunID     int64  `json:"run_id,omitzero"`
	JobID     int64  `json:"job_id,omitzero"`
	JobName   string `json:"job_name,omitempty"`
	Excerpt   string `json:"excerpt"`
	Truncated bool   `json:"truncated"`
	// Stop, when set, is why gh stops part way through the log: it prints
	// Excerpt, then fails with the error Stop names.
	Stop *CILogStop `json:"stop,omitempty"`
}

// CILogStopReason classifies why a GitHub CI log stream stopped early.
type CILogStopReason string

// CILogStop is the error gh 2.107.0 `run view --log` fails with after
// printing the logs before it.
type CILogStop struct {
	Reason CILogStopReason `json:"reason"`
	// JobID is the job whose log download failed, for CILogStopLogNotFound
	// and CILogStopGatewayError.
	JobID int64 `json:"job_id,omitzero"`
	// Status and Code are Bxtion error for CILogStopGatewayError.
	Status int          `json:"status,omitzero"`
	Code   errcode.Code `json:"code,omitzero"`
	// RawCode preserves an unrecognized wire code from a newer server for
	// display when Code is zero.
	RawCode string `json:"-"`
	// RetryAfter is the wait in seconds GitHub asked for, for a
	// CILogStopGatewayError that is a rate limit.
	RetryAfter int `json:"retry_after,omitzero"`
}

// UnmarshalJSON decodes CILogStop leniently with respect to Code so an
// unrecognized error code from a newer server does not fail log decoding.
func (s *CILogStop) UnmarshalJSON(data []byte) error {
	var wire struct {
		Reason     CILogStopReason `json:"reason"`
		JobID      int64           `json:"job_id,omitzero"`
		Status     int             `json:"status,omitzero"`
		Code       string          `json:"code,omitempty"`
		RetryAfter int             `json:"retry_after,omitzero"`
	}
	if err := strictjson.Unmarshal(data, &wire); err != nil {
		return err
	}
	parsed, _ := errcode.Parse(wire.Code)
	*s = CILogStop{
		Reason:     wire.Reason,
		JobID:      wire.JobID,
		Status:     wire.Status,
		Code:       parsed,
		RawCode:    wire.Code,
		RetryAfter: wire.RetryAfter,
	}
	return nil
}

// CILogStop reasons.
const (
	// CILogStopInvalidUTF8: a log has an invalid UTF-8 sequence near its
	// end (gh: "invalid UTF-8 string").
	CILogStopInvalidUTF8 CILogStopReason = "invalid_utf8"
	// CILogStopShortSource: a log has an invalid UTF-8 sequence too far
	// from its end for gh's 4096-byte transform buffer: more than 4096
	// bytes from it on, or exactly 4096 when the log's source reports its
	// end only after its last bytes (ghtext.ReaderBytes) (gh: "transform:
	// short source buffer").
	CILogStopShortSource CILogStopReason = "short_source_buffer"
	// CILogStopLogNotFound: GitHub's API, or the log storage it redirects
	// to, answered 404 for the log of a job the run's log archive has no
	// file for (gh: "log not found: <job ID>").
	CILogStopLogNotFound CILogStopReason = "log_not_found"
	// CILogStopGatewayError: the log download of such a job failed
	// otherwise; Status and Code are Bxtion error for the failure.
	CILogStopGatewayError CILogStopReason = "gateway_error"
)

type CIRerunResult struct {
	RunID          int64 `json:"run_id"`
	RerunRequested bool  `json:"rerun_requested"`
}
