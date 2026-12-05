package github

import (
	"context"
	"errors"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// IssueViewArgs are the MCP arguments for issue_view (github:read).
type IssueViewArgs struct {
	SessionKey      string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo            string `json:"repo" jsonschema:"Repository in owner/repo form"`
	Number          int    `json:"number" jsonschema:"Issue number (positive integer)"`
	IncludeComments bool   `json:"include_comments,omitempty" jsonschema:"Also fetch issue comments (default false)"`
}

// PRViewArgs are the MCP arguments for pr_view (github:read).
type PRViewArgs struct {
	SessionKey      string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo            string `json:"repo" jsonschema:"Repository in owner/repo form"`
	Number          int    `json:"number" jsonschema:"Pull request number (positive integer)"`
	IncludeComments bool   `json:"include_comments,omitempty" jsonschema:"Also fetch pull request comments (default false)"`
}

// CIRunsArgs are the MCP arguments for ci_runs (github:read).
type CIRunsArgs struct {
	SessionKey string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo       string `json:"repo" jsonschema:"Repository in owner/repo form"`
	Branch     string `json:"branch,omitempty" jsonschema:"Optional branch name filter"`
	Event      string `json:"event,omitempty" jsonschema:"Optional workflow event filter (e.g. push, pull_request)"`
	Status     string `json:"status,omitempty" jsonschema:"Optional workflow run status filter"`
	PerPage    int    `json:"per_page,omitempty" jsonschema:"Maximum runs to return (1 to 100)"`
}

// CILogArgs are the MCP arguments for ci_log (github:read).
type CILogArgs struct {
	SessionKey string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo       string `json:"repo" jsonschema:"Repository in owner/repo form"`
	RunID      int64  `json:"run_id,omitempty" jsonschema:"Workflow run ID (positive integer; omit if job_id is set)"`
	JobID      int64  `json:"job_id,omitempty" jsonschema:"Workflow job ID (positive integer; omit if run_id is set)"`
}

// IssueCommentArgs are the MCP arguments for issue_comment (github:comment).
type IssueCommentArgs struct {
	SessionKey string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo       string `json:"repo" jsonschema:"Repository in owner/repo form"`
	Number     int    `json:"number" jsonschema:"Issue number (positive integer)"`
	Body       string `json:"body" jsonschema:"Comment body text"`
}

// IssueCreateArgs are the MCP arguments for issue_create (github:issue).
type IssueCreateArgs struct {
	SessionKey string   `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo       string   `json:"repo" jsonschema:"Repository in owner/repo form"`
	Title      string   `json:"title" jsonschema:"Issue title"`
	Body       string   `json:"body,omitempty" jsonschema:"Optional issue body"`
	Labels     []string `json:"labels,omitempty" jsonschema:"Optional label names"`
}

// IssueSetStateArgs are the MCP arguments for issue_set_state (github:issue).
type IssueSetStateArgs struct {
	SessionKey  string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo        string `json:"repo" jsonschema:"Repository in owner/repo form"`
	Number      int    `json:"number" jsonschema:"Issue number (positive integer)"`
	State       string `json:"state" jsonschema:"Target state: open or closed"`
	StateReason string `json:"state_reason,omitempty" jsonschema:"Optional state reason: completed, not_planned, or reopened"`
}

// PRCreateArgs are the MCP arguments for pr_create (github:pr).
type PRCreateArgs struct {
	SessionKey string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo       string `json:"repo" jsonschema:"Repository in owner/repo form"`
	Title      string `json:"title" jsonschema:"Pull request title"`
	Body       string `json:"body,omitempty" jsonschema:"Optional pull request body"`
	Head       string `json:"head" jsonschema:"Head branch under your session prefix agent/<session-id>/..."`
	Base       string `json:"base,omitempty" jsonschema:"Base branch (must match the repository default branch; defaults to it when omitted)"`
	Draft      bool   `json:"draft,omitempty" jsonschema:"Create as a draft pull request"`
}

// PREditArgs are the MCP arguments for pr_edit (github:pr).
type PREditArgs struct {
	SessionKey string  `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo       string  `json:"repo" jsonschema:"Repository in owner/repo form"`
	Number     int     `json:"number" jsonschema:"Pull request number created by this session"`
	Title      *string `json:"title,omitempty" jsonschema:"Updated pull request title"`
	Body       *string `json:"body,omitempty" jsonschema:"Updated pull request body"`
	State      string  `json:"state,omitempty" jsonschema:"Updated state: open or closed"`
}

// PRCommentArgs are the MCP arguments for pr_comment (github:pr).
type PRCommentArgs struct {
	SessionKey string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo       string `json:"repo" jsonschema:"Repository in owner/repo form"`
	Number     int    `json:"number" jsonschema:"Pull request number created by this session"`
	Body       string `json:"body" jsonschema:"Comment body text"`
}

// PRMergeArgs are the MCP arguments for pr_merge (github:merge).
type PRMergeArgs struct {
	SessionKey      string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo            string `json:"repo" jsonschema:"Repository in owner/repo form"`
	Number          int    `json:"number" jsonschema:"Pull request number (positive integer)"`
	Method          string `json:"method" jsonschema:"Merge method: merge, squash, or rebase"`
	ExpectedHeadSHA string `json:"expected_head_sha" jsonschema:"Expected head commit SHA (40- or 64-char hex); merge fails if the PR head moved"`
}

// CIRerunArgs are the MCP arguments for ci_rerun (github:ci-rerun).
type CIRerunArgs struct {
	SessionKey string `json:"session_key" jsonschema:"Your session key (gws_...)"`
	Repo       string `json:"repo" jsonschema:"Repository in owner/repo form"`
	RunID      int64  `json:"run_id" jsonschema:"Workflow run ID (positive integer)"`
}

// RegisterTools registers the typed GitHub MCP tools backed by gh on srv; it
// registers nothing if gh is nil. mapErr maps a tool error to the error the
// agent sees, and clientName names the calling client of a tool request.
func RegisterTools(srv *mcp.Server, gh *Service, mapErr func(error) error, clientName func(ctx context.Context, req *mcp.CallToolRequest) string) {
	if gh == nil {
		return
	}
	withClient := func(ctx context.Context, req *mcp.CallToolRequest) context.Context {
		return WithClientName(ctx, clientName(ctx, req))
	}

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "issue_view",
		Description: "Read a GitHub issue (and optionally its comments) with author and author_association per item. Requires github:read.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in IssueViewArgs) (*mcp.CallToolResult, IssueViewResult, error) {
		res, err := gh.IssueView(withClient(ctx, req), IssueViewInput{
			SessionKey:      in.SessionKey,
			Repo:            in.Repo,
			Number:          in.Number,
			IncludeComments: in.IncludeComments,
		})
		if err != nil {
			return nil, IssueViewResult{}, mapErr(err)
		}
		return nil, *res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "pr_view",
		Description: "Read a GitHub pull request (and optionally its comments) with author and author_association per item. Requires github:read.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in PRViewArgs) (*mcp.CallToolResult, PRViewResult, error) {
		res, err := gh.PRView(withClient(ctx, req), PRViewInput{
			SessionKey:      in.SessionKey,
			Repo:            in.Repo,
			Number:          in.Number,
			IncludeComments: in.IncludeComments,
		})
		if err != nil {
			return nil, PRViewResult{}, mapErr(err)
		}
		return nil, *res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "ci_runs",
		Description: "List GitHub Actions workflow runs for a repository with author and author_association per run. Requires github:read.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in CIRunsArgs) (*mcp.CallToolResult, CIRunsResult, error) {
		res, err := gh.CIRuns(withClient(ctx, req), CIRunsInput{
			SessionKey: in.SessionKey,
			Repo:       in.Repo,
			Branch:     in.Branch,
			Event:      in.Event,
			Status:     in.Status,
			PerPage:    in.PerPage,
		})
		if err != nil {
			return nil, CIRunsResult{}, mapErr(err)
		}
		return nil, *res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "ci_log",
		Description: "Fetch a bounded failed-job excerpt of a GitHub Actions workflow run or job log server-side. Requires github:read.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in CILogArgs) (*mcp.CallToolResult, CILogResult, error) {
		res, err := gh.CILog(withClient(ctx, req), CILogInput{
			SessionKey: in.SessionKey,
			Repo:       in.Repo,
			RunID:      in.RunID,
			JobID:      in.JobID,
		})
		if err != nil {
			return nil, CILogResult{}, mapErr(err)
		}
		return nil, *res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "issue_comment",
		Description: "Post a comment on a GitHub issue (refuses pull requests). Requires github:comment.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in IssueCommentArgs) (*mcp.CallToolResult, CommentResult, error) {
		res, err := gh.IssueComment(withClient(ctx, req), IssueCommentInput{
			SessionKey: in.SessionKey,
			Repo:       in.Repo,
			Number:     in.Number,
			Body:       in.Body,
		})
		if err != nil {
			return nil, CommentResult{}, mapErr(err)
		}
		return nil, *res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "issue_create",
		Description: "Create a new GitHub issue. Requires github:issue.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in IssueCreateArgs) (*mcp.CallToolResult, IssueMutationResult, error) {
		res, err := gh.IssueCreate(withClient(ctx, req), IssueCreateInput{
			SessionKey: in.SessionKey,
			Repo:       in.Repo,
			Title:      in.Title,
			Body:       in.Body,
			Labels:     in.Labels,
		})
		if err != nil {
			return nil, IssueMutationResult{}, mapErr(err)
		}
		return nil, *res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "issue_set_state",
		Description: "Set the state (open or closed) of a GitHub issue. Requires github:issue.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in IssueSetStateArgs) (*mcp.CallToolResult, IssueMutationResult, error) {
		res, err := gh.IssueSetState(withClient(ctx, req), IssueSetStateInput{
			SessionKey:  in.SessionKey,
			Repo:        in.Repo,
			Number:      in.Number,
			State:       in.State,
			StateReason: in.StateReason,
		})
		if err != nil {
			return nil, IssueMutationResult{}, mapErr(err)
		}
		return nil, *res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "pr_create",
		Description: "Create a pull request from a branch under your session prefix (agent/<session-id>/...) against the repository's default branch. Requires github:pr.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in PRCreateArgs) (*mcp.CallToolResult, PRMutationResult, error) {
		res, err := gh.PRCreate(withClient(ctx, req), PRCreateInput{
			SessionKey: in.SessionKey,
			Repo:       in.Repo,
			Title:      in.Title,
			Body:       in.Body,
			Head:       in.Head,
			Base:       in.Base,
			Draft:      in.Draft,
		})
		if err != nil {
			return nil, PRMutationResult{}, mapErr(err)
		}
		return nil, *res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "pr_edit",
		Description: "Edit title, body, or state of a pull request created by this session. Requires github:pr.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in PREditArgs) (*mcp.CallToolResult, PRMutationResult, error) {
		res, err := gh.PREdit(withClient(ctx, req), PREditInput{
			SessionKey: in.SessionKey,
			Repo:       in.Repo,
			Number:     in.Number,
			Title:      in.Title,
			Body:       in.Body,
			State:      in.State,
		})
		if err != nil {
			return nil, PRMutationResult{}, mapErr(err)
		}
		return nil, *res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "pr_comment",
		Description: "Post a comment on a pull request created by this session. Requires github:pr.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in PRCommentArgs) (*mcp.CallToolResult, CommentResult, error) {
		res, err := gh.PRComment(withClient(ctx, req), PRCommentInput{
			SessionKey: in.SessionKey,
			Repo:       in.Repo,
			Number:     in.Number,
			Body:       in.Body,
		})
		if err != nil {
			return nil, CommentResult{}, mapErr(err)
		}
		return nil, *res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "pr_merge",
		Description: "Merge a pull request within the grant's target (repo, base branch, or PR number), failing if the head moved past expected_head_sha. Requires github:merge.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in PRMergeArgs) (*mcp.CallToolResult, PRMergeResult, error) {
		res, err := gh.PRMerge(withClient(ctx, req), PRMergeInput{
			SessionKey:      in.SessionKey,
			Repo:            in.Repo,
			Number:          in.Number,
			Method:          in.Method,
			ExpectedHeadSHA: in.ExpectedHeadSHA,
		})
		if err != nil {
			return nil, PRMergeResult{}, mapErr(err)
		}
		return nil, *res, nil
	})

	mcp.AddTool(srv, &mcp.Tool{
		Name:        "ci_rerun",
		Description: "Re-run a GitHub Actions workflow run within the grant's target (never workflow_dispatch, schedule, release, or tag runs). Requires github:ci-rerun.",
	}, func(ctx context.Context, req *mcp.CallToolRequest, in CIRerunArgs) (*mcp.CallToolResult, CIRerunResult, error) {
		res, err := gh.CIRerun(withClient(ctx, req), CIRerunInput{
			SessionKey: in.SessionKey,
			Repo:       in.Repo,
			RunID:      in.RunID,
		})
		if err != nil {
			return nil, CIRerunResult{}, mapErr(err)
		}
		return nil, *res, nil
	})
}

// MapToolError maps the GitHub backend's ErrRedirectBlocked and ErrUpstream
// errors to the error an MCP tool returns: both become "upstream_error",
// except that bounded size-limit messages wrapped in ErrUpstream pass
// through. It reports ok false for any other error, which the caller maps
// itself; generic *url.Error transport failures stay with the caller. The
// mapped error comes first on purpose, mirroring the caller's
// `if mapped, ok := ...; ok` use.
func MapToolError(err error) (mapped error, ok bool) {
	switch {
	case errors.Is(err, ErrRedirectBlocked):
		return errors.New("upstream_error"), true
	case errors.Is(err, ErrUpstream):
		// Preserve safe bounded size-limit messages; map raw transport errors to upstream_error.
		if strings.Contains(err.Error(), "exceeds") {
			return err, true
		}
		return errors.New("upstream_error"), true
	}
	return nil, false
}
