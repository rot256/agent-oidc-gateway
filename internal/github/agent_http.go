package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/logscrub"
)

// AgentOperations is the gateway's exact GitHub route allowlist. Identity is
// supplied only by the agent listener, never deserialized from a request.
func (s *Service) AgentOperations() map[string]credservice.AgentOperation {
	return map[string]credservice.AgentOperation{
		api.Prefix + api.PRCreate: agentOperation("github:pr", "Supply a title, body, and a head branch in your branch prefix.",
			func(i api.PRCreateInput) string { return i.Repo + "@" + i.Head },
			func(ctx context.Context, id credservice.Identity, i api.PRCreateInput) (*api.PRMutationResult, error) {
				if i.Body == nil || !validTitle(i.Title) {
					return nil, ErrInvalidInput
				}
				out, err := s.PRCreate(ctx, PRCreateInput{Identity: id, Repo: i.Repo, Title: i.Title, Body: *i.Body, Head: i.Head, Base: i.Base, Draft: i.Draft})
				if err == nil && (out.Number <= 0 || out.HTMLURL == "") {
					return nil, ErrUpstream
				}
				return out, err
			}),
		api.Prefix + api.PRView: agentOperation("github:read", "Supply a repository and a positive pull request number.", viewTarget,
			func(ctx context.Context, id credservice.Identity, i api.ViewInput) (*api.PRViewResult, error) {
				return s.PRView(ctx, PRViewInput{Identity: id, Repo: i.Repo, Number: i.Number, IncludeComments: i.IncludeComments})
			}),
		api.Prefix + api.PRList: agentOperation("github:read", "Supply a repository, valid pull request filters and a limit of at most 100.",
			func(i api.PRListInput) string { return branchTarget(i.Repo, i.Head) }, s.PRList),
		api.Prefix + api.PRDiff: agentOperation("github:read", "Supply a repository and a positive pull request number.",
			func(i api.PRDiffInput) string { return numberedTarget(i.Repo, i.Number) }, s.PRDiff),
		api.Prefix + api.PREdit: agentOperation("github:pr", "Supply a pull request number and a title or body change, a new state, or a draft status.",
			func(i api.PREditInput) string { return numberedTarget(i.Repo, i.Number) },
			func(ctx context.Context, id credservice.Identity, i api.PREditInput) (*api.PRMutationResult, error) {
				if i.Title != nil && !validTitle(*i.Title) || i.State != "" && (i.Title != nil || i.Body != nil) || !validNumber(i.Number) {
					return nil, ErrInvalidInput
				}
				out, err := s.PREdit(ctx, PREditInput{Identity: id, Repo: i.Repo, Number: i.Number, Title: i.Title, Body: i.Body, State: i.State, Draft: i.Draft})
				if err == nil && out.State == "" {
					return nil, ownedPRDenied(i.Number)
				}
				return out, err
			}),
		api.Prefix + api.PRComment: agentOperation("github:pr", "Supply a pull request number and a nonempty comment body.", commentTarget,
			func(ctx context.Context, id credservice.Identity, i api.CommentInput) (*api.CommentResult, error) {
				if !validNumber(i.Number) {
					return nil, ErrInvalidInput
				}
				return commentResponse(s.PRComment(ctx, PRCommentInput{Identity: id, Repo: i.Repo, Number: i.Number, Body: i.Body}))
			}),
		api.Prefix + api.PRMerge: agentOperation("github:pr", "Supply a pull request number, a merge method, and the reviewed head SHA.",
			func(i api.PRMergeInput) string { return numberedTarget(i.Repo, i.Number) },
			func(ctx context.Context, id credservice.Identity, i api.PRMergeInput) (*api.PRMergeResult, error) {
				return s.PRMerge(ctx, PRMergeInput{Identity: id, Repo: i.Repo, Number: i.Number, Method: i.Method, ExpectedHeadSHA: i.ExpectedHeadSHA})
			}),
		api.Prefix + api.IssueView: agentOperation("github:read", "Supply a repository and a positive issue number.", viewTarget,
			func(ctx context.Context, id credservice.Identity, i api.ViewInput) (*api.IssueViewResult, error) {
				return s.IssueView(ctx, IssueViewInput{Identity: id, Repo: i.Repo, Number: i.Number, IncludeComments: i.IncludeComments})
			}),
		api.Prefix + api.IssueList: agentOperation("github:read", "Supply a repository, valid issue filters and a limit of at most 100.",
			func(i api.IssueListInput) string { return i.Repo }, s.IssueList),
		api.Prefix + api.RepoView: agentOperation("github:read", "Supply a repository and, for a README, an optional branch.",
			func(i api.RepoViewInput) string { return i.Repo }, s.RepoView),
		api.Prefix + api.IssueCreate: agentOperation("github:issue", "Supply a title and body, and use nonempty label names.",
			func(i api.IssueCreateInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.IssueCreateInput) (*api.IssueMutationResult, error) {
				if i.Body == nil || !validTitle(i.Title) || len(i.Labels) > 100 {
					return nil, ErrInvalidInput
				}
				for _, label := range i.Labels {
					if strings.TrimSpace(label) == "" || len(label) > 256 || strings.IndexFunc(label, unicode.IsControl) >= 0 {
						return nil, ErrInvalidInput
					}
				}
				out, err := s.IssueCreate(ctx, IssueCreateInput{Identity: id, Repo: i.Repo, Title: i.Title, Body: *i.Body, Labels: i.Labels})
				if err == nil && (out.Number <= 0 || out.HTMLURL == "") {
					return nil, ErrUpstream
				}
				return out, err
			}),
		api.Prefix + api.IssueComment: agentOperation("github:comment", "Supply an issue number and a nonempty comment body.", commentTarget,
			func(ctx context.Context, id credservice.Identity, i api.CommentInput) (*api.CommentResult, error) {
				if !validNumber(i.Number) {
					return nil, ErrInvalidInput
				}
				return commentResponse(s.IssueComment(ctx, IssueCommentInput{Identity: id, Repo: i.Repo, Number: i.Number, Body: i.Body}))
			}),
		api.Prefix + api.IssueSetState: agentOperation("github:issue", "Supply an issue number and a valid open or closed state and reason.",
			func(i api.IssueSetStateInput) string { return numberedTarget(i.Repo, i.Number) },
			func(ctx context.Context, id credservice.Identity, i api.IssueSetStateInput) (*api.IssueMutationResult, error) {
				if !validNumber(i.Number) {
					return nil, ErrInvalidInput
				}
				out, err := s.IssueSetState(ctx, IssueSetStateInput{Identity: id, Repo: i.Repo, Number: i.Number, State: i.State, StateReason: i.StateReason})
				if err == nil && (out.Number != i.Number || out.State != i.State || out.Title == "" || out.HTMLURL == "") {
					return nil, ErrUpstream
				}
				return out, err
			}),
		api.Prefix + api.CIRuns: agentOperation("github:read", "Supply a repository, valid run filters and a limit of at most 100.",
			func(i api.CIRunsInput) string { return branchTarget(i.Repo, i.Branch) },
			func(ctx context.Context, id credservice.Identity, i api.CIRunsInput) (*api.CIRunsResult, error) {
				return s.CIRuns(ctx, CIRunsInput{Identity: id, Repo: i.Repo, Branch: i.Branch, Event: i.Event, Status: i.Status,
					PerPage: i.Limit, Workflow: i.Workflow, Actor: i.Actor, Created: i.Created, Commit: i.Commit})
			}),
		api.Prefix + api.CIRunView: agentOperation("github:read", "Supply a repository, a positive run or job ID and an optional attempt.",
			func(i api.CIRunViewInput) string { return i.Repo }, s.CIRunView),
		api.Prefix + api.CILog: agentOperation("github:read", "Supply a repository and exactly one positive run or job ID.",
			func(i api.CILogInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.CILogInput) (*api.CILogResult, error) {
				return s.CILog(ctx, CILogInput{
					Identity:   id,
					Repo:       i.Repo,
					RunID:      i.RunID,
					JobID:      i.JobID,
					Attempt:    i.Attempt,
					FailedOnly: i.FailedOnly,
					StepLogs:   i.StepLogs,
				})
			}),
		api.Prefix + api.CIRerun: agentOperation("github:ci-rerun", "Supply a repository and a positive run ID.",
			func(i api.CIRerunInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.CIRerunInput) (*api.CIRerunResult, error) {
				return s.CIRerun(ctx, CIRerunInput{Identity: id, Repo: i.Repo, RunID: i.RunID, FailedOnly: i.FailedOnly})
			}),
	}
}

func validNumber(n int) bool { return n > 0 && n <= 2147483647 }
func validTitle(s string) bool {
	return strings.TrimSpace(s) != "" && len(s) <= 1024 && strings.IndexFunc(s, unicode.IsControl) < 0
}
func branchTarget(repo, branch string) string {
	if branch != "" {
		return repo + "@" + branch
	}
	return repo
}
func numberedTarget(repo string, n int) string { return repo + "#" + strconv.Itoa(n) }
func viewTarget(i api.ViewInput) string        { return numberedTarget(i.Repo, i.Number) }
func commentTarget(i api.CommentInput) string  { return numberedTarget(i.Repo, i.Number) }

func commentResponse(out *CommentResult, err error) (*CommentResult, error) {
	if err == nil && (out.HTMLURL == "") {
		return nil, ErrUpstream
	}
	return out, err
}

func agentOperation[I, O any](permission, invalid string, target func(I) string, run func(context.Context, credservice.Identity, I) (O, error)) credservice.AgentOperation {
	runJSON := func(ctx context.Context, id credservice.Identity, in I) (json.RawMessage, error) {
		ctx, tokens := captureProviderTokens(ctx)
		out, err := run(ctx, id, in)
		if err != nil {
			return nil, err
		}
		raw, err := json.Marshal(out)
		if err != nil {
			return nil, err
		}
		clean := scrubGitHubJSON(raw, tokens)
		if _, isDiff := any(out).(*api.PRDiffResult); isDiff && !bytes.Equal(raw, clean) {
			return nil, errDiffRedacted
		}
		if len(clean) > api.MaxResultBytes {
			return nil, errResultLimit
		}
		return clean, nil
	}

	return credservice.JSONAgentOperation(api.MaxRequestBytes, api.MaxResultBytes, runJSON, func(in I, err error) credservice.AgentProblem {
		return githubProblem(err, permission, target(in), invalid)
	})
}

type providerTokensKey struct{}
type providerTokens map[string]struct{}

func captureProviderTokens(ctx context.Context) (context.Context, providerTokens) {
	if tokens, ok := ctx.Value(providerTokensKey{}).(providerTokens); ok {
		return ctx, tokens
	}
	tokens := make(providerTokens)
	return context.WithValue(ctx, providerTokensKey{}, tokens), tokens
}

func (tokens providerTokens) scrub(value string) string {
	value = logscrub.RedactPrivateKey(value)
	for token := range tokens {
		value = strings.ReplaceAll(value, token, "[REDACTED]")
	}
	return logscrub.Scrub(value)
}

var jsonString = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

// Scrub decoded strings so wrapped credentials are handled without
// touching JSON syntax, numeric IDs or escaped Markdown and patch text.
func scrubGitHubJSON(body []byte, tokens providerTokens) []byte {
	return jsonString.ReplaceAllFunc(body, func(encoded []byte) []byte {
		var value string
		if json.Unmarshal(encoded, &value) != nil {
			return encoded
		}
		clean := tokens.scrub(value)
		if clean == value {
			return encoded
		}
		encoded, _ = json.Marshal(clean)
		return encoded
	})
}

func githubProblem(err error, perm, target, invalid string) credservice.AgentProblem {
	problem := func(status int, code, message string) credservice.AgentProblem {
		return credservice.AgentProblem{Status: status, Code: code, Message: message}
	}
	var upstream *APIError
	var inProg *inProgressLogError
	switch {
	case errors.Is(err, ErrInvalidInput):
		return problem(http.StatusBadRequest, "invalid_input", invalid)
	case errors.As(err, &inProg):
		return problem(http.StatusConflict, inProg.kind+"_in_progress", inProg.Error())
	case errors.Is(err, errPRClosed):
		return problem(http.StatusConflict, "pr_closed", "The pull request is closed.")
	case errors.Is(err, errDiffRedacted):
		return problem(http.StatusUnprocessableEntity, "diff_contains_credentials", "The pull request diff contains credentials and cannot be returned.")
	case errors.Is(err, errPRRevision):
		return problem(http.StatusConflict, "pr_revision_changed", "The pull request changed while loading the result. Retry the request.")
	case errors.Is(err, errIssuesDisabled):
		return problem(http.StatusConflict, "issues_disabled", "Issues are disabled for this repository.")
	case errors.Is(err, errStaleHead):
		return problem(http.StatusConflict, "head_changed", "The pull request head changed. Review the current tip before merging.")
	case errors.Is(err, errMergeQueue):
		return problem(http.StatusConflict, "merge_queue", "This pull request uses a merge queue. Merge it on GitHub.")
	case errors.Is(err, errMergeRefused):
		return problem(http.StatusConflict, "merge_refused", "GitHub refused to merge this pull request. Check its current state on GitHub.")
	case errors.Is(err, errLabelNotFound):
		return problem(http.StatusBadRequest, "label_not_found", "A supplied label does not exist in this repository.")
	case errors.Is(err, errIssueLabelsRefused):
		return problem(http.StatusBadGateway, "labels_refused", "GitHub did not accept the requested issue labels.")
	case errors.Is(err, errWorkflowAmbiguous):
		return problem(http.StatusConflict, "workflow_ambiguous", "More than one workflow matches. Use its ID or file name.")
	case errors.Is(err, errResultLimit):
		return problem(http.StatusBadGateway, "result_too_large", "The complete GitHub result exceeds the gateway limit.")
	case errors.Is(err, ErrNotConfigured):
		return problem(http.StatusNotFound, "github_not_configured", "GitHub is not configured on this gateway.")
	case errors.Is(err, credservice.ErrRepositoryLookup):
		return problem(http.StatusBadGateway, "upstream_unavailable", "GitHub could not complete the request.")
	case errors.Is(err, credservice.ErrAccessDenied), errors.Is(err, errOwnedPRDenied), errors.Is(err, credservice.ErrRepositoryIdentity):
		message := "A matching GitHub grant is required."
		if errors.Is(err, errMergeGrant) {
			perm = "github:merge"
		} else if perm == "github:pr" && strings.Contains(target, "#") {
			message = "A matching GitHub grant and an owned pull request are required."
		}
		p := problem(http.StatusForbidden, "grant_missing", message)
		if _, e := githubpolicy.ParseRepoTarget(target); e == nil && logscrub.Scrub(target) == target {
			// Access requests verify GitHub’s exact repo spelling even
			// though the in-memory grant index folds repo case.
			p.Need = []credservice.GrantNeed{{Permission: perm, Target: target}}
		}
		return p
	case errors.Is(err, ErrPolicyDenied):
		return problem(http.StatusForbidden, "permission_denied", "Gateway policy does not allow this GitHub operation.")
	case errors.As(err, &upstream):
		switch upstream.StatusCode {
		case http.StatusNotFound:
			return problem(http.StatusNotFound, "not_found", "The GitHub target was not found.")
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			return problem(http.StatusBadRequest, "upstream_rejected", "GitHub rejected the request. Check the target and supplied fields.")
		case http.StatusTooManyRequests:
			return problem(http.StatusTooManyRequests, "rate_limited", "GitHub is rate limiting requests. Try again later.")
		}
		return problem(http.StatusBadGateway, "upstream_unavailable", "GitHub could not complete the request.")
	case errors.Is(err, ErrUpstream), errors.Is(err, ErrRedirectBlocked):
		return problem(http.StatusBadGateway, "upstream_unavailable", "GitHub could not complete the request.")
	default:
		return credservice.AgentProblem{}
	}
}
