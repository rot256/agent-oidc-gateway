package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
)

// AgentOperations is the gateway's exact GitHub route allowlist. Identity is
// supplied only by the agent listener, never deserialized from a request.
func (s *Service) AgentOperations() map[string]credservice.AgentOperation {
	return map[string]credservice.AgentOperation{
		wire.Route:      s.serveProxy,
		wire.CheckRoute: s.checkProxy,
		api.Prefix + api.PRCreate: agentOperation(githubpolicy.PermPullRequestsWrite, "Supply a title, body, and valid head branch.",
			func(i api.PRCreateInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.PRCreateInput) (*api.PRMutationResult, error) {
				if i.Body == nil || !validTitle(i.Title) {
					return nil, ErrInvalidInput
				}
				if !validProjectTitles(i.Projects) {
					return nil, ErrInvalidInput
				}
				out, err := s.PRCreate(ctx, PRCreateInput{Identity: id, Repo: i.Repo, Title: i.Title, Body: *i.Body, Head: i.Head, Base: i.Base, Draft: i.Draft, Projects: i.Projects})
				if err == nil && (out.Number <= 0 || out.HTMLURL == "") {
					return nil, ErrUpstream
				}
				return out, err
			}),
		api.Prefix + api.PRView: agentOperation(githubpolicy.PermPullRequestsRead, "Supply a repository and a positive pull request number.",
			func(i api.ViewInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.ViewInput) (*api.PRViewResult, error) {
				return s.PRView(ctx, IssueViewInput{Identity: id, Repo: i.Repo, Number: i.Number, IncludeComments: i.IncludeComments, IncludeChecks: i.IncludeChecks, OmitReviewRequests: i.OmitReviewRequests})
			}),
		api.Prefix + api.PRList: agentOperation(githubpolicy.PermPullRequestsRead, "Supply a repository, valid pull request filters and a limit of at most 100.",
			func(i api.PRListInput) string { return i.Repo }, s.PRList),
		api.Prefix + api.PRDiff: agentOperation(githubpolicy.PermPullRequestsRead, "Supply a repository and a positive pull request number.",
			func(i api.PRDiffInput) string { return i.Repo }, s.PRDiff),
		api.Prefix + api.PREdit: agentOperation(githubpolicy.PermPullRequestsWrite, "Supply a pull request number and a title or body change, a new state, or a draft status.",
			func(i api.PREditInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.PREditInput) (*api.PRMutationResult, error) {
				if i.Title != nil && !validTitle(*i.Title) || i.State != "" && (i.Title != nil || i.Body != nil) || !validNumber(i.Number) {
					return nil, ErrInvalidInput
				}
				if !validProjectTitles(i.AddProjects) || !validProjectTitles(i.RemoveProjects) {
					return nil, ErrInvalidInput
				}
				out, err := s.PREdit(ctx, PREditInput{Identity: id, Repo: i.Repo, Number: i.Number, Title: i.Title, Body: i.Body, State: i.State, Draft: i.Draft,
					AddProjects: i.AddProjects, RemoveProjects: i.RemoveProjects})
				if err == nil && out.State == "" {
					return nil, ErrUpstream
				}
				return out, err
			}),
		api.Prefix + api.PRComment: agentOperation(githubpolicy.PermPullRequestsWrite, "Supply a pull request number and a nonempty comment body.",
			func(i api.CommentInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.CommentInput) (*api.CommentResult, error) {
				if !validNumber(i.Number) {
					return nil, ErrInvalidInput
				}
				return commentResponse(s.PRComment(ctx, PRCommentInput{Identity: id, Repo: i.Repo, Number: i.Number, Body: i.Body}))
			}),
		api.Prefix + api.PRReview: agentOperation(githubpolicy.PermPullRequestsWrite, "Supply a pull request number, a review action (APPROVE, COMMENT, or REQUEST_CHANGES), and a nonempty body for COMMENT or REQUEST_CHANGES.",
			func(i api.PRReviewInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.PRReviewInput) (*api.PRReviewResult, error) {
				if !validNumber(i.Number) {
					return nil, ErrInvalidInput
				}
				return s.PRReview(ctx, PRReviewInput{Identity: id, Repo: i.Repo, Number: i.Number, Event: i.Event, Body: i.Body})
			}),
		api.Prefix + api.PRMerge: agentOperation(githubpolicy.PermPullRequestsWrite, "Supply a pull request number, a merge method, and the reviewed head SHA.",
			func(i api.PRMergeInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.PRMergeInput) (*api.PRMergeResult, error) {
				return s.PRMerge(ctx, PRMergeInput{Identity: id, Repo: i.Repo, Number: i.Number, Method: i.Method, ExpectedHeadSHA: i.ExpectedHeadSHA})
			}),
		api.Prefix + api.IssueView: agentOperation(githubpolicy.PermIssuesRead, "Supply a repository and a positive issue number.",
			func(i api.ViewInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.ViewInput) (*api.IssueViewResult, error) {
				return s.IssueView(ctx, IssueViewInput{Identity: id, Repo: i.Repo, Number: i.Number, IncludeComments: i.IncludeComments, IncludeChecks: i.IncludeChecks, OmitReviewRequests: i.OmitReviewRequests})
			}),
		api.Prefix + api.IssueList: agentOperation(githubpolicy.PermIssuesRead, "Supply a repository, valid issue filters and a limit of at most 100.",
			func(i api.IssueListInput) string { return i.Repo }, s.IssueList),
		api.Prefix + api.RepoView: agentOperation(githubpolicy.PermContentsRead, "Supply a repository and, for a README, an optional branch.",
			func(i api.RepoViewInput) string { return i.Repo }, s.RepoView),
		api.Prefix + api.IssueCreate: agentOperation(githubpolicy.PermIssuesWrite, "Supply a title and body, and use nonempty label names.",
			func(i api.IssueCreateInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.IssueCreateInput) (*api.IssueMutationResult, error) {
				if i.Body == nil || !validTitle(i.Title) || len(i.Labels) > 100 {
					return nil, ErrInvalidInput
				}
				for _, label := range i.Labels {
					if !utf8.ValidString(label) || strings.TrimSpace(label) == "" || len(label) > 256 || strings.IndexFunc(label, unicode.IsControl) >= 0 {
						return nil, ErrInvalidInput
					}
				}
				if !validProjectTitles(i.Projects) {
					return nil, ErrInvalidInput
				}
				out, err := s.IssueCreate(ctx, IssueCreateInput{Identity: id, Repo: i.Repo, Title: i.Title, Body: *i.Body, Labels: i.Labels, Projects: i.Projects})
				if err == nil && (out.Number <= 0 || out.HTMLURL == "") {
					return nil, ErrUpstream
				}
				return out, err
			}),
		api.Prefix + api.IssueEdit: agentOperation(githubpolicy.PermIssuesWrite, "Supply an issue number and project titles to add or remove.",
			func(i api.IssueEditInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.IssueEditInput) (*api.IssueMutationResult, error) {
				if !validNumber(i.Number) || len(i.AddProjects)+len(i.RemoveProjects) == 0 ||
					!validProjectTitles(i.AddProjects) || !validProjectTitles(i.RemoveProjects) {
					return nil, ErrInvalidInput
				}
				return s.IssueEdit(ctx, id, i)
			}),
		api.Prefix + api.IssueComment: agentOperation(githubpolicy.PermIssuesWrite, "Supply an issue number and a nonempty comment body.",
			func(i api.CommentInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.CommentInput) (*api.CommentResult, error) {
				if !validNumber(i.Number) {
					return nil, ErrInvalidInput
				}
				return commentResponse(s.IssueComment(ctx, IssueCommentInput{Identity: id, Repo: i.Repo, Number: i.Number, Body: i.Body}))
			}),
		api.Prefix + api.IssueSetState: agentOperation(githubpolicy.PermIssuesWrite, "Supply an issue number and a valid open or closed state and reason.",
			func(i api.IssueSetStateInput) string { return i.Repo },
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
		api.Prefix + api.CIRuns: agentOperation(githubpolicy.PermActionsRead, "Supply a repository, valid run filters and a limit of at most 100.",
			func(i api.CIRunsInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.CIRunsInput) (*api.CIRunsResult, error) {
				return s.CIRuns(ctx, CIRunsInput{Identity: id, Repo: i.Repo, Branch: i.Branch, Event: i.Event, Status: i.Status,
					PerPage: i.Limit, Workflow: i.Workflow, Actor: i.Actor, Created: i.Created, Commit: i.Commit})
			}),
		api.Prefix + api.CIRunView: agentOperation(githubpolicy.PermActionsRead, "Supply a repository, a positive run or job ID and an optional attempt.",
			func(i api.CIRunViewInput) string { return i.Repo }, s.CIRunView),
		api.Prefix + api.CILog: agentOperation(githubpolicy.PermActionsRead, "Supply a repository and exactly one positive run or job ID.",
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
		api.Prefix + api.ProjectList: agentOperation(githubpolicy.PermProjectsRead, "Supply an owner login and a limit of 1 to 1000.",
			func(i api.ProjectListInput) string { return i.Owner }, s.ProjectList),
		api.Prefix + api.ProjectView: agentOperation(githubpolicy.PermProjectsRead, "Supply an owner login and a project number.",
			func(i api.ProjectViewInput) string { return projectTarget(i.Owner, i.Number) }, s.ProjectView),
		api.Prefix + api.ProjectFieldList: agentOperation(githubpolicy.PermProjectsRead, "Supply an owner login, a project number and a limit of 1 to 1000.",
			func(i api.ProjectListPageInput) string { return projectTarget(i.Owner, i.Number) }, s.ProjectFieldList),
		api.Prefix + api.ProjectItemList: agentOperation(githubpolicy.PermProjectsRead, "Supply an owner login, a project number and a limit of 1 to 1000.",
			func(i api.ProjectListPageInput) string { return projectTarget(i.Owner, i.Number) }, s.ProjectItemList),
		api.Prefix + api.ProjectItemFind: agentOperation(githubpolicy.PermProjectsRead, "Supply an owner login, a project number and an issue or pull request URL of the form https://github.com/OWNER/REPO/issues/N or /pull/N.",
			func(i api.ProjectItemFindInput) string { return projectTarget(i.Owner, i.Number) }, s.ProjectItemFind),
		api.Prefix + api.ProjectItemAdd: agentOperation(githubpolicy.PermProjectsWrite, "Supply an owner login, a project number and an issue or pull request URL of the form https://github.com/OWNER/REPO/issues/N or /pull/N.",
			func(i api.ProjectItemAddInput) string { return projectTarget(i.Owner, i.Number) }, s.ProjectItemAdd),
		api.Prefix + api.ProjectItemCreate: agentOperation(githubpolicy.PermProjectsWrite, "Supply an owner login, a project number and a title.",
			func(i api.ProjectItemCreateInput) string { return projectTarget(i.Owner, i.Number) }, s.ProjectItemCreate),
		api.Prefix + api.ProjectItemArchive: agentOperation(githubpolicy.PermProjectsWrite, "Supply an owner login, a project number and an item ID.",
			func(i api.ProjectItemInput) string { return projectTarget(i.Owner, i.Number) }, s.ProjectItemArchive),
		api.Prefix + api.ProjectItemDelete: agentOperation(githubpolicy.PermProjectsWrite, "Supply an owner login, a project number and an item ID.",
			func(i api.ProjectItemInput) string { return projectTarget(i.Owner, i.Number) }, s.ProjectItemDelete),
		api.Prefix + api.ProjectItemEdit: agentOperation(githubpolicy.PermProjectsWrite, "Supply project, item and field IDs and exactly one value (text, number, YYYY-MM-DD date, option or iteration ID), or clear.",
			func(i api.ProjectItemEditInput) string { return "" }, s.ProjectItemEdit),
		api.Prefix + api.ProjectDraftEdit: agentOperation(githubpolicy.PermProjectsWrite, "Supply a draft issue ID (DI_...) and a title or body.",
			func(i api.ProjectDraftEditInput) string { return "" }, s.ProjectDraftEdit),
		api.Prefix + api.ProjectEdit: agentOperation(githubpolicy.PermProjectsWrite, "Supply an owner login, a project number and a change: a nonempty title, description or readme, a visibility, or a closed state.",
			func(i api.ProjectEditInput) string { return projectTarget(i.Owner, i.Number) }, s.ProjectEdit),
		api.Prefix + api.CIRerun: agentOperation(githubpolicy.PermActionsWrite, "Supply a repository and a positive run ID.",
			func(i api.CIRerunInput) string { return i.Repo },
			func(ctx context.Context, id credservice.Identity, i api.CIRerunInput) (*api.CIRerunResult, error) {
				return s.CIRerun(ctx, CIRerunInput{Identity: id, Repo: i.Repo, RunID: i.RunID, FailedOnly: i.FailedOnly})
			}),
	}
}

func projectTarget(owner string, number int) string {
	return owner + "/" + strconv.Itoa(number)
}

func validNumber(n int) bool { return n > 0 && n <= 2147483647 }
func validTitle(s string) bool {
	return utf8.ValidString(s) && strings.TrimSpace(s) != "" && len(s) <= 1024 && strings.IndexFunc(s, unicode.IsControl) < 0
}

func commentResponse(out *api.CommentResult, err error) (*api.CommentResult, error) {
	if err == nil && (out.HTMLURL == "") {
		return nil, ErrUpstream
	}
	return out, err
}

func agentOperation[I, O any](permission, invalid string, target func(I) string, run func(context.Context, credservice.Identity, I) (O, error)) credservice.AgentOperation {
	runJSON := func(ctx context.Context, id credservice.Identity, in I) (json.RawMessage, error) {
		out, err := run(ctx, id, in)
		if err != nil {
			return nil, err
		}
		raw, err := strictjson.Marshal(out)
		if err != nil {
			return nil, err
		}
		if len(raw) > api.MaxResultBytes {
			return nil, errResultLimit
		}
		return raw, nil
	}

	return credservice.JSONAgentOperation(api.MaxRequestBytes, api.MaxResultBytes, runJSON, func(in I, err error) credservice.AgentProblem {
		return githubProblem(err, permission, target(in), invalid)
	})
}

// upstreamForbiddenProblem answers a request GitHub refused as forbidden.
// GitHub's own message is not passed on. GitHub documents secondary rate
// limits that answer 403 without Retry-After or X-RateLimit-Remaining: 0,
// which only the message tells apart, so the answer allows for one.
func upstreamForbiddenProblem() credservice.AgentProblem {
	return credservice.AgentProblem{
		Status:  http.StatusForbidden,
		Code:    errcode.UpstreamForbidden,
		Message: "GitHub refused the request: the gateway's GitHub credential may lack the permission, GitHub may not allow this action on the target, or GitHub may be applying a secondary rate limit. Retrying immediately will not help.",
	}
}

// insufficientScopesProblem answers a query GitHub refused because the
// gateway's classic token lacks a scope. The scopes named are the ones the
// gateway's own query needs where GitHub's errors point (scopeSelections),
// never taken from GitHub's messages; when an error points elsewhere the
// answer names none.
func insufficientScopesProblem(err error) credservice.AgentProblem {
	msg := "GitHub refused the query: the gateway's GitHub token lacks an OAuth scope that this read needs. Retrying will not help."
	var gqlErr *GraphQLError
	if errors.As(err, &gqlErr) {
		if scopes := gqlErr.missingScopes(); len(scopes) == 1 {
			msg = "GitHub refused the query: the gateway's GitHub token lacks the " + scopes[0] + " scope that this read needs. Retrying will not help."
		} else if len(scopes) > 1 {
			msg = "GitHub refused the query: the gateway's GitHub token lacks the " + strings.Join(scopes, " and ") + " scopes that this read needs. Retrying will not help."
		}
	}
	return credservice.AgentProblem{Status: http.StatusForbidden, Code: errcode.UpstreamForbidden, Message: msg}
}

// rateLimitedProblem answers a request GitHub refused for a rate limit,
// with the wait GitHub asked for as Retry-After.
func rateLimitedProblem(wait time.Duration) credservice.AgentProblem {
	return credservice.AgentProblem{
		Status:     http.StatusTooManyRequests,
		Code:       errcode.RateLimited,
		Message:    "GitHub is rate limiting the gateway's GitHub credential. Retry after the time in Retry-After.",
		RetryAfter: wait,
	}
}

// repositoryProblem answers a repository the gateway could not use.
func repositoryProblem(e *credservice.RepositoryError) credservice.AgentProblem {
	switch e.Cause {
	case credservice.RepositoryNotFound:
		return credservice.AgentProblem{Status: http.StatusNotFound, Code: errcode.RepoNotFound,
			Message: "GitHub repository " + e.Repository + " was not found, or the gateway's GitHub credential cannot access it."}
	case credservice.RepositoryLookupFailed:
		return credservice.AgentProblem{Status: http.StatusBadGateway, Code: errcode.UpstreamUnavailable,
			Message: "The gateway could not check GitHub repository " + e.Repository + " with GitHub. Try again."}
	case credservice.RepositoryRateLimited:
		// GitHub refused the lookup that precedes every operation for a
		// rate limit, not because it is unavailable.
		var limited *githubpolicy.RateLimitError
		var wait time.Duration
		if errors.As(e, &limited) {
			wait = limited.RetryAfter
		}
		return rateLimitedProblem(wait)
	case credservice.RepositoryMoved:
		return credservice.AgentProblem{Status: http.StatusNotFound, Code: errcode.RepositoryMoved,
			Message: "GitHub reports that the repository was renamed or transferred. Use its current name."}
	case credservice.RepositoryLookupRefused:
		// GitHub refused the lookup itself, not for a rate limit: a
		// refusal, not an outage.
		return upstreamForbiddenProblem()
	default:
		return credservice.AgentProblem{Status: http.StatusConflict, Code: errcode.RepositoryIdentityChanged,
			Message: "GitHub repository " + e.Repository + " is no longer the repository the grant was approved for: it was deleted and recreated, or another repository took its name. Remove the grant with gw rm and request it again with gw add."}
	}
}

func githubProblem(err error, perm, target, invalid string) credservice.AgentProblem {
	problem := func(status int, code errcode.Code, message string) credservice.AgentProblem {
		return credservice.AgentProblem{Status: status, Code: code, Message: message}
	}
	var upstream *APIError
	var inProg *inProgressLogError
	var missing *credservice.MissingGrantError
	var denied *PolicyDeniedError
	var repoErr *credservice.RepositoryError
	switch {
	case errors.Is(err, ErrInvalidInput):
		return problem(http.StatusBadRequest, errcode.InvalidInput, invalid)
	case errors.As(err, &inProg):
		return problem(http.StatusConflict, inProg.code, inProg.Error())
	case errors.Is(err, errTooManyJobLogs):
		return problem(http.StatusUnprocessableEntity, errcode.TooManyJobLogs, "More than 25 jobs need their logs downloaded one by one. Select one job with --job.")
	case errors.Is(err, errPRClosed):
		return problem(http.StatusConflict, errcode.PRClosed, "The pull request is closed.")
	case errors.Is(err, errPRRevision):
		return problem(http.StatusConflict, errcode.PRRevisionChanged, "The pull request changed while loading the result. Retry the request.")
	case errors.Is(err, errIssuesDisabled):
		return problem(http.StatusConflict, errcode.IssuesDisabled, "Issues are disabled for this repository.")
	case errors.Is(err, errStaleHead):
		return problem(http.StatusConflict, errcode.HeadChanged, "The pull request head changed. Review the current tip before merging.")
	case errors.Is(err, errBaseChanged):
		return problem(http.StatusConflict, errcode.BaseChanged, "The pull request base branch changed before merging. Retry after checking the target branch.")
	case errors.Is(err, errMergeQueue):
		return problem(http.StatusConflict, errcode.MergeQueue, "This pull request uses a merge queue. Merge it on GitHub.")
	case errors.Is(err, errMergeRefused):
		return problem(http.StatusConflict, errcode.MergeRefused, "GitHub refused to merge this pull request. Check its current state on GitHub.")
	case errors.Is(err, errLabelNotFound):
		return problem(http.StatusBadRequest, errcode.LabelNotFound, "A supplied label does not exist in this repository.")
	case errors.Is(err, errIssueLabelsRefused):
		return problem(http.StatusBadGateway, errcode.LabelsRefused, "GitHub did not accept the requested issue labels.")
	case errors.As(err, new(*projectTitleNotFoundError)):
		var nf *projectTitleNotFoundError
		errors.As(err, &nf)
		p := problem(http.StatusBadRequest, errcode.ProjectNotFound, fmt.Sprintf("'%s' not found among the open projects linked to the repository or owned by its organization.", nf.Title))
		p.ProjectTitle, p.ItemURL = nf.Title, nf.ItemURL
		return p
	case errors.As(err, new(*projectNumberNotFoundError)):
		var nf *projectNumberNotFoundError
		errors.As(err, &nf)
		code := errcode.OrgProjectNotFound
		if nf.ownerType == projectOwnerUser {
			code = errcode.UserProjectNotFound
		}
		return problem(http.StatusNotFound, code, "GitHub has no project with this number for the owner, or none the gateway's GitHub credential can see.")
	case errors.Is(err, errProjectOwnerMissing):
		return problem(http.StatusNotFound, errcode.ProjectOwnerUnknown, "The project owner is neither a GitHub user nor an organization the gateway's GitHub credential can see.")
	case errors.Is(err, errProjectResourceMissing):
		return problem(http.StatusNotFound, errcode.ProjectResourceNotFound, "The URL names no issue or pull request the gateway's GitHub credential can see.")
	case errors.Is(err, errProjectItemMissing):
		return problem(http.StatusNotFound, errcode.ProjectItemNotFound, "The item ID names no item GitHub can resolve.")
	case errors.Is(err, errProjectDraftMissing):
		return problem(http.StatusNotFound, errcode.ProjectDraftNotFound, "The draft issue ID names no draft issue GitHub can resolve.")
	case errors.Is(err, errProjectIDMissing):
		return problem(http.StatusNotFound, errcode.ProjectIDNotFound, "The project ID names no project GitHub can resolve.")
	case errors.Is(err, errProjectsNoneReadable):
		return problem(http.StatusForbidden, errcode.PermissionDenied, "gw gh project list shows only projects you may read, and you may read none of this owner's projects. Ask the human for the project number and add github:projects:read=OWNER/NUMBER.")
	case errors.Is(err, errProjectNoCoverage):
		return problem(http.StatusForbidden, errcode.PermissionDenied, "You hold no GitHub project grant that covers this. Ask the human for the project's owner and number and add github:projects:read=OWNER/NUMBER (or github:projects:write=OWNER/NUMBER to change it).")
	case errors.Is(err, errProjectOwnerUnknown):
		return problem(http.StatusBadGateway, errcode.UpstreamUnavailable, "GitHub could not complete the request.")
	case errors.Is(err, errWorkflowAmbiguous):
		return problem(http.StatusConflict, errcode.WorkflowAmbiguous, "More than one workflow matches. Use its ID or file name.")
	case errors.Is(err, errChecksForbidden):
		return problem(http.StatusBadGateway, errcode.ChecksForbidden, "GitHub does not let the gateway's credential read checks. The credential needs Checks and Commit statuses read access.")
	case errors.Is(err, errUpstreamForbidden):
		return upstreamForbiddenProblem()
	case errors.Is(err, errInsufficientScopes):
		return insufficientScopesProblem(err)
	case errors.Is(err, errLogsExpired):
		return problem(http.StatusGone, errcode.UpstreamGone, "GitHub no longer has these logs: they are past their retention period.")
	case errors.Is(err, errLogStorageMissing):
		return problem(http.StatusGone, errcode.UpstreamGone, "GitHub's log storage does not have these logs. Retrying will not help.")
	case errors.Is(err, errLogStorage):
		return problem(http.StatusBadGateway, errcode.UpstreamUnavailable, "GitHub's log storage did not return the log archive. Try again.")
	case errors.Is(err, errLogTooLarge):
		return problem(http.StatusBadGateway, errcode.ResultTooLarge, "The logs exceed the gateway's size limit.")
	case errors.Is(err, errResultLimit):
		return problem(http.StatusBadGateway, errcode.ResultTooLarge, "The complete GitHub result exceeds the gateway limit.")
	case errors.Is(err, ErrNotConfigured):
		return problem(http.StatusNotFound, errcode.GithubNotConfigured, "GitHub is not configured on this gateway.")
	case errors.As(err, &repoErr):
		return repositoryProblem(repoErr)
	case errors.Is(err, errIssueTransferred):
		return problem(http.StatusNotFound, errcode.IssueTransferred, "GitHub reports that the issue was transferred to another repository.")
	case errors.As(err, &missing):
		p := problem(http.StatusForbidden, errcode.GrantMissing, "A matching GitHub grant is required.")
		p.Need = missing.Needs()
		return p
	case errors.Is(err, credservice.ErrAccessDenied):
		// Grants were checked against different sessions: no single
		// pair names what is missing.
		return problem(http.StatusForbidden, errcode.GrantMissing, "A matching GitHub grant is required.")
	case errors.As(err, &denied):
		return problem(http.StatusForbidden, errcode.PermissionDenied, denied.Message)
	case errors.As(err, &upstream):
		switch upstream.StatusCode {
		case http.StatusNotFound, http.StatusGone:
			// GitHub answers 410 for an item it deleted, such as an issue.
			return problem(http.StatusNotFound, errcode.NotFound, "The GitHub target was not found.")
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			return problem(upstream.StatusCode, errcode.UpstreamRejected, "GitHub rejected the request. Check the target and supplied fields.")
		case http.StatusForbidden, http.StatusTooManyRequests:
			if upstream.RateLimited {
				return rateLimitedProblem(upstream.RetryAfter)
			}
			return upstreamForbiddenProblem()
		}
		return problem(http.StatusBadGateway, errcode.UpstreamUnavailable, "GitHub could not complete the request.")
	case errors.Is(err, ErrUpstream), errors.Is(err, ErrRedirectBlocked):
		return problem(http.StatusBadGateway, errcode.UpstreamUnavailable, "GitHub could not complete the request.")
	default:
		return credservice.AgentProblem{}
	}
}
