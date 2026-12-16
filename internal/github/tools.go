package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// View inputs pair an internal authenticated identity with the view selector.
type IssueViewInput struct {
	Identity        credservice.Identity
	Repo            string
	Number          int
	IncludeComments bool
	// IncludeChecks reads the head commit's checks (pull requests only).
	IncludeChecks bool
	// OmitReviewRequests leaves review requests out (pull requests only).
	OmitReviewRequests bool
}

// CIRunsInput are the arguments for ci_runs (github:actions:read).
type CIRunsInput struct {
	Identity credservice.Identity
	Repo     string
	Branch   string
	Event    string
	Status   string
	PerPage  int
	Workflow string
	Actor    string
	Created  string
	Commit   string
}

// CILogInput are the arguments for ci_log (github:actions:read).
type CILogInput struct {
	Identity   credservice.Identity
	Repo       string
	RunID      int64
	JobID      int64
	Attempt    int
	FailedOnly bool
	StepLogs   bool
}

// IssueCommentInput are the arguments for issue_comment (github:issues:write).
type IssueCommentInput struct {
	Identity credservice.Identity
	Repo     string
	Number   int
	Body     string
}

// IssueCreateInput are the arguments for issue_create (github:issues:write).
type IssueCreateInput struct {
	Identity credservice.Identity
	Repo     string
	Title    string
	Body     string
	Labels   []string
	// Projects are titles of projects to add the issue to (each needs
	// github:projects:write).
	Projects []string
}

// IssueSetStateInput are the arguments for issue_set_state (github:issues:write).
type IssueSetStateInput struct {
	Identity    credservice.Identity
	Repo        string
	Number      int
	State       string
	StateReason string
}

// PRCreateInput are the arguments for pr_create (github:pull-requests:write).
type PRCreateInput struct {
	Identity credservice.Identity
	Repo     string
	Title    string
	Body     string
	Head     string
	Base     string
	Draft    bool
	// Projects are titles of projects to add the pull request to (each
	// needs github:projects:write).
	Projects []string
}

// PREditInput are the arguments for pr_edit (github:pull-requests:write).
type PREditInput struct {
	Identity       credservice.Identity
	Repo           string
	Number         int
	Title          *string
	Body           *string
	State          string
	Draft          *bool
	AddProjects    []string
	RemoveProjects []string
}

// PRCommentInput are the arguments for pr_comment (github:pull-requests:write).
type PRCommentInput struct {
	Identity credservice.Identity
	Repo     string
	Number   int
	Body     string
}

// PRMergeInput are the arguments for pr_merge (github:pull-requests:write + github:contents:write on base).
type PRMergeInput struct {
	Identity        credservice.Identity
	Repo            string
	Number          int
	Method          string
	ExpectedHeadSHA string
}

// CIRerunInput are the arguments for ci_rerun (github:actions:write).
type CIRerunInput struct {
	Identity   credservice.Identity
	Repo       string
	RunID      int64
	FailedOnly bool
}

// Wire types for GitHub REST responses.
type ghUser struct {
	Login string `json:"login"`
}

type ghLabel struct {
	Name string `json:"name"`
}

type ghIssue struct {
	Number            int              `json:"number"`
	Title             string           `json:"title"`
	State             string           `json:"state"`
	StateReason       string           `json:"state_reason"`
	Body              string           `json:"body"`
	User              ghUser           `json:"user"`
	AuthorAssociation string           `json:"author_association"`
	Labels            []ghLabel        `json:"labels"`
	Comments          int              `json:"comments"`
	PullRequest       *json.RawMessage `json:"pull_request,omitzero"`
	HTMLURL           string           `json:"html_url"`
	CreatedAt         string           `json:"created_at"`
	UpdatedAt         string           `json:"updated_at"`
}

func (i ghIssue) isPullRequest() bool {
	if i.PullRequest == nil {
		return false
	}
	trimmed := bytes.TrimSpace(*i.PullRequest)
	return len(trimmed) > 0 && !bytes.Equal(trimmed, []byte("null"))
}

type ghComment struct {
	HTMLURL string `json:"html_url"`
}

type ghPRRef struct {
	Ref  string     `json:"ref"`
	SHA  string     `json:"sha"`
	Repo *ghRunRepo `json:"repo"`
}

type ghPullRequest struct {
	NodeID            string  `json:"node_id"`
	Number            int     `json:"number"`
	Title             string  `json:"title"`
	State             string  `json:"state"`
	Draft             bool    `json:"draft"`
	Merged            bool    `json:"merged"`
	Body              string  `json:"body"`
	User              ghUser  `json:"user"`
	AuthorAssociation string  `json:"author_association"`
	Head              ghPRRef `json:"head"`
	Base              ghPRRef `json:"base"`
	HTMLURL           string  `json:"html_url"`
	CreatedAt         string  `json:"created_at"`
	UpdatedAt         string  `json:"updated_at"`
}

type ghRepo struct {
	ID            int64  `json:"id"`
	FullName      string `json:"full_name"`
	DefaultBranch string `json:"default_branch"`
}

type ghRunPR struct {
	Number int     `json:"number"`
	Base   ghPRRef `json:"base"`
	Head   ghPRRef `json:"head"`
}

type ghRunRepo struct {
	ID       int64  `json:"id"`
	FullName string `json:"full_name"`
}

type ghWorkflowRun struct {
	Attempt      int     `json:"run_attempt"`
	ID           int64   `json:"id"`
	Name         string  `json:"name"`
	DisplayTitle string  `json:"display_title"`
	WorkflowID   int64   `json:"workflow_id"`
	Number       int64   `json:"run_number"`
	StartedAt    *string `json:"run_started_at"`
	HeadCommit   *struct {
		Message string `json:"message"`
	} `json:"head_commit"`
	Event             string     `json:"event"`
	Status            string     `json:"status"`
	Conclusion        string     `json:"conclusion"`
	HeadBranch        string     `json:"head_branch"`
	HeadSHA           string     `json:"head_sha"`
	Ref               string     `json:"ref"`
	RefType           string     `json:"ref_type"`
	HeadRepository    *ghRunRepo `json:"head_repository"`
	Repository        *ghRunRepo `json:"repository"`
	Actor             ghUser     `json:"actor"`
	TriggeringActor   ghUser     `json:"triggering_actor"`
	AuthorAssociation string     `json:"author_association"`
	PullRequests      []ghRunPR  `json:"pull_requests"`
	HTMLURL           string     `json:"html_url"`
	CreatedAt         string     `json:"created_at"`
	UpdatedAt         string     `json:"updated_at"`
}

type ghWorkflowRunsResp struct {
	TotalCount   int             `json:"total_count"`
	WorkflowRuns []ghWorkflowRun `json:"workflow_runs"`
}

type ghMergeResp struct {
	Merged bool   `json:"merged"`
	SHA    string `json:"sha"`
}

func (s *Service) checkReady() error {
	if s.auth == nil {
		return ErrNotConfigured
	}
	if s.auth.IsLocked() {
		return credservice.ErrLocked
	}
	return nil
}

type toolRepositoryKey struct{}

// targetChoice says whether the agent chose the target of a pair a tool
// authorizes. When the operation fixes it (the base branch of a merge), a
// missing pair names no alternative: another target would not serve.
type targetChoice bool

const (
	agentTarget targetChoice = false
	fixedTarget targetChoice = true
)

func (s *Service) authorizeForTool(ctx context.Context, identity credservice.Identity, pair grants.Pair, choice targetChoice) (*credservice.AuthorizationResult, error) {
	auth, err := s.auth.Authorize(ctx, identity, pair)
	var missing *credservice.MissingGrantError
	if errors.As(err, &missing) {
		// Name the missing pair with the repository as the agent wrote it.
		missing = missing.WithRepoSpelling(pair.Target.Owner, pair.Target.Repo)
		if choice == fixedTarget {
			missing = missing.WithoutAlternatives()
		}
		var repoErr *credservice.RepositoryError
		if errors.As(err, &repoErr) {
			return nil, fmt.Errorf("%w: %w", withRepoSpelling(repoErr, pair), missing)
		}
		if errors.Is(err, credservice.ErrInvalidSession) {
			return nil, fmt.Errorf("%w: %w", credservice.ErrInvalidSession, missing)
		}
		return nil, missing
	}
	var repoErr *credservice.RepositoryError
	if errors.As(err, &repoErr) {
		return nil, withRepoSpelling(repoErr, pair)
	}
	if err != nil {
		return nil, err
	}
	if id, ok := ctx.Value(toolRepositoryKey{}).(*int64); ok {
		if *id != 0 && *id != auth.RepoID {
			return nil, repositoryChanged(pair.Target.Owner + "/" + pair.Target.Repo)
		}
		*id = auth.RepoID
	}
	return auth, nil
}

// repositoryChanged reports that GitHub answered for a different
// repository than the one the operation was authorized for.
func repositoryChanged(slug string) error {
	return &credservice.RepositoryError{Repository: slug, Cause: credservice.RepositoryIdentityChanged}
}

// withRepoSpelling names the repository as the agent wrote it.
func withRepoSpelling(e *credservice.RepositoryError, pair grants.Pair) *credservice.RepositoryError {
	named := *e
	named.Repository = pair.Target.Owner + "/" + pair.Target.Repo
	return &named
}

func (s *Service) authorizePair(ctx context.Context, identity credservice.Identity, tool string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	return s.authorizeToolPair(ctx, identity, tool, pair, agentTarget)
}

// authorizeToolPair is authorizePair with the target's origin; see
// targetChoice.
func (s *Service) authorizeToolPair(ctx context.Context, identity credservice.Identity, tool string, pair grants.Pair, choice targetChoice) (*credservice.AuthorizationResult, error) {
	auth, err := s.authorizeForTool(ctx, identity, pair, choice)
	if err != nil {
		s.logWarn(identity.Client(), "github_tool_denied", "tool", tool, "reason", auditlog.DenialAccessDenied)
		return nil, err
	}
	return auth, nil
}

// IssueComment posts a comment on a GitHub issue, refusing pull requests (requires github:issues:write).
// The body goes to GitHub as given, as gh sends it: GitHub, not Baxter,
// refuses an empty or blank one.
func (s *Service) IssueComment(ctx context.Context, in IssueCommentInput) (*api.CommentResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if in.Number <= 0 {
		return nil, fmt.Errorf("%w: issue number must be a positive integer", ErrInvalidInput)
	}

	pair := grants.Pair{
		Permission: githubpolicy.PermIssuesWrite,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	}
	auth, err := s.authorizePair(ctx, in.Identity, "issue_comment", pair)
	if err != nil {
		return nil, err
	}

	var existing ghIssue
	_, err = s.doJSON(ctx, auth, "issue_comment", owner, repo, http.MethodGet,
		append(repositoryPath(auth.RepoID), "issues", strconv.Itoa(in.Number)), nil, nil, &existing)
	if err != nil {
		return nil, s.issueCallError(ctx, auth, "issue_comment", owner, repo, issueGetError(err))
	}
	if existing.Number != in.Number {
		return nil, ErrUpstream
	}
	if existing.isPullRequest() {
		s.logWarn(auth.Client, "github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", "issue_comment", "reason", auditlog.DenialTargetIsPullRequest)
		return nil, pullRequestNotIssue(in.Number, owner, repo, "comment")
	}

	auth, err = s.authorizePair(ctx, in.Identity, "issue_comment", pair)
	if err != nil {
		return nil, err
	}

	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	var created ghComment
	_, err = s.doJSON(ctx, auth, "issue_comment", owner, repo, http.MethodPost,
		append(repositoryPath(auth.RepoID), "issues", strconv.Itoa(in.Number), "comments"),
		nil,
		struct {
			Body string `json:"body"`
		}{Body: in.Body},
		&created,
	)
	if err != nil {
		return nil, s.issueCallError(ctx, auth, "issue_comment", owner, repo, err)
	}
	return &api.CommentResult{HTMLURL: created.HTMLURL}, nil
}

// errIssueTransferred: GitHub answered 301 Moved Permanently for an
// existing issue, as it does for one transferred to another repository
// (https://docs.github.com/en/rest/issues/issues#get-an-issue). The
// redirect is not followed: the grant covers the repository the agent
// named.
var errIssueTransferred = errors.New("github: issue transferred to another repository")

// issueGetError classifies a failed GET of an existing issue: a permanent
// redirect is the issue's transfer. Any other redirect (a temporary one is
// for this request only) stays an unexpected redirect.
func issueGetError(err error) error {
	var redirect *RedirectError
	if errors.As(err, &redirect) && redirect.Permanent() {
		return errIssueTransferred
	}
	return err
}

// issueCallError classifies a failed issue REST call. GitHub answers 410
// Gone both for an issue it deleted and for any issue call in a
// repository with issues disabled; the repository's has_issues tells
// them apart. Any other error is returned as is.
func (s *Service) issueCallError(ctx context.Context, auth *credservice.AuthorizationResult, tool, owner, repo string, err error) error {
	if !isGitHubStatus(err, http.StatusGone) {
		return err
	}
	var repository struct {
		HasIssues *bool `json:"has_issues"`
	}
	if _, lookupErr := s.doJSON(ctx, auth, tool, owner, repo, http.MethodGet, repositoryPath(auth.RepoID), nil, nil, &repository); lookupErr != nil {
		return lookupErr
	}
	if repository.HasIssues != nil && !*repository.HasIssues {
		return errIssuesDisabled
	}
	return err
}

// IssueCreate opens a new issue (requires github:issues:write).
func (s *Service) IssueCreate(ctx context.Context, in IssueCreateInput) (*api.IssueMutationResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Title) == "" {
		return nil, fmt.Errorf("%w: issue title is required", ErrInvalidInput)
	}

	auth, err := s.authorizePair(ctx, in.Identity, "issue_create", grants.Pair{
		Permission: githubpolicy.PermIssuesWrite,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	})
	if err != nil {
		return nil, err
	}

	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	projects, err := s.resolveItemProjects(ctx, in.Identity, auth, "issue_create", owner, repo, in.Projects)
	if err != nil {
		return nil, err
	}
	var out *api.IssueMutationResult
	if len(in.Labels) != 0 {
		out, err = s.createLabeledIssue(ctx, auth, owner, repo, in)
		if err != nil {
			return nil, err
		}
	} else {
		payload := struct {
			Title string `json:"title"`
			Body  string `json:"body"`
		}{Title: in.Title, Body: in.Body}

		var created ghIssue
		_, err = s.doJSON(ctx, auth, "issue_create", owner, repo, http.MethodPost,
			append(repositoryPath(auth.RepoID), "issues"), nil, payload, &created)
		if err != nil {
			return nil, s.issueCallError(ctx, auth, "issue_create", owner, repo, err)
		}
		out = &api.IssueMutationResult{
			Number:      created.Number,
			Title:       created.Title,
			State:       created.State,
			StateReason: created.StateReason,
			HTMLURL:     created.HTMLURL,
		}
	}
	if len(projects) > 0 {
		if err := s.editItemProjects(ctx, auth, "issue_create", owner, repo, "issue", out.Number, projects, nil); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// IssueSetState opens or closes a GitHub issue, refusing pull requests (requires github:issues:write).
func (s *Service) IssueSetState(ctx context.Context, in IssueSetStateInput) (*api.IssueMutationResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if in.Number <= 0 {
		return nil, fmt.Errorf("%w: issue number must be a positive integer", ErrInvalidInput)
	}
	if in.State != "open" && in.State != "closed" {
		return nil, fmt.Errorf("%w: state must be \"open\" or \"closed\"", ErrInvalidInput)
	}
	if in.StateReason != "" && ((in.State == "open" && in.StateReason != "reopened") ||
		(in.State == "closed" && in.StateReason != "completed" && in.StateReason != "not_planned")) {
		return nil, fmt.Errorf("%w: invalid state_reason %q", ErrInvalidInput, in.StateReason)
	}

	pair := grants.Pair{
		Permission: githubpolicy.PermIssuesWrite,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	}
	auth, err := s.authorizePair(ctx, in.Identity, "issue_set_state", pair)
	if err != nil {
		return nil, err
	}

	var existing ghIssue
	_, err = s.doJSON(ctx, auth, "issue_set_state", owner, repo, http.MethodGet,
		append(repositoryPath(auth.RepoID), "issues", strconv.Itoa(in.Number)), nil, nil, &existing)
	if err != nil {
		return nil, s.issueCallError(ctx, auth, "issue_set_state", owner, repo, issueGetError(err))
	}
	if existing.Number != in.Number {
		return nil, ErrUpstream
	}
	if existing.isPullRequest() {
		s.logWarn(auth.Client, "github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", "issue_set_state", "reason", auditlog.DenialTargetIsPullRequest)
		command := "close"
		if in.State == "open" {
			command = "reopen"
		}
		return nil, pullRequestNotIssue(in.Number, owner, repo, command)
	}
	if existing.State != in.State {
		auth, err = s.authorizePair(ctx, in.Identity, "issue_set_state", pair)
		if err != nil {
			return nil, err
		}
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	if existing.State == in.State {
		return &api.IssueMutationResult{Number: existing.Number, Title: existing.Title, State: existing.State,
			StateReason: existing.StateReason, HTMLURL: existing.HTMLURL, Outcome: api.StateUnchanged}, nil
	}

	payload := struct {
		State       string `json:"state"`
		StateReason string `json:"state_reason,omitempty"`
	}{
		State:       in.State,
		StateReason: in.StateReason,
	}

	var updated ghIssue
	_, err = s.doJSON(ctx, auth, "issue_set_state", owner, repo, http.MethodPatch,
		append(repositoryPath(auth.RepoID), "issues", strconv.Itoa(in.Number)), nil, payload, &updated)
	if err != nil {
		return nil, s.issueCallError(ctx, auth, "issue_set_state", owner, repo, err)
	}
	return &api.IssueMutationResult{
		Number:      updated.Number,
		Title:       updated.Title,
		State:       updated.State,
		StateReason: updated.StateReason,
		Outcome:     api.StateChanged,
		HTMLURL:     updated.HTMLURL,
	}, nil
}

// PRCreate creates a pull request targeting an allowed base branch
// (requires github:pull-requests:write).
func (s *Service) PRCreate(ctx context.Context, in PRCreateInput) (*api.PRMutationResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(in.Title) == "" {
		return nil, fmt.Errorf("%w: pull request title is required", ErrInvalidInput)
	}
	if err := ValidateBranch(in.Head); err != nil {
		return nil, fmt.Errorf("invalid head branch: %w", err)
	}
	if in.Base != "" {
		if err := ValidateBranch(in.Base); err != nil {
			return nil, fmt.Errorf("invalid base branch: %w", err)
		}
	}

	canonRepo := strings.ToLower(owner + "/" + repo)
	pair := grants.Pair{
		Permission: githubpolicy.PermPullRequestsWrite,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	}
	auth, err := s.authorizePair(ctx, in.Identity, "pr_create", pair)
	if err != nil {
		return nil, err
	}

	base := in.Base
	if base == "" {
		// Fetch repo metadata to resolve the default branch when --base is omitted.
		var repoInfo ghRepo
		_, err = s.doJSON(ctx, auth, "pr_create", owner, repo, http.MethodGet,
			repositoryPath(auth.RepoID), nil, nil, &repoInfo)
		if err != nil {
			return nil, err
		}
		if auth.RepoID != repoInfo.ID {
			return nil, repositoryChanged(owner + "/" + repo)
		}
		defaultBranch := repoInfo.DefaultBranch
		if defaultBranch == "" || ValidateBranch(defaultBranch) != nil {
			return nil, fmt.Errorf("%w: repository default branch unavailable", ErrUpstream)
		}
		base = defaultBranch
		if err := s.checkPRBaseAllowed(auth, "pr_create", canonRepo, base); err != nil {
			return nil, err
		}
		auth, err = s.authorizePair(ctx, in.Identity, "pr_create", pair)
		if err != nil {
			return nil, err
		}
	} else if err := s.checkPRBaseAllowed(auth, "pr_create", canonRepo, base); err != nil {
		return nil, err
	}

	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	projects, err := s.resolveItemProjects(ctx, in.Identity, auth, "pr_create", owner, repo, in.Projects)
	if err != nil {
		return nil, err
	}
	payload := struct {
		Title string `json:"title"`
		Head  string `json:"head"`
		Base  string `json:"base"`
		Body  string `json:"body,omitempty"`
		Draft bool   `json:"draft,omitzero"`
	}{
		Title: in.Title,
		Head:  in.Head,
		Base:  base,
		Body:  in.Body,
		Draft: in.Draft,
	}

	var created ghPullRequest
	_, err = s.doJSON(ctx, auth, "pr_create", owner, repo, http.MethodPost,
		append(repositoryPath(auth.RepoID), "pulls"), nil, payload, &created)
	if err != nil {
		return nil, err
	}
	if len(projects) > 0 {
		if err := s.editItemProjects(ctx, auth, "pr_create", owner, repo, "pullRequest", created.Number, projects, nil); err != nil {
			return nil, err
		}
	}

	return &api.PRMutationResult{
		Number:  created.Number,
		Title:   created.Title,
		State:   created.State,
		Draft:   created.Draft,
		HeadRef: created.Head.Ref,
		HeadSHA: created.Head.SHA,
		BaseRef: created.Base.Ref,
		HTMLURL: created.HTMLURL,
	}, nil
}

func (s *Service) checkPRBaseAllowed(auth *credservice.AuthorizationResult, tool, canonRepo, base string) error {
	ghCfg, _, cfgErr := s.githubConfig()
	if cfgErr != nil {
		return cfgErr
	}
	if rp, ok := ghCfg.Repos[canonRepo]; ok && rp.AllowedBases != nil {
		if !slices.Contains(rp.AllowedBases, base) {
			s.logWarn(auth.Client, "github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", tool, "reason", auditlog.DenialBaseNotAllowed)
			return &PolicyDeniedError{Message: fmt.Sprintf(
				"Base branch %q is not allowed for %s; allowed bases: %s. Ask the human to allow another base.",
				base, canonRepo, strings.Join(rp.AllowedBases, ", "))}
		}
	}
	return nil
}

func (s *Service) authorizePRWrite(ctx context.Context, identity credservice.Identity, tool, owner, repo string, number int) (*credservice.AuthorizationResult, ghPullRequest, error) {
	pair := grants.Pair{
		Permission: githubpolicy.PermPullRequestsWrite,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	}
	auth, err := s.authorizePair(ctx, identity, tool, pair)
	if err != nil {
		return nil, ghPullRequest{}, err
	}
	var pr ghPullRequest
	_, err = s.doJSON(ctx, auth, tool, owner, repo, http.MethodGet,
		append(repositoryPath(auth.RepoID), "pulls", strconv.Itoa(number)), nil, nil, &pr)
	if err != nil {
		return nil, ghPullRequest{}, err
	}
	if pr.Number != number {
		return nil, ghPullRequest{}, ErrUpstream
	}
	auth, err = s.authorizePair(ctx, identity, tool, pair)
	if err != nil {
		return nil, ghPullRequest{}, err
	}
	if err := credservice.CheckAgentOperation(ctx, auth); err != nil {
		return nil, ghPullRequest{}, err
	}
	return auth, pr, nil
}

// PREdit edits title, body, state, or draft status of a pull request
// (requires github:pull-requests:write).
func (s *Service) PREdit(ctx context.Context, in PREditInput) (*api.PRMutationResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if in.Number <= 0 {
		return nil, fmt.Errorf("%w: pull request number must be a positive integer", ErrInvalidInput)
	}
	editProjects := len(in.AddProjects)+len(in.RemoveProjects) > 0
	if in.Draft != nil && (in.Title != nil || in.Body != nil || in.State != "" || editProjects) ||
		in.State != "" && editProjects ||
		in.Title == nil && in.Body == nil && in.State == "" && in.Draft == nil && !editProjects {
		return nil, ErrInvalidInput
	}
	if in.State != "" && in.State != "open" && in.State != "closed" {
		return nil, fmt.Errorf("%w: state must be \"open\" or \"closed\"", ErrInvalidInput)
	}

	auth, pr, err := s.authorizePRWrite(ctx, in.Identity, "pr_edit", owner, repo, in.Number)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	if in.Draft != nil {
		return s.setPRDraft(ctx, auth, owner, repo, pr, *in.Draft)
	}
	var addProjects, removeProjects []itemProject
	if editProjects {
		if addProjects, err = s.resolveItemProjects(ctx, in.Identity, auth, "pr_edit", owner, repo, in.AddProjects); err != nil {
			return nil, err
		}
		if removeProjects, err = s.resolveItemProjects(ctx, in.Identity, auth, "pr_edit", owner, repo, in.RemoveProjects); err != nil {
			return nil, err
		}
		if in.Title == nil && in.Body == nil {
			if err := s.editItemProjects(ctx, auth, "pr_edit", owner, repo, "pullRequest", in.Number, addProjects, removeProjects); err != nil {
				return nil, err
			}
			return &api.PRMutationResult{Number: in.Number, Title: pr.Title, State: pr.State,
				Draft: pr.Draft, HeadRef: pr.Head.Ref, HeadSHA: pr.Head.SHA,
				BaseRef: pr.Base.Ref, HTMLURL: pr.HTMLURL}, nil
		}
	}
	if in.State != "" && (pr.Merged || pr.State == in.State) {
		outcome := api.StateUnchanged
		if pr.Merged {
			outcome = api.StateMerged
		}
		return &api.PRMutationResult{Number: in.Number, Title: pr.Title, State: pr.State,
			Draft: pr.Draft, HeadRef: pr.Head.Ref, HeadSHA: pr.Head.SHA,
			BaseRef: pr.Base.Ref, HTMLURL: pr.HTMLURL, Outcome: outcome}, nil
	}

	payload := struct {
		Title *string `json:"title,omitzero"`
		Body  *string `json:"body,omitzero"`
		State string  `json:"state,omitempty"`
	}{
		Title: in.Title,
		Body:  in.Body,
		State: in.State,
	}

	var updated ghPullRequest
	_, err = s.doJSON(ctx, auth, "pr_edit", owner, repo, http.MethodPatch,
		append(repositoryPath(auth.RepoID), "pulls", strconv.Itoa(in.Number)), nil, payload, &updated)
	if err != nil {
		return nil, err
	}
	if updated.Number != in.Number {
		return nil, ErrUpstream
	}
	res := &api.PRMutationResult{
		Number:  updated.Number,
		Title:   updated.Title,
		State:   updated.State,
		Draft:   updated.Draft,
		HeadRef: updated.Head.Ref,
		HeadSHA: updated.Head.SHA,
		BaseRef: updated.Base.Ref,
		HTMLURL: updated.HTMLURL,
	}
	if in.State != "" {
		res.Outcome = api.StateChanged
	}
	if editProjects {
		if err := s.editItemProjects(ctx, auth, "pr_edit", owner, repo, "pullRequest", in.Number, addProjects, removeProjects); err != nil {
			return nil, err
		}
	}
	return res, nil
}

// PRComment posts a comment on a pull request (requires github:pull-requests:write).
// The body goes to GitHub as given, as with IssueComment.
func (s *Service) PRComment(ctx context.Context, in PRCommentInput) (*api.CommentResult, error) {
	ctx, endOperation := credservice.WithOperation(ctx)
	defer endOperation()
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if in.Number <= 0 {
		return nil, fmt.Errorf("%w: pull request number must be a positive integer", ErrInvalidInput)
	}

	auth, _, err := s.authorizePRWrite(ctx, in.Identity, "pr_comment", owner, repo, in.Number)
	if err != nil {
		return nil, err
	}

	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	var created ghComment
	_, err = s.doJSON(ctx, auth, "pr_comment", owner, repo, http.MethodPost,
		append(repositoryPath(auth.RepoID), "issues", strconv.Itoa(in.Number), "comments"),
		nil,
		struct {
			Body string `json:"body"`
		}{Body: in.Body},
		&created,
	)
	if err != nil {
		return nil, err
	}
	return &api.CommentResult{HTMLURL: created.HTMLURL}, nil
}
