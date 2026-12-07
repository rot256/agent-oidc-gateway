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

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// View inputs pair an internal authenticated identity with the view selector.
type IssueViewInput struct {
	Identity        credservice.Identity
	Repo            string
	Number          int
	IncludeComments bool
}

type PRViewInput = IssueViewInput

// CIRunsInput are the arguments for ci_runs (github:read).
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

// CIRunItem describes a single GitHub Actions workflow run with author attribution.
type CIRunItem = api.CIRunItem

// CIRunsResult is the structured output of ci_runs.
type CIRunsResult = api.CIRunsResult

// CILogInput are the arguments for ci_log (github:read).
type CILogInput struct {
	Identity credservice.Identity
	Repo     string
	RunID    int64
	JobID    int64
}

// CILogResult is the structured output of ci_log.
type CILogResult = api.CILogResult

// IssueCommentInput are the arguments for issue_comment (github:comment).
type IssueCommentInput struct {
	Identity credservice.Identity
	Repo     string
	Number   int
	Body     string
}

// CommentResult is the structured output of issue_comment and pr_comment.
type CommentResult = api.CommentResult

// IssueCreateInput are the arguments for issue_create (github:issue).
type IssueCreateInput struct {
	Identity credservice.Identity
	Repo     string
	Title    string
	Body     string
	Labels   []string
}

// IssueSetStateInput are the arguments for issue_set_state (github:issue).
type IssueSetStateInput struct {
	Identity    credservice.Identity
	Repo        string
	Number      int
	State       string
	StateReason string
}

// IssueMutationResult is the structured output of issue_create and issue_set_state.
type IssueMutationResult = api.IssueMutationResult

// PRCreateInput are the arguments for pr_create (github:pr).
type PRCreateInput struct {
	Identity credservice.Identity
	Repo     string
	Title    string
	Body     string
	Head     string
	Base     string
	Draft    bool
}

// PREditInput are the arguments for pr_edit (github:pr).
type PREditInput struct {
	Identity credservice.Identity
	Repo     string
	Number   int
	Title    *string
	Body     *string
	State    string
}

// PRCommentInput are the arguments for pr_comment (github:pr).
type PRCommentInput struct {
	Identity credservice.Identity
	Repo     string
	Number   int
	Body     string
}

// PRMutationResult is the structured output of pr_create and pr_edit.
type PRMutationResult = api.PRMutationResult

// PRMergeInput are the arguments for pr_merge (github:merge).
type PRMergeInput struct {
	Identity        credservice.Identity
	Repo            string
	Number          int
	Method          string
	ExpectedHeadSHA string
}

// PRMergeResult is the structured output of pr_merge.
type PRMergeResult = api.PRMergeResult

// CIRerunInput are the arguments for ci_rerun (github:ci-rerun).
type CIRerunInput struct {
	Identity credservice.Identity
	Repo     string
	RunID    int64
}

// CIRerunResult is the structured output of ci_rerun.
type CIRerunResult = api.CIRerunResult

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
	PullRequest       *json.RawMessage `json:"pull_request,omitempty"`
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
	ID                int64  `json:"id"`
	User              ghUser `json:"user"`
	AuthorAssociation string `json:"author_association"`
	Body              string `json:"body"`
	HTMLURL           string `json:"html_url"`
	CreatedAt         string `json:"created_at"`
}

type ghPRRef struct {
	Ref  string `json:"ref"`
	SHA  string `json:"sha"`
	Repo *struct {
		ID       int64  `json:"id"`
		FullName string `json:"full_name"`
	} `json:"repo"`
}

type ghPullRequest struct {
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

func (s *Service) authorizeForTool(ctx context.Context, identity credservice.Identity, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	auth, err := s.auth.Authorize(ctx, identity, pair)
	if err != nil {
		return nil, err
	}
	if id, ok := ctx.Value(toolRepositoryKey{}).(*int64); ok {
		if *id != 0 && *id != auth.RepoID {
			return nil, credservice.ErrRepositoryIdentity
		}
		*id = auth.RepoID
	}
	return auth, nil
}

func (s *Service) authorizePair(ctx context.Context, identity credservice.Identity, tool, canonRepo string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	auth, err := s.authorizeForTool(ctx, identity, pair)
	if err != nil {
		s.logWarn("github_tool_denied", "tool", tool, "repo", canonRepo, "reason", "access_denied")
		return nil, err
	}
	return auth, nil
}

// CILog fetches a workflow run or job log server-side without forwarding the
// GitHub token to redirect targets, bounds compressed and expanded sizes, and
// returns an excerpt of the failed job (requires github:read).
func (s *Service) CILog(ctx context.Context, in CILogInput) (*CILogResult, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if (in.RunID <= 0 && in.JobID <= 0) || in.RunID < 0 || in.JobID < 0 {
		return nil, fmt.Errorf("%w: run_id or job_id must be a positive integer", ErrInvalidInput)
	}
	if in.RunID > 0 && in.JobID > 0 {
		return nil, fmt.Errorf("%w: specify either run_id or job_id, not both", ErrInvalidInput)
	}

	canonRepo := strings.ToLower(owner + "/" + repo)
	pair := grants.Pair{
		Permission: "github:read",
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	}
	auth, err := s.authorizePair(ctx, in.Identity, "ci_log", canonRepo, pair)
	if err != nil {
		return nil, err
	}

	var segments []string
	if in.JobID > 0 {
		segments = []string{"repos", owner, repo, "actions", "jobs", strconv.FormatInt(in.JobID, 10), "logs"}
	} else {
		segments = []string{"repos", owner, repo, "actions", "runs", strconv.FormatInt(in.RunID, 10), "logs"}
	}

	reauth := func() (*credservice.AuthorizationResult, error) {
		return s.authorizePair(ctx, in.Identity, "ci_log", canonRepo, pair)
	}
	raw, err := s.fetchLogBytes(ctx, auth, reauth, "ci_log", owner, repo, segments)
	if err != nil {
		return nil, err
	}

	jobName, excerpt, truncated, err := extractFailedLogExcerpt(raw, s.maxExpandedLogBytes, s.maxLogExcerptBytes)
	if err != nil {
		return nil, err
	}

	return &CILogResult{
		RunID:     in.RunID,
		JobID:     in.JobID,
		JobName:   jobName,
		Excerpt:   excerpt,
		Truncated: truncated,
	}, nil
}

// IssueComment posts a comment on a GitHub issue, refusing pull requests (requires github:comment).
func (s *Service) IssueComment(ctx context.Context, in IssueCommentInput) (*CommentResult, error) {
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
	if strings.TrimSpace(in.Body) == "" {
		return nil, fmt.Errorf("%w: comment body is required", ErrInvalidInput)
	}

	canonRepo := strings.ToLower(owner + "/" + repo)
	pair := grants.Pair{
		Permission: "github:comment",
		Target:     grants.Target{Kind: grants.TargetRepoPR, Owner: owner, Repo: repo, PR: in.Number},
	}
	auth, err := s.authorizePair(ctx, in.Identity, "issue_comment", canonRepo, pair)
	if err != nil {
		return nil, err
	}

	var existing ghIssue
	_, err = s.doJSON(ctx, auth, "issue_comment", owner, repo, http.MethodGet,
		[]string{"repos", owner, repo, "issues", strconv.Itoa(in.Number)}, nil, nil, &existing)
	if err != nil {
		return nil, err
	}
	if existing.Number != in.Number {
		return nil, ErrUpstream
	}
	if existing.isPullRequest() {
		s.logWarn("github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", "issue_comment", "repo", canonRepo, "reason", "target_is_pull_request")
		return nil, fmt.Errorf("%w: #%d is a pull request, not an issue", ErrPolicyDenied, in.Number)
	}

	auth, err = s.authorizePair(ctx, in.Identity, "issue_comment", canonRepo, pair)
	if err != nil {
		return nil, err
	}

	var created ghComment
	_, err = s.doJSON(ctx, auth, "issue_comment", owner, repo, http.MethodPost,
		[]string{"repos", owner, repo, "issues", strconv.Itoa(in.Number), "comments"},
		nil,
		struct {
			Body string `json:"body"`
		}{Body: in.Body},
		&created,
	)
	if err != nil {
		return nil, err
	}
	return &CommentResult{
		ID:                created.ID,
		Author:            created.User.Login,
		AuthorAssociation: created.AuthorAssociation,
		Body:              created.Body,
		HTMLURL:           created.HTMLURL,
		CreatedAt:         created.CreatedAt,
	}, nil
}

// IssueCreate opens a new issue (requires github:issue).
func (s *Service) IssueCreate(ctx context.Context, in IssueCreateInput) (*IssueMutationResult, error) {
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

	canonRepo := strings.ToLower(owner + "/" + repo)
	auth, err := s.authorizePair(ctx, in.Identity, "issue_create", canonRepo, grants.Pair{
		Permission: "github:issue",
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	})
	if err != nil {
		return nil, err
	}

	payload := struct {
		Title  string   `json:"title"`
		Body   string   `json:"body,omitempty"`
		Labels []string `json:"labels,omitempty"`
	}{
		Title:  in.Title,
		Body:   in.Body,
		Labels: in.Labels,
	}

	var created ghIssue
	_, err = s.doJSON(ctx, auth, "issue_create", owner, repo, http.MethodPost,
		[]string{"repos", owner, repo, "issues"}, nil, payload, &created)
	if err != nil {
		return nil, err
	}
	return &IssueMutationResult{
		Number:      created.Number,
		Title:       created.Title,
		State:       created.State,
		StateReason: created.StateReason,
		HTMLURL:     created.HTMLURL,
	}, nil
}

// IssueSetState opens or closes a GitHub issue, refusing pull requests (requires github:issue).
func (s *Service) IssueSetState(ctx context.Context, in IssueSetStateInput) (*IssueMutationResult, error) {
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

	canonRepo := strings.ToLower(owner + "/" + repo)
	pair := grants.Pair{
		Permission: "github:issue",
		Target:     grants.Target{Kind: grants.TargetRepoPR, Owner: owner, Repo: repo, PR: in.Number},
	}
	auth, err := s.authorizePair(ctx, in.Identity, "issue_set_state", canonRepo, pair)
	if err != nil {
		return nil, err
	}

	var existing ghIssue
	_, err = s.doJSON(ctx, auth, "issue_set_state", owner, repo, http.MethodGet,
		[]string{"repos", owner, repo, "issues", strconv.Itoa(in.Number)}, nil, nil, &existing)
	if err != nil {
		return nil, err
	}
	if existing.Number != in.Number {
		return nil, ErrUpstream
	}
	if existing.isPullRequest() {
		s.logWarn("github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", "issue_set_state", "repo", canonRepo, "reason", "target_is_pull_request")
		return nil, fmt.Errorf("%w: #%d is a pull request, not an issue", ErrPolicyDenied, in.Number)
	}
	if existing.State == in.State {
		return &IssueMutationResult{Number: existing.Number, Title: existing.Title, State: existing.State,
			StateReason: existing.StateReason, HTMLURL: existing.HTMLURL, Outcome: api.StateUnchanged}, nil
	}

	auth, err = s.authorizePair(ctx, in.Identity, "issue_set_state", canonRepo, pair)
	if err != nil {
		return nil, err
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
		[]string{"repos", owner, repo, "issues", strconv.Itoa(in.Number)}, nil, payload, &updated)
	if err != nil {
		return nil, err
	}
	return &IssueMutationResult{
		Number:      updated.Number,
		Title:       updated.Title,
		State:       updated.State,
		StateReason: updated.StateReason,
		Outcome:     api.StateChanged,
		HTMLURL:     updated.HTMLURL,
	}, nil
}

// PRCreate creates a pull request from a session-owned branch targeting the
// repository's default branch (requires github:pr).
func (s *Service) PRCreate(ctx context.Context, in PRCreateInput) (*PRMutationResult, error) {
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
	if err := ValidateBranch(owner, repo, in.Head); err != nil {
		return nil, fmt.Errorf("%w: invalid head branch", ErrInvalidInput)
	}
	if in.Base != "" {
		if err := ValidateBranch(owner, repo, in.Base); err != nil {
			return nil, fmt.Errorf("%w: invalid base branch", ErrInvalidInput)
		}
	}

	canonRepo := strings.ToLower(owner + "/" + repo)
	pair := grants.Pair{
		Permission: "github:pr",
		Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: owner, Repo: repo, Branch: in.Head},
	}
	auth, err := s.authorizePair(ctx, in.Identity, "pr_create", canonRepo, pair)
	if err != nil {
		return nil, err
	}

	if !auth.BranchPrefix.OwnsBranch(in.Head) {
		s.logWarn("github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", "pr_create", "repo", canonRepo, "reason", "head_prefix_mismatch")
		return nil, fmt.Errorf("%w: head branch must be under %s", ErrPolicyDenied, auth.BranchPrefix.String())
	}

	// Fetch repo metadata to enforce base == default_branch.
	var repoInfo ghRepo
	_, err = s.doJSON(ctx, auth, "pr_create", owner, repo, http.MethodGet,
		[]string{"repos", owner, repo}, nil, nil, &repoInfo)
	if err != nil {
		return nil, err
	}
	if auth.RepoID != repoInfo.ID {
		return nil, credservice.ErrRepositoryIdentity
	}
	defaultBranch := strings.TrimSpace(repoInfo.DefaultBranch)
	if defaultBranch == "" {
		return nil, fmt.Errorf("%w: repository default branch unavailable", ErrUpstream)
	}

	base := in.Base
	if base == "" {
		base = defaultBranch
	}
	if err := s.checkPRBaseAllowed(auth, "pr_create", canonRepo, base, defaultBranch); err != nil {
		return nil, err
	}

	auth, err = s.authorizePair(ctx, in.Identity, "pr_create", canonRepo, pair)
	if err != nil {
		return nil, err
	}

	payload := struct {
		Title string `json:"title"`
		Head  string `json:"head"`
		Base  string `json:"base"`
		Body  string `json:"body,omitempty"`
		Draft bool   `json:"draft,omitempty"`
	}{
		Title: in.Title,
		Head:  in.Head,
		Base:  base,
		Body:  in.Body,
		Draft: in.Draft,
	}

	var created ghPullRequest
	_, err = s.doJSON(ctx, auth, "pr_create", owner, repo, http.MethodPost,
		[]string{"repos", owner, repo, "pulls"}, nil, payload, &created)
	if err != nil {
		return nil, err
	}

	return &PRMutationResult{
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

func (s *Service) checkPRBaseAllowed(auth *credservice.AuthorizationResult, tool, canonRepo, base, defaultBranch string) error {
	if base != defaultBranch {
		s.logWarn("github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", tool, "repo", canonRepo, "reason", "non_default_base")
		return fmt.Errorf("%w: base branch must be the repository default branch %q", ErrPolicyDenied, defaultBranch)
	}
	ghCfg, _, cfgErr := s.githubConfig()
	if cfgErr != nil {
		return cfgErr
	}
	if rp, ok := ghCfg.Repos[canonRepo]; ok && len(rp.AllowedBases) > 0 && !slices.Contains(rp.AllowedBases, base) {
		s.logWarn("github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", tool, "repo", canonRepo, "reason", "base_not_allowed")
		return fmt.Errorf("%w: base branch %q is not allowed for %s", ErrPolicyDenied, base, canonRepo)
	}
	return nil
}

var errOwnedPRDenied = fmt.Errorf("%w: pull request is not accessible", ErrPolicyDenied)

func ownedPRDenied(_ int) error { return errOwnedPRDenied }

func (s *Service) doOwnedPRFetch(
	ctx context.Context,
	cand *credservice.PROwnershipCandidate,
	tool, owner, repo string,
	segments []string,
	dst any,
) (*credservice.AuthorizationResult, error) {
	for {
		fetchAuth, err := cand.LiveFetchAuth()
		if err != nil {
			return nil, err
		}
		_, err = s.doJSON(ctx, fetchAuth, tool, owner, repo, http.MethodGet, segments, nil, nil, dst)
		if err == nil {
			return fetchAuth, nil
		}
		// If the selected captured grant ended while another originally
		// captured candidate grant is still live, reselect and retry.
		if isAuthEnded(fetchAuth) {
			if next, nextErr := cand.LiveFetchAuth(); nextErr == nil && next != fetchAuth {
				continue
			}
			return nil, credservice.ErrAccessDenied
		}
		return nil, err
	}
}

type ownedPR struct {
	credservice.OwnedPRMetadata
	pr ghPullRequest
}

func (s *Service) authorizeOwnedPR(ctx context.Context, identity credservice.Identity, tool, owner, repo string, number int) (*credservice.AuthorizationResult, ownedPR, error) {
	canonRepo := strings.ToLower(owner + "/" + repo)
	cand, err := s.auth.CapturePROwnership(ctx, identity, owner, repo, number)
	if err != nil {
		s.logWarn("github_tool_denied", "tool", tool, "repo", canonRepo, "reason", "access_denied")
		return nil, ownedPR{}, err
	}
	if id, ok := ctx.Value(toolRepositoryKey{}).(*int64); ok {
		if *id != 0 && *id != cand.RepoID {
			return nil, ownedPR{}, credservice.ErrRepositoryIdentity
		}
		*id = cand.RepoID
	}

	// Fetch repository default-branch policy first so the PR metadata check
	// runs immediately before the mutation with no intervening round trips.
	var repoInfo ghRepo
	if _, err := s.doOwnedPRFetch(ctx, cand, tool, owner, repo, []string{"repos", owner, repo}, &repoInfo); err != nil {
		return nil, ownedPR{}, err
	}
	if repoInfo.ID != cand.RepoID {
		return nil, ownedPR{}, credservice.ErrRepositoryIdentity
	}
	defaultBranch := strings.TrimSpace(repoInfo.DefaultBranch)
	if defaultBranch == "" {
		return nil, ownedPR{}, fmt.Errorf("%w: repository default branch unavailable", ErrUpstream)
	}

	// Fetch fresh PR metadata to verify same-repository branch-prefix ownership
	// and captured grant coverage right before mutation. Missing, forked,
	// foreign, or ungranted PRs return the same denial with no branch or
	// existence metadata.
	var pr ghPullRequest
	_, err = s.doOwnedPRFetch(ctx, cand, tool, owner, repo,
		[]string{"repos", owner, repo, "pulls", strconv.Itoa(number)}, &pr)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			s.logWarn("github_tool_denied", "session", cand.SessionID, "tool", tool, "repo", canonRepo, "reason", "pr_not_accessible")
			return nil, ownedPR{}, ownedPRDenied(number)
		}
		return nil, ownedPR{}, err
	}
	if pr.Number != number || pr.Head.Repo == nil || pr.Head.Repo.ID != cand.RepoID ||
		!strings.EqualFold(strings.TrimSpace(pr.Head.Repo.FullName), canonRepo) {
		s.logWarn("github_tool_denied", "session", cand.SessionID, "tool", tool, "repo", canonRepo, "reason", "head_repo_mismatch")
		return nil, ownedPR{}, ownedPRDenied(number)
	}
	if pr.Base.Repo == nil || pr.Base.Repo.ID != cand.RepoID ||
		!strings.EqualFold(strings.TrimSpace(pr.Base.Repo.FullName), canonRepo) {
		s.logWarn("github_tool_denied", "session", cand.SessionID, "tool", tool, "repo", canonRepo, "reason", "base_repo_mismatch")
		return nil, ownedPR{}, ownedPRDenied(number)
	}
	if ValidateBranch(owner, repo, pr.Head.Ref) != nil || !cand.BranchPrefix.OwnsBranch(pr.Head.Ref) {
		s.logWarn("github_tool_denied", "session", cand.SessionID, "tool", tool, "repo", canonRepo, "reason", "head_prefix_mismatch")
		return nil, ownedPR{}, ownedPRDenied(number)
	}
	if ValidateBranch(owner, repo, pr.Base.Ref) != nil {
		s.logWarn("github_tool_denied", "session", cand.SessionID, "tool", tool, "repo", canonRepo, "reason", "invalid_base_branch")
		return nil, ownedPR{}, ownedPRDenied(number)
	}

	meta := credservice.OwnedPRMetadata{
		HeadRepoID: pr.Head.Repo.ID,
		BaseRepoID: pr.Base.Repo.ID,
		HeadRef:    pr.Head.Ref,
		BaseRef:    pr.Base.Ref,
	}
	// Check exact captured grant coverage BEFORE evaluating base-branch policy
	// so ungranted sibling PRs never disclose default/base branch details.
	// VerifyOwnedPR runs locally with zero network round trips.
	auth, err := s.auth.VerifyOwnedPR(credservice.WithoutGrantActivity(ctx), identity, cand, meta)
	if err != nil {
		s.logWarn("github_tool_denied", "session", cand.SessionID, "tool", tool, "repo", canonRepo, "reason", "access_denied")
		if errors.Is(err, credservice.ErrPRNotOwned) {
			return nil, ownedPR{}, ownedPRDenied(number)
		}
		return nil, ownedPR{}, err
	}
	if err := s.checkPRBaseAllowed(auth, tool, canonRepo, pr.Base.Ref, defaultBranch); err != nil {
		return nil, ownedPR{}, ownedPRDenied(number)
	}
	auth, err = s.auth.VerifyOwnedPR(ctx, identity, cand, meta)
	if err != nil {
		s.logWarn("github_tool_denied", "session", cand.SessionID, "tool", tool, "repo", canonRepo, "reason", "access_denied")
		if errors.Is(err, credservice.ErrPRNotOwned) {
			return nil, ownedPR{}, ownedPRDenied(number)
		}
		return nil, ownedPR{}, err
	}
	if err := credservice.CheckAgentOperation(ctx, auth); err != nil {
		return nil, ownedPR{}, err
	}
	return auth, ownedPR{meta, pr}, nil
}

// PREdit edits title, body, or state of a PR created by this session (requires github:pr).
// Base is intentionally excluded so an agent cannot retarget a PR to another branch.
func (s *Service) PREdit(ctx context.Context, in PREditInput) (*PRMutationResult, error) {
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
	if in.Title == nil && in.Body == nil && in.State == "" {
		return nil, fmt.Errorf("%w: at least one of title, body, or state must be set", ErrInvalidInput)
	}
	if in.State != "" && in.State != "open" && in.State != "closed" {
		return nil, fmt.Errorf("%w: state must be \"open\" or \"closed\"", ErrInvalidInput)
	}

	auth, meta, err := s.authorizeOwnedPR(ctx, in.Identity, "pr_edit", owner, repo, in.Number)
	if err != nil {
		return nil, err
	}
	if in.State != "" && (meta.pr.Merged || meta.pr.State == in.State) {
		outcome := api.StateUnchanged
		if meta.pr.Merged {
			outcome = api.StateMerged
		}
		return &PRMutationResult{Number: in.Number, Title: meta.pr.Title, State: meta.pr.State,
			Draft: meta.pr.Draft, HeadRef: meta.HeadRef, HeadSHA: meta.pr.Head.SHA,
			BaseRef: meta.BaseRef, HTMLURL: meta.pr.HTMLURL, Outcome: outcome}, nil
	}

	payload := struct {
		Title *string `json:"title,omitempty"`
		Body  *string `json:"body,omitempty"`
		State string  `json:"state,omitempty"`
	}{
		Title: in.Title,
		Body:  in.Body,
		State: in.State,
	}

	// Accepted race: GitHub's PATCH /pulls/{number} API has no conditional
	// head-ref or base-ref precondition, so a collaborator could retarget the
	// PR between the fresh GET above and this PATCH. Never return upstream
	// metadata that does not match the verified ownership decision.
	var updated ghPullRequest
	_, err = s.doJSON(ctx, auth, "pr_edit", owner, repo, http.MethodPatch,
		[]string{"repos", owner, repo, "pulls", strconv.Itoa(in.Number)}, nil, payload, &updated)
	if err != nil {
		return nil, err
	}
	verifiedResponse := updated.Head.Repo != nil && updated.Head.Repo.ID == meta.HeadRepoID &&
		updated.Base.Repo != nil && updated.Base.Repo.ID == meta.BaseRepoID &&
		updated.Head.Ref == meta.HeadRef && updated.Base.Ref == meta.BaseRef && updated.Number == in.Number
	res := &PRMutationResult{
		Number:  in.Number,
		HeadRef: meta.HeadRef,
		BaseRef: meta.BaseRef,
	}
	if verifiedResponse {
		res.Number = updated.Number
		res.Title = updated.Title
		res.State = updated.State
		res.Draft = updated.Draft
		res.HeadSHA = updated.Head.SHA
		res.HTMLURL = updated.HTMLURL
		if in.State != "" {
			res.Outcome = api.StateChanged
		}
	}
	return res, nil
}

// PRComment posts a comment on a PR created by this session (requires github:pr).
func (s *Service) PRComment(ctx context.Context, in PRCommentInput) (*CommentResult, error) {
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
	if strings.TrimSpace(in.Body) == "" {
		return nil, fmt.Errorf("%w: comment body is required", ErrInvalidInput)
	}

	auth, _, err := s.authorizeOwnedPR(ctx, in.Identity, "pr_comment", owner, repo, in.Number)
	if err != nil {
		return nil, err
	}

	// Accepted race: GitHub's POST /issues/{number}/comments API has no
	// conditional head-ref or base-ref precondition.
	var created ghComment
	_, err = s.doJSON(ctx, auth, "pr_comment", owner, repo, http.MethodPost,
		[]string{"repos", owner, repo, "issues", strconv.Itoa(in.Number), "comments"},
		nil,
		struct {
			Body string `json:"body"`
		}{Body: in.Body},
		&created,
	)
	if err != nil {
		return nil, err
	}
	return &CommentResult{
		ID:                created.ID,
		Author:            created.User.Login,
		AuthorAssociation: created.AuthorAssociation,
		Body:              created.Body,
		HTMLURL:           created.HTMLURL,
		CreatedAt:         created.CreatedAt,
	}, nil
}

// CIRerun re-runs a workflow run whose head branch or PR is within the grant's
// target, refusing workflow_dispatch, schedule, release, and tag triggers (requires github:ci-rerun).
func (s *Service) CIRerun(ctx context.Context, in CIRerunInput) (*CIRerunResult, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if in.RunID <= 0 {
		return nil, fmt.Errorf("%w: run_id must be a positive integer", ErrInvalidInput)
	}

	canonRepo := strings.ToLower(owner + "/" + repo)

	// Refuse before any GitHub request if the session holds no live github:ci-rerun
	// grant targeting this repository.
	candidatePairs, err := s.liveRepoPairs(ctx, in.Identity, "github:ci-rerun", owner, repo,
		grants.TargetRepo, grants.TargetRepoBranch, grants.TargetRepoPR)
	if err != nil {
		return nil, err
	}
	if len(candidatePairs) == 0 {
		s.logWarn("github_tool_denied", "tool", "ci_rerun", "repo", canonRepo, "reason", "access_denied")
		return nil, fmt.Errorf("%w: missing github:ci-rerun %s", credservice.ErrAccessDenied, canonRepo)
	}

	// Verify live grant / introspection before fetching run metadata.
	preAuth, err := s.authorizeForTool(ctx, in.Identity, candidatePairs[0])
	if err != nil {
		s.logWarn("github_tool_denied", "tool", "ci_rerun", "repo", canonRepo, "reason", "access_denied")
		return nil, err
	}

	var run ghWorkflowRun
	_, err = s.doJSON(ctx, preAuth, "ci_rerun", owner, repo, http.MethodGet,
		[]string{"repos", owner, repo, "actions", "runs", strconv.FormatInt(in.RunID, 10)}, nil, nil, &run)
	if err != nil {
		return nil, err
	}

	if run.ID != in.RunID {
		return nil, fmt.Errorf("%w: workflow run ID does not match request", ErrPolicyDenied)
	}
	if forbidden, reason := isForbiddenRerunTrigger(run); forbidden {
		s.logWarn("github_tool_denied", "session", preAuth.SessionID, "grant", preAuth.GrantID, "tool", "ci_rerun", "repo", canonRepo, "reason", "forbidden_trigger")
		return nil, fmt.Errorf("%w: %s", ErrPolicyDenied, reason)
	}
	if run.Repository != nil && run.Repository.FullName != "" && !strings.EqualFold(strings.TrimSpace(run.Repository.FullName), canonRepo) {
		s.logWarn("github_tool_denied", "session", preAuth.SessionID, "grant", preAuth.GrantID, "tool", "ci_rerun", "repo", canonRepo, "reason", "repo_mismatch")
		return nil, fmt.Errorf("%w: workflow run repository does not match %s", ErrPolicyDenied, canonRepo)
	}

	isPush := strings.EqualFold(strings.TrimSpace(run.Event), "push")
	if isPush && (preAuth.SessionID == "" || !preAuth.BranchPrefix.OwnsBranch(run.HeadBranch) ||
		ValidateBranch(owner, repo, run.HeadBranch) != nil) {
		s.logWarn("github_tool_denied", "session", preAuth.SessionID, "grant", preAuth.GrantID, "tool", "ci_rerun", "repo", canonRepo, "reason", "outside_session_branch_prefix")
		return nil, fmt.Errorf("%w: push workflows must be on a branch in the calling session's namespace", ErrPolicyDenied)
	}

	// Authorize against repo-wide, head branch, or associated PR within the grant.
	auth, authPair, err := s.authorizeRunTarget(ctx, in.Identity, owner, repo, run)
	if err != nil {
		s.logWarn("github_tool_denied", "session", preAuth.SessionID, "grant", preAuth.GrantID, "tool", "ci_rerun", "repo", canonRepo, "reason", "target_mismatch")
		return nil, err
	}

	if isPush {
		// GitHub reports only the bare head_branch for push runs. The git
		// gateway permits only branch pushes under this session's prefix.
		// Refuse a same-named tag created outside the gateway if it exists.
		_, tagErr := s.doJSON(ctx, auth, "ci_rerun", owner, repo, http.MethodGet,
			[]string{"repos", owner, repo, "git", "ref", "tags", run.HeadBranch}, nil, nil, nil)
		if tagErr == nil {
			s.logWarn("github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", "ci_rerun", "repo", canonRepo, "reason", "tag_trigger")
			return nil, fmt.Errorf("%w: re-running a push workflow with a same-named tag is not allowed", ErrPolicyDenied)
		}
		var apiErr *APIError
		if !errors.As(tagErr, &apiErr) || apiErr.StatusCode != http.StatusNotFound {
			return nil, tagErr
		}
		auth, err = s.authorizePair(ctx, in.Identity, "ci_rerun", canonRepo, authPair)
		if err != nil {
			return nil, err
		}
	}

	_, err = s.doJSON(ctx, auth, "ci_rerun", owner, repo, http.MethodPost,
		[]string{"repos", owner, repo, "actions", "runs", strconv.FormatInt(in.RunID, 10), "rerun"}, nil, nil, nil)
	if err != nil {
		return nil, err
	}
	return &CIRerunResult{
		RunID:          in.RunID,
		RerunRequested: true,
	}, nil
}

func isForbiddenRerunTrigger(run ghWorkflowRun) (bool, string) {
	ev := strings.ToLower(strings.TrimSpace(run.Event))
	switch ev {
	case "":
		return true, "missing workflow run event"
	case "pull_request", "pull_request_target", "push":
	default:
		return true, fmt.Sprintf("re-running %s workflows is not allowed", ev)
	}
	if strings.EqualFold(strings.TrimSpace(run.RefType), "tag") {
		return true, "re-running tag-triggered workflows is not allowed"
	}
	if strings.HasPrefix(run.HeadBranch, "refs/tags/") || strings.HasPrefix(run.Ref, "refs/tags/") {
		return true, "re-running tag-triggered workflows is not allowed"
	}
	if (ev == "pull_request" || ev == "pull_request_target") && strings.TrimSpace(run.HeadBranch) == "" && len(run.PullRequests) == 0 {
		return true, "cannot verify branch or pull request for workflow run"
	}
	return false, ""
}

func (s *Service) authorizeRunTarget(ctx context.Context, identity credservice.Identity, owner, repo string, run ghWorkflowRun) (*credservice.AuthorizationResult, grants.Pair, error) {
	canonRepo := strings.ToLower(owner + "/" + repo)

	// 1. Repo-wide grant covers all allowed runs in the repo.
	repoPair := grants.Pair{
		Permission: "github:ci-rerun",
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	}
	if auth, err := s.authorizeForTool(ctx, identity, repoPair); err == nil {
		return auth, repoPair, nil
	} else if !errors.Is(err, credservice.ErrAccessDenied) {
		return nil, grants.Pair{}, err
	}

	// 2. Narrowed @branch grant matching the run's head_branch, only when head_repository
	// matches the granted repo so fork runs sharing a branch name are refused.
	if run.HeadBranch != "" &&
		run.HeadRepository != nil &&
		strings.EqualFold(strings.TrimSpace(run.HeadRepository.FullName), canonRepo) {
		if err := ValidateBranch(owner, repo, run.HeadBranch); err == nil {
			branchPair := grants.Pair{
				Permission: "github:ci-rerun",
				Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: owner, Repo: repo, Branch: run.HeadBranch},
			}
			if auth, err := s.authorizeForTool(ctx, identity, branchPair); err == nil {
				return auth, branchPair, nil
			} else if !errors.Is(err, credservice.ErrAccessDenied) {
				return nil, grants.Pair{}, err
			}
		}
	}

	// 3. Narrowed #n grant matching one of the run's associated PRs in the same repo.
	for _, pr := range run.PullRequests {
		if pr.Number <= 0 {
			continue
		}
		if pr.Base.Repo != nil {
			if pr.Base.Repo.FullName != "" && !strings.EqualFold(strings.TrimSpace(pr.Base.Repo.FullName), canonRepo) {
				continue
			}
			if pr.Base.Repo.ID > 0 && run.Repository != nil && run.Repository.ID > 0 && pr.Base.Repo.ID != run.Repository.ID {
				continue
			}
		}
		prPair := grants.Pair{
			Permission: "github:ci-rerun",
			Target:     grants.Target{Kind: grants.TargetRepoPR, Owner: owner, Repo: repo, PR: pr.Number},
		}
		if auth, err := s.authorizeForTool(ctx, identity, prPair); err == nil {
			return auth, prPair, nil
		} else if !errors.Is(err, credservice.ErrAccessDenied) {
			return nil, grants.Pair{}, err
		}
	}

	return nil, grants.Pair{}, fmt.Errorf("%w: workflow run #%d is outside granted targets for %s", credservice.ErrAccessDenied, run.ID, canonRepo)
}

func (s *Service) liveRepoPairs(ctx context.Context, identity credservice.Identity, permission, owner, repo string, kinds ...grants.TargetKind) ([]grants.Pair, error) {
	caps, err := s.auth.Capabilities(ctx, identity)
	if err != nil {
		return nil, err
	}
	var out []grants.Pair
	for _, g := range caps.LiveGrants {
		for _, p := range g.Pairs {
			if p.Permission != permission {
				continue
			}
			if !strings.EqualFold(p.Target.Owner, owner) || !strings.EqualFold(p.Target.Repo, repo) {
				continue
			}
			if slices.Contains(kinds, p.Target.Kind) {
				p.Target.Owner, p.Target.Repo = owner, repo
				out = append(out, p)
			}
		}
	}
	return out, nil
}
