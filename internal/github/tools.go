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
	Identity   credservice.Identity
	Repo       string
	RunID      int64
	JobID      int64
	Attempt    int
	FailedOnly bool
	StepLogs   bool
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
	Draft    *bool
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
	Identity   credservice.Identity
	Repo       string
	RunID      int64
	FailedOnly bool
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

func (s *Service) authorizePair(ctx context.Context, identity credservice.Identity, tool string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	auth, err := s.authorizeForTool(ctx, identity, pair)
	if err != nil {
		s.logWarn(identity.Client(), "github_tool_denied", "tool", tool, "reason", "access_denied")
		return nil, err
	}
	return auth, nil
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

	pair := grants.Pair{
		Permission: "github:comment",
		Target:     grants.Target{Kind: grants.TargetRepoPR, Owner: owner, Repo: repo, PR: in.Number},
	}
	auth, err := s.authorizePair(ctx, in.Identity, "issue_comment", pair)
	if err != nil {
		return nil, err
	}

	var existing ghIssue
	_, err = s.doJSON(ctx, auth, "issue_comment", owner, repo, http.MethodGet,
		append(repositoryPath(auth.RepoID), "issues", strconv.Itoa(in.Number)), nil, nil, &existing)
	if err != nil {
		return nil, err
	}
	if existing.Number != in.Number {
		return nil, ErrUpstream
	}
	if existing.isPullRequest() {
		s.logWarn(auth.Client, "github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", "issue_comment", "reason", "target_is_pull_request")
		return nil, fmt.Errorf("%w: #%d is a pull request, not an issue", ErrPolicyDenied, in.Number)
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
		return nil, err
	}
	return &CommentResult{HTMLURL: created.HTMLURL}, nil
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

	auth, err := s.authorizePair(ctx, in.Identity, "issue_create", grants.Pair{
		Permission: "github:issue",
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	})
	if err != nil {
		return nil, err
	}

	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	if len(in.Labels) != 0 {
		return s.createLabeledIssue(ctx, auth, owner, repo, in)
	}
	payload := struct {
		Title string `json:"title"`
		Body  string `json:"body"`
	}{Title: in.Title, Body: in.Body}

	var created ghIssue
	_, err = s.doJSON(ctx, auth, "issue_create", owner, repo, http.MethodPost,
		append(repositoryPath(auth.RepoID), "issues"), nil, payload, &created)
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

	pair := grants.Pair{
		Permission: "github:issue",
		Target:     grants.Target{Kind: grants.TargetRepoPR, Owner: owner, Repo: repo, PR: in.Number},
	}
	auth, err := s.authorizePair(ctx, in.Identity, "issue_set_state", pair)
	if err != nil {
		return nil, err
	}

	var existing ghIssue
	_, err = s.doJSON(ctx, auth, "issue_set_state", owner, repo, http.MethodGet,
		append(repositoryPath(auth.RepoID), "issues", strconv.Itoa(in.Number)), nil, nil, &existing)
	if err != nil {
		return nil, err
	}
	if existing.Number != in.Number {
		return nil, ErrUpstream
	}
	if existing.isPullRequest() {
		s.logWarn(auth.Client, "github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", "issue_set_state", "reason", "target_is_pull_request")
		return nil, fmt.Errorf("%w: #%d is a pull request, not an issue", ErrPolicyDenied, in.Number)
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
		return &IssueMutationResult{Number: existing.Number, Title: existing.Title, State: existing.State,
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
	auth, err := s.authorizePair(ctx, in.Identity, "pr_create", pair)
	if err != nil {
		return nil, err
	}

	if !auth.BranchPrefix.OwnsBranch(in.Head) {
		s.logWarn(auth.Client, "github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", "pr_create", "reason", "head_prefix_mismatch")
		return nil, fmt.Errorf("%w: head branch must be under %s", ErrPolicyDenied, auth.BranchPrefix.String())
	}

	// Fetch repo metadata to enforce base == default_branch.
	var repoInfo ghRepo
	_, err = s.doJSON(ctx, auth, "pr_create", owner, repo, http.MethodGet,
		repositoryPath(auth.RepoID), nil, nil, &repoInfo)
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

	auth, err = s.authorizePair(ctx, in.Identity, "pr_create", pair)
	if err != nil {
		return nil, err
	}

	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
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
		append(repositoryPath(auth.RepoID), "pulls"), nil, payload, &created)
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
		s.logWarn(auth.Client, "github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", tool, "reason", "non_default_base")
		return fmt.Errorf("%w: base branch must be the repository default branch %q", ErrPolicyDenied, defaultBranch)
	}
	ghCfg, _, cfgErr := s.githubConfig()
	if cfgErr != nil {
		return cfgErr
	}
	if rp, ok := ghCfg.Repos[canonRepo]; ok && len(rp.AllowedBases) > 0 && !slices.Contains(rp.AllowedBases, base) {
		s.logWarn(auth.Client, "github_tool_denied", "session", auth.SessionID, "grant", auth.GrantID, "tool", tool, "reason", "base_not_allowed")
		return fmt.Errorf("%w: base branch %q is not allowed for %s", ErrPolicyDenied, base, canonRepo)
	}
	return nil
}

var errOwnedPRDenied = fmt.Errorf("%w: pull request is not accessible", ErrPolicyDenied)

func ownedPRDenied(_ int) error { return errOwnedPRDenied }

func (s *Service) fetchWithCandidate(
	ctx context.Context,
	cand *credservice.GitHubGrantCandidate,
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
	client := identity.Client()
	cand, err := s.auth.CapturePROwnership(ctx, identity, owner, repo, number)
	if err != nil {
		s.logWarn(client, "github_tool_denied", "tool", tool, "reason", "access_denied")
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
	if _, err := s.fetchWithCandidate(ctx, cand, tool, owner, repo, repositoryPath(cand.RepoID), &repoInfo); err != nil {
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
	_, err = s.fetchWithCandidate(ctx, cand, tool, owner, repo,
		append(repositoryPath(cand.RepoID), "pulls", strconv.Itoa(number)), &pr)
	if err != nil {
		var apiErr *APIError
		if errors.As(err, &apiErr) && apiErr.StatusCode == http.StatusNotFound {
			s.logWarn(client, "github_tool_denied", "session", cand.SessionID, "tool", tool, "reason", "pr_not_accessible")
			return nil, ownedPR{}, ownedPRDenied(number)
		}
		return nil, ownedPR{}, err
	}
	if pr.Number != number || pr.Head.Repo == nil || pr.Head.Repo.ID != cand.RepoID ||
		!strings.EqualFold(strings.TrimSpace(pr.Head.Repo.FullName), canonRepo) {
		s.logWarn(client, "github_tool_denied", "session", cand.SessionID, "tool", tool, "reason", "head_repo_mismatch")
		return nil, ownedPR{}, ownedPRDenied(number)
	}
	if pr.Base.Repo == nil || pr.Base.Repo.ID != cand.RepoID ||
		!strings.EqualFold(strings.TrimSpace(pr.Base.Repo.FullName), canonRepo) {
		s.logWarn(client, "github_tool_denied", "session", cand.SessionID, "tool", tool, "reason", "base_repo_mismatch")
		return nil, ownedPR{}, ownedPRDenied(number)
	}
	if ValidateBranch(owner, repo, pr.Head.Ref) != nil || !cand.BranchPrefix.OwnsBranch(pr.Head.Ref) {
		s.logWarn(client, "github_tool_denied", "session", cand.SessionID, "tool", tool, "reason", "head_prefix_mismatch")
		return nil, ownedPR{}, ownedPRDenied(number)
	}
	if ValidateBranch(owner, repo, pr.Base.Ref) != nil {
		s.logWarn(client, "github_tool_denied", "session", cand.SessionID, "tool", tool, "reason", "invalid_base_branch")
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
		s.logWarn(client, "github_tool_denied", "session", cand.SessionID, "tool", tool, "reason", "access_denied")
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
		s.logWarn(client, "github_tool_denied", "session", cand.SessionID, "tool", tool, "reason", "access_denied")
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
	if in.Draft != nil && (in.Title != nil || in.Body != nil || in.State != "") ||
		in.Title == nil && in.Body == nil && in.State == "" && in.Draft == nil {
		return nil, ErrInvalidInput
	}
	if in.State != "" && in.State != "open" && in.State != "closed" {
		return nil, fmt.Errorf("%w: state must be \"open\" or \"closed\"", ErrInvalidInput)
	}

	auth, meta, err := s.authorizeOwnedPR(ctx, in.Identity, "pr_edit", owner, repo, in.Number)
	if err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	if in.Draft != nil {
		return s.setPRDraft(ctx, auth, owner, repo, meta, *in.Draft)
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
		append(repositoryPath(auth.RepoID), "pulls", strconv.Itoa(in.Number)), nil, payload, &updated)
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

	if err := credservice.AdmitAgentOperation(ctx, auth); err != nil {
		return nil, err
	}
	// Accepted race: GitHub's POST /issues/{number}/comments API has no
	// conditional head-ref or base-ref precondition.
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
	return &CommentResult{HTMLURL: created.HTMLURL}, nil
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
