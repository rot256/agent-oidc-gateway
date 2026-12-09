package github

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	api "github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

var (
	errStaleHead    = errors.New("pull request head changed")
	errBaseChanged  = errors.New("pull request base changed")
	errMergeQueue   = errors.New("pull request uses a merge queue")
	errMergeRefused = errors.New("GitHub refused to merge the pull request")
)

type mergeContentsGrantError struct {
	Permission string
	Target     string
}

func (e *mergeContentsGrantError) Error() string {
	return fmt.Sprintf("%s: missing %s %s", credservice.ErrAccessDenied, e.Permission, e.Target)
}

func (e *mergeContentsGrantError) Unwrap() error { return credservice.ErrAccessDenied }

const mergeQuery = `query GatewayMergeGuard($owner:String!, $repo:String!, $number:Int!) {
	repository(owner:$owner,name:$repo) {
		databaseId: fullDatabaseId nameWithOwner
		defaultBranchRef { name }
		item:pullRequest(number:$number) {
			number baseRefName headRefName headRefOid isInMergeQueue isMergeQueueEnabled
			baseRepository { databaseId: fullDatabaseId } headRepository { databaseId: fullDatabaseId }
		}
	}
}`

type mergeRepo struct {
	DatabaseID       json.Number `json:"databaseId"`
	Name             string      `json:"nameWithOwner"`
	DefaultBranchRef *struct {
		Name string `json:"name"`
	} `json:"defaultBranchRef"`
	Item *mergeGuard `json:"item"`
}

type mergeGuard struct {
	Number   int    `json:"number"`
	BaseRef  string `json:"baseRefName"`
	HeadRef  string `json:"headRefName"`
	HeadSHA  string `json:"headRefOid"`
	BaseRepo *struct {
		ID json.Number `json:"databaseId"`
	} `json:"baseRepository"`
	HeadRepo *struct {
		ID json.Number `json:"databaseId"`
	} `json:"headRepository"`
	InQueue      *bool `json:"isInMergeQueue"`
	QueueEnabled *bool `json:"isMergeQueueEnabled"`
}

func (s *Service) readMergeGuard(ctx context.Context, auth *credservice.AuthorizationResult, owner, repo, inRepo string, number int) (*mergeGuard, string, error) {
	var response struct {
		Repository *mergeRepo `json:"repository"`
	}
	err := s.graphQL(ctx, auth, "pr_merge", owner, repo, mergeQuery,
		map[string]any{"owner": owner, "repo": repo, "number": number}, &response)
	if err != nil {
		return nil, "", err
	}
	up := response.Repository
	if up == nil || !repoIDEquals(up.DatabaseID, auth.RepoID) || !strings.EqualFold(up.Name, inRepo) {
		return nil, "", credservice.ErrRepositoryIdentity
	}
	if up.Item == nil {
		return nil, "", &APIError{StatusCode: http.StatusNotFound}
	}
	defaultBranch := ""
	if up.DefaultBranchRef != nil {
		defaultBranch = strings.TrimSpace(up.DefaultBranchRef.Name)
	}
	if defaultBranch == "" || ValidateBranch(defaultBranch) != nil {
		return nil, "", fmt.Errorf("%w: repository default branch unavailable", ErrUpstream)
	}
	fresh := up.Item
	if fresh.Number != number || fresh.BaseRepo == nil || !repoIDEquals(fresh.BaseRepo.ID, auth.RepoID) ||
		ValidateBranch(fresh.BaseRef) != nil {
		return nil, "", ErrUpstream
	}
	return fresh, defaultBranch, nil
}

// PRMerge requires github:pull-requests:write on the repository, an allowed
// base branch (listed in allowed_bases when configured, otherwise the
// repository default branch), and github:contents:write covering that base
// branch. The PR is re-read immediately before merging and refused if the base
// changed. The caller's SHA is checked against the freshly read tip and sent
// unchanged as GitHub's CAS.
func (s *Service) PRMerge(ctx context.Context, in PRMergeInput) (*api.PRMergeResult, error) {
	if err := s.checkReady(); err != nil {
		return nil, err
	}
	owner, repo, err := ValidateRepo(in.Repo)
	if err != nil {
		return nil, err
	}
	if in.Number <= 0 || in.Number > 2147483647 || (in.Method != "merge" && in.Method != "squash" && in.Method != "rebase") {
		return nil, ErrInvalidInput
	}
	if err := ValidateSHA(in.ExpectedHeadSHA); err != nil {
		return nil, err
	}
	ctx = context.WithValue(ctx, toolRepositoryKey{}, new(int64))

	prAuth, err := s.authorizePair(ctx, in.Identity, "pr_merge", grants.Pair{
		Permission: githubpolicy.PermPullRequestsWrite,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: owner, Repo: repo},
	})
	if err != nil {
		return nil, err
	}

	initial, defaultBranch, err := s.readMergeGuard(ctx, prAuth, owner, repo, in.Repo, in.Number)
	if err != nil {
		return nil, err
	}
	canonRepo := strings.ToLower(owner + "/" + repo)
	if err := s.checkPRBaseAllowed(prAuth, "pr_merge", canonRepo, initial.BaseRef, defaultBranch); err != nil {
		return nil, err
	}

	basePair := grants.Pair{
		Permission: githubpolicy.PermContentsWrite,
		Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: owner, Repo: repo, Branch: initial.BaseRef},
	}
	contentsAuth, err := s.authorizePair(ctx, in.Identity, "pr_merge", basePair)
	if errors.Is(err, credservice.ErrAccessDenied) {
		return nil, &mergeContentsGrantError{
			Permission: githubpolicy.PermContentsWrite,
			Target:     owner + "/" + repo + "@" + initial.BaseRef,
		}
	}
	if err != nil {
		return nil, err
	}
	if prAuth.SessionID != contentsAuth.SessionID || prAuth.RepoID != contentsAuth.RepoID || isAuthEnded(prAuth) {
		return nil, credservice.ErrAccessDenied
	}

	guardCtx := context.WithValue(ctx, companionAuthKey{}, prAuth)
	// GitHub's REST PUT /pulls/{n}/merge (sha only) and GraphQL mergePullRequest
	// (expectedHeadOid only) provide no atomic base-branch precondition. Re-read
	// immediately before merging and refuse if the base or default branch changed;
	// GitHub branch protection / repository rulesets on the base remain the backstop.
	fresh, freshDefaultBranch, err := s.readMergeGuard(guardCtx, contentsAuth, owner, repo, in.Repo, in.Number)
	if err != nil {
		return nil, err
	}
	if isAuthEnded(prAuth) {
		return nil, credservice.ErrAccessDenied
	}
	if fresh.BaseRef != initial.BaseRef || freshDefaultBranch != defaultBranch {
		s.logWarn(contentsAuth.Client, "github_tool_denied", "session", contentsAuth.SessionID, "grant", contentsAuth.GrantID, "tool", "pr_merge", "reason", "base_changed")
		return nil, errBaseChanged
	}
	if err := s.checkPRBaseAllowed(contentsAuth, "pr_merge", canonRepo, fresh.BaseRef, freshDefaultBranch); err != nil {
		return nil, err
	}
	if err := credservice.AdmitAgentOperation(ctx, contentsAuth, prAuth); err != nil {
		return nil, err
	}
	if fresh.InQueue == nil || fresh.QueueEnabled == nil || ValidateSHA(fresh.HeadSHA) != nil {
		return nil, ErrUpstream
	}
	if *fresh.InQueue || *fresh.QueueEnabled {
		return nil, errMergeQueue
	}
	if !strings.EqualFold(fresh.HeadSHA, in.ExpectedHeadSHA) {
		return nil, errStaleHead
	}
	payload := struct {
		Method string `json:"merge_method"`
		SHA    string `json:"sha"`
	}{in.Method, in.ExpectedHeadSHA}
	var merged ghMergeResp
	_, err = s.doJSON(guardCtx, contentsAuth, "pr_merge", owner, repo, http.MethodPut,
		append(repositoryPath(contentsAuth.RepoID), "pulls", strconv.Itoa(in.Number), "merge"), nil, payload, &merged)
	if isAuthEnded(prAuth) {
		return nil, credservice.ErrAccessDenied
	}
	if err != nil {
		var upstream *APIError
		if errors.As(err, &upstream) {
			switch upstream.StatusCode {
			case http.StatusConflict:
				return nil, errStaleHead
			case http.StatusMethodNotAllowed, http.StatusUnprocessableEntity:
				return nil, errMergeRefused
			}
		}
		return nil, err
	}
	if !merged.Merged || ValidateSHA(merged.SHA) != nil {
		return nil, errMergeRefused
	}
	return &api.PRMergeResult{Merged: true, SHA: merged.SHA}, nil
}

func repoIDEquals(value json.Number, expected int64) bool {
	id, err := value.Int64()
	return err == nil && id > 0 && id == expected
}
