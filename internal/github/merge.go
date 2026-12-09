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
		item:pullRequest(number:$number) {
			number baseRefName headRefName headRefOid isInMergeQueue isMergeQueueEnabled
			baseRepository { databaseId: fullDatabaseId } headRepository { databaseId: fullDatabaseId }
		}
	}
}`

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

// PRMerge requires github:pull-requests:write on the repository plus
// github:contents:write covering the PR's base branch. The caller's SHA is
// checked against the freshly read tip and sent unchanged as GitHub's CAS.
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

	var response struct {
		Repository *graphRepo[mergeGuard] `json:"repository"`
	}
	err = s.graphQL(ctx, prAuth, "pr_merge", owner, repo, mergeQuery,
		map[string]any{"owner": owner, "repo": repo, "number": in.Number}, &response)
	if err != nil {
		return nil, err
	}
	up := response.Repository
	if up == nil || !repoIDEquals(up.DatabaseID, prAuth.RepoID) || !strings.EqualFold(up.Name, in.Repo) {
		return nil, credservice.ErrRepositoryIdentity
	}
	if up.Item == nil {
		return nil, &APIError{StatusCode: http.StatusNotFound}
	}
	fresh := up.Item
	if fresh.Number != in.Number || fresh.BaseRepo == nil || !repoIDEquals(fresh.BaseRepo.ID, prAuth.RepoID) ||
		ValidateBranch(owner, repo, fresh.BaseRef) != nil {
		return nil, ErrUpstream
	}

	basePair := grants.Pair{
		Permission: githubpolicy.PermContentsWrite,
		Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: owner, Repo: repo, Branch: fresh.BaseRef},
	}
	contentsAuth, err := s.authorizePair(ctx, in.Identity, "pr_merge", basePair)
	if errors.Is(err, credservice.ErrAccessDenied) {
		return nil, &mergeContentsGrantError{
			Permission: githubpolicy.PermContentsWrite,
			Target:     owner + "/" + repo + "@" + fresh.BaseRef,
		}
	}
	if err != nil {
		return nil, err
	}
	if prAuth.SessionID != contentsAuth.SessionID || prAuth.RepoID != contentsAuth.RepoID || isAuthEnded(prAuth) {
		return nil, credservice.ErrAccessDenied
	}

	guardCtx := context.WithValue(ctx, companionAuthKey{}, prAuth)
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
	// GitHub's REST merge checks head SHA atomically. It has no matching
	// precondition for the base, so the exact base was checked on the last read.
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
