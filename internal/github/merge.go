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
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

var (
	errMergeGrant   = fmt.Errorf("%w: missing merge grant", credservice.ErrAccessDenied)
	errStaleHead    = errors.New("pull request head changed")
	errMergeQueue   = errors.New("pull request uses a merge queue")
	errMergeRefused = errors.New("GitHub refused to merge the pull request")
)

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

// PRMerge needs an owned PR and separate merge authority. The caller's SHA is
// checked against the freshly read tip and sent unchanged as GitHub's CAS.
func (s *Service) PRMerge(ctx context.Context, in PRMergeInput) (*PRMergeResult, error) {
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
	// Require a candidate merge grant before reading even private PR metadata.
	pairs, err := s.liveRepoPairs(ctx, in.Identity, "github:merge", owner, repo, grants.TargetRepo, grants.TargetRepoPR, grants.TargetRepoBranch)
	if err != nil {
		return nil, err
	}
	pairs = slicesForPR(pairs, in.Number)
	if len(pairs) == 0 {
		return nil, errMergeGrant
	}
	ownedAuth, owned, err := s.authorizeOwnedPR(ctx, in.Identity, "pr_merge", owner, repo, in.Number)
	if err != nil {
		return nil, err
	}
	target := grants.Target{Kind: grants.TargetRepoPR, Owner: owner, Repo: repo, PR: in.Number}
	mergeAuth, err := s.authorizeForTool(ctx, in.Identity, grants.Pair{Permission: "github:merge", Target: target})
	if errors.Is(err, credservice.ErrAccessDenied) {
		for _, pair := range pairs {
			if pair.Target.Kind == grants.TargetRepoBranch && pair.Target.Branch == owned.BaseRef {
				mergeAuth, err = s.authorizeForTool(ctx, in.Identity, pair)
				break
			}
		}
	}
	if errors.Is(err, credservice.ErrAccessDenied) {
		return nil, errMergeGrant
	}
	if err != nil {
		return nil, err
	}
	if ownedAuth.SessionID != mergeAuth.SessionID || isAuthEnded(ownedAuth) {
		return nil, credservice.ErrAccessDenied
	}
	guardCtx, cancel, err := contextForAuth(ctx, ownedAuth)
	if err != nil {
		return nil, err
	}
	defer cancel()
	// Keep the admitted operation and its two-authority fence in the
	// context used to prepare the GraphQL read and guarded write.
	guardCtx = context.WithValue(mergeContext{guardCtx, ctx}, companionAuthKey{}, ownedAuth)
	var response struct {
		Repository *graphRepo[mergeGuard] `json:"repository"`
	}
	err = s.graphQL(guardCtx, mergeAuth, "pr_merge", owner, repo, mergeQuery,
		map[string]any{"owner": owner, "repo": repo, "number": in.Number}, &response)
	if err != nil {
		var upstream *APIError
		if errors.As(err, &upstream) && upstream.StatusCode == http.StatusNotFound {
			return nil, ownedPRDenied(in.Number)
		}
		return nil, err
	}
	up := response.Repository
	if up == nil || up.Item == nil || !repoIDEquals(up.DatabaseID, mergeAuth.RepoID) || !strings.EqualFold(up.Name, in.Repo) {
		return nil, ownedPRDenied(in.Number)
	}
	fresh := up.Item
	if fresh.Number != in.Number || fresh.BaseRef != owned.BaseRef || fresh.HeadRef != owned.HeadRef || fresh.BaseRepo == nil || fresh.HeadRepo == nil ||
		!repoIDEquals(fresh.BaseRepo.ID, owned.BaseRepoID) || !repoIDEquals(fresh.HeadRepo.ID, owned.HeadRepoID) {
		return nil, ownedPRDenied(in.Number)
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
	if isAuthEnded(ownedAuth) || guardCtx.Err() != nil {
		return nil, credservice.ErrAccessDenied
	}
	payload := struct {
		Method string `json:"merge_method"`
		SHA    string `json:"sha"`
	}{in.Method, in.ExpectedHeadSHA}
	var merged ghMergeResp
	// GitHub's REST merge checks head SHA atomically. It has no matching
	// precondition for the base, so the exact base was checked on the last read.
	_, err = s.doJSON(guardCtx, mergeAuth, "pr_merge", owner, repo, http.MethodPut,
		[]string{"repos", owner, repo, "pulls", strconv.Itoa(in.Number), "merge"}, nil, payload, &merged)
	if isAuthEnded(ownedAuth) {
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
			case http.StatusNotFound:
				return nil, ownedPRDenied(in.Number)
			}
		}
		return nil, err
	}
	if !merged.Merged || ValidateSHA(merged.SHA) != nil {
		return nil, errMergeRefused
	}
	return &PRMergeResult{Merged: true, SHA: merged.SHA}, nil
}

func slicesForPR(pairs []grants.Pair, number int) []grants.Pair {
	out := pairs[:0]
	for _, p := range pairs {
		if p.Target.Kind != grants.TargetRepoPR || p.Target.PR == number {
			out = append(out, p)
		}
	}
	return out
}

func repoIDEquals(value json.Number, expected int64) bool {
	id, err := value.Int64()
	return err == nil && id > 0 && id == expected
}

// mergeContext carries cancellation from the owning grant and values from
// the incoming agent request.
type mergeContext struct {
	context.Context
	values context.Context
}

func (c mergeContext) Value(key any) any { return c.values.Value(key) }
