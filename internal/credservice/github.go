package credservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// ErrRepositoryIdentity means GitHub could not confirm the repository identity
// bound to the grant or pending request.
var ErrRepositoryIdentity = errors.New("GitHub repository identity not verified")

// ErrRepositoryLookup marks a provider failure while resolving a GitHub repository.
var ErrRepositoryLookup = errors.New("GitHub repository lookup failed")

// ApprovalEvidenceError identifies the binding that failed a decision-time check.
type ApprovalEvidenceError struct {
	Repository string // Canonical owner/repository key for a GitHub binding.
	Pair       grants.Pair
	Cause      error
}

func (e *ApprovalEvidenceError) Error() string { return e.Cause.Error() }
func (e *ApprovalEvidenceError) Unwrap() error { return e.Cause }

func (e *ApprovalEvidenceError) Matches(pair grants.Pair) bool {
	if e.Repository != "" {
		return githubpolicy.IsPermission(pair.Permission) && repoSlug(pair) == e.Repository
	}
	return pair == e.Pair
}

// ErrPRNotOwned means a live candidate grant exists for the repository, but
// the fetched pull request does not satisfy same-repository branch-prefix
// ownership or exact captured grant coverage.
var ErrPRNotOwned = errors.New("pull request not owned or outside captured grant")

// GitHubGrantCandidate holds the live candidate grants and authority
// generation captured before fetching target metadata from GitHub.
type GitHubGrantCandidate struct {
	BranchPrefix agentpki.BranchPrefix
	SessionID    string
	RepoID       int64
	GrantIDs     []string
	FetchAuth    *AuthorizationResult

	cfg        *config.Config
	fetchAuths []*AuthorizationResult
	identityID string
	permission string
	owner      string
	repo       string
	number     int
}

// PROwnershipCandidate is a capture narrowed to one numbered PR.
type PROwnershipCandidate = GitHubGrantCandidate

// LiveFetchAuth returns a still-live authorization from the originally
// captured candidate grants, or ErrAccessDenied once all captured candidates
// have ended.
func (c *GitHubGrantCandidate) LiveFetchAuth() (*AuthorizationResult, error) {
	if c == nil {
		return nil, ErrAccessDenied
	}
	auths := c.fetchAuths
	if len(auths) == 0 && c.FetchAuth != nil {
		auths = []*AuthorizationResult{c.FetchAuth}
	}
	for _, a := range auths {
		if a == nil {
			continue
		}
		if a.Done != nil {
			select {
			case <-a.Done:
				continue
			default:
			}
		}
		if a.Ctx != nil && a.Ctx.Err() != nil {
			continue
		}
		return a, nil
	}
	return nil, ErrAccessDenied
}

// OwnedPRMetadata carries the GitHub-verified PR metadata used to confirm
// same-repository branch-prefix ownership and captured grant coverage.
type OwnedPRMetadata struct {
	HeadRepoID int64
	BaseRepoID int64
	HeadRef    string
	BaseRef    string
}

type repoBinding struct {
	slug          string // exact GitHub full_name
	id            int64
	defaultBranch string
}

func gitHubWriteBranchFlags(pair grants.Pair, branchPrefix agentpki.BranchPrefix, binding repoBinding) (outsideAgentPrefix, defaultBranch bool) {
	if pair.Permission != "github:write" || pair.Target.Kind != grants.TargetRepoBranch {
		return false, false
	}
	if branchPrefix.OwnsBranch(pair.Target.Branch) {
		return false, false
	}
	return true, binding.defaultBranch != "" && pair.Target.Branch == binding.defaultBranch
}

func repoSlug(pair grants.Pair) string {
	return pair.Target.Owner + "/" + pair.Target.Repo
}

func matchesRepoBinding(g *grantState, pair grants.Pair, repoID int64) bool {
	return repoID == 0 || g.repoBindings[repoSlug(pair)].id == repoID
}

func (c *memoryCore) resolveRepo(ctx context.Context, slug string, resolver githubpolicy.RepoIdentityResolver) (githubpolicy.RepoIdentity, error) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.baseCtx, cancel)
	defer stop()
	defer cancel()
	resolved, err := resolver(ctx, slug)
	if err != nil {
		if errors.Is(err, githubpolicy.ErrRepoNotFound) {
			return githubpolicy.RepoIdentity{}, fmt.Errorf("%w: %w", ErrRepositoryIdentity, err)
		}
		return githubpolicy.RepoIdentity{}, fmt.Errorf("%w: %w: %w", ErrRepositoryIdentity, ErrRepositoryLookup, err)
	}
	if resolved.ID <= 0 {
		return githubpolicy.RepoIdentity{}, fmt.Errorf("%w: %w: missing repository ID", ErrRepositoryIdentity, ErrRepositoryLookup)
	}
	return resolved, nil
}

func bindingsForPairs(bindings map[string]repoBinding, pairs []grants.Pair) map[string]repoBinding {
	var subset map[string]repoBinding
	for _, pair := range pairs {
		if b, ok := bindings[repoSlug(pair)]; githubpolicy.IsPermission(pair.Permission) && ok {
			if subset == nil {
				subset = make(map[string]repoBinding)
			}
			subset[repoSlug(pair)] = b
		}
	}
	return subset
}

func (c *memoryCore) approveRepoBindings(ctx context.Context, bindings map[string]repoBinding, resolver githubpolicy.RepoIdentityResolver) (map[string]string, error) {
	var updatedDefaults map[string]string
	for key, b := range bindings {
		if b.id <= 0 {
			return nil, &ApprovalEvidenceError{Repository: key, Cause: ErrRepositoryIdentity}
		}
		resolved, err := c.resolveRepo(ctx, b.slug, resolver)
		if err != nil || resolved.ID != b.id {
			return nil, &ApprovalEvidenceError{Repository: key, Cause: ErrRepositoryIdentity}
		}
		if resolved.DefaultBranch != b.defaultBranch {
			if updatedDefaults == nil {
				updatedDefaults = make(map[string]string)
			}
			updatedDefaults[key] = resolved.DefaultBranch
		}
	}
	return updatedDefaults, nil
}

// gitPushBranches returns the sorted, deduplicated branch names for which
// sessionID currently holds a live exact github:write grant bound to repoID
// on owner/repo.
func (c *memoryCore) gitPushBranches(sessionID, owner, repo string, repoID int64) []string {
	if sessionID == "" {
		return nil
	}
	lowerOwner, lowerRepo := strings.ToLower(owner), strings.ToLower(repo)
	repoPair := grants.Pair{
		Permission: "github:write",
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: lowerOwner, Repo: lowerRepo},
	}

	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.isClosedLocked() {
		return nil
	}
	now := c.now().UTC()
	s, ok := c.sessionsByID[sessionID]
	if !ok || now.Before(s.minLeafStart) || now.Before(c.issuer.NotBefore) || !now.Before(s.deadline) || !s.peer.CurrentEnrollment() {
		return nil
	}
	branchPrefix := s.principal.BranchPrefix()
	var branches []string
	for _, gid := range s.grantOrder {
		g := s.grants[gid]
		if g == nil || !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, repoPair, repoID) {
			continue
		}
		for _, p := range g.pairs {
			if p.Permission == "github:write" && p.Target.Kind == grants.TargetRepoBranch &&
				p.Target.Owner == lowerOwner && p.Target.Repo == lowerRepo && p.Target.Branch != "" &&
				!branchPrefix.IsForeignAgentBranch(p.Target.Branch) {
				branches = append(branches, p.Target.Branch)
			}
		}
	}
	if len(branches) == 0 {
		return nil
	}
	slices.Sort(branches)
	return slices.Compact(branches)
}

// findGitPushGrantLocked is only for SSH receive-pack admission, before
// the refs are known. The hook must authorize the actual branch updates.
func (c *memoryCore) findGitPushGrantLocked(s *sessionState, pair grants.Pair, now time.Time, repoID int64) *grantState {
	if g := c.findLiveGrantForPairLocked(s, pair, now, repoID); g != nil {
		return g
	}
	branchPrefix := s.principal.BranchPrefix()
	for _, id := range s.grantOrder {
		g := s.grants[id]
		if g == nil || !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, pair, repoID) {
			continue
		}
		for _, held := range g.pairs {
			if held.Permission == pair.Permission && held.Target.Kind == grants.TargetRepoBranch &&
				held.Target.Owner == pair.Target.Owner && held.Target.Repo == pair.Target.Repo &&
				!branchPrefix.IsForeignAgentBranch(held.Target.Branch) {
				return g
			}
		}
	}
	return nil
}

// The name index is just a prefilter. Do not query GitHub on behalf of
// an unauthorized call, or hold the core lock during the query. Multiple
// pairs are used only for one Git push and all name the same repository.
func (c *memoryCore) authorizeWithRepo(ctx context.Context, pairs []grants.Pair, session func(time.Time) (*sessionState, error), allowBranch bool) (*AuthorizationResult, error) {
	slug := repoSlug(pairs[0])
	checkRepo := githubpolicy.IsPermission(pairs[0].Permission)
	if checkRepo {
		for i := range pairs {
			pairs[i].Target.Owner = strings.ToLower(pairs[i].Target.Owner)
			pairs[i].Target.Repo = strings.ToLower(pairs[i].Target.Repo)
		}
	}
	findGrant := c.findLiveGrantForPairLocked
	if allowBranch {
		findGrant = c.findGitPushGrantLocked
	}

	c.mu.Lock()
	now := c.now().UTC()
	s, err := session(now)
	if err != nil {
		c.unlock()
		return nil, err
	}
	for _, pair := range pairs {
		candidate := findGrant(s, pair, now, 0)
		if !checkRepo || candidate == nil {
			res, err := c.authorizeSessionLocked(ctx, s, pair, now, 0, candidate)
			c.unlock()
			return res, err
		}
	}
	cfg, resolver := c.cfg, c.repoResolver
	c.unlock()

	resolved, err := c.resolveRepo(ctx, slug, resolver)
	if err != nil {
		return nil, err
	}
	id := resolved.ID
	c.mu.Lock()
	defer c.unlock()
	if cfg != c.cfg {
		return nil, ErrConfigChanged
	}
	now = c.now().UTC()
	s, err = session(now)
	if err != nil {
		return nil, err
	}
	var (
		first         *AuthorizationResult
		matchedGrants []*grantState
		seenGrants    = make(map[string]struct{}, len(pairs))
	)
	for _, pair := range pairs {
		matched := findGrant(s, pair, now, id)
		if matched == nil && findGrant(s, pair, now, 0) != nil {
			c.queueWarnLocked("github_repo_identity_mismatch", "session", s.id, "client", s.client)
			return nil, fmt.Errorf("%w: %s no longer matches the grant", ErrRepositoryIdentity, slug)
		}
		res, err := c.authorizeSessionLocked(WithoutGrantActivity(ctx), s, pair, now, id, matched)
		if err != nil {
			return nil, err
		}
		if first == nil {
			first = res
		}
		if _, dup := seenGrants[matched.id]; !dup {
			seenGrants[matched.id] = struct{}{}
			matchedGrants = append(matchedGrants, matched)
		}
	}
	if countsAsUse(ctx) {
		for _, pair := range pairs {
			c.usePairLocked(s, pair, now, id)
		}
	}
	first.ExpiresAt = s.deadline
	first.GrantDone = make([]<-chan struct{}, 0, len(matchedGrants))
	first.grantIDs = make([]string, 0, len(matchedGrants))
	first.grantCtxs = make([]context.Context, 0, len(matchedGrants))
	for _, g := range matchedGrants {
		first.ExpiresAt = earliestDeadline(first.ExpiresAt, g.expiry())
		first.GrantDone = append(first.GrantDone, g.ctx.Done())
		first.grantIDs = append(first.grantIDs, g.id)
		first.grantCtxs = append(first.grantCtxs, g.ctx)
	}
	return first, nil
}

// A zero number during admission allows any numbered grant. A zero number
// after admission represents a push run, which only repo and branch grants cover.
func coversGitHubCandidate(g *grantState, pair grants.Pair, number int, branch string, prefix agentpki.BranchPrefix) bool {
	for _, p := range g.pairs {
		if p.Permission != pair.Permission || p.Target.Owner != pair.Target.Owner || p.Target.Repo != pair.Target.Repo {
			continue
		}
		switch p.Target.Kind {
		case grants.TargetRepo:
			return true
		case grants.TargetRepoPR:
			if p.Target.PR == number || (number == 0 && branch == "") {
				return true
			}
		case grants.TargetRepoBranch:
			if p.Target.Branch == branch || (branch == "" && prefix.OwnsBranch(p.Target.Branch)) {
				return true
			}
		}
	}
	return false
}

// CapturePROwnership checks for at least one live github:pr candidate bound to
// the verified repository ID (repo-wide, #number, or a branch strictly under
// the identity's typed branch prefix) and captures those grants and the active
// authority generation before fetching PR metadata from GitHub.
func (c *memoryCore) CapturePROwnership(ctx context.Context, identity Identity, owner, repo string, number int) (*PROwnershipCandidate, error) {
	if number <= 0 {
		return nil, ErrAccessDenied
	}
	return c.captureGitHubGrants(ctx, identity, "github:pr", owner, repo, number)
}

func (c *memoryCore) captureGitHubGrants(ctx context.Context, identity Identity, permission, owner, repo string, number int) (*GitHubGrantCandidate, error) {
	slug := owner + "/" + repo
	lowerOwner, lowerRepo := strings.ToLower(owner), strings.ToLower(repo)
	repoPair := grants.Pair{
		Permission: permission,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: lowerOwner, Repo: lowerRepo},
	}

	c.mu.Lock()
	now := c.now().UTC()
	s, err := c.slotForIdentityLocked(identity, now)
	if err != nil {
		c.unlock()
		return nil, err
	}
	prefix := s.principal.BranchPrefix()
	if prefix.IsZero() {
		c.unlock()
		return nil, ErrAccessDenied
	}
	candidateIDs := make(map[string]bool)
	for _, gid := range s.grantOrder {
		g := s.grants[gid]
		if g != nil && c.isGrantLiveLocked(g, now) && coversGitHubCandidate(g, repoPair, number, "", prefix) {
			candidateIDs[gid] = true
		}
	}
	if len(candidateIDs) == 0 {
		c.unlock()
		return nil, ErrAccessDenied
	}
	cfg, resolver, sessionID := c.cfg, c.repoResolver, s.id
	c.unlock()

	resolved, err := c.resolveRepo(ctx, slug, resolver)
	if err != nil {
		return nil, err
	}
	id := resolved.ID

	c.mu.Lock()
	defer c.unlock()
	if cfg != c.cfg {
		return nil, ErrConfigChanged
	}
	now = c.now().UTC()
	s, err = c.slotForIdentityLocked(identity, now)
	if err != nil {
		return nil, err
	}
	prefix = s.principal.BranchPrefix()
	if prefix.IsZero() || s.id != sessionID {
		return nil, ErrAccessDenied
	}
	var (
		matchedIDs    []string
		matchedGrants []*grantState
		firstGrant    *grantState
		anyUnbound    bool
	)
	for _, gid := range s.grantOrder {
		g := s.grants[gid]
		if g == nil || !candidateIDs[gid] || !c.isGrantLiveLocked(g, now) {
			continue
		}
		anyUnbound = true
		if !matchesRepoBinding(g, repoPair, id) {
			continue
		}
		matchedIDs = append(matchedIDs, g.id)
		matchedGrants = append(matchedGrants, g)
		if preferredGrant(g, firstGrant) {
			firstGrant = g
		}
	}
	if len(matchedIDs) == 0 {
		if anyUnbound {
			c.queueWarnLocked("github_repo_identity_mismatch", "session", s.id, "client", s.client)
			return nil, fmt.Errorf("%w: %s no longer matches the grant", ErrRepositoryIdentity, slug)
		}
		return nil, ErrAccessDenied
	}
	makeFetchAuth := func(g *grantState) *AuthorizationResult {
		return &AuthorizationResult{
			BranchPrefix: prefix,
			Client:       s.client,
			SessionID:    s.id,
			GrantID:      g.id,
			RepoID:       id,
			ExpiresAt:    earliestDeadline(g.expiry(), s.deadline),
			Ctx:          g.ctx,
			Done:         g.ctx.Done(),
		}
	}
	fetchAuths := make([]*AuthorizationResult, 0, len(matchedGrants))
	fetchAuths = append(fetchAuths, makeFetchAuth(firstGrant))
	for _, g := range matchedGrants {
		if g == firstGrant {
			continue
		}
		fetchAuths = append(fetchAuths, makeFetchAuth(g))
	}
	return &GitHubGrantCandidate{
		BranchPrefix: prefix,
		SessionID:    s.id,
		RepoID:       id,
		GrantIDs:     matchedIDs,
		FetchAuth:    fetchAuths[0],
		cfg:          cfg,
		fetchAuths:   fetchAuths,
		identityID:   s.principal.ID(),
		permission:   permission,
		owner:        lowerOwner,
		repo:         lowerRepo,
		number:       number,
	}, nil
}

// VerifyOwnedPR revalidates same-repository branch-prefix ownership and checks
// exact head/PR/repo coverage locally against the grants, config, and
// generation captured in cand before authorizing a mutation or disclosure.
// Repository identity resolution occurs before the final PR GET so no network
// round trip happens between reading PR ownership and issuing the mutation.
func (c *memoryCore) VerifyOwnedPR(ctx context.Context, identity Identity, cand *PROwnershipCandidate, meta OwnedPRMetadata) (*AuthorizationResult, error) {
	if cand == nil || cand.permission != "github:pr" || cand.number <= 0 {
		return nil, ErrAccessDenied
	}
	return c.verifyGitHubCandidate(ctx, identity, cand, cand.number, meta)
}

func (c *memoryCore) verifyGitHubCandidate(ctx context.Context, identity Identity, cand *PROwnershipCandidate, number int, meta OwnedPRMetadata) (*AuthorizationResult, error) {
	if cand.RepoID <= 0 || cand.BranchPrefix.IsZero() {
		return nil, ErrAccessDenied
	}
	repoPair := grants.Pair{
		Permission: cand.permission,
		Target:     grants.Target{Kind: grants.TargetRepo, Owner: cand.owner, Repo: cand.repo},
	}

	c.mu.Lock()
	defer c.unlock()
	if cand.cfg != nil && cand.cfg != c.cfg {
		return nil, ErrConfigChanged
	}
	now := c.now().UTC()
	s, err := c.slotForIdentityLocked(identity, now)
	if err != nil {
		return nil, err
	}
	if s.id != cand.SessionID || s.principal.ID() != cand.identityID || s.principal.BranchPrefix() != cand.BranchPrefix {
		return nil, ErrConfigChanged
	}
	liveCaptured := make([]*grantState, 0, len(cand.GrantIDs))
	for _, gid := range cand.GrantIDs {
		g := s.grants[gid]
		if g != nil && c.isGrantLiveLocked(g, now) && matchesRepoBinding(g, repoPair, cand.RepoID) {
			liveCaptured = append(liveCaptured, g)
		}
	}
	if len(liveCaptured) == 0 {
		return nil, ErrAccessDenied
	}
	if meta.HeadRepoID != cand.RepoID || (number > 0 && meta.BaseRepoID != cand.RepoID) || !cand.BranchPrefix.OwnsBranch(meta.HeadRef) {
		return nil, ErrPRNotOwned
	}
	var (
		matched []*grantState
		best    *grantState
	)
	for _, g := range liveCaptured {
		if !coversGitHubCandidate(g, repoPair, number, meta.HeadRef, cand.BranchPrefix) {
			continue
		}
		matched = append(matched, g)
		if preferredGrant(g, best) {
			best = g
		}
	}
	if best == nil {
		return nil, ErrPRNotOwned
	}
	if countsAsUse(ctx) {
		if cand.permission == "github:ci-rerun" {
			best.use(s, now)
		} else {
			for _, g := range matched {
				g.use(s, now)
			}
		}
	}
	return &AuthorizationResult{
		core:         c,
		BranchPrefix: s.principal.BranchPrefix(),
		Client:       s.client,
		SessionID:    best.sessionID,
		GrantID:      best.id,
		RepoID:       cand.RepoID,
		ExpiresAt:    earliestDeadline(best.expiry(), s.deadline),
		Ctx:          best.ctx,
		Done:         best.ctx.Done(),
	}, nil
}
