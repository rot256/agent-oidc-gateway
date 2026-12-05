package credservice

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// ErrRepositoryIdentity means GitHub could not confirm the repository identity
// bound to the grant or pending request.
var ErrRepositoryIdentity = errors.New("GitHub repository identity not verified")

type repoBinding struct {
	slug string // exact GitHub full_name
	id   int64
}

func repoSlug(pair grants.Pair) string {
	return pair.Target.Owner + "/" + pair.Target.Repo
}

func matchesRepoBinding(g *grantState, pair grants.Pair, repoID int64) bool {
	return repoID == 0 || g.repoBindings[repoSlug(pair)].id == repoID
}

func (c *memoryCore) resolveRepo(ctx context.Context, slug string, resolver githubpolicy.RepoResolver) (int64, error) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.baseCtx, cancel)
	defer stop()
	defer cancel()
	id, err := resolver(ctx, slug)
	if err != nil {
		return 0, fmt.Errorf("%w: %s: %v", ErrRepositoryIdentity, slug, err)
	}
	if id <= 0 {
		return 0, fmt.Errorf("%w: %s lacks a repository ID", ErrRepositoryIdentity, slug)
	}
	return id, nil
}

// Pin the exact spelling and ID at request time. For a manually approved
// pair, a failed lookup still produces a pending request, but cannot be
// approved. Do not expose repository existence to the requesting agent.
func (c *memoryCore) prepareRepoBindings(ctx context.Context, req RequestAccessInput, pairs []grants.Pair, cfg *config.Config, resolver githubpolicy.RepoResolver) (map[string]repoBinding, error) {
	var bindings map[string]repoBinding
	auto := make(map[string]bool)
	for i, pair := range pairs {
		if !githubpolicy.IsPermission(pair.Permission) {
			continue
		}
		slug := req.Pairs[i].Target
		if j := strings.IndexAny(slug, "@#"); j >= 0 {
			slug = slug[:j]
		}
		key := repoSlug(pair)
		if b, ok := bindings[key]; ok && b.slug != slug {
			return nil, fmt.Errorf("%w: inconsistent spelling of %s", ErrRepositoryIdentity, slug)
		}
		if bindings == nil {
			bindings = make(map[string]repoBinding)
		}
		bindings[key] = repoBinding{slug: slug, id: -1} // unresolved, cannot deduplicate
		auto[key] = auto[key] || cfg.IsAutoApprovedPair(pair)
	}
	if len(bindings) == 0 {
		return nil, nil
	}
	if req.SessionKey != "" {
		c.mu.Lock()
		_, err := c.lookupSessionLocked(req.SessionKey, req.Client, c.now().UTC())
		c.mu.Unlock()
		if err != nil {
			return nil, err
		}
	}
	for key, b := range bindings {
		id, err := c.resolveRepo(ctx, b.slug, resolver)
		if err != nil {
			// Auto-approved access is already authorized by the owner.
			if auto[key] {
				return nil, err
			}
			continue
		}
		b.id = id
		bindings[key] = b
	}
	return bindings, nil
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

func (c *memoryCore) approveRepoBindings(ctx context.Context, bindings map[string]repoBinding, resolver githubpolicy.RepoResolver) (map[string]repoBinding, error) {
	resolved := make(map[string]repoBinding, len(bindings))
	for key, b := range bindings {
		if b.id <= 0 {
			return nil, fmt.Errorf("%w: %s was not verified when requested", ErrRepositoryIdentity, b.slug)
		}
		id, err := c.resolveRepo(ctx, b.slug, resolver)
		if err != nil {
			return nil, err
		}
		if id != b.id {
			return nil, fmt.Errorf("%w: %s changed since the request was made", ErrRepositoryIdentity, b.slug)
		}
		resolved[key] = repoBinding{slug: b.slug, id: id}
	}
	return resolved, nil
}

// findGitPushGrantLocked is only for SSH receive-pack admission, before
// the refs are known. The hook must authorize the actual branch updates.
func (c *memoryCore) findGitPushGrantLocked(s *sessionState, pair grants.Pair, now time.Time, repoID int64) *grantState {
	if g := c.findLiveGrantForPairLocked(s, pair, now, repoID); g != nil {
		return g
	}
	for _, id := range s.grantOrder {
		g := s.grants[id]
		if g == nil || !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, pair, repoID) {
			continue
		}
		for _, held := range g.pairs {
			if held.Permission == pair.Permission && held.Target.Kind == grants.TargetRepoBranch &&
				held.Target.Owner == pair.Target.Owner && held.Target.Repo == pair.Target.Repo {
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
		c.mu.Unlock()
		return nil, err
	}
	for _, pair := range pairs {
		candidate := findGrant(s, pair, now, 0)
		if !checkRepo || candidate == nil {
			res, err := c.authorizeSessionLocked(ctx, s, pair, now, 0, candidate)
			c.mu.Unlock()
			return res, err
		}
	}
	cfg, resolver := c.cfg, c.repoResolver
	c.mu.Unlock()

	id, err := c.resolveRepo(ctx, slug, resolver)
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if cfg != c.cfg {
		return nil, ErrConfigChanged
	}
	now = c.now().UTC()
	s, err = session(now)
	if err != nil {
		return nil, err
	}
	var first *AuthorizationResult
	for _, pair := range pairs {
		matched := findGrant(s, pair, now, id)
		if matched == nil && findGrant(s, pair, now, 0) != nil {
			c.log.Warn("github_repo_identity_mismatch", "session", s.id, "repo", slug, "repo_id", id)
			return nil, fmt.Errorf("%w: %s no longer matches the grant", ErrRepositoryIdentity, slug)
		}
		res, err := c.authorizeSessionLocked(WithoutGrantActivity(ctx), s, pair, now, id, matched)
		if err != nil {
			return nil, err
		}
		if first == nil {
			first = res
		}
	}
	if countsAsUse(ctx) {
		for _, pair := range pairs {
			c.usePairLocked(s, pair, now, id)
		}
		first.ExpiresAt = s.grants[first.GrantID].expiry()
	}
	return first, nil
}
