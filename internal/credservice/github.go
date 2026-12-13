package credservice

import (
	"context"
	"errors"
	"fmt"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// ErrRepositoryIdentity means GitHub could not confirm the repository identity
// bound to the grant or pending request.
var ErrRepositoryIdentity = errors.New("GitHub repository identity not verified")

// RepositoryIdentityChangedError reports that a GitHub repository resolved to a
// different repository ID than the one already bound to a live grant or pending request.
type RepositoryIdentityChangedError struct {
	Repository string
	ExpectedID int64
	ActualID   int64
}

func (e *RepositoryIdentityChangedError) Error() string {
	return fmt.Sprintf("GitHub repository %s identity changed (bound to %d, now resolves to %d)", e.Repository, e.ExpectedID, e.ActualID)
}

func (e *RepositoryIdentityChangedError) Unwrap() error {
	return ErrRepositoryIdentity
}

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

type repoBinding struct {
	slug string // owner/repository as the agent spelled it
	id   int64
}

type gitHubWriteFlags struct {
	outsideAgentPrefix bool
	defaultBranch      DefaultBranchEvidence
	defaultBranchName  string
	branchOwner        string
	allowDelete        bool
	allowUpdate        bool
}

// computeGitHubWriteFlags derives the approval warnings for a contents:write
// pair. lookedUp reports whether the caller looked up the repository's default
// branch; defaultBranch is the name it returned (empty when the lookup failed
// or GitHub omitted it). A bare "*" pattern always reaches the default branch.
func computeGitHubWriteFlags(pair grants.Pair, agentName, defaultBranch string, lookedUp bool) gitHubWriteFlags {
	if pair.Permission != githubpolicy.PermContentsWrite {
		return gitHubWriteFlags{}
	}
	flags := gitHubWriteFlags{
		allowDelete: pair.Target.AllowDelete,
		allowUpdate: pair.Target.AllowUpdate,
	}
	if pair.Target.Kind != grants.TargetRepoBranch {
		return flags
	}
	ownPattern := "agent/" + agentName + "/*"
	insideOwn := agentName != "" && githubpolicy.PatternCovers(ownPattern, pair.Target.Branch)
	flags.outsideAgentPrefix = !insideOwn
	if flags.outsideAgentPrefix {
		if owner, ok := githubpolicy.BranchOwnerFromPattern(pair.Target.Branch); ok && owner != agentName {
			flags.branchOwner = owner
		}
	}
	defaultBranch = strings.TrimSpace(defaultBranch)
	switch {
	case pair.Target.Branch == "*":
		flags.defaultBranch = DefaultBranchConfirmedDefault
		flags.defaultBranchName = defaultBranch
	case !lookedUp:
		flags.defaultBranch = DefaultBranchNone
	case defaultBranch == "":
		flags.defaultBranch = DefaultBranchUnchecked
	case githubpolicy.MatchRefPattern(pair.Target.Branch, defaultBranch):
		flags.defaultBranch = DefaultBranchConfirmedDefault
		flags.defaultBranchName = defaultBranch
	case flags.outsideAgentPrefix:
		// The non-default note qualifies the outside-prefix warning.
		flags.defaultBranch = DefaultBranchConfirmedNotDefault
	}
	return flags
}

const defaultBranchLookupTimeout = 3 * time.Second

func (c *memoryCore) resolveDefaultBranches(ctx context.Context, bindings map[string]repoBinding, resolver githubpolicy.RepoIdentityResolver) map[string]string {
	if len(bindings) == 0 || resolver == nil {
		return nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, defaultBranchLookupTimeout)
	defer cancel()

	results := make(map[string]string, len(bindings))
	var mu sync.Mutex
	var wg sync.WaitGroup
	for key, b := range bindings {
		if b.slug == "" {
			continue
		}
		wg.Add(1)
		go func(key string, b repoBinding) {
			defer wg.Done()
			resolved, err := c.resolveRepo(lookupCtx, b.slug, resolver)
			branch := strings.TrimSpace(resolved.DefaultBranch)
			if err != nil || (b.id > 0 && resolved.ID != b.id) || branch == "" {
				return
			}
			mu.Lock()
			results[key] = branch
			mu.Unlock()
		}(key, b)
	}
	wg.Wait()
	return results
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
	var defaults map[string]string
	for key, b := range bindings {
		if b.id <= 0 {
			return nil, &ApprovalEvidenceError{Repository: key, Cause: ErrRepositoryIdentity}
		}
		resolved, err := c.resolveRepo(ctx, b.slug, resolver)
		if err != nil || resolved.ID != b.id {
			return nil, &ApprovalEvidenceError{Repository: key, Cause: ErrRepositoryIdentity}
		}
		if branch := strings.TrimSpace(resolved.DefaultBranch); branch != "" {
			if defaults == nil {
				defaults = make(map[string]string)
			}
			defaults[key] = branch
		}
	}
	return defaults, nil
}

// findGitPushGrantLocked is only for SSH receive-pack admission, before the
// ref update command list is parsed. Any live github:contents:write grant
// (branch or tag pattern) on the repository admits the push stream; per-ref
// authorization runs once the command list is read.
func (c *memoryCore) findGitPushGrantLocked(s *sessionState, pair grants.Pair, now time.Time, repoID int64) *grantState {
	for _, id := range s.grantOrder {
		g := s.grants[id]
		if g == nil || !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, pair, repoID) {
			continue
		}
		if slices.ContainsFunc(g.pairs, func(held grants.Pair) bool {
			return held.Permission == githubpolicy.PermContentsWrite &&
				strings.EqualFold(held.Target.Owner, pair.Target.Owner) &&
				strings.EqualFold(held.Target.Repo, pair.Target.Repo)
		}) {
			return g
		}
	}
	return nil
}

// authoritySource finds the authority slot an authorization runs under.
// identity is set for mTLS callers, whose slot standing access may start;
// SSH callers present a session that already exists.
type authoritySource struct {
	find     func(time.Time) (*sessionState, error)
	identity *Identity
}

// slotLocked returns the caller's slot, or nil with the principal and
// errNoAuthoritySlot when a current mTLS identity has none yet.
func (src authoritySource) slotLocked(now time.Time) (*sessionState, agentpki.SealedPrincipal, error) {
	s, err := src.find(now)
	if err == nil {
		return s, s.principal, nil
	}
	if src.identity != nil && errors.Is(err, errNoAuthoritySlot) {
		return nil, src.identity.principal(), err
	}
	return nil, agentpki.SealedPrincipal{}, err
}

// missingPushPair names the pair a push without any write access lacks.
func missingPushPair(pair grants.Pair, admitPush bool, agent string) grants.Pair {
	if admitPush && pair.Permission == githubpolicy.PermContentsWrite && pair.Target.Kind == grants.TargetRepo {
		pair.Target = grants.Target{
			Kind:   grants.TargetRepoBranch,
			Owner:  pair.Target.Owner,
			Repo:   pair.Target.Repo,
			Branch: "agent/" + agent + "/*",
		}
	}
	return pair
}

// The name index is just a prefilter. Do not query GitHub on behalf of
// an unauthorized call, or hold the core lock during the query. Multiple
// pairs are used only for one Git push and all name the same repository.
// A pair no grant covers is authorized by standing access when an
// approval-free rule covers it (§5.1a).
func (c *memoryCore) authorizeWithRepo(ctx context.Context, pairs []grants.Pair, src authoritySource, admitPush bool) (*AuthorizationResult, error) {
	slug := repoSlug(pairs[0])
	checkRepo := githubpolicy.IsPermission(pairs[0].Permission)
	if checkRepo {
		for i := range pairs {
			pairs[i].Target.Owner = strings.ToLower(pairs[i].Target.Owner)
			pairs[i].Target.Repo = strings.ToLower(pairs[i].Target.Repo)
		}
	}
	findGrant := c.findLiveGrantForPairLocked
	if admitPush {
		findGrant = c.findGitPushGrantLocked
	}

	c.mu.Lock()
	now := c.now().UTC()
	s, principal, slotErr := src.slotLocked(now)
	if s == nil && !(src.identity != nil && errors.Is(slotErr, errNoAuthoritySlot)) {
		c.unlock()
		return nil, slotErr
	}
	var missingPre []grants.Pair
	needSlot := false
	for _, pair := range pairs {
		var candidate *grantState
		if s != nil {
			candidate = findGrant(s, pair, now, 0)
		}
		// Standing AWS access is used only through the credentials route,
		// which binds the source IP.
		_, standing := c.cfg.StandingAccess(standingTerms(principal, pair))
		standing = standing && !aws.IsPermission(pair.Permission)
		if !checkRepo {
			res, err := c.authorizeStandingLocked(ctx, src, s, pair, now, candidate, standing, slotErr)
			c.unlock()
			return res, err
		}
		if candidate == nil && !standing {
			missingPre = append(missingPre, missingPushPair(pair, admitPush, principal.Name()))
		}
		needSlot = needSlot || candidate == nil
	}
	if len(missingPre) > 0 {
		missing := c.principalMissingGrantLocked(principal, missingPre)
		c.unlock()
		if s == nil {
			return nil, slotErr
		}
		return nil, missing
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
	s, _, err = src.slotLocked(now)
	if s == nil && needSlot && src.identity != nil && errors.Is(err, errNoAuthoritySlot) {
		s, err = c.startSlotLocked(*src.identity, now, slotForGrant)
	}
	if err != nil {
		return nil, err
	}
	var (
		first         *AuthorizationResult
		matchedGrants []*grantState
		missingPost   []grants.Pair
		seenGrants    = make(map[string]struct{}, len(pairs))
	)
	for _, pair := range pairs {
		matched := findGrant(s, pair, now, id)
		if matched == nil {
			c.dropStaleStandingLocked(s, pair, id)
			if findGrant(s, pair, now, 0) != nil {
				c.queueWarnLocked("github_repo_identity_mismatch", "session", s.id, "client", s.client)
				// A new grant for the same pair pins the repository as it is now.
				return nil, fmt.Errorf("%w: %s no longer matches the grant: %w", ErrRepositoryIdentity, slug, c.missingGrantLocked(s, []grants.Pair{pair}))
			}
			if matched, err = c.standingGrantLocked(s, pair, repoBinding{slug: slug, id: id}, now); err != nil {
				return nil, err
			}
		}
		if matched == nil {
			missingPost = append(missingPost, missingPushPair(pair, admitPush, s.principal.Name()))
			continue
		}
		if len(missingPost) > 0 {
			continue
		}
		res, err := c.authorizeSessionLocked(WithoutGrantActivity(ctx), s, pair, now, id, matched, admitPush)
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
	if len(missingPost) > 0 {
		c.pruneSessionLocked(s, now)
		return nil, c.missingGrantLocked(s, missingPost)
	}
	if countsAsUse(ctx) {
		if admitPush {
			for _, g := range matchedGrants {
				g.use(s, now)
			}
		} else {
			for _, pair := range pairs {
				c.usePairLocked(s, pair, now, id)
			}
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
