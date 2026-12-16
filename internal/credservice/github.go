package credservice

import (
	"context"
	"errors"
	"fmt"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// RepositoryCause is the closed set of reasons Baxter cannot use a
// GitHub repository. Its values are safe to log.
type RepositoryCause string

const (
	// RepositoryNotFound: GitHub does not show the repository under the
	// name to Baxter's credential. It does not exist, the credential
	// cannot see it, or it moved to another name.
	RepositoryNotFound RepositoryCause = "not_found"
	// RepositoryLookupFailed: Baxter could not ask GitHub (transport
	// failure, unexpected status or response). Retrying may help.
	RepositoryLookupFailed RepositoryCause = "lookup_failed"
	// RepositoryIdentityChanged: the name now leads to a different
	// repository than the one the grant was approved for (deleted and
	// recreated, or another repository took the name).
	RepositoryIdentityChanged RepositoryCause = "identity_changed"
	// RepositoryRateLimited: GitHub refused the lookup for a rate limit.
	// The name may well be right; the error chain carries GitHub's wait
	// as a *githubpolicy.RateLimitError.
	RepositoryRateLimited RepositoryCause = "rate_limited"
	// RepositoryMoved: GitHub redirects the name to the repository's new
	// location (renamed or transferred). The redirect is not followed.
	RepositoryMoved RepositoryCause = "moved"
	// RepositoryLookupRefused: GitHub refused the lookup with 403 for a
	// reason other than a rate limit (the credential lacks access, or a
	// secondary limit GitHub signals without headers). Retrying at once
	// does not help.
	RepositoryLookupRefused RepositoryCause = "lookup_refused"
)

func (c RepositoryCause) LogValue() slog.Value { return slog.StringValue(string(c)) }

// RepositoryError reports why Baxter could not use a GitHub repository.
type RepositoryError struct {
	Repository string // owner/repository as it was named
	Cause      RepositoryCause
	Err        error // the upstream failure, if any
}

func (e *RepositoryError) Error() string {
	var msg string
	switch e.Cause {
	case RepositoryNotFound:
		msg = "GitHub repository " + e.Repository + " not found"
	case RepositoryLookupFailed:
		msg = "GitHub repository " + e.Repository + " could not be checked"
	case RepositoryRateLimited:
		msg = "GitHub repository " + e.Repository + " could not be checked: rate limited"
	case RepositoryMoved:
		msg = "GitHub repository " + e.Repository + " was renamed or transferred"
	case RepositoryLookupRefused:
		msg = "GitHub refused the lookup of repository " + e.Repository
	default:
		msg = "GitHub repository " + e.Repository + " is not the repository the grant was approved for"
	}
	if e.Err != nil {
		msg += ": " + e.Err.Error()
	}
	return msg
}

func (e *RepositoryError) Unwrap() error { return e.Err }

// Is matches a *RepositoryError target with the same cause, and the same
// repository when the target names one.
func (e *RepositoryError) Is(target error) bool {
	t, ok := target.(*RepositoryError)
	return ok && t.Cause == e.Cause && (t.Repository == "" || t.Repository == e.Repository)
}

// RepositoryCauseOf returns the cause of a RepositoryError in err's chain.
func RepositoryCauseOf(err error) (RepositoryCause, bool) {
	var repoErr *RepositoryError
	if errors.As(err, &repoErr) {
		return repoErr.Cause, true
	}
	return "", false
}

// RepositoryIdentityChangedError reports that a GitHub repository resolved to a
// different repository ID than the one already bound to a live grant or pending request.
type RepositoryIdentityChangedError struct {
	Repository string
	ExpectedID int64
	ActualID   int64
	// Pending is set when the binding is the pending request's, not a
	// live grant's: clearing the request releases it.
	Pending bool
}

func (e *RepositoryIdentityChangedError) Error() string {
	return fmt.Sprintf("GitHub repository %s identity changed (bound to %d, now resolves to %d)", e.Repository, e.ExpectedID, e.ActualID)
}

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
	c.usage.record("github_token", c.now())
	if err != nil {
		return githubpolicy.RepoIdentity{}, &RepositoryError{Repository: slug, Cause: lookupCause(err), Err: err}
	}
	if resolved.ID <= 0 {
		return githubpolicy.RepoIdentity{}, &RepositoryError{Repository: slug, Cause: RepositoryLookupFailed, Err: githubpolicy.ErrInvalidRepoResponse}
	}
	return resolved, nil
}

// lookupCause classifies a failed repository lookup. A rate limit comes
// first: it is also a failed lookup. A move comes before not found: GitHub's
// redirect is wrapped as not found under the requested name.
func lookupCause(err error) RepositoryCause {
	var limited *githubpolicy.RateLimitError
	switch {
	case errors.As(err, &limited):
		return RepositoryRateLimited
	case errors.Is(err, githubpolicy.ErrRepoMoved):
		return RepositoryMoved
	case errors.Is(err, githubpolicy.ErrRepoNotFound):
		return RepositoryNotFound
	case errors.Is(err, githubpolicy.ErrRepoLookupRefused):
		return RepositoryLookupRefused
	default:
		return RepositoryLookupFailed
	}
}

// queueRepoCheckFailedLocked logs why a repository lookup refused an
// operation: the closed cause as reason, and the upstream failure's closed
// kind and HTTP status (0 for none). The repository name is the caller's
// and stays out.
func (c *memoryCore) queueRepoCheckFailedLocked(principal agentpki.SealedPrincipal, err error) {
	cause, _ := RepositoryCauseOf(err)
	kind, status := githubpolicy.LookupFailure(err)
	c.queueWarnLocked("github_repo_check_failed", "principal_id", principal.ID(), "client", principal.Client(),
		"reason", cause, "upstream", string(kind), "upstream_status", status)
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
			// Not resolved when requested; requests refuse that, so
			// only a lookup failure gets here.
			return nil, &ApprovalEvidenceError{Repository: key, Cause: &RepositoryError{Repository: b.slug, Cause: RepositoryLookupFailed}}
		}
		resolved, err := c.resolveRepo(ctx, b.slug, resolver)
		if err != nil {
			return nil, &ApprovalEvidenceError{Repository: key, Cause: err}
		}
		if resolved.ID != b.id {
			return nil, &ApprovalEvidenceError{Repository: key, Cause: &RepositoryError{Repository: b.slug, Cause: RepositoryIdentityChanged}}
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
	findGrant := func(s *sessionState, pair grants.Pair, now time.Time, repoID int64) *grantState {
		return c.findOperationGrantLocked(s, pair, now, repoID, operationFrom(ctx).grantScope())
	}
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
			if candidate == nil && !standing && s != nil && !aws.IsPermission(pair.Permission) && countsAsUse(ctx) && allowsAutoDecide(ctx) {
				autoGrant, autoErr := c.tryAutoDecideImplicitLocked(ctx, s, pair, repoBinding{}, "", "", now)
				if autoErr != nil {
					c.unlock()
					return nil, autoErr
				}
				if autoGrant != nil {
					now = c.now().UTC()
					candidate = autoGrant
				}
			}
			res, err := c.authorizeStandingLocked(ctx, src, s, pair, now, candidate, standing, slotErr)
			c.unlock()
			return res, err
		}
		intentEligible := false
		if candidate == nil && !standing && s != nil {
			// Push admission never calls a decider, so passive rechecks of an
			// intent-admitted receive-pack stream must still find the intent.
			if admitPush {
				intentEligible = c.findIntentForGitPushAdmissionLocked(s, pair.Target.Owner, pair.Target.Repo, now) != nil
			} else if countsAsUse(ctx) && allowsAutoDecide(ctx) {
				terms := config.ApprovalPair{
					Pair:         pair,
					BranchPrefix: s.principal.BranchPrefix(),
					AgentName:    s.principal.Name(),
					Client:       s.client,
				}
				ps := pairWithSpec{operation: operationFrom(ctx), pair: pair, spec: pairGrantSpec{accessDur: time.Minute}}
				it, _, _, _, _ := c.findEligibleIntentLocked(s, terms, ps, now)
				intentEligible = it != nil
			}
		}
		if candidate == nil && !standing && !intentEligible {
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
		c.mu.Lock()
		c.queueRepoCheckFailedLocked(principal, err)
		c.unlock()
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
				return nil, fmt.Errorf("%w: %w", &RepositoryError{Repository: slug, Cause: RepositoryIdentityChanged}, c.missingGrantLocked(s, []grants.Pair{pair}))
			}
			if matched, err = c.standingGrantLocked(s, pair, repoBinding{slug: slug, id: id}, now); err != nil {
				return nil, err
			}
			if matched == nil && admitPush {
				if it := c.findIntentForGitPushAdmissionLocked(s, pair.Target.Owner, pair.Target.Repo, now); it != nil {
					// Admit the SSH receive-pack stream without issuing a repo-wide grant
					// or calling the decider before the pushed ref list is known; per-ref
					// authorization runs against each concrete branch/tag target next.
					return &AuthorizationResult{
						core:         c,
						SessionID:    s.id,
						Client:       s.client,
						BranchPrefix: s.principal.BranchPrefix(),
						RepoID:       id,
						ExpiresAt:    earliestDeadline(s.deadline, it.expiry()),
						Ctx:          it.ctx,
						Done:         it.ctx.Done(),
						GrantDone:    []<-chan struct{}{it.ctx.Done()},
						grantCtxs:    []context.Context{it.ctx},
					}, nil
				}
			}
			if matched == nil && !admitPush && countsAsUse(ctx) && allowsAutoDecide(ctx) {
				autoGrant, autoErr := c.tryAutoDecideImplicitLocked(ctx, s, pair, repoBinding{slug: slug, id: id}, "", "", now)
				if autoErr != nil {
					return nil, autoErr
				}
				if autoGrant != nil {
					now = c.now().UTC()
					matched = autoGrant
				}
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
				c.usePairLocked(s, pair, now, id, operationFrom(ctx).grantScope())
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
