package credservice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func (c *memoryCore) scopePairsLocked(s *sessionState, pending []pairWithSpec, extra []requestPair, now time.Time) []grants.Pair {
	var pairs []grants.Pair
	if s != nil {
		for _, gid := range s.grantOrder {
			if g := s.grants[gid]; g != nil && !g.isStanding() && c.isGrantLiveLocked(g, now) {
				pairs = append(pairs, g.projectPairs()...)
			}
		}
	}
	for _, ps := range pending {
		pairs = append(pairs, ps.pair)
	}
	for _, item := range extra {
		pairs = append(pairs, item.pair)
	}
	return pairs
}

// approvalSpecsLocked resolves each pending pair's live terms and derived scope
// against the current config and live grants. Finalized requests retain their
// frozen terms.
func (c *memoryCore) approvalSpecsLocked(pr *pendingRequest, s *sessionState, now time.Time) []pairWithSpec {
	if pr.state != RequestPending {
		return pr.pairSpecs
	}
	specs := slices.Clone(pr.pairSpecs)
	scopePairs := c.scopePairsLocked(s, specs, nil, now)
	for i := range specs {
		if specs[i].spec.lifetimeLabel != "never" {
			specs[i].spec.resolve(c.cfg.GrantLifetime(specs[i].approvalPair()))
		}
		specs[i].awsSourceIPs, specs[i].rawDeliverable = derivedPairTerms(c.cfg, specs[i].pair)
		specs[i].scope = hetznerGrantScope(specs[i].pair, scopePairs)
	}
	return specs
}

type approvalTermsCtxKey struct{}

// WithApprovalTerms requires approval to match the terms from a rendered page.
func WithApprovalTerms(ctx context.Context, terms string) context.Context {
	return context.WithValue(ctx, approvalTermsCtxKey{}, terms)
}

type requestNonceCtxKey struct{}

// WithRequestNonce binds a review, approval, or decline to the exact request
// instance a form was rendered for. Request IDs are short and can be reused
// after a request is forgotten (terminal grace, per-identity eviction cap, or
// Bxtion restart), so a per-request random nonce distinguishes a stale form
// from a later request that drew the same ID. Passing an empty nonce still
// enforces the check and fails with ErrRequestReplaced.
func WithRequestNonce(ctx context.Context, nonce string) context.Context {
	return context.WithValue(ctx, requestNonceCtxKey{}, nonce)
}

// ApproverSessionCheck verifies that the UI session performing a review or
// authority mutation is still live and returns its current verified groups
// along with a release function that must be called after the mutation
// completes (before releasing the core lock). Returning ok=false causes the
// operation to fail with ErrApproverSessionEnded; release is not called when
// ok is false.
type ApproverSessionCheck func() (groups []string, release func(), ok bool)

type approverSessionCheckCtxKey struct{}

// WithApproverSessionCheck binds a review or authority mutation to a live UI
// session check invoked under the core lock before returning or committing.
func WithApproverSessionCheck(ctx context.Context, check ApproverSessionCheck) context.Context {
	if check == nil {
		return ctx
	}
	return context.WithValue(ctx, approverSessionCheckCtxKey{}, check)
}

func acquireActorSession(ctx context.Context, fallback []string) ([]string, func(), error) {
	if ctx == nil {
		return fallback, func() {}, nil
	}
	check, ok := ctx.Value(approverSessionCheckCtxKey{}).(ApproverSessionCheck)
	if !ok || check == nil {
		return fallback, func() {}, nil
	}
	liveGroups, release, live := check()
	if !live {
		return nil, nil, ErrApproverSessionEnded
	}
	if release == nil {
		release = func() {}
	}
	return liveGroups, release, nil
}

func checkActorSessionOnce(ctx context.Context, fallback []string) ([]string, error) {
	liveGroups, release, err := acquireActorSession(ctx, fallback)
	if err != nil {
		return nil, err
	}
	release()
	return liveGroups, nil
}

// RequestNonceFromContext returns the request nonce attached via
// WithRequestNonce and reports whether one was attached.
func RequestNonceFromContext(ctx context.Context) (string, bool) {
	if ctx == nil {
		return "", false
	}
	nonce, ok := ctx.Value(requestNonceCtxKey{}).(string)
	return nonce, ok
}

func checkRequestNonce(ctx context.Context, pr *pendingRequest) error {
	submitted, ok := RequestNonceFromContext(ctx)
	if !ok || pr.nonce == "" || submitted != pr.nonce {
		return ErrRequestReplaced
	}
	return nil
}

func approvalTerms(requestID string, specs []pairWithSpec) string {
	digest := sha256.New()
	fmt.Fprintf(digest, "%q\n", requestID)
	for _, ps := range specs {
		pair, spec := ps.pair, ps.spec
		switch {
		case ps.awsSourceIP != "" && len(ps.awsSourceIPs) > 0:
			fmt.Fprintf(digest, "%q %q %d %q %t %q ceiling:%q\n", pair.Permission, pair.Target.String(), spec.accessDur, spec.lifetimeLabel, spec.refresh, ps.awsSourceIP, strings.Join(ps.awsSourceIPs, ","))
		case ps.awsSourceIP != "":
			fmt.Fprintf(digest, "%q %q %d %q %t %q\n", pair.Permission, pair.Target.String(), spec.accessDur, spec.lifetimeLabel, spec.refresh, ps.awsSourceIP)
		case len(ps.awsSourceIPs) > 0:
			fmt.Fprintf(digest, "%q %q %d %q %t fixed:%q\n", pair.Permission, pair.Target.String(), spec.accessDur, spec.lifetimeLabel, spec.refresh, strings.Join(ps.awsSourceIPs, ","))
		default:
			fmt.Fprintf(digest, "%q %q %d %q %t\n", pair.Permission, pair.Target.String(), spec.accessDur, spec.lifetimeLabel, spec.refresh)
		}
		if spec.maxDur > 0 {
			fmt.Fprintf(digest, "max_lifetime %d\n", spec.maxDur)
		}
		if ps.rawDeliverable {
			fmt.Fprintf(digest, "raw_deliverable max_redemptions:%d\n", ps.maxRedemptions)
		}
		if ps.cloudflareResource != "" {
			fmt.Fprintf(digest, "cloudflare_resource %q\n", ps.cloudflareResource)
		}
		if ps.scope != nil {
			fmt.Fprintln(digest, "effective_scope")
			for _, scoped := range ps.scope {
				fmt.Fprintf(digest, "%q %q\n", scoped.Permission, scoped.Target.String())
			}
		}
	}
	return hex.EncodeToString(digest.Sum(nil))
}

// reviewTermsLocked binds the displayed pair terms, optional intent terms and
// auto ceiling (plus any active intent being replaced), and provider evidence
// to the requesting enrollment and the configuration under which they were reviewed.
func (c *memoryCore) reviewTermsLocked(pr *pendingRequest, specs []pairWithSpec, coverage []reviewCoverage, enrollmentExpires time.Time, defaultBranches map[string]string, intentCeiling []config.RuleSummary, replacesIntentID, replacesText string) string {
	digest := sha256.New()
	fmt.Fprintf(digest, "%q %q %q %q %d\n", approvalTerms(pr.id, specs), pr.principalID, pr.identity.Client, pr.identity.Name, enrollmentExpires.UnixNano())
	for i, ps := range specs {
		key := repoSlug(ps.pair)
		binding := pr.repoBindings[key]
		flags := computeGitHubWriteFlags(ps.pair, ps.agentName, defaultBranches[key], true)
		fmt.Fprintf(digest, "%q %d %q %t %t %q", binding.slug, binding.id, c.cfg.ApprovalPaths(ps.approvalPair()), ps.scope != nil, coverage[i].extension, ps.capability.String())
		if coverage[i].remainingRedemptions != nil {
			fmt.Fprintf(digest, " remaining:%d", *coverage[i].remainingRedemptions)
		}
		if flags.outsideAgentPrefix || flags.defaultBranch != DefaultBranchNone || flags.branchOwner != "" || flags.allowDelete || flags.allowUpdate {
			fmt.Fprintf(digest, " %t %s %q %q %t %t", flags.outsideAgentPrefix, flags.defaultBranch, flags.defaultBranchName, flags.branchOwner, flags.allowDelete, flags.allowUpdate)
		}
		for _, scope := range ps.scope {
			fmt.Fprintf(digest, " %q", scope.Target.String())
		}
		fmt.Fprintln(digest)
	}
	if pr.intent != nil {
		fmt.Fprintf(digest, "intent %q %d %t %d %q %q %q\n", pr.intent.intentID, pr.intent.spec.accessDur, pr.intent.spec.refresh, pr.intent.spec.maxDur, pr.intent.text, replacesIntentID, replacesText)
		for _, r := range intentCeiling {
			fmt.Fprintf(digest, "ceiling %q %q\n", r.Permission, r.Target)
		}
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func (c *memoryCore) findRequestLocked(id string, now time.Time) *pendingRequest {
	pr := c.pendingByID[id]
	if pr == nil {
		return nil
	}
	if c.pendingPastGraceLocked(pr, now) {
		c.removeTerminalLocked(pr)
		return nil
	}
	if pr.state == RequestPending && !now.Before(pr.expiresAt) {
		c.expirePendingIfDueLocked(pr, now)
		if s := c.sessionsByID[pr.sessionID]; s != nil {
			c.pruneSessionLocked(s, now)
		}
	}
	return pr
}

type reviewCoverage struct {
	extension            bool
	remainingRedemptions *int
}

func (c *memoryCore) liveRawRemainingLocked(s *sessionState, pair grants.Pair, now time.Time) *int {
	if s == nil || pair.Permission != secretpolicy.PermTokenRaw {
		return nil
	}
	total := 0
	found := false
	for _, g := range s.grantIndex[pairIndexKey(pair)] {
		if !c.isGrantLiveLocked(g, now) {
			continue
		}
		if g.maxRedemptions == 0 {
			return nil
		}
		found = true
		total += g.rawRemaining
	}
	if !found {
		return nil
	}
	return &total
}

func (c *memoryCore) reviewCoverageLocked(pr *pendingRequest, specs []pairWithSpec, s *sessionState, now time.Time) []reviewCoverage {
	coverage := make([]reviewCoverage, len(specs))
	if s == nil {
		return coverage
	}
	for i, ps := range specs {
		held, shortfall := c.requestCoverageLocked(s, ps, now, pr.repoBindings[repoSlug(ps.pair)].id)
		if held != nil || shortfall != nil {
			coverage[i].extension = true
			coverage[i].remainingRedemptions = c.liveRawRemainingLocked(s, ps.pair, now)
		}
	}
	return coverage
}

func defaultBranchBindingsForSpecs(bindings map[string]repoBinding, specs []pairWithSpec) map[string]repoBinding {
	var needed map[string]repoBinding
	for _, ps := range specs {
		if ps.pair.Permission != githubpolicy.PermContentsWrite || ps.pair.Target.Kind != grants.TargetRepoBranch {
			continue
		}
		key := repoSlug(ps.pair)
		b, ok := bindings[key]
		if !ok || b.slug == "" {
			continue
		}
		if needed == nil {
			needed = make(map[string]repoBinding)
		}
		needed[key] = b
	}
	return needed
}

func (c *memoryCore) ApprovePageView(ctx context.Context, requestID string) (*ApprovePageView, error) {
	return c.approvePageView(ctx, requestID, "", nil, nil)
}

func (c *memoryCore) approvePageView(ctx context.Context, requestID, actor string, groups []string, checkAccess func(*pendingRequest) ([]string, error)) (*ApprovePageView, error) {
	c.mu.Lock()
	if c.closed {
		c.unlock()
		return nil, ErrClosed
	}
	now := c.now().UTC()
	pr := c.findRequestLocked(requestID, now)
	if pr == nil {
		c.unlock()
		return nil, ErrRequestNotFound
	}
	if _, ok := RequestNonceFromContext(ctx); ok {
		if err := checkRequestNonce(ctx, pr); err != nil {
			c.unlock()
			return nil, err
		}
	}
	if checkAccess != nil {
		liveGroups, err := checkAccess(pr)
		if err != nil {
			c.unlock()
			return nil, err
		}
		groups = liveGroups
	}
	needed := defaultBranchBindingsForSpecs(pr.repoBindings, pr.pairSpecs)
	resolver := c.repoResolver

	var defaultBranches map[string]string
	if len(needed) > 0 && resolver != nil {
		origPR, origNonce := pr, pr.nonce
		c.unlock()
		defaultBranches = c.resolveDefaultBranches(ctx, needed, resolver)
		c.mu.Lock()
		if c.closed {
			c.unlock()
			return nil, ErrClosed
		}
		now = c.now().UTC()
		pr = c.findRequestLocked(requestID, now)
		if pr == nil {
			c.unlock()
			return nil, ErrRequestNotFound
		}
		if pr != origPR || pr.nonce != origNonce {
			c.unlock()
			return nil, ErrRequestReplaced
		}
		if _, ok := RequestNonceFromContext(ctx); ok {
			if err := checkRequestNonce(ctx, pr); err != nil {
				c.unlock()
				return nil, err
			}
		}
		if checkAccess != nil {
			if _, err := checkAccess(pr); err != nil {
				c.unlock()
				return nil, err
			}
		}
	}
	defer c.unlock()
	identity := pr.identity
	active := c.active[pr.principalID]
	if active != nil && !c.pruneSessionLocked(active, now) {
		active = nil
	}
	// A renewal does not change the certificate used to submit this request.
	if s := c.sessionsByID[pr.sessionID]; s != nil && pr.state == RequestPending {
		identity.EnrollmentExpires = c.identityDeadlineLocked(s.principal, now)
	}

	specs := c.approvalSpecsLocked(pr, active, now)
	pairViews := make([]ApprovePairView, 0, len(specs))
	approvedGrantsActive := pr.state == RequestApproved && active != nil
	coverage := make([]reviewCoverage, len(specs))
	if pr.state == RequestPending {
		coverage = c.reviewCoverageLocked(pr, specs, active, now)
	}
	for i, ps := range specs {
		approvedGrantsActive = approvedGrantsActive && ps.approvedGrantID != "" && active.grants[ps.approvedGrantID] != nil
		if pr.state != RequestPending {
			coverage[i].extension = ps.approvedOutcome == PairOutcomeExtension
		}
		pv := ApprovePairView{
			CloudflareResource: ps.cloudflareResource,
			Pair:               ps.pair, AccessDuration: ps.spec.accessDur, MaxLifetime: ps.spec.maxDur,
			Lifetime: ps.spec.lifetimeLabel, Refresh: ps.spec.refresh,
			AWSIPLocked:           len(ps.awsSourceIPs) > 0 || ps.awsSourceIP != "",
			AWSSourceIPs:          slices.Clone(ps.awsSourceIPs),
			AWSSourceIP:           ps.awsSourceIP,
			Scope:                 slices.Clone(ps.scope),
			Extension:             coverage[i].extension,
			RawDeliverable:        ps.rawDeliverable,
			MaxRedemptions:        ps.maxRedemptions,
			RemainingRedemptions:  coverage[i].remainingRedemptions,
			Capability:            ps.capability,
			CapabilityDescription: ps.capabilityDescription,
			CapabilityDefID:       ps.capabilityDefID,
		}
		pairViews = append(pairViews, pv)
	}
	var capabilities []CapabilityDescription
	for _, ps := range specs {
		if ps.capability.IsZero() {
			continue
		}
		desc := ps.capabilityDescription
		targetFmt := ""
		if desc == "" {
			if capability, ok := c.cfg.CapabilityFor(ps.capability.Name, pr.identity.Client); ok {
				desc = capability.Description
				targetFmt = capability.TargetFormat()
			}
		} else if ps.capability.Target != "" {
			targetFmt = "OWNER/REPO"
		}
		if desc == "" {
			continue
		}
		if slices.ContainsFunc(capabilities, func(d CapabilityDescription) bool {
			return d.Name == ps.capability.Name && d.Description == desc
		}) {
			continue
		}
		capabilities = append(capabilities, CapabilityDescription{
			Name: ps.capability.Name, Description: desc, TargetFormat: targetFmt,
		})
	}

	for i := range pairViews {
		if t := pairViews[i].Pair.Target; t.Kind == grants.TargetStoredSecret {
			if sec := c.stored[t.Secret]; sec != nil {
				pairViews[i].StoredBy, pairViews[i].StoredDescription = sec.creator.Name(), sec.description
			} else {
				pairViews[i].StoredGone = true
			}
		}
		key := repoSlug(pairViews[i].Pair)
		b := pr.repoBindings[key]
		if b.id > 0 || b.slug != "" {
			pairViews[i].RepoFullName, pairViews[i].RepoID = b.slug, b.id
		}
		flags := computeGitHubWriteFlags(pairViews[i].Pair, specs[i].agentName, defaultBranches[key], true)
		pairViews[i].OutsideAgentPrefix = flags.outsideAgentPrefix
		pairViews[i].DefaultBranch = flags.defaultBranch
		pairViews[i].DefaultBranchName = flags.defaultBranchName
		pairViews[i].BranchOwner = flags.branchOwner
		pairViews[i].AllowDelete = flags.allowDelete
		pairViews[i].AllowUpdate = flags.allowUpdate
	}

	var intentView *ApproveIntentView
	var intentCeiling []config.RuleSummary
	var replacesID, replacesText string
	if pr.intent != nil {
		intentCeiling = pr.intent.ceiling
		if pr.state == RequestPending {
			if actor != "" {
				intentCeiling = c.cfg.AutoCeilingForApprover(pr.identity.Client, actor, groups)
			} else {
				intentCeiling = c.cfg.AutoCeiling(pr.identity.Client)
			}
			if cur := c.activeIntentLocked(active, now); cur != nil {
				replacesID, replacesText = cur.id, cur.text
			}
		} else {
			replacesID, replacesText = pr.intent.replacesIntentID, pr.intent.replacesText
		}
		approvedGrantsActive = approvedGrantsActive && active.intents[pr.intent.intentID] != nil
		intentView = &ApproveIntentView{
			IntentID:         pr.intent.intentID,
			Text:             pr.intent.text,
			ReplacesIntentID: replacesID,
			ReplacesText:     replacesText,
			Lifetime:         pr.intent.spec.accessDur,
			MaxLifetime:      pr.intent.spec.maxDur,
			Refresh:          pr.intent.spec.refresh,
			Ceiling:          slices.Clone(intentCeiling),
		}
	}

	return &ApprovePageView{
		Identity:             identity,
		ApprovedGrantsActive: approvedGrantsActive,
		Terms:                c.reviewTermsLocked(pr, specs, coverage, identity.EnrollmentExpires, defaultBranches, intentCeiling, replacesID, replacesText),
		Instance:             c.cfg.Instance,
		RequestID:            pr.id,
		RequestNonce:         pr.nonce,
		ShortID:              shortID(pr.id),
		State:                pr.state,
		SessionID:            pr.sessionID,
		SessionShort:         shortID(pr.sessionID),
		Pairs:                append([]grants.Pair(nil), pr.pairs...),
		PairViews:            pairViews,
		Capabilities:         capabilities,
		Intent:               intentView,
		Lifetime:             pr.lifetime,
		Refresh:              pr.refresh,
		PrivateRead:          pr.privateRead,
		CreatedAt:            pr.createdAt,
		ExpiresAt:            pr.expiresAt,
		ExpiresIn:            max(0, pr.expiresAt.Sub(now)),
	}, nil
}

func (c *memoryCore) actorSubject(ctx context.Context, actorUsername string) (issuer, subject string) {
	if id, ok := actorIdentityFromContext(ctx); ok {
		return id.issuer, id.subject
	}
	return c.cfg.IDP.Issuer, actorUsername
}

// ApproveRequest approves a pending request directly on behalf of the signed-in
// UI user after verifying they are permitted to approve every pair in the
// request (§5.2, §5.6). Callers must attach the reviewed request's nonce via
// WithRequestNonce and its terms digest via WithApprovalTerms. Grants are held
// in Bxtion memory with no provider token.
func (c *memoryCore) ApproveRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) (*ApproveRequestResult, error) {
	c.mu.Lock()
	defer c.unlock()
	if c.isClosedLocked() {
		return nil, ErrClosed
	}
	now := c.now().UTC()
	actorIssuer, actorSub := c.actorSubject(ctx, actorUsername)

	pr := c.findRequestLocked(requestID, now)
	if pr == nil {
		return nil, ErrRequestNotFound
	}
	if err := checkRequestNonce(ctx, pr); err != nil {
		return nil, err
	}
	if pr.state != RequestPending {
		res := &ApproveRequestResult{
			RequestID: pr.id,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    pr.reason.String(),
		}
		if pr.intent != nil {
			res.IntentID = pr.intent.intentID
		}
		return res, ErrRequestNotPending
	}
	s, ok := c.sessionsByID[pr.sessionID]
	if !ok || !c.pruneSessionLocked(s, now) {
		c.markPendingTerminalLocked(pr, RequestExpired, reasonIdentityAuthorityEnded, now)
		return nil, ErrInvalidSession
	}
	canApprove := func(actor string, groups []string) bool {
		if pr.intent != nil && !c.cfg.CanApproveIntent(actor, groups, pr.identity.Client) {
			return false
		}
		if len(pr.pairSpecs) > 0 && !c.canApproveAllPairs(actor, groups, pr.pairSpecs) {
			return false
		}
		return true
	}
	// Recheck provider bindings without holding the core lock. Appending pairs
	// to a pending request replaces pr.pairSpecs and pr.repoBindings with fresh
	// copies, so these snapshots stay immutable and any concurrent addition is
	// caught by the terms-digest check after reacquiring c.mu.
	hasCloudflare := slices.ContainsFunc(pr.pairSpecs, func(ps pairWithSpec) bool {
		return ps.cloudflareResource != ""
	})
	var defaultBranches map[string]string
	var lookupErr error
	var lookedUpCF *cloudflare.Manager
	if len(pr.repoBindings) > 0 || hasCloudflare {
		liveGroups, err := checkActorSessionOnce(ctx, actorGroups)
		if err != nil {
			return nil, err
		}
		actorGroups = liveGroups
		if !canApprove(actorUsername, actorGroups) {
			c.queueWarnLocked("approval_denied", "session", pr.sessionID, "request", pr.id, "actor", actorUsername)
			res := &ApproveRequestResult{
				RequestID: pr.id,
				Status:    pr.state,
				Pairs:     append([]grants.Pair(nil), pr.pairs...),
				Reason:    "not_authorized",
			}
			if pr.intent != nil {
				res.IntentID = pr.intent.intentID
			}
			return res, ErrNotAuthorized
		}
		resolver, cf, specs, bindings := c.repoResolver, c.cf, pr.pairSpecs, pr.repoBindings
		lookedUpCF = cf
		c.unlock()
		defaultBranches, lookupErr = c.approveRepoBindings(ctx, bindings, resolver)
		if lookupErr == nil && hasCloudflare {
			for _, ps := range specs {
				if ps.cloudflareResource != "" {
					resource, cfErr := cf.ResolveGrantTarget(ctx, ps.pair)
					if cfErr != nil || resource != ps.cloudflareResource {
						lookupErr = &ApprovalEvidenceError{Pair: ps.pair, Cause: ErrApprovalTermsChanged}
						break
					}
				}
			}
		}
		c.mu.Lock()
		if c.isClosedLocked() {
			return nil, ErrClosed
		}
	}

	// Hold the UI session lock alongside c.mu through final validation and grant
	// installation so logout or session eviction is strictly ordered before or
	// after the approval commits.
	liveGroups, releaseSession, err := acquireActorSession(ctx, actorGroups)
	if err != nil {
		return nil, err
	}
	defer releaseSession()
	actorGroups = liveGroups

	if len(pr.repoBindings) > 0 || hasCloudflare {
		now = c.now().UTC()
		c.expirePendingIfDueLocked(pr, now)
		if pr.state != RequestPending {
			res := &ApproveRequestResult{
				RequestID: pr.id, Status: pr.state, Pairs: append([]grants.Pair(nil), pr.pairs...), Reason: pr.reason.String(),
			}
			if pr.intent != nil {
				res.IntentID = pr.intent.intentID
			}
			return res, ErrRequestNotPending
		}
		if lookupErr != nil {
			return nil, lookupErr
		}
		if hasCloudflare && lookedUpCF != c.cf {
			return nil, ErrApprovalTermsChanged
		}
	}
	if !canApprove(actorUsername, actorGroups) {
		c.queueWarnLocked("approval_denied", "session", pr.sessionID, "request", pr.id, "actor", actorUsername)
		res := &ApproveRequestResult{
			RequestID: pr.id,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    "not_authorized",
		}
		if pr.intent != nil {
			res.IntentID = pr.intent.intentID
		}
		return res, ErrNotAuthorized
	}
	submitted, _ := ctx.Value(approvalTermsCtxKey{}).(string)
	if submitted == "" {
		return nil, ErrApprovalTermsChanged
	}

	// Allocate IDs before the final expiry check and before installing any grants.
	grantIDs := make([]string, len(pr.pairSpecs))
	for i := range grantIDs {
		id, err := generateRandomID("gr_")
		if err != nil {
			c.markPendingTerminalLocked(pr, RequestExpired, reasonInternalError, c.now().UTC())
			return nil, err
		}
		grantIDs[i] = id
	}

	now = c.now().UTC()
	c.expirePendingIfDueLocked(pr, now)
	if pr.state != RequestPending {
		res := &ApproveRequestResult{
			RequestID: pr.id,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    pr.reason.String(),
		}
		if pr.intent != nil {
			res.IntentID = pr.intent.intentID
		}
		return res, ErrRequestNotPending
	}
	if !c.pruneSessionLocked(s, now) {
		return nil, ErrInvalidSession
	}
	specs := c.approvalSpecsLocked(pr, s, now)
	if s.grantCount()+len(specs) > maxLiveGrantsPerIdentity {
		return nil, errLiveGrantLimit
	}

	var intentCeiling []config.RuleSummary
	var replacesID, replacesText string
	if pr.intent != nil {
		intentCeiling = c.cfg.AutoCeilingForApprover(pr.identity.Client, actorUsername, actorGroups)
		if cur := c.activeIntentLocked(s, now); cur != nil {
			replacesID, replacesText = cur.id, cur.text
		}
	}
	coverage := c.reviewCoverageLocked(pr, specs, s, now)
	if submitted != c.reviewTermsLocked(pr, specs, coverage, c.identityDeadlineLocked(s.principal, now), defaultBranches, intentCeiling, replacesID, replacesText) {
		return nil, ErrApprovalTermsChanged
	}
	for _, item := range specs {
		if t := item.pair.Target; t.Kind == grants.TargetStoredSecret && c.stored[t.Secret] == nil {
			return nil, ErrStoredSecretGone
		}
	}

	c.approvalsDirty.Store(true)
	var firstGrantID string
	if len(grantIDs) > 0 {
		firstGrantID = grantIDs[0]
	}
	var earliestExp time.Time
	for i, item := range specs {
		grantID := grantIDs[i]
		expiresAt := item.spec.expiry(now)

		gCtx, gCancel := context.WithCancel(s.ctx)
		g := &grantState{
			id:                    grantID,
			repoBindings:          bindingsForPairs(pr.repoBindings, []grants.Pair{item.pair}),
			branchPrefix:          s.principal.BranchPrefix(),
			agentName:             s.principal.Name(),
			client:                s.client,
			capability:            item.capability,
			capabilityDescription: item.capabilityDescription,
			capabilityPairs:       slices.Clone(item.capabilityPairs),
			capabilityDefID:       item.capabilityDefID,
			sessionID:             pr.sessionID,
			approvedBy:            actorUsername,
			approverGroups:        slices.Clone(actorGroups),
			approverIssuer:        actorIssuer,
			approverSub:           actorSub,
			pairs:                 []grants.Pair{item.pair},
			hetznerScope:          item.scope,
			cloudflareResource:    item.cloudflareResource,
			maxRedemptions:        item.maxRedemptions, rawRemaining: item.maxRedemptions,
			lifetime:       item.spec.lifetimeLabel,
			accessDuration: item.spec.accessDur,
			maxLifetime:    item.spec.maxDur,
			approvedAt:     now,
			refreshable:    item.spec.refresh,
			ctx:            gCtx,
			cancel:         gCancel,
		}
		s.grants[grantID] = g
		s.grantOrder = append(s.grantOrder, grantID)
		c.indexGrantLocked(s, g)
		c.scheduleGrantExpiryLocked(g, now)
		if aws.IsPermission(item.pair.Permission) {
			g.awsLease = aws.NewLease(item.pair.Target.AWS, item.awsSourceIP)
		}

		earliestExp = earliestDeadline(earliestExp, expiresAt)
		c.queueInfoLocked("grant_approved", append(append([]any{
			"session", pr.sessionID,
			"grant", grantID,
			"request", pr.id,
			"client", s.client,
		}, g.termLogArgs()...), g.capabilityLogArgs()...)...)
		if t := item.pair.Target; t.Kind == grants.TargetStoredSecret {
			// Who shared what with whom; never the description or value.
			c.queueInfoLocked("stored_secret_shared", "session", pr.sessionID, "grant", grantID,
				"permission", item.pair.Permission, "ref", t.Secret, "owner", c.stored[t.Secret].creatorID,
				"principal_id", s.principal.ID(), "actor", actorUsername)
		}
	}

	var approvedIntentID string
	if pr.intent != nil {
		it := c.installApprovedIntentLocked(s, pr, intentCeiling, actorUsername, actorGroups, actorIssuer, actorSub, now)
		approvedIntentID = it.id
		earliestExp = earliestDeadline(earliestExp, it.expiry())
	}

	s.lastUsedAt.record(now)
	for i := range specs {
		specs[i].approvedGrantID = grantIDs[i]
		specs[i].approvedOutcome = PairOutcomeNew
		if coverage[i].extension {
			specs[i].approvedOutcome = PairOutcomeExtension
		}
	}
	pr.pairSpecs = specs
	c.markPendingTerminalLocked(pr, RequestApproved, terminalReason{}, now)

	return &ApproveRequestResult{
		RequestID: pr.id,
		IntentID:  approvedIntentID,
		Status:    RequestApproved,
		GrantID:   firstGrantID,
		GrantIDs:  grantIDs,
		Pairs:     append([]grants.Pair(nil), pr.pairs...),
		ExpiresAt: earliestExp,
	}, nil
}

// DeclineRequest ends a pending request immediately and requires the actor to be
// authorized for every pair in the request (§5.2 step 4, §6a). Callers must
// attach the reviewed request's nonce via WithRequestNonce.
func (c *memoryCore) DeclineRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) error {
	c.mu.Lock()
	defer c.unlock()
	if c.isClosedLocked() {
		return ErrClosed
	}
	liveGroups, releaseSession, err := acquireActorSession(ctx, actorGroups)
	if err != nil {
		return err
	}
	defer releaseSession()
	actorGroups = liveGroups

	now := c.now().UTC()

	pr := c.findRequestLocked(requestID, now)
	if pr == nil {
		return ErrRequestNotFound
	}
	if err := checkRequestNonce(ctx, pr); err != nil {
		return err
	}
	if pr.state != RequestPending {
		return ErrRequestNotPending
	}
	if pr.intent != nil && !c.cfg.CanApproveIntent(actorUsername, actorGroups, pr.identity.Client) {
		c.queueWarnLocked("approval_decline_denied", "request", pr.id, "actor", actorUsername)
		return ErrNotAuthorized
	}
	if len(pr.pairSpecs) > 0 && !c.canApproveAllPairs(actorUsername, actorGroups, pr.pairSpecs) {
		c.queueWarnLocked("approval_decline_denied", "request", pr.id, "actor", actorUsername)
		return ErrNotAuthorized
	}
	// As with approval, check the deadline at the decision point, after
	// authorization and while the approver session is still locked.
	now = c.now().UTC()
	c.expirePendingIfDueLocked(pr, now)
	declined := pr.state == RequestPending
	if declined {
		if pr.intent != nil {
			if active := c.active[pr.principalID]; active != nil && c.pruneSessionLocked(active, now) {
				if cur := c.activeIntentLocked(active, now); cur != nil {
					pr.intent.replacesIntentID, pr.intent.replacesText = cur.id, cur.text
				}
			}
		}
		c.markPendingTerminalLocked(pr, RequestDeclined, reasonRequestDeclined, now)
	}
	if s := c.sessionsByID[pr.sessionID]; s != nil {
		c.pruneSessionLocked(s, now)
	}
	if !declined {
		return ErrRequestNotPending
	}

	c.queueInfoLocked("request_declined", "session", pr.sessionID, "request", pr.id, "actor", actorUsername)
	return nil
}
