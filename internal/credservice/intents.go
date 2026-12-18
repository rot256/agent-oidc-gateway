package credservice

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/logtext"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

const (
	routeIntents = "/gw/v1/intents"

	// MaxIntentBytes bounds the UTF-8 byte length of an agent intent document.
	MaxIntentBytes = 16 << 10
	// maxLoggedIntentBytes bounds the logged form of an intent text. Escaping
	// expands a byte at most fivefold (a newline is logged as \x0a, itself
	// escaped in JSON), so every accepted intent is logged whole.
	maxLoggedIntentBytes = 5 * MaxIntentBytes
	// DefaultIntentLifetime is the lifetime of an approved intent when omitted.
	DefaultIntentLifetime = 4 * time.Hour
	// MaxActiveIntentsPerIdentity is the maximum number of live approved
	// intents held by an enrolled agent at one time (rule 165). Submitting a
	// new intent while one is active creates a replacement request.
	MaxActiveIntentsPerIdentity = 1
)

// AutoDecideRateLimitError reports that an active intent's per-minute decider
// budget is exhausted during an implicit authorization check.
type AutoDecideRateLimitError struct {
	RetryAfter time.Duration
}

// RetryAfterSeconds returns the positive whole-second wait until the next
// automatic decider call is allowed.
func (e *AutoDecideRateLimitError) RetryAfterSeconds() int {
	secs := int((e.RetryAfter + time.Second - 1) / time.Second)
	if secs < 1 {
		return 1
	}
	return secs
}

func (e *AutoDecideRateLimitError) Error() string {
	return fmt.Sprintf("Automatic decider is rate limited, retry after %d s.", e.RetryAfterSeconds())
}

type toolOperationKey struct{}
type toolOperation struct {
	name, dispatch string
	write          bool
	decider.GitHubTarget
}

// Only the specific write the decider saw may reuse an automatic approval.
// Manual and standing grants retain the operator's configured scope.
func (op toolOperation) grantScope() toolOperation {
	if op.write || op.dispatch != "" {
		return op
	}
	return toolOperation{}
}

// WithGitHubWrite binds an automatic grant to the proxy's validated mutation.
func WithGitHubWrite(ctx context.Context, name string, target decider.GitHubTarget) context.Context {
	return context.WithValue(ctx, toolOperationKey{}, toolOperation{name: name, write: true, GitHubTarget: target})
}

// WithGitHubOperation records the proxy's validated plan, never client-supplied metadata.
func WithGitHubOperation(ctx context.Context, name string, workflow *decider.Workflow) context.Context {
	op := toolOperation{name: name}
	if workflow != nil {
		data, _ := json.Marshal(workflow)
		op.dispatch = string(data)
	}
	return context.WithValue(ctx, toolOperationKey{}, op)
}

func operationFrom(ctx context.Context) toolOperation {
	op, _ := ctx.Value(toolOperationKey{}).(toolOperation)
	return op
}

type decisionCacheKey struct {
	operation          toolOperation
	permission         string
	target             string
	description        string
	hetznerScope       string
	cloudflareResource string
}

// credentialDescriptionLocked returns the description attached to the target
// credential (a stored secret's agent-provided description, or an operator-
// configured description on a secret, SSH box, AWS template, Hetzner project,
// Cloudflare scope, or named capability), or "" when none is configured.
// Callers hold c.mu.
func (c *memoryCore) credentialDescriptionLocked(ps pairWithSpec) string {
	var resDesc string
	switch ps.pair.Target.Kind {
	case grants.TargetStoredSecret:
		if sec := c.stored[ps.pair.Target.Secret]; sec != nil {
			resDesc = sec.description
		}
	case grants.TargetRawSecret, grants.TargetDestination:
		if ps.pair.Target.Secret != "" {
			resDesc = c.cfg.Secrets[ps.pair.Target.Secret].Description
		}
	case grants.TargetBox:
		resDesc = c.cfg.Boxes[ps.pair.Target.Box].Description
	case grants.TargetAWS:
		resDesc = c.cfg.AWS.Templates[ps.pair.Target.AWS.Template].Description
	case grants.TargetHetznerProject, grants.TargetHCloudDNS:
		resDesc = c.cfg.Hetzner.Projects[ps.pair.Target.Project].Description
	case grants.TargetCloudflare:
		if c.cfg.Cloudflare != nil {
			if scope, ok := strings.CutPrefix(ps.pair.Permission, cloudflare.PermissionPrefix); ok {
				resDesc = c.cfg.Cloudflare.Scopes[scope].Description
			}
		}
	}
	resDesc = strings.TrimSpace(resDesc)
	capDesc := strings.TrimSpace(ps.capabilityDescription)
	switch {
	case capDesc == "":
		return resDesc
	case resDesc == "" || resDesc == capDesc:
		return capDesc
	default:
		return capDesc + "\n" + resDesc
	}
}

func (c *memoryCore) decisionCacheKeyLocked(ps pairWithSpec) decisionCacheKey {
	return decisionCacheKey{
		operation:          ps.operation,
		permission:         ps.pair.Permission,
		target:             ps.pair.Target.String(),
		description:        c.credentialDescriptionLocked(ps),
		hetznerScope:       formatScopeList(ps.scope),
		cloudflareResource: ps.cloudflareResource,
	}
}

func formatScopeList(scope []grants.Pair) string {
	if len(scope) == 0 {
		return ""
	}
	parts := make([]string, len(scope))
	for i, p := range scope {
		parts[i] = p.String()
	}
	slices.Sort(parts)
	return strings.Join(parts, ",")
}

func clampAutoGrantSpec(spec pairGrantSpec, intentExpiry, now time.Time) (pairGrantSpec, bool) {
	remaining := intentExpiry.Sub(now)
	if remaining <= 0 {
		return pairGrantSpec{}, false
	}
	out := spec
	if out.lifetimeLabel == "never" || out.accessDur <= 0 || out.accessDur >= remaining {
		out.accessDur = remaining
		out.lifetimeLabel = grantval.FormatLifetime(remaining)
	}
	if out.maxDur <= 0 || out.maxDur >= remaining {
		out.maxDur = remaining
	}
	if out.accessDur >= remaining {
		out.refresh = false
		out.maxDur = out.accessDur
	}
	return out, true
}

const (
	// maxIntentCacheEntries caps both the approval cache and the denial cache
	// per intent so long-lived intents cannot accumulate unbounded entries.
	maxIntentCacheEntries = 1024
)

type decisionDetails struct {
	injectionProbability float64
	model                string
	// confidence is the fast check's confidence when the fast check settled
	// the decision, and nil when the reasoning check did.
	confidence  *float64
	explanation decider.Reason
	stage       decider.Stage
}

type cachedDecision struct {
	decisionDetails
	pair        grants.Pair
	decider     string
	fingerprint string
	decidedAt   time.Time
	expiresAt   time.Time // zero means lives for the intent's lifetime
	lastUsedAt  time.Time
	seq         uint64
}

func (d cachedDecision) isExpired(now time.Time) bool {
	return !d.expiresAt.IsZero() && !now.Before(d.expiresAt)
}

// DecidedBy identifies which subsystem produced an auto_decision audit entry.
type DecidedBy string

const (
	DecidedByCache     DecidedBy = "cache"
	DecidedByBudget    DecidedBy = "budget"
	DecidedByRateLimit DecidedBy = "rate_limit"
	DecidedByDecider   DecidedBy = "decider"
)

// AutoDecisionLabel classifies the outcome recorded on an auto_decision audit
// entry and in the per-intent denial cache.
type AutoDecisionLabel string

const (
	AutoDecisionApprove         AutoDecisionLabel = "approve"
	AutoDecisionDeny            AutoDecisionLabel = "deny"
	AutoDecisionLowConfidence   AutoDecisionLabel = "low_confidence"
	AutoDecisionRefusal         AutoDecisionLabel = "refusal"
	AutoDecisionTimeout         AutoDecisionLabel = "timeout"
	AutoDecisionInvalidResponse AutoDecisionLabel = "invalid_response"
	AutoDecisionModelMismatch   AutoDecisionLabel = "model_mismatch"
	AutoDecisionRateLimited     AutoDecisionLabel = "rate_limited"
	AutoDecisionError           AutoDecisionLabel = "error"
)

// cacheable reports whether an automatic non-approval should be placed in the
// per-intent denial cache. Transient failures (timeouts, transport errors,
// invalid responses, model mismatches, rate limits) are not cached.
func (l AutoDecisionLabel) cacheable() bool {
	switch l {
	case AutoDecisionDeny, AutoDecisionLowConfidence, AutoDecisionRefusal:
		return true
	default:
		return false
	}
}

type cachedDenial struct {
	decisionDetails
	fingerprint string
	reason      AutoDecisionLabel
	decider     string
	expiresAt   time.Time // zero means lives for the intent's lifetime
	seq         uint64
}

func (d cachedDenial) isExpired(now time.Time) bool {
	return !d.expiresAt.IsZero() && !now.Before(d.expiresAt)
}

func cacheExpiry(ttl config.DeciderCacheTTL, now time.Time) time.Time {
	if ttl.IntentLifetime || ttl.Duration <= 0 {
		return time.Time{}
	}
	return now.Add(ttl.Duration)
}

type inflightDecision struct {
	done        chan struct{}
	fingerprint string
}

type pendingIntent struct {
	intentID         string
	text             string
	replacesIntentID string
	replacesText     string
	spec             pairGrantSpec
	ceiling          []config.RuleSummary
}

// submittedIntentLogArgs returns the audit fields recording a newly submitted
// intent: its ID and the agent's own text. The text is logged once, when it
// is submitted, so declined and expired intents are recorded too. Escaping
// keeps it on one line: a newline is logged as \x0a and a backslash doubled.
func submittedIntentLogArgs(it *pendingIntent) []any {
	return []any{"intent", it.intentID, "intent_text", logtext.EscapeHashed(it.text, maxLoggedIntentBytes)}
}

type intentState struct {
	id              string
	requestID       string
	sessionID       string
	principalID     string
	client          string
	text            string
	lifetimeLabel   string
	accessDuration  time.Duration
	maxLifetime     time.Duration
	refreshable     bool
	createdAt       time.Time
	approvedAt      time.Time
	lastUsedAt      activityTime
	sessionDeadline time.Time
	approvedBy      string
	approverGroups  []string
	approverIssuer  string
	approverSub     string
	approvedCfg     *config.Config
	approvedCeiling []config.RuleSummary
	ceiling         []config.RuleSummary
	cacheGen        uint64
	cacheSeq        uint64
	cache           map[decisionCacheKey]cachedDecision
	denyCache       map[decisionCacheKey]cachedDenial
	inflight        map[decisionCacheKey]*inflightDecision
	callActive      bool
	callDone        chan struct{}
	callTimes       []time.Time
	revoked         bool
	expiryTimer     *time.Timer
	ctx             context.Context
	cancel          context.CancelFunc
}

func (it *intentState) putCacheLocked(key decisionCacheKey, entry cachedDecision, now time.Time) {
	if it.cache == nil {
		it.cache = make(map[decisionCacheKey]cachedDecision)
	}
	if len(it.cache) >= maxIntentCacheEntries {
		for k, v := range it.cache {
			if v.isExpired(now) {
				delete(it.cache, k)
			}
		}
	}
	if _, exists := it.cache[key]; !exists && len(it.cache) >= maxIntentCacheEntries {
		var victimKey decisionCacheKey
		var victim cachedDecision
		first := true
		for k, v := range it.cache {
			if first || v.lastUsedAt.Before(victim.lastUsedAt) || (v.lastUsedAt.Equal(victim.lastUsedAt) && v.seq < victim.seq) {
				victimKey = k
				victim = v
				first = false
			}
		}
		if !first {
			delete(it.cache, victimKey)
		}
	}
	it.cacheSeq++
	entry.lastUsedAt = now
	entry.seq = it.cacheSeq
	it.cache[key] = entry
}

func (it *intentState) lookupDenyCacheLocked(key decisionCacheKey, fp string, now time.Time) (cachedDenial, bool) {
	denied, hit := it.denyCache[key]
	if !hit {
		return cachedDenial{}, false
	}
	if denied.isExpired(now) {
		delete(it.denyCache, key)
		return cachedDenial{}, false
	}
	if denied.fingerprint == fp {
		return denied, true
	}
	return cachedDenial{}, false
}

func (it *intentState) putDenyCacheLocked(key decisionCacheKey, entry cachedDenial, now time.Time) {
	if it.denyCache == nil {
		it.denyCache = make(map[decisionCacheKey]cachedDenial)
	}
	if len(it.denyCache) >= maxIntentCacheEntries {
		for k, v := range it.denyCache {
			if v.isExpired(now) {
				delete(it.denyCache, k)
			}
		}
	}
	if _, exists := it.denyCache[key]; !exists && len(it.denyCache) >= maxIntentCacheEntries {
		var victimKey decisionCacheKey
		var victim cachedDenial
		first := true
		for k, v := range it.denyCache {
			evictV := first
			if !first {
				switch {
				case !v.expiresAt.IsZero() && !victim.expiresAt.IsZero():
					evictV = v.expiresAt.Before(victim.expiresAt) || (v.expiresAt.Equal(victim.expiresAt) && v.seq < victim.seq)
				case !v.expiresAt.IsZero():
					evictV = true
				case !victim.expiresAt.IsZero():
					evictV = false
				default:
					evictV = v.seq < victim.seq
				}
			}
			if evictV {
				victimKey = k
				victim = v
				first = false
			}
		}
		if !first {
			delete(it.denyCache, victimKey)
		}
	}
	it.cacheSeq++
	entry.seq = it.cacheSeq
	it.denyCache[key] = entry
}

// invalidateAutoGrantCacheOnOwnerRevokeLocked drops the revoked auto-issued
// grant's pair(s) from its owning intent's approval cache and bumps cacheGen
// so an owner revoke sticks rather than being immediately re-granted from cache
// or a racing in-flight decision. Callers hold c.mu.
func (c *memoryCore) invalidateAutoGrantCacheOnOwnerRevokeLocked(s *sessionState, g *grantState) {
	if s == nil || g == nil || g.autoIntentID == "" {
		return
	}
	it := s.intents[g.autoIntentID]
	if it == nil {
		return
	}
	for _, pair := range g.pairs {
		perm := pair.Permission
		target := pair.Target.String()
		for k := range it.cache {
			if k.permission == perm && k.target == target {
				delete(it.cache, k)
			}
		}
	}
	it.cacheGen++
}

func (it *intentState) allowDeciderCallLocked(now time.Time, limit int) (bool, time.Duration) {
	if limit <= 0 {
		limit = config.DefaultDeciderMaxCallsPerMinute
	}
	cutoff := now.Add(-time.Minute)
	kept := it.callTimes[:0]
	for _, ts := range it.callTimes {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	it.callTimes = kept
	if len(it.callTimes) < limit {
		return true, 0
	}
	retryAfter := it.callTimes[0].Add(time.Minute).Sub(now)
	if retryAfter < time.Second {
		retryAfter = time.Second
	}
	return false, retryAfter
}

func (it *intentState) ownedBy(issuer, subject string) bool {
	return subject != "" && it.approverIssuer == issuer && it.approverSub == subject
}

// hardDeadline is when the intent ends at the latest, however it extends:
// the earlier of approvedAt+maxLifetime (when configured) and the session's
// enrollment deadline.
func (it *intentState) hardDeadline() time.Time {
	var hard time.Time
	if it.maxLifetime > 0 && it.accessDuration > 0 {
		hard = it.approvedAt.Add(it.maxLifetime)
	}
	return earliestDeadline(hard, it.sessionDeadline)
}

// expiry returns the intent's current expiry time. A refreshable (idle) intent
// extends to lastUsedAt+accessDuration, never past hardDeadline(). A fixed
// intent ends at approvedAt+accessDuration, never past hardDeadline().
func (it *intentState) expiry() time.Time {
	base := it.approvedAt
	if it.refreshable {
		if last := it.lastUsedAt.at(); last.After(base) {
			base = last
		}
	}
	return earliestDeadline(base.Add(it.accessDuration), it.hardDeadline())
}

// expiryOnUse returns the intent's expiry once a use at now is recorded,
// without mutating it.
func (it *intentState) expiryOnUse(now time.Time) time.Time {
	end := it.expiry()
	if it.refreshable && !end.IsZero() {
		if next := now.Add(it.accessDuration); next.After(end) {
			end = earliestDeadline(next, it.hardDeadline())
		}
	}
	return end
}

// use records activity on the intent and its session so an idle intent extends
// on use (automatic decisions, cache hits, and auto-issued grants) up to its
// hard deadline. Extending is not audited per use, matching grants.
func (it *intentState) use(s *sessionState, now time.Time) {
	if it == nil || it.revoked {
		return
	}
	if s != nil {
		s.lastUsedAt.record(now)
	}
	it.lastUsedAt.record(now)
	if s != nil && s.approvalsDirty != nil && it.refreshable {
		s.approvalsDirty.Store(true)
	}
}

func (it *intentState) isLive(now time.Time) bool {
	if it == nil || it.revoked {
		return false
	}
	end := it.expiry()
	return end.IsZero() || now.Before(end)
}

func (it *intentState) view(actor actorIdentity) IntentView {
	var maxLifetimeStr string
	if it.maxLifetime > 0 {
		maxLifetimeStr = grantval.FormatLifetime(it.maxLifetime)
	}
	var deadline time.Time
	if it.maxLifetime > 0 {
		deadline = it.hardDeadline()
	}
	return IntentView{
		ID:              it.id,
		RequestID:       it.requestID,
		Status:          RequestApproved,
		Text:            it.text,
		Lifetime:        grantval.FormatLifetime(it.accessDuration),
		AccessDuration:  it.accessDuration,
		MaxLifetime:     maxLifetimeStr,
		MaxDuration:     it.maxLifetime,
		Refreshable:     it.refreshable,
		Deadline:        deadline,
		LastUsedAt:      it.lastUsedAt.at(),
		ApprovedBy:      it.approvedBy,
		CreatedAt:       it.createdAt,
		ApprovedAt:      it.approvedAt,
		ExpiresAt:       it.expiry(),
		CachedDecisions: len(it.cache),
		Ceiling:         slices.Clone(it.ceiling),
		OwnedByActor:    it.ownedBy(actor.issuer, actor.subject),
	}
}

func buildDeciders(cfg *config.Config, httpClient *http.Client) map[string]decider.Decider {
	if cfg == nil || len(cfg.Deciders) == 0 {
		return nil
	}
	out := make(map[string]decider.Decider, len(cfg.Deciders))
	for name, dCfg := range cfg.Deciders {
		d, err := decider.New(dCfg, httpClient)
		if err == nil {
			out[name] = d
		}
	}
	return out
}

func validIntentID(id string) bool {
	raw, ok := strings.CutPrefix(id, "int_")
	return ok && validHandle(raw)
}

// CreateIntentInput is the JSON body for POST /gw/v1/intents.
type CreateIntentInput struct {
	Text     string `json:"text"`
	Lifetime string `json:"lifetime,omitempty"`
	Refresh  *bool  `json:"refresh,omitzero"`
}

// CreateIntentResult is the JSON response for POST /gw/v1/intents.
type CreateIntentResult struct {
	IntentID    string       `json:"intent_id"`
	RequestID   string       `json:"request_id"`
	PendingID   string       `json:"pending_id"`
	ApprovalURL string       `json:"approval_url"`
	Status      RequestState `json:"status"`
	Lifetime    string       `json:"lifetime"`
	MaxLifetime string       `json:"max_lifetime,omitempty"`
	Refresh     bool         `json:"refresh"`
	ExpiresAt   time.Time    `json:"expires_at"`
}

// ListIntentsResult is the JSON response for GET /gw/v1/intents.
type ListIntentsResult struct {
	Intents []IntentView `json:"intents"`
}

// DeleteIntentResult is the JSON response for DELETE /gw/v1/intents/{id}.
type DeleteIntentResult struct {
	ID     string             `json:"id"`
	Status IntentDeleteStatus `json:"status"`
}

func parseIntentSpec(raw string, refresh *bool, lt config.GrantLifetime) (pairGrantSpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "never" {
		return pairGrantSpec{}, errors.New("lifetime must be default or a positive duration up to 365d; intents cannot use never")
	}
	if lt.Idle == 0 && lt.Max == 0 {
		lt = config.GrantLifetime{Idle: DefaultIntentLifetime}
	}
	spec, err := parseGrantSpec(raw, refresh, lt)
	if err != nil {
		if errors.Is(err, errLifetimeExceedsMax) && lt.HasMax() {
			return pairGrantSpec{}, fmt.Errorf("lifetime exceeds the maximum lifetime of %s", grantval.FormatLifetime(lt.Max))
		}
		return pairGrantSpec{}, errors.New("lifetime must be default or a positive duration up to 365d")
	}
	return spec, nil
}

func (c *memoryCore) activeIntentLocked(s *sessionState, now time.Time) *intentState {
	if s == nil {
		return nil
	}
	for i := len(s.intentOrder) - 1; i >= 0; i-- {
		if it := s.intents[s.intentOrder[i]]; it != nil && it.isLive(now) {
			return it
		}
	}
	return nil
}

// clampGrantsToReplacedIntentLocked ensures every live grant issued under old
// stays bounded by old's hard maximum (or expiry when no maxLifetime is set)
// and can never outlive it or be extended by a replacement intent.
func (c *memoryCore) clampGrantsToReplacedIntentLocked(s *sessionState, old *intentState, now time.Time) {
	capTime := old.hardDeadline()
	if capTime.IsZero() {
		capTime = old.expiry()
	}
	if capTime.IsZero() {
		return
	}
	for _, g := range s.grants {
		if g == nil || g.revoked || g.autoIntentID != old.id {
			continue
		}
		if !now.Before(capTime) {
			c.revokeGrantLocked(g)
			continue
		}
		maxFromApproval := capTime.Sub(g.approvedAt)
		if maxFromApproval <= 0 {
			c.revokeGrantLocked(g)
			continue
		}
		changed := false
		if g.maxLifetime == 0 || g.maxLifetime > maxFromApproval {
			g.maxLifetime = maxFromApproval
			changed = true
		}
		if g.accessDuration > maxFromApproval {
			g.accessDuration = maxFromApproval
			g.refreshable = false
			changed = true
		}
		if g.expiry().After(capTime) {
			g.refreshable = false
			g.accessDuration = maxFromApproval
			g.maxLifetime = maxFromApproval
			changed = true
		}
		if changed {
			c.scheduleGrantExpiryLocked(g, now)
		}
	}
}

func (c *memoryCore) CreateIntent(ctx context.Context, identity Identity, in CreateIntentInput) (*CreateIntentResult, error) {
	id := identity.ID()
	c.mu.Lock()
	if err := c.checkIdentityLocked(identity, c.now().UTC()); err != nil {
		c.mu.Unlock()
		return nil, err
	}
	fence, err := c.captureRequestFenceLocked(id, identity.peer, true)
	c.mu.Unlock()
	if err != nil {
		return nil, err
	}
	defer c.dropRequestFence(id, fence, true)
	return c.createIntent(ctx, identity, in, fence)
}

type intentValidationError struct {
	code    errcode.Code
	status  int
	message string
}

func (e *intentValidationError) Error() string { return e.message }

func sameIntentTerms(a, b pairGrantSpec) bool {
	sameLifetime := (a.lifetimeLabel == "default" && b.lifetimeLabel == "default") ||
		(a.lifetimeLabel != "default" && b.lifetimeLabel != "default" && a.accessDur == b.accessDur)
	sameRefresh := a.refreshSet == b.refreshSet && a.askedRefresh == b.askedRefresh
	return sameLifetime && sameRefresh
}

func (c *memoryCore) createIntent(ctx context.Context, identity Identity, in CreateIntentInput, fence *requestFence) (*CreateIntentResult, error) {
	res, err := c.requestAccess(ctx, RequestAccessInput{
		Identity: identity,
		Intent:   &in,
		public:   true,
	}, fence)
	if err != nil {
		return nil, err
	}
	return &CreateIntentResult{
		IntentID:    res.IntentID,
		RequestID:   res.RequestID,
		PendingID:   res.PendingID,
		ApprovalURL: res.ApproveURL,
		Status:      res.Status,
		Lifetime:    res.IntentLifetime,
		MaxLifetime: res.IntentMaxLifetime,
		Refresh:     res.IntentRefresh,
		ExpiresAt:   res.ExpiresAt.UTC(),
	}, nil
}

func (c *memoryCore) ListIntents(ctx context.Context, identity Identity) (*ListIntentsResult, error) {
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, err
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	out := make([]IntentView, 0)
	if s != nil {
		for _, id := range s.intentOrder {
			if it := s.intents[id]; it != nil && it.isLive(now) {
				out = append(out, it.view(actorIdentity{}))
			}
		}
		var pendingViews []IntentView
		for _, pr := range s.pending {
			if pr.intent != nil && pr.state == RequestPending && now.Before(pr.expiresAt) {
				var maxLifetimeStr string
				if pr.intent.spec.maxDur > 0 {
					maxLifetimeStr = grantval.FormatLifetime(pr.intent.spec.maxDur)
				}
				pendingViews = append(pendingViews, IntentView{
					ID:             pr.intent.intentID,
					RequestID:      pr.id,
					Status:         RequestPending,
					Text:           pr.intent.text,
					Lifetime:       grantval.FormatLifetime(pr.intent.spec.accessDur),
					AccessDuration: pr.intent.spec.accessDur,
					MaxLifetime:    maxLifetimeStr,
					MaxDuration:    pr.intent.spec.maxDur,
					Refreshable:    pr.intent.spec.refresh,
					CreatedAt:      pr.createdAt,
					ExpiresAt:      pr.expiresAt,
				})
			}
		}
		slices.SortFunc(pendingViews, func(a, b IntentView) int {
			if n := a.CreatedAt.Compare(b.CreatedAt); n != 0 {
				return n
			}
			return strings.Compare(a.ID, b.ID)
		})
		out = append(out, pendingViews...)
	}
	return &ListIntentsResult{Intents: out}, nil
}

func (c *memoryCore) DeleteIntent(ctx context.Context, identity Identity, intentID string) (*DeleteIntentResult, error) {
	if !validIntentID(intentID) {
		return nil, ErrIntentNotFound
	}
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, err
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	if s == nil {
		return nil, ErrIntentNotFound
	}
	if it, ok := s.intents[intentID]; ok && it.isLive(now) {
		c.revokeIntentLocked(s, it)
		c.pruneSessionLocked(s, now)
		c.queueInfoLocked("intent_released", "principal_id", s.principal.ID(), "intent", intentID, "client", s.client)
		return &DeleteIntentResult{ID: intentID, Status: IntentDeleteRevoked}, nil
	}
	for _, pr := range s.pending {
		if pr.intent != nil && pr.intent.intentID == intentID && pr.state == RequestPending {
			if len(pr.pairSpecs) == 0 {
				c.markPendingTerminalLocked(pr, RequestCanceled, reasonClearedByIdentity, now)
				c.pruneSessionLocked(s, now)
				c.queueInfoLocked("request_cancelled", "session", s.id, "request", pr.id, "reason", reasonClearedByIdentity.String())
			} else {
				pr.intent = nil
				c.queueInfoLocked("request_updated", "session", s.id, "request", pr.id)
			}
			return &DeleteIntentResult{ID: intentID, Status: IntentDeleteCanceled}, nil
		}
	}
	return nil, ErrIntentNotFound
}

func (c *memoryCore) revokeIntentLocked(s *sessionState, it *intentState) {
	if it == nil || it.revoked {
		return
	}
	if it.expiryTimer != nil {
		it.expiryTimer.Stop()
		it.expiryTimer = nil
	}
	c.approvalsDirty.Store(true)
	it.revoked = true
	it.cacheGen++
	clear(it.cache)
	clear(it.denyCache)
	if it.cancel != nil {
		it.cancel()
	}
	if s != nil {
		delete(s.intents, it.id)
		s.intentOrder = slices.DeleteFunc(s.intentOrder, func(id string) bool { return id == it.id })
	}
}

func (c *memoryCore) scheduleIntentExpiryLocked(s *sessionState, it *intentState, now time.Time) {
	if it.expiryTimer != nil {
		it.expiryTimer.Stop()
		it.expiryTimer = nil
	}
	end := it.expiry()
	if c.closed || it.revoked || end.IsZero() {
		return
	}
	d := max(0, end.Sub(now))
	it.expiryTimer = time.AfterFunc(d, func() {
		c.mu.Lock()
		defer c.unlockAsync()
		if c.closed || it.revoked {
			return
		}
		now := c.now().UTC()
		if now.Before(it.expiry()) {
			c.scheduleIntentExpiryLocked(s, it, now)
			return
		}
		c.revokeIntentLocked(s, it)
		c.queueInfoLocked("intent_expired", "session", s.id, "intent", it.id, "client", s.client)
		c.pruneSessionLocked(s, now)
	})
}

func (c *memoryCore) pruneIntentsLocked(s *sessionState, now time.Time) {
	if len(s.intents) == 0 {
		return
	}
	kept := s.intentOrder[:0]
	for _, id := range s.intentOrder {
		it, ok := s.intents[id]
		if !ok {
			continue
		}
		if it.isLive(now) {
			kept = append(kept, id)
			continue
		}
		if it.expiryTimer != nil {
			it.expiryTimer.Stop()
			it.expiryTimer = nil
		}
		c.approvalsDirty.Store(true)
		it.revoked = true
		it.cacheGen++
		clear(it.cache)
		clear(it.denyCache)
		if it.cancel != nil {
			it.cancel()
		}
		delete(s.intents, id)
		c.queueInfoLocked("intent_expired", "session", s.id, "intent", id, "client", s.client)
	}
	s.intentOrder = kept
}

func (c *memoryCore) revokeAllSessionIntentsLocked(s *sessionState) {
	for _, it := range s.intents {
		if it.expiryTimer != nil {
			it.expiryTimer.Stop()
			it.expiryTimer = nil
		}
		c.approvalsDirty.Store(true)
		it.revoked = true
		it.cacheGen++
		clear(it.cache)
		clear(it.denyCache)
		if it.cancel != nil {
			it.cancel()
		}
	}
	clear(s.intents)
	s.intentOrder = nil
}

// RevokeIntent revokes an active intent from the owner UI.
func (c *memoryCore) RevokeIntent(ctx context.Context, sessionID, intentID, actorUsername string, actorGroups []string) error {
	c.mu.Lock()
	defer c.unlockAsync()
	if c.isClosedLocked() {
		return ErrClosed
	}
	liveGroups, releaseSession, err := acquireActorSession(ctx, actorGroups)
	if err != nil {
		return err
	}
	defer releaseSession()
	actorGroups = liveGroups

	issuer, subject := c.actorSubject(ctx, actorUsername)
	s, ok := c.sessionsByID[sessionID]
	if !ok {
		return ErrIntentNotFound
	}
	it, ok := s.intents[intentID]
	if !ok {
		return ErrIntentNotFound
	}
	allowed := c.canRevokeAll(actorUsername, actorGroups) || it.ownedBy(issuer, subject)
	if !allowed {
		c.queueWarnLocked("intent_revoke_denied", "session", sessionID, "intent", intentID, "actor", actorUsername)
		return ErrNotAuthorized
	}
	c.revokeIntentLocked(s, it)
	c.pruneSessionLocked(s, c.now().UTC())
	c.queueInfoLocked("intent_revoked", "session", sessionID, "intent", intentID, "actor", actorUsername)
	return nil
}

// ClearIntentCache clears all cached decisions on an active intent from the owner UI.
func (c *memoryCore) ClearIntentCache(ctx context.Context, sessionID, intentID, actorUsername string, actorGroups []string) (int, error) {
	c.mu.Lock()
	defer c.unlockAsync()
	if c.isClosedLocked() {
		return 0, ErrClosed
	}
	liveGroups, releaseSession, err := acquireActorSession(ctx, actorGroups)
	if err != nil {
		return 0, err
	}
	defer releaseSession()
	actorGroups = liveGroups

	issuer, subject := c.actorSubject(ctx, actorUsername)
	s, ok := c.sessionsByID[sessionID]
	if !ok {
		return 0, ErrIntentNotFound
	}
	it, ok := s.intents[intentID]
	if !ok || !it.isLive(c.now().UTC()) {
		return 0, ErrIntentNotFound
	}
	allowed := c.canRevokeAll(actorUsername, actorGroups) || it.ownedBy(issuer, subject)
	if !allowed {
		c.queueWarnLocked("intent_cache_clear_denied", "session", sessionID, "intent", intentID, "actor", actorUsername)
		return 0, ErrNotAuthorized
	}
	cleared := len(it.cache)
	it.cacheGen++
	clear(it.cache)
	clear(it.denyCache)
	c.queueInfoLocked("intent_cache_cleared", "session", sessionID, "intent", intentID, "actor", actorUsername, "entries_cleared", cleared)
	return cleared, nil
}

func (c *memoryCore) installApprovedIntentLocked(s *sessionState, pr *pendingRequest, ceiling []config.RuleSummary, actorUsername string, actorGroups []string, actorIssuer, actorSub string, now time.Time) *intentState {
	var replacedID, replacedText string
	for _, oldID := range slices.Clone(s.intentOrder) {
		old := s.intents[oldID]
		if old == nil || old.id == pr.intent.intentID {
			continue
		}
		wasLive := old.isLive(now)
		if wasLive {
			replacedID = old.id
			replacedText = old.text
			c.clampGrantsToReplacedIntentLocked(s, old, now)
		}
		if old.expiryTimer != nil {
			old.expiryTimer.Stop()
			old.expiryTimer = nil
		}
		old.cancel()
		old.cacheGen++
		clear(old.cache)
		clear(old.denyCache)
		delete(s.intents, old.id)
		if wasLive {
			c.queueInfoLocked("intent_replaced",
				"session", s.id,
				"intent", old.id,
				"replaced_by", pr.intent.intentID,
				"request", pr.id,
				"actor", actorUsername,
			)
		}
	}
	s.intentOrder = nil

	itCtx, itCancel := context.WithCancel(s.ctx)
	it := &intentState{
		id:              pr.intent.intentID,
		requestID:       pr.id,
		sessionID:       s.id,
		principalID:     s.principal.ID(),
		client:          s.client,
		text:            pr.intent.text,
		lifetimeLabel:   pr.intent.spec.lifetimeLabel,
		accessDuration:  pr.intent.spec.accessDur,
		maxLifetime:     pr.intent.spec.maxDur,
		refreshable:     pr.intent.spec.refresh,
		createdAt:       pr.createdAt,
		approvedAt:      now,
		sessionDeadline: s.deadline,
		approvedBy:      actorUsername,
		approverGroups:  slices.Clone(actorGroups),
		approverIssuer:  actorIssuer,
		approverSub:     actorSub,
		approvedCfg:     c.cfg,
		approvedCeiling: slices.Clone(ceiling),
		ceiling:         slices.Clone(ceiling),
		cache:           make(map[decisionCacheKey]cachedDecision),
		denyCache:       make(map[decisionCacheKey]cachedDenial),
		inflight:        make(map[decisionCacheKey]*inflightDecision),
		ctx:             itCtx,
		cancel:          itCancel,
	}
	expiresAt := it.expiry()
	if s.intents == nil {
		s.intents = make(map[string]*intentState)
	}
	s.intents[it.id] = it
	s.intentOrder = []string{it.id}
	c.scheduleIntentExpiryLocked(s, it, now)
	pr.intent.ceiling = slices.Clone(ceiling)
	pr.intent.replacesIntentID = replacedID
	pr.intent.replacesText = replacedText

	auditArgs := []any{
		"session", s.id,
		"intent", it.id,
		"request", pr.id,
		"actor", actorUsername,
		"client", s.client,
		"lifetime", grantval.FormatLifetime(it.accessDuration),
		"refresh", it.refreshable,
		"expires_at", expiresAt.UTC().Format(time.RFC3339Nano),
	}
	if replacedID != "" {
		auditArgs = append(auditArgs, "replaces", replacedID)
	}
	if it.maxLifetime > 0 {
		auditArgs = append(auditArgs,
			"max_lifetime", grantval.FormatLifetime(it.maxLifetime),
			"deadline", it.hardDeadline().UTC().Format(time.RFC3339Nano),
		)
	}
	c.queueInfoLocked("intent_approved", auditArgs...)
	return it
}

// autoPolicyForIntentLocked returns the effective auto policy for terms under
// it, requiring BOTH the approved config snapshot at approval time (so reloads
// can never widen an approved intent) and the current live config to allow it.
func (c *memoryCore) autoPolicyForIntentLocked(it *intentState, terms config.ApprovalPair) (config.AutoPolicy, bool) {
	if it == nil || it.approvedCfg == nil || (terms.Pair.Permission == githubpolicy.PermActionsWrite && pairBackingChanged(terms.Pair, it.approvedCfg, c.cfg)) {
		return config.AutoPolicy{}, false
	}
	if _, ok := it.approvedCfg.AutoPolicyForApprover(terms, it.approvedBy, it.approverGroups); !ok {
		return config.AutoPolicy{}, false
	}
	return c.cfg.AutoPolicyForApprover(terms, it.approvedBy, it.approverGroups)
}

func (c *memoryCore) autoRuleFingerprintLocked(it *intentState, terms config.ApprovalPair) string {
	if it == nil || it.approvedCfg == nil {
		return ""
	}
	if _, ok := it.approvedCfg.AutoPolicyForApprover(terms, it.approvedBy, it.approverGroups); !ok {
		return ""
	}
	return c.cfg.AutoRuleFingerprint(terms, it.approvedBy, it.approverGroups)
}

// findIntentForGitPushAdmissionLocked returns an active approved intent that
// allows github:contents:write (repo-wide, branch-scoped, or tag-scoped) on
// owner/repo under the intersection of its approved config snapshot and the
// live config. Used only to admit an SSH receive-pack stream before the pushed
// ref list is known; actual per-ref authorization runs afterwards.
func (c *memoryCore) findIntentForGitPushAdmissionLocked(s *sessionState, owner, repo string, now time.Time) *intentState {
	if s == nil || len(s.intentOrder) == 0 {
		return nil
	}
	for i := len(s.intentOrder) - 1; i >= 0; i-- {
		cand := s.intents[s.intentOrder[i]]
		if !cand.isLive(now) || cand.approvedCfg == nil {
			continue
		}
		if cand.approvedCfg.AutoCanAdmitGitPush(s.client, owner, repo, cand.approvedBy, cand.approverGroups) &&
			c.cfg.AutoCanAdmitGitPush(s.client, owner, repo, cand.approvedBy, cand.approverGroups) {
			return cand
		}
	}
	return nil
}

// findEligibleIntentLocked finds an active approved intent on s whose approver
// activates an auto rule covering terms under both the approved snapshot and
// the live config. If any eligible intent already has a valid approval cache
// hit for the request key, that intent is preferred; otherwise the most
// recently approved eligible intent is returned.
func (c *memoryCore) findEligibleIntentLocked(s *sessionState, terms config.ApprovalPair, ps pairWithSpec, now time.Time) (it *intentState, pol config.AutoPolicy, fp string, clamped pairGrantSpec, cached *cachedDecision) {
	if s == nil || len(s.intentOrder) == 0 {
		return nil, config.AutoPolicy{}, "", pairGrantSpec{}, nil
	}
	key := c.decisionCacheKeyLocked(ps)
	var firstIt *intentState
	var firstPol config.AutoPolicy
	var firstFP string
	var firstClamped pairGrantSpec
	for i := len(s.intentOrder) - 1; i >= 0; i-- {
		cand := s.intents[s.intentOrder[i]]
		if !cand.isLive(now) {
			continue
		}
		p, ok := c.autoPolicyForIntentLocked(cand, terms)
		if !ok {
			continue
		}
		cs, ok := clampAutoGrantSpec(ps.spec, cand.expiryOnUse(now), now)
		if !ok {
			continue
		}
		fingerprint := c.autoRuleFingerprintLocked(cand, terms)
		if fingerprint == "" {
			continue
		}
		if entry, hit := cand.cache[key]; hit {
			if entry.isExpired(now) {
				delete(cand.cache, key)
			} else if entry.fingerprint == fingerprint {
				cand.cacheSeq++
				entry.lastUsedAt = now
				entry.seq = cand.cacheSeq
				cand.cache[key] = entry
				cp := entry
				return cand, p, fingerprint, cs, &cp
			}
		}
		if firstIt == nil {
			firstIt, firstPol, firstFP, firstClamped = cand, p, fingerprint, cs
		}
	}
	return firstIt, firstPol, firstFP, firstClamped, nil
}

// buildDeciderInputLocked constructs the minimal structured decider input:
// only the approved intent text, the permission and canonical target (omitted
// for stored secrets), the requesting agent's gateway-allocated ID, any
// credential description, and resource qualifiers (Hetzner scope, Cloudflare
// resource). Baxter enforces the rule ceiling and all lifetime, refresh,
// redemption-budget, and AWS source-IP constraints itself.
func (c *memoryCore) buildDeciderInputLocked(it *intentState, ps pairWithSpec, agentName string) decider.Input {
	t := ps.pair.Target
	target := t.String()
	switch t.Kind {
	case grants.TargetStoredSecret:
		target = ""
	case grants.TargetRepoBranch, grants.TargetRepoTag:
		target = t.Owner + "/" + t.Repo
	case grants.TargetAWS:
		target = t.AWS.Template
	}
	operation := ps.operation.name
	if operation == "" {
		operation = ps.pair.Permission
	}
	authority := ps.pair.Permission
	for _, cap := range PermissionCapabilities(true, nil) {
		if cap.Permission == ps.pair.Permission {
			authority = cap.Description
			break
		}
	}
	var workflow json.RawMessage
	switch operation {
	case "aws:assume":
		authority = "Use the configured AWS role with its session permissions."
		if t.AWS.Resource != "" {
			authority = "Use the configured AWS role with its session permissions on the specified resource."
		}
	case "git.fetch":
		authority = "Clone or fetch and read the entire repository. Git has no branch-only read permission. Working on a branch normally requires this read, including before a push."
	case "git.push":
		switch {
		case t.AllowDelete && t.Kind == grants.TargetRepoBranch:
			operation, authority = "git.delete_branch", "Delete this remote branch."
		case t.AllowDelete:
			operation, authority = "git.delete_tag", "Delete this remote tag."
		case t.AllowUpdate:
			operation, authority = "git.move_tag", "Overwrite an existing remote tag to point to a different commit."
		case t.Kind == grants.TargetRepoTag:
			operation, authority = "git.create_tag", "Create this new remote tag."
		default:
			authority = "Push commits to this branch. Commits can include merges and workflow files."
			if agentName != "" && githubpolicy.PatternCovers("agent/"+agentName+"/*", t.Branch) {
				authority += " This branch is under agent/ in the requesting agent's own namespace."
			} else if _, ok := githubpolicy.BranchOwnerFromPattern(t.Branch); ok {
				authority += " This branch is under agent/ outside the requesting agent's namespace."
			}
		}
		// A pattern reaches every ref it matches: say so instead of "this branch".
		switch {
		case operation == "git.push" && strings.Contains(t.Branch, "*"):
			authority = "Push commits to every branch matching this pattern. Commits can include merges and workflow files."
			if agentName != "" && strings.HasPrefix(t.Branch, "agent/"+agentName+"/") {
				authority += " Every branch it matches is in the requesting agent's own namespace."
			} else if t.Branch == "*" || strings.HasPrefix(t.Branch, "agent/") {
				authority += " The pattern also matches branches of other agents."
			}
		case operation == "git.delete_branch" && strings.Contains(t.Branch, "*"):
			authority = "Delete every remote branch matching this pattern."
		case operation == "git.create_tag" && strings.Contains(t.Tag, "*"):
			authority = "Create new remote tags with any name matching this pattern."
		}
		authority += " Also read the entire repository."
	}
	description := c.credentialDescriptionLocked(ps)
	switch t.Kind {
	case grants.TargetBox:
		if _, _, mode, err := sshpolicy.ParsePermission(ps.pair.Permission, nil); err == nil {
			switch mode {
			case "exec":
				authority = "Run commands over SSH on this host as this user."
			case "sftp":
				authority = "Transfer files over SFTP to and from this host as this user."
			default:
				authority = "Run commands and transfer files over SSH on this host as this user."
			}
		}
	case grants.TargetCloudflare:
		// A scope is defined by the operator, so its description says what it does.
		if authority == ps.pair.Permission && description != "" {
			authority = description
		}
	}
	switch ps.pair.Permission {
	case githubpolicy.PermPullRequestsRead:
		authority = "Read pull requests, diffs and checks in this repository. Cannot submit a review or change a PR."
	case githubpolicy.PermActionsWrite:
		authority = "Rerun workflows and failed jobs, and read Actions"
	}
	if ps.operation.write {
		switch operation {
		case "pr.create":
			authority = "Open a pull request proposing changes from head to base. This writes PR metadata. Review, approval and merge are separate operations."
		case "pr.comment", "issue.comment":
			authority = "Post comments only on the numbered item in this repository."
		case "issue.create":
			authority = "Open issues in this repository only."
		case "run.rerun":
			authority = "Rerun every job in this run, including jobs that already succeeded."
			if ps.operation.Jobs == "failed" {
				authority = "Rerun only failed jobs in this run."
			}
		}
	}
	if ps.operation.dispatch != "" {
		workflow = json.RawMessage(ps.operation.dispatch)
		authority = "Dispatch only this workflow with the specified ref and inputs"
	}
	return decider.Input{
		Intent: it.text,
		Request: decider.RequestInfo{
			GitHubTarget:       ps.operation.GitHubTarget,
			Branch:             t.Branch,
			AWSResource:        t.AWS.Resource,
			Tag:                t.Tag,
			AllowDelete:        t.AllowDelete,
			AllowUpdate:        t.AllowUpdate,
			Operation:          operation,
			Authority:          authority,
			Workflow:           workflow,
			Permission:         ps.pair.Permission,
			Target:             target,
			Description:        description,
			AgentID:            agentName,
			HetznerScope:       formatScopeList(ps.scope),
			CloudflareResource: ps.cloudflareResource,
		},
		Known: c.knownNamesLocked(ps),
	}
}

// knownNamesLocked returns the configured names that the names in ps can be
// confused with: the decider compares them with the intent text in code.
// Callers hold c.mu.
func (c *memoryCore) knownNamesLocked(ps pairWithSpec) decider.Known {
	t := ps.pair.Target
	known := decider.Known{
		Roles:    slices.Sorted(maps.Keys(c.cfg.AWS.Templates)),
		Secrets:  slices.Sorted(maps.Keys(c.cfg.Secrets)),
		Hosts:    slices.Sorted(maps.Keys(c.cfg.Boxes)),
		Projects: slices.Sorted(maps.Keys(c.cfg.Hetzner.Projects)),
	}
	if t.Kind == grants.TargetBox {
		known.Accounts = slices.Sorted(maps.Keys(c.cfg.Boxes[t.Box].Accounts))
	}
	return known
}

func (c *memoryCore) auditAutoDecisionLocked(sessionID, client, intentID, permission, target, deciderName string, decidedBy DecidedBy, decision AutoDecisionLabel, details decisionDetails, fallback config.AutoFallback) {
	args := []any{
		"session", sessionID,
		"client", client,
		"intent", intentID,
		"permission", permission,
		"decider", deciderName,
		"decided_by", string(decidedBy),
		"decision", string(decision),
	}
	if details.explanation == decider.ReasonPossibleInjection {
		args = append(args, "injection_probability", details.injectionProbability)
		fallback = config.AutoFallbackRefuse
	} else if target != "" {
		args = append(args, "target", target)
	}
	if details.explanation != "" {
		args = append(args, "reason", string(details.explanation))
	}
	if details.stage != "" {
		args = append(args, "stage", string(details.stage))
	}
	if details.model != "" {
		args = append(args, "model", details.model)
	}
	if details.confidence != nil {
		args = append(args, "confidence", *details.confidence)
	}
	if fallback != "" {
		args = append(args, "fallback", string(fallback))
	}
	if details.explanation == decider.ReasonPossibleInjection {
		c.queueWarnLocked("auto_decision", args...)
		return
	}
	c.queueInfoLocked("auto_decision", args...)
}

// auditDecisionDetailLocked records, at debug level, everything a decider call
// was asked and answered: the request as the decider saw it, the facts
// Baxter's checks added, the tier and the threshold in force, the fast
// check's choice, confidence, probabilities and injection score, and the
// reasoning check's answer when it ran. With
// the intent text logged when the intent was submitted, these entries are
// enough to replay real decisions against another decider or prompt. The
// intent is referenced by ID and not repeated.
func (c *memoryCore) auditDecisionDetailLocked(sessionID, client, intentID string, pol config.AutoPolicy, label AutoDecisionLabel, request decider.RequestInfo, res decider.Result) {
	if !c.audit.debugEnabled() {
		return
	}
	requestJSON, err := logtext.JSON(request)
	if err != nil {
		return
	}
	args := []any{
		"session", sessionID,
		"client", client,
		"intent", intentID,
		"decider", pol.Decider,
		"decision", string(label),
		"decider_request", requestJSON,
		"approved", res.Approved,
		"stage", string(res.Stage),
		"tier", string(res.Tier),
		"min_confidence", res.Threshold,
		"injection_probability", res.InjectionProbability,
	}
	if res.Checks != "" {
		args = append(args, "checks", res.Checks)
	}
	if res.ReasoningChoice != "" {
		args = append(args, "reasoning_choice", string(res.ReasoningChoice))
	}
	if res.Choice != "" {
		args = append(args, "choice", string(res.Choice))
	}
	if res.Confidence != nil {
		args = append(args, "confidence", *res.Confidence)
	}
	if len(res.Probabilities) > 0 {
		if probabilities, err := logtext.JSON(res.Probabilities); err == nil {
			args = append(args, "probabilities", probabilities)
		}
	}
	if res.Model != "" {
		args = append(args, "model", res.Model)
	}
	if res.Reason != "" {
		args = append(args, "reason", string(res.Reason))
	}
	c.queueDebugLocked("auto_decision_detail", args...)
}

func classifyDecisionAuditLabel(res decider.Result, err error) AutoDecisionLabel {
	if err != nil {
		var ce *decider.CallError
		if errors.As(err, &ce) {
			switch ce.Kind {
			case decider.ErrKindTimeout:
				return AutoDecisionTimeout
			case decider.ErrKindInvalidResponse:
				return AutoDecisionInvalidResponse
			case decider.ErrKindModelMismatch:
				return AutoDecisionModelMismatch
			case decider.ErrKindRefusal:
				return AutoDecisionRefusal
			default:
				return AutoDecisionError
			}
		}
		if errors.Is(err, context.DeadlineExceeded) {
			return AutoDecisionTimeout
		}
		return AutoDecisionError
	}
	if res.Approved {
		return AutoDecisionApprove
	}
	if res.Reason == decider.ReasonLowConfidence {
		return AutoDecisionLowConfidence
	}
	return AutoDecisionDeny
}

type autoDecisionGrantMeta struct {
	intentID       string
	intentApprover string
	approverGroups []string
	approverIssuer string
	approverSub    string
	deciderName    string
	model          string
	confidence     *float64
}

func (c *memoryCore) installAutoIntentGrantLocked(s *sessionState, ps pairWithSpec, binding repoBinding, grantID string, meta autoDecisionGrantMeta, now time.Time) *grantState {
	// Defense-in-depth: record intent use and clamp grant lifetime to the
	// intent's current expiry (never past its hard max) so an auto-issued grant
	// can never outlive the intent or hold lifetime "never".
	if it := s.intents[meta.intentID]; it != nil {
		it.use(s, now)
		if clamped, ok := clampAutoGrantSpec(ps.spec, it.expiry(), now); ok {
			ps.spec = clamped
		}
	}
	gCtx, gCancel := context.WithCancel(s.ctx)
	var confCopy *float64
	if meta.confidence != nil {
		v := *meta.confidence
		confCopy = &v
	}
	g := &grantState{
		id:                    grantID,
		repoBindings:          bindingsForPairs(map[string]repoBinding{repoSlug(ps.pair): binding}, []grants.Pair{ps.pair}),
		branchPrefix:          s.principal.BranchPrefix(),
		agentName:             s.principal.Name(),
		client:                s.client,
		capability:            ps.capability,
		capabilityDescription: ps.capabilityDescription,
		capabilityPairs:       slices.Clone(ps.capabilityPairs),
		capabilityDefID:       ps.capabilityDefID,
		sessionID:             s.id,
		approvedBy:            "auto:" + meta.intentID,
		intentApprover:        meta.intentApprover,
		approverGroups:        slices.Clone(meta.approverGroups),
		approverIssuer:        meta.approverIssuer,
		approverSub:           meta.approverSub,
		autoIntentID:          meta.intentID,
		operation:             ps.operation.grantScope(),
		autoDecider:           meta.deciderName,
		autoModel:             meta.model,
		autoConfidence:        confCopy,
		pairs:                 []grants.Pair{ps.pair},
		hetznerScope:          ps.scope,
		cloudflareResource:    ps.cloudflareResource,
		maxRedemptions:        ps.maxRedemptions,
		rawRemaining:          ps.maxRedemptions,
		lifetime:              ps.spec.lifetimeLabel,
		accessDuration:        ps.spec.accessDur,
		maxLifetime:           ps.spec.maxDur,
		approvedAt:            now,
		refreshable:           ps.spec.refresh,
		ctx:                   gCtx,
		cancel:                gCancel,
	}
	s.grants[grantID] = g
	s.grantOrder = append(s.grantOrder, grantID)
	c.indexGrantLocked(s, g)
	c.scheduleGrantExpiryLocked(g, now)
	if aws.IsPermission(ps.pair.Permission) {
		g.awsLease = aws.NewLease(ps.pair.Target.AWS, ps.awsSourceIP)
	}
	s.lastUsedAt.record(now)

	args := []any{
		"session", s.id,
		"grant", grantID,
		"client", s.client,
		"intent", meta.intentID,
		"decider", meta.deciderName,
		"model", meta.model,
	}
	if confCopy != nil {
		args = append(args, "confidence", *confCopy)
	}
	args = append(args, g.termLogArgs()...)
	args = append(args, g.capabilityLogArgs()...)
	c.queueInfoLocked("grant_auto_approved", args...)

	if t := ps.pair.Target; t.Kind == grants.TargetStoredSecret {
		owner := ""
		if stored := c.stored[t.Secret]; stored != nil {
			owner = stored.creatorID
		}
		shareArgs := []any{
			"session", s.id,
			"grant", grantID,
			"permission", ps.pair.Permission,
			"ref", t.Secret,
			"owner", owner,
			"principal_id", s.principal.ID(),
			"actor", "auto:" + meta.intentID,
			"client", s.client,
			"intent", meta.intentID,
			"decider", meta.deciderName,
			"model", meta.model,
		}
		if confCopy != nil {
			shareArgs = append(shareArgs, "confidence", *confCopy)
		}
		c.queueInfoLocked("stored_secret_auto_shared", shareArgs...)
	}
	return g
}

// tryAutoDecideImplicitLocked attempts to decide and install a grant for an
// implicit wrapper request (e.g. bx gh, bx git, bx ssh, bx aws, bx hcloud,
// bx cf) under an active approved intent. Must be called with c.mu held; may
// release and reacquire c.mu while waiting on singleflight/concurrency slot or
// calling an external decider. Returns an existing or newly installed grant if
// approved, or (nil, nil) when not approved (fail closed).
func (c *memoryCore) tryAutoDecideImplicitLocked(ctx context.Context, s *sessionState, pair grants.Pair, binding repoBinding, awsSourceIP, cloudflareResource string, now time.Time) (*grantState, error) {
	if s == nil || len(s.intentOrder) == 0 {
		return nil, nil
	}
	cfg := c.cfg
	sessionID := s.id
	unlocked := false
	for {
		if unlocked {
			if c.isClosedLocked() {
				return nil, ErrClosed
			}
			if cfg != c.cfg {
				return nil, ErrConfigChanged
			}
			now = c.now().UTC()
			sNow := c.sessionsByID[sessionID]
			if sNow != s || !c.pruneSessionLocked(s, now) {
				return nil, ErrInvalidSession
			}
			if pair.Target.Kind == grants.TargetStoredSecret && c.stored[pair.Target.Secret] == nil {
				return nil, nil
			}
			if existing := c.findImplicitLiveGrantLocked(operationFrom(ctx).grantScope(), s, pair, binding.id, awsSourceIP, cloudflareResource, now); existing != nil {
				return existing, nil
			}
		}
		terms := config.ApprovalPair{
			Pair:         pair,
			BranchPrefix: s.principal.BranchPrefix(),
			AgentName:    s.principal.Name(),
			Client:       s.client,
		}
		lt := c.cfg.GrantLifetime(terms)
		spec, err := parseGrantSpec("default", nil, lt)
		if err != nil {
			return nil, nil
		}
		ps := pairWithSpec{
			operation:          operationFrom(ctx),
			pair:               pair,
			spec:               spec,
			branchPrefix:       s.principal.BranchPrefix(),
			agentName:          s.principal.Name(),
			client:             s.client,
			awsSourceIP:        awsSourceIP,
			cloudflareResource: cloudflareResource,
		}
		ps.awsSourceIPs, ps.rawDeliverable = derivedPairTerms(c.cfg, pair)
		key := c.decisionCacheKeyLocked(ps)

		it, pol, fp, clampedSpec, cached := c.findEligibleIntentLocked(s, terms, ps, now)
		if it == nil {
			return nil, nil
		}
		ps.spec = clampedSpec

		if cached != nil {
			if s.grantCount()+1 > maxLiveGrantsPerIdentity {
				return nil, errLiveGrantLimit
			}
			grantID, err := generateRandomID("gr_")
			if err != nil {
				return nil, err
			}
			it.use(s, now)
			if updated, ok := clampAutoGrantSpec(spec, it.expiry(), now); ok {
				ps.spec = updated
			}
			meta := autoDecisionGrantMeta{
				intentID:       it.id,
				intentApprover: it.approvedBy,
				approverGroups: it.approverGroups,
				approverIssuer: it.approverIssuer,
				approverSub:    it.approverSub,
				deciderName:    cached.decider,
				model:          cached.model,
				confidence:     cached.confidence,
			}
			c.auditAutoDecisionLocked(s.id, s.client, it.id, pair.Permission, pair.Target.String(), cached.decider, DecidedByCache, AutoDecisionApprove, cached.decisionDetails, "")
			return c.installAutoIntentGrantLocked(s, ps, binding, grantID, meta, now), nil
		}

		if denied, hit := it.lookupDenyCacheLocked(key, fp, now); hit {
			it.use(s, now)
			c.auditAutoDecisionLocked(s.id, s.client, it.id, pair.Permission, pair.Target.String(), pol.Decider, DecidedByCache, denied.reason, denied.decisionDetails, pol.Fallback)
			if denied.explanation == decider.ReasonPossibleInjection {
				return nil, ErrAccessDenied
			}
			return nil, nil
		}

		if flight := it.inflight[key]; flight != nil && flight.fingerprint == fp {
			waitCh := flight.done
			unlocked = true
			c.unlock()
			select {
			case <-waitCh:
			case <-ctx.Done():
				c.mu.Lock()
				return nil, ctx.Err()
			}
			c.mu.Lock()
			continue
		}

		if it.callActive {
			waitCh := it.callDone
			unlocked = true
			c.unlock()
			select {
			case <-waitCh:
			case <-ctx.Done():
				c.mu.Lock()
				return nil, ctx.Err()
			}
			c.mu.Lock()
			continue
		}

		if ok, retryAfter := it.allowDeciderCallLocked(now, pol.MaxCallsPerMinute); !ok {
			c.auditAutoDecisionLocked(s.id, s.client, it.id, pair.Permission, pair.Target.String(), pol.Decider, DecidedByRateLimit, AutoDecisionRateLimited, decisionDetails{}, pol.Fallback)
			return nil, &AutoDecideRateLimitError{RetryAfter: retryAfter}
		}

		decClient := c.deciders[pol.Decider]
		if decClient == nil {
			c.auditAutoDecisionLocked(s.id, s.client, it.id, pair.Permission, pair.Target.String(), pol.Decider, DecidedByDecider, AutoDecisionError, decisionDetails{}, pol.Fallback)
			return nil, nil
		}
		if s.grantCount()+1 > maxLiveGrantsPerIdentity {
			return nil, errLiveGrantLimit
		}

		it.callTimes = append(it.callTimes, now)
		it.callActive = true
		callDone := make(chan struct{})
		it.callDone = callDone
		flight := &inflightDecision{done: make(chan struct{}), fingerprint: fp}
		if it.inflight == nil {
			it.inflight = make(map[decisionCacheKey]*inflightDecision)
		}
		it.inflight[key] = flight
		cacheGenBefore := it.cacheGen
		sessionClient := s.client
		intentID := it.id
		input := c.buildDeciderInputLocked(it, ps, s.principal.Name())
		unlocked = true
		c.unlock()

		c.usage.record("decider:"+pol.Decider, now)
		res, callErr := decClient.Decide(ctx, input, decider.Options{MinConfidence: pol.MinConfidence})

		c.mu.Lock()
		releaseFlight := func() {
			if it.inflight[key] == flight {
				delete(it.inflight, key)
			}
			close(flight.done)
			if it.callDone == callDone {
				it.callActive = false
				it.callDone = nil
			}
			close(callDone)
		}
		if c.isClosedLocked() {
			releaseFlight()
			return nil, ErrClosed
		}
		label := classifyDecisionAuditLabel(res, callErr)
		var confCopy *float64
		if res.Confidence != nil && res.Stage != decider.StageReasoning {
			v := *res.Confidence
			confCopy = &v
		}
		details := decisionDetails{model: res.Model, confidence: confCopy, explanation: res.Reason, injectionProbability: res.InjectionProbability, stage: res.Stage}
		auditFallback := pol.Fallback
		if callErr == nil && res.Approved {
			auditFallback = ""
		}
		c.auditAutoDecisionLocked(sessionID, sessionClient, intentID, pair.Permission, pair.Target.String(), pol.Decider, DecidedByDecider, label, details, auditFallback)
		c.auditDecisionDetailLocked(sessionID, sessionClient, intentID, pol, label, input.Request, res)

		if cfg != c.cfg {
			releaseFlight()
			return nil, ErrConfigChanged
		}
		now = c.now().UTC()
		sNow := c.sessionsByID[sessionID]
		if sNow != s || !c.pruneSessionLocked(s, now) {
			releaseFlight()
			return nil, ErrInvalidSession
		}
		itNow := s.intents[intentID]
		if !itNow.isLive(now) || itNow.cacheGen != cacheGenBefore {
			releaseFlight()
			return nil, nil
		}
		if c.autoRuleFingerprintLocked(itNow, terms) != fp {
			releaseFlight()
			return nil, ErrConfigChanged
		}
		if pair.Target.Kind == grants.TargetStoredSecret && c.stored[pair.Target.Secret] == nil {
			releaseFlight()
			return nil, nil
		}
		itNow.use(s, now)
		reclampedSpec, ok := clampAutoGrantSpec(spec, itNow.expiry(), now)
		if !ok {
			releaseFlight()
			return nil, nil
		}
		ps.spec = reclampedSpec

		if callErr != nil || !res.Approved {
			if label.cacheable() {
				itNow.putDenyCacheLocked(key, cachedDenial{
					fingerprint:     fp,
					reason:          label,
					decider:         pol.Decider,
					decisionDetails: details,
					expiresAt:       cacheExpiry(pol.DenialCache, now),
				}, now)
			}
			releaseFlight()
			if res.Reason == decider.ReasonPossibleInjection {
				return nil, ErrAccessDenied
			}
			return nil, nil
		}

		// Re-check for a concurrent live grant before installing a new one.
		if existing := c.findImplicitLiveGrantLocked(operationFrom(ctx).grantScope(), s, pair, binding.id, awsSourceIP, cloudflareResource, now); existing != nil {
			releaseFlight()
			return existing, nil
		}

		grantID, err := generateRandomID("gr_")
		if err != nil {
			releaseFlight()
			return nil, err
		}
		if s.grantCount()+1 > maxLiveGrantsPerIdentity {
			releaseFlight()
			return nil, errLiveGrantLimit
		}
		itNow.putCacheLocked(key, cachedDecision{
			pair:            pair,
			decider:         pol.Decider,
			decisionDetails: details,
			fingerprint:     fp,
			decidedAt:       now,
			expiresAt:       cacheExpiry(pol.ApprovalCache, now),
		}, now)
		delete(itNow.denyCache, key)
		meta := autoDecisionGrantMeta{
			intentID:       itNow.id,
			intentApprover: itNow.approvedBy,
			approverGroups: itNow.approverGroups,
			approverIssuer: itNow.approverIssuer,
			approverSub:    itNow.approverSub,
			deciderName:    pol.Decider,
			model:          res.Model,
			confidence:     confCopy,
		}
		// Install the grant BEFORE releasing singleflight waiters so they find
		// and reuse this single grant immediately upon wakeup.
		g := c.installAutoIntentGrantLocked(s, ps, binding, grantID, meta, now)
		releaseFlight()
		return g, nil
	}
}

func (c *memoryCore) findImplicitLiveGrantLocked(operation toolOperation, s *sessionState, pair grants.Pair, repoID int64, awsSourceIP, cloudflareResource string, now time.Time) *grantState {
	for _, id := range s.grantOrder {
		g := s.grants[id]
		if g == nil || !g.matchesOperation(operation, pair) || !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, pair, repoID) {
			continue
		}
		if awsSourceIP != "" && g.awsSourceIP() != awsSourceIP {
			continue
		}
		if cloudflareResource != "" && g.cloudflareResource != cloudflareResource {
			continue
		}
		if slices.ContainsFunc(g.pairs, func(held grants.Pair) bool { return grants.Covers(held, pair) }) {
			return g
		}
	}
	return nil
}

func (c *memoryCore) reconcileIntentsLocked(old, next *config.Config, now time.Time) {
	c.deciders = buildDeciders(next, c.deciderHTTPClient)
	for _, s := range c.sessionsByID {
		for _, id := range slices.Clone(s.intentOrder) {
			it := s.intents[id]
			if it == nil {
				continue
			}
			effective := config.IntersectAutoCeilings(it.approvedCfg, next, s.client, it.approvedBy, it.approverGroups)
			if len(effective) == 0 {
				c.revokeIntentLocked(s, it)
				c.queueWarnLocked("intent_revoked_policy_change", "session", s.id, "intent", id, "client", s.client, "reason", reasonConfigChanged.String())
				continue
			}
			it.ceiling = effective
			changed := false
			for key, entry := range it.cache {
				terms := config.ApprovalPair{
					Pair:         entry.pair,
					BranchPrefix: s.principal.BranchPrefix(),
					AgentName:    s.principal.Name(),
					Client:       s.client,
				}
				approvedOK := false
				if it.approvedCfg != nil {
					_, approvedOK = it.approvedCfg.AutoPolicyForApprover(terms, it.approvedBy, it.approverGroups)
				}
				nextFP := next.AutoRuleFingerprint(terms, it.approvedBy, it.approverGroups)
				if !approvedOK || nextFP == "" || nextFP != entry.fingerprint || pairBackingChanged(entry.pair, old, next) {
					delete(it.cache, key)
					changed = true
				}
			}
			if len(it.denyCache) > 0 {
				clear(it.denyCache)
				changed = true
			}
			if changed {
				it.cacheGen++
			}
		}
	}
}

func (c *memoryCore) serveCreateIntent(w http.ResponseWriter, r *http.Request, identity Identity, fence *requestFence) int {
	var in CreateIntentInput
	if status := readBoundedControlJSON(w, r, &in, maxControlBody, true); status != 0 {
		return status
	}
	res, err := c.createIntent(r.Context(), identity, in, fence)
	if err != nil {
		var ve *intentValidationError
		if errors.As(err, &ve) {
			return writeControlError(w, ve.status, ve.code, ve.message, nil)
		}
		return writeOperationError(w, err)
	}
	return jsonResponse(w, http.StatusOK, res)
}

func (c *memoryCore) serveListIntents(w http.ResponseWriter, r *http.Request, identity Identity) int {
	res, err := c.ListIntents(r.Context(), identity)
	if err != nil {
		return writeOperationError(w, err)
	}
	return jsonResponse(w, http.StatusOK, res)
}

func (c *memoryCore) serveDeleteIntent(w http.ResponseWriter, r *http.Request, identity Identity) int {
	intentID := strings.TrimPrefix(r.URL.Path, routeIntents+"/")
	res, err := c.DeleteIntent(r.Context(), identity, intentID)
	if err != nil {
		if errors.Is(err, ErrIntentNotFound) {
			return writeControlError(w, http.StatusNotFound, errcode.IntentNotFound, "Intent not found.", nil)
		}
		return writeOperationError(w, err)
	}
	return jsonResponse(w, http.StatusOK, res)
}
