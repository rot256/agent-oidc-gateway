package credservice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
)

const (
	routeIntents = "/gw/v1/intents"

	// MaxIntentBytes bounds the UTF-8 byte length of an agent intent document.
	MaxIntentBytes = 16 << 10
	// DefaultIntentLifetime is the lifetime of an approved intent when omitted.
	DefaultIntentLifetime = 4 * time.Hour
	// MaxIntentsPerIdentity bounds active + pending intents per enrolled agent.
	MaxIntentsPerIdentity = 16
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

type decisionCacheKey struct {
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

type cachedDecision struct {
	pair        grants.Pair
	decider     string
	model       string
	confidence  *float64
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
	fingerprint string
	reason      AutoDecisionLabel
	decider     string
	model       string
	confidence  *float64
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
	intentID string
	text     string
	spec     pairGrantSpec
	ceiling  []config.RuleSummary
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

func (c *memoryCore) countSessionIntentsLocked(s *sessionState, now time.Time) int {
	if s == nil {
		return 0
	}
	n := 0
	for _, it := range s.intents {
		if it.isLive(now) {
			n++
		}
	}
	for _, pr := range s.pending {
		if pr.intent != nil && pr.state == RequestPending && now.Before(pr.expiresAt) {
			n++
		}
	}
	return n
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

func (c *memoryCore) createIntent(ctx context.Context, identity Identity, in CreateIntentInput, fence *requestFence) (*CreateIntentResult, error) {
	if len(in.Text) > MaxIntentBytes {
		return nil, &intentValidationError{code: errcode.InvalidInput, status: http.StatusBadRequest, message: fmt.Sprintf("Intent text must be at most %d bytes (16 KiB).", MaxIntentBytes)}
	}
	normalizedText, err := termtext.NormalizeIntentText(in.Text)
	if err != nil {
		return nil, &intentValidationError{code: errcode.InvalidInput, status: http.StatusBadRequest, message: err.Error() + "."}
	}

	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, err
	}
	if fence != nil && c.operations[identity.ID()] != fence {
		return nil, errOperationFenced
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}
	if !c.cfg.HasIntentApprover(identity.Client()) {
		return nil, &intentValidationError{code: errcode.PermissionDenied, status: http.StatusForbidden, message: "No auto-approval rules are configured for this client."}
	}
	spec, err := parseIntentSpec(in.Lifetime, in.Refresh, c.cfg.IntentLifetime(identity.Client()))
	if err != nil {
		return nil, &intentValidationError{code: errcode.InvalidLifetime, status: http.StatusBadRequest, message: err.Error()}
	}

	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	if c.countSessionIntentsLocked(s, now) >= MaxIntentsPerIdentity {
		return nil, &intentValidationError{code: errcode.LimitReached, status: http.StatusTooManyRequests, message: "Too many active or pending intents for this identity."}
	}

	intentID, err := generateRandomID("int_")
	if err != nil {
		return nil, err
	}
	recID, err := c.allocateRequestIDLocked(identity.ID(), now)
	if err != nil {
		return nil, err
	}
	reqNonce, err := generateRandomID("")
	if err != nil {
		return nil, err
	}
	pendingGeneration, err := generateRandomID("")
	if err != nil {
		return nil, err
	}
	if s == nil {
		s, err = c.startSlotLocked(identity, now, slotForPending)
		if err != nil {
			return nil, err
		}
	}
	c.cleanupEvictedIDLocked(recID, now)

	reqExpiry := earliestDeadline(now.Add(c.cfg.Requests.EffectiveExpiry()), s.deadline)
	formattedLifetime := grantval.FormatLifetime(spec.accessDur)
	var formattedMax string
	if spec.maxDur > 0 {
		formattedMax = grantval.FormatLifetime(spec.maxDur)
	}
	pr := &pendingRequest{
		identity:    enrollmentView(s.principal, s.maxLeafExpiry, c.identityDeadlineLocked(s.principal, now)),
		principalID: identity.ID(),
		id:          recID,
		nonce:       reqNonce,
		generation:  pendingGeneration,
		sessionID:   s.id,
		intent: &pendingIntent{
			intentID: intentID,
			text:     normalizedText,
			spec:     spec,
		},
		lifetime:  formattedLifetime,
		refresh:   spec.refresh,
		createdAt: now,
		expiresAt: reqExpiry,
		state:     RequestPending,
		done:      make(chan struct{}),
	}
	s.pending[pr.id] = pr
	c.pendingByID[pr.id] = pr
	c.scheduleRequestExpiryLocked(s, pr, now)
	c.scheduleSlotExpiryLocked(s, now)
	c.recordAddLocked(identity, recID, nil, pr, now)
	c.queueInfoLocked("request_created", "session", s.id, "request", pr.id, "intent", intentID, "client", s.client)

	return &CreateIntentResult{
		IntentID:    intentID,
		RequestID:   pr.id,
		PendingID:   pr.id,
		ApprovalURL: c.approvalURLLocked(pr.id),
		Status:      RequestPending,
		Lifetime:    formattedLifetime,
		MaxLifetime: formattedMax,
		Refresh:     spec.refresh,
		ExpiresAt:   reqExpiry.UTC(),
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
			c.markPendingTerminalLocked(pr, RequestCanceled, reasonClearedByIdentity, now)
			c.pruneSessionLocked(s, now)
			c.queueInfoLocked("request_cancelled", "session", s.id, "request", pr.id, "reason", reasonClearedByIdentity.String())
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

// intentReviewTermsLocked computes the terms digest binding an intent approval
// page to the intent text, lifetime, identity, and the approver's exact auto
// rule ceiling.
func (c *memoryCore) intentReviewTermsLocked(pr *pendingRequest, ceiling []config.RuleSummary, enrollmentExpires time.Time) string {
	digest := sha256.New()
	fmt.Fprintf(digest, "intent %q %q %q %q %d\n", pr.id, pr.principalID, pr.identity.Client, pr.identity.Name, enrollmentExpires.UnixNano())
	fmt.Fprintf(digest, "%q %d %t %d %q\n", pr.intent.intentID, pr.intent.spec.accessDur, pr.intent.spec.refresh, pr.intent.spec.maxDur, pr.intent.text)
	for _, r := range ceiling {
		fmt.Fprintf(digest, "ceiling %q %q\n", r.Permission, r.Target)
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func (c *memoryCore) intentApprovePageViewLocked(pr *pendingRequest, actorUsername string, actorGroups []string, now time.Time) *ApprovePageView {
	identity := pr.identity
	active := c.active[pr.principalID]
	if active != nil && !c.pruneSessionLocked(active, now) {
		active = nil
	}
	if s := c.sessionsByID[pr.sessionID]; s != nil && pr.state == RequestPending {
		identity.EnrollmentExpires = c.identityDeadlineLocked(s.principal, now)
	}
	ceiling := pr.intent.ceiling
	if pr.state == RequestPending {
		if actorUsername != "" {
			ceiling = c.cfg.AutoCeilingForApprover(pr.identity.Client, actorUsername, actorGroups)
		} else {
			ceiling = c.cfg.AutoCeiling(pr.identity.Client)
		}
	}
	approvedActive := pr.state == RequestApproved && active != nil && active.intents[pr.intent.intentID] != nil
	return &ApprovePageView{
		Identity:             identity,
		ApprovedGrantsActive: approvedActive,
		Terms:                c.intentReviewTermsLocked(pr, ceiling, identity.EnrollmentExpires),
		Instance:             c.cfg.Instance,
		RequestID:            pr.id,
		RequestNonce:         pr.nonce,
		ShortID:              shortID(pr.id),
		State:                pr.state,
		SessionID:            pr.sessionID,
		SessionShort:         shortID(pr.sessionID),
		Intent: &ApproveIntentView{
			IntentID:    pr.intent.intentID,
			Text:        pr.intent.text,
			Lifetime:    pr.intent.spec.accessDur,
			MaxLifetime: pr.intent.spec.maxDur,
			Refresh:     pr.intent.spec.refresh,
			Ceiling:     slices.Clone(ceiling),
		},
		Lifetime:  pr.lifetime,
		Refresh:   pr.intent.spec.refresh,
		CreatedAt: pr.createdAt,
		ExpiresAt: pr.expiresAt,
		ExpiresIn: max(0, pr.expiresAt.Sub(now)),
	}
}

func (c *memoryCore) approveIntentRequestLocked(ctx context.Context, pr *pendingRequest, s *sessionState, actorUsername string, actorGroups []string, actorIssuer, actorSub string) (*ApproveRequestResult, error) {
	liveGroups, releaseSession, err := acquireActorSession(ctx, actorGroups)
	if err != nil {
		return nil, err
	}
	defer releaseSession()
	actorGroups = liveGroups

	if !c.cfg.CanApproveIntent(actorUsername, actorGroups, pr.identity.Client) {
		c.queueWarnLocked("approval_denied", "session", pr.sessionID, "request", pr.id, "actor", actorUsername)
		return &ApproveRequestResult{
			RequestID: pr.id,
			IntentID:  pr.intent.intentID,
			Status:    pr.state,
			Reason:    "not_authorized",
		}, ErrNotAuthorized
	}
	submitted, _ := ctx.Value(approvalTermsCtxKey{}).(string)
	if submitted == "" {
		return nil, ErrApprovalTermsChanged
	}

	now := c.now().UTC()
	c.expirePendingIfDueLocked(pr, now)
	if pr.state != RequestPending {
		return &ApproveRequestResult{
			RequestID: pr.id,
			IntentID:  pr.intent.intentID,
			Status:    pr.state,
			Reason:    pr.reason.String(),
		}, ErrRequestNotPending
	}
	if !c.pruneSessionLocked(s, now) {
		return nil, ErrInvalidSession
	}

	ceiling := c.cfg.AutoCeilingForApprover(pr.identity.Client, actorUsername, actorGroups)
	if submitted != c.intentReviewTermsLocked(pr, ceiling, c.identityDeadlineLocked(s.principal, now)) {
		return nil, ErrApprovalTermsChanged
	}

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
	s.intentOrder = append(s.intentOrder, it.id)
	c.scheduleIntentExpiryLocked(s, it, now)
	s.lastUsedAt.record(now)
	pr.intent.ceiling = slices.Clone(ceiling)
	c.markPendingTerminalLocked(pr, RequestApproved, terminalReason{}, now)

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
	if it.maxLifetime > 0 {
		auditArgs = append(auditArgs,
			"max_lifetime", grantval.FormatLifetime(it.maxLifetime),
			"deadline", it.hardDeadline().UTC().Format(time.RFC3339Nano),
		)
	}
	c.queueInfoLocked("intent_approved", auditArgs...)

	return &ApproveRequestResult{
		RequestID: pr.id,
		IntentID:  it.id,
		Status:    RequestApproved,
		ExpiresAt: expiresAt,
	}, nil
}

// autoPolicyForIntentLocked returns the effective auto policy for terms under
// it, requiring BOTH the approved config snapshot at approval time (so reloads
// can never widen an approved intent) and the current live config to allow it.
func (c *memoryCore) autoPolicyForIntentLocked(it *intentState, terms config.ApprovalPair) (config.AutoPolicy, bool) {
	if it == nil || it.approvedCfg == nil {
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
// resource). Bxtion enforces the rule ceiling and all lifetime, refresh,
// redemption-budget, and AWS source-IP constraints itself.
func (c *memoryCore) buildDeciderInputLocked(it *intentState, ps pairWithSpec, agentName string) decider.Input {
	target := ps.pair.Target.String()
	if ps.pair.Target.Kind == grants.TargetStoredSecret {
		target = ""
	}
	return decider.Input{
		Intent: it.text,
		Request: decider.RequestInfo{
			Permission:         ps.pair.Permission,
			Target:             target,
			Description:        c.credentialDescriptionLocked(ps),
			AgentID:            agentName,
			HetznerScope:       formatScopeList(ps.scope),
			CloudflareResource: ps.cloudflareResource,
		},
	}
}

func (c *memoryCore) auditAutoDecisionLocked(sessionID, client, intentID, permission, target, deciderName string, decidedBy DecidedBy, decision AutoDecisionLabel, model string, confidence *float64, fallback config.AutoFallback) {
	args := []any{
		"session", sessionID,
		"client", client,
		"intent", intentID,
		"permission", permission,
		"decider", deciderName,
		"decided_by", string(decidedBy),
		"decision", string(decision),
	}
	if target != "" {
		args = append(args, "target", target)
	}
	if model != "" {
		args = append(args, "model", model)
	}
	if confidence != nil {
		args = append(args, "confidence", *confidence)
	}
	if fallback != "" {
		args = append(args, "fallback", string(fallback))
	}
	c.queueInfoLocked("auto_decision", args...)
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

const (
	// explicitDeciderRequestReserve leaves headroom before a bounded HTTP
	// request deadline (such as POST /gw/v1/requests's 25s timeout) so
	// post-unlock validation, fallback/pending-request creation, and writing
	// the HTTP response finish before the request context expires.
	explicitDeciderRequestReserve = 3 * time.Second

	// minExplicitDeciderBudget is the floor on remaining budget (after
	// subtracting explicitDeciderRequestReserve) needed to start a decider
	// call or wait on an in-flight call on the explicit bx add path. Effective
	// minimum is max(3s, min(5s, deciderTimeout/4)) so calls do not start and
	// burn a rate-limit slot with only ~1s left, while still allowing long
	// configured timeouts (up to 120s) to run inside the 22s effective budget.
	minExplicitDeciderBudget    = 3 * time.Second
	maxMinExplicitDeciderBudget = 5 * time.Second
)

func explicitDeciderCallContext(ctx context.Context, deciderTimeout time.Duration) (context.Context, context.CancelFunc, bool) {
	dl, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		return ctx, func() {}, true
	}
	minBudget := minExplicitDeciderBudget
	if frac := deciderTimeout / 4; frac > minBudget {
		minBudget = min(frac, maxMinExplicitDeciderBudget)
	}
	budgetDeadline := dl.Add(-explicitDeciderRequestReserve)
	if time.Until(budgetDeadline) < minBudget {
		return nil, nil, false
	}
	callCtx, cancel := context.WithDeadline(ctx, budgetDeadline)
	return callCtx, cancel, true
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
	fingerprint    string
	cacheGen       uint64
	fromCache      bool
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

type autoEvalKind int

const (
	autoOutcomeNoIntent autoEvalKind = iota
	autoOutcomeHeld
	autoOutcomeApproved
	autoOutcomeDenied
	autoOutcomeStale
)

type autoEvalOutcome struct {
	kind        autoEvalKind
	grant       *grantState
	meta        autoDecisionGrantMeta
	clampedSpec pairGrantSpec
	policy      config.AutoPolicy
	unlocked    bool
	rateLimited bool
	retryAfter  time.Duration
}

// decideExplicitPairLocked evaluates one explicit bx add pair under an active
// approved intent, enforcing B3 (lifetime clamping & terms), B4 (non-widening
// ceiling intersection), and B5 (singleflight, concurrency=1 per intent,
// per-intent rate limit, and denial cache). Must be called with c.mu
// held; may release and reacquire c.mu while waiting or calling the decider.
func (c *memoryCore) decideExplicitPairLocked(
	ctx context.Context,
	identity Identity,
	fence *requestFence,
	cfg *config.Config,
	sPtr **sessionState,
	ps pairWithSpec,
	binding repoBinding,
	nowPtr *time.Time,
) (autoEvalOutcome, error) {
	id := identity.ID()
	unlocked := false
	for {
		now := *nowPtr
		s := *sPtr
		if s == nil || len(s.intentOrder) == 0 {
			return autoEvalOutcome{kind: autoOutcomeNoIntent, unlocked: unlocked}, nil
		}
		if ps.pair.Target.Kind == grants.TargetStoredSecret && c.stored[ps.pair.Target.Secret] == nil {
			return autoEvalOutcome{kind: autoOutcomeStale, unlocked: unlocked}, nil
		}
		key := c.decisionCacheKeyLocked(ps)
		if unlocked {
			if held, _ := c.requestCoverageLocked(s, ps, now, binding.id); held != nil {
				return autoEvalOutcome{kind: autoOutcomeHeld, grant: held, unlocked: true}, nil
			}
		}
		terms := ps.approvalPair()
		it, pol, fp, clampedSpec, cached := c.findEligibleIntentLocked(s, terms, ps, now)
		if it == nil {
			return autoEvalOutcome{kind: autoOutcomeNoIntent, unlocked: unlocked}, nil
		}
		clampedPS := ps
		clampedPS.spec = clampedSpec
		if cached != nil {
			it.use(s, now)
			if updated, ok := clampAutoGrantSpec(ps.spec, it.expiry(), now); ok {
				clampedSpec = updated
			}
			meta := autoDecisionGrantMeta{
				intentID:       it.id,
				intentApprover: it.approvedBy,
				approverGroups: slices.Clone(it.approverGroups),
				approverIssuer: it.approverIssuer,
				approverSub:    it.approverSub,
				deciderName:    cached.decider,
				model:          cached.model,
				confidence:     cached.confidence,
				fingerprint:    fp,
				cacheGen:       it.cacheGen,
				fromCache:      true,
			}
			return autoEvalOutcome{kind: autoOutcomeApproved, meta: meta, clampedSpec: clampedSpec, policy: pol, unlocked: unlocked}, nil
		}
		if denied, hit := it.lookupDenyCacheLocked(key, fp, now); hit {
			it.use(s, now)
			c.auditAutoDecisionLocked(s.id, s.client, it.id, ps.pair.Permission, ps.pair.Target.String(), pol.Decider, DecidedByCache, denied.reason, denied.model, denied.confidence, pol.Fallback)
			return autoEvalOutcome{kind: autoOutcomeDenied, policy: pol, unlocked: unlocked}, nil
		}
		deciderTimeout := config.DefaultDeciderTimeout
		if dCfg, ok := c.cfg.Deciders[pol.Decider]; ok {
			deciderTimeout = dCfg.EffectiveTimeout()
		}
		if flight := it.inflight[key]; flight != nil && flight.fingerprint == fp {
			waitCtx, cancelWait, hasBudget := explicitDeciderCallContext(ctx, deciderTimeout)
			if !hasBudget {
				c.auditAutoDecisionLocked(s.id, s.client, it.id, ps.pair.Permission, ps.pair.Target.String(), pol.Decider, DecidedByBudget, AutoDecisionTimeout, "", nil, pol.Fallback)
				return autoEvalOutcome{kind: autoOutcomeDenied, policy: pol, unlocked: unlocked}, nil
			}
			waitCh := flight.done
			intentID := it.id
			unlocked = true
			c.unlock()
			waitTimedOut := false
			select {
			case <-waitCh:
			case <-waitCtx.Done():
				select {
				case <-waitCh:
				default:
					waitTimedOut = true
				}
			}
			cancelWait()
			c.mu.Lock()
			if err := c.refreshExplicitAfterUnlockLocked(ctx, identity, fence, cfg, id, sPtr, nowPtr); err != nil {
				return autoEvalOutcome{unlocked: true}, err
			}
			if waitTimedOut {
				now = *nowPtr
				s = *sPtr
				if s != nil {
					if itNow := s.intents[intentID]; itNow.isLive(now) {
						c.auditAutoDecisionLocked(s.id, s.client, itNow.id, ps.pair.Permission, ps.pair.Target.String(), pol.Decider, DecidedByBudget, AutoDecisionTimeout, "", nil, pol.Fallback)
					}
				}
				return autoEvalOutcome{kind: autoOutcomeDenied, policy: pol, unlocked: true}, nil
			}
			continue
		}
		if it.callActive {
			waitCtx, cancelWait, hasBudget := explicitDeciderCallContext(ctx, deciderTimeout)
			if !hasBudget {
				c.auditAutoDecisionLocked(s.id, s.client, it.id, ps.pair.Permission, ps.pair.Target.String(), pol.Decider, DecidedByBudget, AutoDecisionTimeout, "", nil, pol.Fallback)
				return autoEvalOutcome{kind: autoOutcomeDenied, policy: pol, unlocked: unlocked}, nil
			}
			waitCh := it.callDone
			intentID := it.id
			unlocked = true
			c.unlock()
			waitTimedOut := false
			select {
			case <-waitCh:
			case <-waitCtx.Done():
				select {
				case <-waitCh:
				default:
					waitTimedOut = true
				}
			}
			cancelWait()
			c.mu.Lock()
			if err := c.refreshExplicitAfterUnlockLocked(ctx, identity, fence, cfg, id, sPtr, nowPtr); err != nil {
				return autoEvalOutcome{unlocked: true}, err
			}
			if waitTimedOut {
				now = *nowPtr
				s = *sPtr
				if s != nil {
					if itNow := s.intents[intentID]; itNow.isLive(now) {
						c.auditAutoDecisionLocked(s.id, s.client, itNow.id, ps.pair.Permission, ps.pair.Target.String(), pol.Decider, DecidedByBudget, AutoDecisionTimeout, "", nil, pol.Fallback)
					}
				}
				return autoEvalOutcome{kind: autoOutcomeDenied, policy: pol, unlocked: true}, nil
			}
			continue
		}
		if ok, retryAfter := it.allowDeciderCallLocked(now, pol.MaxCallsPerMinute); !ok {
			c.auditAutoDecisionLocked(s.id, s.client, it.id, ps.pair.Permission, ps.pair.Target.String(), pol.Decider, DecidedByRateLimit, AutoDecisionRateLimited, "", nil, pol.Fallback)
			return autoEvalOutcome{kind: autoOutcomeDenied, policy: pol, unlocked: unlocked, rateLimited: true, retryAfter: retryAfter}, nil
		}
		decClient := c.deciders[pol.Decider]
		if decClient == nil {
			c.auditAutoDecisionLocked(s.id, s.client, it.id, ps.pair.Permission, ps.pair.Target.String(), pol.Decider, DecidedByDecider, AutoDecisionError, "", nil, pol.Fallback)
			return autoEvalOutcome{kind: autoOutcomeDenied, policy: pol, unlocked: unlocked}, nil
		}
		if err := ctx.Err(); err != nil {
			return autoEvalOutcome{unlocked: unlocked}, err
		}
		callCtx, cancelCall, hasBudget := explicitDeciderCallContext(ctx, deciderTimeout)
		if !hasBudget {
			c.auditAutoDecisionLocked(s.id, s.client, it.id, ps.pair.Permission, ps.pair.Target.String(), pol.Decider, DecidedByBudget, AutoDecisionTimeout, "", nil, pol.Fallback)
			return autoEvalOutcome{kind: autoOutcomeDenied, policy: pol, unlocked: unlocked}, nil
		}

		// Acquire per-intent concurrency slot and singleflight entry.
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
		sessionID := s.id
		sessionClient := s.client
		intentID := it.id
		input := c.buildDeciderInputLocked(it, clampedPS, identity.principal().Name())
		unlocked = true
		c.unlock()

		res, callErr := decClient.Decide(callCtx, input, decider.Options{MinConfidence: pol.MinConfidence})
		callCtxErr := callCtx.Err()
		cancelCall()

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
		if callErr != nil && errors.Is(callCtxErr, context.DeadlineExceeded) && ctx.Err() == nil {
			var ce *decider.CallError
			if !errors.As(callErr, &ce) || ce.Kind != decider.ErrKindTimeout {
				callErr = &decider.CallError{Kind: decider.ErrKindTimeout, Err: callErr}
			}
		}
		label := classifyDecisionAuditLabel(res, callErr)
		var confCopy *float64
		if res.Confidence != nil {
			v := *res.Confidence
			confCopy = &v
		}
		auditFallback := pol.Fallback
		if callErr == nil && res.Approved {
			auditFallback = ""
		}
		// Audit the completed decider call before post-unlock refresh/stale
		// checks can return an error (including reload, fence, or parent
		// context cancellation).
		c.auditAutoDecisionLocked(sessionID, sessionClient, intentID, ps.pair.Permission, ps.pair.Target.String(), pol.Decider, DecidedByDecider, label, res.Model, confCopy, auditFallback)

		if err := c.refreshExplicitAfterUnlockLocked(ctx, identity, fence, cfg, id, sPtr, nowPtr); err != nil {
			releaseFlight()
			return autoEvalOutcome{unlocked: true}, err
		}
		now = *nowPtr
		s = *sPtr
		var itNow *intentState
		if s != nil {
			itNow = s.intents[intentID]
		}
		if !itNow.isLive(now) || itNow.cacheGen != cacheGenBefore || c.autoRuleFingerprintLocked(itNow, terms) != fp {
			releaseFlight()
			return autoEvalOutcome{kind: autoOutcomeStale, policy: pol, unlocked: true}, nil
		}
		if ps.pair.Target.Kind == grants.TargetStoredSecret && c.stored[ps.pair.Target.Secret] == nil {
			releaseFlight()
			return autoEvalOutcome{kind: autoOutcomeStale, policy: pol, unlocked: true}, nil
		}
		itNow.use(s, now)
		reclampedSpec, ok := clampAutoGrantSpec(ps.spec, itNow.expiry(), now)
		if !ok {
			releaseFlight()
			return autoEvalOutcome{kind: autoOutcomeStale, policy: pol, unlocked: true}, nil
		}

		if callErr == nil && res.Approved {
			itNow.putCacheLocked(key, cachedDecision{
				pair:        ps.pair,
				decider:     pol.Decider,
				model:       res.Model,
				confidence:  confCopy,
				fingerprint: fp,
				decidedAt:   now,
				expiresAt:   cacheExpiry(pol.ApprovalCache, now),
			}, now)
			delete(itNow.denyCache, key)
			meta := autoDecisionGrantMeta{
				intentID:       itNow.id,
				intentApprover: itNow.approvedBy,
				approverGroups: slices.Clone(itNow.approverGroups),
				approverIssuer: itNow.approverIssuer,
				approverSub:    itNow.approverSub,
				deciderName:    pol.Decider,
				model:          res.Model,
				confidence:     confCopy,
				fingerprint:    fp,
				cacheGen:       itNow.cacheGen,
			}
			releaseFlight()
			return autoEvalOutcome{kind: autoOutcomeApproved, meta: meta, clampedSpec: reclampedSpec, policy: pol, unlocked: true}, nil
		}

		if label.cacheable() {
			itNow.putDenyCacheLocked(key, cachedDenial{
				fingerprint: fp,
				reason:      label,
				decider:     pol.Decider,
				model:       res.Model,
				confidence:  confCopy,
				expiresAt:   cacheExpiry(pol.DenialCache, now),
			}, now)
		}
		releaseFlight()
		return autoEvalOutcome{kind: autoOutcomeDenied, policy: pol, unlocked: true}, nil
	}
}

func (c *memoryCore) refreshExplicitAfterUnlockLocked(
	ctx context.Context,
	identity Identity,
	fence *requestFence,
	cfg *config.Config,
	id string,
	sPtr **sessionState,
	nowPtr *time.Time,
) error {
	now := c.now().UTC()
	*nowPtr = now
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return err
	}
	if cfg != c.cfg || c.operations[id] != fence {
		return errOperationFenced
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	s := c.active[id]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	*sPtr = s
	return nil
}

// validateAutoBatchLocked re-verifies every auto-approved pair in the batch
// (both cached and freshly decided) under a single lock acquisition right
// before installing any grants (B1). If any intent was revoked, expired, had
// its cache cleared, or narrowed its rule ceiling, returns false so nothing is
// issued and the batch is re-evaluated.
func (c *memoryCore) validateAutoBatchLocked(s *sessionState, specs []requestPair, autoIntentMeta map[int]autoDecisionGrantMeta, clampedSpecs map[int]pairGrantSpec, now time.Time) bool {
	if len(autoIntentMeta) == 0 {
		return true
	}
	if s == nil {
		return false
	}
	for i, meta := range autoIntentMeta {
		item := specs[i]
		it := s.intents[meta.intentID]
		if !it.isLive(now) || it.cacheGen != meta.cacheGen {
			return false
		}
		terms := item.approvalPair()
		if _, ok := c.autoPolicyForIntentLocked(it, terms); !ok {
			return false
		}
		if c.autoRuleFingerprintLocked(it, terms) != meta.fingerprint {
			return false
		}
		cs, ok := clampAutoGrantSpec(item.spec, it.expiryOnUse(now), now)
		if !ok {
			return false
		}
		if item.pair.Target.Kind == grants.TargetStoredSecret && c.stored[item.pair.Target.Secret] == nil {
			return false
		}
		if meta.fromCache {
			key := c.decisionCacheKeyLocked(item.pairWithSpec)
			entry, hit := it.cache[key]
			if !hit || entry.isExpired(now) || entry.fingerprint != meta.fingerprint {
				return false
			}
		}
		clampedSpecs[i] = cs
	}
	return true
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
			if existing := c.findImplicitLiveGrantLocked(s, pair, binding.id, awsSourceIP, cloudflareResource, now); existing != nil {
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
				fingerprint:    fp,
				cacheGen:       it.cacheGen,
				fromCache:      true,
			}
			c.auditAutoDecisionLocked(s.id, s.client, it.id, pair.Permission, pair.Target.String(), cached.decider, DecidedByCache, AutoDecisionApprove, cached.model, cached.confidence, "")
			return c.installAutoIntentGrantLocked(s, ps, binding, grantID, meta, now), nil
		}

		if denied, hit := it.lookupDenyCacheLocked(key, fp, now); hit {
			it.use(s, now)
			c.auditAutoDecisionLocked(s.id, s.client, it.id, pair.Permission, pair.Target.String(), pol.Decider, DecidedByCache, denied.reason, denied.model, denied.confidence, pol.Fallback)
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
			c.auditAutoDecisionLocked(s.id, s.client, it.id, pair.Permission, pair.Target.String(), pol.Decider, DecidedByRateLimit, AutoDecisionRateLimited, "", nil, pol.Fallback)
			return nil, &AutoDecideRateLimitError{RetryAfter: retryAfter}
		}

		decClient := c.deciders[pol.Decider]
		if decClient == nil {
			c.auditAutoDecisionLocked(s.id, s.client, it.id, pair.Permission, pair.Target.String(), pol.Decider, DecidedByDecider, AutoDecisionError, "", nil, pol.Fallback)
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
		if res.Confidence != nil {
			v := *res.Confidence
			confCopy = &v
		}
		auditFallback := pol.Fallback
		if callErr == nil && res.Approved {
			auditFallback = ""
		}
		c.auditAutoDecisionLocked(sessionID, sessionClient, intentID, pair.Permission, pair.Target.String(), pol.Decider, DecidedByDecider, label, res.Model, confCopy, auditFallback)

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
					fingerprint: fp,
					reason:      label,
					decider:     pol.Decider,
					model:       res.Model,
					confidence:  confCopy,
					expiresAt:   cacheExpiry(pol.DenialCache, now),
				}, now)
			}
			releaseFlight()
			return nil, nil
		}

		// Re-check for a concurrent live grant before installing a new one.
		if existing := c.findImplicitLiveGrantLocked(s, pair, binding.id, awsSourceIP, cloudflareResource, now); existing != nil {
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
			pair:        pair,
			decider:     pol.Decider,
			model:       res.Model,
			confidence:  confCopy,
			fingerprint: fp,
			decidedAt:   now,
			expiresAt:   cacheExpiry(pol.ApprovalCache, now),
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
			fingerprint:    fp,
			cacheGen:       itNow.cacheGen,
		}
		// Install the grant BEFORE releasing singleflight waiters so they find
		// and reuse this single grant immediately upon wakeup.
		g := c.installAutoIntentGrantLocked(s, ps, binding, grantID, meta, now)
		releaseFlight()
		return g, nil
	}
}

func (c *memoryCore) findImplicitLiveGrantLocked(s *sessionState, pair grants.Pair, repoID int64, awsSourceIP, cloudflareResource string, now time.Time) *grantState {
	for _, id := range s.grantOrder {
		g := s.grants[id]
		if g == nil || !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, pair, repoID) {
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
		for _, pr := range s.pending {
			if pr.state != RequestPending || pr.intent == nil {
				continue
			}
			lt := next.IntentLifetime(s.client)
			if !next.HasIntentApprover(s.client) ||
				(pr.intent.spec.lifetimeLabel != "default" && lt.HasMax() && !lt.Admits(pr.intent.spec.accessDur)) {
				c.markPendingTerminalLocked(pr, RequestExpired, reasonConfigChanged, now)
				c.queueInfoLocked("request_cancelled", "session", s.id, "request", pr.id, "reason", reasonConfigChanged.String())
			} else if lt.Idle > 0 || lt.Max > 0 {
				pr.intent.spec.resolve(lt)
				pr.lifetime = grantval.FormatLifetime(pr.intent.spec.accessDur)
				pr.refresh = pr.intent.spec.refresh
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
