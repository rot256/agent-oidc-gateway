package credservice

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
)

const (
	sessionKeyPrefix            = "gws_"
	requestExpiryDuration       = 15 * time.Minute // §5.2 step 8
	defaultTerminalRequestGrace = 5 * time.Minute
	defaultSweeperInterval      = 1 * time.Minute
	maxWaitSeconds              = 900 // 15 minutes
	maxPairsPerRequest          = 128
	autoRefreshLeeway           = 2 * time.Minute
	upstreamRefreshTimeout      = 30 * time.Second
	maxPollsPerSession          = 2
)

type memoryCore struct {
	cfg             *config.Config
	catalog         *grants.Catalog
	oidc            OIDCClient
	log             *auditlog.Logger
	now             func() time.Time
	sweeperInterval time.Duration
	terminalGrace   time.Duration

	baseCtx    context.Context
	cancelBase context.CancelFunc
	wg         sync.WaitGroup

	mu             sync.Mutex
	closed         bool
	sessionsByHash map[[32]byte]*sessionState
	sessionsByID   map[string]*sessionState
	pendingByID    map[string]*pendingRequest
	oauthStates    map[string]*oauthFlowState
}

type sessionState struct {
	id          string
	keyHash     [32]byte
	createdAt   time.Time
	lastUsedAt  time.Time
	activePolls int
	grants      map[string]*grantState
	grantOrder  []string
	grantIndex  map[string][]*grantState // O(1) lookup by pairIndexKey
	pending     map[string]*pendingRequest
	pendingOrd  []string
}

type pairGrantSpec struct {
	accessDur     time.Duration
	scopeLifetime string // "default", "3d", or "7d" (for Pocket ID scopes)
	lifetimeLabel string // display/result label ("default", "3d", "7d", or custom duration)
	refresh       bool
}

func (s pairGrantSpec) effectiveTotalDuration() time.Duration {
	switch s.scopeLifetime {
	case "3d":
		return 72 * time.Hour
	case "7d":
		return 168 * time.Hour
	default:
		return s.accessDur
	}
}

type pairWithSpec struct {
	pair grants.Pair
	spec pairGrantSpec
}

type grantState struct {
	id                  string
	sessionID           string
	approvedBy          string
	pairs               []grants.Pair
	scopes              []string
	lifetime            string
	accessDuration      time.Duration
	approvedAt          time.Time
	lastUsedAt          time.Time
	expiresAt           time.Time
	leaseEnd            time.Time // non-zero ONLY for 3d/7d leases (§5.3)
	refreshable         bool
	refreshWindowEnd    time.Time
	autoApproved        bool
	gatewayManaged      bool // true in login mode: gateway holds grant state with no provider token (§5.6)
	renewalFailed       bool
	introspectPending   bool
	revoked             bool
	tokenGen            uint64
	lastRefreshAttempt  time.Time
	consecutiveFailures int

	// Tokens live only in credential-service memory (§2, §5.3).
	accessToken  string
	refreshToken string

	// Background lease renewal timer for 3d/7d grants.
	leaseTimer *time.Timer

	// Single-flight refresh guard per grant (§5.3).
	inFlight *refreshFlight
}

type refreshFlight struct {
	done chan struct{}
	err  error
}

type pendingRequest struct {
	id          string
	sessionID   string
	pairs       []grants.Pair
	pairSpecs   []pairWithSpec
	scopes      []string
	lifetime    string
	refresh     bool
	privateRead bool
	createdAt   time.Time
	expiresAt   time.Time
	terminalAt  time.Time
	state       RequestState
	reason      string
	done        chan struct{}
	expiryTimer *time.Timer
	activeState string // current OAuth state bound to this request, if Approve was clicked
}

type oauthFlowState struct {
	requestID    string
	codeVerifier string
	nonce        string
	redirectURI  string
	actorSub     string
	actorGroups  []string
	startedAt    time.Time
	expiresAt    time.Time
}

func newMemoryCore(cfg *config.Config, oidc OIDCClient, log *auditlog.Logger, nowFn func() time.Time, sweeperInterval, terminalGrace time.Duration) *memoryCore {
	if nowFn == nil {
		nowFn = time.Now
	}
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	if sweeperInterval <= 0 {
		sweeperInterval = defaultSweeperInterval
	}
	if terminalGrace <= 0 {
		terminalGrace = defaultTerminalRequestGrace
	}
	baseCtx, cancel := context.WithCancel(context.Background())
	c := &memoryCore{
		cfg:             cfg,
		catalog:         buildCatalog(cfg),
		oidc:            oidc,
		log:             log,
		now:             nowFn,
		sweeperInterval: sweeperInterval,
		terminalGrace:   terminalGrace,
		baseCtx:         baseCtx,
		cancelBase:      cancel,
		sessionsByHash:  make(map[[32]byte]*sessionState),
		sessionsByID:    make(map[string]*sessionState),
		pendingByID:     make(map[string]*pendingRequest),
		oauthStates:     make(map[string]*oauthFlowState),
	}
	c.wg.Add(1)
	go c.sweeperLoop()
	return c
}

func (c *memoryCore) sweeperLoop() {
	defer c.wg.Done()
	ticker := time.NewTicker(c.sweeperInterval)
	defer ticker.Stop()
	for {
		select {
		case <-c.baseCtx.Done():
			return
		case <-ticker.C:
			c.mu.Lock()
			if !c.closed {
				c.pruneAllLocked(c.now().UTC())
			}
			c.mu.Unlock()
		}
	}
}

func buildCatalog(cfg *config.Config) *grants.Catalog {
	cat := &grants.Catalog{
		Boxes:   make(map[string]map[string]struct{}, len(cfg.Boxes)),
		Secrets: make(map[string]map[string]struct{}, len(cfg.Secrets)),
	}
	for boxName, box := range cfg.Boxes {
		accts := make(map[string]struct{}, len(box.Accounts))
		for acct := range box.Accounts {
			accts[acct] = struct{}{}
		}
		cat.Boxes[boxName] = accts
	}
	for secName, sec := range cfg.Secrets {
		dests := make(map[string]struct{}, len(sec.Destinations))
		for _, d := range sec.Destinations {
			if canon, err := grants.CanonicalHTTPSOrigin(d); err == nil {
				dests[canon] = struct{}{}
			}
		}
		cat.Secrets[secName] = dests
	}
	return cat
}

func (c *memoryCore) close() error {
	c.cancelBase()

	c.mu.Lock()
	if c.closed {
		c.mu.Unlock()
		return nil
	}
	c.closed = true
	for _, s := range c.sessionsByID {
		c.cancelSessionPendingLocked(s, "gateway shutdown")
		c.dropSessionTokensLocked(s)
	}
	c.oauthStates = make(map[string]*oauthFlowState)
	c.mu.Unlock()

	c.wg.Wait()
	return nil
}

func generateSessionKey() (plain string, hash [32]byte, err error) {
	var raw [32]byte // 256 random bits (§4)
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, fmt.Errorf("generate session key: %w", err)
	}
	plain = sessionKeyPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	clear(raw[:])
	return plain, sha256.Sum256([]byte(plain)), nil
}

func generateRandomState() (string, error) {
	var raw [32]byte // 256 random bits for OAuth state
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate oauth state: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw[:]), nil
}

// generateRandomID allocates a 256-bit random hex identifier without keeping an
// unbounded historical ID set in memory (§4, §5.2).
func generateRandomID(prefix string) (string, error) {
	var raw [32]byte // 256 random bits
	if _, err := rand.Read(raw[:]); err != nil {
		return "", fmt.Errorf("generate random id: %w", err)
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}

func (c *memoryCore) userRole(sub string, groups []string) UIRole {
	if sub == "" {
		return RoleNone
	}
	if c.cfg.IsOwner(sub) {
		return RoleOwner
	}
	if c.cfg.IsConfiguredApprover(sub, groups) {
		return RoleApprover
	}
	return RoleNone
}

func (c *memoryCore) approvalPolicyForPair(pair grants.Pair) *config.ApprovalPolicy {
	switch {
	case pair.Permission == grants.PermTokenUse:
		if sec, ok := c.cfg.Secrets[pair.Target.Secret]; ok && sec.Approval != nil {
			return sec.Approval
		}
		if pol, ok := c.cfg.Approvals[grants.PermTokenUse]; ok && pol != nil {
			return pol
		}
	case strings.HasPrefix(pair.Permission, "ssh:"):
		parts := strings.Split(pair.Permission, ":")
		if len(parts) >= 3 {
			boxName, acctName := parts[1], parts[2]
			if box, ok := c.cfg.Boxes[boxName]; ok {
				if acct, ok := box.Accounts[acctName]; ok && acct.Approval != nil {
					return acct.Approval
				}
				if box.Approval != nil {
					return box.Approval
				}
			}
		}
		if pol, ok := c.cfg.Approvals[pair.Permission]; ok && pol != nil {
			return pol
		}
		if pol, ok := c.cfg.Approvals["ssh"]; ok && pol != nil {
			return pol
		}
	case strings.HasPrefix(pair.Permission, "github:"):
		repoKey := strings.ToLower(pair.Target.Owner + "/" + pair.Target.Repo)
		if rp, ok := c.cfg.GitHub.Repos[repoKey]; ok && rp.Approval != nil {
			return rp.Approval
		}
		if pol, ok := c.cfg.Approvals[pair.Permission]; ok && pol != nil {
			return pol
		}
	default:
		if pol, ok := c.cfg.Approvals[pair.Permission]; ok && pol != nil {
			return pol
		}
	}
	return nil
}

func (c *memoryCore) isAutoApprovedPair(pair grants.Pair) bool {
	pol := c.approvalPolicyForPair(pair)
	return pol != nil && pol.None
}

func (c *memoryCore) canApprovePair(sub string, groups []string, pair grants.Pair) bool {
	if sub == "" {
		return false
	}
	pol := c.approvalPolicyForPair(pair)
	if pol == nil {
		return c.cfg.IsOwner(sub)
	}
	if pol.None {
		return true
	}
	return pol.Matches(sub, groups)
}

func (c *memoryCore) canApproveAllPairs(sub string, groups []string, pairs []grants.Pair) bool {
	if sub == "" || len(pairs) == 0 {
		return false
	}
	for _, p := range pairs {
		if !c.canApprovePair(sub, groups, p) {
			return false
		}
	}
	return true
}

func (c *memoryCore) effectivePairGrantSpec(pair grants.Pair, reqLifetime string, reqRefresh *bool) (pairGrantSpec, error) {
	defaultDur := c.cfg.Lifetimes.Access.Std()
	defaultRefresh := true
	hasCredLifetime := false

	if pair.Permission == grants.PermTokenUse {
		if sec, ok := c.cfg.Secrets[pair.Target.Secret]; ok {
			if sec.Lifetime.Std() > 0 {
				defaultDur = sec.Lifetime.Std()
				hasCredLifetime = true
			}
			if sec.Refresh != nil {
				defaultRefresh = *sec.Refresh
			}
		}
	}

	refresh := defaultRefresh
	if reqRefresh != nil {
		refresh = *reqRefresh
	}

	switch reqLifetime {
	case "":
		label := "default"
		if hasCredLifetime {
			label = defaultDur.String()
		}
		return pairGrantSpec{
			accessDur:     defaultDur,
			scopeLifetime: "default",
			lifetimeLabel: label,
			refresh:       refresh,
		}, nil
	case "default", "12h":
		return pairGrantSpec{
			accessDur:     c.cfg.Lifetimes.Access.Std(),
			scopeLifetime: "default",
			lifetimeLabel: "default",
			refresh:       refresh,
		}, nil
	case "3d":
		return pairGrantSpec{
			accessDur:     c.cfg.Lifetimes.Access.Std(),
			scopeLifetime: "3d",
			lifetimeLabel: "3d",
			refresh:       refresh,
		}, nil
	case "7d":
		return pairGrantSpec{
			accessDur:     c.cfg.Lifetimes.Access.Std(),
			scopeLifetime: "7d",
			lifetimeLabel: "7d",
			refresh:       refresh,
		}, nil
	default:
		return pairGrantSpec{}, fmt.Errorf("unsupported lifetime %q (allowed: default, 3d, 7d)", reqLifetime)
	}
}

func (c *memoryCore) isGrantLiveLocked(g *grantState, now time.Time) bool {
	if g.revoked || g.renewalFailed || g.introspectPending {
		return false
	}
	return now.Before(g.expiresAt)
}

func (c *memoryCore) isGrantRetainedLocked(g *grantState, now time.Time) bool {
	if c.isGrantLiveLocked(g, now) {
		return true
	}
	if g.revoked || g.renewalFailed {
		return false
	}
	if g.refreshable && now.Before(g.refreshWindowEnd) {
		return true
	}
	if !g.leaseEnd.IsZero() && now.Before(g.leaseEnd) {
		return true
	}
	return false
}

func (c *memoryCore) stopGrantTimersLocked(g *grantState) {
	if g.leaseTimer != nil {
		g.leaseTimer.Stop()
		g.leaseTimer = nil
	}
}

func renewalMargin(accessDur time.Duration) time.Duration {
	if accessDur <= 0 {
		return 0
	}
	return min(autoRefreshLeeway, accessDur/4)
}

func (c *memoryCore) scheduleLeaseRefreshLocked(g *grantState, now time.Time) {
	c.stopGrantTimersLocked(g)
	if c.closed || g.revoked || g.renewalFailed || g.autoApproved {
		return
	}
	if g.leaseEnd.IsZero() || !now.Before(g.leaseEnd) || !g.expiresAt.Before(g.leaseEnd) {
		return
	}
	if !g.gatewayManaged && g.refreshToken == "" {
		return
	}
	remaining := g.expiresAt.Sub(now)
	margin := renewalMargin(max(remaining, g.accessDuration))
	delay := remaining - margin
	if delay <= 0 {
		// Prevent continuous zero-delay spinning on short lifetimes: enforce a
		// positive spacing proportional to accessDuration (at least 10ms, capped at 1s).
		minSpacing := min(time.Second, max(10*time.Millisecond, g.accessDuration/4))
		delay = minSpacing
	}
	if !g.lastRefreshAttempt.IsZero() {
		minSpacing := min(time.Second, max(10*time.Millisecond, g.accessDuration/4))
		if since := now.Sub(g.lastRefreshAttempt); since < minSpacing && delay < minSpacing-since {
			delay = minSpacing - since
		}
	}
	g.leaseTimer = time.AfterFunc(delay, func() {
		c.runBackgroundLeaseRenewal(g)
	})
}

func (c *memoryCore) scheduleTransientRetryLocked(g *grantState, now time.Time) {
	c.stopGrantTimersLocked(g)
	if c.closed || g.revoked || g.renewalFailed || g.autoApproved {
		return
	}
	if g.leaseEnd.IsZero() || !now.Before(g.leaseEnd) {
		return
	}
	shift := min(max(0, g.consecutiveFailures-1), 6)
	retryDelay := time.Duration(1<<shift) * 500 * time.Millisecond
	if retryDelay > time.Minute {
		retryDelay = time.Minute
	}
	if g.accessDuration > 0 && g.accessDuration < time.Second {
		retryDelay = max(15*time.Millisecond, g.accessDuration/2)
	}
	if rem := g.leaseEnd.Sub(now); retryDelay > rem {
		retryDelay = rem
	}
	if retryDelay <= 0 {
		return
	}
	g.leaseTimer = time.AfterFunc(retryDelay, func() {
		c.runBackgroundLeaseRenewal(g)
	})
}

func (c *memoryCore) runBackgroundLeaseRenewal(g *grantState) {
	if c.baseCtx.Err() != nil {
		return
	}

	c.mu.Lock()
	pendingIntrospect := g.introspectPending && !g.revoked && !g.renewalFailed
	c.mu.Unlock()

	var err error
	if pendingIntrospect {
		err = c.verifyPendingGrant(c.baseCtx, g)
		if err != nil && errors.Is(err, idp.ErrInvalidGrant) {
			// Already-rotated access token was authoritatively rejected; fall back
			// to a fresh refresh attempt once before marking dead.
			err = c.refreshGrantSingleFlight(c.baseCtx, g)
		}
	} else {
		err = c.refreshGrantSingleFlight(c.baseCtx, g)
	}

	if err == nil {
		return
	}
	if c.baseCtx.Err() != nil {
		return
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if g.revoked {
		return
	}
	now := c.now().UTC()
	if errors.Is(err, idp.ErrInvalidGrant) {
		g.renewalFailed = true
		c.stopGrantTimersLocked(g)
		c.log.Warn("grant_lease_renewal_failed",
			"session", g.sessionID,
			"grant", g.id,
			"code", "invalid_grant",
		)
		return
	}
	// Transient transport or 5xx error: keep the grant and rotated refresh token
	// retained and retry with backoff until leaseEnd.
	g.consecutiveFailures++
	c.log.Warn("grant_lease_renewal_retry",
		"session", g.sessionID,
		"grant", g.id,
		"code", "transient_error",
		"attempt", g.consecutiveFailures,
	)
	c.scheduleTransientRetryLocked(g, now)
}

func (c *memoryCore) verifyPendingGrant(ctx context.Context, g *grantState) error {
	c.mu.Lock()
	if g.revoked || g.renewalFailed {
		c.mu.Unlock()
		return ErrGrantNotFound
	}
	token := g.accessToken
	scopes := append([]string(nil), g.scopes...)
	approvedBy := g.approvedBy
	gen := g.tokenGen
	c.mu.Unlock()

	upstreamCtx, cancel := context.WithTimeout(ctx, upstreamRefreshTimeout)
	defer cancel()

	info, err := c.oidc.Introspect(upstreamCtx, token, scopes)
	if err != nil {
		return fmt.Errorf("%w: %w", ErrRefreshFailed, err)
	}
	if approvedBy != "" && info.Sub != approvedBy {
		return fmt.Errorf("%w: %w", ErrRefreshFailed, idp.ErrInvalidGrant)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if g.revoked || g.renewalFailed || g.tokenGen != gen {
		return ErrGrantNotFound
	}
	now := c.now().UTC()
	c.applyVerifiedGrantExpiryLocked(g, info.ExpiresAt, now)
	return nil
}

func (c *memoryCore) applyVerifiedGrantExpiryLocked(g *grantState, upstreamExp, now time.Time) {
	dur := g.accessDuration
	if dur <= 0 {
		dur = c.cfg.Lifetimes.Access.Std()
	}
	newExpires := now.Add(dur)
	if !upstreamExp.IsZero() && upstreamExp.Before(newExpires) {
		newExpires = upstreamExp
	}
	if !g.refreshable && !g.leaseEnd.IsZero() && g.leaseEnd.Before(newExpires) {
		newExpires = g.leaseEnd
	}
	g.introspectPending = false
	g.consecutiveFailures = 0
	g.expiresAt = newExpires
	if g.refreshable {
		g.refreshWindowEnd = newExpires.Add(c.cfg.Lifetimes.RefreshWindow.Std())
	}
	c.scheduleLeaseRefreshLocked(g, now)
}

func (c *memoryCore) markPendingTerminalLocked(pr *pendingRequest, state RequestState, reason string, now time.Time) {
	if pr.expiryTimer != nil {
		pr.expiryTimer.Stop()
		pr.expiryTimer = nil
	}
	if pr.activeState != "" {
		delete(c.oauthStates, pr.activeState)
		pr.activeState = ""
	}
	if pr.state == RequestPending {
		pr.state = state
		pr.reason = reason
		pr.terminalAt = now
		pr.pairSpecs = nil
		pr.scopes = nil
		close(pr.done)
	}
}

func (c *memoryCore) expirePendingIfDueLocked(pr *pendingRequest, now time.Time) {
	if pr.state == RequestPending && !now.Before(pr.expiresAt) {
		c.markPendingTerminalLocked(pr, RequestExpired, "request_expired", now)
		c.log.Info("request_expired", "session", pr.sessionID, "request", pr.id)
	}
}

func pairIndexKey(p grants.Pair) string {
	return p.Permission + "\x00" + p.Target.String()
}

func repoWideIndexKey(p grants.Pair) (string, bool) {
	if p.Target.Kind == grants.TargetRepoBranch || p.Target.Kind == grants.TargetRepoPR {
		return p.Permission + "\x00" + p.Target.Owner + "/" + p.Target.Repo, true
	}
	return "", false
}

func (c *memoryCore) indexGrantLocked(s *sessionState, g *grantState) {
	if s.grantIndex == nil {
		s.grantIndex = make(map[string][]*grantState)
	}
	for _, p := range g.pairs {
		k := pairIndexKey(p)
		s.grantIndex[k] = append(s.grantIndex[k], g)
	}
}

func (c *memoryCore) unindexGrantLocked(s *sessionState, g *grantState) {
	for _, p := range g.pairs {
		k := pairIndexKey(p)
		list := s.grantIndex[k]
		filtered := list[:0]
		for _, item := range list {
			if item != g {
				filtered = append(filtered, item)
			}
		}
		if len(filtered) == 0 {
			delete(s.grantIndex, k)
		} else {
			s.grantIndex[k] = filtered
		}
	}
}

func (c *memoryCore) pruneSessionLocked(s *sessionState, now time.Time) bool {
	keptPending := s.pendingOrd[:0]
	for _, pid := range s.pendingOrd {
		pr, ok := s.pending[pid]
		if !ok {
			continue
		}
		c.expirePendingIfDueLocked(pr, now)
		if pr.state != RequestPending && !pr.terminalAt.IsZero() && !now.Before(pr.terminalAt.Add(c.terminalGrace)) {
			delete(s.pending, pid)
			delete(c.pendingByID, pid)
			continue
		}
		keptPending = append(keptPending, pid)
	}
	s.pendingOrd = keptPending

	// Prune grants that are neither live nor retained for refresh/lease retry.
	keptGrants := s.grantOrder[:0]
	for _, gid := range s.grantOrder {
		g, ok := s.grants[gid]
		if !ok {
			continue
		}
		if c.isGrantRetainedLocked(g, now) {
			keptGrants = append(keptGrants, gid)
			continue
		}
		c.stopGrantTimersLocked(g)
		c.unindexGrantLocked(s, g)
		if g.accessToken != "" {
			c.oidc.InvalidateToken(g.accessToken)
		}
		g.accessToken = ""
		g.refreshToken = ""
		g.tokenGen++
		g.revoked = true
		delete(s.grants, gid)
		c.log.Info("grant_expired", "session", s.id, "grant", g.id)
	}
	s.grantOrder = keptGrants

	// Session validity (§4): live while any grant is live or within its refresh
	// window, otherwise idle timeout since last use.
	if len(s.grants) > 0 {
		return true
	}
	idleLimit := c.cfg.Lifetimes.SessionIdle.Std()
	if now.Before(s.lastUsedAt.Add(idleLimit)) {
		return true
	}

	// Session has expired.
	c.cancelSessionPendingLocked(s, "session expired")
	c.dropSessionTokensLocked(s)
	delete(c.sessionsByHash, s.keyHash)
	delete(c.sessionsByID, s.id)
	c.log.Info("session_expired", "session", s.id)
	return false
}

func (c *memoryCore) pruneAllLocked(now time.Time) {
	for _, s := range c.sessionsByID {
		c.pruneSessionLocked(s, now)
	}
	for stKey, st := range c.oauthStates {
		if !now.Before(st.expiresAt) {
			delete(c.oauthStates, stKey)
		}
	}
}

func (c *memoryCore) lookupSessionLocked(sessionKey string, now time.Time) (*sessionState, error) {
	if !strings.HasPrefix(sessionKey, sessionKeyPrefix) {
		return nil, ErrInvalidSession
	}
	hash := sha256.Sum256([]byte(sessionKey))
	s, ok := c.sessionsByHash[hash]
	if !ok {
		return nil, ErrInvalidSession
	}
	if !c.pruneSessionLocked(s, now) {
		return nil, ErrInvalidSession
	}
	return s, nil
}

func lifetimeRank(lifetime string) int {
	switch lifetime {
	case "3d":
		return 1
	case "7d":
		return 2
	default:
		return 0
	}
}

func rankToLifetime(rank int) string {
	switch rank {
	case 1:
		return "3d"
	case 2:
		return "7d"
	default:
		return "default"
	}
}

func effectiveGrantEnd(g *grantState) time.Time {
	if !g.leaseEnd.IsZero() && g.leaseEnd.After(g.expiresAt) {
		return g.leaseEnd
	}
	return g.expiresAt
}

// findCoveringGrantLocked performs an O(1) indexed lookup for a live grant in s
// covering reqPair whose lifetime and refreshability satisfy spec.
func (c *memoryCore) findCoveringGrantLocked(s *sessionState, reqPair grants.Pair, spec pairGrantSpec, now time.Time) *grantState {
	wantRank := lifetimeRank(spec.scopeLifetime)
	wantDur := spec.effectiveTotalDuration()
	var best *grantState

	checkCandidates := func(list []*grantState) {
		for _, g := range list {
			if !c.isGrantLiveLocked(g, now) {
				continue
			}
			if spec.refresh && !g.refreshable {
				continue
			}
			if lifetimeRank(g.lifetime) < wantRank {
				continue
			}
			if wantRank == 0 && g.accessDuration > 0 && g.accessDuration < wantDur {
				continue
			}
			if best == nil || effectiveGrantEnd(g).After(effectiveGrantEnd(best)) {
				best = g
			}
		}
	}

	checkCandidates(s.grantIndex[pairIndexKey(reqPair)])
	if wideKey, ok := repoWideIndexKey(reqPair); ok {
		checkCandidates(s.grantIndex[wideKey])
	}
	return best
}

func (c *memoryCore) findLiveGrantForPairLocked(s *sessionState, pair grants.Pair, now time.Time) *grantState {
	for _, g := range s.grantIndex[pairIndexKey(pair)] {
		if c.isGrantLiveLocked(g, now) {
			return g
		}
	}
	if wideKey, ok := repoWideIndexKey(pair); ok {
		for _, g := range s.grantIndex[wideKey] {
			if c.isGrantLiveLocked(g, now) {
				return g
			}
		}
	}
	return nil
}

func (c *memoryCore) cancelSessionPendingLocked(s *sessionState, reason string) {
	now := c.now().UTC()
	for id, pr := range s.pending {
		c.markPendingTerminalLocked(pr, RequestExpired, reason, now)
		delete(c.pendingByID, id)
	}
	s.pending = make(map[string]*pendingRequest)
	s.pendingOrd = nil
}

func (c *memoryCore) dropSessionTokensLocked(s *sessionState) {
	for _, g := range s.grants {
		c.stopGrantTimersLocked(g)
		if g.accessToken != "" {
			c.oidc.InvalidateToken(g.accessToken)
		}
		g.accessToken = ""
		g.refreshToken = ""
		g.tokenGen++
		g.revoked = true
	}
	s.grants = make(map[string]*grantState)
	s.grantOrder = nil
	s.grantIndex = make(map[string][]*grantState)
}

func (c *memoryCore) Capabilities(_ context.Context, sessionKey string) (*CapabilitiesResult, error) {
	perms := []PermissionCapability{
		{Permission: "github:read", Description: "Fetch and read PRs, issues, CI runs, and CI logs", TargetFormat: "owner/name"},
		{Permission: "github:write", Description: "Push to your session's own branch prefix", TargetFormat: "owner/name or owner/name@branch"},
		{Permission: "github:pr", Description: "Create PRs from your session's own branch and edit or comment on your own PRs", TargetFormat: "owner/name"},
		{Permission: "github:comment", Description: "Comment on issues and PRs", TargetFormat: "owner/name or owner/name#123"},
		{Permission: "github:merge", Description: "Merge PRs within the granted target", TargetFormat: "owner/name, owner/name@branch, or owner/name#123"},
		{Permission: "github:ci-rerun", Description: "Re-run workflow runs within the granted target (never dispatch, cancel, or delete)", TargetFormat: "owner/name, owner/name@branch, or owner/name#123"},
		{Permission: "github:issue", Description: "Create issues and set issue state", TargetFormat: "owner/name"},
		{Permission: "sign:commit", Description: "Sign git commits as the owner", TargetFormat: `"" (empty)`},
		{Permission: "token:use", Description: "Use a registered tokenized secret bound to an approved destination", TargetFormat: "https://host[:port] or <secret>@https://host[:port]"},
		{Permission: "ssh:<box>:<account>", Description: "Run commands (exec) and transfer files (sftp) on a configured box as that account; no interactive shell (also :exec and :sftp variants)", TargetFormat: "<box>"},
	}

	repoPolicies := make([]RepoPolicyCapability, 0, len(c.cfg.GitHub.Repos))
	for repo, pol := range c.cfg.GitHub.Repos {
		repoPolicies = append(repoPolicies, RepoPolicyCapability{
			Repo:           repo,
			ProtectedPaths: append([]string(nil), pol.ProtectedPaths...),
			AllowedBases:   append([]string(nil), pol.AllowedBases...),
		})
	}
	slices.SortFunc(repoPolicies, func(a, b RepoPolicyCapability) int {
		return cmp.Compare(a.Repo, b.Repo)
	})

	boxes := make([]BoxCapability, 0, len(c.cfg.Boxes))
	for name, box := range c.cfg.Boxes {
		accts := make([]string, 0, len(box.Accounts))
		for acct := range box.Accounts {
			accts = append(accts, acct)
		}
		slices.Sort(accts)
		boxes = append(boxes, BoxCapability{Name: name, Accounts: accts})
	}
	slices.SortFunc(boxes, func(a, b BoxCapability) int {
		return cmp.Compare(a.Name, b.Name)
	})

	secrets := make([]SecretCapability, 0, len(c.cfg.Secrets))
	for name, sec := range c.cfg.Secrets {
		dests := append([]string(nil), sec.Destinations...)
		slices.Sort(dests)
		models := append([]string(nil), sec.Models...)
		slices.Sort(models)
		secrets = append(secrets, SecretCapability{
			Name:         name,
			Destinations: dests,
			Profile:      sec.Profile,
			Models:       models,
		})
	}
	slices.SortFunc(secrets, func(a, b SecretCapability) int {
		return cmp.Compare(a.Name, b.Name)
	})

	res := &CapabilitiesResult{
		Permissions:  perms,
		GitHubScope:  "any repository the owner can reach",
		RepoPolicies: repoPolicies,
		Boxes:        boxes,
		Secrets:      secrets,
		Lifetimes: LifetimesCapability{
			Default:         c.cfg.Lifetimes.Access.Std().String(),
			RefreshWindow:   c.cfg.Lifetimes.RefreshWindow.Std().String(),
			LongerLifetimes: []string{"3d", "7d"},
		},
	}

	if sessionKey != "" {
		now := c.now().UTC()
		c.mu.Lock()
		s, err := c.lookupSessionLocked(sessionKey, now)
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		s.lastUsedAt = now
		for _, gid := range s.grantOrder {
			if g, ok := s.grants[gid]; ok && c.isGrantLiveLocked(g, now) {
				res.LiveGrants = append(res.LiveGrants, grantToView(g))
			}
		}
		c.mu.Unlock()
	}

	return res, nil
}

func (c *memoryCore) RequestAccess(_ context.Context, req RequestAccessInput) (*RequestAccessResult, error) {
	if len(req.Pairs) == 0 {
		return nil, errors.New("at least one (permission, target) pair is required")
	}
	if len(req.Pairs) > maxPairsPerRequest {
		return nil, ErrTooManyPairs
	}

	parsed := make([]grants.Pair, 0, len(req.Pairs))
	for _, p := range req.Pairs {
		canon, err := grants.ParsePair(p.Permission, p.Target, c.catalog)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, canon)
	}
	canonicalPairs, err := grants.CanonicalizePairs(parsed)
	if err != nil {
		return nil, err
	}

	// Compute effective lifetime/refresh defaults per pair (honoring each
	// credential's configured lifetime and refresh defaults when omitted, #6).
	specs := make([]pairWithSpec, 0, len(canonicalPairs))
	for _, p := range canonicalPairs {
		spec, err := c.effectivePairGrantSpec(p, req.Lifetime, req.Refresh)
		if err != nil {
			return nil, err
		}
		specs = append(specs, pairWithSpec{pair: p, spec: spec})
	}

	now := c.now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()

	var (
		s             *sessionState
		newSessionKey string
	)
	if req.SessionKey == "" {
		plainKey, keyHash, err := generateSessionKey()
		if err != nil {
			return nil, err
		}
		sid, err := generateRandomID("")
		if err != nil {
			return nil, err
		}
		s = &sessionState{
			id:         sid,
			keyHash:    keyHash,
			createdAt:  now,
			lastUsedAt: now,
			grants:     make(map[string]*grantState),
			grantIndex: make(map[string][]*grantState),
			pending:    make(map[string]*pendingRequest),
		}
		c.sessionsByHash[keyHash] = s
		c.sessionsByID[sid] = s
		newSessionKey = plainKey
		c.log.Info("session_created", "session", sid)
	} else {
		var err error
		s, err = c.lookupSessionLocked(req.SessionKey, now)
		if err != nil {
			return nil, err
		}
		s.lastUsedAt = now
	}

	// Subtract only pairs covered by live grants that satisfy each pair's
	// effective lifetime and refreshability (O(1) per pair via grantIndex).
	var missing []pairWithSpec
	coveringGrants := make([]*grantState, 0, len(specs))
	for _, ps := range specs {
		if cg := c.findCoveringGrantLocked(s, ps.pair, ps.spec, now); cg != nil {
			coveringGrants = append(coveringGrants, cg)
		} else {
			missing = append(missing, ps)
		}
	}

	if len(missing) == 0 {
		minRank := 2
		allRefresh := true
		var earliestEnd time.Time
		for _, cg := range coveringGrants {
			if r := lifetimeRank(cg.lifetime); r < minRank {
				minRank = r
			}
			if !cg.refreshable {
				allRefresh = false
			}
			end := effectiveGrantEnd(cg)
			if earliestEnd.IsZero() || end.Before(earliestEnd) {
				earliestEnd = end
			}
		}
		return &RequestAccessResult{
			AlreadyGranted: true,
			SessionKey:     newSessionKey,
			SessionID:      s.id,
			Status:         RequestApproved,
			Pairs:          canonicalPairs,
			Lifetime:       rankToLifetime(minRank),
			Refresh:        allRefresh,
			ExpiresAt:      earliestEnd,
		}, nil
	}

	// Split missing pairs into approval:none (auto-granted immediately, grouped
	// by effective spec) and pairs that require Pocket ID approval (§6a).
	var autoSpecs, approvalSpecs []pairWithSpec
	for _, ps := range missing {
		if c.isAutoApprovedPair(ps.pair) {
			autoSpecs = append(autoSpecs, ps)
		} else {
			approvalSpecs = append(approvalSpecs, ps)
		}
	}

	var (
		autoGrantID      string
		autoExpiresAt    time.Time
		autoGrantedPairs []grants.Pair
		autoLabel        string
		autoRefresh      bool
	)
	if len(autoSpecs) > 0 {
		buckets := groupBySpec(autoSpecs)
		autoRefresh = true
		for _, bucket := range buckets {
			gid, idErr := generateRandomID("gr_")
			if idErr != nil {
				return nil, idErr
			}
			gExp := now.Add(bucket.spec.accessDur)
			var leaseEnd time.Time
			switch bucket.spec.scopeLifetime {
			case "3d":
				leaseEnd = now.Add(72 * time.Hour)
				gExp = leaseEnd
			case "7d":
				leaseEnd = now.Add(168 * time.Hour)
				gExp = leaseEnd
			}
			var refreshWindowEnd time.Time
			if bucket.spec.refresh {
				refreshWindowEnd = gExp.Add(c.cfg.Lifetimes.RefreshWindow.Std())
			} else {
				autoRefresh = false
			}
			g := &grantState{
				id:               gid,
				sessionID:        s.id,
				approvedBy:       "policy:none",
				pairs:            append([]grants.Pair(nil), bucket.pairs...),
				lifetime:         bucket.spec.lifetimeLabel,
				accessDuration:   bucket.spec.accessDur,
				approvedAt:       now,
				expiresAt:        gExp,
				leaseEnd:         leaseEnd,
				refreshable:      bucket.spec.refresh,
				refreshWindowEnd: refreshWindowEnd,
				autoApproved:     true,
			}
			s.grants[gid] = g
			s.grantOrder = append(s.grantOrder, gid)
			c.indexGrantLocked(s, g)
			if autoGrantID == "" {
				autoGrantID = gid
				autoLabel = bucket.spec.lifetimeLabel
			}
			if autoExpiresAt.IsZero() || gExp.Before(autoExpiresAt) {
				autoExpiresAt = gExp
			}
			autoGrantedPairs = append(autoGrantedPairs, bucket.pairs...)
			c.log.Info("grant_auto_approved",
				"session", s.id,
				"grant", gid,
				"pairs", formatPairList(bucket.pairs),
				"lifetime", bucket.spec.lifetimeLabel,
				"refresh", bucket.spec.refresh,
				"expires_at", gExp.Format(time.RFC3339),
			)
		}
	}

	if len(approvalSpecs) == 0 {
		return &RequestAccessResult{
			GrantedImmediately: true,
			GrantID:            autoGrantID,
			SessionKey:         newSessionKey,
			SessionID:          s.id,
			Status:             RequestApproved,
			Pairs:              autoGrantedPairs,
			AutoGrantedPairs:   autoGrantedPairs,
			Lifetime:           autoLabel,
			Refresh:            autoRefresh,
			ExpiresAt:          autoExpiresAt,
		}, nil
	}

	approvalPairs := make([]grants.Pair, len(approvalSpecs))
	anyRefresh := false
	reqScopeLifetime := "default"
	displayLifetime := approvalSpecs[0].spec.lifetimeLabel
	for i, ps := range approvalSpecs {
		approvalPairs[i] = ps.pair
		if ps.spec.refresh {
			anyRefresh = true
		}
		if lifetimeRank(ps.spec.scopeLifetime) > lifetimeRank(reqScopeLifetime) {
			reqScopeLifetime = ps.spec.scopeLifetime
		}
		if ps.spec.lifetimeLabel != displayLifetime {
			displayLifetime = reqScopeLifetime
		}
	}

	scopes, err := grants.ScopesForRequest(approvalPairs, reqScopeLifetime, anyRefresh)
	if err != nil {
		return nil, err
	}

	reqID, err := generateRandomID("")
	if err != nil {
		return nil, err
	}

	privateRead := false
	for _, p := range approvalPairs {
		if p.Permission == "github:read" {
			privateRead = true
			break
		}
	}

	expiresAt := now.Add(requestExpiryDuration)
	pr := &pendingRequest{
		id:          reqID,
		sessionID:   s.id,
		pairs:       approvalPairs,
		pairSpecs:   approvalSpecs,
		scopes:      scopes,
		lifetime:    displayLifetime,
		refresh:     anyRefresh,
		privateRead: privateRead,
		createdAt:   now,
		expiresAt:   expiresAt,
		state:       RequestPending,
		done:        make(chan struct{}),
	}
	// Gateway-owned 15-minute expiry timer (§5.2 step 8).
	pr.expiryTimer = time.AfterFunc(requestExpiryDuration, func() {
		c.mu.Lock()
		c.expirePendingIfDueLocked(pr, c.now().UTC())
		c.mu.Unlock()
	})

	s.pending[reqID] = pr
	s.pendingOrd = append(s.pendingOrd, reqID)
	c.pendingByID[reqID] = pr

	approveURL := c.cfg.StatusPage.EffectiveBaseURL() + "/approve/" + reqID

	c.log.Info("request_created",
		"session", s.id,
		"request", reqID,
		"pairs", formatPairList(approvalPairs),
		"lifetime", displayLifetime,
		"refresh", anyRefresh,
		"expires_at", expiresAt.Format(time.RFC3339),
	)

	return &RequestAccessResult{
		SessionKey:       newSessionKey,
		SessionID:        s.id,
		RequestID:        reqID,
		ApproveURL:       approveURL,
		Status:           RequestPending,
		Pairs:            approvalPairs,
		AutoGrantedPairs: autoGrantedPairs,
		Lifetime:         displayLifetime,
		Refresh:          anyRefresh,
		ExpiresAt:        expiresAt,
	}, nil
}

type specBucket struct {
	spec  pairGrantSpec
	pairs []grants.Pair
}

func groupBySpec(items []pairWithSpec) []specBucket {
	var buckets []specBucket
	idxBySpec := make(map[pairGrantSpec]int, len(items))
	for _, item := range items {
		if idx, ok := idxBySpec[item.spec]; ok {
			buckets[idx].pairs = append(buckets[idx].pairs, item.pair)
		} else {
			idxBySpec[item.spec] = len(buckets)
			buckets = append(buckets, specBucket{
				spec:  item.spec,
				pairs: []grants.Pair{item.pair},
			})
		}
	}
	return buckets
}

func (c *memoryCore) ApprovePageView(_ context.Context, requestID string) (*ApprovePageView, error) {
	now := c.now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()

	pr, ok := c.pendingByID[requestID]
	if !ok {
		return nil, ErrRequestNotFound
	}
	c.expirePendingIfDueLocked(pr, now)

	return &ApprovePageView{
		Instance:     c.cfg.Instance,
		RequestID:    pr.id,
		ShortID:      shortID(pr.id),
		State:        pr.state,
		Reason:       pr.reason,
		SessionID:    pr.sessionID,
		SessionShort: shortID(pr.sessionID),
		Pairs:        append([]grants.Pair(nil), pr.pairs...),
		Lifetime:     pr.lifetime,
		Refresh:      pr.refresh,
		PrivateRead:  pr.privateRead,
		CreatedAt:    pr.createdAt,
		ExpiresAt:    pr.expiresAt,
		ExpiresIn:    max(0, pr.expiresAt.Sub(now)),
	}, nil
}

// StartApproval creates a PAR at Pocket ID at the moment an authorized approver
// clicks Approve on `/approve/<request_id>`, binding PKCE S256, state, and the
// signed-in approver's identity & verified UI-login groups to the open request
// (§5.2 step 5, §6a).
func (c *memoryCore) StartApproval(ctx context.Context, requestID, redirectURI, actorSub string, actorGroups []string) (string, error) {
	now := c.now().UTC()
	c.mu.Lock()
	pr, ok := c.pendingByID[requestID]
	if !ok {
		c.mu.Unlock()
		return "", ErrRequestNotFound
	}
	c.expirePendingIfDueLocked(pr, now)
	if pr.state != RequestPending {
		c.mu.Unlock()
		return "", ErrRequestNotPending
	}
	if !c.canApproveAllPairs(actorSub, actorGroups, pr.pairs) {
		c.mu.Unlock()
		c.log.Warn("approval_start_denied", "request", requestID, "actor", actorSub)
		return "", ErrNotAuthorized
	}
	scopes := append([]string(nil), pr.scopes...)
	expiresAt := pr.expiresAt
	c.mu.Unlock()

	verifier, challenge, err := idp.GeneratePKCE()
	if err != nil {
		return "", err
	}
	state, err := generateRandomState()
	if err != nil {
		return "", err
	}
	nonce, err := generateRandomState()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = c.cfg.StatusPage.EffectiveBaseURL() + "/callback"
	}
	startedAt := c.now().UTC()

	authURL, err := c.oidc.StartApproval(ctx, idp.ApprovalStartInput{
		RedirectURI:   redirectURI,
		Scopes:        scopes,
		State:         state,
		Nonce:         nonce,
		CodeChallenge: challenge,
	})
	if err != nil {
		c.log.Warn("par_failed", "request", requestID, "code", "upstream_error")
		return "", fmt.Errorf("%w: start approval", ErrUpstreamError)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	pr, ok = c.pendingByID[requestID]
	if !ok {
		return "", ErrRequestNotFound
	}
	c.expirePendingIfDueLocked(pr, c.now().UTC())
	if pr.state != RequestPending {
		return "", ErrRequestNotPending
	}
	// Replace any previous unused OAuth state for this request.
	if pr.activeState != "" {
		delete(c.oauthStates, pr.activeState)
	}
	pr.activeState = state
	c.oauthStates[state] = &oauthFlowState{
		requestID:    pr.id,
		codeVerifier: verifier,
		nonce:        nonce,
		redirectURI:  redirectURI,
		actorSub:     actorSub,
		actorGroups:  append([]string(nil), actorGroups...),
		startedAt:    startedAt,
		expiresAt:    expiresAt,
	}

	return authURL, nil
}

// DeclineRequest ends a pending request immediately and wakes access_status
// with status "declined", requiring actorSub/actorGroups to be authorized for
// every pair in the request (§5.2 step 4, §6a).
func (c *memoryCore) DeclineRequest(_ context.Context, requestID, actorSub string, actorGroups []string) error {
	now := c.now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()

	pr, ok := c.pendingByID[requestID]
	if !ok {
		return ErrRequestNotFound
	}
	c.expirePendingIfDueLocked(pr, now)
	if pr.state != RequestPending {
		return ErrRequestNotPending
	}
	if !c.canApproveAllPairs(actorSub, actorGroups, pr.pairs) {
		c.log.Warn("approval_decline_denied", "request", requestID, "actor", actorSub)
		return ErrNotAuthorized
	}
	c.markPendingTerminalLocked(pr, RequestDeclined, "request_declined", now)

	c.log.Info("request_declined", "session", pr.sessionID, "request", pr.id, "actor", actorSub)
	return nil
}

// CompleteApproval handles Pocket ID's redirect to `/callback`: validates and
// consumes state, exchanges the authorization code with client secret + PKCE
// verifier, introspects the access token with all §5.2 step 6 checks, verifies
// server-side that the approving Pocket ID subject matches the logged-in user
// who clicked Approve and is authorized (with their verified UI-login groups)
// for every pair in the request (§6a, §10b), and stores the grant(s) in memory.
func (c *memoryCore) CompleteApproval(ctx context.Context, state, code, oauthErr, _ string) (*CompleteApprovalResult, error) {
	if state == "" {
		return nil, ErrInvalidState
	}

	now := c.now().UTC()
	c.mu.Lock()
	flow, ok := c.oauthStates[state]
	if ok {
		delete(c.oauthStates, state) // single-use state
	}
	if !ok {
		c.mu.Unlock()
		return nil, ErrInvalidState
	}
	pr, ok := c.pendingByID[flow.requestID]
	if !ok {
		c.mu.Unlock()
		return nil, ErrRequestNotFound
	}
	if pr.activeState == state {
		pr.activeState = ""
	}
	c.expirePendingIfDueLocked(pr, now)
	if pr.state != RequestPending {
		res := &CompleteApprovalResult{
			RequestID: pr.id,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    pr.reason,
		}
		c.mu.Unlock()
		return res, ErrRequestNotPending
	}

	if oauthErr != "" {
		reason := "approval_failed"
		logCode := "provider_error"
		if oauthErr == "access_denied" {
			reason = "request_declined"
			logCode = "access_denied"
		}
		c.markPendingTerminalLocked(pr, RequestDeclined, reason, now)
		c.log.Info("request_declined", "session", pr.sessionID, "request", pr.id, "code", logCode)
		res := &CompleteApprovalResult{
			RequestID: pr.id,
			Status:    RequestDeclined,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    pr.reason,
		}
		c.mu.Unlock()
		return res, nil
	}

	scopes := append([]string(nil), pr.scopes...)
	sessionID := pr.sessionID
	reqID := pr.id
	c.mu.Unlock()

	if code == "" {
		return nil, errors.New("missing authorization code")
	}

	approved, err := c.oidc.CompleteApproval(ctx, idp.ApprovalCompleteInput{
		Code:           code,
		RedirectURI:    flow.redirectURI,
		CodeVerifier:   flow.codeVerifier,
		ExpectedScopes: scopes,
		ExpectedNonce:  flow.nonce,
		AuthStartedAt:  flow.startedAt,
	})

	c.mu.Lock()
	defer c.mu.Unlock()

	now = c.now().UTC()
	pr, ok = c.pendingByID[reqID]
	if !ok {
		if approved != nil && approved.AccessToken != "" {
			c.oidc.InvalidateToken(approved.AccessToken)
		}
		return nil, ErrRequestNotFound
	}
	if pr.state != RequestPending {
		if approved != nil && approved.AccessToken != "" {
			c.oidc.InvalidateToken(approved.AccessToken)
		}
		return nil, ErrRequestNotPending
	}
	s, ok := c.sessionsByID[sessionID]
	if !ok {
		if approved != nil && approved.AccessToken != "" {
			c.oidc.InvalidateToken(approved.AccessToken)
		}
		c.markPendingTerminalLocked(pr, RequestExpired, "session_ended", now)
		return nil, ErrInvalidSession
	}

	if err != nil {
		reason := "token_exchange_failed"
		switch {
		case errors.Is(err, idp.ErrStaleAuthTime):
			reason = "stale_auth_time"
			c.log.Warn("token_exchange_failed", "session", sessionID, "request", reqID, "code", reason)
		case errors.Is(err, idp.ErrAuthContextRejected):
			reason = "auth_context_rejected"
			c.log.Warn("token_exchange_failed", "session", sessionID, "request", reqID, "code", reason)
		case errors.Is(err, idp.ErrIntrospectionFailed):
			reason = "introspection_failed"
			c.log.Warn("introspection_failed", "session", sessionID, "request", reqID, "code", reason)
		default:
			c.log.Warn("token_exchange_failed", "session", sessionID, "request", reqID, "code", reason)
		}
		c.markPendingTerminalLocked(pr, RequestExpired, reason, now)
		return &CompleteApprovalResult{
			RequestID: reqID,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    pr.reason,
		}, fmt.Errorf("%w: %s", ErrUpstreamError, reason)
	}

	// Re-check server-side after IdP callback: require the approving subject
	// to match the logged-in UI user who clicked Approve, and enforce per-pair
	// authorization using verified groups (prefer fresh groups from the approval
	// token when present; otherwise use the UI login groups).
	approverGroups := flow.actorGroups
	if approved.Groups != nil {
		approverGroups = approved.Groups
	}
	if approved.Sub == "" || approved.Sub != flow.actorSub || !c.canApproveAllPairs(approved.Sub, approverGroups, pr.pairs) {
		if approved.AccessToken != "" {
			c.oidc.InvalidateToken(approved.AccessToken)
		}
		c.log.Warn("approval_unauthorized_subject",
			"session", sessionID,
			"request", reqID,
			"sub", approved.Sub,
		)
		return &CompleteApprovalResult{
			RequestID: reqID,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    "not_authorized",
		}, ErrNotAuthorized
	}

	buckets := groupBySpec(pr.pairSpecs)
	if len(buckets) == 0 {
		buckets = []specBucket{{
			spec: pairGrantSpec{
				accessDur:     c.cfg.Lifetimes.Access.Std(),
				scopeLifetime: pr.lifetime,
				lifetimeLabel: pr.lifetime,
				refresh:       pr.refresh,
			},
			pairs: append([]grants.Pair(nil), pr.pairs...),
		}}
	}

	var firstGrantID string
	var earliestExp time.Time
	for _, bucket := range buckets {
		grantID, idErr := generateRandomID("gr_")
		if idErr != nil {
			c.markPendingTerminalLocked(pr, RequestExpired, "internal_error", now)
			return nil, idErr
		}
		expiresAt := now.Add(bucket.spec.accessDur)
		if approved.ProviderBacked && !approved.ExpiresAt.IsZero() && approved.ExpiresAt.Before(expiresAt) {
			expiresAt = approved.ExpiresAt
		}
		// leaseEnd is set ONLY for explicit 3d/7d leases; default/custom grants
		// leave it zero so non-lease grants are never auto-refreshed (§5.3).
		var leaseEnd time.Time
		switch bucket.spec.scopeLifetime {
		case "3d":
			leaseEnd = now.Add(72 * time.Hour)
		case "7d":
			leaseEnd = now.Add(168 * time.Hour)
		}
		var refreshWindowEnd time.Time
		if bucket.spec.refresh {
			refreshWindowEnd = expiresAt.Add(c.cfg.Lifetimes.RefreshWindow.Std())
		}

		g := &grantState{
			id:               grantID,
			sessionID:        sessionID,
			approvedBy:       approved.Sub,
			pairs:            append([]grants.Pair(nil), bucket.pairs...),
			scopes:           append([]string(nil), pr.scopes...),
			lifetime:         bucket.spec.lifetimeLabel,
			accessDuration:   bucket.spec.accessDur,
			approvedAt:       now,
			expiresAt:        expiresAt,
			leaseEnd:         leaseEnd,
			refreshable:      bucket.spec.refresh,
			refreshWindowEnd: refreshWindowEnd,
			gatewayManaged:   !approved.ProviderBacked,
			accessToken:      approved.AccessToken,
			refreshToken:     approved.RefreshToken,
			tokenGen:         1,
		}
		s.grants[grantID] = g
		s.grantOrder = append(s.grantOrder, grantID)
		c.indexGrantLocked(s, g)
		c.scheduleLeaseRefreshLocked(g, now)
		if firstGrantID == "" {
			firstGrantID = grantID
		}
		if earliestExp.IsZero() || expiresAt.Before(earliestExp) {
			earliestExp = expiresAt
		}
		c.log.Info("grant_approved",
			"session", sessionID,
			"grant", grantID,
			"request", reqID,
			"approver", approved.Sub,
			"pairs", formatPairList(bucket.pairs),
			"lifetime", bucket.spec.lifetimeLabel,
			"expires_at", expiresAt.Format(time.RFC3339),
		)
	}

	s.lastUsedAt = now
	c.markPendingTerminalLocked(pr, RequestApproved, "", now)

	return &CompleteApprovalResult{
		RequestID: reqID,
		Status:    RequestApproved,
		GrantID:   firstGrantID,
		Pairs:     append([]grants.Pair(nil), pr.pairs...),
		ExpiresAt: earliestExp,
	}, nil
}

func (c *memoryCore) AccessStatus(ctx context.Context, req AccessStatusInput) (*AccessStatusResult, error) {
	if req.RequestID == "" {
		return nil, ErrRequestNotFound
	}
	waitSec := req.WaitSeconds
	if waitSec < 0 {
		waitSec = 0
	}
	if waitSec > maxWaitSeconds {
		waitSec = maxWaitSeconds
	}

	now := c.now().UTC()
	c.mu.Lock()
	s, err := c.lookupSessionLocked(req.SessionKey, now)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	pr, ok := s.pending[req.RequestID]
	if !ok {
		c.mu.Unlock()
		return nil, ErrRequestNotFound
	}
	c.expirePendingIfDueLocked(pr, now)
	s.lastUsedAt = now
	doneCh := pr.done
	state := pr.state
	res := &AccessStatusResult{
		RequestID: pr.id,
		Status:    state,
		Pairs:     append([]grants.Pair(nil), pr.pairs...),
		ExpiresAt: pr.expiresAt,
		Reason:    pr.reason,
	}
	if state != RequestPending || waitSec == 0 {
		c.mu.Unlock()
		return res, nil
	}
	if s.activePolls >= maxPollsPerSession {
		c.mu.Unlock()
		return nil, ErrTooManyPolls
	}
	s.activePolls++
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		s.activePolls--
		c.mu.Unlock()
	}()

	timer := time.NewTimer(time.Duration(waitSec) * time.Second)
	defer timer.Stop()

	select {
	case <-doneCh:
	case <-timer.C:
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-c.baseCtx.Done():
		return nil, c.baseCtx.Err()
	}

	c.mu.Lock()
	c.expirePendingIfDueLocked(pr, c.now().UTC())
	res.Status = pr.state
	res.Reason = pr.reason
	c.mu.Unlock()
	return res, nil
}

// RefreshAccess refreshes all refreshable grants in the session that are within
// their refresh window, using single-flight per grant and atomic token swap (§5.3).
func (c *memoryCore) RefreshAccess(ctx context.Context, sessionKey string) (*RefreshAccessResult, error) {
	now := c.now().UTC()
	c.mu.Lock()
	s, err := c.lookupSessionLocked(sessionKey, now)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	s.lastUsedAt = now

	var targets []*grantState
	for _, gid := range s.grantOrder {
		g, ok := s.grants[gid]
		if !ok || g.revoked || g.renewalFailed {
			continue
		}
		if g.refreshable && now.Before(g.refreshWindowEnd) && (g.autoApproved || g.gatewayManaged || g.refreshToken != "") {
			targets = append(targets, g)
		}
	}
	c.mu.Unlock()

	if len(targets) == 0 {
		return nil, ErrGrantNotRefreshable
	}

	var refreshed []*grantState
	var lastErr error
	for _, g := range targets {
		if err := c.refreshGrantSingleFlight(ctx, g); err != nil {
			lastErr = err
			continue
		}
		refreshed = append(refreshed, g)
	}
	if len(refreshed) == 0 && lastErr != nil {
		return nil, lastErr
	}

	c.mu.Lock()
	views := make([]GrantView, 0, len(refreshed))
	for _, g := range refreshed {
		views = append(views, grantToView(g))
	}
	c.mu.Unlock()

	return &RefreshAccessResult{
		RefreshedCount: len(views),
		Grants:         views,
	}, nil
}

// refreshGrantSingleFlight ensures at most one refresh is in flight per grant
// at any time, detaches upstream token rotation from caller cancellation, and
// persists rotated refresh tokens atomically before introspection (§5.3).
func (c *memoryCore) refreshGrantSingleFlight(ctx context.Context, g *grantState) error {
	c.mu.Lock()
	if g.revoked || g.renewalFailed {
		c.mu.Unlock()
		return ErrGrantNotFound
	}
	now := c.now().UTC()
	if g.autoApproved || g.gatewayManaged {
		canRefresh := (g.refreshable && now.Before(g.refreshWindowEnd)) ||
			(!g.leaseEnd.IsZero() && now.Before(g.leaseEnd))
		if !canRefresh {
			c.mu.Unlock()
			return ErrGrantNotRefreshable
		}
		dur := g.accessDuration
		if dur <= 0 {
			dur = c.cfg.Lifetimes.Access.Std()
		}
		newExpires := now.Add(dur)
		if g.autoApproved && !g.leaseEnd.IsZero() && g.leaseEnd.After(newExpires) {
			newExpires = g.leaseEnd
		}
		if g.gatewayManaged && !g.refreshable && !g.leaseEnd.IsZero() && g.leaseEnd.Before(newExpires) {
			newExpires = g.leaseEnd
		}
		g.expiresAt = newExpires
		g.tokenGen++
		g.lastRefreshAttempt = now
		if g.refreshable {
			g.refreshWindowEnd = newExpires.Add(c.cfg.Lifetimes.RefreshWindow.Std())
		}
		if g.gatewayManaged {
			c.scheduleLeaseRefreshLocked(g, now)
			c.log.Info("grant_refreshed",
				"session", g.sessionID,
				"grant", g.id,
				"expires_at", g.expiresAt.Format(time.RFC3339),
			)
		}
		c.mu.Unlock()
		return nil
	}

	canRefresh := (g.refreshable && now.Before(g.refreshWindowEnd)) ||
		(!g.leaseEnd.IsZero() && now.Before(g.leaseEnd))
	if !canRefresh || g.refreshToken == "" {
		c.mu.Unlock()
		return ErrGrantNotRefreshable
	}

	if g.inFlight == nil {
		flight := &refreshFlight{done: make(chan struct{})}
		g.inFlight = flight
		g.lastRefreshAttempt = now
		oldAccess := g.accessToken
		oldRefresh := g.refreshToken
		scopes := append([]string(nil), g.scopes...)
		approvedBy := g.approvedBy
		sessionID := g.sessionID
		grantID := g.id

		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.executeRefreshFlight(g, flight, oldAccess, oldRefresh, scopes, approvedBy, sessionID, grantID)
		}()
	}
	flight := g.inFlight
	c.mu.Unlock()

	select {
	case <-flight.done:
		return flight.err
	case <-ctx.Done():
		return ctx.Err()
	case <-c.baseCtx.Done():
		return c.baseCtx.Err()
	}
}

func (c *memoryCore) executeRefreshFlight(
	g *grantState,
	flight *refreshFlight,
	oldAccess, oldRefresh string,
	scopes []string,
	approvedBy, sessionID, grantID string,
) {
	upstreamCtx, cancel := context.WithTimeout(c.baseCtx, upstreamRefreshTimeout)
	defer cancel()

	tok, err := c.oidc.RefreshTokenOnly(upstreamCtx, oldRefresh, scopes)
	if err != nil {
		code := "upstream_error"
		if errors.Is(err, idp.ErrInvalidGrant) {
			code = "invalid_grant"
		}
		c.log.Warn("grant_refresh_failed", "session", sessionID, "grant", grantID, "code", code)
		c.mu.Lock()
		flight.err = fmt.Errorf("%w: %w", ErrRefreshFailed, err)
		g.inFlight = nil
		close(flight.done)
		c.mu.Unlock()
		return
	}

	// Atomically persist rotated tokens immediately so a transient introspection
	// failure or caller disconnect NEVER loses Pocket ID's rotated refresh token.
	c.mu.Lock()
	if g.revoked {
		c.oidc.InvalidateToken(tok.AccessToken)
		flight.err = ErrGrantNotFound
		g.inFlight = nil
		close(flight.done)
		c.mu.Unlock()
		return
	}
	c.oidc.InvalidateToken(oldAccess)
	g.accessToken = tok.AccessToken
	if tok.RefreshToken != "" {
		g.refreshToken = tok.RefreshToken
	}
	g.tokenGen++
	g.introspectPending = true
	newAccess := g.accessToken
	c.mu.Unlock()

	info, introspectErr := c.oidc.Introspect(upstreamCtx, newAccess, scopes)
	if introspectErr == nil && approvedBy != "" && info.Sub != approvedBy {
		introspectErr = fmt.Errorf("%w: subject mismatch", idp.ErrInvalidGrant)
	}

	c.mu.Lock()
	defer func() {
		g.inFlight = nil
		close(flight.done)
		c.mu.Unlock()
	}()

	if introspectErr != nil {
		code := "introspection_failed"
		if errors.Is(introspectErr, idp.ErrInvalidGrant) {
			code = "invalid_grant"
		}
		c.log.Warn("grant_refresh_introspect_failed", "session", sessionID, "grant", grantID, "code", code)
		flight.err = fmt.Errorf("%w: %w", ErrRefreshFailed, introspectErr)
		return
	}
	if g.revoked {
		c.oidc.InvalidateToken(newAccess)
		flight.err = ErrGrantNotFound
		return
	}

	now := c.now().UTC()
	c.applyVerifiedGrantExpiryLocked(g, info.ExpiresAt, now)

	c.log.Info("grant_refreshed",
		"session", sessionID,
		"grant", grantID,
		"expires_at", g.expiresAt.Format(time.RFC3339),
	)
}

func (c *memoryCore) ReleaseAccess(_ context.Context, sessionKey string) error {
	now := c.now().UTC()
	c.mu.Lock()
	s, err := c.lookupSessionLocked(sessionKey, now)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	grantCount := len(s.grants)
	c.cancelSessionPendingLocked(s, "released by agent")
	c.dropSessionTokensLocked(s)
	s.lastUsedAt = now
	sid := s.id
	c.mu.Unlock()

	c.log.Info("access_released", "session", sid, "grants_released", grantCount)
	return nil
}

func (c *memoryCore) Authorize(ctx context.Context, sessionKey string, pair grants.Pair) (*AuthorizationResult, error) {
	now := c.now().UTC()
	c.mu.Lock()
	s, err := c.lookupSessionLocked(sessionKey, now)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	s.lastUsedAt = now

	matched := c.findLiveGrantForPairLocked(s, pair, now)
	if matched == nil {
		for _, pr := range s.pending {
			c.expirePendingIfDueLocked(pr, now)
			for _, p := range pr.pairs {
				if grants.Covers(p, pair) {
					switch pr.state {
					case RequestExpired:
						c.mu.Unlock()
						return nil, fmt.Errorf("%w: missing %s", ErrRequestExpired, pair.String())
					case RequestDeclined:
						c.mu.Unlock()
						return nil, fmt.Errorf("%w: missing %s", ErrRequestDeclined, pair.String())
					}
				}
			}
		}
		c.mu.Unlock()
		return nil, fmt.Errorf("%w: missing %s", ErrAccessDenied, pair.String())
	}

	if matched.autoApproved {
		grantID := matched.id
		sessionID := matched.sessionID
		expiresAt := matched.expiresAt
		matched.lastUsedAt = now
		c.mu.Unlock()
		return &AuthorizationResult{
			SessionID: sessionID,
			GrantID:   grantID,
			ExpiresAt: expiresAt,
		}, nil
	}

	// Only 3d/7d lease grants (non-zero leaseEnd) auto-refresh near expiry using
	// a bounded fraction of their access lifetime (#12).
	margin := renewalMargin(matched.accessDuration)
	needsAutoRefresh := !matched.leaseEnd.IsZero() &&
		now.Before(matched.leaseEnd) &&
		!now.Before(matched.expiresAt.Add(-margin))
	c.mu.Unlock()

	if needsAutoRefresh {
		if err := c.refreshGrantSingleFlight(ctx, matched); err != nil {
			// Only authoritative invalidation marks the grant dead; waiter
			// cancellation or transient errors must not kill a live/recoverable grant (#10).
			if errors.Is(err, idp.ErrInvalidGrant) {
				c.mu.Lock()
				if !matched.revoked {
					matched.renewalFailed = true
					c.stopGrantTimersLocked(matched)
				}
				c.mu.Unlock()
			}
			return nil, fmt.Errorf("%w: auto-refresh failed", ErrAccessDenied)
		}
	}

	c.mu.Lock()
	liveSess, sessOK := c.sessionsByID[matched.sessionID]
	liveGrant, grantOK := (*grantState)(nil), false
	if sessOK {
		liveGrant, grantOK = liveSess.grants[matched.id]
	}
	if !sessOK || !grantOK || liveGrant != matched || !c.isGrantLiveLocked(matched, c.now().UTC()) {
		c.mu.Unlock()
		return nil, ErrAccessDenied
	}
	if matched.gatewayManaged {
		now = c.now().UTC()
		matched.lastUsedAt = now
		res := &AuthorizationResult{
			SessionID: matched.sessionID,
			GrantID:   matched.id,
			ExpiresAt: matched.expiresAt,
		}
		c.mu.Unlock()
		return res, nil
	}
	token := matched.accessToken
	scopes := append([]string(nil), matched.scopes...)
	approvedBy := matched.approvedBy
	snapGen := matched.tokenGen
	grantID := matched.id
	sessionID := matched.sessionID
	c.mu.Unlock()

	info, err := c.oidc.Introspect(ctx, token, scopes)
	if err != nil {
		c.log.Warn("introspection_failed", "session", sessionID, "grant", grantID, "code", "introspection_failed")
		return nil, fmt.Errorf("%w: introspection failed", ErrAccessDenied)
	}
	if approvedBy != "" && info.Sub != approvedBy {
		c.log.Warn("introspection_failed", "session", sessionID, "grant", grantID, "code", "sub_mismatch")
		return nil, fmt.Errorf("%w: introspection failed", ErrAccessDenied)
	}

	// Re-validate session membership, grant liveness, token generation, and local
	// expiry under the lock after awaiting introspection so a concurrent revoke
	// or expiry can never return authorization success (#9).
	c.mu.Lock()
	defer c.mu.Unlock()
	now = c.now().UTC()
	liveSess, sessOK = c.sessionsByID[sessionID]
	if !sessOK {
		return nil, ErrAccessDenied
	}
	liveGrant, grantOK = liveSess.grants[grantID]
	if !grantOK || liveGrant != matched || matched.revoked || matched.renewalFailed || matched.tokenGen != snapGen {
		return nil, ErrAccessDenied
	}
	if !now.Before(matched.expiresAt) || (!info.ExpiresAt.IsZero() && !now.Before(info.ExpiresAt)) {
		return nil, ErrAccessDenied
	}
	matched.lastUsedAt = now
	return &AuthorizationResult{
		SessionID: sessionID,
		GrantID:   grantID,
		ExpiresAt: matched.expiresAt,
	}, nil
}

func (c *memoryCore) RevokeGrant(_ context.Context, sessionID, grantID, actor string) error {
	c.mu.Lock()
	s, ok := c.sessionsByID[sessionID]
	if !ok {
		c.mu.Unlock()
		return ErrGrantNotFound
	}
	g, ok := s.grants[grantID]
	if !ok {
		c.mu.Unlock()
		return ErrGrantNotFound
	}
	c.stopGrantTimersLocked(g)
	c.unindexGrantLocked(s, g)
	if g.accessToken != "" {
		c.oidc.InvalidateToken(g.accessToken)
	}
	g.accessToken = ""
	g.refreshToken = ""
	g.tokenGen++
	g.revoked = true
	delete(s.grants, grantID)
	s.grantOrder = slices.DeleteFunc(s.grantOrder, func(id string) bool { return id == grantID })
	c.mu.Unlock()

	c.log.Info("grant_revoked", "session", sessionID, "grant", grantID, "actor", actor)
	return nil
}

func (c *memoryCore) RevokeSession(_ context.Context, sessionID, actor string) error {
	c.mu.Lock()
	s, ok := c.sessionsByID[sessionID]
	if !ok {
		c.mu.Unlock()
		return ErrGrantNotFound
	}
	c.cancelSessionPendingLocked(s, "session revoked")
	c.dropSessionTokensLocked(s)
	delete(c.sessionsByHash, s.keyHash)
	delete(c.sessionsByID, sessionID)
	c.mu.Unlock()

	c.log.Info("session_revoked", "session", sessionID, "actor", actor)
	return nil
}

func (c *memoryCore) RevokeAll(_ context.Context, actor string) int {
	c.mu.Lock()
	count := len(c.sessionsByID)
	for sid, s := range c.sessionsByID {
		c.cancelSessionPendingLocked(s, "all sessions revoked")
		c.dropSessionTokensLocked(s)
		delete(c.sessionsByHash, s.keyHash)
		delete(c.sessionsByID, sid)
	}
	c.oauthStates = make(map[string]*oauthFlowState)
	c.mu.Unlock()

	c.log.Info("all_revoked", "sessions_revoked", count, "actor", actor)
	return count
}

func (c *memoryCore) StatusSnapshot(_ context.Context) (*StatusSnapshot, error) {
	now := c.now().UTC()
	c.mu.Lock()
	c.pruneAllLocked(now)

	sessions := make([]SessionView, 0, len(c.sessionsByID))
	for _, s := range c.sessionsByID {
		sv := SessionView{
			ID:         s.id,
			ShortID:    shortID(s.id),
			CreatedAt:  s.createdAt,
			LastUsedAt: s.lastUsedAt,
			IdleFor:    max(0, now.Sub(s.lastUsedAt)),
		}
		for _, gid := range s.grantOrder {
			if g, ok := s.grants[gid]; ok && !g.revoked && !g.renewalFailed {
				sv.Grants = append(sv.Grants, grantToView(g))
			}
		}
		sessions = append(sessions, sv)
	}
	c.mu.Unlock()

	slices.SortFunc(sessions, func(a, b SessionView) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})

	return &StatusSnapshot{
		Instance:    c.cfg.Instance,
		GeneratedAt: now,
		Sessions:    sessions,
		Credentials: c.cfg.CredentialSummaries(),
		Secrets:     c.cfg.SecretSummaries(),
		Boxes:       c.cfg.BoxSummaries(),
	}, nil
}

func grantToView(g *grantState) GrantView {
	return GrantView{
		ID:               g.id,
		Pairs:            append([]grants.Pair(nil), g.pairs...),
		Lifetime:         g.lifetime,
		ApprovedAt:       g.approvedAt,
		LastUsedAt:       g.lastUsedAt,
		ExpiresAt:        g.expiresAt,
		LeaseEnd:         g.leaseEnd,
		Refreshable:      g.refreshable,
		RefreshWindowEnd: g.refreshWindowEnd,
		AutoApproved:     g.autoApproved,
	}
}

func shortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}

func formatPairList(pairs []grants.Pair) []string {
	out := make([]string, len(pairs))
	for i, p := range pairs {
		out[i] = p.String()
	}
	return out
}
