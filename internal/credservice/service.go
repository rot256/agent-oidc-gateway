package credservice

import (
	"cmp"
	"container/list"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	sshCertificateTTL           = 15 * time.Minute
	requestExpiryDuration       = 15 * time.Minute // §5.2 step 8
	defaultTerminalRequestGrace = 5 * time.Minute
	defaultSweeperInterval      = 1 * time.Minute

	maxPairsPerRequest = 128
)

type actorIdentity struct {
	issuer  string
	subject string
}

type actorIdentityCtxKey struct{}

// WithActorIdentity attaches the verified OIDC (issuer, subject) to ctx so
// approvals, revocations, and grant refresh re-checks resolve the latest
// login-recorded username and groups keyed by (issuer, subject) (§5.4, §5.6).
func WithActorIdentity(ctx context.Context, issuer, subject string) context.Context {
	return context.WithValue(ctx, actorIdentityCtxKey{}, actorIdentity{issuer: issuer, subject: subject})
}

func actorIdentityFromContext(ctx context.Context) (actorIdentity, bool) {
	if ctx == nil {
		return actorIdentity{}, false
	}
	id, ok := ctx.Value(actorIdentityCtxKey{}).(actorIdentity)
	return id, ok && id.subject != ""
}

type userIdentity struct {
	username string
	groups   []string
}

type userIdentityStore struct {
	mu    sync.RWMutex
	users map[actorIdentity]userIdentity
}

func newUserIdentityStore() *userIdentityStore {
	return &userIdentityStore{users: make(map[actorIdentity]userIdentity)}
}

func (s *userIdentityStore) record(issuer, subject, username string, groups []string) {
	if subject == "" {
		return
	}
	s.mu.Lock()
	s.users[actorIdentity{issuer: issuer, subject: subject}] = userIdentity{username, slices.Clone(groups)}
	s.mu.Unlock()
}

func (s *userIdentityStore) recordIfAbsent(issuer, subject, username string, groups []string) {
	if subject == "" {
		return
	}
	key := actorIdentity{issuer: issuer, subject: subject}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.users[key]; !ok {
		s.users[key] = userIdentity{username, slices.Clone(groups)}
	}
}

func (s *userIdentityStore) get(issuer, subject string) (userIdentity, bool) {
	s.mu.RLock()
	user, ok := s.users[actorIdentity{issuer: issuer, subject: subject}]
	s.mu.RUnlock()
	user.groups = slices.Clone(user.groups)
	return user, ok
}

type memoryCore struct {
	cfg          *config.Config
	reloadStatus ReloadStatus

	catalog         *grants.Catalog
	log             *auditlog.Logger
	now             func() time.Time
	sweeperInterval time.Duration
	terminalGrace   time.Duration
	sshCASigner     ssh.Signer
	signingSigner   ssh.Signer
	signingPubKey   string
	userIdentities  *userIdentityStore
	repoResolver    githubpolicy.RepoResolver
	cf              *cloudflare.Manager // nil unless cloudflare: is configured
	cfHandoff       cloudflare.Handoff
	awsVendor       *aws.Vendor

	baseCtx    context.Context
	cancelBase context.CancelFunc
	wg         sync.WaitGroup

	mu     sync.RWMutex
	closed bool

	bearers          map[[32]byte]*derivedBearer
	sessionsByID     map[string]*sessionState
	active           map[string]*sessionState
	ownTokens        map[string]*ownTokenBucket
	ownTokenBytes    int
	maxOwnTokenBytes int
	observedLeaves   map[string]observedLeaf
	terminal         list.List
	terminalByID     map[string]*list.List
	resetVersion     uint64
	identityResets   map[string]identityReset
	issuer           enroll.Issuer

	pendingByHash     map[[32]byte]*pendingRequest
	operations        map[string]*requestFence
	submissions       map[string]int
	polls             map[string]int
	admissionsChanged chan struct{}
}

type grantApproval struct {
	terms           config.ApprovalPair
	issuer, subject string
	auto            bool
}

func (g *grantState) approval() grantApproval {
	return grantApproval{
		terms:  config.ApprovalPair{Pair: g.pairs[0], MaxRedemptions: g.maxRedemptions},
		issuer: g.approverIssuer, subject: g.approverSub, auto: g.autoApproved,
	}
}

type sessionState struct {
	principal     agentpki.SealedPrincipal
	peer          enroll.Peer
	minLeafStart  time.Time
	maxLeafExpiry time.Time
	deadline      time.Time
	sshUntil      time.Time
	expiryTimer   *time.Timer

	id     string
	client string

	createdAt  time.Time
	lastUsedAt activityTime

	ctx        context.Context
	cancel     context.CancelFunc
	grants     map[string]*grantState
	grantOrder []string
	bearers    map[string]*derivedBearer
	awsUnion   *awsUnionVend

	grantIndex        map[string][]*grantState // O(1) lookup by pairIndexKey
	pending           map[[32]byte]*pendingRequest
	nextPendingExpiry time.Time
}

type pairGrantSpec struct {
	accessDur     time.Duration // zero for never
	lifetimeLabel string
	refresh       bool
}

func (s pairGrantSpec) expiry(now time.Time) time.Time {
	if s.accessDur == 0 {
		return time.Time{}
	}
	return now.Add(s.accessDur)
}

type pairWithSpec struct {
	pair               grants.Pair
	spec               pairGrantSpec
	scope              []grants.Pair
	awsSourceIP        string
	awsSourceIPs       []string
	cloudflareResource string
	maxRedemptions     int
	rawDeliverable     bool
}

func (ps pairWithSpec) approvalPair() config.ApprovalPair {
	return config.ApprovalPair{Pair: ps.pair, MaxRedemptions: ps.maxRedemptions}
}

func (g *grantState) awsSourceIP() string {
	if g != nil && g.awsLease != nil {
		return g.awsLease.SourceIP
	}
	return ""
}

type grantState struct {
	repoBindings   map[string]repoBinding
	id             string
	sessionID      string
	approvedBy     string
	approverIssuer string
	approverSub    string
	pairs          []grants.Pair
	lifetime       string
	accessDuration time.Duration
	approvedAt     time.Time
	lastUsedAt     activityTime
	refreshable    bool
	autoApproved   bool
	revoked        bool

	maxRedemptions int // Frozen approved limit. Zero denotes unlimited.
	rawRemaining   int

	awsLease           *aws.Lease
	hetznerScope       []grants.Pair
	cloudflareResource string
	cfUse              *cloudflareUse

	expiryTimer *time.Timer

	// SSH transports used to deliver signatures, closed when the grant ends.
	signDeliveries map[io.Closer]struct{}
	requestCancels map[*context.CancelFunc]struct{}

	// Cancellation context closed when this grant or its session ends/revokes (§5.4).
	ctx    context.Context
	cancel context.CancelFunc
}

type pendingRequest struct {
	identity      IdentityView
	hash          [32]byte
	principalID   string
	terminalEntry *list.Element
	identityEntry *list.Element

	repoBindings map[string]repoBinding
	id           string
	sessionID    string
	pairs        []grants.Pair
	pairSpecs    []pairWithSpec
	lifetime     string
	refresh      bool
	privateRead  bool
	createdAt    time.Time
	expiresAt    time.Time
	terminalAt   time.Time
	state        RequestState
	reason       string // terminal reason
	agentReason  string
	outcomes     []RequestPairResult
	done         chan struct{}
	expiryTimer  *time.Timer
}

func newMemoryCore(cfg *config.Config, log *auditlog.Logger, nowFn func() time.Time, sweeperInterval, terminalGrace time.Duration, userIdentities *userIdentityStore, cfOpts []cloudflare.Option, repoResolver githubpolicy.RepoResolver) *memoryCore {
	if userIdentities == nil {
		userIdentities = newUserIdentityStore()
	}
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
	sshCASigner := sshpolicy.ParseCASigner(cfg.SSH.CAKey)
	signingSigner, signingPubKey := sshpolicy.ParseSigningKey(cfg.Signing.Key)
	if repoResolver == nil {
		repoResolver = githubpolicy.NewRepoResolver(cfg.GitHub)
	}
	var cf *cloudflare.Manager
	if cfg.Cloudflare != nil {
		opts := append([]cloudflare.Option{cloudflare.WithInstance(cfg.Instance)}, cfOpts...)
		var err error
		cf, err = cloudflare.New(cfg.Cloudflare, log, opts...)
		if err != nil {
			log.Error("cloudflare_disabled", "error", err.Error())
		}
	}
	c := &memoryCore{
		repoResolver:    repoResolver,
		cfg:             cfg,
		catalog:         buildCatalog(cfg),
		log:             log,
		now:             nowFn,
		sweeperInterval: sweeperInterval,
		terminalGrace:   terminalGrace,
		sshCASigner:     sshCASigner,
		signingSigner:   signingSigner,
		signingPubKey:   signingPubKey,
		userIdentities:  userIdentities,
		cf:              cf,
		awsVendor:       aws.NewVendor(cfg.AWS, log, nowFn),
		baseCtx:         baseCtx,
		cancelBase:      cancel,

		bearers:           make(map[[32]byte]*derivedBearer),
		sessionsByID:      make(map[string]*sessionState),
		active:            make(map[string]*sessionState),
		ownTokens:         make(map[string]*ownTokenBucket),
		maxOwnTokenBytes:  maxOwnTokenTotalBytes,
		observedLeaves:    make(map[string]observedLeaf),
		terminalByID:      make(map[string]*list.List),
		identityResets:    make(map[string]identityReset),
		pendingByHash:     make(map[[32]byte]*pendingRequest),
		operations:        make(map[string]*requestFence),
		submissions:       make(map[string]int),
		polls:             make(map[string]int),
		admissionsChanged: make(chan struct{}),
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
				c.recheckGrantPoliciesLocked(nil)
				c.pruneAllLocked(c.now().UTC())
			}
			c.mu.Unlock()
		}
	}
}

func buildCatalog(cfg *config.Config) *grants.Catalog {
	cat := &grants.Catalog{
		AWSTemplates:     aws.CatalogTemplates(cfg.AWS),
		CloudflareScopes: cloudflare.CatalogScopes(cfg.Cloudflare),
		Boxes:            sshpolicy.CatalogBoxes(cfg.Boxes),
		Secrets:          secretpolicy.CatalogSecrets(cfg.Secrets),
		HetznerProjects:  hetznerpolicy.CatalogProjects(cfg.Hetzner),
	}
	for name, secret := range cfg.Secrets {
		if secret.Raw {
			if cat.RawSecrets == nil {
				cat.RawSecrets = make(map[string]struct{})
			}
			cat.RawSecrets[name] = struct{}{}
		}
	}
	return cat
}

// stop withdraws core authority before the enrollment service is locked.
// Resource cleanup is separate so it can wait for any active reload.
func (c *memoryCore) stop() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return
	}
	c.closed = true
	c.cancelBase()
	c.retireAllLocked("gateway_shutdown", c.now().UTC())
	clear(c.pendingByHash)
	c.terminal.Init()
	clear(c.terminalByID)
}

func (c *memoryCore) close() error {
	c.stop()
	c.wg.Wait()
	if c.cf != nil {
		c.cf.Close()
	}
	c.cfHandoff.Wait()
	return nil
}

// preferredGrant orders overlaps by latest expiry, then approval time and ID.
func preferredGrant(g, current *grantState) bool {
	if current == nil {
		return true
	}
	end, previous := g.expiry(), current.expiry()
	if !end.Equal(previous) {
		return end.IsZero() || (!previous.IsZero() && end.After(previous))
	}
	if !g.approvedAt.Equal(current.approvedAt) {
		return g.approvedAt.After(current.approvedAt)
	}
	return g.id < current.id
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

func (c *memoryCore) canAccessUI(username string, groups []string) bool {
	return c.cfg.CanAccessUI(username, groups)
}

func (c *memoryCore) canViewSessions(username string, groups []string) bool {
	return c.cfg.HasBuiltinPermission(config.BuiltinPermSessions, username, groups)
}

func (c *memoryCore) canRevokeAll(username string, groups []string) bool {
	return c.cfg.HasBuiltinPermission(config.BuiltinPermRevoke, username, groups)
}

func (c *memoryCore) canApprovePair(username string, groups []string, pair grants.Pair) bool {
	return c.cfg.CanApprovePair(username, groups, pair)
}

func (c *memoryCore) canApproveAllPairs(username string, groups []string, pairs []pairWithSpec) bool {
	if username == "" || len(pairs) == 0 {
		return false
	}
	for _, p := range pairs {
		if !c.cfg.CanApprove(username, groups, p.approvalPair()) {
			return false
		}
	}
	return true
}

// activityTime is updated under the core read or write lock. Keeping only
// the latest timestamp lets concurrent requests share the read lock.
type activityTime struct{ nanos atomic.Int64 }

func (a *activityTime) record(now time.Time) {
	for n := a.nanos.Load(); now.UnixNano() > n; n = a.nanos.Load() {
		if a.nanos.CompareAndSwap(n, now.UnixNano()) {
			return
		}
	}
}

func (a *activityTime) at() time.Time {
	if n := a.nanos.Load(); n != 0 {
		return time.Unix(0, n).UTC()
	}
	return time.Time{}
}

func (g *grantState) expiry() time.Time {
	base := g.approvedAt
	if g.refreshable {
		if last := g.lastUsedAt.at(); last.After(base) {
			base = last
		}
	}
	return (pairGrantSpec{accessDur: g.accessDuration}).expiry(base)
}

func (g *grantState) use(s *sessionState, now time.Time) {
	s.lastUsedAt.record(now)
	g.lastUsedAt.record(now)
}

func (c *memoryCore) isGrantLiveLocked(g *grantState, now time.Time) bool {
	end := g.expiry()
	return !g.revoked && g.ctx.Err() == nil && (end.IsZero() || now.Before(end))
}

func (c *memoryCore) stopGrantTimersLocked(g *grantState) {
	if g.expiryTimer != nil {
		g.expiryTimer.Stop()
		g.expiryTimer = nil
	}
}

func (c *memoryCore) scheduleGrantExpiryLocked(g *grantState, now time.Time) {
	if g.expiryTimer != nil {
		g.expiryTimer.Stop()
		g.expiryTimer = nil
	}
	if c.closed || g.revoked || g.expiry().IsZero() {
		return
	}
	delay := g.expiry().Sub(now)
	if delay < 0 {
		delay = 0
	}
	g.expiryTimer = time.AfterFunc(delay, func() {
		c.expireGrantContext(g)
	})
}

func (c *memoryCore) expireGrantContext(g *grantState) {
	if c.baseCtx.Err() != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || g.revoked {
		return
	}
	now := c.now().UTC()
	// Sliding uses only record activity. Re-arm a still-live grant here,
	// under the same lock as its authorizations and revocation.
	if now.Before(g.expiry()) {
		c.scheduleGrantExpiryLocked(g, now)
		return
	}
	c.revokeGrantLocked(g)
	if s := c.sessionsByID[g.sessionID]; s != nil {
		c.pruneSessionLocked(s, now)
	}
}

// recheckGrantPoliciesLocked runs on the sweeper and on approver login.
func (c *memoryCore) recheckGrantPoliciesLocked(actor *actorIdentity) {
	now := c.now().UTC()
	for _, s := range c.sessionsByID {
		for _, g := range s.grants {
			if !c.isGrantLiveLocked(g, now) {
				continue
			}
			if actor != nil && (g.autoApproved || !g.ownedBy(actor.issuer, actor.subject)) {
				continue
			}
			if !c.approvalStillAllowed(c.cfg, g.approval()) {
				c.revokeGrantLocked(g)
				c.log.Warn("grant_revoked_policy_change", "session", s.id, "grant", g.id)
			}
		}
	}
}

func (g *grantState) cancelLocked() {
	if g.cancel != nil {
		g.cancel()
	}
	for transport := range g.signDeliveries {
		_ = transport.Close()
	}
	clear(g.signDeliveries)
	for cancel := range g.requestCancels {
		(*cancel)()
	}
	clear(g.requestCancels)
}

func (c *memoryCore) revokeGrantLocked(g *grantState) {
	c.stopGrantTimersLocked(g)

	g.revoked = true
	g.cancelLocked()
	if s, ok := c.sessionsByID[g.sessionID]; ok {
		c.removeGrantBearersLocked(s, g)
		c.unindexGrantLocked(s, g)
		delete(s.grants, g.id)
		s.grantOrder = slices.DeleteFunc(s.grantOrder, func(id string) bool { return id == g.id })
	}
}

func (c *memoryCore) markPendingTerminalLocked(pr *pendingRequest, state RequestState, reason string, now time.Time) {
	if pr.expiryTimer != nil {
		pr.expiryTimer.Stop()
		pr.expiryTimer = nil
	}
	if pr.state == RequestPending {
		pr.state = state
		pr.reason = reason
		pr.terminalAt = now
		if pr.done != nil {
			close(pr.done)
		}
		if s := c.sessionsByID[pr.sessionID]; s != nil {
			delete(s.pending, pr.hash)
			if len(s.pending) == 0 {
				s.nextPendingExpiry = time.Time{}
			}
		}
		c.retainTerminalLocked(pr)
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

func wideIndexKey(p grants.Pair) (string, bool) {
	var wide grants.Pair
	var ok bool
	switch p.Target.Kind {
	case grants.TargetRepoBranch, grants.TargetRepoPR:
		wide, ok = githubpolicy.WidePair(p)
	case grants.TargetBox:
		wide, ok = sshpolicy.WidePair(p)
	case grants.TargetHetznerProject, grants.TargetHCloudDNS:
		wide, ok = hetznerpolicy.WidePair(p)
	}
	if !ok {
		return "", false
	}
	return pairIndexKey(wide), true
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
	if s.awsUnion != nil && slices.Contains(s.awsUnion.members, g) {
		s.awsUnion = nil
	}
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

func (c *memoryCore) pendingPastGraceLocked(pr *pendingRequest, now time.Time) bool {
	return pr.state != RequestPending && !pr.terminalAt.IsZero() && !now.Before(pr.terminalAt.Add(c.terminalGrace))
}

func (c *memoryCore) pruneSessionLocked(s *sessionState, now time.Time) bool {
	if now.Before(s.minLeafStart) || now.Before(c.issuer.NotBefore) || !now.Before(s.deadline) || !s.peer.CurrentEnrollment() {
		c.endSlotLocked(s, "identity_authority_expired", now)
		return false
	}
	// Prune grants whose expiry has passed.
	keptGrants := s.grantOrder[:0]
	for _, gid := range s.grantOrder {
		g, ok := s.grants[gid]
		if !ok {
			continue
		}
		if c.isGrantLiveLocked(g, now) {
			keptGrants = append(keptGrants, gid)
			continue
		}
		c.stopGrantTimersLocked(g)

		c.unindexGrantLocked(s, g)
		g.revoked = true
		g.cancelLocked()
		c.removeGrantBearersLocked(s, g)
		delete(s.grants, gid)
		c.log.Info("grant_expired", "session", s.id, "grant", g.id)
	}
	s.grantOrder = keptGrants

	c.expireSlotRequestsLocked(s, now)
	if len(s.grants) != 0 || len(s.pending) != 0 || now.Before(s.sshUntil) {
		return true
	}
	c.endSlotLocked(s, "no_active_authority", now)
	return false
}

// Find one live grant with matching evidence and scope. Coverage alone
// identifies extensions; held also requires that grant to meet all terms.
func (c *memoryCore) requestCoverageLocked(s *sessionState, ps pairWithSpec, now time.Time, repoID int64) (held, shortfall *grantState) {
	check := func(candidates []*grantState) {
		for _, g := range candidates {
			if !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, ps.pair, repoID) ||
				g.awsSourceIP() != ps.awsSourceIP || !scopeCovers(g, ps) ||
				(ps.cloudflareResource != "" && g.cloudflareResource != ps.cloudflareResource) {
				continue
			}
			if g.coversTerms(ps.spec, now) && g.coversRawBudget(ps.maxRedemptions) {
				if preferredGrant(g, held) {
					held = g
				}
			} else if preferredGrant(g, shortfall) {
				shortfall = g
			}
		}
	}
	lookup := ps.pair
	if len(ps.scope) > 0 {
		// A grant covering the whole projection must cover its first pair.
		// scopeCovers checks the rest against that same grant.
		lookup = ps.scope[0]
	}
	check(s.grantIndex[pairIndexKey(lookup)])
	if key, ok := wideIndexKey(lookup); ok {
		check(s.grantIndex[key])
	}
	return held, shortfall
}

func scopeCovers(g *grantState, ps pairWithSpec) bool {
	if ps.scope == nil {
		return slices.ContainsFunc(g.projectPairs(), func(p grants.Pair) bool { return grants.Covers(p, ps.pair) })
	}
	// A dangerous grant with no usable scope must never satisfy a request.
	return len(ps.scope) != 0 && !slices.ContainsFunc(ps.scope, func(need grants.Pair) bool {
		return !slices.ContainsFunc(g.projectPairs(), func(p grants.Pair) bool { return grants.Covers(p, need) })
	})
}

func (g *grantState) coversTerms(spec pairGrantSpec, now time.Time) bool {
	switch {
	case g.accessDuration == 0:
		return true
	case spec.accessDur == 0:
		return false
	default:
		return (!spec.refresh || g.refreshable && g.accessDuration >= spec.accessDur) &&
			!g.expiry().Before(spec.expiry(now))
	}
}

// usePairLocked records an admitted operation on each live grant that
// covers the concrete pair and matches its repository binding.
func (c *memoryCore) usePairLocked(s *sessionState, pair grants.Pair, now time.Time, repoID int64) {
	use := func(list []*grantState) {
		for _, g := range list {
			if c.isGrantLiveLocked(g, now) && matchesRepoBinding(g, pair, repoID) {
				g.use(s, now)
			}
		}
	}
	use(s.grantIndex[pairIndexKey(pair)])
	if wide, ok := wideIndexKey(pair); ok {
		use(s.grantIndex[wide])
	}
}

func (c *memoryCore) findLiveGrantForPairLocked(s *sessionState, pair grants.Pair, now time.Time, repoID int64) *grantState {
	longest := func(candidates []*grantState) *grantState {
		var best *grantState
		for _, g := range candidates {
			if !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, pair, repoID) {
				continue
			}
			if preferredGrant(g, best) {
				best = g
			}
		}
		return best
	}
	if exact := longest(s.grantIndex[pairIndexKey(pair)]); exact != nil {
		return exact
	}
	if wideKey, ok := wideIndexKey(pair); ok {
		return longest(s.grantIndex[wideKey])
	}
	return nil
}

func (c *memoryCore) cancelSessionPendingLocked(s *sessionState, reason string, now time.Time) {
	for _, pr := range s.pending {
		c.markPendingTerminalLocked(pr, RequestExpired, reason, now)
	}
}

func (c *memoryCore) Capabilities(ctx context.Context, identity Identity) (*CapabilitiesResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, err
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}
	perms := slices.Concat(
		githubpolicy.PermissionCapabilities(),
		sshpolicy.SigningPermissionCapabilities(),
		secretpolicy.PermissionCapabilities(),
		sshpolicy.BoxPermissionCapabilities(),
		hetznerpolicy.PermissionCapabilities(),
	)

	if len(c.cfg.AWS.Templates) != 0 {
		perms = append(perms, awsPermission)
	}
	repoPolicies := githubpolicy.Capabilities(c.cfg.GitHub.Repos)

	boxes := sshpolicy.BoxCapabilities(c.cfg.Boxes)

	secrets := secretpolicy.Capabilities(c.cfg.Secrets)

	hetznerProjects := hetznerpolicy.Capabilities(c.cfg.Hetzner.Projects)

	p := identity.principal()
	res := &CapabilitiesResult{
		GatewayVersion:      buildinfo.Version,
		MinGWVersion:        gwcompat.Minimum,
		PrincipalID:         p.ID(),
		Name:                p.Name(),
		Client:              p.Client(),
		EnrolledAt:          p.EnrolledAt(),
		NotBefore:           p.NotBefore(),
		NotAfter:            p.NotAfter(),
		EnrollmentExpiresAt: c.identityDeadlineLocked(p, now),
		LiveGrantTerms:      []RequestPairResult{},
		Permissions:         perms,
		GitHubScope:         githubpolicy.Scope,
		RepoPolicies:        repoPolicies,
		Boxes:               boxes,
		Secrets:             secrets,
		AWSTemplates:        c.cfg.AWS.DescribeTemplates(),
		HetznerProjects:     hetznerProjects,
		ApprovalFree:        c.cfg.ApprovalFreeRules(),
		SigningPublicKey:    c.signingPubKey,
		CommitIdentity: sshpolicy.NewCommitIdentityCapability(
			c.signingPubKey, c.cfg.GitHub.Identity.Name, c.cfg.GitHub.Identity.Email),
		Lifetimes: LifetimesCapability{
			Default: c.cfg.Lifetimes.Access.Std().String(),
			Maximum: "365d",
			Options: []string{"default", "duration", "never"},
		},
	}
	res.Agent = c.agentCapabilityLocked()
	if c.sshCASigner != nil {
		res.SSHCertificateLifetime = sshCertificateTTL.String()
	}
	if c.cf != nil {
		res.Cloudflare = c.cf.Capability()
		res.Permissions = append(res.Permissions, res.Cloudflare.PermissionCapabilities()...)
	}

	res.BranchPrefix = identity.principal().BranchPrefix().String()
	if s := c.active[identity.ID()]; s != nil && c.pruneSessionLocked(s, now) {
		res.AuthorityGeneration = s.id
		for _, gid := range s.grantOrder {
			if g, ok := s.grants[gid]; ok && c.isGrantLiveLocked(g, now) {
				res.LiveGrants = append(res.LiveGrants, grantToView(g))
				res.LiveGrantTerms = append(res.LiveGrantTerms, liveGrantResult(s, g, g.pairs[0]))
			}
		}
	}

	return res, nil
}

// agentCapabilityLocked builds the public connection facts from the config.
func (c *memoryCore) agentCapabilityLocked() *AgentCapability {
	a := c.cfg.Agent
	if a.IsZero() {
		return nil
	}
	return &AgentCapability{
		HTTPSOrigin:    a.HTTPSOrigin,
		SSHHost:        a.SSHHost,
		SSHPort:        a.EffectiveSSHPort(c.cfg.SSH.Addr),
		KnownHostsPath: a.KnownHostsPath,
	}
}

// approvalSpecsLocked resolves each pending pair's configured default for
// both review and issuance. Finalized requests retain their approved terms.
func (c *memoryCore) approvalSpecsLocked(pr *pendingRequest) []pairWithSpec {
	if pr.state != RequestPending {
		return pr.pairSpecs
	}
	specs := slices.Clone(pr.pairSpecs)
	for i := range specs {
		if specs[i].spec.lifetimeLabel == "default" {
			specs[i].spec.accessDur = c.cfg.Lifetimes.Access.Std()
		}
	}
	return specs
}

type approvalTermsCtxKey struct{}

// WithApprovalTerms requires approval to match the terms from a rendered page.
func WithApprovalTerms(ctx context.Context, terms string) context.Context {
	return context.WithValue(ctx, approvalTermsCtxKey{}, terms)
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

// reviewTerms binds the displayed pair terms and provider evidence to the
// requesting enrollment and the configuration under which they were reviewed.
func (c *memoryCore) reviewTermsLocked(pr *pendingRequest, specs []pairWithSpec, extensions []bool, enrollmentExpires time.Time) string {
	digest := sha256.New()
	fmt.Fprintf(digest, "%q %q %q %q %d\n", approvalTerms(pr.id, specs), pr.principalID, pr.identity.Client, pr.identity.Name, enrollmentExpires.UnixNano())
	for i, ps := range specs {
		binding := pr.repoBindings[repoSlug(ps.pair)]
		fmt.Fprintf(digest, "%q %d %q %t %t", binding.slug, binding.id, c.cfg.ApprovalPaths(ps.approvalPair()), ps.scope != nil, extensions[i])
		for _, scope := range ps.scope {
			fmt.Fprintf(digest, " %q", scope.Target.String())
		}
		fmt.Fprintln(digest)
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func (c *memoryCore) findRequestLocked(hash [32]byte, now time.Time) *pendingRequest {
	pr := c.pendingByHash[hash]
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

func (c *memoryCore) reviewExtensionsLocked(pr *pendingRequest, specs []pairWithSpec, s *sessionState, now time.Time) []bool {
	extensions := make([]bool, len(specs))
	if s != nil {
		for i, ps := range specs {
			held, shortfall := c.requestCoverageLocked(s, ps, now, pr.repoBindings[repoSlug(ps.pair)].id)
			extensions[i] = held != nil || shortfall != nil
		}
	}
	return extensions
}

func (c *memoryCore) ApprovePageView(_ context.Context, requestID string) (*ApprovePageView, error) {
	return c.approvePageView(requestID, nil)
}

func (c *memoryCore) approvePageView(requestID string, allowed func([]pairWithSpec) bool) (*ApprovePageView, error) {
	reqHash := sha256.Sum256([]byte(requestID))
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil, ErrClosed
	}
	now := c.now().UTC()

	pr := c.findRequestLocked(reqHash, now)
	if pr == nil {
		return nil, ErrRequestNotFound
	}
	if allowed != nil && !allowed(pr.pairSpecs) {
		return nil, ErrNotAuthorized
	}
	identity := pr.identity
	active := c.active[pr.principalID]
	activeGrants := 0
	if active != nil && c.pruneSessionLocked(active, now) {
		activeGrants = len(active.grants)
	} else {
		active = nil
	}
	// A renewal does not change the certificate used to submit this request.
	if s := c.sessionsByID[pr.sessionID]; s != nil && pr.state == RequestPending {
		identity.EnrollmentExpires = c.identityDeadlineLocked(s.principal, now)
	}

	specs := c.approvalSpecsLocked(pr)
	pairViews := make([]ApprovePairView, 0, len(specs))
	outcomes := make(map[[2]string]RequestPairResult, len(pr.outcomes))
	for _, outcome := range pr.outcomes {
		outcomes[[2]string{outcome.Permission, outcome.Target}] = outcome
	}
	approvedGrantsActive := pr.state == RequestApproved && active != nil
	extensions := make([]bool, len(specs))
	if pr.state == RequestPending {
		extensions = c.reviewExtensionsLocked(pr, specs, active, now)
	}
	for i, ps := range specs {
		outcome := outcomes[[2]string{ps.pair.Permission, ps.pair.Target.String()}]
		approvedGrantsActive = approvedGrantsActive && active.grants[outcome.GrantID] != nil
		if pr.state != RequestPending {
			extensions[i] = outcome.Outcome == "extension"
		}
		pv := ApprovePairView{
			CloudflareResource: ps.cloudflareResource,
			Pair:               ps.pair, AccessDuration: ps.spec.accessDur,
			Lifetime: ps.spec.lifetimeLabel, Refresh: ps.spec.refresh,
			AWSIPLocked:    len(ps.awsSourceIPs) > 0 || ps.awsSourceIP != "",
			AWSSourceIPs:   slices.Clone(ps.awsSourceIPs),
			AWSSourceIP:    ps.awsSourceIP,
			Scope:          slices.Clone(ps.scope),
			Extension:      extensions[i],
			RawDeliverable: ps.rawDeliverable,
			MaxRedemptions: ps.maxRedemptions,
		}
		pairViews = append(pairViews, pv)
	}

	for i := range pairViews {
		if b, ok := pr.repoBindings[repoSlug(pairViews[i].Pair)]; ok {
			pairViews[i].RepoFullName, pairViews[i].RepoID = b.slug, b.id
		}
	}

	return &ApprovePageView{
		Identity:             identity,
		ActiveGrants:         activeGrants,
		ApprovedGrantsActive: approvedGrantsActive,
		Terms:                c.reviewTermsLocked(pr, specs, extensions, identity.EnrollmentExpires),
		Instance:             c.cfg.Instance,
		RequestID:            pr.id,
		ShortID:              shortID(pr.id),
		State:                pr.state,
		Reason:               pr.agentReason,
		SessionID:            pr.sessionID,
		SessionShort:         shortID(pr.sessionID),
		Pairs:                append([]grants.Pair(nil), pr.pairs...),
		PairViews:            pairViews,
		Lifetime:             pr.lifetime,
		Refresh:              pr.refresh,
		PrivateRead:          pr.privateRead,
		CreatedAt:            pr.createdAt,
		ExpiresAt:            pr.expiresAt,
		ExpiresIn:            max(0, pr.expiresAt.Sub(now)),
	}, nil
}

func (c *memoryCore) resolveActor(ctx context.Context, actorUsername string, fallbackGroups []string) (issuer, subject, username string, groups []string) {
	if id, ok := actorIdentityFromContext(ctx); ok {
		issuer = id.issuer
		subject = id.subject
	} else {
		issuer = c.cfg.IDP.Issuer
		subject = actorUsername
	}
	if latest, ok := c.userIdentities.get(issuer, subject); ok {
		return issuer, subject, latest.username, latest.groups
	}
	return issuer, subject, actorUsername, fallbackGroups
}

// ApproveRequest approves a pending request directly on behalf of the signed-in
// UI user after verifying they are permitted to approve every pair in the
// request (§5.2, §5.6). Grants are held in gateway memory with no provider token.
func (c *memoryCore) ApproveRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) (*ApproveRequestResult, error) {
	reqHash := sha256.Sum256([]byte(requestID))
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	actorIssuer, actorSub, effectiveUsername, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)

	pr := c.findRequestLocked(reqHash, now)
	if pr == nil {
		return nil, ErrRequestNotFound
	}
	if pr.state != RequestPending {
		return &ApproveRequestResult{
			RequestID: pr.id,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    pr.reason,
		}, ErrRequestNotPending
	}
	s, ok := c.sessionsByID[pr.sessionID]
	if !ok || !c.pruneSessionLocked(s, now) {
		c.markPendingTerminalLocked(pr, RequestExpired, "identity_authority_ended", now)
		return nil, ErrInvalidSession
	}
	if !c.canApproveAllPairs(effectiveUsername, effectiveGroups, pr.pairSpecs) {
		c.log.Warn("approval_denied", "session", pr.sessionID, "request", requestID, "actor", effectiveUsername)
		return &ApproveRequestResult{
			RequestID: pr.id,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    "not_authorized",
		}, ErrNotAuthorized
	}
	// Recheck provider bindings without holding the core lock. The
	// pending inputs are immutable until the request reaches a decision.
	hasCloudflare := slices.ContainsFunc(pr.pairSpecs, func(ps pairWithSpec) bool {
		return ps.cloudflareResource != ""
	})
	if len(pr.repoBindings) > 0 || hasCloudflare {
		resolver, cf, specs := c.repoResolver, c.cf, pr.pairSpecs
		c.mu.Unlock()
		err := c.approveRepoBindings(ctx, pr.repoBindings, resolver)
		if err == nil && hasCloudflare {
			for _, ps := range specs {
				if ps.cloudflareResource != "" {
					resource, lookupErr := cf.ResolveGrantTarget(ctx, ps.pair)
					if lookupErr != nil || resource != ps.cloudflareResource {
						err = &ApprovalEvidenceError{Pair: ps.pair, Cause: ErrApprovalTermsChanged}
						break
					}
				}
			}
		}
		c.mu.Lock()
		now = c.now().UTC()
		if c.closed {
			return nil, ErrClosed
		}
		c.expirePendingIfDueLocked(pr, now)
		if pr.state != RequestPending {
			return &ApproveRequestResult{
				RequestID: pr.id, Status: pr.state, Pairs: append([]grants.Pair(nil), pr.pairs...), Reason: pr.reason,
			}, ErrRequestNotPending
		}
		if err != nil {
			return nil, err
		}
		if hasCloudflare && cf != c.cf {
			return nil, ErrApprovalTermsChanged
		}
		// Use the latest login after the lookup. RecordUserIdentity shares
		// this lock, so the checked identity remains current through installation.
		_, _, effectiveUsername, effectiveGroups = c.resolveActor(ctx, actorUsername, actorGroups)
		if !c.canApproveAllPairs(effectiveUsername, effectiveGroups, pr.pairSpecs) {
			return nil, ErrNotAuthorized
		}
	}
	specs := c.approvalSpecsLocked(pr)

	submitted, _ := ctx.Value(approvalTermsCtxKey{}).(string)
	if submitted == "" {
		return nil, ErrApprovalTermsChanged
	}

	// Allocate IDs before the final expiry check and before installing any grants.
	grantIDs := make([]string, len(specs))
	for i := range grantIDs {
		id, err := generateRandomID("gr_")
		if err != nil {
			c.markPendingTerminalLocked(pr, RequestExpired, "internal_error", now)
			return nil, err
		}
		grantIDs[i] = id
	}

	now = c.now().UTC()
	c.expirePendingIfDueLocked(pr, now)
	if pr.state != RequestPending {
		return &ApproveRequestResult{
			RequestID: pr.id,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    pr.reason,
		}, ErrRequestNotPending
	}
	if !c.pruneSessionLocked(s, now) {
		return nil, ErrInvalidSession
	}
	if len(s.grants)+len(specs) > maxLiveGrantsPerIdentity {
		return nil, errLiveGrantLimit
	}

	extensions := c.reviewExtensionsLocked(pr, specs, s, now)
	if submitted != c.reviewTermsLocked(pr, specs, extensions, c.identityDeadlineLocked(s.principal, now)) {
		return nil, ErrApprovalTermsChanged
	}

	// Seed identities for direct callers while keeping a recorded login current.
	c.userIdentities.recordIfAbsent(actorIssuer, actorSub, effectiveUsername, effectiveGroups)

	firstGrantID := grantIDs[0]
	var earliestExp time.Time
	for i, item := range specs {
		grantID := grantIDs[i]
		expiresAt := item.spec.expiry(now)

		gCtx, gCancel := context.WithCancel(s.ctx)
		g := &grantState{
			id:                 grantID,
			repoBindings:       pr.repoBindings,
			sessionID:          pr.sessionID,
			approvedBy:         effectiveUsername,
			approverIssuer:     actorIssuer,
			approverSub:        actorSub,
			pairs:              []grants.Pair{item.pair},
			hetznerScope:       item.scope,
			cloudflareResource: item.cloudflareResource,
			maxRedemptions:     item.maxRedemptions, rawRemaining: item.maxRedemptions,
			lifetime:       item.spec.lifetimeLabel,
			accessDuration: item.spec.accessDur,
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
		c.log.Info("grant_approved",
			"session", pr.sessionID,
			"grant", grantID,
			"request", pr.id,
		)
	}

	s.lastUsedAt.record(now)
	pr.pairSpecs = specs
	for i, ps := range specs {
		for j := range pr.outcomes {
			if pr.outcomes[j].Permission == ps.pair.Permission && pr.outcomes[j].Target == ps.pair.Target.String() {
				result := liveGrantResult(s, s.grants[grantIDs[i]], ps.pair)
				result.Outcome = "new"
				if extensions[i] {
					result.Outcome = "extension"
				}
				pr.outcomes[j] = result
			}
		}
	}
	c.markPendingTerminalLocked(pr, RequestApproved, "", now)

	return &ApproveRequestResult{
		RequestID: pr.id,
		Status:    RequestApproved,
		GrantID:   firstGrantID,
		GrantIDs:  grantIDs,
		Pairs:     append([]grants.Pair(nil), pr.pairs...),
		ExpiresAt: earliestExp,
	}, nil
}

// DeclineRequest ends a pending request immediately and requires the actor to be
// authorized for every pair in the request (§5.2 step 4, §6a).
func (c *memoryCore) DeclineRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) error {
	reqHash := sha256.Sum256([]byte(requestID))
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	_, _, actorUsername, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)

	pr := c.findRequestLocked(reqHash, now)
	if pr == nil {
		return ErrRequestNotFound
	}
	if pr.state != RequestPending {
		return ErrRequestNotPending
	}
	if !c.canApproveAllPairs(actorUsername, effectiveGroups, pr.pairSpecs) {
		c.log.Warn("approval_decline_denied", "request", requestID, "actor", actorUsername)
		return ErrNotAuthorized
	}
	c.markPendingTerminalLocked(pr, RequestDeclined, "request_declined", now)
	if s := c.sessionsByID[pr.sessionID]; s != nil {
		c.pruneSessionLocked(s, now)
	}

	c.log.Info("request_declined", "session", pr.sessionID, "request", pr.id, "actor", actorUsername)
	return nil
}

func (c *memoryCore) AuthorizeSession(ctx context.Context, sessionID string, pair grants.Pair) (*AuthorizationResult, error) {
	return c.authorizeSession(ctx, sessionID, []grants.Pair{pair}, false)
}

func (c *memoryCore) authorizeSession(ctx context.Context, sessionID string, pairs []grants.Pair, allowBranch bool) (*AuthorizationResult, error) {
	return c.authorizeWithRepo(ctx, pairs, func(now time.Time) (*sessionState, error) {
		s, ok := c.sessionsByID[sessionID]
		if !ok || !c.pruneSessionLocked(s, now) {
			return nil, ErrInvalidSession
		}
		return s, nil
	}, allowBranch)
}

func (c *memoryCore) authorizeSessionLocked(ctx context.Context, s *sessionState, pair grants.Pair, now time.Time, repoID int64, matched *grantState) (*AuthorizationResult, error) {
	if matched == nil {
		return nil, fmt.Errorf("%w: missing %s", ErrAccessDenied, pair.String())
	}

	if !c.isGrantLiveLocked(matched, now) {
		return nil, ErrAccessDenied
	}
	if countsAsUse(ctx) {
		c.usePairLocked(s, pair, now, repoID)
	}
	return &AuthorizationResult{
		BranchPrefix: s.principal.BranchPrefix(),
		RepoID:       repoID,
		SessionID:    matched.sessionID,
		GrantID:      matched.id,
		ExpiresAt:    earliestDeadline(matched.expiry(), s.deadline),
		Ctx:          matched.ctx,
		Done:         matched.ctx.Done(),
	}, nil
}

func (c *memoryCore) SessionLive(sessionID string) (<-chan struct{}, bool) {
	if sessionID == "" {
		return nil, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	s, ok := c.sessionsByID[sessionID]
	if !ok || !c.pruneSessionLocked(s, now) {
		return nil, false
	}
	return s.ctx.Done(), true
}

func (c *memoryCore) IssueSSHCertificate(ctx context.Context, identity Identity, publicKey string) (*sshpolicy.SSHCertificateResult, error) {
	return c.issueSSHCertificate(ctx, identity, publicKey, nil)
}

func (c *memoryCore) issueSSHCertificate(ctx context.Context, identity Identity, publicKey string, fence *requestFence) (*sshpolicy.SSHCertificateResult, error) {
	pub, err := sshpolicy.CheckIssueCertificate(c.sshCASigner, publicKey)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, err
	}
	if fence != nil && fence.ctx.Err() != nil {
		return nil, errOperationFenced
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}
	s := c.active[identity.ID()]
	if s == nil || !c.pruneSessionLocked(s, now) {
		s, err = c.startSlotLocked(identity, now)
		if err != nil {
			return nil, err
		}
	}
	// The signer is a local key. Publish the certificate and its live slot
	// together, ordered against configuration changes and authority reset.
	validAfter := now.Truncate(time.Second)
	deadline := earliestDeadline(s.deadline, identity.principal().NotAfter())
	if maxTTL := now.Add(sshCertificateTTL); maxTTL.Before(deadline) {
		deadline = maxTTL
	}
	validBefore := deadline.Truncate(time.Second)
	if !validBefore.After(validAfter) {
		c.pruneSessionLocked(s, now)
		return nil, errCertificateValidity
	}
	res, serial, err := sshpolicy.IssueCertificate(c.sshCASigner, pub, s.id, validAfter, validBefore.Sub(validAfter))
	if err == nil {
		err = ctx.Err()
	}
	if err == nil {
		err = c.checkIdentityLocked(identity, c.now().UTC())
	}
	if err != nil {
		c.pruneSessionLocked(s, c.now().UTC())
		return nil, err
	}
	if res.ValidBefore.After(s.sshUntil) {
		s.sshUntil = res.ValidBefore
	}
	s.lastUsedAt.record(now)
	c.scheduleSlotExpiryLocked(s, now)
	c.log.Info("ssh_certificate_issued",
		"session", s.id,
		"serial", serial,
		"valid_before", res.ValidBefore.Format(time.RFC3339),
	)
	return res, nil
}

func (c *memoryCore) BoxCredentials(box, account string) (*sshpolicy.BoxCredentials, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return sshpolicy.LookupBoxCredentials(c.cfg.Boxes, box, account)
}

func (g *grantState) ownedBy(issuer, subject string) bool {
	return !g.autoApproved && subject != "" && g.approverIssuer == issuer && g.approverSub == subject
}

func (c *memoryCore) RevokeGrant(ctx context.Context, sessionID, grantID, actorUsername string, actorGroups []string) error {
	c.mu.Lock()
	issuer, subject, actorUsername, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)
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
	allowed := c.canRevokeAll(actorUsername, effectiveGroups) || g.ownedBy(issuer, subject)
	if !allowed {
		c.mu.Unlock()
		c.log.Warn("grant_revoke_denied", "session", sessionID, "grant", grantID, "actor", actorUsername)
		return ErrNotAuthorized
	}
	c.fenceRequestsLocked(s.principal.ID())
	c.revokeGrantLocked(g)
	c.pruneSessionLocked(s, c.now().UTC())
	c.mu.Unlock()

	c.log.Info("grant_revoked", "session", sessionID, "grant", grantID, "actor", actorUsername)
	return nil
}

func (c *memoryCore) RevokeSession(ctx context.Context, sessionID, actorUsername string, actorGroups []string) error {
	c.mu.Lock()
	_, _, actorUsername, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)
	if !c.canRevokeAll(actorUsername, effectiveGroups) {
		c.mu.Unlock()
		c.log.Warn("session_revoke_denied", "session", sessionID, "actor", actorUsername)
		return ErrNotAuthorized
	}
	s, ok := c.sessionsByID[sessionID]
	if !ok {
		c.mu.Unlock()
		return ErrGrantNotFound
	}
	c.revokePrincipalLocked(s.principal.ID(), s.peer, "revoked_by_owner", c.now().UTC())
	c.mu.Unlock()

	c.log.Info("session_revoked", "session", sessionID, "actor", actorUsername)
	return nil
}

func (c *memoryCore) RevokeIdentity(ctx context.Context, principalID, actorUsername string, actorGroups []string) error {
	c.mu.Lock()
	_, _, actorUsername, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)
	if !c.canRevokeAll(actorUsername, effectiveGroups) {
		c.mu.Unlock()
		c.log.Warn("session_revoke_denied", "principal_id", principalID, "actor", actorUsername)
		return ErrNotAuthorized
	}
	peer, ok := c.principalPeerLocked(principalID)
	if !ok {
		c.mu.Unlock()
		return ErrGrantNotFound
	}
	c.revokePrincipalLocked(principalID, peer, "revoked_by_owner", c.now().UTC())
	c.mu.Unlock()

	c.log.Info("session_revoked", "principal_id", principalID, "actor", actorUsername)
	return nil
}

func (c *memoryCore) RevokeAll(ctx context.Context, actorUsername string, actorGroups []string) (int, error) {
	c.mu.Lock()
	_, _, actorUsername, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)
	if !c.canRevokeAll(actorUsername, effectiveGroups) {
		c.mu.Unlock()
		c.log.Warn("all_revoke_denied", "actor", actorUsername)
		return 0, ErrNotAuthorized
	}
	count := len(c.sessionsByID)
	for owner := range c.ownTokens {
		if c.active[owner] == nil {
			count++
		}
	}
	c.retireAllLocked("revoked_by_owner", c.now().UTC())
	c.mu.Unlock()

	c.log.Info("all_revoked", "sessions_revoked", count, "actor", actorUsername)
	return count, nil
}

func (c *memoryCore) StatusSnapshot(ctx context.Context) (*StatusSnapshot, error) {
	actor, _ := actorIdentityFromContext(ctx)
	c.mu.Lock()
	now := c.now().UTC()
	c.pruneAllLocked(now)

	sessions := make([]SessionView, 0, len(c.sessionsByID)+len(c.ownTokens))
	seenPrincipals := make(map[string]struct{}, len(c.sessionsByID))
	for _, s := range c.sessionsByID {
		seenPrincipals[s.principal.ID()] = struct{}{}
		tokenCount := 0
		if b := c.ownTokens[s.principal.ID()]; b != nil {
			tokenCount = len(b.tokens)
		}
		sv := SessionView{
			PendingRequests:   len(s.pending),
			TokenizedSecrets:  tokenCount,
			HasSSHCertificate: now.Before(s.sshUntil),
			Identity:          enrollmentView(s.principal, s.maxLeafExpiry, c.identityDeadlineLocked(s.principal, now)),
			AuthorityExpires:  s.deadline,
			PrincipalID:       s.principal.ID(),
			ID:                s.id,
			ShortID:           shortID(s.id),
			Client:            s.client,
			CreatedAt:         s.createdAt,
			LastUsedAt:        s.lastUsedAt.at(),
			IdleFor:           max(0, now.Sub(s.lastUsedAt.at())),
		}
		for _, gid := range s.grantOrder {
			if g, ok := s.grants[gid]; ok && !g.revoked {
				view := grantToView(g)
				view.OwnedByActor = g.ownedBy(actor.issuer, actor.subject)
				for _, pair := range g.pairs {
					binding := g.repoBindings[repoSlug(pair)]
					details := ApprovePairView{
						Pair: pair, RepoFullName: binding.slug, RepoID: binding.id,
						CloudflareResource: g.cloudflareResource, Scope: view.Scope,
						AWSSourceIP:    view.SourceIP,
						RawDeliverable: (pair.Permission == secretpolicy.PermTokenRaw || pair.Permission == secretpolicy.PermTokenUse) && c.cfg.Secrets[pair.Target.Secret].Raw,
						MaxRedemptions: g.maxRedemptions, RemainingRedemptions: g.remainingRawBudget(),
					}
					if aws.IsPermission(pair.Permission) {
						details.AWSSourceIPs = c.cfg.AWS.Templates[pair.Target.AWS.Template].CanonicalSourceIPs()
					}
					view.ReviewPairs = append(view.ReviewPairs, details)
				}
				sv.Grants = append(sv.Grants, view)
			}
		}
		sessions = append(sessions, sv)
	}
	for owner, b := range c.ownTokens {
		if _, listed := seenPrincipals[owner]; listed {
			continue
		}
		sessions = append(sessions, SessionView{
			TokenizedSecrets: len(b.tokens),
			Identity:         enrollmentView(b.principal, b.maxLeafExpiry, c.identityDeadlineLocked(b.principal, now)),
			AuthorityExpires: b.deadline,
			PrincipalID:      b.principal.ID(),
			Client:           b.client,
			CreatedAt:        b.createdAt,
			LastUsedAt:       b.lastUsedAt,
			IdleFor:          max(0, now.Sub(b.lastUsedAt)),
		})
	}
	cfg, reload := c.cfg, c.reloadStatus
	c.mu.Unlock()

	slices.SortFunc(sessions, func(a, b SessionView) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
			return c
		}
		if c := cmp.Compare(a.PrincipalID, b.PrincipalID); c != 0 {
			return c
		}
		return cmp.Compare(a.ID, b.ID)
	})

	return &StatusSnapshot{
		Instance:    cfg.Instance,
		GeneratedAt: now,
		Reload:      reload,
		Sessions:    sessions,
		Credentials: cfg.CredentialSummaries(),
		Secrets:     secretpolicy.SecretSummaries(cfg.Secrets),
		Boxes:       sshpolicy.BoxSummaries(cfg.Boxes),
	}, nil
}

func grantToView(g *grantState) GrantView {
	return GrantView{
		ID:             g.id,
		ApprovedBy:     g.approvedBy,
		Pairs:          append([]grants.Pair(nil), g.pairs...),
		Lifetime:       g.lifetime,
		ApprovedAt:     g.approvedAt,
		LastUsedAt:     g.lastUsedAt.at(),
		AccessDuration: g.accessDuration,
		ExpiresAt:      g.expiry(),
		Refreshable:    g.refreshable,
		AutoApproved:   g.autoApproved,
		SourceIP:       g.awsSourceIP(),
		Scope:          slices.Clone(g.hetznerScope),
	}
}

func shortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}
