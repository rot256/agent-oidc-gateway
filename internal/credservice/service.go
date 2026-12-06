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
	"io"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	sessionKeyPrefix            = "gws_"
	tokenPrefix                 = "gwt_"
	requestExpiryDuration       = 15 * time.Minute // §5.2 step 8
	defaultTerminalRequestGrace = 5 * time.Minute
	defaultSweeperInterval      = 1 * time.Minute
	maxWaitSeconds              = 900 // 15 minutes
	maxPairsPerRequest          = 128
	maxPollsPerSession          = 2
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
	cfg                     *config.Config
	reloadStatus            ReloadStatus
	requireConfiguredClient bool
	catalog                 *grants.Catalog
	log                     *auditlog.Logger
	now                     func() time.Time
	sweeperInterval         time.Duration
	terminalGrace           time.Duration
	sshCASigner             ssh.Signer
	signingSigner           ssh.Signer
	signingPubKey           string
	userIdentities          *userIdentityStore
	repoResolver            githubpolicy.RepoResolver
	cf                      *cloudflare.Manager // nil unless cloudflare: is configured

	baseCtx    context.Context
	cancelBase context.CancelFunc
	wg         sync.WaitGroup

	mu             sync.RWMutex
	closed         bool
	sessionsByHash map[[32]byte]*sessionState
	sessionsByID   map[string]*sessionState
	pendingByHash  map[[32]byte]*pendingRequest
	tokensByHash   map[[32]byte]*tokenRecord
	awsCredentials *aws.Handler
}

// A token identifies a resource within a session. Its backing grants
// can change without changing the token, which is stored only as a hash.
type tokenKey struct {
	pair        grants.Pair
	project     string
	awsSourceIP string
}

type tokenApproval struct {
	pair            grants.Pair
	issuer, subject string
	auto            bool
}

func (g *grantState) approval() tokenApproval {
	return tokenApproval{pair: g.pairs[0], issuer: g.approverIssuer, subject: g.approverSub, auto: g.autoApproved}
}

type tokenRecord struct {
	hash        [32]byte
	ctx         context.Context
	cancel      context.CancelFunc
	sessionID   string
	key         tokenKey
	destination string
	backing     map[string]*grantState
	dormant     map[tokenApproval]struct{}
}

type approvedTokenPair struct {
	grantID string
	pair    grants.Pair
}

type sessionState struct {
	idleTimeout time.Duration
	id          string
	client      string
	keyHash     [32]byte
	createdAt   time.Time
	lastUsedAt  activityTime
	activePolls int
	ctx         context.Context
	cancel      context.CancelFunc
	grants      map[string]*grantState
	grantOrder  []string
	tokenIndex  map[tokenKey]*tokenRecord
	grantIndex  map[string][]*grantState // O(1) lookup by pairIndexKey
	pending     map[[32]byte]*pendingRequest
	pendingOrd  [][32]byte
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
	pair         grants.Pair
	spec         pairGrantSpec
	scope        []grants.Pair
	awsSourceIP  string
	awsSourceIPs []string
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
	tokens         []*tokenRecord
	awsLease       *aws.Lease
	hetznerScope   []grants.Pair

	expiryTimer *time.Timer

	// SSH transports used to deliver signatures, closed when the grant ends.
	signDeliveries map[io.Closer]struct{}

	// Cancellation context closed when this grant or its session ends/revokes (§5.4).
	ctx    context.Context
	cancel context.CancelFunc
}

type pendingRequest struct {
	repoBindings       map[string]repoBinding
	id                 string
	sessionID          string
	pairs              []grants.Pair
	pairSpecs          []pairWithSpec
	lifetime           string
	refresh            bool
	privateRead        bool
	createdAt          time.Time
	expiresAt          time.Time
	terminalAt         time.Time
	approvedExpiry     time.Time
	state              RequestState
	reason             string
	done               chan struct{}
	expiryTimer        *time.Timer
	approvedTokenPairs []approvedTokenPair
	tokensIssued       bool
	failures           []PairFailure // approved pairs whose issuance failed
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
		cf:              cloudflare.StartManager(cfg.Cloudflare, cfg.Instance, log, cfOpts...),
		baseCtx:         baseCtx,
		cancelBase:      cancel,
		sessionsByHash:  make(map[[32]byte]*sessionState),
		sessionsByID:    make(map[string]*sessionState),
		pendingByHash:   make(map[[32]byte]*pendingRequest),
		tokensByHash:    make(map[[32]byte]*tokenRecord),
	}
	c.awsCredentials = c.buildAWS(cfg.AWS)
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
		if s.cancel != nil {
			s.cancel()
		}
	}
	// Forget every session so no session key, session ID or token keeps
	// authenticating after shutdown.
	clear(c.sessionsByHash)
	clear(c.sessionsByID)
	clear(c.pendingByHash)
	clear(c.tokensByHash)
	c.mu.Unlock()

	c.wg.Wait()
	if c.cf != nil {
		c.cf.Close()
	}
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

func generateSecretToken() (plain string, hash [32]byte, err error) {
	var raw [32]byte // 256 random bits (§6a)
	if _, err := rand.Read(raw[:]); err != nil {
		return "", [32]byte{}, fmt.Errorf("generate secret token: %w", err)
	}
	plain = tokenPrefix + base64.RawURLEncoding.EncodeToString(raw[:])
	clear(raw[:])
	return plain, sha256.Sum256([]byte(plain)), nil
}

func tokenBinding(pair grants.Pair, awsSourceIP string) (tokenKey, string) {
	switch {
	case secretpolicy.IsPermission(pair.Permission):
		return tokenKey{pair: pair}, pair.Target.Destination
	case aws.IsPermission(pair.Permission):
		return tokenKey{pair: pair, awsSourceIP: awsSourceIP}, pair.Target.AWS.Endpoint()
	case pair.Target.Kind == grants.TargetCloudflare:
		return tokenKey{pair: pair}, ""
	default:
		if specs := hetznerpolicy.TokenSpecs([]grants.Pair{pair}); len(specs) == 1 {
			return tokenKey{project: specs[0].Project}, specs[0].Destination
		}
		return tokenKey{}, ""
	}
}

func (rec *tokenRecord) attach(g *grantState) {
	if rec.backing[g.id] != nil {
		return
	}
	delete(rec.dormant, g.approval())
	rec.backing[g.id] = g
	g.tokens = append(g.tokens, rec)
}

func (c *memoryCore) detachTokenLocked(g *grantState, rec *tokenRecord, forget bool) {
	delete(rec.backing, g.id)
	if forget {
		delete(rec.dormant, g.approval())
	} else {
		if rec.dormant == nil {
			rec.dormant = make(map[tokenApproval]struct{})
		}
		rec.dormant[g.approval()] = struct{}{}
	}
	if forget && c.bestTokenGrantLocked(rec, c.now().UTC()) == nil {
		c.forgetTokenLocked(rec)
		if s := c.sessionsByID[g.sessionID]; s != nil && s.tokenIndex[rec.key] == rec {
			delete(s.tokenIndex, rec.key)
		}
	}
}

// forgetTokenLocked invalidates this generation and stops its in-flight work.
func (c *memoryCore) forgetTokenLocked(rec *tokenRecord) {
	delete(c.tokensByHash, rec.hash)
	rec.cancel()
}

// bindExistingTokenLocked adds the approval to an already issued token
// immediately, even before the agent polls for the approval result.
func (c *memoryCore) bindExistingTokenLocked(s *sessionState, g *grantState, pair grants.Pair) {
	key, _ := tokenBinding(pair, g.awsSourceIP())
	if rec := s.tokenIndex[key]; rec != nil {
		rec.attach(g)
	}
}

func (rec *tokenRecord) metadata(now time.Time) IssuedToken {
	pair := rec.key.pair
	out := IssuedToken{Secret: pair.Target.Secret, Destination: rec.destination}
	switch {
	case rec.key.project != "":
		out.Secret = hetznerpolicy.SecretName(rec.key.project)
		var pairs []grants.Pair
		for _, g := range rec.backing {
			end := g.expiry()
			if !g.revoked && (end.IsZero() || now.Before(end)) {
				pairs = append(pairs, g.pairs[0])
			}
		}
		if specs := hetznerpolicy.TokenSpecs(pairs); len(specs) == 1 {
			out.Destination = specs[0].Destination
		}
	case aws.IsPermission(pair.Permission):
		out.AWSTarget = pair.Target.AWS.String()
		out.SourceIP = rec.key.awsSourceIP
	case pair.Target.Kind == grants.TargetCloudflare:
		out.Secret = pair.String()
	}
	return out
}

func (c *memoryCore) updateTokenMetadataLocked(tokens []IssuedToken, now time.Time) {
	for i := range tokens {
		if rec := c.tokensByHash[sha256.Sum256([]byte(tokens[i].Token))]; rec != nil {
			meta := rec.metadata(now)
			meta.Token = tokens[i].Token
			tokens[i] = meta
		}
	}
}

func (c *memoryCore) hasLiveTokenBackingLocked(s *sessionState, rec *tokenRecord, ps pairWithSpec, now time.Time) bool {
	if ps.awsSourceIP != "" {
		return c.bestTokenGrantLocked(rec, now) != nil
	}
	return c.findLiveGrantForPairLocked(s, ps.pair, now, 0) != nil
}

func (c *memoryCore) reusedTokensLocked(s *sessionState, specs []pairWithSpec, issued []IssuedToken, now time.Time) []IssuedToken {
	newHashes := make(map[[32]byte]bool)
	for _, token := range issued {
		newHashes[sha256.Sum256([]byte(token.Token))] = true
	}
	var reused []IssuedToken
	for _, ps := range specs {
		key, _ := tokenBinding(ps.pair, ps.awsSourceIP)
		if rec := s.tokenIndex[key]; rec != nil && !newHashes[rec.hash] &&
			c.hasLiveTokenBackingLocked(s, rec, ps, now) {
			reused = append(reused, rec.metadata(now))
			newHashes[rec.hash] = true
		}
	}
	return reused
}

func (c *memoryCore) issueTokenLocked(s *sessionState, g *grantState, pair grants.Pair) (IssuedToken, deferredMint, error) {
	key, destination := tokenBinding(pair, g.awsSourceIP())
	if key == (tokenKey{}) {
		return IssuedToken{}, deferredMint{}, nil
	}
	cf := pair.Target.Kind == grants.TargetCloudflare
	if cf {
		if c.cf == nil {
			return IssuedToken{}, deferredMint{}, cloudflare.UnconfiguredMintError(pair)
		}
		destination = c.cf.Origin()
	}
	rec := s.tokenIndex[key]
	var issued IssuedToken
	if rec == nil {
		plain, hash, err := generateSecretToken()
		if err != nil {
			return IssuedToken{}, deferredMint{}, err
		}
		rec = &tokenRecord{hash: hash, sessionID: s.id, key: key, destination: destination, backing: make(map[string]*grantState)}
		rec.ctx, rec.cancel = context.WithCancel(s.ctx)
		s.tokenIndex[key] = rec
		for _, held := range s.grants {
			heldKey, _ := tokenBinding(held.pairs[0], held.awsSourceIP())
			if heldKey == key && c.isGrantLiveLocked(held, c.now().UTC()) {
				rec.attach(held)
			}
		}
		c.tokensByHash[hash] = rec
		issued.Token = plain
	}
	rec.attach(g)
	if issued.Token != "" {
		meta := rec.metadata(c.now().UTC())
		meta.Token = issued.Token
		issued = meta
	}
	if cf {
		return issued, deferredMint{cf: c.cf, grant: g, pair: pair, ctx: g.ctx, end: g.expiry(), token: issued.Token, record: rec}, nil
	}
	return issued, deferredMint{}, nil
}

func (c *memoryCore) RotateToken(client, clientHash, sessionKey string, input PairInput) (IssuedToken, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	if clientHash != "" && c.cfg.Clients[client].TokenHash != clientHash {
		return IssuedToken{}, ErrInvalidClientToken
	}
	s, err := c.lookupSessionLocked(sessionKey, client, now)
	if err != nil {
		return IssuedToken{}, err
	}
	pair, err := grants.ParsePair(input.Permission, input.Target, c.catalog)
	if err != nil {
		return IssuedToken{}, err
	}
	var awsSourceIP string
	if aws.IsPermission(pair.Permission) {
		tmpl := c.cfg.AWS.Templates[pair.Target.AWS.Template]
		if tmpl.SourceIPFromAgent {
			if input.SourceIP == "" {
				return IssuedToken{}, fmt.Errorf("aws: template %q has source_ip_from_agent enabled; rotate_token requires source_ip", pair.Target.AWS.Template)
			}
			addr, err := aws.ParseAgentSourceIP(input.SourceIP)
			if err != nil {
				return IssuedToken{}, err
			}
			awsSourceIP = addr.String()
		} else if input.SourceIP != "" {
			return IssuedToken{}, fmt.Errorf("aws: template %q does not accept source_ip", pair.Target.AWS.Template)
		}
	} else if input.SourceIP != "" {
		return IssuedToken{}, errors.New("source_ip is only supported for aws:assume")
	}
	key, _ := tokenBinding(pair, awsSourceIP)
	rec := s.tokenIndex[key]
	if rec == nil || c.bestTokenGrantLocked(rec, now) == nil ||
		(!aws.IsPermission(pair.Permission) && c.findLiveGrantForPairLocked(s, pair, now, 0) == nil) {
		return IssuedToken{}, ErrAccessDenied
	}
	plain, hash, err := generateSecretToken()
	if err != nil {
		return IssuedToken{}, err
	}
	c.forgetTokenLocked(rec)
	rec.hash = hash
	rec.ctx, rec.cancel = context.WithCancel(s.ctx)
	c.tokensByHash[hash] = rec
	out := rec.metadata(now)
	out.Token = plain
	c.log.Info("gateway_token_rotated", "session", s.id, "pair", pair.String())
	return out, nil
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

func (c *memoryCore) bestTokenGrantLocked(rec *tokenRecord, now time.Time) *grantState {
	var best *grantState
	for _, g := range rec.backing {
		if c.isGrantLiveLocked(g, now) && preferredGrant(g, best) {
			best = g
		}
	}
	return best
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

func (c *memoryCore) isAutoApprovedPair(pair grants.Pair) bool {
	return c.cfg.IsAutoApprovedPair(pair)
}

func (c *memoryCore) canApprovePair(username string, groups []string, pair grants.Pair) bool {
	return c.cfg.CanApprovePair(username, groups, pair)
}

func (c *memoryCore) canApproveAllPairs(username string, groups []string, pairs []grants.Pair) bool {
	if username == "" || len(pairs) == 0 {
		return false
	}
	for _, p := range pairs {
		if !c.canApprovePair(username, groups, p) {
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
	g.cancelLocked()
}

// recheckGrantPoliciesLocked runs on the sweeper and on approver login.
func (c *memoryCore) recheckGrantPoliciesLocked(actor *actorIdentity) {
	now := c.now().UTC()
	for _, s := range c.sessionsByID {
		for _, g := range s.grants {
			if !c.isGrantLiveLocked(g, now) {
				continue
			}
			allowed := true
			if g.autoApproved {
				if actor != nil {
					continue
				}
				for _, pair := range g.pairs {
					allowed = allowed && c.isAutoApprovedPair(pair)
				}
			} else {
				if actor != nil && !g.ownedBy(actor.issuer, actor.subject) {
					continue
				}
				approver, ok := c.userIdentities.get(g.approverIssuer, g.approverSub)
				allowed = ok && c.canApproveAllPairs(approver.username, approver.groups, g.pairs)
			}
			if !allowed {
				c.revokeGrantLocked(g)
				c.log.Warn("grant_revoked_policy_change", "session", s.id, "grant", g.id,
					"approver", g.approvedBy, "lifetime", g.lifetime)
			}
		}
	}
}

func (c *memoryCore) revokeGrantLocked(g *grantState) {
	c.stopGrantTimersLocked(g)
	for _, rec := range g.tokens {
		c.detachTokenLocked(g, rec, true)
	}
	g.tokens = nil
	g.revoked = true
	g.cancelLocked()
	if s, ok := c.sessionsByID[g.sessionID]; ok {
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
		if state != RequestApproved {
			pr.approvedTokenPairs = nil
		}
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

func (c *memoryCore) prunePendingLocked(s *sessionState, now time.Time) {
	keptPending := s.pendingOrd[:0]
	for _, pHash := range s.pendingOrd {
		pr, ok := s.pending[pHash]
		if !ok {
			continue
		}
		c.expirePendingIfDueLocked(pr, now)
		if c.pendingPastGraceLocked(pr, now) {
			delete(s.pending, pHash)
			delete(c.pendingByHash, pHash)
			continue
		}
		keptPending = append(keptPending, pHash)
	}
	s.pendingOrd = keptPending
}

func (c *memoryCore) pendingPastGraceLocked(pr *pendingRequest, now time.Time) bool {
	return pr.state != RequestPending && !pr.terminalAt.IsZero() && !now.Before(pr.terminalAt.Add(c.terminalGrace))
}

func (c *memoryCore) pruneSessionLocked(s *sessionState, now time.Time) bool {
	// Pending requests are swept separately and never keep a session alive.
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
		for _, rec := range g.tokens {
			c.detachTokenLocked(g, rec, false)
		}
		g.tokens = nil
		c.unindexGrantLocked(s, g)
		g.revoked = true
		g.cancelLocked()
		delete(s.grants, gid)
		c.log.Info("grant_expired", "session", s.id, "grant", g.id)
	}
	s.grantOrder = keptGrants

	// Session validity (§4): live while any grant is live, otherwise idle timeout.
	if len(s.grants) > 0 {
		return true
	}
	idleLimit := s.idleTimeout
	if now.Before(s.lastUsedAt.at().Add(idleLimit)) {
		return true
	}

	// Session has expired.
	c.cancelSessionPendingLocked(s, "session expired")
	c.dropSessionTokensLocked(s)
	if s.cancel != nil {
		s.cancel()
	}
	delete(c.sessionsByHash, s.keyHash)
	delete(c.sessionsByID, s.id)
	c.log.Info("session_expired", "session", s.id)
	return false
}

func (c *memoryCore) pruneAllLocked(now time.Time) {
	for _, s := range c.sessionsByID {
		if c.pruneSessionLocked(s, now) {
			c.prunePendingLocked(s, now)
		}
	}
}

func (c *memoryCore) lookupSessionLocked(sessionKey, client string, now time.Time) (*sessionState, error) {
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
	if s.client != client {
		return nil, ErrInvalidSession
	}
	return s, nil
}

// A finite grant covers a request only while it has the full requested
// duration remaining, and a sliding request requires a sliding grant.
func (c *memoryCore) findCoveringGrantLocked(s *sessionState, reqPair grants.Pair, spec pairGrantSpec, now time.Time, repoID int64, awsSourceIP string) *grantState {
	var best *grantState
	checkCandidates := func(list []*grantState) {
		for _, g := range list {
			if !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, reqPair, repoID) {
				continue
			}
			if g.awsSourceIP() != awsSourceIP {
				continue
			}
			if g.hetznerScope != nil && !slices.ContainsFunc(g.hetznerScope, func(p grants.Pair) bool {
				return grants.Covers(p, reqPair)
			}) {
				continue
			}
			if g.accessDuration == 0 {
				best = g
				return
			}
			if spec.accessDur == 0 || !g.coversFinite(spec, now) {
				continue
			}
			if best == nil || (best.accessDuration != 0 && g.expiry().After(best.expiry())) {
				best = g
			}
		}
	}
	checkCandidates(s.grantIndex[pairIndexKey(reqPair)])
	if wideKey, ok := wideIndexKey(reqPair); ok {
		checkCandidates(s.grantIndex[wideKey])
	}
	return best
}

func (g *grantState) coversFinite(spec pairGrantSpec, now time.Time) bool {
	if spec.refresh {
		return g.refreshable && g.accessDuration >= spec.accessDur
	}
	return !g.expiry().Before(spec.expiry(now))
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

func (c *memoryCore) useTokenLocked(s *sessionState, rec *tokenRecord, now time.Time) {
	for _, grant := range rec.backing {
		if c.isGrantLiveLocked(grant, now) {
			grant.use(s, now)
		}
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

func (c *memoryCore) cancelSessionPendingLocked(s *sessionState, reason string) {
	now := c.now().UTC()
	for pHash, pr := range s.pending {
		c.markPendingTerminalLocked(pr, RequestExpired, reason, now)
		delete(c.pendingByHash, pHash)
	}
	s.pending = make(map[[32]byte]*pendingRequest)
	s.pendingOrd = nil
}

func (c *memoryCore) dropSessionTokensLocked(s *sessionState) {
	for _, g := range s.grants {
		c.stopGrantTimersLocked(g)
		g.tokens = nil
		g.revoked = true
		g.cancelLocked()
	}
	for _, rec := range s.tokenIndex {
		c.forgetTokenLocked(rec)
	}
	clear(s.tokenIndex)
	s.grants = make(map[string]*grantState)
	s.grantOrder = nil
	s.grantIndex = make(map[string][]*grantState)
}

func (c *memoryCore) Capabilities(_ context.Context, client, sessionKey string) (*CapabilitiesResult, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	perms := slices.Concat(
		githubpolicy.PermissionCapabilities(),
		sshpolicy.SigningPermissionCapabilities(),
		secretpolicy.PermissionCapabilities(),
		sshpolicy.BoxPermissionCapabilities(),
		hetznerpolicy.PermissionCapabilities(),
	)

	repoPolicies := githubpolicy.Capabilities(c.cfg.GitHub.Repos)

	boxes := sshpolicy.BoxCapabilities(c.cfg.Boxes)

	secrets := secretpolicy.Capabilities(c.cfg.Secrets)

	hetznerProjects := hetznerpolicy.Capabilities(c.cfg.Hetzner.Projects)

	res := &CapabilitiesResult{
		Permissions:      perms,
		GitHubScope:      githubpolicy.Scope,
		RepoPolicies:     repoPolicies,
		Boxes:            boxes,
		Secrets:          secrets,
		AWSTemplates:     c.cfg.AWS.DescribeTemplates(),
		HetznerProjects:  hetznerProjects,
		ApprovalFree:     c.cfg.ApprovalFreeRules(),
		SigningPublicKey: c.signingPubKey,
		CommitIdentity: sshpolicy.NewCommitIdentityCapability(
			c.signingPubKey, c.cfg.GitHub.Identity.Name, c.cfg.GitHub.Identity.Email),
		Lifetimes: LifetimesCapability{
			Default: c.cfg.Lifetimes.Access.Std().String(),
			Maximum: "365d",
			Options: []string{"default", "duration", "never"},
		},
	}
	res.Agent, res.AWSTemplates = c.agentCapabilityLocked(res.AWSTemplates)
	if c.sshCASigner != nil {
		res.SSHCertificateLifetime = c.cfg.Lifetimes.SessionIdle.Std().String()
	}
	if c.cf != nil {
		res.Cloudflare = c.cf.Capability()
		res.Permissions = append(res.Permissions, res.Cloudflare.PermissionCapabilities()...)
	}

	if sessionKey != "" {
		now := c.now().UTC()
		s, err := c.lookupSessionLocked(sessionKey, client, now)
		if err != nil {
			return nil, err
		}
		s.lastUsedAt.record(now)
		res.BranchPrefix = githubpolicy.BranchPrefix(s.id)
		if c.sshCASigner != nil {
			// Certificates use the idle timeout the session was created with,
			// which differs from the config after a reload.
			res.SSHCertificateLifetime = s.idleTimeout.String()
		}
		for _, gid := range s.grantOrder {
			if g, ok := s.grants[gid]; ok && c.isGrantLiveLocked(g, now) {
				res.LiveGrants = append(res.LiveGrants, grantToView(g))
			}
		}
	}

	return res, nil
}

// agentCapabilityLocked builds the agent connection facts from the config and
// fills each AWS template's credentials_uri from the agent origin.
func (c *memoryCore) agentCapabilityLocked(templates []aws.TemplateDescription) (*AgentCapability, []aws.TemplateDescription) {
	a := c.cfg.Agent
	if a.IsZero() {
		return nil, templates
	}
	if a.HTTPSOrigin != "" {
		for i := range templates {
			templates[i].CredentialsURI = a.HTTPSOrigin + aws.Endpoint + templates[i].Name
		}
	}
	return &AgentCapability{
		HTTPSOrigin:    a.HTTPSOrigin,
		SSHHost:        a.SSHHost,
		SSHPort:        a.EffectiveSSHPort(c.cfg.SSH.Addr),
		KnownHostsPath: a.KnownHostsPath,
		CACertPath:     a.CACertPath,
	}, templates
}

func (c *memoryCore) RequestAccess(ctx context.Context, req RequestAccessInput) (*RequestAccessResult, error) {
	var (
		mints      []deferredMint
		autoGrants []*grantState
	)
	res, err := c.requestAccess(ctx, req, &mints, &autoGrants)
	if err != nil || len(mints) == 0 {
		return res, err
	}
	failures := c.runDeferredMints(ctx, mints)
	if len(failures) == 0 {
		return res, nil
	}
	res.Tokens = withoutFailed(res.Tokens, mints, failures)
	res.AutoGrantedPairs = withoutPairs(res.AutoGrantedPairs, failures)
	if res.GrantedImmediately {
		res.Pairs = withoutPairs(res.Pairs, failures)
		c.mu.Lock()
		describeSurvivingGrantsLocked(res, autoGrants)
		c.mu.Unlock()
	}
	res.Failures = append(res.Failures, failures...)
	if res.RequestID == "" && len(res.AutoGrantedPairs) == 0 {
		return nil, failuresError(res.Failures)
	}
	return res, nil
}

func (c *memoryCore) requestAccess(ctx context.Context, req RequestAccessInput, mints *[]deferredMint, autoGrants *[]*grantState) (*RequestAccessResult, error) {
	if len(req.Pairs) == 0 {
		return nil, errors.New("at least one (permission, target) pair is required")
	}
	if len(req.Pairs) > maxPairsPerRequest {
		return nil, ErrTooManyPairs
	}

	c.mu.Lock()
	cfg, catalog, cf, resolver := c.cfg, c.catalog, c.cf, c.repoResolver
	c.mu.Unlock()

	parsed := make([]grants.Pair, 0, len(req.Pairs))
	for _, p := range req.Pairs {
		canon, err := grants.ParsePair(p.Permission, p.Target, catalog)
		if err != nil {
			return nil, err
		}
		parsed = append(parsed, canon)
	}
	canonicalPairs, err := grants.CanonicalizePairs(parsed)
	if err != nil {
		return nil, err
	}
	if err := cf.CheckPairs(ctx, canonicalPairs); err != nil {
		return nil, err
	}

	repoBindings, err := c.prepareRepoBindings(ctx, req, parsed, cfg, resolver)
	if err != nil {
		return nil, err
	}

	specByPair := make(map[grants.Pair]pairGrantSpec, len(parsed))
	sourceIPByPair := make(map[grants.Pair]string, len(parsed))
	for i, pair := range parsed {
		input := req.Pairs[i]
		var awsSourceIP string
		if aws.IsPermission(pair.Permission) {
			tmpl := cfg.AWS.Templates[pair.Target.AWS.Template]
			var err error
			awsSourceIP, err = tmpl.ValidateAgentSourceIP(input.SourceIP)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", pair, err)
			}
		} else if input.SourceIP != "" {
			return nil, fmt.Errorf("%s: source_ip is only supported for aws:assume", pair)
		}
		lifetime, refresh := input.Lifetime, input.Refresh
		if lifetime == "" {
			lifetime = req.Lifetime
		}
		if refresh == nil {
			refresh = req.Refresh
		}
		spec, err := parseGrantSpec(lifetime, refresh, cfg.Lifetimes.Access.Std())
		if err != nil {
			return nil, fmt.Errorf("%s: %w", pair, err)
		}
		if previous, ok := specByPair[pair]; ok {
			if previous.accessDur != spec.accessDur || previous.refresh != spec.refresh ||
				(previous.lifetimeLabel == "default") != (spec.lifetimeLabel == "default") {
				return nil, fmt.Errorf("conflicting lifetimes or refresh settings for %s", pair)
			}
			if sourceIPByPair[pair] != awsSourceIP {
				return nil, fmt.Errorf("conflicting source_ip settings for %s", pair)
			}
			continue
		}
		specByPair[pair] = spec
		sourceIPByPair[pair] = awsSourceIP
	}
	specs := make([]pairWithSpec, 0, len(canonicalPairs))
	for _, pair := range canonicalPairs {
		var awsSourceIPs []string
		if aws.IsPermission(pair.Permission) {
			awsSourceIPs = cfg.AWS.Templates[pair.Target.AWS.Template].CanonicalSourceIPs()
		}
		specs = append(specs, pairWithSpec{
			pair:         pair,
			spec:         specByPair[pair],
			awsSourceIP:  sourceIPByPair[pair],
			awsSourceIPs: awsSourceIPs,
		})
	}
	for i := range specs {
		specs[i].scope = hetznerGrantScope(specs[i].pair, specs)
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	if c.closed {
		return nil, ErrClosed
	}

	if cfg != c.cfg {
		return nil, ErrConfigChanged
	}
	client, configured := cfg.Clients[req.Client]
	if (c.requireConfiguredClient && !configured) ||
		(req.ClientTokenHash != "" && client.TokenHash != req.ClientTokenHash) {
		return nil, ErrInvalidClientToken
	}

	var (
		s              *sessionState
		newSessionKey  string
		missing        []pairWithSpec
		coveringGrants []*grantState
		coveredSpecs   []pairWithSpec
		coveredPairs   []grants.Pair
	)
	if req.SessionKey == "" {
		count := 0
		limit := cfg.Clients[req.Client].SessionLimit()
		for _, session := range c.sessionsByID {
			if session.client == req.Client && c.pruneSessionLocked(session, now) {
				count++
			}
		}
		if count >= limit {
			return nil, fmt.Errorf("client session limit reached (%d); use an existing session key or end an existing session", limit)
		}
		missing = specs
	} else {
		var err error
		s, err = c.lookupSessionLocked(req.SessionKey, req.Client, now)
		if err != nil {
			return nil, err
		}
		s.lastUsedAt.record(now)

		// Subtract only pairs covered by live grants that satisfy each pair's
		// effective lifetime and refreshability (O(1) per pair via grantIndex).
		coveringGrants = make([]*grantState, 0, len(specs))
		coveredSpecs = make([]pairWithSpec, 0, len(specs))
		coveredPairs = make([]grants.Pair, 0, len(specs))
		for _, ps := range specs {
			if cg := c.findCoveringGrantLocked(s, ps.pair, ps.spec, now, repoBindings[repoSlug(ps.pair)].id, ps.awsSourceIP); cg != nil {
				coveringGrants = append(coveringGrants, cg)
				coveredSpecs = append(coveredSpecs, ps)
				coveredPairs = append(coveredPairs, ps.pair)
			} else {
				missing = append(missing, ps)
			}
		}
	}

	// Split missing pairs into approval:none (auto-granted immediately, grouped
	// by effective spec) and pairs that require human approval (§6a).
	// IsAutoApprovedPair already drops the automatic path for source_ip_from_agent
	// templates without an operator source_ips ceiling; if a human approver exists
	// the pair enters approvalSpecs, otherwise only that pair is rejected.
	var autoSpecs, approvalSpecs []pairWithSpec
	var rejectedFailures []PairFailure
	for _, ps := range missing {
		if c.isAutoApprovedPair(ps.pair) {
			autoSpecs = append(autoSpecs, ps)
		} else if cfg.ForbidsAutoApproval(ps.pair) && !cfg.HasApproverForPairs([]grants.Pair{ps.pair}) {
			rejectedFailures = append(rejectedFailures, PairFailure{
				Pair:   ps.pair,
				Reason: fmt.Sprintf("AWS template %q has source_ip_from_agent without an operator source_ips ceiling and cannot be auto-approved (access: none)", ps.pair.Target.AWS.Template),
			})
		} else {
			approvalSpecs = append(approvalSpecs, ps)
		}
	}

	if len(autoSpecs) == 0 && len(approvalSpecs) == 0 {
		if len(coveringGrants) > 0 {
			lifetime := coveringGrants[0].lifetime
			allRefresh := true
			var earliestEnd time.Time
			for _, g := range coveringGrants {
				if g.lifetime != lifetime {
					lifetime = "mixed"
				}
				allRefresh = allRefresh && g.refreshable
				earliestEnd = earliestDeadline(earliestEnd, g.expiry())
			}

			return &RequestAccessResult{
				AlreadyGranted: true,
				ReusedTokens:   c.reusedTokensLocked(s, coveredSpecs, nil, now),
				SessionKey:     newSessionKey,
				SessionID:      s.id,
				Status:         RequestApproved,
				Pairs:          coveredPairs,
				Lifetime:       lifetime,
				Refresh:        allRefresh,
				ExpiresAt:      earliestEnd,
				Failures:       rejectedFailures,
			}, nil
		}
		return nil, failuresError(rejectedFailures)
	}

	if s == nil {
		plainKey, keyHash, err := generateSessionKey()
		if err != nil {
			return nil, err
		}
		sid, err := generateRandomID("")
		if err != nil {
			return nil, err
		}
		sCtx, sCancel := context.WithCancel(c.baseCtx)
		s = &sessionState{
			id:          sid,
			client:      req.Client,
			keyHash:     keyHash,
			createdAt:   now,
			idleTimeout: cfg.Lifetimes.SessionIdle.Std(),
			ctx:         sCtx,
			cancel:      sCancel,
			grants:      make(map[string]*grantState),
			grantIndex:  make(map[string][]*grantState),
			tokenIndex:  make(map[tokenKey]*tokenRecord),
			pending:     make(map[[32]byte]*pendingRequest),
		}
		s.lastUsedAt.record(now)
		c.sessionsByHash[keyHash] = s
		c.sessionsByID[sid] = s
		newSessionKey = plainKey
		c.log.Info("session_created", "session", sid, "client", req.Client)
	}

	var (
		autoGrantID      string
		autoExpiresAt    time.Time
		autoGrantedPairs []grants.Pair
		autoTokens       []IssuedToken
		autoLabel        string
		autoRefresh      bool
	)
	if len(autoSpecs) > 0 {
		autoRefresh = true
		for _, item := range autoSpecs {
			gid, idErr := generateRandomID("gr_")
			if idErr != nil {
				return nil, idErr
			}
			gExp := item.spec.expiry(now)
			autoRefresh = autoRefresh && item.spec.refresh
			gCtx, gCancel := context.WithCancel(s.ctx)
			g := &grantState{
				id:             gid,
				repoBindings:   repoBindings,
				sessionID:      s.id,
				approvedBy:     "policy:none",
				pairs:          []grants.Pair{item.pair},
				hetznerScope:   item.scope,
				lifetime:       item.spec.lifetimeLabel,
				accessDuration: item.spec.accessDur,
				approvedAt:     now,
				refreshable:    item.spec.refresh,
				autoApproved:   true,
				ctx:            gCtx,
				cancel:         gCancel,
			}
			if aws.IsPermission(item.pair.Permission) {
				g.awsLease = aws.NewLease(item.pair.Target.AWS, item.awsSourceIP)
			}
			tok, mint, err := c.issueTokenLocked(s, g, item.pair)
			if err != nil {
				g.cancelLocked()
				return nil, err
			}
			if tok.Token != "" {
				autoTokens = append(autoTokens, tok)
			}
			if mint.grant != nil {
				*mints = append(*mints, mint)
			}
			s.grants[gid] = g
			s.grantOrder = append(s.grantOrder, gid)
			c.indexGrantLocked(s, g)
			c.scheduleGrantExpiryLocked(g, now)
			*autoGrants = append(*autoGrants, g)
			if autoGrantID == "" {
				autoGrantID = gid
				autoLabel = item.spec.lifetimeLabel
			}
			if autoLabel != item.spec.lifetimeLabel {
				autoLabel = "mixed"
			}
			autoExpiresAt = earliestDeadline(autoExpiresAt, gExp)
			autoGrantedPairs = append(autoGrantedPairs, g.pairs...)
			c.log.Info("grant_auto_approved",
				"session", s.id,
				"grant", gid,
				"pairs", formatPairList(g.pairs),
				"lifetime", item.spec.lifetimeLabel,
				"refresh", item.spec.refresh,
				"expires_at", formatGrantExpiry(gExp),
			)
		}
	}

	c.updateTokenMetadataLocked(autoTokens, now)
	reused := c.reusedTokensLocked(s, slices.Concat(coveredSpecs, autoSpecs), autoTokens, now)
	if len(approvalSpecs) == 0 {
		return &RequestAccessResult{
			GrantedImmediately: true,
			GrantID:            autoGrantID,
			SessionKey:         newSessionKey,
			SessionID:          s.id,
			Status:             RequestApproved,
			Pairs:              autoGrantedPairs,
			AutoGrantedPairs:   autoGrantedPairs,
			Tokens:             autoTokens,
			ReusedTokens:       reused,
			Lifetime:           autoLabel,
			Refresh:            autoRefresh,
			ExpiresAt:          autoExpiresAt,
			Failures:           rejectedFailures,
		}, nil
	}

	approvalPairs := make([]grants.Pair, len(approvalSpecs))
	anyRefresh := false
	displayLifetime := approvalSpecs[0].spec.lifetimeLabel
	for i, ps := range approvalSpecs {
		approvalPairs[i] = ps.pair
		if ps.spec.refresh {
			anyRefresh = true
		}
		if ps.spec.lifetimeLabel != displayLifetime {
			displayLifetime = "mixed"
		}
	}

	reqID, err := generateRandomID("")
	if err != nil {
		return nil, err
	}

	privateRead := false
	for _, p := range approvalPairs {
		if githubpolicy.IsPrivateRead(p.Permission) {
			privateRead = true
			break
		}
	}

	expiresAt := now.Add(requestExpiryDuration)
	pr := &pendingRequest{
		id:           reqID,
		repoBindings: bindingsForPairs(repoBindings, approvalPairs),
		sessionID:    s.id,
		pairs:        approvalPairs,
		pairSpecs:    approvalSpecs,
		lifetime:     displayLifetime,
		refresh:      anyRefresh,
		privateRead:  privateRead,
		createdAt:    now,
		expiresAt:    expiresAt,
		state:        RequestPending,
		done:         make(chan struct{}),
	}
	// Gateway-owned 15-minute expiry timer (§5.2 step 8). The timer runs
	// on the monotonic clock while expiresAt is wall time, so re-arm for
	// the remainder if the wall clock is still short of it.
	var expire func()
	expire = func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		now := c.now().UTC()
		if pr.state == RequestPending && !c.closed && now.Before(pr.expiresAt) {
			pr.expiryTimer = time.AfterFunc(pr.expiresAt.Sub(now), expire)
			return
		}
		c.expirePendingIfDueLocked(pr, now)
	}
	pr.expiryTimer = time.AfterFunc(requestExpiryDuration, expire)

	reqHash := sha256.Sum256([]byte(reqID))
	s.pending[reqHash] = pr
	s.pendingOrd = append(s.pendingOrd, reqHash)
	c.pendingByHash[reqHash] = pr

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
		Tokens:           autoTokens,
		ReusedTokens:     reused,
		Lifetime:         displayLifetime,
		Refresh:          anyRefresh,
		ExpiresAt:        expiresAt,
		Failures:         rejectedFailures,
	}, nil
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
	}
	return hex.EncodeToString(digest.Sum(nil))
}

func (c *memoryCore) ApprovePageView(_ context.Context, requestID string) (*ApprovePageView, error) {
	reqHash := sha256.Sum256([]byte(requestID))
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()

	pr, ok := c.pendingByHash[reqHash]
	if !ok {
		return nil, ErrRequestNotFound
	}
	c.expirePendingIfDueLocked(pr, now)

	specs := c.approvalSpecsLocked(pr)
	pairViews := make([]ApprovePairView, 0, len(specs))
	for _, ps := range specs {
		pv := ApprovePairView{
			Pair: ps.pair, AccessDuration: ps.spec.accessDur,
			Lifetime: ps.spec.lifetimeLabel, Refresh: ps.spec.refresh,
			AWSIPLocked:  len(ps.awsSourceIPs) > 0 || ps.awsSourceIP != "",
			AWSSourceIPs: slices.Clone(ps.awsSourceIPs),
			AWSSourceIP:  ps.awsSourceIP,
		}
		pairViews = append(pairViews, pv)
	}

	for i := range pairViews {
		if b, ok := pr.repoBindings[repoSlug(pairViews[i].Pair)]; ok {
			pairViews[i].RepoFullName, pairViews[i].RepoID = b.slug, b.id
		}
	}

	return &ApprovePageView{
		Terms:        approvalTerms(pr.id, specs),
		Instance:     c.cfg.Instance,
		RequestID:    pr.id,
		ShortID:      shortID(pr.id),
		State:        pr.state,
		Reason:       pr.reason,
		SessionID:    pr.sessionID,
		SessionShort: shortID(pr.sessionID),
		Pairs:        append([]grants.Pair(nil), pr.pairs...),
		PairViews:    pairViews,
		Lifetime:     pr.lifetime,
		Refresh:      pr.refresh,
		PrivateRead:  pr.privateRead,
		CreatedAt:    pr.createdAt,
		ExpiresAt:    pr.expiresAt,
		ExpiresIn:    max(0, pr.expiresAt.Sub(now)),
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

	pr, ok := c.pendingByHash[reqHash]
	if !ok {
		return nil, ErrRequestNotFound
	}
	c.expirePendingIfDueLocked(pr, now)
	if pr.state != RequestPending {
		return &ApproveRequestResult{
			RequestID: pr.id,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    pr.reason,
		}, ErrRequestNotPending
	}
	s, ok := c.sessionsByID[pr.sessionID]
	if !ok {
		c.markPendingTerminalLocked(pr, RequestExpired, "session_ended", now)
		return nil, ErrInvalidSession
	}
	if !c.canApproveAllPairs(effectiveUsername, effectiveGroups, pr.pairs) {
		c.log.Warn("approval_denied", "session", pr.sessionID, "request", requestID, "actor", effectiveUsername)
		return &ApproveRequestResult{
			RequestID: pr.id,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    "not_authorized",
		}, ErrNotAuthorized
	}
	// Do not hold the core lock across a GitHub request. The pending
	// request's bindings are immutable. Recheck approval state after the
	// lookup, in case the request or session ended while it was in flight.
	var repoBindings map[string]repoBinding
	if len(pr.repoBindings) > 0 {
		resolver := c.repoResolver
		c.mu.Unlock()
		resolved, err := c.approveRepoBindings(ctx, pr.repoBindings, resolver)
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
		// Use the latest login after the lookup. RecordUserIdentity shares
		// this lock, so the checked identity remains current through installation.
		_, _, effectiveUsername, effectiveGroups = c.resolveActor(ctx, actorUsername, actorGroups)
		if !c.canApproveAllPairs(effectiveUsername, effectiveGroups, pr.pairs) {
			return nil, ErrNotAuthorized
		}
		repoBindings = resolved
	}
	// Resolve and verify after the repository check, while holding the same
	// lock that guards grant issuance and config reload.
	specs := c.approvalSpecsLocked(pr)
	submitted, hasTerms := ctx.Value(approvalTermsCtxKey{}).(string)
	if !hasTerms || submitted == "" || submitted != approvalTerms(pr.id, specs) {
		return nil, ErrApprovalTermsChanged
	}

	// Seed userIdentities for direct non-UI callers that did not log in first;
	// if the user already logged in, recordIfAbsent preserves their latest identity.
	c.userIdentities.recordIfAbsent(actorIssuer, actorSub, effectiveUsername, effectiveGroups)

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

	firstGrantID := grantIDs[0]
	var earliestExp time.Time
	for i, item := range specs {
		grantID := grantIDs[i]
		expiresAt := item.spec.expiry(now)

		gCtx, gCancel := context.WithCancel(s.ctx)
		g := &grantState{
			id:             grantID,
			repoBindings:   repoBindings,
			sessionID:      pr.sessionID,
			approvedBy:     effectiveUsername,
			approverIssuer: actorIssuer,
			approverSub:    actorSub,
			pairs:          []grants.Pair{item.pair},
			hetznerScope:   item.scope,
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
		c.bindExistingTokenLocked(s, g, item.pair)
		pr.approvedTokenPairs = append(pr.approvedTokenPairs, approvedTokenPair{grantID: grantID, pair: item.pair})
		earliestExp = earliestDeadline(earliestExp, expiresAt)
		c.log.Info("grant_approved",
			"session", pr.sessionID,
			"grant", grantID,
			"request", pr.id,
			"approver", effectiveUsername,
			"pairs", formatPairList(g.pairs),
			"lifetime", item.spec.lifetimeLabel,
			"refresh", item.spec.refresh,
			"expires_at", formatGrantExpiry(expiresAt),
		)
	}

	s.lastUsedAt.record(now)
	pr.pairSpecs = specs
	pr.approvedExpiry = earliestExp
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

// DeclineRequest ends a pending request immediately and wakes access_status
// with status "declined", requiring actorUsername/effectiveGroups to be
// authorized for every pair in the request (§5.2 step 4, §6a).
func (c *memoryCore) DeclineRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) error {
	reqHash := sha256.Sum256([]byte(requestID))
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now().UTC()
	_, _, actorUsername, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)

	pr, ok := c.pendingByHash[reqHash]
	if !ok {
		return ErrRequestNotFound
	}
	c.expirePendingIfDueLocked(pr, now)
	if pr.state != RequestPending {
		return ErrRequestNotPending
	}
	if !c.canApproveAllPairs(actorUsername, effectiveGroups, pr.pairs) {
		c.log.Warn("approval_decline_denied", "request", requestID, "actor", actorUsername)
		return ErrNotAuthorized
	}
	c.markPendingTerminalLocked(pr, RequestDeclined, "request_declined", now)

	c.log.Info("request_declined", "session", pr.sessionID, "request", pr.id, "actor", actorUsername)
	return nil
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

	reqHash := sha256.Sum256([]byte(req.RequestID))
	c.mu.Lock()
	now := c.now().UTC()
	s, err := c.lookupSessionLocked(req.SessionKey, req.Client, now)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	pr, ok := s.pending[reqHash]
	if !ok {
		c.mu.Unlock()
		return nil, ErrRequestNotFound
	}
	c.expirePendingIfDueLocked(pr, now)
	if c.pendingPastGraceLocked(pr, now) {
		c.mu.Unlock()
		return nil, ErrRequestNotFound
	}
	s.lastUsedAt.record(now)
	doneCh := pr.done
	state := pr.state
	res := &AccessStatusResult{
		RequestID: pr.id,
		Status:    state,
		Pairs:     append([]grants.Pair(nil), pr.pairs...),
		ExpiresAt: pr.expiresAt,
		Reason:    pr.reason,
	}
	var mints []deferredMint
	if state != RequestPending || waitSec == 0 {
		if state == RequestApproved {
			res.ExpiresAt = pr.approvedExpiry
			toks, tokErr := c.issueApprovedTokensLocked(s, pr, now, &mints)
			if tokErr != nil {
				c.mu.Unlock()
				return nil, tokErr
			}
			res.Tokens = toks
			res.ReusedTokens = c.reusedTokensLocked(s, pr.pairSpecs, toks, now)
		}
		c.mu.Unlock()
		return c.finishAccessStatus(ctx, res, pr, mints)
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
	wakeNow := c.now().UTC()
	c.expirePendingIfDueLocked(pr, wakeNow)
	res.Status = pr.state
	res.Reason = pr.reason
	if pr.state == RequestApproved {
		res.ExpiresAt = pr.approvedExpiry
		toks, tokErr := c.issueApprovedTokensLocked(s, pr, wakeNow, &mints)
		if tokErr != nil {
			c.mu.Unlock()
			return nil, tokErr
		}
		res.Tokens = toks
		res.ReusedTokens = c.reusedTokensLocked(s, pr.pairSpecs, toks, wakeNow)
	}
	c.mu.Unlock()
	return c.finishAccessStatus(ctx, res, pr, mints)
}

// finishAccessStatus completes upstream minting and records which pairs failed
// so later polls return the same issuance outcome.
func (c *memoryCore) finishAccessStatus(ctx context.Context, res *AccessStatusResult, pr *pendingRequest, mints []deferredMint) (*AccessStatusResult, error) {
	var failures []PairFailure
	if len(mints) > 0 {
		failures = c.runDeferredMints(ctx, mints)
		res.Tokens = withoutFailed(res.Tokens, mints, failures)
	}
	// The issuance outcome is kept on the request, apart from the approval,
	// so every later poll reports the same failures and surviving pairs.
	c.mu.Lock()
	pr.failures = append(pr.failures, failures...)
	if len(pr.failures) > 0 {
		res.Failures = slices.Clone(pr.failures)
		res.Pairs = withoutPairs(pr.pairs, pr.failures)
	}
	c.mu.Unlock()
	if len(res.Failures) > 0 && len(res.Pairs) == 0 {
		return nil, failuresError(res.Failures)
	}
	return res, nil
}

func (c *memoryCore) issueApprovedTokensLocked(s *sessionState, pr *pendingRequest, now time.Time, mints *[]deferredMint) ([]IssuedToken, error) {
	if pr.state != RequestApproved || pr.tokensIssued || len(pr.approvedTokenPairs) == 0 {
		return nil, nil
	}
	if _, alive := c.sessionsByID[s.id]; !alive {
		pr.tokensIssued = true
		pr.approvedTokenPairs = nil
		return nil, nil
	}
	pr.tokensIssued = true
	pending := pr.approvedTokenPairs
	pr.approvedTokenPairs = nil
	issued := make([]IssuedToken, 0, len(pending))
	for _, ap := range pending {
		g, ok := s.grants[ap.grantID]
		if !ok || !c.isGrantLiveLocked(g, now) {
			continue
		}
		tok, mint, err := c.issueTokenLocked(s, g, ap.pair)
		if err != nil {
			return nil, err
		}
		if tok.Token != "" {
			issued = append(issued, tok)
		}
		if mint.grant != nil {
			*mints = append(*mints, mint)
		}

	}
	c.updateTokenMetadataLocked(issued, now)
	return issued, nil
}

func (c *memoryCore) ReleaseAccess(_ context.Context, client, sessionKey string) error {
	c.mu.Lock()
	now := c.now().UTC()
	s, err := c.lookupSessionLocked(sessionKey, client, now)
	if err != nil {
		c.mu.Unlock()
		return err
	}
	grantCount := len(s.grants)
	c.cancelSessionPendingLocked(s, "released by agent")
	c.dropSessionTokensLocked(s)
	s.lastUsedAt.record(now)
	sid := s.id
	c.mu.Unlock()

	c.log.Info("access_released", "session", sid, "grants_released", grantCount)
	return nil
}

func (c *memoryCore) Authorize(ctx context.Context, client, sessionKey string, pair grants.Pair) (*AuthorizationResult, error) {
	return c.authorizeWithRepo(ctx, []grants.Pair{pair}, func(now time.Time) (*sessionState, error) {
		return c.lookupSessionLocked(sessionKey, client, now)
	}, false)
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
		for _, pr := range s.pending {
			c.expirePendingIfDueLocked(pr, now)
			if c.pendingPastGraceLocked(pr, now) {
				continue
			}
			for _, p := range pr.pairs {
				if grants.Covers(p, pair) {
					switch pr.state {
					case RequestExpired:
						return nil, fmt.Errorf("%w: missing %s", ErrRequestExpired, pair.String())
					case RequestDeclined:
						return nil, fmt.Errorf("%w: missing %s", ErrRequestDeclined, pair.String())
					}
				}
			}
		}
		return nil, fmt.Errorf("%w: missing %s", ErrAccessDenied, pair.String())
	}

	if !c.isGrantLiveLocked(matched, now) {
		return nil, ErrAccessDenied
	}
	if countsAsUse(ctx) {
		c.usePairLocked(s, pair, now, repoID)
	}
	return &AuthorizationResult{
		RepoID:    repoID,
		SessionID: matched.sessionID,
		GrantID:   matched.id,
		ExpiresAt: matched.expiry(),
		Ctx:       matched.ctx,
		Done:      matched.ctx.Done(),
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

func (c *memoryCore) IssueSSHCertificate(_ context.Context, client, sessionKey, publicKey string) (*sshpolicy.SSHCertificateResult, error) {
	pub, err := sshpolicy.CheckIssueCertificate(c.sshCASigner, publicKey)
	if err != nil {
		return nil, err
	}

	c.mu.Lock()
	now := c.now().UTC()
	s, err := c.lookupSessionLocked(sessionKey, client, now)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	s.lastUsedAt.record(now)
	sessionID := s.id
	idle := s.idleTimeout
	c.mu.Unlock()

	res, serial, err := sshpolicy.IssueCertificate(c.sshCASigner, pub, sessionID, now, idle)
	if err != nil {
		return nil, err
	}
	c.log.Info("ssh_certificate_issued",
		"session", sessionID,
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

func (c *memoryCore) AuthorizeToken(ctx context.Context, rawToken, requestedDest string) (*TokenAuthResult, error) {
	meta, mint, err := c.authorizeToken(ctx, rawToken, requestedDest)
	if err != nil || mint == nil {
		return meta, err
	}
	// Fetch the upstream credential outside c.mu.
	mintCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	stop := context.AfterFunc(meta.Ctx, cancel)
	defer stop()
	val, err := mint.cf.TokenForPair(mintCtx, mint.ctx, mint.grant.id, mint.pair, mint.end)
	if meta.Ctx.Err() != nil {
		return meta, ErrInvalidToken
	}
	if err != nil {
		return meta, fmt.Errorf("%w: %s", ErrAccessDenied, cloudflare.ErrMint)
	}
	meta.SecretValue = val
	meta.OnUpstreamStatus = mint.cf.RejectionHandler(mint.grant.id, mint.pair, val)
	return meta, nil
}

func (c *memoryCore) authorizeToken(ctx context.Context, rawToken, requestedDest string) (*TokenAuthResult, *deferredMint, error) {
	if !strings.HasPrefix(rawToken, tokenPrefix) {
		return nil, nil, ErrInvalidToken
	}
	canonDest, err := secretpolicy.CanonicalHTTPSOrigin(requestedDest)
	if err != nil {
		return nil, nil, ErrInvalidToken
	}
	hash := sha256.Sum256([]byte(rawToken))
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := c.now().UTC()

	rec := c.tokensByHash[hash]
	if rec == nil || aws.IsPermission(rec.key.pair.Permission) || rec.key.project != "" {
		return nil, nil, ErrInvalidToken
	}
	s := c.sessionsByID[rec.sessionID]
	g := c.bestTokenGrantLocked(rec, now)
	if s == nil {
		return nil, nil, ErrInvalidToken
	}
	if g == nil {
		return nil, nil, ErrAccessDenied
	}
	pair := rec.key.pair
	meta := &TokenAuthResult{
		SessionID: rec.sessionID, GrantID: g.id, SecretName: pair.Target.Secret,
		Destination: rec.destination, Ctx: rec.ctx, Done: g.ctx.Done(),
	}
	if pair.Target.Kind == grants.TargetCloudflare {
		meta.SecretName = pair.String()
	}
	if rec.destination != canonDest {
		return meta, nil, ErrDestinationMismatch
	}
	if pair.Target.Kind == grants.TargetCloudflare {
		if c.cf == nil {
			return nil, nil, ErrAccessDenied
		}
		if countsAsUse(ctx) {
			c.useTokenLocked(s, rec, now)
		}
		meta.Inject = secretpolicy.InjectConfig{Header: cloudflare.ForwardingHeader}
		meta.UpstreamCA = c.cf.UpstreamCA()
		meta.ExpiresAt = g.expiry()
		return meta, &deferredMint{cf: c.cf, grant: g, pair: pair, ctx: g.ctx, end: g.expiry()}, nil
	}
	inj, ok := secretpolicy.Resolve(c.cfg.Secrets, meta.SecretName, rec.destination)
	if !ok {
		return meta, nil, ErrAccessDenied
	}
	if countsAsUse(ctx) {
		c.useTokenLocked(s, rec, now)
	}
	meta.SecretValue = inj.Value
	meta.Inject = inj.Inject
	meta.UpstreamCA = inj.UpstreamCA
	meta.Upgrade = inj.Upgrade
	meta.ExpiresAt = g.expiry()
	return meta, nil, nil
}

func (c *memoryCore) AuthorizeHetznerToken(_ context.Context, rawToken, project string) (*hetznerpolicy.HetznerAuthResult, error) {
	if !strings.HasPrefix(rawToken, tokenPrefix) || !hetznerpolicy.ValidHetznerProjectName(project) {
		return nil, ErrInvalidToken
	}
	hash := sha256.Sum256([]byte(rawToken))
	c.mu.RLock()
	defer c.mu.RUnlock()
	now := c.now().UTC()
	rec := c.tokensByHash[hash]
	if rec == nil || rec.key.project == "" {
		return nil, ErrInvalidToken
	}
	s := c.sessionsByID[rec.sessionID]
	best := c.bestTokenGrantLocked(rec, now)
	if s == nil {
		return nil, ErrInvalidToken
	}
	if best == nil {
		return nil, ErrAccessDenied
	}
	meta := &hetznerpolicy.HetznerAuthResult{
		SessionID: s.id, GrantID: best.id, Project: rec.key.project,
		Ctx: rec.ctx, Done: s.ctx.Done(),
	}
	if rec.key.project != project {
		return meta, ErrDestinationMismatch
	}
	backing := make(map[grants.Pair][]*grantState)
	for _, g := range rec.backing {
		if !c.isGrantLiveLocked(g, now) {
			continue
		}
		for _, pair := range g.projectPairs() {
			backing[pair] = append(backing[pair], g)
		}
	}
	pairs := make([]grants.Pair, 0, len(backing))
	for pair := range backing {
		pairs = append(pairs, pair)
	}
	if len(pairs) > 0 {
		pairs, _ = grants.CanonicalizePairs(pairs)
	}
	if !hetznerpolicy.AuthorizeProject(c.cfg.Hetzner, project, pairs, meta) {
		return meta, ErrAccessDenied
	}
	// If there is exactly one backing grant, pre-flight can already
	// watch it. With several candidates the proxy determines which ones
	// the route needs before attaching their cancellation contexts.
	if len(rec.backing) == 1 {
		meta.Done = best.ctx.Done()
	}
	// The proxy confirms the same set of grants after route policy checks.
	meta.ConfirmUse = func(used []grants.Pair) ([]context.Context, bool) {
		c.mu.RLock()
		defer c.mu.RUnlock()
		now := c.now().UTC()
		if c.sessionsByID[s.id] != s || c.tokensByHash[hash] != rec || len(used) == 0 {
			return nil, false
		}
		for _, pair := range used {
			if !slices.ContainsFunc(backing[pair], func(g *grantState) bool {
				return c.isGrantLiveLocked(g, now)
			}) {
				return nil, false
			}
		}
		for effective, candidates := range backing {
			if !slices.ContainsFunc(used, func(pair grants.Pair) bool { return grants.Covers(effective, pair) }) {
				continue
			}
			for _, g := range candidates {
				if c.isGrantLiveLocked(g, now) {
					g.use(s, now)
				}
			}
		}
		var contexts []context.Context
		for _, pair := range used {
			var best *grantState
			for _, g := range backing[pair] {
				if c.isGrantLiveLocked(g, now) && preferredGrant(g, best) {
					best = g
				}
			}
			if !slices.Contains(contexts, best.ctx) {
				contexts = append(contexts, best.ctx)
			}
		}
		return contexts, true
	}
	return meta, nil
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
	c.revokeGrantLocked(g)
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
	c.cancelSessionPendingLocked(s, "session revoked")
	c.dropSessionTokensLocked(s)
	if s.cancel != nil {
		s.cancel()
	}
	delete(c.sessionsByHash, s.keyHash)
	delete(c.sessionsByID, sessionID)
	c.mu.Unlock()

	c.log.Info("session_revoked", "session", sessionID, "actor", actorUsername)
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
	for sid, s := range c.sessionsByID {
		c.cancelSessionPendingLocked(s, "all sessions revoked")
		c.dropSessionTokensLocked(s)
		if s.cancel != nil {
			s.cancel()
		}
		delete(c.sessionsByHash, s.keyHash)
		delete(c.sessionsByID, sid)
	}
	c.mu.Unlock()

	c.log.Info("all_revoked", "sessions_revoked", count, "actor", actorUsername)
	return count, nil
}

func (c *memoryCore) StatusSnapshot(ctx context.Context) (*StatusSnapshot, error) {
	actor, _ := actorIdentityFromContext(ctx)
	c.mu.Lock()
	now := c.now().UTC()
	c.pruneAllLocked(now)

	sessions := make([]SessionView, 0, len(c.sessionsByID))
	for _, s := range c.sessionsByID {
		sv := SessionView{
			ID:         s.id,
			ShortID:    shortID(s.id),
			Client:     s.client,
			CreatedAt:  s.createdAt,
			LastUsedAt: s.lastUsedAt.at(),
			IdleFor:    max(0, now.Sub(s.lastUsedAt.at())),
		}
		for _, gid := range s.grantOrder {
			if g, ok := s.grants[gid]; ok && !g.revoked {
				view := grantToView(g)
				view.OwnedByActor = g.ownedBy(actor.issuer, actor.subject)
				sv.Grants = append(sv.Grants, view)
			}
		}
		sessions = append(sessions, sv)
	}
	cfg, reload := c.cfg, c.reloadStatus
	c.mu.Unlock()

	slices.SortFunc(sessions, func(a, b SessionView) int {
		if c := a.CreatedAt.Compare(b.CreatedAt); c != 0 {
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
