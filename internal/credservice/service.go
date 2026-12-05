package credservice

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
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
	autoRefreshLeeway           = 2 * time.Minute
	maxPollsPerSession          = 2
	maxSSHPublicKeyBytes        = 16 << 10
)

type actorIdentity struct {
	issuer  string
	subject string
}

type actorIdentityCtxKey struct{}

// WithActorIdentity attaches the verified OIDC (issuer, subject) to ctx so
// approvals, revocations, and grant refresh re-checks resolve the latest
// login-recorded groups keyed by (issuer, subject) (§5.4, §5.6).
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

type userGroupsStore struct {
	mu     sync.RWMutex
	groups map[actorIdentity][]string
}

func newUserGroupsStore() *userGroupsStore {
	return &userGroupsStore{groups: make(map[actorIdentity][]string)}
}

func (s *userGroupsStore) record(issuer, subject string, groups []string) {
	if subject == "" {
		return
	}
	cp := append([]string(nil), groups...)
	s.mu.Lock()
	s.groups[actorIdentity{issuer: issuer, subject: subject}] = cp
	s.mu.Unlock()
}

func (s *userGroupsStore) recordIfAbsent(issuer, subject string, groups []string) []string {
	if subject == "" {
		return append([]string(nil), groups...)
	}
	key := actorIdentity{issuer: issuer, subject: subject}
	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.groups[key]; ok {
		return append([]string(nil), existing...)
	}
	cp := append([]string(nil), groups...)
	s.groups[key] = cp
	return append([]string(nil), cp...)
}

func (s *userGroupsStore) get(issuer, subject string) ([]string, bool) {
	if subject == "" {
		return nil, false
	}
	s.mu.RLock()
	g, ok := s.groups[actorIdentity{issuer: issuer, subject: subject}]
	s.mu.RUnlock()
	if !ok {
		return nil, false
	}
	return append([]string(nil), g...), true
}

type memoryCore struct {
	cfg             *config.Config
	catalog         *grants.Catalog
	log             *auditlog.Logger
	now             func() time.Time
	sweeperInterval time.Duration
	terminalGrace   time.Duration
	sshCASigner     ssh.Signer
	signingSigner   ssh.Signer
	signingPubKey   string
	userGroups      *userGroupsStore
	cf              *cloudflare.Manager // nil unless cloudflare: is configured

	baseCtx    context.Context
	cancelBase context.CancelFunc
	wg         sync.WaitGroup

	mu             sync.Mutex
	closed         bool
	sessionsByHash map[[32]byte]*sessionState
	sessionsByID   map[string]*sessionState
	pendingByHash  map[[32]byte]*pendingRequest
	tokensByHash   map[[32]byte]*tokenRecord
	awsCredentials *aws.Handler
}

type tokenRecord struct {
	hash           [32]byte
	sessionID      string
	grantID        string
	secretName     string
	destination    string
	awsLease       *aws.Lease
	hetznerProject string
	cloudflare     grants.Pair // set for cloudflare:<scope> tokens
}

type approvedTokenPair struct {
	grantID        string
	pair           grants.Pair
	hetznerProject string
	destination    string
}

type sessionState struct {
	id          string
	client      string
	keyHash     [32]byte
	createdAt   time.Time
	lastUsedAt  time.Time
	activePolls int
	ctx         context.Context
	cancel      context.CancelFunc
	grants      map[string]*grantState
	grantOrder  []string
	grantIndex  map[string][]*grantState // O(1) lookup by pairIndexKey
	pending     map[[32]byte]*pendingRequest
	pendingOrd  [][32]byte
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
	id                 string
	sessionID          string
	approvedBy         string
	approverIssuer     string
	approverSub        string
	pairs              []grants.Pair
	lifetime           string
	accessDuration     time.Duration
	approvedAt         time.Time
	lastUsedAt         time.Time
	expiresAt          time.Time
	leaseEnd           time.Time // non-zero ONLY for 3d/7d leases (§5.3)
	refreshable        bool
	refreshWindowEnd   time.Time
	autoApproved       bool
	renewalFailed      bool
	revoked            bool
	lastRefreshAttempt time.Time
	tokenHashes        [][32]byte // SHA-256 hashes of gwt_ tokens bound to this grant (§6a)

	// Background lease renewal timer for 3d/7d grants and expiry cancellation timer.
	leaseTimer  *time.Timer
	expiryTimer *time.Timer

	// Cancellation context closed when this grant or its session ends/revokes (§5.4).
	ctx    context.Context
	cancel context.CancelFunc
}

type pendingRequest struct {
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
	state              RequestState
	reason             string
	done               chan struct{}
	expiryTimer        *time.Timer
	approvedTokenPairs []approvedTokenPair
	tokensIssued       bool
	failures           []PairFailure // approved pairs whose issuance failed
}

func newMemoryCore(cfg *config.Config, log *auditlog.Logger, nowFn func() time.Time, sweeperInterval, terminalGrace time.Duration, userGroups *userGroupsStore, cfOpts []cloudflare.Option) *memoryCore {
	if userGroups == nil {
		userGroups = newUserGroupsStore()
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
	var sshCASigner ssh.Signer
	if strings.TrimSpace(cfg.SSH.CAKey) != "" {
		if signer, err := ssh.ParsePrivateKey([]byte(cfg.SSH.CAKey)); err == nil {
			sshCASigner = signer
		}
	}
	var (
		signingSigner ssh.Signer
		signingPubKey string
	)
	if strings.TrimSpace(cfg.Signing.Key) != "" {
		if signer, err := ssh.ParsePrivateKey([]byte(cfg.Signing.Key)); err == nil && signer.PublicKey().Type() == ssh.KeyAlgoED25519 {
			signingSigner = signer
			signingPubKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
		}
	}
	c := &memoryCore{
		cfg:             cfg,
		catalog:         buildCatalog(cfg),
		log:             log,
		now:             nowFn,
		sweeperInterval: sweeperInterval,
		terminalGrace:   terminalGrace,
		sshCASigner:     sshCASigner,
		signingSigner:   signingSigner,
		signingPubKey:   signingPubKey,
		userGroups:      userGroups,
		cf:              newCloudflare(cfg, log, cfOpts),
		baseCtx:         baseCtx,
		cancelBase:      cancel,
		sessionsByHash:  make(map[[32]byte]*sessionState),
		sessionsByID:    make(map[string]*sessionState),
		pendingByHash:   make(map[[32]byte]*pendingRequest),
		tokensByHash:    make(map[[32]byte]*tokenRecord),
	}
	c.awsCredentials = aws.NewHandler(cfg.AWS, c.authorizeAWSToken, log, nowFn)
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
		AWSTemplates:    make(map[string]struct{}, len(cfg.AWS.Templates)),
		Boxes:           make(map[string]map[string]struct{}, len(cfg.Boxes)),
		Secrets:         make(map[string]map[string]struct{}, len(cfg.Secrets)),
		HetznerProjects: make(map[string]struct{}, len(cfg.Hetzner.Projects)),
	}
	for name := range cfg.AWS.Templates {
		cat.AWSTemplates[name] = struct{}{}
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
			if canon, err := secretpolicy.CanonicalHTTPSOrigin(d); err == nil {
				dests[canon] = struct{}{}
			}
		}
		cat.Secrets[secName] = dests
	}
	if cfg.Cloudflare != nil {
		cat.CloudflareScopes = make(map[string]struct{}, len(cfg.Cloudflare.Scopes))
		for name := range cfg.Cloudflare.Scopes {
			cat.CloudflareScopes[name] = struct{}{}
		}
	}
	for projName := range cfg.Hetzner.Projects {
		cat.HetznerProjects[projName] = struct{}{}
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

func (c *memoryCore) mintGrantTokenLocked(g *grantState, pair grants.Pair) (IssuedToken, error) {
	plain, hash, err := generateSecretToken()
	if err != nil {
		return IssuedToken{}, err
	}
	rec := &tokenRecord{
		hash:        hash,
		sessionID:   g.sessionID,
		grantID:     g.id,
		secretName:  pair.Target.Secret,
		destination: pair.Target.Destination,
	}
	token := IssuedToken{Secret: rec.secretName, Destination: rec.destination, Token: plain}
	if pair.Permission == aws.Permission {
		rec.awsLease = aws.NewLease(pair.Target.AWS)
		token.Destination = aws.Endpoint + pair.Target.AWS.Template
		token.AWSTarget = pair.Target.AWS.String()
	}
	c.tokensByHash[hash] = rec
	g.tokenHashes = append(g.tokenHashes, hash)
	return token, nil
}

func (c *memoryCore) mintHetznerGrantTokenLocked(g *grantState, project, destination string) (IssuedToken, error) {
	plain, hash, err := generateSecretToken()
	if err != nil {
		return IssuedToken{}, err
	}
	c.tokensByHash[hash] = &tokenRecord{
		hash:           hash,
		sessionID:      g.sessionID,
		grantID:        g.id,
		secretName:     "hetzner:" + project,
		destination:    destination,
		hetznerProject: project,
	}
	g.tokenHashes = append(g.tokenHashes, hash)
	return IssuedToken{
		Secret:      "hetzner:" + project,
		Destination: destination,
		Token:       plain,
	}, nil
}

// hetznerTokenSpecs groups Hetzner pairs by project and returns one
// (project, endpoint) tuple per distinct project in deterministic order.
func hetznerTokenSpecs(pairs []grants.Pair) []struct {
	project     string
	destination string
} {
	type apiFlags struct {
		cloud   bool
		hetzner bool
	}
	byProject := make(map[string]apiFlags)
	var projects []string
	for _, p := range pairs {
		if !grants.IsHetznerPermission(p.Permission) || p.Target.Project == "" {
			continue
		}
		fl, exists := byProject[p.Target.Project]
		if !exists {
			projects = append(projects, p.Target.Project)
		}
		if strings.HasPrefix(p.Permission, "hetzner:storage:") {
			fl.hetzner = true
		} else {
			fl.cloud = true
		}
		byProject[p.Target.Project] = fl
	}
	if len(projects) == 0 {
		return nil
	}
	slices.Sort(projects)
	out := make([]struct {
		project     string
		destination string
	}, 0, len(projects))
	for _, proj := range projects {
		fl := byProject[proj]
		dest := "/hcloud/" + proj + "/v1"
		switch {
		case fl.cloud && fl.hetzner:
			dest = "/hcloud/" + proj + "/v1,/hetzner/" + proj + "/v1"
		case fl.hetzner:
			dest = "/hetzner/" + proj + "/v1"
		}
		out = append(out, struct {
			project     string
			destination string
		}{
			project:     proj,
			destination: dest,
		})
	}
	return out
}

func (c *memoryCore) dropGrantTokensLocked(g *grantState) {
	for _, h := range g.tokenHashes {
		delete(c.tokensByHash, h)
	}
	g.tokenHashes = nil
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

func (c *memoryCore) effectivePairGrantSpec(pair grants.Pair, reqLifetime string, reqRefresh *bool) (pairGrantSpec, error) {
	defaultDur := c.cfg.Lifetimes.Access.Std()
	defaultRefresh := true
	hasCredLifetime := false

	if pair.Permission == secretpolicy.PermTokenUse {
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
	if g.revoked || g.renewalFailed {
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
	if c.closed || g.revoked || g.renewalFailed || g.expiresAt.IsZero() {
		return
	}
	delay := g.expiresAt.Sub(now)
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
	if c.closed || g.revoked || g.renewalFailed {
		return
	}
	now := c.now().UTC()
	if now.Before(g.expiresAt) {
		c.scheduleGrantExpiryLocked(g, now)
		return
	}
	if g.cancel != nil {
		g.cancel()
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
	remaining := g.expiresAt.Sub(now)
	margin := renewalMargin(max(remaining, g.accessDuration))
	delay := remaining - margin
	if delay <= 0 {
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

func (c *memoryCore) runBackgroundLeaseRenewal(g *grantState) {
	if c.baseCtx.Err() != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed || g.revoked || g.renewalFailed {
		return
	}
	_ = c.refreshGrantLocked(g, c.now().UTC())
}

// refreshGrantLocked extends a gateway-held grant's expiry after re-checking
// that its original approver is still permitted by the current access policy
// for every pair in the grant (§5.6). If not, the grant is ended immediately.
func (c *memoryCore) refreshGrantLocked(g *grantState, now time.Time) error {
	if g.revoked || g.renewalFailed {
		return ErrGrantNotFound
	}
	canRefresh := (g.refreshable && now.Before(g.refreshWindowEnd)) ||
		(!g.leaseEnd.IsZero() && now.Before(g.leaseEnd))
	if !canRefresh {
		return ErrGrantNotRefreshable
	}
	if !g.autoApproved {
		latestGroups, _ := c.userGroups.get(g.approverIssuer, g.approverSub)
		if !c.canApproveAllPairs(g.approvedBy, latestGroups, g.pairs) {
			c.revokeGrantLocked(g)
			c.log.Warn("grant_revoked_policy_change",
				"session", g.sessionID,
				"grant", g.id,
				"approver", g.approvedBy,
			)
			return ErrGrantNotRefreshable
		}
	}

	dur := g.accessDuration
	if dur <= 0 {
		dur = c.cfg.Lifetimes.Access.Std()
	}
	newExpires := now.Add(dur)
	if g.autoApproved && !g.leaseEnd.IsZero() && g.leaseEnd.After(newExpires) {
		newExpires = g.leaseEnd
	}
	if !g.autoApproved && !g.refreshable && !g.leaseEnd.IsZero() && g.leaseEnd.Before(newExpires) {
		newExpires = g.leaseEnd
	}
	g.expiresAt = newExpires
	g.lastRefreshAttempt = now
	if g.refreshable {
		g.refreshWindowEnd = newExpires.Add(c.cfg.Lifetimes.RefreshWindow.Std())
	}
	if g.ctx.Err() != nil {
		if s, ok := c.sessionsByID[g.sessionID]; ok {
			g.ctx, g.cancel = context.WithCancel(s.ctx)
		}
	}
	c.scheduleLeaseRefreshLocked(g, now)
	c.scheduleGrantExpiryLocked(g, now)
	c.extendCloudflareLocked(g)
	c.log.Info("grant_refreshed",
		"session", g.sessionID,
		"grant", g.id,
		"expires_at", g.expiresAt.Format(time.RFC3339),
	)
	return nil
}

func (c *memoryCore) revokeGrantLocked(g *grantState) {
	c.stopGrantTimersLocked(g)
	c.dropGrantTokensLocked(g)
	g.revoked = true
	if g.cancel != nil {
		g.cancel()
	}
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

func repoWideIndexKey(p grants.Pair) (string, bool) {
	if p.Target.Kind == grants.TargetRepoBranch || p.Target.Kind == grants.TargetRepoPR {
		return p.Permission + "\x00" + p.Target.Owner + "/" + p.Target.Repo, true
	}
	return "", false
}

func sshWideIndexKey(p grants.Pair) (string, bool) {
	if p.Target.Kind != grants.TargetBox || !strings.HasPrefix(p.Permission, "ssh:") {
		return "", false
	}
	if base, ok := strings.CutSuffix(p.Permission, ":exec"); ok && strings.Count(base, ":") == 2 {
		return base + "\x00" + p.Target.String(), true
	}
	if base, ok := strings.CutSuffix(p.Permission, ":sftp"); ok && strings.Count(base, ":") == 2 {
		return base + "\x00" + p.Target.String(), true
	}
	return "", false
}

func hetznerWideIndexKey(p grants.Pair) (string, bool) {
	if p.Target.Project == "" {
		return "", false
	}
	if p.Target.Kind == grants.TargetHCloudDNS && p.Permission == grants.PermHCloudDNS && p.Target.RecordName != "" {
		return grants.PermHCloudDNS + "\x00" + p.Target.Project + "/" + p.Target.Zone, true
	}
	if p.Target.Kind != grants.TargetHetznerProject {
		return "", false
	}
	switch p.Permission {
	case grants.PermHCloudRead:
		return grants.PermHCloudWrite + "\x00" + p.Target.Project, true
	case grants.PermHCloudWrite:
		if p.Target.HasLabel {
			return grants.PermHCloudWrite + "\x00" + p.Target.Project, true
		}
	case grants.PermHCloudDangerous:
		if p.Target.HasLabel {
			return grants.PermHCloudDangerous + "\x00" + p.Target.Project, true
		}
	case grants.PermHetznerStorageRead:
		return grants.PermHetznerStorageWrite + "\x00" + p.Target.Project, true
	case grants.PermHetznerStorageWrite:
		if p.Target.HasLabel {
			return grants.PermHetznerStorageWrite + "\x00" + p.Target.Project, true
		}
	case grants.PermHetznerStorageDangerous:
		if p.Target.HasLabel {
			return grants.PermHetznerStorageDangerous + "\x00" + p.Target.Project, true
		}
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
	for _, pHash := range s.pendingOrd {
		pr, ok := s.pending[pHash]
		if !ok {
			continue
		}
		c.expirePendingIfDueLocked(pr, now)
		if pr.state != RequestPending && !pr.terminalAt.IsZero() && !now.Before(pr.terminalAt.Add(c.terminalGrace)) {
			delete(s.pending, pHash)
			delete(c.pendingByHash, pHash)
			continue
		}
		keptPending = append(keptPending, pHash)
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
		c.dropGrantTokensLocked(g)
		c.unindexGrantLocked(s, g)
		g.revoked = true
		if g.cancel != nil {
			g.cancel()
		}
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
		c.pruneSessionLocked(s, now)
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
	if wideKey, ok := sshWideIndexKey(reqPair); ok {
		checkCandidates(s.grantIndex[wideKey])
	}
	if wideKey, ok := hetznerWideIndexKey(reqPair); ok {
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
	if wideKey, ok := sshWideIndexKey(pair); ok {
		for _, g := range s.grantIndex[wideKey] {
			if c.isGrantLiveLocked(g, now) {
				return g
			}
		}
	}
	if wideKey, ok := hetznerWideIndexKey(pair); ok {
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
		c.dropGrantTokensLocked(g)
		g.revoked = true
		if g.cancel != nil {
			g.cancel()
		}
	}
	s.grants = make(map[string]*grantState)
	s.grantOrder = nil
	s.grantIndex = make(map[string][]*grantState)
}

func (c *memoryCore) Capabilities(_ context.Context, client, sessionKey string) (*CapabilitiesResult, error) {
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
		{Permission: "hcloud:read", Description: "Read-only access to all Hetzner Cloud API resources in a configured project", TargetFormat: "<project>"},
		{Permission: "hcloud:write", Description: "Read, create, modify, delete, and run non-dangerous actions on Hetzner Cloud resources in a project (optionally limited to resources carrying <label>=<value>)", TargetFormat: "<project> or <project>[<label>=<value>]"},
		{Permission: "hcloud:dangerous", Description: "Run dangerous Hetzner Cloud actions (root password reset, console, rescue, ISO attach, rebuild, disk image creation, backup deletion, protection changes, Robot vSwitch binding, zone create/delete, zonefile import; credentials and snapshots created outlive the grant)", TargetFormat: "<project> or <project>[<label>=<value>]"},
		{Permission: "hcloud:dns", Description: "Manage Hetzner Cloud DNS zones and RRSets limited to a zone or a single record name inside it", TargetFormat: "<project>/<zone> or <project>/<zone>/<record-name>"},
		{Permission: "hetzner:storage:read", Description: "Read-only access to Storage Boxes, snapshots, subaccounts, and folders on api.hetzner.com", TargetFormat: "<project>"},
		{Permission: "hetzner:storage:write", Description: "Read, modify, delete, and run non-dangerous actions on Storage Boxes, snapshots, and subaccounts (optionally limited by Storage Box label)", TargetFormat: "<project> or <project>[<label>=<value>]"},
		{Permission: "hetzner:storage:dangerous", Description: "Create Storage Boxes and subaccounts or run dangerous actions (password resets, access settings, home directory changes, snapshot rollback, protection changes; file-access credentials created outlive the grant)", TargetFormat: "<project> or <project>[<label>=<value>]"},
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
		boxes = append(boxes, BoxCapability{
			Name:        name,
			Host:        box.DialAddr(),
			Accounts:    accts,
			Description: box.Description,
		})
	}
	slices.SortFunc(boxes, func(a, b BoxCapability) int {
		return cmp.Compare(a.Name, b.Name)
	})

	secrets := make([]SecretCapability, 0, len(c.cfg.Secrets))
	for name, sec := range c.cfg.Secrets {
		dests := append([]string(nil), sec.Destinations...)
		slices.Sort(dests)
		secrets = append(secrets, SecretCapability{
			Name:         name,
			Destinations: dests,
			Description:  sec.Description,
			Upgrade:      sec.Upgrade,
		})
	}
	slices.SortFunc(secrets, func(a, b SecretCapability) int {
		return cmp.Compare(a.Name, b.Name)
	})

	hetznerProjects := make([]HetznerProjectCapability, 0, len(c.cfg.Hetzner.Projects))
	for name, proj := range c.cfg.Hetzner.Projects {
		labelKeys := append([]string(nil), proj.AgentLabelKeys...)
		slices.Sort(labelKeys)
		hetznerProjects = append(hetznerProjects, HetznerProjectCapability{
			Name:           name,
			Description:    proj.Description,
			AgentLabelKeys: labelKeys,
		})
	}
	slices.SortFunc(hetznerProjects, func(a, b HetznerProjectCapability) int {
		return cmp.Compare(a.Name, b.Name)
	})

	res := &CapabilitiesResult{
		Permissions:      perms,
		GitHubScope:      "any repository the owner can reach (exact targets only, no wildcards)",
		RepoPolicies:     repoPolicies,
		Boxes:            boxes,
		Secrets:          secrets,
		AWSTemplates:     c.cfg.AWS.DescribeTemplates(),
		HetznerProjects:  hetznerProjects,
		ApprovalFree:     c.cfg.ApprovalFreeRules(),
		SigningPublicKey: c.signingPubKey,
		Lifetimes: LifetimesCapability{
			Default:         c.cfg.Lifetimes.Access.Std().String(),
			RefreshWindow:   c.cfg.Lifetimes.RefreshWindow.Std().String(),
			LongerLifetimes: []string{"3d", "7d"},
		},
	}
	c.cloudflareCapabilities(res)

	if sessionKey != "" {
		now := c.now().UTC()
		c.mu.Lock()
		s, err := c.lookupSessionLocked(sessionKey, client, now)
		if err != nil {
			c.mu.Unlock()
			return nil, err
		}
		s.lastUsedAt = now
		res.BranchPrefix = "agent/" + s.id + "/"
		for _, gid := range s.grantOrder {
			if g, ok := s.grants[gid]; ok && c.isGrantLiveLocked(g, now) {
				res.LiveGrants = append(res.LiveGrants, grantToView(g))
			}
		}
		c.mu.Unlock()
	}

	return res, nil
}

func (c *memoryCore) RequestAccess(ctx context.Context, req RequestAccessInput) (*RequestAccessResult, error) {
	var (
		cfJobs     []cloudflareJob
		autoGrants []*grantState
	)
	res, err := c.requestAccess(ctx, req, &cfJobs, &autoGrants)
	if err != nil || len(cfJobs) == 0 {
		return res, err
	}
	failures := c.runCloudflareJobs(ctx, cfJobs)
	if len(failures) == 0 {
		return res, nil
	}
	res.Tokens = withoutFailed(res.Tokens, cfJobs, failures)
	res.AutoGrantedPairs = withoutPairs(res.AutoGrantedPairs, failures)
	if res.GrantedImmediately {
		res.Pairs = withoutPairs(res.Pairs, failures)
		c.mu.Lock()
		describeSurvivingGrantsLocked(res, autoGrants)
		c.mu.Unlock()
	}
	res.Failures = failures
	if res.RequestID == "" && len(res.AutoGrantedPairs) == 0 {
		return nil, failuresError(failures)
	}
	return res, nil
}

func (c *memoryCore) requestAccess(ctx context.Context, req RequestAccessInput, cfJobs *[]cloudflareJob, autoGrants *[]*grantState) (*RequestAccessResult, error) {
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
	if err := c.checkCloudflarePairs(ctx, canonicalPairs); err != nil {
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
	if c.closed {
		return nil, ErrClosed
	}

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
		sCtx, sCancel := context.WithCancel(c.baseCtx)
		s = &sessionState{
			id:         sid,
			client:     req.Client,
			keyHash:    keyHash,
			createdAt:  now,
			lastUsedAt: now,
			ctx:        sCtx,
			cancel:     sCancel,
			grants:     make(map[string]*grantState),
			grantIndex: make(map[string][]*grantState),
			pending:    make(map[[32]byte]*pendingRequest),
		}
		c.sessionsByHash[keyHash] = s
		c.sessionsByID[sid] = s
		newSessionKey = plainKey
		c.log.Info("session_created", "session", sid, "client", req.Client)
	} else {
		var err error
		s, err = c.lookupSessionLocked(req.SessionKey, req.Client, now)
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
		autoTokens       []IssuedToken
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
			gCtx, gCancel := context.WithCancel(s.ctx)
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
				ctx:              gCtx,
				cancel:           gCancel,
			}
			for _, p := range bucket.pairs {
				if secretpolicy.IsPermission(p.Permission) || p.Permission == aws.Permission {
					tok, tokErr := c.mintGrantTokenLocked(g, p)
					if tokErr != nil {
						c.dropGrantTokensLocked(g)
						return nil, tokErr
					}
					autoTokens = append(autoTokens, tok)
				}
				if p.Target.Kind == grants.TargetCloudflare {
					tok, job, tokErr := c.issueCloudflareTokenLocked(g, p)
					if tokErr != nil {
						c.dropGrantTokensLocked(g)
						return nil, tokErr
					}
					autoTokens = append(autoTokens, tok)
					*cfJobs = append(*cfJobs, job)
				}
			}
			for _, hs := range hetznerTokenSpecs(bucket.pairs) {
				tok, tokErr := c.mintHetznerGrantTokenLocked(g, hs.project, hs.destination)
				if tokErr != nil {
					c.dropGrantTokensLocked(g)
					return nil, tokErr
				}
				autoTokens = append(autoTokens, tok)
			}
			s.grants[gid] = g
			s.grantOrder = append(s.grantOrder, gid)
			c.indexGrantLocked(s, g)
			c.scheduleGrantExpiryLocked(g, now)
			*autoGrants = append(*autoGrants, g)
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
			Tokens:             autoTokens,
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
		lifetime:    displayLifetime,
		refresh:     anyRefresh,
		privateRead: privateRead,
		createdAt:   now,
		expiresAt:   expiresAt,
		state:       RequestPending,
		done:        make(chan struct{}),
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
	reqHash := sha256.Sum256([]byte(requestID))
	c.mu.Lock()
	defer c.mu.Unlock()

	pr, ok := c.pendingByHash[reqHash]
	if !ok {
		return nil, ErrRequestNotFound
	}
	c.expirePendingIfDueLocked(pr, now)

	pairViews := make([]ApprovePairView, 0, len(pr.pairs))
	if len(pr.pairSpecs) == len(pr.pairs) {
		for _, ps := range pr.pairSpecs {
			var leaseDur time.Duration
			switch ps.spec.scopeLifetime {
			case "3d":
				leaseDur = 72 * time.Hour
			case "7d":
				leaseDur = 168 * time.Hour
			}
			pairViews = append(pairViews, ApprovePairView{
				Pair:           ps.pair,
				AccessDuration: ps.spec.accessDur,
				LeaseDuration:  leaseDur,
				Refresh:        ps.spec.refresh,
			})
		}
	} else {
		var leaseDur time.Duration
		switch pr.lifetime {
		case "3d":
			leaseDur = 72 * time.Hour
		case "7d":
			leaseDur = 168 * time.Hour
		}
		for _, p := range pr.pairs {
			pairViews = append(pairViews, ApprovePairView{
				Pair:           p,
				AccessDuration: c.cfg.Lifetimes.Access.Std(),
				LeaseDuration:  leaseDur,
				Refresh:        pr.refresh,
			})
		}
	}

	return &ApprovePageView{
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

func (c *memoryCore) resolveActor(ctx context.Context, actorUsername string, fallbackGroups []string) (issuer, subject string, groups []string) {
	if id, ok := actorIdentityFromContext(ctx); ok {
		issuer = id.issuer
		subject = id.subject
	} else {
		issuer = c.cfg.IDP.Issuer
		subject = actorUsername
	}
	if latest, ok := c.userGroups.get(issuer, subject); ok {
		return issuer, subject, latest
	}
	return issuer, subject, fallbackGroups
}

// ApproveRequest approves a pending request directly on behalf of the signed-in
// UI user after verifying they are permitted to approve every pair in the
// request (§5.2, §5.6). Grants are held in gateway memory with no provider token.
func (c *memoryCore) ApproveRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) (*ApproveRequestResult, error) {
	now := c.now().UTC()
	reqHash := sha256.Sum256([]byte(requestID))
	actorIssuer, actorSub, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)
	c.mu.Lock()
	defer c.mu.Unlock()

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
	if !c.canApproveAllPairs(actorUsername, effectiveGroups, pr.pairs) {
		c.log.Warn("approval_denied", "session", pr.sessionID, "request", requestID, "actor", actorUsername)
		return &ApproveRequestResult{
			RequestID: pr.id,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    "not_authorized",
		}, ErrNotAuthorized
	}
	// Seed userGroups for direct non-UI callers that did not log in first;
	// if the user already logged in, recordIfAbsent preserves their latest groups.
	c.userGroups.recordIfAbsent(actorIssuer, actorSub, effectiveGroups)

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

		gCtx, gCancel := context.WithCancel(s.ctx)
		g := &grantState{
			id:               grantID,
			sessionID:        pr.sessionID,
			approvedBy:       actorUsername,
			approverIssuer:   actorIssuer,
			approverSub:      actorSub,
			pairs:            append([]grants.Pair(nil), bucket.pairs...),
			lifetime:         bucket.spec.lifetimeLabel,
			accessDuration:   bucket.spec.accessDur,
			approvedAt:       now,
			expiresAt:        expiresAt,
			leaseEnd:         leaseEnd,
			refreshable:      bucket.spec.refresh,
			refreshWindowEnd: refreshWindowEnd,
			ctx:              gCtx,
			cancel:           gCancel,
		}
		s.grants[grantID] = g
		s.grantOrder = append(s.grantOrder, grantID)
		c.indexGrantLocked(s, g)
		c.scheduleLeaseRefreshLocked(g, now)
		c.scheduleGrantExpiryLocked(g, now)
		for _, p := range bucket.pairs {
			if secretpolicy.IsPermission(p.Permission) || p.Permission == aws.Permission {
				pr.approvedTokenPairs = append(pr.approvedTokenPairs, approvedTokenPair{
					grantID: grantID,
					pair:    p,
				})
			}
			if p.Target.Kind == grants.TargetCloudflare {
				pr.approvedTokenPairs = append(pr.approvedTokenPairs, approvedTokenPair{grantID: grantID, pair: p})
			}
		}
		for _, hs := range hetznerTokenSpecs(bucket.pairs) {
			pr.approvedTokenPairs = append(pr.approvedTokenPairs, approvedTokenPair{
				grantID:        grantID,
				hetznerProject: hs.project,
				destination:    hs.destination,
			})
		}
		if firstGrantID == "" {
			firstGrantID = grantID
		}
		if earliestExp.IsZero() || expiresAt.Before(earliestExp) {
			earliestExp = expiresAt
		}
		c.log.Info("grant_approved",
			"session", pr.sessionID,
			"grant", grantID,
			"request", pr.id,
			"approver", actorUsername,
			"pairs", formatPairList(bucket.pairs),
			"lifetime", bucket.spec.lifetimeLabel,
			"expires_at", expiresAt.Format(time.RFC3339),
		)
	}

	s.lastUsedAt = now
	c.markPendingTerminalLocked(pr, RequestApproved, "", now)

	return &ApproveRequestResult{
		RequestID: pr.id,
		Status:    RequestApproved,
		GrantID:   firstGrantID,
		Pairs:     append([]grants.Pair(nil), pr.pairs...),
		ExpiresAt: earliestExp,
	}, nil
}

// DeclineRequest ends a pending request immediately and wakes access_status
// with status "declined", requiring actorUsername/effectiveGroups to be
// authorized for every pair in the request (§5.2 step 4, §6a).
func (c *memoryCore) DeclineRequest(ctx context.Context, requestID, actorUsername string, actorGroups []string) error {
	now := c.now().UTC()
	reqHash := sha256.Sum256([]byte(requestID))
	_, _, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)
	c.mu.Lock()
	defer c.mu.Unlock()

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

	now := c.now().UTC()
	reqHash := sha256.Sum256([]byte(req.RequestID))
	c.mu.Lock()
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
	var cfJobs []cloudflareJob
	if state != RequestPending || waitSec == 0 {
		if state == RequestApproved {
			toks, tokErr := c.issueApprovedTokensLocked(s, pr, now, &cfJobs)
			if tokErr != nil {
				c.mu.Unlock()
				return nil, tokErr
			}
			res.Tokens = toks
		}
		c.mu.Unlock()
		return c.finishAccessStatus(ctx, res, pr, cfJobs)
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
		toks, tokErr := c.issueApprovedTokensLocked(s, pr, wakeNow, &cfJobs)
		if tokErr != nil {
			c.mu.Unlock()
			return nil, tokErr
		}
		res.Tokens = toks
	}
	c.mu.Unlock()
	return c.finishAccessStatus(ctx, res, pr, cfJobs)
}

// finishAccessStatus mints the Cloudflare tokens behind newly issued gwt_
// tokens; a failure revokes the grant and fails the call.
func (c *memoryCore) finishAccessStatus(ctx context.Context, res *AccessStatusResult, pr *pendingRequest, cfJobs []cloudflareJob) (*AccessStatusResult, error) {
	var failures []PairFailure
	if len(cfJobs) > 0 {
		failures = c.runCloudflareJobs(ctx, cfJobs)
		res.Tokens = withoutFailed(res.Tokens, cfJobs, failures)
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

func (c *memoryCore) issueApprovedTokensLocked(s *sessionState, pr *pendingRequest, now time.Time, cfJobs *[]cloudflareJob) ([]IssuedToken, error) {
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
		if ap.pair.Target.Kind == grants.TargetCloudflare {
			tok, job, err := c.issueCloudflareTokenLocked(g, ap.pair)
			if err != nil {
				return nil, err
			}
			issued = append(issued, tok)
			*cfJobs = append(*cfJobs, job)
			continue
		}
		var (
			tok IssuedToken
			err error
		)
		if ap.hetznerProject != "" {
			tok, err = c.mintHetznerGrantTokenLocked(g, ap.hetznerProject, ap.destination)
		} else {
			tok, err = c.mintGrantTokenLocked(g, ap.pair)
		}
		if err != nil {
			return nil, err
		}
		issued = append(issued, tok)
	}
	return issued, nil
}

// RefreshAccess refreshes all refreshable grants in the session that are within
// their refresh window, re-checking each grant's approver against the current
// access policy (§5.3, §5.6).
func (c *memoryCore) RefreshAccess(_ context.Context, client, sessionKey string) (*RefreshAccessResult, error) {
	now := c.now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()

	s, err := c.lookupSessionLocked(sessionKey, client, now)
	if err != nil {
		return nil, err
	}
	s.lastUsedAt = now

	var targets []*grantState
	for _, gid := range s.grantOrder {
		g, ok := s.grants[gid]
		if !ok || g.revoked || g.renewalFailed {
			continue
		}
		if g.refreshable && now.Before(g.refreshWindowEnd) {
			targets = append(targets, g)
		}
	}
	if len(targets) == 0 {
		return nil, ErrGrantNotRefreshable
	}

	var views []GrantView
	var lastErr error
	for _, g := range targets {
		if err := c.refreshGrantLocked(g, now); err != nil {
			lastErr = err
			continue
		}
		views = append(views, grantToView(g))
	}
	if len(views) == 0 {
		if lastErr != nil {
			return nil, lastErr
		}
		return nil, ErrGrantNotRefreshable
	}

	return &RefreshAccessResult{
		RefreshedCount: len(views),
		Grants:         views,
	}, nil
}

func (c *memoryCore) ReleaseAccess(_ context.Context, client, sessionKey string) error {
	now := c.now().UTC()
	c.mu.Lock()
	s, err := c.lookupSessionLocked(sessionKey, client, now)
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

func (c *memoryCore) Authorize(_ context.Context, client, sessionKey string, pair grants.Pair) (*AuthorizationResult, error) {
	now := c.now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()

	s, err := c.lookupSessionLocked(sessionKey, client, now)
	if err != nil {
		return nil, err
	}
	return c.authorizeSessionLocked(s, pair, now)
}

func (c *memoryCore) AuthorizeSession(_ context.Context, sessionID string, pair grants.Pair) (*AuthorizationResult, error) {
	if sessionID == "" {
		return nil, ErrInvalidSession
	}
	now := c.now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()

	s, ok := c.sessionsByID[sessionID]
	if !ok || !c.pruneSessionLocked(s, now) {
		return nil, ErrInvalidSession
	}
	return c.authorizeSessionLocked(s, pair, now)
}

func (c *memoryCore) authorizeSessionLocked(s *sessionState, pair grants.Pair, now time.Time) (*AuthorizationResult, error) {
	s.lastUsedAt = now

	matched := c.findLiveGrantForPairLocked(s, pair, now)
	if matched == nil {
		for _, pr := range s.pending {
			c.expirePendingIfDueLocked(pr, now)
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

	if !matched.autoApproved {
		margin := renewalMargin(matched.accessDuration)
		needsAutoRefresh := !matched.leaseEnd.IsZero() &&
			now.Before(matched.leaseEnd) &&
			!now.Before(matched.expiresAt.Add(-margin))
		if needsAutoRefresh {
			if err := c.refreshGrantLocked(matched, now); err != nil {
				return nil, fmt.Errorf("%w: auto-refresh failed", ErrAccessDenied)
			}
		}
	}

	if !c.isGrantLiveLocked(matched, now) {
		return nil, ErrAccessDenied
	}
	matched.lastUsedAt = now
	return &AuthorizationResult{
		SessionID: matched.sessionID,
		GrantID:   matched.id,
		ExpiresAt: matched.expiresAt,
		Ctx:       matched.ctx,
		Done:      matched.ctx.Done(),
	}, nil
}

func (c *memoryCore) SessionLive(sessionID string) (<-chan struct{}, bool) {
	if sessionID == "" {
		return nil, false
	}
	now := c.now().UTC()
	c.mu.Lock()
	defer c.mu.Unlock()
	s, ok := c.sessionsByID[sessionID]
	if !ok || !c.pruneSessionLocked(s, now) {
		return nil, false
	}
	return s.ctx.Done(), true
}

func (c *memoryCore) IssueSSHCertificate(_ context.Context, client, sessionKey, publicKey string) (*SSHCertificateResult, error) {
	if c.sshCASigner == nil {
		return nil, ErrSSHNotConfigured
	}
	trimmed := strings.TrimSpace(publicKey)
	if trimmed == "" || len(trimmed) > maxSSHPublicKeyBytes {
		return nil, ErrInvalidPublicKey
	}
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(trimmed))
	if err != nil {
		return nil, ErrInvalidPublicKey
	}
	if _, isCert := pub.(*ssh.Certificate); isCert {
		return nil, fmt.Errorf("%w: certificates cannot be re-signed", ErrInvalidPublicKey)
	}
	if pub.Type() == ssh.KeyAlgoDSA {
		return nil, fmt.Errorf("%w: unsupported key type", ErrInvalidPublicKey)
	}

	now := c.now().UTC()
	c.mu.Lock()
	s, err := c.lookupSessionLocked(sessionKey, client, now)
	if err != nil {
		c.mu.Unlock()
		return nil, err
	}
	s.lastUsedAt = now
	sessionID := s.id
	c.mu.Unlock()

	idleLimit := c.cfg.Lifetimes.SessionIdle.Std()
	if idleLimit <= 0 {
		idleLimit = 60 * time.Minute
	}
	validAfter := now.Truncate(time.Second)
	validBefore := now.Add(idleLimit).Truncate(time.Second)
	if !validBefore.After(validAfter) {
		validBefore = validAfter.Add(time.Second)
	}

	var serialBuf [8]byte
	if _, err := rand.Read(serialBuf[:]); err != nil {
		return nil, fmt.Errorf("generate ssh cert serial: %w", err)
	}
	serial := binary.BigEndian.Uint64(serialBuf[:])

	cert := &ssh.Certificate{
		Key:             pub,
		Serial:          serial,
		CertType:        ssh.UserCert,
		KeyId:           sessionID,
		ValidPrincipals: []string{sessionID},
		ValidAfter:      uint64(validAfter.Unix()),
		ValidBefore:     uint64(validBefore.Unix()),
		// Explicitly empty extensions: no pty, no port/agent/X11 forwarding, no user-rc.
		Permissions: ssh.Permissions{},
	}
	if err := cert.SignCert(rand.Reader, c.sshCASigner); err != nil {
		return nil, fmt.Errorf("sign ssh certificate: %w", err)
	}

	certStr := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(cert)))
	c.log.Info("ssh_certificate_issued",
		"session", sessionID,
		"serial", serial,
		"valid_before", validBefore.Format(time.RFC3339),
	)
	return &SSHCertificateResult{
		Certificate: certStr,
		SessionID:   sessionID,
		KeyID:       sessionID,
		Principal:   sessionID,
		ValidAfter:  validAfter,
		ValidBefore: validBefore,
	}, nil
}

func (c *memoryCore) BoxCredentials(box, account string) (*BoxCredentials, error) {
	boxCfg, ok := c.cfg.Boxes[box]
	if !ok {
		return nil, ErrBoxNotFound
	}
	acctCfg, ok := boxCfg.Accounts[account]
	if !ok {
		return nil, ErrBoxNotFound
	}
	return &BoxCredentials{
		Box:        box,
		Account:    account,
		Addr:       boxCfg.DialAddr(),
		HostKey:    boxCfg.HostKey,
		PrivateKey: acctCfg.Key,
	}, nil
}

func (c *memoryCore) AuthorizeToken(ctx context.Context, rawToken, requestedDest string) (*TokenAuthResult, error) {
	meta, cfJob, err := c.authorizeToken(rawToken, requestedDest)
	if err != nil || cfJob == nil {
		return meta, err
	}
	// Cloudflare: fetch (or mint or extend) the grant's token outside c.mu.
	scope, target := cloudflareScope(cfJob.pair), cfJob.pair.Target.Cloudflare
	val, err := c.cf.Token(ctx, cfJob.ctx, cfJob.grant.id, scope, target, cfJob.end)
	if err != nil {
		return meta, fmt.Errorf("%w: cloudflare token unavailable", ErrAccessDenied)
	}
	meta.SecretValue = val
	cf, grantID := c.cf, cfJob.grant.id
	meta.OnUpstreamStatus = func(status int) { cf.Rejected(grantID, scope, target, val, status) }
	return meta, nil
}

func (c *memoryCore) authorizeToken(rawToken, requestedDest string) (*TokenAuthResult, *cloudflareJob, error) {
	if !strings.HasPrefix(rawToken, tokenPrefix) {
		return nil, nil, ErrInvalidToken
	}
	canonDest, err := secretpolicy.CanonicalHTTPSOrigin(requestedDest)
	if err != nil {
		return nil, nil, ErrInvalidToken
	}
	hash := sha256.Sum256([]byte(rawToken))
	now := c.now().UTC()

	c.mu.Lock()
	defer c.mu.Unlock()

	rec, ok := c.tokensByHash[hash]
	if !ok || rec.awsLease != nil || rec.hetznerProject != "" {
		return nil, nil, ErrInvalidToken
	}
	meta := &TokenAuthResult{
		SessionID:   rec.sessionID,
		GrantID:     rec.grantID,
		SecretName:  rec.secretName,
		Destination: rec.destination,
	}
	s, sessOK := c.sessionsByID[rec.sessionID]
	if !sessOK || !c.pruneSessionLocked(s, now) {
		delete(c.tokensByHash, hash)
		return nil, nil, ErrInvalidToken
	}
	g, grantOK := s.grants[rec.grantID]
	if !grantOK {
		delete(c.tokensByHash, hash)
		return nil, nil, ErrInvalidToken
	}
	if rec.destination != canonDest {
		return meta, nil, ErrDestinationMismatch
	}
	if !c.isGrantLiveLocked(g, now) {
		return meta, nil, ErrAccessDenied
	}
	if !g.autoApproved {
		margin := renewalMargin(g.accessDuration)
		needsAutoRefresh := !g.leaseEnd.IsZero() &&
			now.Before(g.leaseEnd) &&
			!now.Before(g.expiresAt.Add(-margin))
		if needsAutoRefresh {
			if err := c.refreshGrantLocked(g, now); err != nil {
				return meta, nil, fmt.Errorf("%w: auto-refresh failed", ErrAccessDenied)
			}
		}
	}
	if !c.isGrantLiveLocked(g, now) {
		return meta, nil, ErrAccessDenied
	}
	if rec.cloudflare.Permission != "" {
		if c.cf == nil {
			return meta, nil, ErrAccessDenied
		}
		s.lastUsedAt = now
		g.lastUsedAt = now
		meta.Inject = secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"}
		meta.UpstreamCA = c.cf.UpstreamCA()
		meta.ExpiresAt = g.expiresAt
		meta.Ctx = g.ctx
		meta.Done = g.ctx.Done()
		return meta, &cloudflareJob{grant: g, pair: rec.cloudflare, ctx: g.ctx, end: g.expiresAt}, nil
	}
	sec, ok := c.cfg.Secrets[rec.secretName]
	if !ok {
		return meta, nil, ErrAccessDenied
	}
	s.lastUsedAt = now
	g.lastUsedAt = now
	meta.SecretValue = sec.Value
	meta.Inject = sec.Inject
	meta.UpstreamCA = sec.CAForDestination(rec.destination)
	meta.Upgrade = sec.Upgrade
	meta.ExpiresAt = g.expiresAt
	meta.Ctx = g.ctx
	meta.Done = g.ctx.Done()
	return meta, nil, nil
}

func (c *memoryCore) AuthorizeHetznerToken(_ context.Context, rawToken, project string) (*HetznerAuthResult, error) {
	if !strings.HasPrefix(rawToken, tokenPrefix) {
		return nil, ErrInvalidToken
	}
	if !grants.ValidHetznerProjectName(project) {
		return nil, ErrInvalidToken
	}
	hash := sha256.Sum256([]byte(rawToken))
	now := c.now().UTC()

	c.mu.Lock()
	defer c.mu.Unlock()

	rec, ok := c.tokensByHash[hash]
	if !ok || rec.hetznerProject == "" {
		return nil, ErrInvalidToken
	}
	meta := &HetznerAuthResult{
		SessionID: rec.sessionID,
		GrantID:   rec.grantID,
		Project:   rec.hetznerProject,
	}
	s, sessOK := c.sessionsByID[rec.sessionID]
	if !sessOK || !c.pruneSessionLocked(s, now) {
		delete(c.tokensByHash, hash)
		return nil, ErrInvalidToken
	}
	g, grantOK := s.grants[rec.grantID]
	if !grantOK {
		delete(c.tokensByHash, hash)
		return nil, ErrInvalidToken
	}
	if rec.hetznerProject != project {
		return meta, ErrDestinationMismatch
	}
	if !c.isGrantLiveLocked(g, now) {
		return meta, ErrAccessDenied
	}
	if !g.autoApproved {
		margin := renewalMargin(g.accessDuration)
		needsAutoRefresh := !g.leaseEnd.IsZero() &&
			now.Before(g.leaseEnd) &&
			!now.Before(g.expiresAt.Add(-margin))
		if needsAutoRefresh {
			if err := c.refreshGrantLocked(g, now); err != nil {
				return meta, fmt.Errorf("%w: auto-refresh failed", ErrAccessDenied)
			}
		}
	}
	if !c.isGrantLiveLocked(g, now) {
		return meta, ErrAccessDenied
	}
	projCfg, ok := c.cfg.Hetzner.Projects[project]
	if !ok {
		return meta, ErrAccessDenied
	}
	var pairs []grants.Pair
	for _, p := range g.pairs {
		if grants.IsHetznerPermission(p.Permission) && p.Target.Project == project {
			pairs = append(pairs, p)
		}
	}
	if len(pairs) == 0 {
		return meta, ErrAccessDenied
	}
	s.lastUsedAt = now
	g.lastUsedAt = now
	meta.TokenValue = projCfg.Token
	meta.AgentLabelKeys = append([]string(nil), projCfg.AgentLabelKeys...)
	meta.Pairs = pairs
	// Label scopes held by any live grant of the session on this project.
	// The policy keeps writers from putting such a label on a resource unless
	// they hold the same scope (a project-wide writer could otherwise widen a
	// label-scoped dangerous grant).
	for _, sg := range s.grants {
		if !c.isGrantLiveLocked(sg, now) {
			continue
		}
		for _, p := range sg.pairs {
			if grants.IsHetznerPermission(p.Permission) && p.Target.Project == project {
				meta.SessionPairs = append(meta.SessionPairs, p)
			}
		}
	}
	meta.DispatchTimeout = time.Duration(c.cfg.Hetzner.DispatchTimeout)
	meta.ExpiresAt = g.expiresAt
	meta.Ctx = g.ctx
	meta.Done = g.ctx.Done()
	return meta, nil
}

func (c *memoryCore) SigningPublicKey() string {
	return c.signingPubKey
}

func (c *memoryCore) SignCommit(ctx context.Context, sessionID string, payload []byte) (*SignCommitResult, error) {
	if c.signingSigner == nil {
		return nil, ErrSigningNotConfigured
	}
	if len(payload) > MaxSignPayloadBytes {
		return nil, ErrPayloadTooLarge
	}

	authRes, err := c.AuthorizeSession(ctx, sessionID, grants.Pair{
		Permission: grants.PermSignCommit,
		Target:     grants.Target{Kind: grants.TargetNone},
	})
	if err != nil {
		return nil, err
	}

	sig, err := SignSSHSIG(c.signingSigner, sshSigNamespaceGit, payload)
	if err != nil {
		return nil, err
	}

	sum := sha256.Sum256(payload)
	payloadSHA256 := hex.EncodeToString(sum[:])

	c.log.Info("commit_signed",
		"session", authRes.SessionID,
		"grant", authRes.GrantID,
		"payload_bytes", len(payload),
		"payload_sha256", payloadSHA256,
	)

	return &SignCommitResult{
		Signature:     sig,
		GrantID:       authRes.GrantID,
		PayloadBytes:  len(payload),
		PayloadSHA256: payloadSHA256,
	}, nil
}

func (c *memoryCore) RevokeGrant(ctx context.Context, sessionID, grantID, actorUsername string, actorGroups []string) error {
	_, _, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)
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
	allowed := c.canRevokeAll(actorUsername, effectiveGroups) || (!g.autoApproved && g.approvedBy != "" && g.approvedBy == actorUsername)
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
	_, _, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)
	if !c.canRevokeAll(actorUsername, effectiveGroups) {
		c.log.Warn("session_revoke_denied", "session", sessionID, "actor", actorUsername)
		return ErrNotAuthorized
	}
	c.mu.Lock()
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
	_, _, effectiveGroups := c.resolveActor(ctx, actorUsername, actorGroups)
	if !c.canRevokeAll(actorUsername, effectiveGroups) {
		c.log.Warn("all_revoke_denied", "actor", actorUsername)
		return 0, ErrNotAuthorized
	}
	c.mu.Lock()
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

func (c *memoryCore) StatusSnapshot(_ context.Context) (*StatusSnapshot, error) {
	now := c.now().UTC()
	c.mu.Lock()
	c.pruneAllLocked(now)

	sessions := make([]SessionView, 0, len(c.sessionsByID))
	for _, s := range c.sessionsByID {
		sv := SessionView{
			ID:         s.id,
			ShortID:    shortID(s.id),
			Client:     s.client,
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
		Secrets:     secretpolicy.SecretSummaries(c.cfg.Secrets),
		Boxes:       c.cfg.BoxSummaries(),
	}, nil
}

func grantToView(g *grantState) GrantView {
	return GrantView{
		ID:               g.id,
		ApprovedBy:       g.approvedBy,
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
