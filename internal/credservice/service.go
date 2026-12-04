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
	"github.com/rot256/agent-oidc-gateway/internal/pocketid"
)

const (
	sessionKeyPrefix            = "gws_"
	requestExpiryDuration       = 15 * time.Minute // §5.2 step 8
	defaultTerminalRequestGrace = 5 * time.Minute
	defaultSweeperInterval      = 1 * time.Minute
	maxWaitSeconds              = 900 // 15 minutes
	maxRecentCalls              = 10
	autoRefreshLeeway           = 2 * time.Minute
	upstreamRefreshTimeout      = 30 * time.Second
	maxPollsPerSession          = 2
	maxPollsGlobal              = 64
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
	activePolls    int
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
	pending     map[string]*pendingRequest
	pendingOrd  []string
	recentCalls []string
}

type grantState struct {
	id                string
	sessionID         string
	pairs             []grants.Pair
	scopes            []string
	lifetime          string
	approvedAt        time.Time
	lastUsedAt        time.Time
	expiresAt         time.Time
	leaseEnd          time.Time // non-zero ONLY for 3d/7d leases (§5.3)
	refreshable       bool
	refreshWindowEnd  time.Time
	autoApproved      bool
	renewalFailed     bool
	introspectPending bool
	revoked           bool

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
	id            string
	sessionID     string
	pairs         []grants.Pair
	scopes        []string
	lifetime      string
	refresh       bool
	privateRead   bool
	currentGrants []grants.Pair
	recentCalls   []string
	createdAt     time.Time
	expiresAt     time.Time
	terminalAt    time.Time
	state         RequestState
	reason        string
	done          chan struct{}
	expiryTimer   *time.Timer
	activeState   string // current OAuth state bound to this request, if Continue was clicked
}

type oauthFlowState struct {
	requestID    string
	codeVerifier string
	redirectURI  string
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
		repoKey := pair.Target.Owner + "/" + pair.Target.Repo
		for cfgRepo, rp := range c.cfg.GitHub.Repos {
			if strings.EqualFold(cfgRepo, repoKey) && rp.Approval != nil {
				return rp.Approval
			}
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
	if !g.revoked && !g.renewalFailed && g.refreshable && now.Before(g.refreshWindowEnd) {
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

func (c *memoryCore) scheduleLeaseRefreshLocked(g *grantState, now time.Time) {
	c.stopGrantTimersLocked(g)
	if c.closed || g.revoked || g.renewalFailed || g.autoApproved {
		return
	}
	if g.leaseEnd.IsZero() || !now.Before(g.leaseEnd) || !g.expiresAt.Before(g.leaseEnd) {
		return
	}
	if g.refreshToken == "" {
		return
	}
	fireAt := g.expiresAt.Add(-autoRefreshLeeway)
	delay := fireAt.Sub(now)
	if delay < 0 {
		delay = 0
	}
	g.leaseTimer = time.AfterFunc(delay, func() {
		c.runBackgroundLeaseRenewal(g)
	})
}

func (c *memoryCore) runBackgroundLeaseRenewal(g *grantState) {
	if c.baseCtx.Err() != nil {
		return
	}
	if err := c.refreshGrantSingleFlight(c.baseCtx, g); err != nil {
		if c.baseCtx.Err() != nil {
			return
		}
		c.mu.Lock()
		if !g.revoked {
			g.renewalFailed = true
			c.stopGrantTimersLocked(g)
			c.log.Warn("grant_lease_renewal_failed",
				"session", g.sessionID,
				"grant", g.id,
				"error", err.Error(),
			)
		}
		c.mu.Unlock()
	}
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
		close(pr.done)
	}
}

func (c *memoryCore) expirePendingIfDueLocked(pr *pendingRequest, now time.Time) {
	if pr.state == RequestPending && !now.Before(pr.expiresAt) {
		c.markPendingTerminalLocked(pr, RequestExpired, "request_expired", now)
		c.log.Info("request_expired", "session", pr.sessionID, "request", pr.id)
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

	// Prune grants that are neither live nor within their refresh window.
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
		if g.accessToken != "" {
			c.oidc.InvalidateToken(g.accessToken)
		}
		g.accessToken = ""
		g.refreshToken = ""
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

func (c *memoryCore) heldPairsLocked(s *sessionState, now time.Time) []grants.Pair {
	var all []grants.Pair
	for _, gid := range s.grantOrder {
		g, ok := s.grants[gid]
		if !ok || !c.isGrantLiveLocked(g, now) {
			continue
		}
		all = append(all, g.pairs...)
	}
	if len(all) == 0 {
		return nil
	}
	canon, err := grants.CanonicalizePairs(all)
	if err != nil {
		return all
	}
	return canon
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

// findCoveringGrantLocked returns a live grant in s covering reqPair whose
// lifetime and refreshability are at least as strong as requested.
func (c *memoryCore) findCoveringGrantLocked(s *sessionState, reqPair grants.Pair, reqLifetime string, reqRefresh bool, now time.Time) *grantState {
	wantRank := lifetimeRank(reqLifetime)
	var best *grantState
	for _, gid := range s.grantOrder {
		g, ok := s.grants[gid]
		if !ok || !c.isGrantLiveLocked(g, now) {
			continue
		}
		if reqRefresh && !g.refreshable {
			continue
		}
		if lifetimeRank(g.lifetime) < wantRank {
			continue
		}
		covers := false
		for _, p := range g.pairs {
			if grants.Covers(p, reqPair) {
				covers = true
				break
			}
		}
		if !covers {
			continue
		}
		if best == nil || effectiveGrantEnd(g).After(effectiveGrantEnd(best)) {
			best = g
		}
	}
	return best
}

func (c *memoryCore) recordCallLocked(s *sessionState, summary string) {
	s.recentCalls = append(s.recentCalls, summary)
	if len(s.recentCalls) > maxRecentCalls {
		s.recentCalls = s.recentCalls[len(s.recentCalls)-maxRecentCalls:]
	}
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
		g.revoked = true
	}
	s.grants = make(map[string]*grantState)
	s.grantOrder = nil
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

	refresh := true
	if req.Refresh != nil {
		refresh = *req.Refresh
	}
	lifetimeLabel := req.Lifetime
	if lifetimeLabel == "" || lifetimeLabel == "12h" {
		lifetimeLabel = "default"
	}
	if _, err := grants.ScopesForRequest(canonicalPairs, lifetimeLabel, refresh); err != nil {
		return nil, err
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

	// Subtract only pairs covered by live grants that also satisfy the requested
	// lifetime and refreshability (§5.2, §5.3).
	var missingPairs []grants.Pair
	coveringGrants := make([]*grantState, 0, len(canonicalPairs))
	for _, p := range canonicalPairs {
		if cg := c.findCoveringGrantLocked(s, p, lifetimeLabel, refresh, now); cg != nil {
			coveringGrants = append(coveringGrants, cg)
		} else {
			missingPairs = append(missingPairs, p)
		}
	}

	if len(missingPairs) == 0 {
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
		c.recordCallLocked(s, fmt.Sprintf("request_access (%d pairs, already granted)", len(canonicalPairs)))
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

	// Split missing pairs into approval:none (auto-granted immediately) and
	// pairs that require Pocket ID approval (§6a).
	var autoPairs, approvalPairs []grants.Pair
	for _, p := range missingPairs {
		if c.isAutoApprovedPair(p) {
			autoPairs = append(autoPairs, p)
		} else {
			approvalPairs = append(approvalPairs, p)
		}
	}

	var autoGrantID string
	var autoExpiresAt time.Time
	if len(autoPairs) > 0 {
		var idErr error
		autoGrantID, idErr = generateRandomID("gr_")
		if idErr != nil {
			return nil, idErr
		}
		autoExpiresAt = now.Add(c.cfg.Lifetimes.Access.Std())
		var leaseEnd time.Time
		switch lifetimeLabel {
		case "3d":
			leaseEnd = now.Add(72 * time.Hour)
			autoExpiresAt = leaseEnd
		case "7d":
			leaseEnd = now.Add(168 * time.Hour)
			autoExpiresAt = leaseEnd
		}
		var refreshWindowEnd time.Time
		if refresh {
			refreshWindowEnd = autoExpiresAt.Add(c.cfg.Lifetimes.RefreshWindow.Std())
		}
		g := &grantState{
			id:               autoGrantID,
			sessionID:        s.id,
			pairs:            append([]grants.Pair(nil), autoPairs...),
			lifetime:         lifetimeLabel,
			approvedAt:       now,
			expiresAt:        autoExpiresAt,
			leaseEnd:         leaseEnd,
			refreshable:      refresh,
			refreshWindowEnd: refreshWindowEnd,
			autoApproved:     true,
		}
		s.grants[autoGrantID] = g
		s.grantOrder = append(s.grantOrder, autoGrantID)
		c.log.Info("grant_auto_approved",
			"session", s.id,
			"grant", autoGrantID,
			"pairs", formatPairList(autoPairs),
			"lifetime", lifetimeLabel,
			"refresh", refresh,
			"expires_at", autoExpiresAt.Format(time.RFC3339),
		)
	}

	if len(approvalPairs) == 0 {
		c.recordCallLocked(s, fmt.Sprintf("request_access (%d pairs, auto-granted)", len(autoPairs)))
		return &RequestAccessResult{
			GrantedImmediately: true,
			GrantID:            autoGrantID,
			SessionKey:         newSessionKey,
			SessionID:          s.id,
			Status:             RequestApproved,
			Pairs:              autoPairs,
			AutoGrantedPairs:   autoPairs,
			Lifetime:           lifetimeLabel,
			Refresh:            refresh,
			ExpiresAt:          autoExpiresAt,
		}, nil
	}

	scopes, err := grants.ScopesForRequest(approvalPairs, lifetimeLabel, refresh)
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

	heldPairs := c.heldPairsLocked(s, now)
	recentCalls := append([]string(nil), s.recentCalls...)

	expiresAt := now.Add(requestExpiryDuration)
	pr := &pendingRequest{
		id:            reqID,
		sessionID:     s.id,
		pairs:         approvalPairs,
		scopes:        scopes,
		lifetime:      lifetimeLabel,
		refresh:       refresh,
		privateRead:   privateRead,
		currentGrants: heldPairs,
		recentCalls:   recentCalls,
		createdAt:     now,
		expiresAt:     expiresAt,
		state:         RequestPending,
		done:          make(chan struct{}),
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
	c.recordCallLocked(s, fmt.Sprintf("request_access %s (%d pairs)", shortID(reqID), len(approvalPairs)))

	approveURL := c.cfg.StatusPage.EffectiveBaseURL() + "/approve/" + reqID

	c.log.Info("request_created",
		"session", s.id,
		"request", reqID,
		"pairs", formatPairList(approvalPairs),
		"lifetime", lifetimeLabel,
		"refresh", refresh,
		"expires_at", expiresAt.Format(time.RFC3339),
	)

	return &RequestAccessResult{
		SessionKey:       newSessionKey,
		SessionID:        s.id,
		RequestID:        reqID,
		ApproveURL:       approveURL,
		Status:           RequestPending,
		Pairs:            approvalPairs,
		AutoGrantedPairs: autoPairs,
		Lifetime:         lifetimeLabel,
		Refresh:          refresh,
		ExpiresAt:        expiresAt,
	}, nil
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

	// Refresh live held grants & recent calls from the session if still active.
	currentGrants := pr.currentGrants
	recentCalls := pr.recentCalls
	if s, ok := c.sessionsByID[pr.sessionID]; ok {
		currentGrants = c.heldPairsLocked(s, now)
		recentCalls = append([]string(nil), s.recentCalls...)
	}

	return &ApprovePageView{
		Instance:      c.cfg.Instance,
		RequestID:     pr.id,
		ShortID:       shortID(pr.id),
		State:         pr.state,
		Reason:        pr.reason,
		SessionID:     pr.sessionID,
		SessionShort:  shortID(pr.sessionID),
		Pairs:         append([]grants.Pair(nil), pr.pairs...),
		Lifetime:      pr.lifetime,
		Refresh:       pr.refresh,
		PrivateRead:   pr.privateRead,
		CurrentGrants: currentGrants,
		RecentCalls:   recentCalls,
		CreatedAt:     pr.createdAt,
		ExpiresAt:     pr.expiresAt,
		ExpiresIn:     max(0, pr.expiresAt.Sub(now)),
	}, nil
}

// StartApproval creates a PAR at Pocket ID at the moment an authorized approver
// clicks Approve on `/approve/<request_id>`, binding PKCE S256 and state to the
// open request (§5.2 step 5, §6a).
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

	verifier, challenge, err := pocketid.GeneratePKCE()
	if err != nil {
		return "", err
	}
	state, err := generateRandomState()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(redirectURI) == "" {
		redirectURI = c.cfg.StatusPage.EffectiveBaseURL() + "/callback"
	}

	parResp, err := c.oidc.PushAuthorizationRequest(ctx, pocketid.PARInput{
		RedirectURI:   redirectURI,
		Scopes:        scopes,
		State:         state,
		CodeChallenge: challenge,
	})
	if err != nil {
		c.log.Warn("par_failed", "request", requestID, "error", err.Error())
		return "", fmt.Errorf("%w: push authorization request: %v", ErrUpstreamError, err)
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
		redirectURI:  redirectURI,
		expiresAt:    expiresAt,
	}

	return c.oidc.AuthorizeURL(parResp.RequestURI), nil
}

// DeclineRequest ends a pending request immediately and wakes access_status
// with status "declined" (§5.2 step 4).
func (c *memoryCore) DeclineRequest(_ context.Context, requestID, actor string) error {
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
	c.markPendingTerminalLocked(pr, RequestDeclined, "declined by owner", now)

	c.log.Info("request_declined", "session", pr.sessionID, "request", pr.id, "actor", actor)
	return nil
}

// CompleteApproval handles Pocket ID's redirect to `/callback`: validates and
// consumes state, exchanges the authorization code with client secret + PKCE
// verifier, introspects the access token with all §5.2 step 6 checks, verifies
// server-side that the approving Pocket ID subject is allowed to approve every
// pair in the request (§6a, §10b), and stores the grant in memory.
func (c *memoryCore) CompleteApproval(ctx context.Context, state, code, oauthErr, oauthErrDesc string) (*CompleteApprovalResult, error) {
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
		reason := oauthErr
		if oauthErrDesc != "" {
			reason = oauthErr + ": " + oauthErrDesc
		}
		c.markPendingTerminalLocked(pr, RequestDeclined, reason, now)
		c.log.Info("request_declined", "session", pr.sessionID, "request", pr.id, "error", oauthErr)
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

	tok, info, err := c.oidc.ExchangeCode(ctx, pocketid.ExchangeCodeInput{
		Code:           code,
		RedirectURI:    flow.redirectURI,
		CodeVerifier:   flow.codeVerifier,
		ExpectedScopes: scopes,
	})

	c.mu.Lock()
	defer c.mu.Unlock()

	now = c.now().UTC()
	pr, ok = c.pendingByID[reqID]
	if !ok {
		if tok != nil && tok.AccessToken != "" {
			c.oidc.InvalidateToken(tok.AccessToken)
		}
		return nil, ErrRequestNotFound
	}
	if pr.state != RequestPending {
		if tok != nil && tok.AccessToken != "" {
			c.oidc.InvalidateToken(tok.AccessToken)
		}
		return nil, ErrRequestNotPending
	}
	s, ok := c.sessionsByID[sessionID]
	if !ok {
		if tok != nil && tok.AccessToken != "" {
			c.oidc.InvalidateToken(tok.AccessToken)
		}
		c.markPendingTerminalLocked(pr, RequestExpired, "session ended", now)
		return nil, ErrInvalidSession
	}

	if err != nil {
		reason := "token_exchange_failed"
		if errors.Is(err, pocketid.ErrIntrospectionFailed) {
			reason = "introspection_failed"
			c.log.Warn("introspection_failed", "session", sessionID, "request", reqID, "error", err.Error())
		} else {
			c.log.Warn("token_exchange_failed", "session", sessionID, "request", reqID, "error", err.Error())
		}
		c.markPendingTerminalLocked(pr, RequestExpired, reason, now)
		return &CompleteApprovalResult{
			RequestID: reqID,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    pr.reason,
		}, fmt.Errorf("%w: %v", ErrUpstreamError, err)
	}

	// Re-check server-side after Pocket ID callback that the approving subject
	// is authorized for EVERY pair in the request (§6a, §10b).
	if !c.canApproveAllPairs(info.Sub, info.Groups, pr.pairs) {
		c.oidc.InvalidateToken(tok.AccessToken)
		c.log.Warn("approval_unauthorized_subject",
			"session", sessionID,
			"request", reqID,
			"sub", info.Sub,
		)
		return &CompleteApprovalResult{
			RequestID: reqID,
			Status:    pr.state,
			Pairs:     append([]grants.Pair(nil), pr.pairs...),
			Reason:    "not_authorized",
		}, ErrNotAuthorized
	}

	grantID, idErr := generateRandomID("gr_")
	if idErr != nil {
		c.markPendingTerminalLocked(pr, RequestExpired, "internal error", now)
		return nil, idErr
	}

	expiresAt := now.Add(c.cfg.Lifetimes.Access.Std())
	if !info.ExpiresAt.IsZero() && info.ExpiresAt.Before(expiresAt) {
		expiresAt = info.ExpiresAt
	}
	// leaseEnd is set ONLY for explicit 3d/7d leases; default grants leave it zero
	// so default grants without gateway:refresh are never auto-refreshed (§5.3).
	var leaseEnd time.Time
	switch pr.lifetime {
	case "3d":
		leaseEnd = now.Add(72 * time.Hour)
	case "7d":
		leaseEnd = now.Add(168 * time.Hour)
	}
	var refreshWindowEnd time.Time
	if pr.refresh {
		refreshWindowEnd = expiresAt.Add(c.cfg.Lifetimes.RefreshWindow.Std())
	}

	g := &grantState{
		id:               grantID,
		sessionID:        sessionID,
		pairs:            append([]grants.Pair(nil), pr.pairs...),
		scopes:           append([]string(nil), pr.scopes...),
		lifetime:         pr.lifetime,
		approvedAt:       now,
		expiresAt:        expiresAt,
		leaseEnd:         leaseEnd,
		refreshable:      pr.refresh,
		refreshWindowEnd: refreshWindowEnd,
		accessToken:      tok.AccessToken,
		refreshToken:     tok.RefreshToken,
	}
	s.grants[grantID] = g
	s.grantOrder = append(s.grantOrder, grantID)
	s.lastUsedAt = now
	c.scheduleLeaseRefreshLocked(g, now)
	c.markPendingTerminalLocked(pr, RequestApproved, "", now)

	c.log.Info("grant_approved",
		"session", sessionID,
		"grant", grantID,
		"request", reqID,
		"approver", info.Sub,
		"pairs", formatPairList(pr.pairs),
		"lifetime", pr.lifetime,
		"expires_at", expiresAt.Format(time.RFC3339),
	)

	return &CompleteApprovalResult{
		RequestID: reqID,
		Status:    RequestApproved,
		GrantID:   grantID,
		Pairs:     append([]grants.Pair(nil), pr.pairs...),
		ExpiresAt: expiresAt,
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
	if s.activePolls >= maxPollsPerSession || c.activePolls >= maxPollsGlobal {
		c.mu.Unlock()
		return nil, ErrTooManyPolls
	}
	s.activePolls++
	c.activePolls++
	c.mu.Unlock()

	defer func() {
		c.mu.Lock()
		s.activePolls--
		c.activePolls--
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
	sessionID := s.id

	var targets []*grantState
	for _, gid := range s.grantOrder {
		g, ok := s.grants[gid]
		if !ok || g.revoked || g.renewalFailed {
			continue
		}
		if g.refreshable && now.Before(g.refreshWindowEnd) && (g.autoApproved || g.refreshToken != "") {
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
	if s, ok := c.sessionsByID[sessionID]; ok {
		c.recordCallLocked(s, fmt.Sprintf("refresh_access (%d grants)", len(refreshed)))
	}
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
	if g.autoApproved {
		if !g.refreshable || !now.Before(g.refreshWindowEnd) {
			c.mu.Unlock()
			return ErrGrantNotRefreshable
		}
		newExpires := now.Add(c.cfg.Lifetimes.Access.Std())
		if !g.leaseEnd.IsZero() && g.leaseEnd.After(newExpires) {
			newExpires = g.leaseEnd
		}
		g.expiresAt = newExpires
		g.refreshWindowEnd = newExpires.Add(c.cfg.Lifetimes.RefreshWindow.Std())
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
		oldAccess := g.accessToken
		oldRefresh := g.refreshToken
		scopes := append([]string(nil), g.scopes...)
		sessionID := g.sessionID
		grantID := g.id

		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			c.executeRefreshFlight(g, flight, oldAccess, oldRefresh, scopes, sessionID, grantID)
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
	sessionID, grantID string,
) {
	upstreamCtx, cancel := context.WithTimeout(c.baseCtx, upstreamRefreshTimeout)
	defer cancel()

	tok, err := c.oidc.RefreshTokenOnly(upstreamCtx, oldRefresh, scopes)
	if err != nil {
		c.log.Warn("grant_refresh_failed", "session", sessionID, "grant", grantID, "error", err.Error())
		c.mu.Lock()
		flight.err = fmt.Errorf("%w: %v", ErrRefreshFailed, err)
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
	g.introspectPending = true
	newAccess := g.accessToken
	c.mu.Unlock()

	info, introspectErr := c.oidc.Introspect(upstreamCtx, newAccess, scopes)

	c.mu.Lock()
	defer func() {
		g.inFlight = nil
		close(flight.done)
		c.mu.Unlock()
	}()

	if introspectErr != nil {
		c.log.Warn("grant_refresh_introspect_failed", "session", sessionID, "grant", grantID, "error", introspectErr.Error())
		flight.err = fmt.Errorf("%w: %v", ErrRefreshFailed, introspectErr)
		return
	}
	if g.revoked {
		c.oidc.InvalidateToken(newAccess)
		flight.err = ErrGrantNotFound
		return
	}

	now := c.now().UTC()
	newExpires := now.Add(c.cfg.Lifetimes.Access.Std())
	if !info.ExpiresAt.IsZero() && info.ExpiresAt.Before(newExpires) {
		newExpires = info.ExpiresAt
	}
	if !g.refreshable && !g.leaseEnd.IsZero() && g.leaseEnd.Before(newExpires) {
		newExpires = g.leaseEnd
	}

	g.introspectPending = false
	g.expiresAt = newExpires
	if g.refreshable {
		// Indefinite sliding refresh window while gateway:refresh is held (§5.3).
		g.refreshWindowEnd = newExpires.Add(c.cfg.Lifetimes.RefreshWindow.Std())
	}
	c.scheduleLeaseRefreshLocked(g, now)

	c.log.Info("grant_refreshed",
		"session", sessionID,
		"grant", grantID,
		"expires_at", newExpires.Format(time.RFC3339),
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
	c.recordCallLocked(s, fmt.Sprintf("release_access (%d grants)", grantCount))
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

	var matched *grantState
	for _, gid := range s.grantOrder {
		g, ok := s.grants[gid]
		if !ok || !c.isGrantLiveLocked(g, now) {
			continue
		}
		for _, p := range g.pairs {
			if grants.Covers(p, pair) {
				matched = g
				break
			}
		}
		if matched != nil {
			break
		}
	}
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

	// Only 3d/7d lease grants (non-zero leaseEnd) auto-refresh near expiry.
	needsAutoRefresh := !matched.leaseEnd.IsZero() &&
		now.Before(matched.leaseEnd) &&
		!now.Before(matched.expiresAt.Add(-autoRefreshLeeway))
	c.mu.Unlock()

	if needsAutoRefresh {
		if err := c.refreshGrantSingleFlight(ctx, matched); err != nil {
			c.mu.Lock()
			if !matched.revoked && !matched.introspectPending {
				matched.renewalFailed = true
				c.stopGrantTimersLocked(matched)
			}
			c.mu.Unlock()
			return nil, fmt.Errorf("%w: auto-refresh failed", ErrAccessDenied)
		}
	}

	c.mu.Lock()
	if matched.revoked || matched.renewalFailed {
		c.mu.Unlock()
		return nil, ErrAccessDenied
	}
	token := matched.accessToken
	scopes := append([]string(nil), matched.scopes...)
	grantID := matched.id
	sessionID := matched.sessionID
	expiresAt := matched.expiresAt
	c.mu.Unlock()

	info, err := c.oidc.Introspect(ctx, token, scopes)
	if err != nil {
		c.log.Warn("introspection_failed", "session", sessionID, "grant", grantID, "error", err.Error())
		return nil, fmt.Errorf("%w: introspection failed", ErrAccessDenied)
	}

	c.mu.Lock()
	if !matched.revoked {
		now = c.now().UTC()
		matched.lastUsedAt = now
		if matched.introspectPending {
			matched.introspectPending = false
			if !info.ExpiresAt.IsZero() && info.ExpiresAt.After(matched.expiresAt) {
				matched.expiresAt = info.ExpiresAt
				expiresAt = matched.expiresAt
			}
		}
	}
	c.mu.Unlock()

	return &AuthorizationResult{
		SessionID: sessionID,
		GrantID:   grantID,
		ExpiresAt: expiresAt,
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
	if g.accessToken != "" {
		c.oidc.InvalidateToken(g.accessToken)
	}
	g.accessToken = ""
	g.refreshToken = ""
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
		for _, pid := range s.pendingOrd {
			if pr, ok := s.pending[pid]; ok && pr.state == RequestPending && now.Before(pr.expiresAt) {
				sv.Pending = append(sv.Pending, PendingView{
					RequestID: pr.id,
					ShortID:   shortID(pr.id),
					Pairs:     append([]grants.Pair(nil), pr.pairs...),
					CreatedAt: pr.createdAt,
					ExpiresAt: pr.expiresAt,
					ExpiresIn: max(0, pr.expiresAt.Sub(now)),
				})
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
