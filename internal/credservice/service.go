package credservice

import (
	"cmp"
	"container/list"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/decider"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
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
// approvals and revocations track grant ownership by (issuer, subject) (§5.4, §5.6).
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

type memoryCore struct {
	usage          credentialUsage
	approvals      *approvalStore
	approvalsDirty atomic.Bool
	cfg            *config.Config
	reloadStatus   ReloadStatus

	catalog           *grants.Catalog
	log               *auditlog.Logger
	audit             *auditEmitter
	now               func() time.Time
	sweeperInterval   time.Duration
	terminalGrace     time.Duration
	signingSigner     ssh.Signer
	signingPubKey     string
	repoResolver      githubpolicy.RepoIdentityResolver
	cf                *cloudflare.Manager // nil unless cloudflare: is configured
	cfHandoff         cloudflare.Handoff
	awsVendor         *aws.Vendor
	deciderHTTPClient *http.Client
	deciders          map[string]decider.Decider

	baseCtx    context.Context
	cancelBase context.CancelFunc
	wg         sync.WaitGroup

	mu           sync.RWMutex
	closed       bool
	closing      *atomic.Bool
	pendingAudit []deferredAudit

	bearers             map[[32]byte]*derivedBearer
	sessionsByID        map[string]*sessionState
	active              map[string]*sessionState
	tokenized           *tokenizedStore
	stored              map[string]*storedSecret
	storedBytes         int
	storedBytesByClient map[string]int
	storedByCreator     map[string]storedUsage
	maxStoredBytes      int
	observedLeaves      map[string]observedLeaf
	terminal            list.List
	terminalByID        map[string]*list.List
	terminalByClient    map[string]*list.List
	resetVersion        uint64
	identityResets      map[string]identityReset
	issuer              enroll.Issuer

	pendingByID map[string]*pendingRequest
	identities  map[string]*identityState
	// awsSourceIPs holds each identity's source IP for standing AWS access.
	awsSourceIPs      map[string]awsIdentityIP
	latestByID        map[string]*requestRecord
	records           list.List
	recordsByIdentity map[string]*list.List
	recordsByID       map[string]*requestRecord
	recordSeq         uint64
	newRequestID      func() (string, error)
	operations        map[string]*requestFence
	submissions       map[string]int
	polls             map[string]int
	logReads          map[string]struct{}
	admissionsChanged chan struct{}
}

type grantApproval struct {
	terms    config.ApprovalPair
	username string
	groups   []string
	auto     bool
}

func (g *grantState) approval() grantApproval {
	return grantApproval{
		terms: config.ApprovalPair{
			Pair:           g.pairs[0],
			MaxRedemptions: g.maxRedemptions,
			BranchPrefix:   g.branchPrefix,
			AgentName:      g.agentName,
			Client:         g.client,
			Capability:     g.capability,
		},
		username: g.approvedBy,
		groups:   g.approverGroups,
		auto:     g.autoApproved,
	}
}

type sessionState struct {
	approvalsDirty *atomic.Bool
	principal      agentpki.SealedPrincipal
	peer           enroll.Peer
	minLeafStart   time.Time
	maxLeafExpiry  time.Time
	deadline       time.Time
	streams        int
	expiryTimer    *time.Timer

	id          string
	client      string
	countedSlot bool

	createdAt  time.Time
	lastUsedAt activityTime

	ctx         context.Context
	cancel      context.CancelFunc
	grants      map[string]*grantState
	grantOrder  []string
	intents     map[string]*intentState
	intentOrder []string
	bearers     map[string]*derivedBearer
	awsUnion    *awsUnionVend

	grantIndex        map[string][]*grantState // O(1) lookup by pairIndexKey
	pending           map[string]*pendingRequest
	nextPendingExpiry time.Time
}

type pairGrantSpec struct {
	accessDur     time.Duration // zero for never
	lifetimeLabel string
	refresh       bool
	// maxDur is the maximum lifetime: the grant ends at most this long
	// after approval, refreshed or not. Zero for none but the 365d limit.
	maxDur time.Duration
	// refreshSet is set when the agent chose refresh, askedRefresh is its
	// choice; otherwise refresh follows the pair's lifetimes (refreshing
	// when an idle timeout applies). A re-add is compared with a pending
	// pair by what each asked for (samePairTerms), so a reload alone never
	// makes identical requests conflict.
	refreshSet   bool
	askedRefresh bool
}

func (s pairGrantSpec) expiry(now time.Time) time.Time {
	if s.accessDur == 0 {
		return time.Time{}
	}
	return now.Add(s.accessDur)
}

type pairWithSpec struct {
	operation    toolOperation
	pair         grants.Pair
	spec         pairGrantSpec
	scope        []grants.Pair
	branchPrefix agentpki.BranchPrefix
	agentName    string
	client       string
	// capability names the capability the pair was requested through, along
	// with the description, expanded membership, and definition identity at
	// issuance.
	capability            config.CapabilityRef
	capabilityDescription string
	capabilityPairs       []grants.Pair
	capabilityDefID       string
	awsSourceIP           string
	awsSourceIPs          []string
	cloudflareResource    string
	maxRedemptions        int
	rawDeliverable        bool
	approvedGrantID       string
	approvedOutcome       PairOutcome
}

func (ps pairWithSpec) approvalPair() config.ApprovalPair {
	return config.ApprovalPair{
		Pair:           ps.pair,
		MaxRedemptions: ps.maxRedemptions,
		BranchPrefix:   ps.branchPrefix,
		AgentName:      ps.agentName,
		Client:         ps.client,
		Capability:     ps.capability,
	}
}

func (g *grantState) awsSourceIP() string {
	if g != nil && g.awsLease != nil {
		return g.awsLease.SourceIP
	}
	return ""
}

func (g *grantState) matchesOperation(operation toolOperation, pair grants.Pair) bool {
	if g.autoIntentID == "" {
		return true
	}
	// A delete or tag replacement must not also grant an ordinary push
	// to the same ref. Human grants use the usual coverage rules.
	if pair.Permission == githubpolicy.PermContentsWrite && !slices.Contains(g.pairs, pair) {
		return false
	}
	return g.operation == operation
}

type grantState struct {
	operation    toolOperation
	repoBindings map[string]repoBinding
	branchPrefix agentpki.BranchPrefix
	agentName    string
	client       string
	// capability names the capability the grant was requested through;
	// capabilityDescription, capabilityPairs, and capabilityDefID preserve
	// the definition at issuance so later reloads cannot misrepresent or
	// merge incompatible live grants.
	capability            config.CapabilityRef
	capabilityDescription string
	capabilityPairs       []grants.Pair
	capabilityDefID       string
	id                    string
	sessionID             string
	approvedBy            string
	intentApprover        string
	approverGroups        []string
	approverIssuer        string
	approverSub           string
	autoIntentID          string
	autoDecider           string
	autoModel             string
	autoConfidence        *float64
	pairs                 []grants.Pair
	lifetime              string
	accessDuration        time.Duration
	// maxLifetime bounds the grant to approvedAt+maxLifetime however it
	// refreshes; zero for no maximum.
	maxLifetime  time.Duration
	approvedAt   time.Time
	lastUsedAt   activityTime
	refreshable  bool
	autoApproved bool
	// storedCreator marks the token:redeem and token:delete grants gw
	// tokenize gives the agent that stored the secret. No access rule
	// covers them, so a reload keeps them.
	storedCreator bool
	revoked       bool

	// standing is set on a record of standing access (§5.1a), which is
	// not a grant: it is never listed, released or counted as one.
	standing *config.Standing

	maxRedemptions int // Frozen approved limit. Zero denotes unlimited.
	rawRemaining   int

	awsLease           *aws.Lease
	hetznerScope       []grants.Pair
	cloudflareResource string
	cfUse              *cloudflareUse

	expiryTimer *time.Timer

	// holds counts operations in flight under this grant (see
	// WithOperation).
	holds int

	// Active signature deliveries by transport (refcounted), closed when
	// the grant ends so queued signatures cannot flush after revocation.
	signDeliveries map[io.Closer]int
	requestCancels map[*context.CancelFunc]struct{}

	// Cancellation context closed when this grant or its session ends/revokes (§5.4).
	ctx    context.Context
	cancel context.CancelFunc
}

type pendingRequest struct {
	identity      IdentityView
	principalID   string
	terminalEntry *list.Element
	identityEntry *list.Element
	clientEntry   *list.Element

	repoBindings map[string]repoBinding
	id           string
	nonce        string // Approval form nonce.
	generation   string // Pending status generation.
	sessionID    string
	pairs        []grants.Pair
	pairSpecs    []pairWithSpec
	intent       *pendingIntent
	lifetime     string
	refresh      bool
	privateRead  bool
	createdAt    time.Time
	expiresAt    time.Time
	terminalAt   time.Time
	state        RequestState
	reason       terminalReason // zero while pending and when approved
	done         chan struct{}
	expiryTimer  *time.Timer
}

func classifyCloudflareInitError(err error) string {
	switch {
	case errors.Is(err, cloudflare.ErrInvalidBaseURL):
		return "invalid_base_url"
	case errors.Is(err, cloudflare.ErrInstanceNameTooLong):
		return "instance_name_too_long"
	case errors.Is(err, cloudflare.ErrInvalidUpstreamCA):
		return "invalid_upstream_ca"
	default:
		return "init_failed"
	}
}

type recordPairEntry struct {
	kind        Disposition
	spec        pairWithSpec
	repoBinding repoBinding
	outcome     PairOutcome // fixed at add time: new, extension, held, or standing
	grantID     string      // set at add time for DispositionGrantedNow and DispositionHeld
}

type requestRecord struct {
	id          string
	seq         uint64 // assigned once at add time, never changed
	principalID string
	client      string
	createdAt   time.Time
	entries     []recordPairEntry
	pending     *pendingRequest // non-nil iff this add sent pairs for approval

	recordEntry   *list.Element
	identityEntry *list.Element
}

func newMemoryCore(cfg *config.Config, log *auditlog.Logger, audit *auditEmitter, nowFn func() time.Time, sweeperInterval, terminalGrace time.Duration, cfOpts []cloudflare.Option, repoResolver githubpolicy.RepoIdentityResolver, deciderHTTPClient *http.Client) *memoryCore {
	if nowFn == nil {
		nowFn = time.Now
	}
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	if audit == nil {
		audit = newAuditEmitter(log)
	}
	if sweeperInterval <= 0 {
		sweeperInterval = defaultSweeperInterval
	}
	if terminalGrace <= 0 {
		terminalGrace = defaultTerminalRequestGrace
	}
	baseCtx, cancel := context.WithCancel(context.Background())
	signingSigner, signingPubKey := sshpolicy.ParseSigningKey(cfg.Signing.Key.Reveal())
	providerLog := audit.asyncLogger()
	if repoResolver == nil {
		repoResolver = githubpolicy.NewRepoIdentityResolver(cfg.GitHub, providerLog)
	}
	var cf *cloudflare.Manager
	if cfg.Cloudflare != nil {
		opts := append([]cloudflare.Option{cloudflare.WithInstance(cfg.Instance)}, cfOpts...)
		var err error
		cf, err = cloudflare.New(cfg.Cloudflare, providerLog, opts...)
		if err != nil {
			providerLog.Error("cloudflare_disabled", "reason", classifyCloudflareInitError(err))
		}
	}
	cfgCopy := *cfg
	if cfgCopy.Generation == 0 {
		cfgCopy.Generation = 1
	}
	cfg = &cfgCopy
	c := &memoryCore{
		repoResolver:      repoResolver,
		cfg:               cfg,
		catalog:           buildCatalog(cfg),
		log:               log,
		audit:             audit,
		now:               nowFn,
		sweeperInterval:   sweeperInterval,
		terminalGrace:     terminalGrace,
		signingSigner:     signingSigner,
		signingPubKey:     signingPubKey,
		cf:                cf,
		awsVendor:         aws.NewVendor(cfg.AWS, providerLog, nowFn),
		deciderHTTPClient: deciderHTTPClient,
		deciders:          buildDeciders(cfg, deciderHTTPClient),
		baseCtx:           baseCtx,
		cancelBase:        cancel,

		bearers:             make(map[[32]byte]*derivedBearer),
		sessionsByID:        make(map[string]*sessionState),
		active:              make(map[string]*sessionState),
		stored:              make(map[string]*storedSecret),
		storedBytesByClient: make(map[string]int),
		storedByCreator:     make(map[string]storedUsage),
		maxStoredBytes:      maxStoredTotalBytes,
		observedLeaves:      make(map[string]observedLeaf),
		terminalByID:        make(map[string]*list.List),
		terminalByClient:    make(map[string]*list.List),
		identityResets:      make(map[string]identityReset),
		pendingByID:         make(map[string]*pendingRequest),
		identities:          make(map[string]*identityState),
		latestByID:          make(map[string]*requestRecord),
		recordsByIdentity:   make(map[string]*list.List),
		recordsByID:         make(map[string]*requestRecord),
		operations:          make(map[string]*requestFence),
		submissions:         make(map[string]int),
		polls:               make(map[string]int),
		logReads:            make(map[string]struct{}),
		admissionsChanged:   make(chan struct{}),
	}

	c.usage.configure(cfg.CredentialSummaries())
	c.wg.Add(1)
	go c.sweeperLoop()
	return c
}

type auditLevel uint8

const (
	auditInfo auditLevel = iota
	auditWarn
	auditError
	// auditDebug entries are written only when the log level is debug.
	auditDebug

	defaultAuditQueueCap     = 65536
	defaultAuditDrainBatch   = 64
	defaultAuditCloseTimeout = 5 * time.Second
)

func auditLevelFromSlog(level slog.Level) auditLevel {
	switch {
	case level >= slog.LevelError:
		return auditError
	case level >= slog.LevelWarn:
		return auditWarn
	case level < slog.LevelInfo:
		return auditDebug
	default:
		return auditInfo
	}
}

func (l auditLevel) slogLevel() slog.Level {
	switch l {
	case auditError:
		return slog.LevelError
	case auditWarn:
		return slog.LevelWarn
	case auditDebug:
		return slog.LevelDebug
	default:
		return slog.LevelInfo
	}
}

type deferredAudit struct {
	level auditLevel
	event string
	args  []any
}

// producerTracker tracks admitted HTTP handlers until they have enqueued their
// final audit outcome so shutdown can fence and wait for them within its deadline.
type producerTracker struct {
	mu     sync.Mutex
	closed bool
	active int
	zeroCh chan struct{}
}

func (p *producerTracker) begin() bool {
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return false
	}
	p.active++
	p.mu.Unlock()
	return true
}

func (p *producerTracker) end() {
	p.mu.Lock()
	p.active--
	var ch chan struct{}
	if p.closed && p.active == 0 && p.zeroCh != nil {
		ch = p.zeroCh
		p.zeroCh = nil
	}
	p.mu.Unlock()
	if ch != nil {
		close(ch)
	}
}

func (p *producerTracker) stop() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
}

func (p *producerTracker) wait(ctx context.Context, deadline time.Time) int {
	p.mu.Lock()
	p.closed = true
	if p.active == 0 {
		p.mu.Unlock()
		return 0
	}
	if p.zeroCh == nil {
		p.zeroCh = make(chan struct{})
	}
	ch := p.zeroCh
	p.mu.Unlock()

	rem := time.Until(deadline)
	if rem <= 0 || ctx.Err() != nil {
		p.mu.Lock()
		n := p.active
		p.mu.Unlock()
		return n
	}
	timer := time.NewTimer(rem)
	select {
	case <-ch:
		timer.Stop()
		return 0
	case <-ctx.Done():
		timer.Stop()
		p.mu.Lock()
		n := p.active
		p.mu.Unlock()
		return n
	case <-timer.C:
		p.mu.Lock()
		n := p.active
		p.mu.Unlock()
		return n
	}
}

// auditEmitter serializes audit sink writes in strict FIFO enqueue order via a
// single drainer without holding any authority mutex across sink I/O.
// Producers enqueue non-blockingly under a tiny leaf mutex while holding the
// authority lock for their state change; draining runs only outside all
// authority locks. Control-plane paths (revocation, reload, unlock, sweeper,
// shutdown) trigger drainAsync so they never wait on a stalled sink.
type auditEmitter struct {
	log          *auditlog.Logger
	cap          int
	closeTimeout time.Duration

	mu             sync.Mutex // leaf lock: protects all fields below; never held across I/O
	ring           []deferredAudit
	head           int
	count          int
	draining       bool
	inFlight       int
	doneCh         chan struct{} // non-nil while draining == true; closed when drainer exits
	closed         bool
	pendingDropped uint64
	droppedTotal   uint64
	writeErrors    uint64
	lastWriteErr   error
}

func newAuditEmitter(log *auditlog.Logger) *auditEmitter {
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	return &auditEmitter{
		log:          log,
		cap:          defaultAuditQueueCap,
		closeTimeout: defaultAuditCloseTimeout,
	}
}

func (e *auditEmitter) timeout() time.Duration {
	e.mu.Lock()
	t := e.closeTimeout
	e.mu.Unlock()
	if t <= 0 {
		return defaultAuditCloseTimeout
	}
	return t
}

func (e *auditEmitter) setCap(cap int) {
	e.mu.Lock()
	e.cap = cap
	if e.count == 0 {
		e.ring = nil
		e.head = 0
	}
	e.mu.Unlock()
}

// debugEnabled reports whether debug entries are written, so callers can skip
// building them otherwise.
func (e *auditEmitter) debugEnabled() bool {
	return e.log.Enabled(slog.LevelDebug)
}

func (e *auditEmitter) asyncLogger() *auditlog.Logger {
	return e.log.NewQueued(func(level slog.Level, msg string, args ...any) {
		if e.enqueueLevel(level, msg, args...) {
			e.drainAsync()
		}
	})
}

func (e *auditEmitter) pushRingLocked(ev deferredAudit) {
	if len(e.ring) == 0 {
		// Allocate the full bounded ring once on first use so every subsequent
		// enqueue is strictly worst-case O(1) with zero resizing or copying.
		e.ring = make([]deferredAudit, e.cap)
		e.head = 0
	}
	e.ring[(e.head+e.count)%len(e.ring)] = ev
	e.count++
}

func (e *auditEmitter) enqueueLevel(level slog.Level, event string, args ...any) bool {
	return e.enqueue(deferredAudit{level: auditLevelFromSlog(level), event: event, args: args})
}

func (e *auditEmitter) enqueue(events ...deferredAudit) bool {
	if len(events) == 0 {
		return false
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return false
	}
	if e.cap <= 0 {
		e.cap = defaultAuditQueueCap
	}
	for _, ev := range events {
		if e.pendingDropped > 0 && e.count < e.cap {
			e.pushRingLocked(deferredAudit{
				level: auditWarn,
				event: "audit_events_dropped",
				args:  []any{"alert", true, "dropped", e.pendingDropped, "total_dropped", e.droppedTotal},
			})
			e.pendingDropped = 0
		}
		if e.count < e.cap {
			e.pushRingLocked(ev)
		} else {
			e.pendingDropped++
			e.droppedTotal++
		}
	}
	return true
}

func (e *auditEmitter) emit(level auditLevel, event string, args ...any) {
	if e.enqueue(deferredAudit{level: level, event: event, args: args}) {
		e.drain()
	}
}

func (e *auditEmitter) startDrainLocked() bool {
	if e.draining || (e.count == 0 && e.pendingDropped == 0) {
		return false
	}
	e.draining = true
	e.doneCh = make(chan struct{})
	return true
}

func (e *auditEmitter) drain() {
	e.mu.Lock()
	if e.closed || !e.startDrainLocked() {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()
	e.drainLoop()
}

func (e *auditEmitter) drainAsync() {
	e.mu.Lock()
	if e.closed || !e.startDrainLocked() {
		e.mu.Unlock()
		return
	}
	e.mu.Unlock()
	go e.drainLoop()
}

func (e *auditEmitter) drainLoop() {
	var batch [defaultAuditDrainBatch]deferredAudit
	for {
		e.mu.Lock()
		n := 0
		for n < len(batch) && e.count > 0 {
			batch[n] = e.ring[e.head]
			e.ring[e.head] = deferredAudit{}
			e.head = (e.head + 1) % len(e.ring)
			e.count--
			n++
		}
		var droppedAlert uint64
		var droppedTotal uint64
		if n == 0 && e.pendingDropped > 0 {
			droppedAlert = e.pendingDropped
			e.pendingDropped = 0
			droppedTotal = e.droppedTotal
		}
		if n == 0 && droppedAlert == 0 {
			ch := e.doneCh
			e.doneCh = nil
			e.draining = false
			e.mu.Unlock()
			close(ch)
			return
		}
		if droppedAlert > 0 {
			e.inFlight = 1
		} else {
			e.inFlight = n
		}
		log := e.log
		e.mu.Unlock()

		if droppedAlert > 0 {
			err := log.Emit(slog.LevelWarn, "audit_events_dropped",
				"alert", true,
				"dropped", droppedAlert,
				"total_dropped", droppedTotal,
			)
			e.recordWriteResult(1, err)
			continue
		}
		for i := range n {
			ev := batch[i]
			batch[i] = deferredAudit{}
			err := log.Emit(ev.level.slogLevel(), ev.event, ev.args...)
			e.recordWriteResult(1, err)
		}
	}
}

func (e *auditEmitter) recordWriteResult(done int, err error) {
	e.mu.Lock()
	e.inFlight -= done
	if err != nil {
		e.writeErrors++
		e.lastWriteErr = err
	}
	e.mu.Unlock()
}

func (e *auditEmitter) stats() (droppedTotal, writeErrors uint64) {
	e.mu.Lock()
	droppedTotal, writeErrors = e.droppedTotal, e.writeErrors
	e.mu.Unlock()
	return droppedTotal, writeErrors
}

func (e *auditEmitter) wait() {
	for {
		e.mu.Lock()
		done := e.doneCh
		e.mu.Unlock()
		if done == nil {
			return
		}
		<-done
	}
}

// close stops further audit intake, drains queued events up to deadline, and
// reports any dropped events, undelivered events, unfinished producers, or sink
// write failures so loss is never reported as success.
func (e *auditEmitter) close(ctx context.Context, deadline time.Time, unfinishedProducers int) error {
	e.mu.Lock()
	e.closed = true
	if e.startDrainLocked() {
		go e.drainLoop()
	}
	done := e.doneCh
	e.mu.Unlock()

	var timedOut bool
	if done != nil {
		rem := time.Until(deadline)
		if rem <= 0 || ctx.Err() != nil {
			select {
			case <-done:
			default:
				timedOut = true
			}
		} else {
			timer := time.NewTimer(rem)
			select {
			case <-done:
				timer.Stop()
			case <-ctx.Done():
				timer.Stop()
				timedOut = true
			case <-timer.C:
				timedOut = true
			}
		}
	}

	e.mu.Lock()
	undelivered := uint64(e.count + e.inFlight)
	pendingDropped := e.pendingDropped
	droppedTotal := e.droppedTotal
	writeErrors := e.writeErrors
	lastWriteErr := e.lastWriteErr
	e.mu.Unlock()

	if !timedOut && undelivered == 0 && droppedTotal == 0 && writeErrors == 0 && unfinishedProducers == 0 {
		return nil
	}
	var parts []string
	if unfinishedProducers > 0 {
		parts = append(parts, fmt.Sprintf("%d in-flight producers did not finish", unfinishedProducers))
	}
	if undelivered > 0 {
		parts = append(parts, fmt.Sprintf("%d undelivered", undelivered))
	}
	if droppedTotal > 0 {
		if pendingDropped > 0 {
			parts = append(parts, fmt.Sprintf("%d dropped (%d unreported)", droppedTotal, pendingDropped))
		} else {
			parts = append(parts, fmt.Sprintf("%d dropped", droppedTotal))
		}
	}
	if writeErrors > 0 {
		parts = append(parts, fmt.Sprintf("%d sink write errors (last: %v)", writeErrors, lastWriteErr))
	}
	if timedOut && len(parts) == 0 {
		parts = append(parts, "drain timed out")
	}
	return fmt.Errorf("audit delivery incomplete: %s", strings.Join(parts, ", "))
}

func (c *memoryCore) queueInfoLocked(event string, args ...any) {
	c.pendingAudit = append(c.pendingAudit, deferredAudit{level: auditInfo, event: event, args: args})
}

func (c *memoryCore) queueDebugLocked(event string, args ...any) {
	c.pendingAudit = append(c.pendingAudit, deferredAudit{level: auditDebug, event: event, args: args})
}

func (c *memoryCore) queueWarnLocked(event string, args ...any) {
	c.pendingAudit = append(c.pendingAudit, deferredAudit{level: auditWarn, event: event, args: args})
}

// enqueuePendingAuditLocked transfers events queued under c.mu into the ordered
// emitter queue before c.mu is released so causal order matches c.mu order.
func (c *memoryCore) enqueuePendingAuditLocked() bool {
	c.flushApprovalsLocked()
	if len(c.pendingAudit) == 0 {
		return false
	}
	c.audit.enqueue(c.pendingAudit...)
	c.pendingAudit = nil
	return true
}

// unlock transfers queued audit events in c.mu order, releases c.mu, and drains
// the emitter if no other goroutine is already draining it.
func (c *memoryCore) unlock() {
	hasAudit := c.enqueuePendingAuditLocked()
	c.mu.Unlock()
	if hasAudit {
		c.audit.drain()
	}
}

// unlockAsync transfers queued audit events in c.mu order, releases c.mu, and
// triggers an asynchronous drain so critical control-plane paths (revocation,
// sweeper, shutdown) never wait on emitMu or a stalled audit sink.
func (c *memoryCore) unlockAsync() {
	hasAudit := c.enqueuePendingAuditLocked()
	c.mu.Unlock()
	if hasAudit {
		c.audit.drainAsync()
	}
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
			c.unlockAsync()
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
	defer c.unlockAsync()
	if c.closed {
		return
	}
	c.closed = true
	c.cancelBase()
	c.retireAllLocked(reasonGatewayShutdown, c.now().UTC())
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
	return earliestDeadline((pairGrantSpec{accessDur: g.accessDuration}).expiry(base), g.hardDeadline())
}

// hardDeadline is when the grant ends at the latest, however it refreshes:
// its maximum lifetime after approval. Zero when it has no maximum.
func (g *grantState) hardDeadline() time.Time {
	if g.maxLifetime == 0 || g.accessDuration == 0 {
		return time.Time{}
	}
	return g.approvedAt.Add(g.maxLifetime)
}

// expiryOnUse is the grant's expiry once a use at now is committed: an idle
// grant extends to now plus its lifetime, never past its hard deadline.
func (g *grantState) expiryOnUse(now time.Time) time.Time {
	end := g.expiry()
	if g.refreshable && !end.IsZero() {
		if next := now.Add(g.accessDuration); next.After(end) {
			end = earliestDeadline(next, g.hardDeadline())
		}
	}
	return end
}

func (g *grantState) use(s *sessionState, now time.Time) {
	s.lastUsedAt.record(now)
	g.lastUsedAt.record(now)
	if s.approvalsDirty != nil && g.manual() && (g.refreshable || g.maxRedemptions > 0) {
		s.approvalsDirty.Store(true)
	}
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
	defer c.unlock()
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
	if s := c.sessionsByID[g.sessionID]; s != nil {
		c.pruneSessionLocked(s, now)
	}
	if !g.revoked {
		c.revokeGrantLocked(g)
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

	if g.manual() {
		c.approvalsDirty.Store(true)
	}
	g.revoked = true
	g.cancelLocked()
	if s, ok := c.sessionsByID[g.sessionID]; ok {
		c.removeGrantBearersLocked(s, g)
		c.unindexGrantLocked(s, g)
		delete(s.grants, g.id)
		s.grantOrder = slices.DeleteFunc(s.grantOrder, func(id string) bool { return id == g.id })
	}
}

func (c *memoryCore) markPendingTerminalLocked(pr *pendingRequest, state RequestState, reason terminalReason, now time.Time) {
	if pr.expiryTimer != nil {
		pr.expiryTimer.Stop()
		pr.expiryTimer = nil
	}
	if pr.state == RequestPending {
		s := c.sessionsByID[pr.sessionID]
		if state != RequestApproved {
			specs := c.approvalSpecsLocked(pr, s, now)
			coverage := c.reviewCoverageLocked(pr, specs, s, now)
			for i := range specs {
				if coverage[i].extension {
					specs[i].approvedOutcome = PairOutcomeExtension
				} else {
					specs[i].approvedOutcome = PairOutcomeNew
				}
			}
			pr.pairSpecs = specs
		}
		pr.state = state
		pr.reason = reason
		pr.terminalAt = now
		if pr.done != nil {
			close(pr.done)
		}
		if s != nil {
			delete(s.pending, pr.id)
			if len(s.pending) == 0 {
				s.nextPendingExpiry = time.Time{}
			}
		}
		c.retainTerminalLocked(pr)
	}
}

func (c *memoryCore) expirePendingIfDueLocked(pr *pendingRequest, now time.Time) {
	if pr.state == RequestPending && !now.Before(pr.expiresAt) {
		c.markPendingTerminalLocked(pr, RequestExpired, reasonRequestExpired, now)
		c.queueInfoLocked("request_expired", "session", pr.sessionID, "request", pr.id)
	}
}

func pairIndexKey(p grants.Pair) string {
	return p.Permission + "\x00" + p.Target.String()
}

func githubRepoIndexKey(owner, repo string) string {
	return "github-repo\x00" + strings.ToLower(owner) + "/" + strings.ToLower(repo)
}

func wideIndexKey(p grants.Pair) (string, bool) {
	var wide grants.Pair
	var ok bool
	switch p.Target.Kind {
	case grants.TargetBox:
		wide, ok = sshpolicy.WidePair(p)
	case grants.TargetHetznerProject, grants.TargetHCloudDNS:
		wide, ok = hetznerpolicy.WidePair(p)
	case grants.TargetProject:
		// A project write grant covers project read.
		if p.Permission == githubpolicy.PermProjectsRead {
			wide, ok = grants.Pair{Permission: githubpolicy.PermProjectsWrite, Target: p.Target}, true
		}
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
		if githubpolicy.IsConcretePermission(p.Permission) && p.Target.Owner != "" && p.Target.Repo != "" {
			rk := githubRepoIndexKey(p.Target.Owner, p.Target.Repo)
			s.grantIndex[rk] = append(s.grantIndex[rk], g)
		}
	}
}

func (c *memoryCore) unindexGrantLocked(s *sessionState, g *grantState) {
	if s.awsUnion != nil && slices.Contains(s.awsUnion.members, g) {
		s.awsUnion = nil
	}
	removeKey := func(k string) {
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
	for _, p := range g.pairs {
		removeKey(pairIndexKey(p))
		if githubpolicy.IsConcretePermission(p.Permission) && p.Target.Owner != "" && p.Target.Repo != "" {
			removeKey(githubRepoIndexKey(p.Target.Owner, p.Target.Repo))
		}
	}
}

func (c *memoryCore) pendingPastGraceLocked(pr *pendingRequest, now time.Time) bool {
	return pr.state != RequestPending && !pr.terminalAt.IsZero() && !now.Before(pr.terminalAt.Add(c.terminalGrace))
}

func (c *memoryCore) pruneSessionLocked(s *sessionState, now time.Time) bool {
	if now.Before(s.minLeafStart) || now.Before(c.issuer.NotBefore) || !now.Before(s.deadline) || !s.peer.CurrentEnrollment() {
		enrollmentEnded := !now.Before(c.identityDeadlineLocked(s.principal, now)) || !s.peer.CurrentEnrollment()
		c.endSlotLocked(s, reasonIdentityAuthorityExpired, now)
		if enrollmentEnded {
			c.clearIdentityHistoryLocked(s.principal.ID())
		}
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
		if g.manual() {
			c.approvalsDirty.Store(true)
		}
		g.revoked = true
		g.cancelLocked()
		c.removeGrantBearersLocked(s, g)
		delete(s.grants, gid)
		c.queueInfoLocked("grant_expired", "session", s.id, "grant", g.id, "client", s.client)
	}
	s.grantOrder = keptGrants

	c.pruneIntentsLocked(s, now)
	c.expireSlotRequestsLocked(s, now)
	if len(s.grants) != 0 || len(s.pending) != 0 || len(s.intents) != 0 || s.streams > 0 {
		return true
	}
	c.endSlotLocked(s, reasonNoActiveAuthority, now)
	return false
}

// Find one live grant with matching evidence and scope. Coverage alone
// identifies extensions; held also requires that grant to meet all terms.
func (c *memoryCore) requestCoverageLocked(s *sessionState, ps pairWithSpec, now time.Time, repoID int64) (held, shortfall *grantState) {
	check := func(candidates []*grantState) {
		for _, g := range candidates {
			if g.autoIntentID != "" || g.isStanding() || !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, ps.pair, repoID) ||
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
	if githubpolicy.IsConcretePermission(lookup.Permission) {
		check(s.grantIndex[githubRepoIndexKey(lookup.Target.Owner, lookup.Target.Repo)])
		return held, shortfall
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
		return (!spec.refresh || g.refreshable && g.accessDuration >= spec.accessDur && g.reachesDeadlineOf(spec, now) ||
			g.outlastsMaxOf(spec, now)) &&
			!g.expiry().Before(spec.expiry(now))
	}
}

// outlastsMaxOf reports whether g, refreshing or not, lasts at least as
// long as a grant with spec approved at now can: until its maximum
// lifetime. A fixed grant that ends at its maximum covers a refreshing
// request with the same maximum.
func (g *grantState) outlastsMaxOf(spec pairGrantSpec, now time.Time) bool {
	return spec.maxDur > 0 && !g.expiry().Before(now.Add(spec.maxDur))
}

// reachesDeadlineOf reports whether g can refresh at least as long as a
// refreshing grant with spec approved at now: a hard deadline no earlier
// than that grant's, or none.
func (g *grantState) reachesDeadlineOf(spec pairGrantSpec, now time.Time) bool {
	end := g.hardDeadline()
	if end.IsZero() {
		return true
	}
	return spec.maxDur > 0 && !end.Before(now.Add(spec.maxDur))
}

// usePairLocked records an admitted operation on each live grant that
// covers the concrete pair and matches its repository binding.
func (c *memoryCore) usePairLocked(s *sessionState, pair grants.Pair, now time.Time, repoID int64, operation toolOperation) {
	if githubpolicy.IsConcretePermission(pair.Permission) {
		for _, g := range s.grantIndex[githubRepoIndexKey(pair.Target.Owner, pair.Target.Repo)] {
			if g.matchesOperation(operation, pair) && c.isGrantLiveLocked(g, now) && matchesRepoBinding(g, pair, repoID) &&
				slices.ContainsFunc(g.pairs, func(held grants.Pair) bool { return grants.Covers(held, pair) }) {
				g.use(s, now)
			}
		}
		return
	}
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
	return c.findOperationGrantLocked(s, pair, now, repoID, toolOperation{})
}

func (c *memoryCore) findOperationGrantLocked(s *sessionState, pair grants.Pair, now time.Time, repoID int64, operation toolOperation) *grantState {
	if githubpolicy.IsConcretePermission(pair.Permission) {
		var best *grantState
		for _, g := range s.grantIndex[githubRepoIndexKey(pair.Target.Owner, pair.Target.Repo)] {
			// A standing rule can cover more than this call. Materialize
			// a separate record for the exact read or ref the tool uses.
			if g.isStanding() && g.standing.Pair != pair {
				continue
			}
			if !g.matchesOperation(operation, pair) || !c.isGrantLiveLocked(g, now) || !matchesRepoBinding(g, pair, repoID) {
				continue
			}
			if slices.ContainsFunc(g.pairs, func(held grants.Pair) bool { return grants.Covers(held, pair) }) && preferredGrant(g, best) {
				best = g
			}
		}
		return best
	}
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

func (c *memoryCore) cancelSessionPendingLocked(s *sessionState, reason terminalReason, now time.Time) {
	for _, pr := range s.pending {
		c.markPendingTerminalLocked(pr, RequestExpired, reason, now)
	}
}

// PermissionCapabilities returns the permission catalog: every built-in
// permission, aws:assume when AWS templates are configured, and one
// cloudflare:<scope> row per scope in cf (which may be nil).
func PermissionCapabilities(awsConfigured bool, cf *cloudflare.Capability) []grantval.PermissionCapability {
	perms := slices.Concat(
		githubpolicy.PermissionCapabilities(),
		sshpolicy.SigningPermissionCapabilities(),
		logpolicy.PermissionCapabilities(),
		secretpolicy.PermissionCapabilities(),
		sshpolicy.BoxPermissionCapabilities(),
		hetznerpolicy.PermissionCapabilities(),
	)
	if awsConfigured {
		perms = append(perms, awsPermission)
	}
	if cf != nil {
		perms = append(perms, cf.PermissionCapabilities()...)
	}
	return perms
}

func (c *memoryCore) Capabilities(ctx context.Context, identity Identity) (*CapabilitiesResult, error) {
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return nil, err
	}
	if err := gwcompat.Check(ctx); err != nil {
		return nil, err
	}
	p := identity.principal()
	s := c.active[identity.ID()]
	if s != nil && !c.pruneSessionLocked(s, now) {
		s = nil
	}
	var heldPairs []grants.Pair
	if s != nil {
		for _, gid := range s.grantOrder {
			if g, ok := s.grants[gid]; ok && !g.isStanding() && !g.revoked && c.isGrantLiveLocked(g, now) {
				heldPairs = append(heldPairs, g.pairs...)
			}
		}
	}
	visibleCaps := c.cfg.VisibleCapabilitiesForSession(p.Client(), p.Name(), c.signingPubKey != "", heldPairs)
	repoPolicies, boxes, secrets, awsTemplates, hetznerProjects, cfCap := c.filterInventoryForClientLocked(p, visibleCaps, heldPairs)

	signCommitAdvice := c.adviseLocked(p, grants.Pair{Permission: sshpolicy.PermSignCommit, Target: grants.Target{Kind: grants.TargetNone}})
	signTagAdvice := c.adviseLocked(p, grants.Pair{Permission: sshpolicy.PermSignTag, Target: grants.Target{Kind: grants.TargetNone}})

	res := &CapabilitiesResult{
		GatewayVersion:           buildinfo.Version,
		MinGWVersion:             gwcompat.Minimum,
		PrincipalID:              p.ID(),
		Name:                     p.Name(),
		Client:                   p.Client(),
		EnrolledAt:               p.EnrolledAt(),
		NotBefore:                p.NotBefore(),
		NotAfter:                 p.NotAfter(),
		EnrollmentExpiresAt:      c.identityDeadlineLocked(p, now),
		LiveGrantTerms:           []RequestPairResult{},
		GitHubScope:              githubpolicy.Scope,
		RepoPolicies:             repoPolicies,
		Boxes:                    boxes,
		Secrets:                  secrets,
		AWSTemplates:             awsTemplates,
		HetznerProjects:          hetznerProjects,
		SigningPublicKey:         c.signingPubKey,
		SignCommitRefused:        signCommitAdvice.Refused,
		SignTagRefused:           signTagAdvice.Refused,
		SignCommitRequiresIntent: signCommitAdvice.RequiresIntent,
		SignTagRequiresIntent:    signTagAdvice.RequiresIntent,
		HasAutoRules:             len(c.cfg.AutoCeiling(p.Client())) > 0 && c.cfg.HasIntentApprover(p.Client()),
		CommitIdentity: sshpolicy.NewCommitIdentityCapability(
			c.signingPubKey, c.cfg.GitHub.Identity.Name, c.cfg.GitHub.Identity.Email),
		Lifetimes: lifetimesCapability(c.cfg, p.Client()),
	}
	res.Standing, res.Instant = c.cfg.StandingRules(p.Client())
	for i, project := range res.HetznerProjects {
		for _, st := range c.cfg.StandingHetzner(project.Name, p.Client()) {
			res.HetznerProjects[i].Standing = append(res.HetznerProjects[i].Standing, st.Pair.Permission+"="+st.Pair.Target.String())
		}
	}
	res.Agent = c.agentCapabilityLocked()
	if cfCap != nil {
		res.Cloudflare = cfCap
	}
	res.Permissions = PermissionCapabilities(len(res.AWSTemplates) != 0, res.Cloudflare)
	res.BranchPrefix = identity.principal().BranchPrefix().String()
	res.Capabilities = describeVisibleCapabilities(visibleCaps)
	res.CapabilityAccess = c.capabilityAccessLocked(p, s, now, true)
	if res.CapabilityAccess == nil {
		res.CapabilityAccess = []CapabilityAccess{}
	}
	if s != nil {
		res.AuthorityGeneration = s.id
		for _, gid := range s.grantOrder {
			if g, ok := s.grants[gid]; ok && !g.isStanding() && c.isGrantLiveLocked(g, now) {
				res.LiveGrants = append(res.LiveGrants, grantToView(g))
				res.LiveGrantTerms = append(res.LiveGrantTerms, c.liveGrantResultLocked(s, g, g.pairs[0]))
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
		HTTPSOrigin: a.HTTPSOrigin,
	}
}

func (c *memoryCore) AuthorizeSession(ctx context.Context, sessionID string, pair grants.Pair) (*AuthorizationResult, error) {
	return c.authorizeSession(ctx, sessionID, []grants.Pair{pair}, false)
}

func (c *memoryCore) authorizeSession(ctx context.Context, sessionID string, pairs []grants.Pair, allowBranch bool) (*AuthorizationResult, error) {
	return c.authorizeWithRepo(ctx, pairs, authoritySource{find: func(now time.Time) (*sessionState, error) {
		s, ok := c.sessionsByID[sessionID]
		if !ok || !c.pruneSessionLocked(s, now) {
			return nil, ErrInvalidSession
		}
		return s, nil
	}}, allowBranch)
}

// authorizeSessionLocked authorizes pair by matched, which must cover it.
// Only a git push admission (admitPush, a repository-wide
// github:contents:write pair before the refs are known) accepts any
// github:contents:write on the repository; its refs are checked later.
func (c *memoryCore) authorizeSessionLocked(ctx context.Context, s *sessionState, pair grants.Pair, now time.Time, repoID int64, matched *grantState, admitPush bool) (*AuthorizationResult, error) {
	if matched == nil || !(admitPush || slices.ContainsFunc(matched.pairs, func(held grants.Pair) bool {
		return grants.Covers(held, pair)
	})) {
		return nil, c.missingGrantLocked(s, []grants.Pair{pair})
	}

	if !c.isGrantLiveLocked(matched, now) {
		return nil, ErrAccessDenied
	}
	c.holdForOperationLocked(ctx, matched)
	if countsAsUse(ctx) {
		c.usePairLocked(s, pair, now, repoID, operationFrom(ctx).grantScope())
	}
	return &AuthorizationResult{
		core:         c,
		BranchPrefix: s.principal.BranchPrefix(),
		Client:       s.client,
		RepoID:       repoID,
		SessionID:    matched.sessionID,
		GrantID:      matched.id,
		ExpiresAt:    earliestDeadline(matched.expiry(), s.deadline),
		Ctx:          matched.ctx,
		Done:         matched.ctx.Done(),
		GrantDone:    []<-chan struct{}{matched.ctx.Done()},
		grantIDs:     []string{matched.id},
		grantCtxs:    []context.Context{matched.ctx},
	}, nil
}

func (c *memoryCore) SessionClient(sessionID string) string {
	if sessionID == "" {
		return ""
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	if c.isClosedLocked() {
		return ""
	}
	if s := c.sessionsByID[sessionID]; s != nil {
		return s.client
	}
	return ""
}

func (c *memoryCore) SessionLive(sessionID string) (<-chan struct{}, bool) {
	if sessionID == "" {
		return nil, false
	}
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	s, ok := c.sessionsByID[sessionID]
	if !ok || !c.pruneSessionLocked(s, now) {
		return nil, false
	}
	return s.ctx.Done(), true
}

func (g *grantState) ownedBy(issuer, subject string) bool {
	return !g.autoApproved && subject != "" && g.approverIssuer == issuer && g.approverSub == subject
}

func (c *memoryCore) isClosedLocked() bool {
	return c.closed || (c.closing != nil && c.closing.Load())
}

func (c *memoryCore) RevokeGrant(ctx context.Context, sessionID, grantID, actorUsername string, actorGroups []string) error {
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
		return ErrGrantNotFound
	}
	g, ok := s.grants[grantID]
	if !ok {
		return ErrGrantNotFound
	}
	allowed := c.canRevokeAll(actorUsername, actorGroups) || g.ownedBy(issuer, subject)
	if !allowed {
		c.queueWarnLocked("grant_revoke_denied", "session", sessionID, "grant", grantID, "actor", actorUsername)
		return ErrNotAuthorized
	}
	c.fenceRequestsLocked(s.principal.ID())
	c.invalidateAutoGrantCacheOnOwnerRevokeLocked(s, g)
	c.revokeGrantLocked(g)
	c.pruneSessionLocked(s, c.now().UTC())
	c.queueInfoLocked("grant_revoked", "session", sessionID, "grant", grantID, "actor", actorUsername)
	return nil
}

func (c *memoryCore) RevokeSession(ctx context.Context, sessionID, actorUsername string, actorGroups []string) error {
	c.mu.Lock()
	if c.isClosedLocked() {
		c.mu.Unlock()
		return ErrClosed
	}
	if !c.canRevokeAll(actorUsername, actorGroups) {
		if _, known := c.sessionsByID[sessionID]; known {
			c.queueWarnLocked("session_revoke_denied", "session", sessionID, "actor", actorUsername)
		} else {
			c.queueWarnLocked("session_revoke_denied", "actor", actorUsername)
		}
		c.unlockAsync()
		return ErrNotAuthorized
	}
	s, ok := c.sessionsByID[sessionID]
	if !ok {
		c.mu.Unlock()
		return ErrGrantNotFound
	}
	c.revokePrincipalLocked(s.principal.ID(), s.peer, reasonRevokedByOwner, c.now().UTC())
	c.queueInfoLocked("session_revoked", "session", sessionID, "actor", actorUsername)
	c.unlockAsync()
	return nil
}

func (c *memoryCore) RevokeIdentity(ctx context.Context, principalID, actorUsername string, actorGroups []string) error {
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

	if !c.canRevokeAll(actorUsername, actorGroups) {
		if _, known := c.principalPeerLocked(principalID); known {
			c.queueWarnLocked("session_revoke_denied", "principal_id", principalID, "actor", actorUsername)
		} else {
			c.queueWarnLocked("session_revoke_denied", "actor", actorUsername)
		}
		return ErrNotAuthorized
	}
	peer, ok := c.principalPeerLocked(principalID)
	if !ok {
		return ErrGrantNotFound
	}
	c.revokePrincipalLocked(principalID, peer, reasonRevokedByOwner, c.now().UTC())
	c.queueInfoLocked("session_revoked", "principal_id", principalID, "actor", actorUsername)
	return nil
}

func (c *memoryCore) RevokeAll(ctx context.Context, actorUsername string, actorGroups []string) (int, error) {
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

	if !c.canRevokeAll(actorUsername, actorGroups) {
		c.queueWarnLocked("all_revoke_denied", "actor", actorUsername)
		return 0, ErrNotAuthorized
	}
	count := len(c.sessionsByID)
	// Stored secrets survive: Revoke All ends access, not what agents
	// stored. Getting access back needs a newly approved grant.
	c.revokeEveryoneLocked(reasonRevokedByOwner, c.now().UTC())
	c.queueInfoLocked("all_revoked", "sessions_revoked", count, "actor", actorUsername)
	return count, nil
}

func (c *memoryCore) StatusSnapshot(ctx context.Context) (*StatusSnapshot, error) {
	actor, _ := actorIdentityFromContext(ctx)
	c.mu.Lock()
	if c.isClosedLocked() {
		c.mu.Unlock()
		return nil, ErrClosed
	}
	now := c.now().UTC()
	c.pruneAllLocked(now)

	sessions := make([]SessionView, 0, len(c.sessionsByID))
	for _, s := range c.sessionsByID {
		sv := SessionView{
			PendingRequests:  len(s.pending),
			StoredSecrets:    c.storedByCreator[s.principal.ID()].count,
			ActiveStreams:    s.streams,
			Identity:         enrollmentView(s.principal, s.maxLeafExpiry, c.identityDeadlineLocked(s.principal, now)),
			AuthorityExpires: s.deadline,
			PrincipalID:      s.principal.ID(),
			ID:               s.id,
			ShortID:          shortID(s.id),
			Client:           s.client,
			CreatedAt:        s.createdAt,
			LastUsedAt:       s.lastUsedAt.at(),
			IdleFor:          max(0, now.Sub(s.lastUsedAt.at())),
		}
		for _, gid := range s.grantOrder {
			if g, ok := s.grants[gid]; ok && !g.revoked && !g.isStanding() {
				view := grantToView(g)
				view.OwnedByActor = g.ownedBy(actor.issuer, actor.subject)
				for _, pair := range g.pairs {
					key := repoSlug(pair)
					binding := g.repoBindings[key]
					flags := computeGitHubWriteFlags(pair, s.principal.Name(), "", false)
					awsSourceIPs, rawDeliverable := derivedPairTerms(c.cfg, pair)
					details := ApprovePairView{
						Pair: pair, RepoFullName: binding.slug, RepoID: binding.id,
						CloudflareResource: g.cloudflareResource, Scope: view.Scope,
						AWSSourceIP:    view.SourceIP,
						AWSSourceIPs:   awsSourceIPs,
						RawDeliverable: rawDeliverable,
						MaxRedemptions: g.maxRedemptions, RemainingRedemptions: g.remainingRawBudget(),
						OutsideAgentPrefix: flags.outsideAgentPrefix,
						DefaultBranch:      flags.defaultBranch,
						DefaultBranchName:  flags.defaultBranchName,
						BranchOwner:        flags.branchOwner,
						AllowDelete:        flags.allowDelete,
						AllowUpdate:        flags.allowUpdate,
					}
					view.ReviewPairs = append(view.ReviewPairs, details)
				}
				sv.Grants = append(sv.Grants, view)
			}
		}
		for _, id := range s.intentOrder {
			if it := s.intents[id]; it != nil && it.isLive(now) {
				sv.Intents = append(sv.Intents, it.view(actor))
			}
		}
		sv.Capabilities = c.capabilityAccessLocked(s.principal, s, now, false)
		sessions = append(sessions, sv)
	}
	cfg, reload := c.cfg, c.reloadStatus
	auditDropped, auditWriteErrors := c.audit.stats()
	c.unlock()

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
		CredentialUsage:  c.usage.snapshot(),
		Instance:         cfg.Instance,
		GeneratedAt:      now,
		Reload:           reload,
		AuditDropped:     auditDropped,
		AuditWriteErrors: auditWriteErrors,
		Sessions:         sessions,
		Clients:          config.ClientSummaries(cfg.Clients),
		Credentials:      cfg.CredentialSummaries(),
		Secrets:          secretpolicy.SecretSummaries(cfg.Secrets),
		Boxes:            sshpolicy.BoxSummaries(cfg.Boxes),
	}, nil
}

func grantToView(g *grantState) GrantView {
	var confCopy *float64
	if g.autoConfidence != nil {
		v := *g.autoConfidence
		confCopy = &v
	}
	return GrantView{
		ID:                    g.id,
		ApprovedBy:            g.approvedBy,
		Pairs:                 append([]grants.Pair(nil), g.pairs...),
		Lifetime:              g.lifetime,
		ApprovedAt:            g.approvedAt,
		LastUsedAt:            g.lastUsedAt.at(),
		AccessDuration:        g.accessDuration,
		MaxLifetime:           g.maxLifetime,
		Deadline:              g.hardDeadline(),
		ExpiresAt:             g.expiry(),
		Refreshable:           g.refreshable,
		AutoApproved:          g.autoApproved,
		AutoIntentID:          g.autoIntentID,
		AutoDecider:           g.autoDecider,
		AutoModel:             g.autoModel,
		AutoConfidence:        confCopy,
		SourceIP:              g.awsSourceIP(),
		Scope:                 slices.Clone(g.hetznerScope),
		Capability:            g.capability,
		CapabilityDescription: g.capabilityDescription,
		CapabilityDefID:       g.capabilityDefID,
	}
}

func shortID(id string) string {
	if len(id) <= 8 {
		return id
	}
	return id[:8]
}
