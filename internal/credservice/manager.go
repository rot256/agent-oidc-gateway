package credservice

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

// ManagerOption customizes Manager construction (primarily for tests).
type ManagerOption func(*managerOpts)

type managerOpts struct {
	now               func() time.Time
	onUnlock          func(*config.Config)
	sweeperInterval   time.Duration
	terminalGrace     time.Duration
	unlockPrincipals  []string
	cloudflareOpts    []cloudflare.Option
	repoResolver      githubpolicy.RepoIdentityResolver
	deciderHTTPClient *http.Client
	validateReload    func([]byte, *config.Config, bool) error
}

// WithDeciderHTTPClient overrides the HTTP client used by automatic deciders
// (primarily for tests pointing at fake Jev or OpenAI TLS servers).
func WithDeciderHTTPClient(client *http.Client) ManagerOption {
	return func(o *managerOpts) { o.deciderHTTPClient = client }
}

// WithCloudflareOptions passes options to the Cloudflare token manager
// (for tests that point it at a fake API).
func WithCloudflareOptions(opts ...cloudflare.Option) ManagerOption {
	return func(o *managerOpts) { o.cloudflareOpts = append(o.cloudflareOpts, opts...) }
}

// WithGitHubRepoResolver overrides repository identity lookup for tests.
func WithGitHubRepoResolver(resolver githubpolicy.RepoResolver) ManagerOption {
	return func(o *managerOpts) {
		if resolver == nil {
			o.repoResolver = nil
			return
		}
		o.repoResolver = func(ctx context.Context, slug string) (githubpolicy.RepoIdentity, error) {
			id, err := resolver(ctx, slug)
			return githubpolicy.RepoIdentity{ID: id}, err
		}
	}
}

// WithGitHubRepoIdentityResolver overrides repository ID and default-branch lookup for tests.
func WithGitHubRepoIdentityResolver(resolver githubpolicy.RepoIdentityResolver) ManagerOption {
	return func(o *managerOpts) { o.repoResolver = resolver }
}

// WithClock overrides the clock used by the credential service.
func WithClock(now func() time.Time) ManagerOption {
	return func(o *managerOpts) { o.now = now }
}

// WithOnUnlock registers a callback invoked once when Baxter transitions
// from locked to ready (e.g. to notify observers after interactive unlock).
func WithOnUnlock(fn func(*config.Config)) ManagerOption {
	return func(o *managerOpts) {
		if fn == nil {
			return
		}
		prev := o.onUnlock
		if prev == nil {
			o.onUnlock = fn
			return
		}
		o.onUnlock = func(cfg *config.Config) {
			prev(cfg)
			fn(cfg)
		}
	}
}

// WithSweeperInterval overrides the background memory sweeper tick interval.
func WithSweeperInterval(d time.Duration) ManagerOption {
	return func(o *managerOpts) { o.sweeperInterval = d }
}

// WithTerminalGrace overrides how long completed/declined/expired requests stay
// queryable before the sweeper removes them.
func WithTerminalGrace(d time.Duration) ManagerOption {
	return func(o *managerOpts) { o.terminalGrace = d }
}

// WithUnlockPrincipals overrides the principals ("user:<name>" or "idp:<group>")
// permitted to sign in and unlock Baxter while locked, taking precedence
// over the cleartext `unlock:` list in the SOPS file (§5.7).
func WithUnlockPrincipals(principals []string) ManagerOption {
	return func(o *managerOpts) {
		o.unlockPrincipals = append([]string(nil), principals...)
	}
}

// Manager implements Service and owns the locked -> ready transition (§12a, §10b).
// When no interactive unlock key (passphrase or UI-supplied age key) is configured,
// there is no locked state: NewManager decrypts at startup or returns an error.
type Manager struct {
	enrollment       *enroll.Service
	log              *auditlog.Logger
	audit            *auditEmitter
	httpProducers    producerTracker
	opts             managerOpts
	hasUnlock        bool
	unlockPrincipals []string

	unlockMu      sync.Mutex
	reloadMu      sync.Mutex
	identities    config.ReloadIdentities
	mu            sync.RWMutex
	core          *memoryCore
	closed        bool // set by Close; no core is activated afterwards
	closing       atomic.Bool
	onReload      []func()
	encryptedYAML []byte
	loadOpts      config.LoadOptions
	unlockPlan    *config.UnlockPlan
}

// NewManager initializes a Manager from a SOPS-encrypted config payload and
// pluggable identity providers. If decryption succeeds without interactive input,
// the manager starts ready. If an interactive provider is configured and
// ErrPassphraseRequired is returned, it starts locked until Unlock succeeds;
// otherwise decryption failure is returned immediately (§12a).
func NewManager(encryptedYAML []byte, loadOpts config.LoadOptions, log *auditlog.Logger, opts ...ManagerOption) (*Manager, error) {
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	mo := managerOpts{
		now:             time.Now,
		sweeperInterval: defaultSweeperInterval,
		terminalGrace:   defaultTerminalRequestGrace,
	}
	for _, fn := range opts {
		fn(&mo)
	}

	if err := config.ValidateSOPSMetadata(encryptedYAML, loadOpts.Policy); err != nil {
		return nil, err
	}

	var unlockPrincipals []string
	if bs, err := config.ParseBootstrapStatusPage(encryptedYAML); err == nil {
		unlockPrincipals = append([]string(nil), bs.UnlockPrincipals...)
	}
	if len(mo.unlockPrincipals) > 0 {
		unlockPrincipals = append([]string(nil), mo.unlockPrincipals...)
	}

	startupOpts, err := config.StartupLoadOptions(encryptedYAML, loadOpts)
	if err != nil {
		return nil, err
	}
	hasInteractive := startupOpts.HasInteractiveProvider()
	m := &Manager{
		log:              log,
		audit:            newAuditEmitter(log),
		opts:             mo,
		hasUnlock:        hasInteractive,
		unlockPrincipals: unlockPrincipals,
		encryptedYAML:    append([]byte(nil), encryptedYAML...),
		loadOpts:         loadOpts,
	}

	cfg, ids, err := config.DecryptForReload(m.encryptedYAML, startupOpts)
	if err != nil {
		if hasInteractive && errors.Is(err, config.ErrPassphraseRequired) {
			caCert, caErr := config.ParseBootstrapClientCACert(m.encryptedYAML)
			if caErr != nil {
				clear(m.encryptedYAML)
				m.encryptedYAML = nil
				return nil, caErr
			}
			m.initEnrollment(caCert)
			plan, _ := config.InspectUnlockPlan(m.encryptedYAML, startupOpts)
			m.unlockPlan = plan
			m.audit.emit(auditInfo, "gateway_locked", "reason", "unlock_required")
			return m, nil
		}
		clear(m.encryptedYAML)
		m.encryptedYAML = nil
		return nil, err
	}

	m.initEnrollment(nil)
	publishedCfg, err := m.activate(cfg, ids, false)
	if err != nil {
		_ = m.enrollment.Close()
		return nil, err
	}
	if mo.onUnlock != nil {
		mo.onUnlock(publishedCfg)
	}
	return m, nil
}

// NewUnlocked creates a Manager that is already unlocked with the given Config
// (convenient for unit and integration tests).
func NewUnlocked(cfg *config.Config, log *auditlog.Logger, opts ...ManagerOption) (*Manager, error) {
	if cfg == nil {
		return nil, errors.New("credservice: config is required")
	}
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	mo := managerOpts{
		now:             time.Now,
		sweeperInterval: defaultSweeperInterval,
		terminalGrace:   defaultTerminalRequestGrace,
	}
	for _, fn := range opts {
		fn(&mo)
	}
	m := &Manager{
		log: log, audit: newAuditEmitter(log), opts: mo,
	}
	m.initEnrollment(nil)
	if _, err := m.activate(cfg, config.ReloadIdentities{}, false); err != nil {
		_ = m.enrollment.Close()
		return nil, err
	}
	return m, nil
}

func (m *Manager) initEnrollment(bootstrapCACert *x509.Certificate) {
	m.enrollment = enroll.NewService(
		enroll.WithBootstrapCACert(bootstrapCACert),
		enroll.WithLogger(m.audit.asyncLogger()),
		enroll.WithAuditSink(
			func(level slog.Level, msg string, args ...any) {
				m.audit.enqueueLevel(level, msg, args...)
			},
			m.audit.drain,
		),
		enroll.WithClock(m.opts.now),
		enroll.WithRenewalGate(func(p agentpki.SealedPrincipal, leaf *x509.Certificate, commit func() (time.Time, *enroll.APIError)) (*enroll.APIError, func()) {
			// Activation publishes the core under the same enrollment lock.
			c := m.core
			c.mu.Lock()
			now, err := commit()
			if err == nil {
				c.observeLeafLocked(p, leaf.NotBefore, leaf.NotAfter, now)
			}
			hasAudit := c.enqueuePendingAuditLocked()
			c.mu.Unlock()
			if !hasAudit {
				return err, nil
			}
			return err, c.audit.drain
		}),
		enroll.WithLockObserver(func() func() {
			if c := m.core; c != nil {
				c.mu.Lock()
				c.issuer = enroll.Issuer{}
				if !c.closed {
					c.retireAllLocked(reasonEnrollmentLocked, c.now().UTC())
				}
				hasAudit := c.enqueuePendingAuditLocked()
				c.mu.Unlock()
				if hasAudit {
					return c.audit.drainAsync
				}
			}
			return nil
		}),
	)
}

func (m *Manager) activate(cfg *config.Config, ids config.ReloadIdentities, emitUnlocked bool) (*config.Config, error) {
	core := newMemoryCore(cfg, m.log, m.audit, m.opts.now, m.opts.sweeperInterval, m.opts.terminalGrace, m.opts.cloudflareOpts, m.opts.repoResolver, m.opts.deciderHTTPClient)
	core.closing = &m.closing
	publishedCfg := core.cfg

	m.mu.Lock()
	if m.closed || m.closing.Load() {
		// Close ran while the config was being decrypted: never start a
		// core (and its sweeper) that nothing would stop.
		m.mu.Unlock()
		_ = core.close()
		ids.Close()
		return nil, ErrClosed
	}
	if err := m.enrollment.Activate(enroll.RuntimeConfigFromConfig(cfg), false, core.restoreTokenized, func(issuer enroll.Issuer) {
		core.issuer = issuer
		m.core = core
	}); err != nil {
		m.mu.Unlock()
		_ = core.close()
		ids.Close()
		return nil, err
	}
	core.restoreApprovals(m.enrollment)
	if core.cf != nil && cfg.AgentIdentity != nil {
		core.cf.Start()
	}
	clear(m.encryptedYAML)
	m.encryptedYAML = nil
	m.identities = ids
	m.loadOpts.Passphrase = ""
	m.loadOpts.Unlock = config.UnlockInput{}
	m.unlockPlan = nil
	if emitUnlocked {
		// Enqueue while holding m.mu so gateway_unlocked is strictly ordered
		// before any reload or authority event on the newly published core.
		m.audit.enqueue(deferredAudit{level: auditInfo, event: "gateway_unlocked", args: []any{"instance", cfg.Instance}})
	}
	m.mu.Unlock()

	return publishedCfg, nil
}

func (m *Manager) getCore() (*memoryCore, error) {
	if m.closing.Load() {
		return nil, ErrClosed
	}
	m.mu.RLock()
	c, closed := m.core, m.closed
	m.mu.RUnlock()
	if closed || m.closing.Load() {
		return nil, ErrClosed
	}
	if c == nil {
		return nil, ErrLocked
	}
	return c, nil
}

func (m *Manager) IsLocked() bool {
	m.mu.RLock()
	locked := m.core == nil
	m.mu.RUnlock()
	return locked
}

// IsAgentLocked reports whether agent requests must be rejected as locked,
// covering both initial locked startup (before SOPS unlock) and post-unlock
// unfenced enrollment locks. It reads atomic published state without taking
// Manager or enrollment mutexes, and returns false when fenced or closing.
func (m *Manager) IsAgentLocked() bool {
	if m.closing.Load() {
		return false
	}
	return m.enrollment.PublishedLocked()
}

// IsAgentFenced reports whether the namespace store is fenced pending operator
// recovery, without taking Manager or enrollment mutexes.
func (m *Manager) IsAgentFenced() bool {
	if m.closing.Load() {
		return false
	}
	return m.enrollment.PublishedFenced()
}

// IsClosing reports whether shutdown has begun, without taking any mutex.
func (m *Manager) IsClosing() bool {
	return m.closing.Load()
}

// OnReload registers a callback invoked after a config reload publishes a new
// configuration snapshot.
func (m *Manager) OnReload(fn func()) {
	if fn == nil {
		return
	}
	m.mu.Lock()
	m.onReload = append(m.onReload, fn)
	m.mu.Unlock()
}

// HasUnlock reports whether an interactive UI unlock key (passphrase or pasted
// age key) was configured. When false, Baxter has no locked state and the
// /unlock route is not registered (§10b, §12a).
func (m *Manager) HasUnlock() bool {
	return m.hasUnlock
}

// CanUnlock reports whether (username, groups) is permitted to unlock the
// Baxter while locked according to the cleartext `unlock:` principal list (§5.7).
func (m *Manager) CanUnlock(username string, groups []string) bool {
	return config.MatchesPrincipals(m.unlockPrincipals, username, groups)
}

// CanAccessUI reports whether (username, groups) may establish a UI session
// (unlock principals while locked, or any `access:` entry once unlocked) (§5.7).
func (m *Manager) CanAccessUI(username string, groups []string) bool {
	if username == "" {
		return false
	}
	m.mu.RLock()
	c := m.core
	m.mu.RUnlock()
	if c == nil {
		return config.MatchesPrincipals(m.unlockPrincipals, username, groups)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.canAccessUI(username, groups)
}

// CanViewSessions reports whether (username, groups) holds `gateway:sessions` (§5.7).
func (m *Manager) CanViewSessions(username string, groups []string) bool {
	c, err := m.getCore()
	if err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.canViewSessions(username, groups)
}

// CanRevokeAll reports whether (username, groups) holds `gateway:revoke` (§5.7).
func (m *Manager) CanRevokeAll(username string, groups []string) bool {
	c, err := m.getCore()
	if err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.canRevokeAll(username, groups)
}

// CanApprovePair reports whether (username, groups) is authorized to approve pair (§5.7).
func (m *Manager) CanApprovePair(username string, groups []string, pair grants.Pair) bool {
	c, err := m.getCore()
	if err != nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.canApprovePair(username, groups, pair)
}

// UnlockPlan returns the SOPS key-group satisfaction summary while locked, or nil when ready.
func (m *Manager) UnlockPlan() *config.UnlockPlan {
	m.mu.RLock()
	plan := m.unlockPlan
	m.mu.RUnlock()
	return plan
}

// Unlock opens the passphrase-protected or UI-supplied age identity, decrypts
// the SOPS config in memory, transitions Baxter from locked to ready, and
// retains the parsed interactive identities for reload (§12a).
func (m *Manager) Unlock(_ context.Context, in config.UnlockInput) error {
	if !m.hasUnlock {
		return ErrAlreadyUnlocked
	}
	if !in.HasPassphrase && in.Passphrase.IsEmpty() && in.AgeSecretKey.IsEmpty() {
		return config.ErrPassphraseRequired
	}
	m.unlockMu.Lock()
	cfg, hasAudit, err := m.unlock(in)
	m.unlockMu.Unlock()
	if hasAudit {
		m.audit.drainAsync()
	}
	if err != nil {
		return err
	}
	if m.opts.onUnlock != nil {
		m.opts.onUnlock(cfg)
	}
	return nil
}

func (m *Manager) unlock(in config.UnlockInput) (*config.Config, bool, error) {
	m.mu.RLock()
	closed := m.closed || m.closing.Load()
	m.mu.RUnlock()
	if closed {
		return nil, false, ErrClosed
	}
	if !m.IsLocked() {
		return nil, false, ErrAlreadyUnlocked
	}

	opts, err := config.StartupLoadOptions(m.encryptedYAML, m.loadOpts)
	if err != nil {
		return nil, false, err
	}
	opts.Unlock = in
	cfg, ids, err := config.DecryptForReload(m.encryptedYAML, opts)
	opts.Unlock = config.UnlockInput{}
	if err != nil {
		if m.closing.Load() {
			return nil, false, ErrClosed
		}
		// Enqueue under m.unlockMu so unlock_failed is ordered against any
		// subsequent unlock attempt or Close().
		m.audit.enqueue(deferredAudit{level: auditWarn, event: "unlock_failed"})
		return nil, true, fmt.Errorf("unlock failed: %w", err)
	}

	publishedCfg, err := m.activate(cfg, ids, true)
	if err != nil {
		return nil, false, err
	}
	return publishedCfg, true, nil
}

func (m *Manager) Capabilities(ctx context.Context, identity Identity) (*CapabilitiesResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.Capabilities(ctx, identity)
}

func (m *Manager) RequestAccess(ctx context.Context, req RequestAccessInput) (*RequestAccessResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.RequestAccess(ctx, req)
}

func (m *Manager) ReleaseAccess(ctx context.Context, identity Identity) error {
	c, err := m.getCore()
	if err != nil {
		return err
	}
	return c.ReleaseAccess(ctx, identity)
}

func (m *Manager) Authorize(ctx context.Context, identity Identity, pair grants.Pair) (*AuthorizationResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.Authorize(ctx, identity, pair)
}

func (m *Manager) SessionLive(sessionID string) (<-chan struct{}, bool) {
	c, err := m.getCore()
	if err != nil {
		return nil, false
	}
	return c.SessionLive(sessionID)
}

func (m *Manager) SessionClient(sessionID string) string {
	c, err := m.getCore()
	if err != nil {
		return ""
	}
	return c.SessionClient(sessionID)
}

func (m *Manager) AuthorizeSession(ctx context.Context, sessionID string, pair grants.Pair) (*AuthorizationResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	// Upload-pack requests identify a repository before any ref negotiation.
	if pair.Permission == githubpolicy.PermContentsRead {
		ctx = WithGitHubOperation(ctx, "git.fetch", nil)
	}
	return c.AuthorizeSession(ctx, sessionID, pair)
}

// AuthorizeGitPush admits an SSH receive-pack operation when no refs are
// supplied. Otherwise it requires a live github:contents:write grant covering
// each target (branch or tag, including delete/update options).
func (m *Manager) AuthorizeGitPush(ctx context.Context, sessionID, owner, repo string, refs ...grants.Target) (*AuthorizationResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	if len(refs) == 0 {
		pair := grants.Pair{Permission: githubpolicy.PermContentsWrite, Target: grants.Target{
			Kind: grants.TargetRepo, Owner: owner, Repo: repo,
		}}
		return c.authorizeSession(ctx, sessionID, []grants.Pair{pair}, true)
	}
	pairs := make([]grants.Pair, len(refs))
	for i, target := range refs {
		target.Owner = owner
		target.Repo = repo
		pairs[i] = grants.Pair{Permission: githubpolicy.PermContentsWrite, Target: target}
	}
	return c.authorizeSession(WithGitHubOperation(ctx, "git.push", nil), sessionID, pairs, false)
}

func (m *Manager) BoxCredentials(box, account string) (*sshpolicy.BoxCredentials, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.BoxCredentials(box, account)
}

func (m *Manager) SigningPublicKey() string {
	c, err := m.getCore()
	if err != nil {
		return ""
	}
	return c.SigningPublicKey()
}

func (m *Manager) CommitIdentity() *sshpolicy.CommitIdentityCapability {
	c, err := m.getCore()
	if err != nil {
		return nil
	}
	return c.CommitIdentity()
}

func (m *Manager) SignCommit(ctx context.Context, sessionID string, payload []byte) (*SignResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.SignCommit(ctx, sessionID, payload)
}

func (m *Manager) SignTag(ctx context.Context, sessionID string, payload []byte) (*SignResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.SignTag(ctx, sessionID, payload)
}

func (m *Manager) ApprovePageView(ctx context.Context, requestID string) (*ApprovePageView, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.ApprovePageView(ctx, requestID)
}

// ReviewRequest returns review details only for a currently eligible approver.
// When ctx carries a nonce via WithRequestNonce, empty or mismatched nonces
// fail with ErrRequestReplaced before checking authorization.
func (m *Manager) ReviewRequest(ctx context.Context, requestID, actor string, groups []string) (*ApprovePageView, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.approvePageView(ctx, requestID, actor, groups, func(pr *pendingRequest) ([]string, error) {
		liveGroups, err := checkActorSessionOnce(ctx, groups)
		if err != nil {
			return nil, err
		}
		if !c.canReviewRequestLocked(pr, actor, liveGroups) {
			return nil, ErrNotAuthorized
		}
		return liveGroups, nil
	})
}

func (c *memoryCore) canReviewRequestLocked(pr *pendingRequest, actor string, groups []string) bool {
	return (pr.intent == nil || c.cfg.CanApproveIntent(actor, groups, pr.identity.Client)) && (len(pr.pairSpecs) == 0 || c.canApproveAllPairs(actor, groups, pr.pairSpecs))
}

// ApproveRequest approves a pending request on behalf of the signed-in UI user.
// Callers must attach the reviewed request's nonce via WithRequestNonce and its
// terms digest via WithApprovalTerms.
func (m *Manager) ApproveRequest(ctx context.Context, requestID, actorSub string, actorGroups []string) (*ApproveRequestResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.ApproveRequest(ctx, requestID, actorSub, actorGroups)
}

// DeclineRequest declines a pending request on behalf of the signed-in UI user.
// Callers must attach the reviewed request's nonce via WithRequestNonce.
func (m *Manager) DeclineRequest(ctx context.Context, requestID, actorSub string, actorGroups []string) error {
	c, err := m.getCore()
	if err != nil {
		return err
	}
	return c.DeclineRequest(ctx, requestID, actorSub, actorGroups)
}

func (m *Manager) RevokeGrant(ctx context.Context, sessionID, grantID, actorUsername string, actorGroups []string) error {
	c, err := m.getCore()
	if err != nil {
		return err
	}
	return c.RevokeGrant(ctx, sessionID, grantID, actorUsername, actorGroups)
}

func (m *Manager) RevokeIntent(ctx context.Context, sessionID, intentID, actorUsername string, actorGroups []string) error {
	c, err := m.getCore()
	if err != nil {
		return err
	}
	return c.RevokeIntent(ctx, sessionID, intentID, actorUsername, actorGroups)
}

func (m *Manager) ClearIntentCache(ctx context.Context, sessionID, intentID, actorUsername string, actorGroups []string) (int, error) {
	c, err := m.getCore()
	if err != nil {
		return 0, err
	}
	return c.ClearIntentCache(ctx, sessionID, intentID, actorUsername, actorGroups)
}

func (m *Manager) CreateIntent(ctx context.Context, identity Identity, in CreateIntentInput) (*CreateIntentResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.CreateIntent(ctx, identity, in)
}

func (m *Manager) ListIntents(ctx context.Context, identity Identity) (*ListIntentsResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.ListIntents(ctx, identity)
}

func (m *Manager) DeleteIntent(ctx context.Context, identity Identity, intentID string) (*DeleteIntentResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.DeleteIntent(ctx, identity, intentID)
}

func (m *Manager) RevokeSession(ctx context.Context, sessionID, actorUsername string, actorGroups []string) error {
	c, err := m.getCore()
	if err != nil {
		return err
	}
	return c.RevokeSession(ctx, sessionID, actorUsername, actorGroups)
}

func (m *Manager) RevokeIdentity(ctx context.Context, principalID, actorUsername string, actorGroups []string) error {
	c, err := m.getCore()
	if err != nil {
		return err
	}
	return c.RevokeIdentity(ctx, principalID, actorUsername, actorGroups)
}

func (m *Manager) RevokeAll(ctx context.Context, actorUsername string, actorGroups []string) (int, error) {
	c, err := m.getCore()
	if err != nil {
		return 0, err
	}
	return c.RevokeAll(ctx, actorUsername, actorGroups)
}

// StoredSecrets lists every stored secret without its value.
func (m *Manager) StoredSecrets(ctx context.Context) ([]StoredSecretView, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.StoredSecrets(ctx)
}

// DeleteStoredSecrets deletes one stored secret (id set) or every secret
// creatorID stored (id empty) for an owner with gateway:revoke.
func (m *Manager) DeleteStoredSecrets(ctx context.Context, creatorID, id, actorUsername string, actorGroups []string) (int, error) {
	c, err := m.getCore()
	if err != nil {
		return 0, err
	}
	return c.DeleteStoredSecrets(ctx, creatorID, id, actorUsername, actorGroups)
}

func (m *Manager) StatusSnapshot(ctx context.Context) (*StatusSnapshot, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	c.usage.record("agent_identity_ca", m.enrollment.LastIssue())
	snap, err := c.StatusSnapshot(ctx)
	if err != nil || len(snap.Sessions) == 0 {
		return snap, err
	}
	err = m.enrollment.WithOperatorStore(func(store *namestore.Store) error {
		// Include idle ancestors in the tree without representing them as live sessions.
		seen := make(map[string]bool, len(snap.Sessions))
		for _, session := range snap.Sessions {
			seen[session.Identity.Name] = true
		}
		for i := range snap.Sessions {
			session := &snap.Sessions[i]
			session.Parent = store.Parent(session.Identity.Name)
			for name := session.Parent; name != "" && !seen[name]; {
				parent, ok := store.LookupEnrollment(name)
				if !ok || parent.Client != session.Identity.Client {
					break
				}
				seen[name] = true
				name = store.Parent(parent.Name)
				snap.IdleParents = append(snap.IdleParents, SessionView{
					Parent:   name,
					Identity: IdentityView{Name: parent.Name, Client: parent.Client, EnrolledAt: time.Unix(0, parent.EnrolledAtUnixNano).UTC()},
				})
			}
		}
		return nil
	})
	return snap, err
}

// Config returns the active decrypted config if unlocked, or nil while locked.
// Intended only for bootstrap wiring in cmd/baxter (never exposed to agents).
func (m *Manager) Config() *config.Config {
	c, err := m.getCore()
	if err != nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cfg
}

// Close shuts the credential service down. It is idempotent, and once it
// has been called every call fails with ErrClosed, including an Unlock
// that is in progress or comes later. All blocking teardown and waiting is
// bounded by a single deadline started at entry.
func (m *Manager) Close() error {
	return m.CloseContext(context.Background())
}

// CloseContext shuts the credential service down, bounding cleanup and audit
// draining to the earlier of ctx's deadline (or cancellation) and the default
// audit close timeout.
func (m *Manager) CloseContext(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}
	deadline := time.Now().Add(m.audit.timeout())
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if ctx.Err() != nil {
		deadline = time.Now()
	}

	m.closing.Store(true)
	m.httpProducers.stop()
	m.enrollment.WithdrawAuthority()

	var cleanupWG sync.WaitGroup
	cleanupDone := make(chan error, 1)
	cleanupWG.Add(1)
	go func() {
		defer cleanupWG.Done()
		m.mu.Lock()
		m.closed = true
		c := m.core
		m.mu.Unlock()
		if c != nil {
			c.stop()
		}
		m.enrollment.Lock()
		m.reloadMu.Lock()
		m.unlockMu.Lock()
		m.identities.Close()
		m.loadOpts = config.LoadOptions{}
		clear(m.encryptedYAML)
		m.encryptedYAML = nil
		m.unlockMu.Unlock()
		if c != nil {
			_ = c.close()
		}
		err := m.enrollment.Close()
		m.reloadMu.Unlock()
		cleanupDone <- err
	}()

	var enrollErr error
	var cleanupTimedOut bool
	if rem := time.Until(deadline); rem > 0 && ctx.Err() == nil {
		timer := time.NewTimer(rem)
		select {
		case enrollErr = <-cleanupDone:
			timer.Stop()
			cleanupWG.Wait()
		case <-ctx.Done():
			timer.Stop()
			cleanupTimedOut = true
		case <-timer.C:
			cleanupTimedOut = true
		}
	} else {
		select {
		case enrollErr = <-cleanupDone:
			cleanupWG.Wait()
		default:
			cleanupTimedOut = true
		}
	}

	unfinishedProducers := m.httpProducers.wait(ctx, deadline)
	auditErr := m.audit.close(ctx, deadline, unfinishedProducers)
	var timeoutErr error
	if cleanupTimedOut {
		timeoutErr = errors.New("shutdown cleanup timed out")
	}
	return errors.Join(enrollErr, timeoutErr, auditErr)
}
