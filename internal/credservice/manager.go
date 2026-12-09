package credservice

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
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
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

// ManagerOption customizes Manager construction (primarily for tests).
type ManagerOption func(*managerOpts)

type managerOpts struct {
	now              func() time.Time
	onUnlock         func(*config.Config)
	sweeperInterval  time.Duration
	terminalGrace    time.Duration
	unlockPrincipals []string
	cloudflareOpts   []cloudflare.Option
	repoResolver     githubpolicy.RepoIdentityResolver
	validateReload   func([]byte, *config.Config, bool) error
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

// WithOnUnlock registers a callback invoked once when the gateway transitions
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
// permitted to sign in and unlock the gateway while locked, taking precedence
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
	userIdentities   *userIdentityStore

	unlockMu      sync.Mutex
	reloadMu      sync.Mutex
	identities    config.ReloadIdentities
	mu            sync.RWMutex
	core          *memoryCore
	closed        bool // set by Close; no core is activated afterwards
	closing       atomic.Bool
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
		userIdentities:   newUserIdentityStore(),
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
	if err := m.activate(cfg, ids, false); err != nil {
		_ = m.enrollment.Close()
		return nil, err
	}
	if mo.onUnlock != nil {
		mo.onUnlock(cfg)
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
		log: log, audit: newAuditEmitter(log), opts: mo, userIdentities: newUserIdentityStore(),
	}
	m.initEnrollment(nil)
	if err := m.activate(cfg, config.ReloadIdentities{}, false); err != nil {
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
					c.retireAllLocked("enrollment_locked", c.now().UTC())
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

func (m *Manager) activate(cfg *config.Config, ids config.ReloadIdentities, emitUnlocked bool) error {
	core := newMemoryCore(cfg, m.log, m.audit, m.opts.now, m.opts.sweeperInterval, m.opts.terminalGrace, m.userIdentities, m.opts.cloudflareOpts, m.opts.repoResolver)
	core.closing = &m.closing

	m.mu.Lock()
	if m.closed || m.closing.Load() {
		// Close ran while the config was being decrypted: never start a
		// core (and its sweeper) that nothing would stop.
		m.mu.Unlock()
		_ = core.close()
		ids.Close()
		return ErrClosed
	}
	if err := m.enrollment.Activate(enroll.RuntimeConfigFromConfig(cfg), false, func(issuer enroll.Issuer) {
		core.issuer = issuer
		m.core = core
	}); err != nil {
		m.mu.Unlock()
		_ = core.close()
		ids.Close()
		return err
	}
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

	return nil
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

// HasUnlock reports whether an interactive UI unlock key (passphrase or pasted
// age key) was configured. When false, the gateway has no locked state and the
// /unlock route is not registered (§10b, §12a).
func (m *Manager) HasUnlock() bool {
	return m.hasUnlock
}

// CanUnlock reports whether (username, groups) is permitted to unlock the
// gateway while locked according to the cleartext `unlock:` principal list (§5.7).
func (m *Manager) CanUnlock(username string, groups []string) bool {
	return config.MatchesPrincipals(m.unlockPrincipals, username, groups)
}

// RecordUserIdentity records the latest verified IdP username and groups
// for (issuer, subject) from a login callback (§5.4, §5.6).
func (m *Manager) RecordUserIdentity(issuer, subject, username string, groups []string) {
	if m.closing.Load() {
		return
	}
	// Keep the core stable across this write, including during unlock.
	m.mu.RLock()
	if m.closed || m.closing.Load() {
		m.mu.RUnlock()
		return
	}
	c := m.core
	var hasAudit bool
	if c != nil {
		// Serialize login updates with approval ACL checks and grant installation.
		c.mu.Lock()
		if c.isClosedLocked() {
			c.mu.Unlock()
			m.mu.RUnlock()
			return
		}
	}
	m.userIdentities.record(issuer, subject, username, groups)
	if c != nil {
		c.recheckGrantPoliciesLocked(&actorIdentity{issuer: issuer, subject: subject})
		hasAudit = c.enqueuePendingAuditLocked()
		c.mu.Unlock()
	}
	m.mu.RUnlock()
	if hasAudit {
		c.audit.drain()
	}
}

// UserIdentity returns the latest recorded IdP username and groups for (issuer, subject).
func (m *Manager) UserIdentity(issuer, subject string) (string, []string, bool) {
	user, ok := m.userIdentities.get(issuer, subject)
	return user.username, user.groups, ok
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
// the SOPS config in memory, transitions the gateway from locked to ready, and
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

	if err := m.activate(cfg, ids, true); err != nil {
		return nil, false, err
	}
	return cfg, true, nil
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

func (m *Manager) CapturePROwnership(ctx context.Context, identity Identity, owner, repo string, number int) (*GitHubGrantCandidate, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.CapturePROwnership(ctx, identity, owner, repo, number)
}

func (m *Manager) VerifyOwnedPR(ctx context.Context, identity Identity, cand *GitHubGrantCandidate, meta OwnedPRMetadata) (*AuthorizationResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.VerifyOwnedPR(ctx, identity, cand, meta)
}

// CaptureCIRerun admits a run metadata lookup without recording activity.
func (m *Manager) CaptureCIRerun(ctx context.Context, identity Identity, owner, repo string) (*GitHubGrantCandidate, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.captureGitHubGrants(ctx, identity, "github:ci-rerun", owner, repo, 0)
}

// VerifyCIRerun checks exact captured coverage for a verified branch or PR.
func (m *Manager) VerifyCIRerun(ctx context.Context, identity Identity, cand *GitHubGrantCandidate, number int, meta OwnedPRMetadata) (*AuthorizationResult, error) {
	if cand == nil || cand.permission != "github:ci-rerun" || number < 0 {
		return nil, ErrAccessDenied
	}
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.verifyGitHubCandidate(ctx, identity, cand, number, meta)
}

func (m *Manager) IssueSSHCertificate(ctx context.Context, identity Identity, publicKey string) (*sshpolicy.SSHCertificateResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.IssueSSHCertificate(ctx, identity, publicKey)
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
	return c.AuthorizeSession(ctx, sessionID, pair)
}

// AuthorizeGitPush admits an SSH receive-pack operation when no branches
// are supplied. Otherwise it requires a live grant for each named branch.
// The returned grant describes the first authorization, with the verified
// repository ID shared by all branches.
func (m *Manager) AuthorizeGitPush(ctx context.Context, sessionID, owner, repo string, branches ...string) (*AuthorizationResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	pair := grants.Pair{Permission: "github:write", Target: grants.Target{
		Kind: grants.TargetRepo, Owner: owner, Repo: repo,
	}}
	if len(branches) == 0 {
		return c.authorizeSession(ctx, sessionID, []grants.Pair{pair}, true)
	}
	pairs := make([]grants.Pair, len(branches))
	for i, branch := range branches {
		pairs[i] = pair
		pairs[i].Target.Kind = grants.TargetRepoBranch
		pairs[i].Target.Branch = branch
	}
	return c.authorizeSession(ctx, sessionID, pairs, false)
}

// GitPushBranches returns the sorted, deduplicated branch names for which
// sessionID currently holds a live exact github:write grant bound to repoID
// on owner/repo. It does not record grant activity or contact GitHub.
func (m *Manager) GitPushBranches(sessionID, owner, repo string, repoID int64) []string {
	c, err := m.getCore()
	if err != nil {
		return nil
	}
	return c.gitPushBranches(sessionID, owner, repo, repoID)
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

func (m *Manager) SignCommit(ctx context.Context, sessionID string, payload []byte) (*SignCommitResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.SignCommit(ctx, sessionID, payload)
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
	return c.approvePageView(ctx, requestID, func(pairs []pairWithSpec) bool {
		_, _, username, groups := c.resolveActor(ctx, actor, groups)
		return c.canApproveAllPairs(username, groups, pairs)
	})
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

func (m *Manager) StatusSnapshot(ctx context.Context) (*StatusSnapshot, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.StatusSnapshot(ctx)
}

// Config returns the active decrypted config if unlocked, or nil while locked.
// Intended only for bootstrap wiring in cmd/gateway (never exposed to agents).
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
	deadline := time.Now().Add(m.audit.timeout())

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
	if rem := time.Until(deadline); rem > 0 {
		timer := time.NewTimer(rem)
		select {
		case enrollErr = <-cleanupDone:
			timer.Stop()
			cleanupWG.Wait()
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

	unfinishedProducers := m.httpProducers.wait(deadline)
	auditErr := m.audit.close(deadline, unfinishedProducers)
	var timeoutErr error
	if cleanupTimedOut {
		timeoutErr = errors.New("shutdown cleanup timed out")
	}
	return errors.Join(enrollErr, timeoutErr, auditErr)
}
