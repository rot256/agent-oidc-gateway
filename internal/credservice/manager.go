package credservice

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
)

// OIDCFactory creates an OIDCClient from a decrypted Config.
type OIDCFactory func(cfg *config.Config) (OIDCClient, error)

// ManagerOption customizes Manager construction (primarily for tests).
type ManagerOption func(*managerOpts)

type managerOpts struct {
	now             func() time.Time
	oidcFactory     OIDCFactory
	onUnlock        func(*config.Config)
	sweeperInterval time.Duration
	terminalGrace   time.Duration
	bootstrapOwners []string
}

// WithClock overrides the clock used by the credential service.
func WithClock(now func() time.Time) ManagerOption {
	return func(o *managerOpts) { o.now = now }
}

// WithOIDCFactory overrides Pocket ID client creation upon config load/unlock.
func WithOIDCFactory(fn OIDCFactory) ManagerOption {
	return func(o *managerOpts) { o.oidcFactory = fn }
}

// WithOnUnlock registers a callback invoked once when the gateway transitions
// from locked to ready (e.g. to notify observers after interactive unlock).
func WithOnUnlock(fn func(*config.Config)) ManagerOption {
	return func(o *managerOpts) { o.onUnlock = fn }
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

// WithBootstrapOwners overrides the UI owner subjects permitted to sign in and
// unlock the gateway while locked (taking precedence over cleartext file fields).
func WithBootstrapOwners(owners []string) ManagerOption {
	return func(o *managerOpts) {
		o.bootstrapOwners = append([]string(nil), owners...)
	}
}

func defaultAllowApprover(cfg *config.Config) func(sub string, groups []string) bool {
	hasGroupPolicy := cfg.HasGroupApprovalPolicy()
	return func(sub string, groups []string) bool {
		if sub == "" {
			return false
		}
		if cfg.IsOwner(sub) || cfg.IsConfiguredApprover(sub, groups) {
			return true
		}
		// Pocket ID v2.19.3 omits groups from introspection; when group-based
		// approval policies exist, group membership is verified from the UI
		// login ID token in CompleteApproval (with sub == flow.actorSub) and
		// Authorize checks info.Sub == grant.approvedBy.
		return hasGroupPolicy
	}
}

func defaultOIDCFactory(cfg *config.Config) (OIDCClient, error) {
	return idp.NewApprovalProvider(idp.Config{
		Mode:          cfg.IDP.EffectiveMode(),
		Issuer:        cfg.IDP.Issuer,
		API:           cfg.IDP.API,
		ClientID:      cfg.IDP.ClientID,
		ClientSecret:  cfg.IDP.ClientSecret,
		ApproverSub:   cfg.IDP.ApproverSub,
		GroupsClaim:   cfg.IDP.EffectiveGroupsClaim(),
		GroupsScope:   cfg.IDP.GroupsScope,
		MaxAuthAge:    cfg.IDP.MaxAuthAge.Std(),
		RequireAMR:    cfg.IDP.RequireAMR,
		RequireACR:    cfg.IDP.RequireACR,
		AllowApprover: defaultAllowApprover(cfg),
	})
}

// Manager implements Service and owns the locked -> ready transition (§12a, §10b).
// When no interactive unlock key (passphrase or UI-supplied age key) is configured,
// there is no locked state: NewManager decrypts at startup or returns an error.
type Manager struct {
	log             *auditlog.Logger
	opts            managerOpts
	hasUnlock       bool
	bootstrapOwners []string

	unlockMu      sync.Mutex
	mu            sync.RWMutex
	core          *memoryCore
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
		oidcFactory:     defaultOIDCFactory,
		sweeperInterval: defaultSweeperInterval,
		terminalGrace:   defaultTerminalRequestGrace,
	}
	for _, fn := range opts {
		fn(&mo)
	}

	if err := config.ValidateSOPSMetadata(encryptedYAML, loadOpts.Policy); err != nil {
		return nil, err
	}

	var bootstrapOwners []string
	if len(mo.bootstrapOwners) > 0 {
		bootstrapOwners = append([]string(nil), mo.bootstrapOwners...)
	} else if bs, err := config.ParseBootstrapStatusPage(encryptedYAML); err == nil {
		bootstrapOwners = append([]string(nil), bs.Owners...)
	}

	hasInteractive := loadOpts.HasInteractiveProvider()
	m := &Manager{
		log:             log,
		opts:            mo,
		hasUnlock:       hasInteractive,
		bootstrapOwners: bootstrapOwners,
		encryptedYAML:   append([]byte(nil), encryptedYAML...),
		loadOpts:        loadOpts,
	}

	cfg, err := config.DecryptAndLoad(m.encryptedYAML, m.loadOpts)
	if err != nil {
		if hasInteractive && errors.Is(err, config.ErrPassphraseRequired) {
			plan, _ := config.InspectUnlockPlan(m.encryptedYAML, m.loadOpts)
			m.unlockPlan = plan
			log.Info("gateway_locked", "reason", "unlock_required")
			return m, nil
		}
		clear(m.encryptedYAML)
		m.encryptedYAML = nil
		return nil, err
	}

	if err := m.activate(cfg); err != nil {
		clear(m.encryptedYAML)
		m.encryptedYAML = nil
		return nil, err
	}
	return m, nil
}

// NewUnlocked creates a Manager that is already unlocked with the given Config
// and OIDCClient (convenient for unit and integration tests).
func NewUnlocked(cfg *config.Config, oidc OIDCClient, log *auditlog.Logger, opts ...ManagerOption) (*Manager, error) {
	if cfg == nil {
		return nil, errors.New("credservice: config is required")
	}
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	mo := managerOpts{
		now:             time.Now,
		oidcFactory:     defaultOIDCFactory,
		sweeperInterval: defaultSweeperInterval,
		terminalGrace:   defaultTerminalRequestGrace,
	}
	for _, fn := range opts {
		fn(&mo)
	}
	if oidc == nil {
		var err error
		oidc, err = mo.oidcFactory(cfg)
		if err != nil {
			return nil, err
		}
	}
	return &Manager{
		log:  log,
		opts: mo,
		core: newMemoryCore(cfg, oidc, log, mo.now, mo.sweeperInterval, mo.terminalGrace),
	}, nil
}

func (m *Manager) activate(cfg *config.Config) error {
	oidcClient, err := m.opts.oidcFactory(cfg)
	if err != nil {
		return fmt.Errorf("create idp client: %w", err)
	}
	capCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	capErr := oidcClient.CheckCapabilities(capCtx)
	cancel()
	if capErr != nil {
		return fmt.Errorf("verify idp capabilities: %w", capErr)
	}
	core := newMemoryCore(cfg, oidcClient, m.log, m.opts.now, m.opts.sweeperInterval, m.opts.terminalGrace)

	m.mu.Lock()
	m.core = core
	clear(m.encryptedYAML)
	m.encryptedYAML = nil
	m.loadOpts = config.LoadOptions{}
	m.unlockPlan = nil
	m.mu.Unlock()

	if m.opts.onUnlock != nil {
		m.opts.onUnlock(cfg)
	}
	return nil
}

func (m *Manager) getCore() (*memoryCore, error) {
	m.mu.RLock()
	c := m.core
	m.mu.RUnlock()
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

// HasUnlock reports whether an interactive UI unlock key (passphrase or pasted
// age key) was configured. When false, the gateway has no locked state and the
// /unlock route is not registered (§10b, §12a).
func (m *Manager) HasUnlock() bool {
	return m.hasUnlock
}

// UserRole determines the signed-in Pocket ID user's UI role (§10b).
// While locked, only configured owners (from the unencrypted bootstrap config)
// may sign in. Once unlocked, owners get RoleOwner and users listed on any
// credential or permission approval policy get RoleApprover.
func (m *Manager) UserRole(sub string, groups []string) UIRole {
	if sub == "" {
		return RoleNone
	}
	m.mu.RLock()
	c := m.core
	m.mu.RUnlock()
	if c == nil {
		if slices.Contains(m.bootstrapOwners, sub) {
			return RoleOwner
		}
		return RoleNone
	}
	return c.userRole(sub, groups)
}

// CanApprovePair reports whether (sub, groups) is authorized to approve pair (§6a, §10b).
func (m *Manager) CanApprovePair(sub string, groups []string, pair grants.Pair) bool {
	c, err := m.getCore()
	if err != nil {
		return false
	}
	return c.canApprovePair(sub, groups, pair)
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
// discards the entered key material (§12a).
func (m *Manager) Unlock(_ context.Context, in config.UnlockInput) error {
	if !m.hasUnlock {
		return ErrAlreadyUnlocked
	}
	if !in.HasPassphrase && in.Passphrase == "" && in.AgeSecretKey == "" {
		return config.ErrPassphraseRequired
	}
	m.unlockMu.Lock()
	defer m.unlockMu.Unlock()

	if !m.IsLocked() {
		return ErrAlreadyUnlocked
	}

	opts := m.loadOpts
	opts.Unlock = in
	cfg, err := config.DecryptAndLoad(m.encryptedYAML, opts)
	opts.Unlock = config.UnlockInput{}
	if err != nil {
		m.log.Warn("unlock_failed")
		return fmt.Errorf("unlock failed: %w", err)
	}

	if err := m.activate(cfg); err != nil {
		return err
	}
	m.log.Info("gateway_unlocked", "instance", cfg.Instance)
	return nil
}

func (m *Manager) Capabilities(ctx context.Context, sessionKey string) (*CapabilitiesResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.Capabilities(ctx, sessionKey)
}

func (m *Manager) RequestAccess(ctx context.Context, req RequestAccessInput) (*RequestAccessResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.RequestAccess(ctx, req)
}

func (m *Manager) AccessStatus(ctx context.Context, req AccessStatusInput) (*AccessStatusResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.AccessStatus(ctx, req)
}

func (m *Manager) RefreshAccess(ctx context.Context, sessionKey string) (*RefreshAccessResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.RefreshAccess(ctx, sessionKey)
}

func (m *Manager) ReleaseAccess(ctx context.Context, sessionKey string) error {
	c, err := m.getCore()
	if err != nil {
		return err
	}
	return c.ReleaseAccess(ctx, sessionKey)
}

func (m *Manager) Authorize(ctx context.Context, sessionKey string, pair grants.Pair) (*AuthorizationResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.Authorize(ctx, sessionKey, pair)
}

func (m *Manager) ApprovePageView(ctx context.Context, requestID string) (*ApprovePageView, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.ApprovePageView(ctx, requestID)
}

func (m *Manager) StartApproval(ctx context.Context, requestID, redirectURI, actorSub string, actorGroups []string) (string, error) {
	c, err := m.getCore()
	if err != nil {
		return "", err
	}
	return c.StartApproval(ctx, requestID, redirectURI, actorSub, actorGroups)
}

func (m *Manager) DeclineRequest(ctx context.Context, requestID, actorSub string, actorGroups []string) error {
	c, err := m.getCore()
	if err != nil {
		return err
	}
	return c.DeclineRequest(ctx, requestID, actorSub, actorGroups)
}

func (m *Manager) CompleteApproval(ctx context.Context, state, code, oauthErr, oauthErrDesc string) (*CompleteApprovalResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	return c.CompleteApproval(ctx, state, code, oauthErr, oauthErrDesc)
}

func (m *Manager) RevokeGrant(ctx context.Context, sessionID, grantID, actor string) error {
	c, err := m.getCore()
	if err != nil {
		return err
	}
	return c.RevokeGrant(ctx, sessionID, grantID, actor)
}

func (m *Manager) RevokeSession(ctx context.Context, sessionID, actor string) error {
	c, err := m.getCore()
	if err != nil {
		return err
	}
	return c.RevokeSession(ctx, sessionID, actor)
}

func (m *Manager) RevokeAll(ctx context.Context, actor string) int {
	c, err := m.getCore()
	if err != nil {
		return 0
	}
	return c.RevokeAll(ctx, actor)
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
	return c.cfg
}

func (m *Manager) Close() error {
	c, err := m.getCore()
	if err != nil {
		return nil
	}
	return c.close()
}
