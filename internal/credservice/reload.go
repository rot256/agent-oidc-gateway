package credservice

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// ReloadFailure classifies why a configuration reload failed so both audit logs
// and the owner UI status banner use fixed Baxter constants instead of raw
// error strings.
type ReloadFailure string

const (
	ReloadFailureRead            ReloadFailure = "read_failed"
	ReloadFailureMetadata        ReloadFailure = "invalid_metadata"
	ReloadFailureDecrypt         ReloadFailure = "decrypt_failed"
	ReloadFailureUnlockRequired  ReloadFailure = "unlock_required"
	ReloadFailureValidation      ReloadFailure = "validation_failed"
	ReloadFailureRestartRequired ReloadFailure = "restart_required"
	ReloadFailureCloudflare      ReloadFailure = "cloudflare_init_failed"
	ReloadFailureEnrollment      ReloadFailure = "enrollment_activation_failed"
	ReloadFailureOther           ReloadFailure = "reload_failed"
)

// Message returns the fixed UI-safe description for f.
func (f ReloadFailure) Message() string {
	switch f {
	case ReloadFailureRead:
		return "could not read encrypted configuration file"
	case ReloadFailureMetadata:
		return "invalid SOPS metadata or key policy"
	case ReloadFailureDecrypt:
		return "SOPS decryption or integrity verification failed"
	case ReloadFailureUnlockRequired:
		return "configuration requires interactive unlock"
	case ReloadFailureValidation:
		return "configuration validation failed"
	case ReloadFailureRestartRequired:
		return "configuration change requires Baxter restart"
	case ReloadFailureCloudflare:
		return "could not initialize Cloudflare credentials"
	case ReloadFailureEnrollment:
		return "could not activate agent identity configuration"
	default:
		return "configuration reload failed"
	}
}

var (
	errReloadRead            = errors.New("reload read failed")
	errReloadRestartRequired = errors.New("reload restart required")
	errReloadCloudflare      = errors.New("reload cloudflare init failed")
	errReloadEnrollment      = errors.New("reload enrollment activation failed")
)

func classifyReloadFailure(err error) ReloadFailure {
	switch {
	case errors.Is(err, errReloadRead):
		return ReloadFailureRead
	case errors.Is(err, config.ErrPassphraseRequired):
		return ReloadFailureUnlockRequired
	case errors.Is(err, config.ErrReloadMetadata):
		return ReloadFailureMetadata
	case errors.Is(err, config.ErrReloadDecrypt):
		return ReloadFailureDecrypt
	case errors.Is(err, config.ErrReloadValidation),
		errors.Is(err, config.ErrYAMLReference),
		errors.Is(err, config.ErrNonScalarYAMLKey):
		return ReloadFailureValidation
	case errors.Is(err, errReloadRestartRequired):
		return ReloadFailureRestartRequired
	case errors.Is(err, errReloadCloudflare):
		return ReloadFailureCloudflare
	case errors.Is(err, errReloadEnrollment), errors.Is(err, enroll.ErrLocked):
		return ReloadFailureEnrollment
	default:
		return ReloadFailureOther
	}
}

// ReloadStatus describes the last completed attempt. Error contains only
// Baxter-written constant messages suitable for the owner UI and audit log.
type ReloadStatus struct {
	At    time.Time
	Error string
}

// ReloadReadResult applies the bytes from a watcher observation or records
// the read failure without reading the path a second time.
func (m *Manager) ReloadReadResult(raw []byte, readErr error) error {
	return m.reload(func() ([]byte, error) { return raw, readErr })
}

// Reload applies an encrypted config without replacing active authority.
func (m *Manager) Reload(raw []byte) error {
	return m.ReloadReadResult(raw, nil)
}

func (m *Manager) reload(read func() ([]byte, error)) error {
	m.reloadMu.Lock()
	c, err := m.getCore()
	if err != nil {
		m.reloadMu.Unlock()
		return err
	}
	if m.loadOpts.Policy.AllowedKeyTypes == nil {
		m.reloadMu.Unlock()
		return errors.New("no SOPS configuration source")
	}
	err = m.applyReload(c, read)
	c.mu.Lock()
	if c.isClosedLocked() {
		c.mu.Unlock()
		m.reloadMu.Unlock()
		return ErrClosed
	}
	c.reloadStatus = ReloadStatus{At: m.opts.now().UTC()}
	if err != nil {
		failure := classifyReloadFailure(err)
		msg := cfgval.Diagnostic(err, failure.Message()).Error()
		c.reloadStatus.Error = msg
		c.queueWarnLocked("config_reload_failed", "reason", string(failure), "message", msg)
	} else {
		c.queueInfoLocked("config_reloaded")
	}
	c.enqueuePendingAuditLocked()
	c.mu.Unlock()
	m.reloadMu.Unlock()
	c.audit.drainAsync()
	return err
}

func (m *Manager) applyReload(c *memoryCore, read func() ([]byte, error)) error {
	raw, err := read()
	if err != nil {
		return fmt.Errorf("%w: could not read encrypted configuration file", errReloadRead)
	}
	cfg, unattended, err := m.identities.Reload(raw, m.loadOpts)
	if err != nil {
		return err
	}
	return m.applyConfigQueued(c, cfg, func() error {
		if validate := m.opts.validateReload; validate != nil {
			if err := validate(raw, cfg, !unattended); err != nil {
				return cfgval.Check(err.Error(), fmt.Errorf("%w: %w", errReloadRestartRequired, err))
			}
		}
		return nil
	})
}

func (m *Manager) applyConfig(c *memoryCore, cfg *config.Config, checkBootstrap func() error) error {
	err := m.applyConfigQueued(c, cfg, checkBootstrap)
	c.audit.drain()
	return err
}

func (m *Manager) applyConfigQueued(c *memoryCore, cfg *config.Config, checkBootstrap func() error) error {
	c.mu.Lock()
	old, oldCF, resolver, vendor := c.cfg, c.cf, c.repoResolver, c.awsVendor
	c.mu.Unlock()
	usageRows := cfg.CredentialSummaries()
	if err := checkRestartFields(old, cfg); err != nil {
		return cfgval.Check(err.Error(), fmt.Errorf("%w: %w", errReloadRestartRequired, err))
	}
	if checkBootstrap != nil {
		if err := checkBootstrap(); err != nil {
			return err
		}
	}

	previous, candidate := *old, *cfg
	previous.LoadedAt, candidate.LoadedAt = time.Time{}, time.Time{}
	previous.Generation, candidate.Generation = 0, 0
	if reflect.DeepEqual(previous, candidate) {
		// A failed namespace write can lock enrollment without changing c.cfg.
		if m.enrollment.IsLocked() {
			return enroll.ErrLocked
		}
		return nil
	}

	catalog := buildCatalog(cfg)
	providerLog := c.audit.asyncLogger()
	if m.opts.repoResolver == nil && githubBackingChanged(old, cfg) {
		resolver = githubpolicy.NewRepoIdentityResolver(cfg.GitHub, providerLog)
	}
	cfChanged := cloudflareManagerChanged(old.Cloudflare, cfg.Cloudflare)
	nextCF := oldCF
	var nextCFLifetime time.Duration
	if cfChanged {
		nextCF = nil
		if cfg.Cloudflare != nil {
			opts := append([]cloudflare.Option{cloudflare.WithInstance(cfg.Instance)}, m.opts.cloudflareOpts...)
			var err error
			nextCF, err = cloudflare.New(cfg.Cloudflare, providerLog, opts...)
			if err != nil {
				return fmt.Errorf("%w: could not initialize Cloudflare credentials", errReloadCloudflare)
			}
		}
	} else if cfg.Cloudflare != nil {
		nextCFLifetime = cfg.Cloudflare.EffectiveTokenLifetime()
		if nextCFLifetime < cloudflare.MinTokenLifetime || nextCFLifetime > cloudflare.MaxTokenLifetime {
			return fmt.Errorf("%w: %w", errReloadCloudflare, cloudflare.ErrInvalidTokenLifetime)
		}
	}
	if !reflect.DeepEqual(old.AWS, cfg.AWS) {
		vendor = aws.NewVendor(cfg.AWS, providerLog, c.now)
	}
	signer, signingPubKey := sshpolicy.ParseSigningKey(cfg.Signing.Key.Reveal())
	published := false
	err := m.enrollment.Activate(enroll.RuntimeConfigFromConfig(cfg), true, nil, func(issuer enroll.Issuer) {
		c.mu.Lock()
		defer func() {
			c.enqueuePendingAuditLocked()
			c.mu.Unlock()
		}()
		if c.isClosedLocked() {
			return
		}
		now := m.opts.now().UTC()
		c.pruneAllLocked(now)
		cfgCopy := *cfg
		cfgCopy.Generation = old.Generation + 1
		cfg = &cfgCopy
		c.cfg, c.catalog, c.repoResolver = cfg, catalog, resolver
		c.usage.configure(usageRows)
		c.issuer = issuer
		c.resetAdmissionsLocked()
		c.reconcileLocked(old, cfg, now)
		c.approvalsDirty.Store(true)
		c.signingSigner, c.signingPubKey = signer, signingPubKey
		c.awsVendor = vendor
		if cfChanged {
			c.cfHandoff.Replace(oldCF, nextCF)
			c.cf = nextCF
		} else if c.cf != nil && nextCFLifetime > 0 {
			_ = c.cf.SetTokenLifetime(nextCFLifetime)
		}
		published = true
	})
	if err != nil || !published {
		if cfChanged && nextCF != nil {
			nextCF.Close()
		}
		if err != nil {
			return fmt.Errorf("%w: %w", errReloadEnrollment, err)
		}
		return ErrClosed
	}
	if cfChanged && nextCF != nil && cfg.AgentIdentity != nil {
		nextCF.Start()
	}
	m.mu.RLock()
	callbacks := slices.Clone(m.onReload)
	m.mu.RUnlock()
	for _, fn := range callbacks {
		fn()
	}
	return nil
}

func cloudflareManagerChanged(old, next *cloudflare.Config) bool {
	if old == nil || next == nil {
		return old != next
	}
	a, b := *old, *next
	a.TokenLifetime, b.TokenLifetime = nil, nil
	return !reflect.DeepEqual(a, b)
}

func checkRestartFields(old, next *config.Config) error {
	switch {
	case old.Instance != next.Instance:
		return errors.New("instance change requires restart")
	case !old.Tokenize.StorageKey().Equal(next.Tokenize.StorageKey()):
		return errors.New("tokenize.encryption-key change requires restart")
	case !reflect.DeepEqual(old.Listen, next.Listen):
		return errors.New("listen address or TLS configuration change requires restart")
	case !reflect.DeepEqual(statusPageListener(old.StatusPage), statusPageListener(next.StatusPage)):
		return errors.New("status-page configuration change requires restart")
	case !reflect.DeepEqual(old.IDP, next.IDP):
		return errors.New("idp configuration change requires restart")
	case !reflect.DeepEqual(old.SSH, next.SSH):
		return errors.New("SSH listener address or host/CA key change requires restart")
	case old.AgeIdentity != next.AgeIdentity:
		return errors.New("age-identity change requires restart")
	case old.SSH.Addr != "" && old.GitHub.SSHUpstreamAddr != next.GitHub.SSHUpstreamAddr:
		return errors.New("github.ssh-upstream-addr change requires restart")
	case old.SSH.Addr != "" && (strings.TrimSpace(old.GitHub.SSHKey.Reveal()) != "") != (strings.TrimSpace(next.GitHub.SSHKey.Reveal()) != ""):
		return errors.New("enabling or disabling Git SSH requires restart")
	case !slices.Equal(old.Unlock, next.Unlock):
		return errors.New("unlock principals change requires restart")
	}
	return nil
}

// statusPageListener is s without the UI sign-in session lifetime, which the
// owner UI applies on reload; every other status-page field needs a restart.
func statusPageListener(s config.StatusPageConfig) config.StatusPageConfig {
	s.Session = config.UISessionConfig{}
	return s
}

func githubBackingChanged(old, next *config.Config) bool {
	before, after := old.GitHub, next.GitHub
	return !before.Token.Equal(after.Token) || before.EffectiveAPIBaseURL() != after.EffectiveAPIBaseURL()
}

func pairBackingChanged(pair grants.Pair, old, next *config.Config) bool {
	switch pair.Target.Kind {
	case grants.TargetRepo, grants.TargetRepoBranch, grants.TargetRepoTag:
		before, after := old.GitHub, next.GitHub
		if githubBackingChanged(old, next) {
			return true
		}
		repo := repoSlug(pair)
		switch pair.Permission {
		case githubpolicy.PermContentsWrite, githubpolicy.PermContentsRead:
			return !before.SSHKey.Equal(after.SSHKey) || !slices.Equal(before.HostKeys, after.HostKeys)
		case githubpolicy.PermActionsWrite:
			return !reflect.DeepEqual(before.Repos[repo].Dispatches, after.Repos[repo].Dispatches)
		case githubpolicy.PermPullRequestsWrite:
			return !slices.Equal(before.Repos[repo].AllowedBases, after.Repos[repo].AllowedBases)
		}
		return false
	case grants.TargetProject:
		return githubBackingChanged(old, next)
	case grants.TargetNone:
		if pair.Permission == githubpolicy.PermFull {
			return githubBackingChanged(old, next)
		}
		return sshpolicy.IsSignPermission(pair.Permission) &&
			(!reflect.DeepEqual(old.Signing, next.Signing) || old.GitHub.Identity != next.GitHub.Identity)
	case grants.TargetBox:
		box, account, _, err := sshpolicy.ParsePermission(pair.Permission, nil)
		before, after := old.Boxes[box], next.Boxes[box]
		return err != nil || before.DialAddr() != after.DialAddr() ||
			before.HostKey != after.HostKey || !reflect.DeepEqual(before.Accounts[account], after.Accounts[account])
	case grants.TargetRawSecret:
		return secretpolicy.RawBackingChanged(old.Secrets, next.Secrets, pair.Target.Secret)
	case grants.TargetStoredSecret:
		// The secret is stored in Baxter, not configured.
		return false
	case grants.TargetDestination:
		return secretpolicy.ForwardingChanged(old.Secrets, next.Secrets, pair.Target.Secret, pair.Target.Destination)
	case grants.TargetAWS:
		before, after := old.AWS, next.AWS
		oldTemplate := before.Templates[pair.Target.AWS.Template]
		newTemplate := after.Templates[pair.Target.AWS.Template]
		if oldTemplate.EffectiveSourceIPFromAgent() != newTemplate.EffectiveSourceIPFromAgent() {
			return true
		}
		oldTemplate.SourceIPFromAgent, newTemplate.SourceIPFromAgent = nil, nil
		oldTemplate.Description, newTemplate.Description = "", ""
		oldTemplate.SourceIPs = oldTemplate.CanonicalSourceIPs()
		newTemplate.SourceIPs = newTemplate.CanonicalSourceIPs()
		return before.Region != after.Region || before.AccessKeyID != after.AccessKeyID ||
			!before.SecretAccessKey.Equal(after.SecretAccessKey) || !reflect.DeepEqual(oldTemplate, newTemplate)
	case grants.TargetCloudflare:
		before, after := old.Cloudflare, next.Cloudflare
		if before == nil || after == nil {
			return true
		}
		scope := strings.TrimPrefix(pair.Permission, cloudflare.PermissionPrefix)
		return before.AccountID != after.AccountID || !before.APIToken.Equal(after.APIToken) ||
			!slices.Equal(before.EgressIPs, after.EgressIPs) ||
			!slices.Equal(before.Scopes[scope].PermissionGroups, after.Scopes[scope].PermissionGroups)
	case grants.TargetHetznerProject, grants.TargetHCloudDNS:
		before := old.Hetzner.Projects[pair.Target.Project]
		after := next.Hetzner.Projects[pair.Target.Project]
		before.Description, after.Description = "", ""
		return !reflect.DeepEqual(before, after)
	default:
		return true
	}
}

func grantStillAllowed(next *config.Config, g *grantState) bool {
	if g.storedCreator {
		// gw tokenize gave it to the agent that stored the secret; no
		// access rule is involved.
		return true
	}
	if g.standing != nil {
		return next.StandingStillAllowed(*g.standing, config.ApprovalPair{
			Pair: g.pairs[0], BranchPrefix: g.branchPrefix, AgentName: g.agentName, Client: g.client,
		})
	}
	if g.autoIntentID != "" {
		return next.AutoGrantStillAllowed(g.approval().terms, g.intentApprover, g.approverGroups)
	}
	return approvalStillAllowed(next, g.approval())
}

func approvalStillAllowed(next *config.Config, p grantApproval) bool {
	if p.auto {
		return next.IsAutoApproved(p.terms)
	}
	return next.CanApprove(p.username, p.groups, p.terms)
}

func (c *memoryCore) reconcileLocked(old, next *config.Config, now time.Time) {
	for _, s := range c.sessionsByID {
		deadline := c.identityDeadlineLocked(s.principal, now)
		if !now.Before(deadline) {
			c.endSlotLocked(s, reasonIdentityRetired, now)
			continue
		}
		s.deadline = earliestDeadline(s.maxLeafExpiry, deadline)
		for _, g := range s.grants {
			if !grantStillAllowed(next, g) || pairBackingChanged(g.pairs[0], old, next) {
				c.revokeGrantLocked(g)
				c.queueWarnLocked("grant_revoked_policy_change", "session", s.id, "grant", g.id, "client", s.client, "reason", reasonConfigChanged.String())
			}
		}
		for _, pr := range s.pending {
			if pr.state != RequestPending {
				continue
			}
			terms := make([]config.ApprovalPair, 0, len(pr.pairSpecs))
			for _, ps := range pr.pairSpecs {
				terms = append(terms, ps.approvalPair())
			}
			approverOK := next.HasApprover(terms)
			intentLifetimeInvalid := false
			if pr.intent != nil {
				approverOK = next.HasApproverForIntentAndPairs(s.client, terms)
				lt := next.IntentLifetime(s.client)
				if pr.intent.spec.lifetimeLabel != "default" && lt.HasMax() && !lt.Admits(pr.intent.spec.accessDur) {
					intentLifetimeInvalid = true
				}
			}
			if !approverOK || intentLifetimeInvalid || slices.ContainsFunc(pr.pairs, func(p grants.Pair) bool {
				return pairBackingChanged(p, old, next)
			}) || slices.ContainsFunc(pr.pairSpecs, func(ps pairWithSpec) bool {
				// The maximum is never lowered into an explicit lifetime.
				return ps.spec.lifetimeLabel != "default" &&
					!next.GrantLifetime(ps.approvalPair()).Admits(ps.spec.accessDur)
			}) {
				c.markPendingTerminalLocked(pr, RequestExpired, reasonConfigChanged, now)
				c.queueInfoLocked("request_cancelled", "session", s.id, "request", pr.id, "reason", reasonConfigChanged.String())
				continue
			}
			if pr.intent != nil {
				if lt := next.IntentLifetime(s.client); lt.Idle > 0 || lt.Max > 0 {
					pr.intent.spec.resolve(lt)
					if len(pr.pairSpecs) == 0 {
						pr.lifetime = grantval.FormatLifetime(pr.intent.spec.accessDur)
						pr.refresh = pr.intent.spec.refresh
					}
				}
			}
		}
		if c.pruneSessionLocked(s, now) {
			c.scheduleSlotExpiryLocked(s, now)
		}
	}
	c.reconcileIntentsLocked(old, next, now)
	for _, s := range c.sessionsByID {
		if c.pruneSessionLocked(s, now) {
			c.scheduleSlotExpiryLocked(s, now)
		}
	}
	c.pruneObservedLeavesLocked(now)
	c.pruneExpiredIdentitiesLocked(now)
}

// WithReloadValidation checks configuration consumed by startup wiring before
// it is made visible to any request. Errors must not include config values.
func WithReloadValidation(validate func([]byte, *config.Config, bool) error) ManagerOption {
	return func(o *managerOpts) { o.validateReload = validate }
}
