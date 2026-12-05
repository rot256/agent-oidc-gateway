package credservice

import (
	"errors"
	"reflect"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// ReloadStatus describes the last completed attempt. Error contains only
// gateway-written messages suitable for the owner UI and audit log.
type ReloadStatus struct {
	At    time.Time
	Error string
}

// ReloadReadResult applies the bytes from a watcher observation or records
// the read failure without reading the path a second time.
func (m *Manager) ReloadReadResult(raw []byte, readErr error) error {
	return m.reload(func() ([]byte, error) { return raw, readErr })
}

// Reload applies an encrypted config without replacing the session store.
func (m *Manager) Reload(raw []byte) error {
	return m.ReloadReadResult(raw, nil)
}

func (m *Manager) reload(read func() ([]byte, error)) error {
	m.reloadMu.Lock()
	defer m.reloadMu.Unlock()
	c, err := m.getCore()
	if err != nil {
		return err
	}
	if m.loadOpts.Policy.AllowedKeyTypes == nil {
		return errors.New("no SOPS configuration source")
	}
	err = m.applyReload(c, read)
	c.mu.Lock()
	c.reloadStatus = ReloadStatus{At: m.opts.now().UTC()}
	if err != nil {
		c.reloadStatus.Error = err.Error()
	}
	c.mu.Unlock()
	if err != nil {
		m.log.Warn("config_reload_failed", "reason", err.Error())
	} else {
		m.log.Info("config_reloaded")
	}
	return err
}

func (m *Manager) applyReload(c *memoryCore, read func() ([]byte, error)) error {
	raw, err := read()
	if err != nil {
		return errors.New("could not read encrypted configuration file")
	}
	cfg, unattended, err := m.identities.Reload(raw, m.loadOpts)
	if err != nil {
		return err
	}
	return m.applyConfig(c, cfg, func() error {
		if validate := m.opts.validateReload; validate != nil {
			return validate(raw, cfg, !unattended)
		}
		return nil
	})
}

func (m *Manager) applyConfig(c *memoryCore, cfg *config.Config, checkBootstrap func() error) error {
	c.mu.Lock()
	old, oldCF, resolver := c.cfg, c.cf, c.repoResolver
	c.mu.Unlock()
	if err := checkRestartFields(old, cfg); err != nil {
		return err
	}
	if checkBootstrap != nil {
		if err := checkBootstrap(); err != nil {
			return err
		}
	}

	previous, candidate := *old, *cfg
	previous.LoadedAt, candidate.LoadedAt = time.Time{}, time.Time{}
	if reflect.DeepEqual(previous, candidate) {
		return nil
	}

	catalog := buildCatalog(cfg)
	if m.opts.repoResolver == nil && old.GitHub.Token != cfg.GitHub.Token {
		resolver = githubpolicy.NewRepoResolver(cfg.GitHub)
	}
	cfChanged := !reflect.DeepEqual(old.Cloudflare, cfg.Cloudflare)
	nextCF := oldCF
	if cfChanged {
		nextCF = nil
		if cfg.Cloudflare != nil {
			opts := append([]cloudflare.Option{cloudflare.WithInstance(cfg.Instance)}, m.opts.cloudflareOpts...)
			var err error
			nextCF, err = cloudflare.New(cfg.Cloudflare, m.log, opts...)
			if err != nil {
				return errors.New("could not initialize Cloudflare credentials")
			}
		}
		if oldCF != nil {
			oldCF.StopSweeping()
		}
	}
	signer, signingPubKey := sshpolicy.ParseSigningKey(cfg.Signing.Key)
	awsChanged := !reflect.DeepEqual(old.AWS, cfg.AWS)

	c.mu.Lock()
	now := m.opts.now().UTC()
	c.pruneAllLocked(now)
	c.reconcileLocked(old, cfg, now)
	c.cfg, c.catalog, c.repoResolver = cfg, catalog, resolver
	c.requireConfiguredClient = true
	c.signingSigner, c.signingPubKey = signer, signingPubKey
	c.cf = nextCF
	if awsChanged {
		c.awsCredentials = c.buildAWS(cfg.AWS)
	}
	c.mu.Unlock()
	if cfChanged {
		if nextCF != nil {
			nextCF.Start()
		}
		if oldCF != nil {
			oldCF.Close()
		}
	}
	return nil
}

func checkRestartFields(old, next *config.Config) error {
	switch {
	case old.Instance != next.Instance:
		return errors.New("instance change requires restart")
	case old.Listen != next.Listen:
		return errors.New("listen address or TLS configuration change requires restart")
	case old.StatusPage != next.StatusPage:
		return errors.New("status_page configuration change requires restart")
	case old.IDP != next.IDP:
		return errors.New("idp configuration change requires restart")
	case old.SSH != next.SSH:
		return errors.New("SSH listener address or host/CA key change requires restart")
	case old.AgeIdentity != next.AgeIdentity:
		return errors.New("age_identity change requires restart")
	case old.GitHub.EffectiveAPIBaseURL() != next.GitHub.EffectiveAPIBaseURL():
		return errors.New("github.api_base_url change requires restart")
	case old.SSH.Addr != "" && old.GitHub.SSHUpstreamAddr != next.GitHub.SSHUpstreamAddr:
		return errors.New("github.ssh_upstream_addr change requires restart")
	case !slices.Equal(old.Unlock, next.Unlock):
		return errors.New("unlock principals change requires restart")
	}
	return nil
}

func pairBackingChanged(pair grants.Pair, old, next *config.Config) bool {
	switch pair.Target.Kind {
	case grants.TargetRepo, grants.TargetRepoBranch, grants.TargetRepoPR:
		before, after := old.GitHub, next.GitHub
		if before.Token != after.Token {
			return true
		}
		repo := repoSlug(pair)
		switch pair.Permission {
		case "github:write":
			return before.SSHKey != after.SSHKey || !slices.Equal(before.HostKeys, after.HostKeys) ||
				before.Push != after.Push || !slices.Equal(before.Repos[repo].ProtectedPaths, after.Repos[repo].ProtectedPaths)
		case "github:read":
			return before.SSHKey != after.SSHKey || !slices.Equal(before.HostKeys, after.HostKeys)
		case "github:pr":
			return !slices.Equal(before.Repos[repo].AllowedBases, after.Repos[repo].AllowedBases)
		}
		return false
	case grants.TargetNone:
		return pair.Permission == sshpolicy.PermSignCommit &&
			(old.Signing != next.Signing || old.GitHub.Identity != next.GitHub.Identity)
	case grants.TargetBox:
		box, account, _, err := sshpolicy.ParsePermission(pair.Permission, nil)
		before, after := old.Boxes[box], next.Boxes[box]
		return err != nil || before.DialAddr() != after.DialAddr() ||
			before.HostKey != after.HostKey || before.Accounts[account] != after.Accounts[account]
	case grants.TargetDestination:
		before, beforeOK := old.Secrets[pair.Target.Secret]
		after, afterOK := next.Secrets[pair.Target.Secret]
		// Value rotation is transparent. Description and issue defaults affect
		// new requests only. Compare the forwarding configuration for this origin.
		oldTarget, _ := secretpolicy.Resolve(old.Secrets, pair.Target.Secret, pair.Target.Destination)
		newTarget, ok := secretpolicy.Resolve(next.Secrets, pair.Target.Secret, pair.Target.Destination)
		return !beforeOK || !afterOK || !ok || before.Inject != after.Inject ||
			before.Upgrade != after.Upgrade || oldTarget.UpstreamCA != newTarget.UpstreamCA
	case grants.TargetAWS:
		before, after := old.AWS, next.AWS
		oldTemplate := before.Templates[pair.Target.AWS.Template]
		newTemplate := after.Templates[pair.Target.AWS.Template]
		oldTemplate.Description, newTemplate.Description = "", ""
		return before.Region != after.Region || before.AccessKeyID != after.AccessKeyID ||
			before.SecretAccessKey != after.SecretAccessKey || !reflect.DeepEqual(oldTemplate, newTemplate)
	case grants.TargetCloudflare:
		before, after := old.Cloudflare, next.Cloudflare
		if before == nil || after == nil {
			return true
		}
		scope := strings.TrimPrefix(pair.Permission, cloudflare.PermissionPrefix)
		return before.AccountID != after.AccountID || before.APIToken != after.APIToken ||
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

func (c *memoryCore) approvalStillAllowed(next *config.Config, p tokenApproval) bool {
	if p.auto {
		return next.IsAutoApprovedPair(p.pair)
	}
	approver, verified := c.userIdentities.get(p.issuer, p.subject)
	return verified && next.CanApprovePair(approver.username, approver.groups, p.pair)
}

func (c *memoryCore) reconcileLocked(old, next *config.Config, now time.Time) {
	for _, s := range c.sessionsByID {
		before, configured := old.Clients[s.client]
		after, exists := next.Clients[s.client]
		clientRevoked := !configured || !exists || before.TokenHash != after.TokenHash
		hadGrants := len(s.grants) != 0
		for _, g := range s.grants {
			if clientRevoked || !c.approvalStillAllowed(next, g.approval()) || pairBackingChanged(g.pairs[0], old, next) {
				c.revokeGrantLocked(g)
				c.log.Warn("grant_revoked_policy_change", "session", s.id, "grant", g.id, "lifetime", g.lifetime, "reason", "config_reload")
			}
		}
		if clientRevoked {
			c.cancelSessionPendingLocked(s, "client removed or rotated by config reload")
			c.dropSessionTokensLocked(s)
			s.cancel()
			delete(c.sessionsByID, s.id)
			delete(c.sessionsByHash, s.keyHash)
			c.log.Info("session_revoked", "session", s.id, "reason", "config_client_changed")
			continue
		}
		for key, rec := range s.tokenIndex {
			for p := range rec.dormant {
				if !c.approvalStillAllowed(next, p) || pairBackingChanged(p.pair, old, next) {
					delete(rec.dormant, p)
				}
			}
			if len(rec.backing) == 0 && len(rec.dormant) == 0 {
				delete(c.tokensByHash, rec.hash)
				delete(s.tokenIndex, key)
			}
		}
		if hadGrants && len(s.grants) == 0 && !now.Before(s.lastUsedAt.at().Add(next.Lifetimes.SessionIdle.Std())) {
			s.lastUsedAt.record(now)
		}
		for _, pr := range s.pending {
			if pr.state != RequestPending {
				continue
			}
			defaultChanged := old.Lifetimes.Access != next.Lifetimes.Access && slices.ContainsFunc(pr.pairSpecs, func(p pairWithSpec) bool {
				return p.spec.lifetimeLabel == "default"
			})
			if defaultChanged || !next.HasApproverForPairs(pr.pairs) || slices.ContainsFunc(pr.pairs, func(p grants.Pair) bool {
				return pairBackingChanged(p, old, next)
			}) {
				c.markPendingTerminalLocked(pr, RequestExpired, "config changed", now)
				c.log.Info("request_cancelled", "session", s.id, "request", pr.id, "reason", "config_reload")
			}
		}
	}
}

// WithReloadValidation checks configuration consumed by startup wiring before
// it is made visible to any request. Errors must not include config values.
func WithReloadValidation(validate func([]byte, *config.Config, bool) error) ManagerOption {
	return func(o *managerOpts) { o.validateReload = validate }
}
