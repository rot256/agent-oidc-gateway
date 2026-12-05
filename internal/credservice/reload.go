package credservice

import (
	"errors"
	"os"
	"reflect"
	"slices"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

// ReloadStatus describes the last completed attempt. Error contains only
// gateway-written messages suitable for the owner UI and audit log.
type ReloadStatus struct {
	At    time.Time
	Error string
}

// ReloadFile reads and applies the current file, recording failures even if
// the path is temporarily unreadable.
func (m *Manager) ReloadFile(path string) error {
	return m.reload(func() ([]byte, error) {
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil, errors.New("could not read encrypted configuration file")
		}
		return raw, nil
	})
}

// Reload applies an encrypted config without replacing the session store.
func (m *Manager) Reload(raw []byte) error {
	return m.reload(func() ([]byte, error) { return raw, nil })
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
		return err
	}
	cfg, err := m.identities.Reload(raw, m.loadOpts)
	if err != nil {
		return err
	}
	c.mu.Lock()
	old, oldCF, resolver := c.cfg, c.cf, c.repoResolver
	c.mu.Unlock()
	if err := checkRestartFields(old, cfg); err != nil {
		return err
	}
	if validate := m.opts.validateReload; validate != nil {
		if err := validate(cfg); err != nil {
			return err
		}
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
	changes := reloadChanges{
		github:    !reflect.DeepEqual(old.GitHub, cfg.GitHub),
		aws:       !reflect.DeepEqual(old.AWS, cfg.AWS),
		cf:        cfChanged,
		hetzner:   !reflect.DeepEqual(old.Hetzner, cfg.Hetzner),
		lifetimes: old.Lifetimes != cfg.Lifetimes,
	}

	c.mu.Lock()
	c.reconcileLocked(old, cfg, changes, m.opts.now().UTC())
	c.cfg, c.catalog, c.repoResolver = cfg, catalog, resolver
	c.requireConfiguredClient = true
	c.signingSigner, c.signingPubKey = signer, signingPubKey
	c.cf = nextCF
	if changes.aws {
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

type reloadChanges struct {
	github, aws, cf, hetzner, lifetimes bool
}

func (ch reloadChanges) affects(pair grants.Pair, old, next *config.Config) bool {
	switch pair.Target.Kind {
	case grants.TargetRepo, grants.TargetRepoBranch, grants.TargetRepoPR:
		return ch.github
	case grants.TargetNone:
		return pair.Permission == sshpolicy.PermSignCommit &&
			(old.Signing != next.Signing || old.GitHub.Identity != next.GitHub.Identity)
	case grants.TargetBox:
		return !reflect.DeepEqual(old.Boxes[pair.Target.Box], next.Boxes[pair.Target.Box])
	case grants.TargetDestination:
		before, beforeOK := old.Secrets[pair.Target.Secret]
		after, afterOK := next.Secrets[pair.Target.Secret]
		before.Value, after.Value = "", ""
		return !beforeOK || !afterOK || !reflect.DeepEqual(before, after)
	case grants.TargetAWS:
		return ch.aws
	case grants.TargetCloudflare:
		return ch.cf
	case grants.TargetHetznerProject, grants.TargetHCloudDNS:
		return ch.hetzner
	default:
		return true
	}
}

func (c *memoryCore) reconcileLocked(old, next *config.Config, changes reloadChanges, now time.Time) {
	for _, s := range c.sessionsByID {
		_, clientExists := next.Clients[s.client]
		hadGrants := len(s.grants) != 0
		for _, g := range s.grants {
			if clientExists && c.grantSurvivesReload(g, old, next, changes) {
				continue
			}
			c.revokeGrantLocked(g)
			c.log.Warn("grant_revoked_policy_change", "session", s.id, "grant", g.id, "reason", "config_reload")
		}
		if !clientExists {
			c.cancelSessionPendingLocked(s, "client removed by config reload")
			s.cancel()
			delete(c.sessionsByID, s.id)
			delete(c.sessionsByHash, s.keyHash)
			c.log.Info("session_revoked", "session", s.id, "reason", "config_client_removed")
			continue
		}
		if hadGrants && len(s.grants) == 0 && !now.Before(s.lastUsedAt.Add(next.Lifetimes.SessionIdle.Std())) {
			s.lastUsedAt = now
		}
		for _, pr := range s.pending {
			if pr.state != RequestPending {
				continue
			}
			if changes.lifetimes || !next.HasApproverForPairs(pr.pairs) || slices.ContainsFunc(pr.pairs, func(p grants.Pair) bool {
				return changes.affects(p, old, next)
			}) {
				c.markPendingTerminalLocked(pr, RequestExpired, "config changed", now)
				c.log.Info("request_cancelled", "session", s.id, "request", pr.id, "reason", "config_reload")
			}
		}
	}
}

func (c *memoryCore) grantSurvivesReload(g *grantState, old, next *config.Config, changes reloadChanges) bool {
	if changes.lifetimes {
		return false
	}
	approver, verified := c.userIdentities.get(g.approverIssuer, g.approverSub)
	for _, p := range g.pairs {
		if changes.affects(p, old, next) {
			return false
		}
		if g.autoApproved {
			if !next.IsAutoApprovedPair(p) {
				return false
			}
		} else if !verified || !next.CanApprovePair(approver.username, approver.groups, p) {
			return false
		}
	}
	return true
}

// WithReloadValidation checks configuration consumed by startup wiring before
// it is made visible to any request. Errors must not include config values.
func WithReloadValidation(validate func(*config.Config) error) ManagerOption {
	return func(o *managerOpts) { o.validateReload = validate }
}
