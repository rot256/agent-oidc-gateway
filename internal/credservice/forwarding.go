package credservice

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// AuthorizeForwardingGrant checks a forwarding pair for an identity. An empty
// grant ID selects a backing for inspection. Subsequent checks use that exact
// ID, so a change in preference cannot switch the backing of an operation.
func (m *Manager) AuthorizeForwardingGrant(ctx context.Context, identity Identity, pair grants.Pair, grantID string) (*AuthorizationResult, error) {
	if (pair.Target.Kind != grants.TargetDestination || pair.Permission != "token:use") &&
		pair.Target.Kind != grants.TargetCloudflare {
		return nil, ErrAccessDenied
	}
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	s, err := c.slotForIdentityLocked(identity, now)
	if grantID == "" && (err == nil || errors.Is(err, errNoAuthoritySlot)) {
		var g *grantState
		if s != nil {
			g = c.findLiveGrantForPairLocked(s, pair, now, 0)
		}
		if g == nil && pair.Target.Kind != grants.TargetCloudflare {
			s, g, err = c.standingBearerGrantLocked(identity, s, bearerAudience{pair: pair}, "", now)
		}
		if err != nil {
			return nil, err
		}
		if s == nil {
			return nil, ErrInvalidSession
		}
		return c.authorizeSessionLocked(WithoutGrantActivity(ctx), s, pair, now, 0, g, false)
	}
	if err != nil {
		return nil, err
	}
	g := s.grants[grantID]
	if g == nil || !c.isGrantLiveLocked(g, now) || !grants.Covers(g.pairs[0], pair) {
		return nil, ErrAccessDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if countsAsUse(ctx) {
		g.use(s, now)
	}
	return c.authorizeSessionLocked(WithoutGrantActivity(ctx), s, pair, now, 0, g, false)
}

// A grant can share one provider credential across the bearers that have
// used it. Cancelling the last reference also cleans up a pending mint.
type cloudflareUse struct {
	id     string
	ctx    context.Context
	cancel context.CancelFunc
	users  int
}

func (c *memoryCore) useCloudflareLocked(b *derivedBearer, now time.Time) (*cloudflareUse, time.Time) {
	g := b.grant
	end := b.expiresAt
	if lease := g.cfUse; lease != nil {
		for _, other := range b.slot.bearers {
			if other.cfUse != lease {
				continue
			}
			// A timer may be waiting for this lock. Retire the expired
			// lease before a fresh bearer can attach to it.
			if !now.Before(other.expiresAt) {
				c.removeBearerLocked(other)
			} else if other.expiresAt.After(end) {
				end = other.expiresAt
			}
		}
	}
	lease := g.cfUse
	if lease == nil {
		lease = &cloudflareUse{id: b.id}
		lease.ctx, lease.cancel = context.WithCancel(g.ctx)
		g.cfUse = lease
	}
	if b.cfUse == nil {
		b.cfUse = lease
		lease.users++
	}
	return lease, earliestDeadline(end, earliestDeadline(g.expiryOnUse(now), b.slot.deadline))
}

// InjectionHeaders returns the sorted, deduplicated injection header templates
// configured for forwarding secrets and Cloudflare.
func (m *Manager) InjectionHeaders() []bearer.HeaderTemplate {
	c, err := m.getCore()
	if err != nil {
		return nil
	}
	c.mu.Lock()
	defer c.unlock()
	headers := secretpolicy.InjectionHeaders(c.cfg.Secrets)
	if c.cf != nil {
		if tmpl, err := secretpolicy.ParseHeaderTemplate(cloudflare.ForwardingHeader); err == nil && !slices.Contains(headers, tmpl) {
			headers = append(headers, tmpl)
			secretpolicy.SortHeaderTemplates(headers)
		}
	}
	return headers
}

// CloudflareOrigin returns the origin of the configured Cloudflare API, or ""
// when Cloudflare is not configured.
func (m *Manager) CloudflareOrigin() string {
	c, err := m.getCore()
	if err != nil {
		return ""
	}
	c.mu.Lock()
	defer c.unlock()
	if c.cf == nil {
		return ""
	}
	return c.cf.Origin()
}

// AuthorizeToken inspects a forwarding bearer without acquiring an upstream
// credential. The proxy loads Cloudflare credentials only before dispatch.
func (m *Manager) AuthorizeToken(ctx context.Context, rawToken, origin string, selected *TokenAuthResult) (*TokenAuthResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	if m.enrollment.PublishedFenced() {
		return nil, ErrStoreFenced
	}
	if m.enrollment.PublishedLocked() {
		return nil, ErrLocked
	}
	c.mu.Lock()
	defer c.unlock()
	b, err := c.lookupBearerLocked(ctx, rawToken)
	if err != nil {
		return nil, err
	}
	if b.audience.project != "" {
		return nil, ErrInvalidToken
	}
	if selected != nil && selected.Ctx != b.ctx {
		return nil, ErrInvalidToken
	}
	pair := b.audience.pair
	res := &TokenAuthResult{Client: b.slot.client, SessionID: b.slot.id, GrantID: b.grant.id, Destination: b.origin,
		ExpiresAt: earliestDeadline(b.expiresAt, b.slot.deadline), Ctx: b.ctx, Done: b.grant.ctx.Done()}
	cfg, cf := c.cfg, c.cf
	current := func() bool { return cfg == c.cfg }
	res.ConfirmUse = func(ctx context.Context) (time.Time, error) {
		c.mu.Lock()
		defer c.unlock()
		if !current() || !c.canUseBearerLocked(ctx, b, c.now().UTC()) {
			return time.Time{}, ErrInvalidToken
		}
		return earliestDeadline(b.expiresAt, b.slot.deadline), nil
	}
	res.RecordUse = func(ctx context.Context) error {
		c.mu.Lock()
		defer c.unlock()
		now := c.now().UTC()
		if !current() || !c.canUseBearerLocked(ctx, b, now) {
			return ErrInvalidToken
		}
		if pair.Target.Kind == grants.TargetDestination {
			c.usage.record("secret:"+pair.Target.Secret, now)
		}
		c.recordBearerUseLocked(b, b.grant, now)
		return nil
	}
	switch pair.Target.Kind {
	case grants.TargetDestination:
		res.SecretName = pair.Target.Secret
		if b.origin != origin {
			return res, ErrDestinationMismatch
		}
		inject, ok := secretpolicy.Resolve(cfg.Secrets, pair.Target.Secret, origin)
		if !ok {
			return res, ErrAccessDenied
		}
		res.SecretValue, res.Inject, res.UpstreamCA, res.Upgrade = inject.Value, inject.Inject, inject.UpstreamCA, inject.Upgrade
	case grants.TargetCloudflare:
		if b.origin != origin {
			return res, ErrDestinationMismatch
		}
		if cf == nil || cf.Origin() != origin {
			return res, ErrAccessDenied
		}
		res.Inject = secretpolicy.InjectConfig{Header: cloudflare.ForwardingHeader}
		res.UpstreamCA = cf.UpstreamCA()
		res.LoadSecret = func(ctx context.Context) (string, func(int), error) {
			c.mu.Lock()
			live := current() && c.canUseBearerLocked(ctx, b, c.now().UTC())
			c.unlock()
			if !live {
				return "", nil, ErrAccessDenied
			}
			resource, err := cf.ResolveGrantTarget(ctx, pair)
			if err != nil {
				return "", nil, ErrBearerUpstream
			}
			c.mu.Lock()
			now := c.now().UTC()
			if !current() || !c.canUseBearerLocked(ctx, b, now) {
				c.unlock()
				return "", nil, ErrAccessDenied
			}
			if resource != b.grant.cloudflareResource {
				c.queueWarnLocked("cloudflare_resource_mismatch", "alert", true, "grant", b.grant.id,
					"bearer_id", b.id, "principal_id", b.slot.principal.ID(), "session", b.slot.id, "client", b.slot.client)
				c.unlock()
				return "", nil, ErrAccessDenied
			}
			client := b.slot.client
			lease, end := c.useCloudflareLocked(b, now)
			c.unlock()
			value, err := cf.TokenForPair(cloudflare.WithAuditClient(ctx, client), lease.ctx, b.grant.id, lease.id, pair, resource, end)
			if err != nil {
				return "", nil, ErrBearerUpstream
			}
			c.usage.record("cloudflare_api_token", now)
			return value, cf.RejectionHandler(b.grant.id, lease.id, pair, value), nil
		}
	default:
		return nil, ErrAccessDenied
	}
	return res, nil
}
