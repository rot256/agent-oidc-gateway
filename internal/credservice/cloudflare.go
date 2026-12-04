package credservice

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// ErrCloudflareMint indicates the gateway could not create the Cloudflare
// token for a granted cloudflare:<scope> pair. The grant is revoked.
var ErrCloudflareMint = errors.New("cloudflare token could not be created")

// cloudflareJob is a Cloudflare token to mint once c.mu is released.
type cloudflareJob struct {
	grant *grantState
	pair  grants.Pair
	ctx   context.Context
	end   time.Time
}

func newCloudflare(cfg *config.Config, log *auditlog.Logger, opts []cloudflare.Option) *cloudflare.Manager {
	if cfg.Cloudflare == nil {
		return nil
	}
	m, err := cloudflare.New(cfg.Cloudflare, log, opts...)
	if err != nil {
		log.Error("cloudflare_disabled", "error", err.Error())
		return nil
	}
	m.Start()
	return m
}

func cloudflareScope(p grants.Pair) string {
	return strings.TrimPrefix(p.Permission, cloudflare.PermissionPrefix)
}

// issueCloudflareTokenLocked binds a new gwt_ token to a granted Cloudflare
// pair and returns the mint job to run after unlocking.
func (c *memoryCore) issueCloudflareTokenLocked(g *grantState, p grants.Pair) (IssuedToken, cloudflareJob, error) {
	if c.cf == nil {
		return IssuedToken{}, cloudflareJob{}, fmt.Errorf("%w for %s: cloudflare is not configured", ErrCloudflareMint, p)
	}
	tok, err := c.mintGrantTokenLocked(g, p)
	if err != nil {
		return IssuedToken{}, cloudflareJob{}, err
	}
	rec := c.tokensByHash[g.tokenHashes[len(g.tokenHashes)-1]]
	rec.cloudflare = p
	rec.secretName = p.String()
	rec.destination = c.cf.Origin()
	tok.Secret, tok.Destination = rec.secretName, rec.destination
	return tok, cloudflareJob{grant: g, pair: p, ctx: g.ctx, end: effectiveGrantEnd(g)}, nil
}

// runCloudflareJobs mints the Cloudflare tokens behind freshly issued gwt_
// tokens. If one fails, every grant in jobs is revoked (deleting any token
// already minted) and the error names the pair.
func (c *memoryCore) runCloudflareJobs(ctx context.Context, jobs []cloudflareJob) error {
	for _, j := range jobs {
		_, err := c.cf.Token(ctx, j.ctx, j.grant.id, cloudflareScope(j.pair), j.pair.Target.Cloudflare, j.end)
		if err == nil {
			continue
		}
		c.mu.Lock()
		for _, other := range jobs {
			if !other.grant.revoked {
				c.revokeGrantLocked(other.grant)
				c.log.Warn("grant_revoked",
					"session", other.grant.sessionID,
					"grant", other.grant.id,
					"reason", "cloudflare_mint_failed",
				)
			}
		}
		c.mu.Unlock()
		return fmt.Errorf("%w for %s: %v; the grant was revoked, request access again", ErrCloudflareMint, j.pair, err)
	}
	return nil
}

// extendCloudflareLocked moves the expiry of a refreshed grant's Cloudflare
// tokens to the grant's new end.
func (c *memoryCore) extendCloudflareLocked(g *grantState) {
	if c.cf == nil {
		return
	}
	for _, p := range g.pairs {
		if p.Target.Kind == grants.TargetCloudflare {
			c.cf.Extend(g.id, effectiveGrantEnd(g))
			return
		}
	}
}

func (c *memoryCore) cloudflareCapabilities(res *CapabilitiesResult) {
	if c.cf == nil {
		return
	}
	res.Cloudflare = c.cf.Capability()
	for _, s := range res.Cloudflare.Scopes {
		desc := s.Description
		if desc == "" {
			desc = "Cloudflare API access through a token the gateway mints for this scope"
		}
		res.Permissions = append(res.Permissions, PermissionCapability{
			Permission:   cloudflare.PermissionPrefix + s.Name,
			Description:  desc,
			TargetFormat: `zone name (e.g. example.com) or "account"`,
		})
	}
}
