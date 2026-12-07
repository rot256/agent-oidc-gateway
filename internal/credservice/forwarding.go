package credservice

import (
	"context"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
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
	defer c.mu.Unlock()
	now := c.now().UTC()
	s, err := c.slotForIdentityLocked(identity, now)
	if err != nil {
		return nil, err
	}
	if grantID == "" {
		g := c.findLiveGrantForPairLocked(s, pair, now, 0)
		return c.authorizeSessionLocked(WithoutGrantActivity(ctx), s, pair, now, 0, g)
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
	return c.authorizeSessionLocked(WithoutGrantActivity(ctx), s, pair, now, 0, g)
}
