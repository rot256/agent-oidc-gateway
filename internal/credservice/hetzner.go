package credservice

import (
	"context"
	"slices"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

// hetznerGrantScope preserves the intersection with a scoped write permission
// approved in the same batch. If that write grant expires first, the dangerous
// grant must not acquire permissions outside the scope the batch conferred.
func hetznerGrantScope(pair grants.Pair, batch []pairWithSpec) []grants.Pair {
	var write string
	switch pair.Permission {
	case hetznerpolicy.PermHCloudDangerous:
		write = hetznerpolicy.PermHCloudWrite
	case hetznerpolicy.PermHetznerStorageDangerous:
		write = hetznerpolicy.PermHetznerStorageWrite
	default:
		return nil
	}
	var restricted []grants.Pair
	scopedWrite := false
	for _, item := range batch {
		target := item.pair.Target
		if item.pair.Permission != write || target.Project != pair.Target.Project {
			continue
		}
		if !target.HasLabel {
			return nil
		}
		scopedWrite = true
		if !pair.Target.HasLabel || (pair.Target.LabelKey == target.LabelKey && pair.Target.LabelValue == target.LabelValue) {
			restricted = append(restricted, grants.Pair{Permission: pair.Permission, Target: target})
		}
	}
	if scopedWrite && restricted == nil {
		return []grants.Pair{}
	}
	return restricted
}

func (g *grantState) projectPairs() []grants.Pair {
	if g.hetznerScope != nil {
		return g.hetznerScope
	}
	return g.pairs
}

// AuthorizeHetzner projects the live grants for one enrolled identity and
// project for the in-process provider transport.
func (m *Manager) AuthorizeHetzner(identity Identity, project string) (*hetznerpolicy.HetznerAuthResult, error) {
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
	var best *grantState
	var backingGrants int
	backing := make(map[grants.Pair][]*grantState)
	for _, g := range s.grants {
		if !c.isGrantLiveLocked(g, now) || g.pairs[0].Target.Project != project {
			continue
		}
		pairs := g.projectPairs()
		if len(pairs) == 0 {
			continue
		}
		if preferredGrant(g, best) {
			best = g
		}
		backingGrants++
		for _, pair := range pairs {
			backing[pair] = append(backing[pair], g)
		}
	}
	if best == nil {
		return nil, ErrAccessDenied
	}
	meta := &hetznerpolicy.HetznerAuthResult{
		SessionID: s.id, GrantID: best.id, Project: project,
		Ctx: s.ctx, Done: s.ctx.Done(),
	}
	pairs := make([]grants.Pair, 0, len(backing))
	for pair := range backing {
		pairs = append(pairs, pair)
	}
	if len(pairs) > 0 {
		pairs, _ = grants.CanonicalizePairs(pairs)
	}
	if !hetznerpolicy.AuthorizeProject(c.cfg.Hetzner, project, pairs, meta) {
		return meta, ErrAccessDenied
	}
	// If there is exactly one backing grant, pre-flight can already
	// watch it. With several candidates the proxy determines which ones
	// the route needs before attaching their cancellation contexts.
	if backingGrants == 1 {
		meta.Ctx, meta.Done = best.ctx, best.ctx.Done()
	}
	// The proxy confirms the same set of grants after route policy checks.
	meta.ConfirmUse = func(used []grants.Pair) ([]context.Context, bool) {
		c.mu.Lock()
		defer c.mu.Unlock()
		now := c.now().UTC()
		if current, err := c.slotForIdentityLocked(identity, now); err != nil || current != s || len(used) == 0 {
			return nil, false
		}
		for _, pair := range used {
			if !slices.ContainsFunc(backing[pair], func(g *grantState) bool {
				return c.isGrantLiveLocked(g, now)
			}) {
				return nil, false
			}
		}
		for effective, candidates := range backing {
			if !slices.ContainsFunc(used, func(pair grants.Pair) bool { return grants.Covers(effective, pair) }) {
				continue
			}
			for _, g := range candidates {
				if c.isGrantLiveLocked(g, now) {
					g.use(s, now)
				}
			}
		}
		var contexts []context.Context
		for _, pair := range used {
			var best *grantState
			for _, g := range backing[pair] {
				if c.isGrantLiveLocked(g, now) && preferredGrant(g, best) {
					best = g
				}
			}
			if !slices.Contains(contexts, best.ctx) {
				contexts = append(contexts, best.ctx)
			}
		}
		return contexts, true
	}
	return meta, nil
}
