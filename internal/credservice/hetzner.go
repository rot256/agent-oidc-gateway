package credservice

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

// hetznerGrantScope preserves the intersection with scoped write permissions
// held or requested alongside pair. If that write grant expires first, the
// dangerous grant must not acquire permissions outside the scope conferred.
func hetznerGrantScope(pair grants.Pair, pairs []grants.Pair) []grants.Pair {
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
	for _, item := range pairs {
		target := item.Target
		if item.Permission != write || target.Project != pair.Target.Project {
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
	if len(restricted) > 1 {
		restricted, _ = grants.CanonicalizePairs(restricted)
	}
	return restricted
}

func (g *grantState) projectPairs() []grants.Pair {
	if g.hetznerScope != nil {
		return g.hetznerScope
	}
	return g.pairs
}

func matchesHetznerProject(g *grantState, project string) bool {
	pair := g.pairs[0]
	return pair.Target.Project == project && hetznerpolicy.IsPermission(pair.Permission) && len(g.projectPairs()) != 0
}

// hetznerUsePairsLocked returns what each grant of s on project gives for a
// use now. A dangerous permission held as standing access is scoped at use
// time, as a requested one is when granted: by the scoped writes s holds now
// on the project (hetznerGrantScope).
func (c *memoryCore) hetznerUsePairsLocked(s *sessionState, project string, now time.Time) func(*grantState) []grants.Pair {
	standingDangerous := func(g *grantState) bool {
		return g.isStanding() && hetznerWriteForDangerous(g.pairs[0].Permission) != ""
	}
	var held []grants.Pair
	for _, g := range s.grants {
		if matchesHetznerProject(g, project) && !standingDangerous(g) && c.isGrantLiveLocked(g, now) {
			held = append(held, g.projectPairs()...)
		}
	}
	return func(g *grantState) []grants.Pair {
		if standingDangerous(g) {
			if scope := hetznerGrantScope(g.pairs[0], held); scope != nil {
				return scope
			}
		}
		return g.projectPairs()
	}
}

// AuthorizeHetzner projects the live grants for one enrolled identity and
// project for the in-process provider transport. Under WithOperation the
// backing grants are held until the operation ends.
func (m *Manager) AuthorizeHetzner(ctx context.Context, identity Identity, project string) (*hetznerpolicy.HetznerAuthResult, error) {
	c, err := m.getCore()
	if err != nil {
		return nil, err
	}
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	s, err := c.slotForIdentityLocked(identity, now)
	if errors.Is(err, errNoAuthoritySlot) && len(c.cfg.StandingHetzner(project, identity.Client())) != 0 {
		s, err = c.startSlotLocked(identity, now, slotForGrant)
	}
	if err != nil {
		return nil, err
	}
	if err := c.standingHetznerLocked(s, project, now); err != nil {
		return nil, err
	}
	current := func(_ context.Context, now time.Time) bool {
		slot, err := c.slotForIdentityLocked(identity, now)
		return err == nil && slot == s
	}
	return c.projectHetznerLocked(ctx, s, project, nil, current, now)
}

func (c *memoryCore) projectHetznerLocked(ctx context.Context, s *sessionState, project string, b *derivedBearer, current func(context.Context, time.Time) bool, now time.Time) (*hetznerpolicy.HetznerAuthResult, error) {
	pairsOf := c.hetznerUsePairsLocked(s, project, now)
	var best *grantState
	var backingGrants int
	backing := make(map[grants.Pair][]*grantState)
	for _, g := range s.grants {
		if (b != nil && b.grant != nil && g != b.grant) || !matchesHetznerProject(g, project) ||
			!c.isGrantLiveLocked(g, now) || len(pairsOf(g)) == 0 {
			continue
		}
		if preferredGrant(g, best) {
			best = g
		}
		backingGrants++
		c.holdForOperationLocked(ctx, g)
		for _, pair := range pairsOf(g) {
			backing[pair] = append(backing[pair], g)
		}
	}
	if best == nil {
		if b != nil {
			res := &hetznerpolicy.HetznerAuthResult{Client: s.client, SessionID: s.id, Project: project}
			if b.grant != nil {
				res.GrantID = b.grant.id
			}
			return res, ErrAccessDenied
		}
		return nil, ErrAccessDenied
	}
	meta := &hetznerpolicy.HetznerAuthResult{
		Client: s.client, SessionID: s.id, GrantID: best.id, Project: project,
		Ctx: s.ctx, Done: s.ctx.Done(),
	}
	pairs := make([]grants.Pair, 0, len(backing))
	for pair := range backing {
		pairs = append(pairs, pair)
	}
	pairs, _ = grants.CanonicalizePairs(pairs)
	if !hetznerpolicy.AuthorizeProject(c.cfg.Hetzner, project, pairs, meta) {
		return meta, ErrAccessDenied
	}
	pairCtxs := make(map[grants.Pair][]context.Context, len(backing))
	for pair, gs := range backing {
		ctxs := make([]context.Context, 0, len(gs))
		for _, g := range gs {
			ctxs = append(ctxs, g.ctx)
		}
		pairCtxs[pair] = ctxs
	}
	meta.PairContexts = pairCtxs
	if b != nil {
		meta.ExpiresAt = earliestDeadline(b.expiresAt, s.deadline)
		meta.Ctx, meta.Done = b.ctx, b.ctx.Done()
		if b.grant != nil {
			meta.Done = b.grant.ctx.Done()
		}
	} else if backingGrants == 1 {
		meta.Ctx, meta.Done = best.ctx, best.ctx.Done()
	}
	// The proxy confirms the providers of the pairs that its policy used.
	// Selected grants are request-local and are never replaced during use.
	var selected []*grantState
	live := func(g *grantState, now time.Time) bool {
		return s.grants[g.id] == g && c.isGrantLiveLocked(g, now)
	}
	deadline := func() time.Time {
		var end time.Time
		if b != nil {
			// Read the bearer live: a use that refreshed its grant may have
			// extended it.
			end = b.expiresAt
		}
		end = earliestDeadline(end, s.deadline)
		for _, g := range selected {
			end = earliestDeadline(end, g.expiry())
		}
		return end
	}
	meta.ConfirmUse = func(ctx context.Context, used []grants.Pair) ([]context.Context, time.Time, bool) {
		c.mu.Lock()
		defer c.unlock()
		now := c.now().UTC()
		selected = nil
		if len(used) == 0 || ctx.Err() != nil || !current(ctx, now) {
			return nil, time.Time{}, false
		}
		var choices []*grantState
		for _, pair := range used {
			var best *grantState
			for _, g := range backing[pair] {
				if live(g, now) && preferredGrant(g, best) {
					best = g
				}
			}
			if best == nil {
				return nil, time.Time{}, false
			}
			if !slices.Contains(choices, best) {
				choices = append(choices, best)
			}
		}
		c.usage.record("hetzner:"+project, now)
		selected = choices
		contexts := make([]context.Context, 0, len(selected))
		for _, g := range selected {
			if b == nil {
				g.use(s, now)
			}
			contexts = append(contexts, g.ctx)
		}
		return contexts, deadline(), true
	}
	meta.Deadline = func(ctx context.Context) (time.Time, bool) {
		c.mu.Lock()
		defer c.unlock()
		now := c.now().UTC()
		if ctx.Err() != nil || !current(ctx, now) ||
			slices.ContainsFunc(selected, func(g *grantState) bool { return !live(g, now) }) {
			return time.Time{}, false
		}
		return deadline(), true
	}
	if b != nil {
		meta.FinishUse = func(ctx context.Context, accepted bool) (time.Time, bool) {
			c.mu.Lock()
			defer c.unlock()
			now := c.now().UTC()
			if len(selected) == 0 || !current(ctx, now) ||
				slices.ContainsFunc(selected, func(g *grantState) bool { return !live(g, now) }) {
				return time.Time{}, false
			}
			if accepted {
				for _, g := range selected {
					c.recordBearerUseLocked(b, g, now)
				}
				c.extendHetznerBearerLocked(b, now)
			}
			return deadline(), true
		}
	}
	return meta, nil
}

// AuthorizeHetznerToken projects the identity's live grants for the bearer
// project, restricted to the selected grant when issuance specified one.
func (m *Manager) AuthorizeHetznerToken(ctx context.Context, raw, project string) (*hetznerpolicy.HetznerAuthResult, error) {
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
	b, err := c.lookupBearerLocked(ctx, raw)
	if err != nil {
		return nil, err
	}
	if b.audience.project == "" {
		return nil, ErrInvalidToken
	}
	if b.audience.project != project {
		res := &hetznerpolicy.HetznerAuthResult{Client: b.slot.client, SessionID: b.slot.id, Project: b.audience.project}
		if b.grant != nil {
			res.GrantID = b.grant.id
		}
		return res, ErrDestinationMismatch
	}
	cfg := c.cfg
	current := func(ctx context.Context, now time.Time) bool {
		return c.cfg == cfg && c.canUseBearerLocked(ctx, b, now)
	}
	now := c.now().UTC()
	if b.grant == nil {
		if err := c.standingHetznerLocked(b.slot, project, now); err != nil {
			return nil, err
		}
	}
	return c.projectHetznerLocked(ctx, b.slot, project, b, current, now)
}
