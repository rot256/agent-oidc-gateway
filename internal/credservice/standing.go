package credservice

import (
	"context"
	"errors"
	"slices"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// Standing access (§5.1a): an approval-free rule authorizes a use when no
// grant covers it, with no request and no grant visible to the agent. The
// Baxter records each standing use as an internal grant on the identity's
// authority so that revocation, identity end and config reload cancel work
// in flight exactly as for grants. Such records are never listed as grants,
// never count toward the grant limit and are revoked on reload when their
// rule no longer gives the same access.

// maxStandingPerIdentity bounds the standing records one identity holds at a
// time. Records idle for the access lifetime expire; at the limit, a new
// standing use replaces the least recently used record that nothing is using.
const maxStandingPerIdentity = 512

// ErrStandingLimit reports that every one of an identity's standing access
// records is in use, so a further standing use is refused until one ends.
var ErrStandingLimit = errors.New("identity standing access limit reached")

func standingTerms(p agentpki.SealedPrincipal, pair grants.Pair) config.ApprovalPair {
	return config.ApprovalPair{Pair: pair, BranchPrefix: p.BranchPrefix(), AgentName: p.Name(), Client: p.Client()}
}

// standingGrantLocked returns a live standing record covering pair for s,
// adding one when an approval-free rule gives standing access, or nil when
// no rule does. binding pins a GitHub repository by its resolved ID.
func (c *memoryCore) standingGrantLocked(s *sessionState, pair grants.Pair, binding repoBinding, now time.Time) (*grantState, error) {
	st, ok := c.cfg.StandingAccess(standingTerms(s.principal, pair))
	if !ok {
		return nil, nil
	}
	return c.addStandingLocked(s, st, binding, "", "", now)
}

// addStandingLocked returns the live record for st, adding it if needed. An
// AWS record is bound to awsSourceIP, empty when the template takes none.
func (c *memoryCore) addStandingLocked(s *sessionState, st config.Standing, binding repoBinding, cloudflareResource, awsSourceIP string, now time.Time) (*grantState, error) {
	held := 0
	var victim *grantState
	for _, gid := range s.grantOrder {
		g := s.grants[gid]
		if g == nil || g.standing == nil {
			continue
		}
		if *g.standing == st && c.isGrantLiveLocked(g, now) &&
			(binding.id == 0 || g.repoBindings[repoSlug(st.Pair)].id == binding.id) &&
			(cloudflareResource == "" || g.cloudflareResource == cloudflareResource) &&
			g.awsSourceIP() == awsSourceIP {
			return g, nil
		}
		held++
		if !c.standingInUseLocked(s, g) && (victim == nil || g.lastActivity().Before(victim.lastActivity())) {
			victim = g
		}
	}
	evict := held >= maxStandingPerIdentity
	if evict && victim == nil {
		c.queueWarnLocked("standing_access_denied", "session", s.id, "client", s.client, "reason", "limit_reached")
		return nil, ErrStandingLimit
	}
	// Replace a record only once the new one is certain to be added.
	if !s.countedSlot {
		// As for a grant from gw add, standing access promotes a zero-grant
		// stream-only slot into max-sessions, within the client's budget.
		if err := c.checkSlotCapacityLocked(s.client, slotForGrant, now); err != nil {
			return nil, err
		}
	}
	gid, err := generateRandomID("gr_")
	if err != nil {
		return nil, err
	}
	s.countedSlot = true
	if evict {
		c.queueInfoLocked("standing_access_evicted", "session", s.id, "grant", victim.id, "client", s.client)
		c.revokeGrantLocked(victim)
	}
	gCtx, gCancel := context.WithCancel(s.ctx)
	record := st
	g := &grantState{
		id: gid, sessionID: s.id, pairs: []grants.Pair{st.Pair}, standing: &record,
		branchPrefix: s.principal.BranchPrefix(), agentName: s.principal.Name(), client: s.client,
		approvedBy: "policy:standing", lifetime: "default",
		accessDuration: c.cfg.Lifetimes.StandingIdle(), refreshable: true, approvedAt: now,
		cloudflareResource: cloudflareResource,
		ctx:                gCtx, cancel: gCancel,
	}
	if aws.IsPermission(st.Pair.Permission) {
		g.awsLease = aws.NewLease(st.Pair.Target.AWS, awsSourceIP)
	}
	if githubpolicy.IsPermission(st.Pair.Permission) && binding.id > 0 {
		g.repoBindings = map[string]repoBinding{repoSlug(st.Pair): binding}
	}
	s.grants[gid] = g
	s.grantOrder = append(s.grantOrder, gid)
	c.indexGrantLocked(s, g)
	c.scheduleGrantExpiryLocked(g, now)
	c.queueInfoLocked("standing_access", "session", s.id, "grant", gid, "client", s.client,
		"group", st.Group, "rule", st.Rule)
	return g, nil
}

// lastActivity is when g was last used, or created when never used.
func (g *grantState) lastActivity() time.Time {
	if last := g.lastUsedAt.at(); last.After(g.approvedAt) {
		return last
	}
	return g.approvedAt
}

// standingInUseLocked reports whether something in flight depends on the
// standing record g: an operation holding or bound to it, a signature being
// delivered under it, or a derived bearer it backs. A project-wide Hetzner
// bearer is backed by every record for its project.
func (c *memoryCore) standingInUseLocked(s *sessionState, g *grantState) bool {
	if g.holds > 0 || len(g.requestCancels) > 0 || len(g.signDeliveries) > 0 || g.cfUse != nil {
		return true
	}
	for _, b := range s.bearers {
		if b.grant == g || (b.grant == nil && b.audience.project != "" && matchesHetznerProject(g, b.audience.project)) {
			return true
		}
	}
	return false
}

// dropStaleStandingLocked revokes standing records for pair's repository that
// are pinned to another repository ID. A rule names repositories, so the
// repository now behind the name is covered afresh.
func (c *memoryCore) dropStaleStandingLocked(s *sessionState, pair grants.Pair, repoID int64) {
	for _, g := range slices.Clone(s.grantIndex[githubRepoIndexKey(pair.Target.Owner, pair.Target.Repo)]) {
		if g.standing != nil && !matchesRepoBinding(g, pair, repoID) {
			c.revokeGrantLocked(g)
		}
	}
}

// standingHetznerLocked adds the standing records for one Hetzner project.
func (c *memoryCore) standingHetznerLocked(s *sessionState, project string, now time.Time) error {
	for _, st := range c.cfg.StandingHetzner(project, s.client) {
		if _, err := c.addStandingLocked(s, st, repoBinding{}, "", "", now); err != nil {
			return err
		}
	}
	return nil
}

// isStanding reports whether g records standing access rather than a grant.
func (g *grantState) isStanding() bool { return g.standing != nil }

// grantCount counts the grants in s, without standing access records.
func (s *sessionState) grantCount() int {
	n := 0
	for _, g := range s.grants {
		if !g.isStanding() {
			n++
		}
	}
	return n
}

// authorizeStandingLocked authorizes one pair outside GitHub: by the grant
// candidate, or else by standing access, under a slot it may start for an
// mTLS caller without one.
func (c *memoryCore) authorizeStandingLocked(ctx context.Context, src authoritySource, s *sessionState, pair grants.Pair, now time.Time, candidate *grantState, standing bool, slotErr error) (*AuthorizationResult, error) {
	if candidate == nil && standing {
		var err error
		if s == nil {
			if s, err = c.startSlotLocked(*src.identity, now, slotForGrant); err != nil {
				return nil, err
			}
		}
		if candidate, err = c.standingGrantLocked(s, pair, repoBinding{}, now); err != nil {
			return nil, err
		}
	}
	if s == nil {
		return nil, slotErr
	}
	return c.authorizeSessionLocked(ctx, s, pair, now, 0, candidate, false)
}

// errCloudflareResolve asks the caller to resolve a Cloudflare target outside
// the lock before standing access for it is recorded.
var errCloudflareResolve = errors.New("cloudflare target needs resolving")

// standingBearerGrantLocked returns the standing record backing a bearer for
// aud, starting the identity's slot when needed, or a nil record when no
// approval-free rule gives standing access to aud.
func (c *memoryCore) standingBearerGrantLocked(identity Identity, s *sessionState, aud bearerAudience, cloudflareResource string, now time.Time) (*sessionState, *grantState, error) {
	var st config.Standing
	if aud.project != "" {
		if len(c.cfg.StandingHetzner(aud.project, identity.Client())) == 0 {
			return s, nil, nil
		}
	} else {
		var ok bool
		if st, ok = c.cfg.StandingAccess(standingTerms(identity.principal(), aud.pair)); !ok {
			return s, nil, nil
		}
		if aud.pair.Target.Kind == grants.TargetCloudflare && cloudflareResource == "" {
			return s, nil, errCloudflareResolve
		}
	}
	if s == nil {
		var err error
		if s, err = c.startSlotLocked(identity, now, slotForGrant); err != nil {
			return nil, nil, err
		}
	}
	if aud.project != "" {
		if err := c.standingHetznerLocked(s, aud.project, now); err != nil {
			return s, nil, err
		}
		return s, c.findBearerGrantLocked(s, aud, "", now), nil
	}
	g, err := c.addStandingLocked(s, st, repoBinding{}, cloudflareResource, "", now)
	return s, g, err
}
