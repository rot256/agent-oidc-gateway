package credservice

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
)

var (
	errSelector     = errors.New("exactly one release selector kind is required")
	errReleaseID    = errors.New("invalid grant ID")
	errReleaseLimit = errors.New("too many release selectors")
)

type releaseInput struct {
	All      bool          `json:"all"`
	GrantIDs []string      `json:"grant_ids"`
	Pairs    []releasePair `json:"pairs"`
}

type releasePair struct {
	Permission string `json:"permission"`
	Target     string `json:"target"`
	SourceIP   string `json:"source_ip"`
}

type releaseResult struct {
	ReleasedGrantIDs []string            `json:"released_grant_ids"`
	Remaining        []RequestPairResult `json:"remaining"`
}

type pairSelector struct {
	pair     grants.Pair
	sourceIP string
}

func (s pairSelector) ipMatches(ip string) bool {
	return s.sourceIP == "" || s.sourceIP == ip
}

type releaseSelection struct {
	grantIDs      []string
	pairSelectors []pairSelector
}

// releaseSelectorsLocked parses the selectors of in. A pair naming a
// capability resolves strictly to the live grant IDs issued under that
// capability name and canonical target (across all definition generations),
// never expanding into pair selectors so unrelated grants are never revoked.
// The current capability definition is used only to validate target syntax
// when no live grants match.
func (c *memoryCore) releaseSelectorsLocked(in releaseInput, s *sessionState, client string, now time.Time) (releaseSelection, error) {
	n := 0
	if in.All {
		n++
	}
	if len(in.GrantIDs) > 0 {
		n++
	}
	if len(in.Pairs) > 0 {
		n++
	}
	if n != 1 {
		return releaseSelection{}, errSelector
	}
	if len(in.Pairs) > maxPairsPerRequest || len(in.GrantIDs) > maxPairsPerRequest {
		return releaseSelection{}, errReleaseLimit
	}
	for _, id := range in.GrantIDs {
		raw, found := strings.CutPrefix(id, "gr_")
		if !found || !validHandle(raw) {
			return releaseSelection{}, errReleaseID
		}
	}
	bad := &batchError{}
	var sel releaseSelection
	addGrantID := func(gid string) {
		if !slices.Contains(sel.grantIDs, gid) {
			sel.grantIDs = append(sel.grantIDs, gid)
		}
	}
	addPairSel := func(ps pairSelector) {
		if !slices.Contains(sel.pairSelectors, ps) {
			sel.pairSelectors = append(sel.pairSelectors, ps)
		}
	}
	for i, raw := range in.Pairs {
		var issuedByName []*grantState
		if s != nil {
			for _, gid := range s.grantOrder {
				g := s.grants[gid]
				if g == nil || g.isStanding() || g.revoked || !c.isGrantLiveLocked(g, now) {
					continue
				}
				if g.capability.Name == raw.Permission {
					issuedByName = append(issuedByName, g)
				}
			}
		}
		cfgCap, hasCfgCap := c.cfg.CapabilityFor(raw.Permission, client)
		if len(issuedByName) > 0 || hasCfgCap {
			if raw.SourceIP != "" {
				bad.add(i, raw.Permission, errcode.InvalidSourceIP, "A capability takes no source_ip selector.", "Omit source_ip.")
				continue
			}
			canonTarget := raw.Target
			if raw.Target != "" {
				if t, err := githubpolicy.ParseRepoTarget(raw.Target); err == nil {
					canonTarget = t.String()
				}
			}
			var matchedIssued []*grantState
			for _, g := range issuedByName {
				if g.capability.Target == canonTarget {
					matchedIssued = append(matchedIssued, g)
				}
			}
			// If the agent omitted the target and holds no targetless grants
			// under this capability name, release every live grant issued under
			// this capability name across all targets and definition generations.
			if len(matchedIssued) == 0 && len(issuedByName) > 0 && raw.Target == "" {
				matchedIssued = issuedByName
			}
			if len(matchedIssued) == 0 && hasCfgCap {
				if _, err := cfgCap.ParseTarget(raw.Target); err != nil {
					bad.add(i, raw.Permission, errcode.InvalidPair, "The target does not match the capability.", "Use the capability and target from bx caps.")
					continue
				}
			}
			for _, g := range matchedIssued {
				addGrantID(g.id)
			}
			continue
		}
		pair, err := grants.ParsePair(raw.Permission, raw.Target, nil)
		if err != nil {
			bad.add(i, raw.Permission, errcode.InvalidPair, "This is not a valid permission and target pair.", "Use an exact permission and target from live_grants.")
			continue
		}
		if pair.Target.Kind == grants.TargetDestination && pair.Target.Secret == "" {
			pair, err = grants.ParsePair(raw.Permission, raw.Target, c.catalog)
			if err != nil {
				bad.add(i, raw.Permission, errcode.UnresolvedDestination, "The origin does not select exactly one configured secret.", "Use the full NAME@https://HOST target from live_grants.")
				continue
			}
		}
		ip := ""
		if raw.SourceIP != "" {
			addr, err := aws.ParseAgentSourceIP(raw.SourceIP)
			if err != nil || !aws.IsPermission(pair.Permission) {
				bad.add(i, raw.Permission, errcode.InvalidSourceIP, "This is not a valid AWS source_ip selector.", "Use the IP from a live grant or omit source_ip.")
				continue
			}
			ip = addr.String()
		}
		addPairSel(pairSelector{pair: pair, sourceIP: ip})
	}
	if len(bad.issues) > 0 {
		return releaseSelection{}, bad
	}
	return sel, nil
}

func (c *memoryCore) release(ctx context.Context, identity Identity, in releaseInput) (releaseResult, error) {
	c.mu.Lock()
	defer c.unlock()
	now := c.now().UTC()
	if err := c.checkIdentityLocked(identity, now); err != nil {
		return releaseResult{}, err
	}
	if err := ctx.Err(); err != nil {
		return releaseResult{}, err
	}
	owner := identity.ID()
	s := c.active[owner]
	sel, err := c.releaseSelectorsLocked(in, s, identity.Client(), now)
	if err != nil {
		return releaseResult{}, err
	}
	res := releaseResult{
		ReleasedGrantIDs: []string{}, Remaining: []RequestPairResult{},
	}
	if s == nil || !c.pruneSessionLocked(s, now) {
		if len(in.GrantIDs) != 0 {
			return releaseResult{}, ErrGrantNotFound
		}
		if err := gwcompat.Check(ctx); err != nil {
			return releaseResult{}, err
		}
		return res, nil
	}

	for _, gid := range in.GrantIDs {
		if g := s.grants[gid]; g == nil || g.isStanding() {
			return releaseResult{}, ErrGrantNotFound
		}
	}
	if err := gwcompat.Check(ctx); err != nil {
		return releaseResult{}, err
	}
	releasedRepoIDs := make(map[pairSelector]int64)
	for _, gid := range slices.Clone(s.grantOrder) {
		g := s.grants[gid]
		if g.isStanding() {
			continue
		}
		if in.All || slices.Contains(in.GrantIDs, gid) || slices.Contains(sel.grantIDs, gid) || slices.ContainsFunc(sel.pairSelectors, func(ps pairSelector) bool {
			return ps.ipMatches(g.awsSourceIP()) && slices.Contains(g.pairs, ps.pair)
		}) {
			for _, ps := range sel.pairSelectors {
				if ps.ipMatches(g.awsSourceIP()) && slices.Contains(g.pairs, ps.pair) {
					if id := g.repoBindings[repoSlug(ps.pair)].id; id > 0 {
						if previous, ok := releasedRepoIDs[ps]; !ok {
							releasedRepoIDs[ps] = id
						} else if previous != id {
							releasedRepoIDs[ps] = 0 // several historical repositories
						}
					}
				}
			}
			c.revokeGrantLocked(g)
			res.ReleasedGrantIDs = append(res.ReleasedGrantIDs, gid)
			c.queueInfoLocked("grant_released", "principal_id", owner, "grant", gid, "client", s.client)
		}
	}
	if c.pruneSessionLocked(s, now) && !in.All {
		for _, gid := range s.grantOrder {
			g := s.grants[gid]
			if g.isStanding() {
				continue
			}
			if len(sel.pairSelectors) == 0 || slices.ContainsFunc(sel.pairSelectors, func(ps pairSelector) bool {
				if ps.pair.Target.Owner != "" {
					id := releasedRepoIDs[ps]
					if id == 0 || !matchesRepoBinding(g, ps.pair, id) {
						return false
					}
				}
				return ps.ipMatches(g.awsSourceIP()) && slices.ContainsFunc(g.projectPairs(), func(p grants.Pair) bool {
					return grants.Covers(p, ps.pair)
				})
			}) {
				res.Remaining = append(res.Remaining, c.liveGrantResultLocked(s, g, g.pairs[0]))
			}
		}
	}
	return res, nil
}
