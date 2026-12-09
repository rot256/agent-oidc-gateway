package credservice

import (
	"context"
	"errors"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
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
	ReleasedGrantIDs   []string            `json:"released_grant_ids"`
	CanceledRequestIDs []string            `json:"canceled_request_ids"`
	Remaining          []RequestPairResult `json:"remaining"`
}

type pairSelector struct {
	pair     grants.Pair
	sourceIP string
}

func (s pairSelector) ipMatches(ip string) bool {
	return s.sourceIP == "" || s.sourceIP == ip
}

func releaseSelectors(in releaseInput, catalog *grants.Catalog, agentName string) ([]pairSelector, error) {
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
		return nil, errSelector
	}
	if len(in.Pairs) > maxPairsPerRequest || len(in.GrantIDs) > maxPairsPerRequest {
		return nil, errReleaseLimit
	}
	for _, id := range in.GrantIDs {
		raw, found := strings.CutPrefix(id, "gr_")
		if !found || !validHandle(raw) {
			return nil, errReleaseID
		}
	}
	bad := &batchError{}
	var selectors []pairSelector
	for i, raw := range in.Pairs {
		if raw.Permission == githubpolicy.PermRead {
			pair, err := grants.ParsePair(githubpolicy.PermRead, raw.Target, nil)
			if err != nil {
				bad.add(i, raw.Permission, "invalid_pair", "This is not a valid permission and target pair.", "Use an exact permission and target from live_grants.")
				continue
			}
			if raw.SourceIP != "" {
				bad.add(i, raw.Permission, "invalid_source_ip", "This is not a valid AWS source_ip selector.", "Use the IP from a live grant or omit source_ip.")
				continue
			}
			for _, readPerm := range githubpolicy.ReadPermissions() {
				p := pair
				p.Permission = readPerm
				selectors = append(selectors, pairSelector{pair: p})
			}
			continue
		}
		targetRaw := raw.Target
		if raw.Permission == githubpolicy.PermContentsWrite {
			if rewritten, ok := githubpolicy.ExpandLegacyBareWriteTarget(targetRaw, agentName); ok {
				targetRaw = rewritten
			}
		}
		pair, err := grants.ParsePair(raw.Permission, targetRaw, nil)
		if err != nil {
			var remPerm *githubpolicy.RemovedPermissionError
			var remOpt *githubpolicy.RemovedRuleOptionError
			switch {
			case errors.As(err, &remPerm):
				bad.add(i, raw.Permission, "removed_permission", remPerm.Error(), remPerm.Replacement)
			case errors.As(err, &remOpt):
				bad.add(i, raw.Permission, "removed_option", remOpt.Error(), remOpt.Replacement)
			default:
				bad.add(i, raw.Permission, "invalid_pair", "This is not a valid permission and target pair.", "Use an exact permission and target from live_grants.")
			}
			continue
		}
		if pair.Target.Kind == grants.TargetDestination && pair.Target.Secret == "" {
			pair, err = grants.ParsePair(raw.Permission, targetRaw, catalog)
			if err != nil {
				bad.add(i, raw.Permission, "unresolved_destination", "The origin does not select exactly one configured secret.", "Use the full NAME@https://HOST target from live_grants.")
				continue
			}
		}
		ip := ""
		if raw.SourceIP != "" {
			addr, err := aws.ParseAgentSourceIP(raw.SourceIP)
			if err != nil || !aws.IsPermission(pair.Permission) {
				bad.add(i, raw.Permission, "invalid_source_ip", "This is not a valid AWS source_ip selector.", "Use the IP from a live grant or omit source_ip.")
				continue
			}
			ip = addr.String()
		}
		selectors = append(selectors, pairSelector{pair: pair, sourceIP: ip})
	}
	if len(bad.issues) > 0 {
		return nil, bad
	}
	return selectors, nil
}

func releaseMatchesRequest(pr *pendingRequest, selectors []pairSelector) bool {
	for _, ps := range pr.pairSpecs {
		for _, s := range selectors {
			if ps.pair == s.pair && s.ipMatches(ps.awsSourceIP) {
				return true
			}
		}
	}
	return false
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
	selectors, err := releaseSelectors(in, c.catalog, identity.principal().Name())
	if err != nil {
		return releaseResult{}, err
	}
	owner := identity.ID()
	res := releaseResult{
		ReleasedGrantIDs: []string{}, CanceledRequestIDs: []string{}, Remaining: []RequestPairResult{},
	}
	s := c.active[owner]
	if s == nil || !c.pruneSessionLocked(s, now) {
		if len(in.GrantIDs) != 0 {
			return releaseResult{}, ErrGrantNotFound
		}
		if err := gwcompat.Check(ctx); err != nil {
			return releaseResult{}, err
		}
		c.fenceRequestsLocked(owner)
		return res, nil
	}

	for _, gid := range in.GrantIDs {
		if s.grants[gid] == nil {
			return releaseResult{}, ErrGrantNotFound
		}
	}
	if err := gwcompat.Check(ctx); err != nil {
		return releaseResult{}, err
	}
	c.fenceRequestsLocked(owner)
	for _, pr := range s.pending {
		if in.All || releaseMatchesRequest(pr, selectors) {
			c.markPendingTerminalLocked(pr, RequestCanceled, "released_by_identity", now)
			res.CanceledRequestIDs = append(res.CanceledRequestIDs, pr.id)
		}
	}
	slices.Sort(res.CanceledRequestIDs)
	releasedRepoIDs := make(map[pairSelector]int64)
	for _, gid := range slices.Clone(s.grantOrder) {
		g := s.grants[gid]
		if in.All || slices.Contains(in.GrantIDs, gid) || slices.ContainsFunc(selectors, func(sel pairSelector) bool {
			return sel.ipMatches(g.awsSourceIP()) && slices.Contains(g.pairs, sel.pair)
		}) {
			for _, sel := range selectors {
				if sel.ipMatches(g.awsSourceIP()) && slices.Contains(g.pairs, sel.pair) {
					if id := g.repoBindings[repoSlug(sel.pair)].id; id > 0 {
						if previous, ok := releasedRepoIDs[sel]; !ok {
							releasedRepoIDs[sel] = id
						} else if previous != id {
							releasedRepoIDs[sel] = 0 // several historical repositories
						}
					}
				}
			}
			c.revokeGrantLocked(g)
			res.ReleasedGrantIDs = append(res.ReleasedGrantIDs, gid)
			c.queueInfoLocked("grant_released", "principal_id", owner, "grant", gid, "client", s.client)
		}
	}
	if in.All {
		c.resetSlotLocked(s, "released_by_identity", now)
	} else if c.pruneSessionLocked(s, now) {
		for _, gid := range s.grantOrder {
			g := s.grants[gid]
			if len(selectors) == 0 || slices.ContainsFunc(selectors, func(sel pairSelector) bool {
				if sel.pair.Target.Owner != "" {
					id := releasedRepoIDs[sel]
					if id == 0 || !matchesRepoBinding(g, sel.pair, id) {
						return false
					}
				}
				return sel.ipMatches(g.awsSourceIP()) && slices.ContainsFunc(g.projectPairs(), func(p grants.Pair) bool {
					return grants.Covers(p, sel.pair)
				})
			}) {
				res.Remaining = append(res.Remaining, liveGrantResult(s, g, g.pairs[0]))
			}
		}
	}
	return res, nil
}
