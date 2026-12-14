package credservice

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
)

// capabilityDefinitionID computes a stable identity for an issued or
// pending capability definition from its description and expanded members,
// so matching generations merge while redefined capabilities stay distinct.
func capabilityDefinitionID(description string, pairs []grants.Pair) string {
	lines := make([]string, 0, len(pairs))
	for _, p := range pairs {
		lines = append(lines, p.Permission+"="+p.Target.String())
	}
	slices.Sort(lines)
	lines = slices.Compact(lines)
	h := sha256.New()
	fmt.Fprintf(h, "%q\n", description)
	for _, line := range lines {
		fmt.Fprintf(h, "%q\n", line)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func grantCapabilityDefID(g *grantState) string {
	if g == nil || g.capability.IsZero() {
		return ""
	}
	if g.capabilityDefID != "" {
		return g.capabilityDefID
	}
	pairs := g.capabilityPairs
	if len(pairs) == 0 {
		pairs = g.pairs
	}
	return capabilityDefinitionID(g.capabilityDescription, pairs)
}

// CapabilityRefView names the capability a pair or grant was requested
// through, and the target the request gave it.
type CapabilityRefView struct {
	Name   string `json:"name"`
	Target string `json:"target,omitempty"`
}

func capabilityRefView(ref config.CapabilityRef) *CapabilityRefView {
	if ref.IsZero() {
		return nil
	}
	return &CapabilityRefView{Name: ref.Name, Target: ref.Target}
}

// CapabilityDescription describes a capability an agent can request: its
// name, description, the target a request names (OWNER/REPO, or none) and
// the pairs it expands to, with {repo} and {agent} as configured.
type CapabilityDescription struct {
	Name                   string   `json:"name"`
	Description            string   `json:"description"`
	TargetFormat           string   `json:"target_format,omitempty"`
	Pairs                  []string `json:"pairs"`
	AvailabilityUnverified bool     `json:"availability_unverified,omitzero"`
}

// CapabilityAccess is an agent's access from one capability on one target:
// the grants requested through it, or standing access that covers every
// pair it expands to. Partial is set when some of its pairs are no longer
// covered, for example after one grant was revoked or released. ExpiresAt
// and Deadline are the earliest among its live grants.
type CapabilityAccess struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	Target      string                 `json:"target,omitempty"`
	Standing    bool                   `json:"standing,omitempty"`
	Partial     bool                   `json:"partial,omitempty"`
	ExpiresAt   *time.Time             `json:"expires_at,omitzero"`
	Deadline    *time.Time             `json:"deadline,omitzero"`
	Pairs       []CapabilityAccessPair `json:"pairs"`
	// GrantIDs are the grants requested through the capability.
	GrantIDs []string `json:"-"`
	// DefID identifies the issued capability definition for internal UI grouping.
	DefID string `json:"-"`
}

// CapabilityAccessPair is one pair of a capability and whether it is live:
// covered by a grant, or by standing access.
type CapabilityAccessPair struct {
	Permission string `json:"permission"`
	Target     string `json:"target,omitempty"`
	Live       bool   `json:"live"`
	Standing   bool   `json:"standing,omitempty"`
	GrantID    string `json:"grant_id,omitempty"`
}

// describeCapabilities lists the capabilities an agent of client with
// agentName sees, respecting provider availability such as signing and any
// live grant pairs already held by the session.
func describeCapabilities(cfg *config.Config, client, agentName string, signingConfigured bool, held []grants.Pair) []CapabilityDescription {
	out := []CapabilityDescription{}
	for _, vc := range cfg.VisibleCapabilitiesForSession(client, agentName, signingConfigured, held) {
		desc := CapabilityDescription{
			Name:                   vc.Name,
			Description:            vc.Description,
			TargetFormat:           vc.TargetFormat(),
			AvailabilityUnverified: vc.AvailabilityUnverified,
		}
		for _, p := range vc.Pairs {
			desc.Pairs = append(desc.Pairs, p.String())
		}
		out = append(out, desc)
	}
	return out
}

// expandedPairs returns the pairs capability expands to for target and
// agent, parsed against the configured catalog. A pair that no longer
// parses is left out.
func expandedPairs(cfg *config.Config, capability config.Capability, target, agent string) []grants.Pair {
	var out []grants.Pair
	catalog := cfg.Catalog()
	for _, p := range capability.Expand(target, agent) {
		if pair, err := grants.ParsePair(p.Permission, p.Target, catalog); err == nil && !slices.Contains(out, pair) {
			out = append(out, pair)
		}
	}
	return out
}

type capGroupKey struct {
	ref   config.CapabilityRef
	defID string
}

// capabilityAccessLocked groups the live grants of s requested through a
// capability, one entry per (capability, target, definition identity) in
// grant order, each with its issued pairs and whether a live grant or
// standing access covers them. With standing set, it also lists the
// capabilities for p's client whose every pair standing access covers.
func (c *memoryCore) capabilityAccessLocked(p agentpki.SealedPrincipal, s *sessionState, now time.Time, standing bool) []CapabilityAccess {
	var out []CapabilityAccess
	var keys []capGroupKey
	index := make(map[capGroupKey]int)
	seenRef := make(map[config.CapabilityRef]int)
	var live []*grantState
	if s != nil {
		for _, gid := range s.grantOrder {
			g := s.grants[gid]
			if g == nil || g.isStanding() || g.revoked || !c.isGrantLiveLocked(g, now) {
				continue
			}
			live = append(live, g)
			if g.capability.IsZero() {
				continue
			}
			key := capGroupKey{ref: g.capability, defID: grantCapabilityDefID(g)}
			i, ok := index[key]
			if !ok {
				i = len(out)
				index[key] = i
				seenRef[g.capability] = i
				keys = append(keys, key)
				out = append(out, CapabilityAccess{Name: g.capability.Name, Target: g.capability.Target, DefID: key.defID})
			}
			out[i].GrantIDs = append(out[i].GrantIDs, g.id)
		}
	}
	for i := range out {
		ref := keys[i].ref
		defID := keys[i].defID
		var pairs []grants.Pair
		addPair := func(pair grants.Pair) {
			if !slices.Contains(pairs, pair) {
				pairs = append(pairs, pair)
			}
		}
		// Preserve the issued description and membership recorded on the live
		// grants so config reloads that redefine or remove a capability never
		// drop live grants or replace them with unrelated standing pairs.
		hasRecorded := false
		for _, gid := range out[i].GrantIDs {
			g := s.grants[gid]
			if g == nil {
				continue
			}
			if out[i].Description == "" && g.capabilityDescription != "" {
				out[i].Description = g.capabilityDescription
			}
			if len(g.capabilityPairs) > 0 {
				hasRecorded = true
				for _, pair := range g.capabilityPairs {
					addPair(pair)
				}
			}
		}
		if !hasRecorded {
			if capability, ok := c.cfg.CapabilityFor(ref.Name, p.Client()); ok {
				if out[i].Description == "" {
					out[i].Description = capability.Description
				}
				for _, pair := range expandedPairs(c.cfg, capability, ref.Target, p.Name()) {
					addPair(pair)
				}
			}
		}
		if out[i].Description == "" {
			if capability, ok := c.cfg.CapabilityFor(ref.Name, p.Client()); ok {
				out[i].Description = capability.Description
			}
		}
		// Always ensure every pair actually held by the group's live grants is
		// represented in the group.
		for _, gid := range out[i].GrantIDs {
			if g := s.grants[gid]; g != nil {
				for _, pair := range g.pairs {
					addPair(pair)
				}
			}
		}
		var expires, deadline time.Time
		for _, pair := range pairs {
			ap := CapabilityAccessPair{Permission: pair.Permission, Target: pair.Target.String()}
			if g := coveringGrant(live, ref, defID, pair); g != nil {
				ap.Live, ap.GrantID = true, g.id
				expires = earliestDeadline(expires, earliestDeadline(g.expiry(), s.deadline))
				deadline = earliestDeadline(deadline, g.hardDeadline())
			} else if _, ok := c.cfg.StandingAccess(standingTerms(p, pair)); ok {
				ap.Live, ap.Standing = true, true
			}
			out[i].Partial = out[i].Partial || !ap.Live
			out[i].Pairs = append(out[i].Pairs, ap)
		}
		out[i].ExpiresAt, out[i].Deadline = deadlinePointer(expires), deadlinePointer(deadline)
	}
	if standing {
		out = append(out, c.standingCapabilitiesLocked(p, seenRef)...)
	}
	return out
}

// coveringGrant returns the grant of live covering pair, preferring one
// requested through ref with matching definition identity defID.
func coveringGrant(live []*grantState, ref config.CapabilityRef, defID string, pair grants.Pair) *grantState {
	var sameRef, found *grantState
	for _, g := range live {
		if !slices.ContainsFunc(g.pairs, func(held grants.Pair) bool { return grants.Covers(held, pair) }) {
			continue
		}
		if g.capability == ref {
			if grantCapabilityDefID(g) == defID {
				return g
			}
			if sameRef == nil {
				sameRef = g
			}
		}
		if found == nil {
			found = g
		}
	}
	if sameRef != nil {
		return sameRef
	}
	return found
}

// standingCapabilitiesLocked returns the capabilities for p's client whose
// every pair standing access covers: a capability without {repo} as is,
// one with {repo} for each repository pattern an approval-free GitHub rule
// for the client names. Entries in seen are skipped.
func (c *memoryCore) standingCapabilitiesLocked(p agentpki.SealedPrincipal, seen map[config.CapabilityRef]int) []CapabilityAccess {
	var out []CapabilityAccess
	patterns := c.cfg.StandingRepoPatterns(p.Client())
	for _, capability := range c.cfg.CapabilitiesFor(p.Client()) {
		targets := []string{""}
		if capability.UsesRepo {
			targets = patterns
		}
		var coveredPatterns []string
		for _, target := range targets {
			if _, dup := seen[config.CapabilityRef{Name: capability.Name, Target: target}]; dup {
				continue
			}
			if capability.UsesRepo && slices.ContainsFunc(coveredPatterns, func(prev string) bool {
				return prev == "*" || grantval.MatchGlobNoSep(prev, target)
			}) {
				continue
			}
			pairs, ok := standingPatternPairs(c.cfg, capability, target, p.Name())
			if !ok {
				continue
			}
			entry := CapabilityAccess{Name: capability.Name, Description: capability.Description, Target: target, Standing: true}
			for _, pair := range pairs {
				if (pair.Permission == sshpolicy.PermSignCommit || pair.Permission == sshpolicy.PermSignTag) && c.signingPubKey == "" {
					entry = CapabilityAccess{}
					break
				}
				if _, ok := c.cfg.StandingAccess(standingTerms(p, pair)); !ok {
					entry = CapabilityAccess{}
					break
				}
				entry.Pairs = append(entry.Pairs, CapabilityAccessPair{
					Permission: pair.Permission, Target: pair.Target.String(), Live: true, Standing: true,
				})
			}
			if entry.Name != "" {
				if capability.UsesRepo {
					coveredPatterns = append(coveredPatterns, target)
				}
				out = append(out, entry)
			}
		}
	}
	return out
}

// standingPatternPairs expands capability for a repository pattern: each
// GitHub pair is parsed for a sample repository and then given the
// pattern's owner and name, so a rule covers it only when the rule's own
// pattern matches the whole pattern.
func standingPatternPairs(cfg *config.Config, capability config.Capability, pattern, agent string) ([]grants.Pair, bool) {
	owner, repo := "*", "*"
	if capability.UsesRepo && pattern != "*" {
		var ok bool
		if owner, repo, ok = strings.Cut(pattern, "/"); !ok {
			return nil, false
		}
	}
	const sample = "owner/repo"
	catalog := cfg.Catalog()
	var out []grants.Pair
	for i, p := range capability.Expand(sample, agent) {
		pair, err := grants.ParsePair(p.Permission, p.Target, catalog)
		if err != nil {
			return nil, false
		}
		if strings.Contains(capability.Pairs[i].Target, config.RepoPlaceholder) && githubpolicy.IsPermission(pair.Permission) {
			pair.Target.Owner, pair.Target.Repo = owner, repo
		}
		out = append(out, pair)
	}
	return out, true
}
