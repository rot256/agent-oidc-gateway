package credservice

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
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

// describeVisibleCapabilities converts resolved visible capabilities for a
// client session into API capability descriptions.
func describeVisibleCapabilities(visible []config.VisibleCapability) []CapabilityDescription {
	out := []CapabilityDescription{}
	for _, vc := range visible {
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

// filterInventoryForClientLocked filters Baxter's configured repository
// policies, SSH boxes, secrets, AWS templates, and Hetzner projects so an
// agent only sees inventory entries reachable through its client's policy
// rules, visible capabilities, or live held grants. Callers hold c.mu.
func (c *memoryCore) filterInventoryForClientLocked(
	p agentpki.SealedPrincipal,
	visibleCaps []config.VisibleCapability,
	heldPairs []grants.Pair,
) (
	[]githubpolicy.RepoPolicyCapability,
	[]sshpolicy.BoxCapability,
	[]secretpolicy.SecretCapability,
	[]aws.TemplateDescription,
	[]hetznerpolicy.HetznerProjectCapability,
	*cloudflare.Capability,
) {
	rules := c.cfg.PolicyRules(p.Client())
	signingConfigured := c.signingPubKey != ""

	// Collect live held pairs and static (non-{repo}) pairs from visible
	// capabilities so inventory entries reachable only via a capability or
	// held grant stay visible.
	extraPairs := append([]grants.Pair(nil), heldPairs...)
	var repoCaps []config.VisibleCapability
	for _, vc := range visibleCaps {
		if vc.UsesRepo {
			repoCaps = append(repoCaps, vc)
			for i, expanded := range vc.Expand("owner/repo", p.Name()) {
				if strings.Contains(vc.Pairs[i].Target, config.RepoPlaceholder) {
					continue
				}
				if pair, err := grants.ParsePair(expanded.Permission, expanded.Target, c.catalog); err == nil {
					extraPairs = append(extraPairs, pair)
				}
			}
			continue
		}
		extraPairs = append(extraPairs, expandedPairs(c.cfg, vc.Capability, "", p.Name())...)
	}

	hasGitHubToken := slices.ContainsFunc(rules, func(r config.CredentialRule) bool {
		return r.Permission == githubpolicy.PermFull
	}) || slices.ContainsFunc(extraPairs, func(pair grants.Pair) bool {
		return pair.Permission == githubpolicy.PermFull
	})

	repoAllowed := func(slug string) bool {
		if hasGitHubToken {
			return true
		}
		lower := strings.ToLower(slug)
		for _, pair := range extraPairs {
			if pair.Target.Owner != "" && pair.Target.Repo != "" &&
				strings.EqualFold(pair.Target.Owner+"/"+pair.Target.Repo, slug) {
				return true
			}
		}
		for _, r := range rules {
			if !strings.HasPrefix(r.Permission, githubpolicy.PermissionPrefix) ||
				githubpolicy.IsProjectPermission(r.Permission) || r.Permission == githubpolicy.PermFull {
				continue
			}
			if r.RepoRule.RepoPattern == "" || r.RepoRule.RepoPattern == "*" ||
				grantval.MatchGlobNoSep(r.RepoRule.RepoPattern, lower) {
				return true
			}
		}
		for _, vc := range repoCaps {
			if _, ok := c.cfg.CapabilityForRequest(vc.Name, p.Client(), p.Name(), slug, signingConfigured); ok {
				return true
			}
		}
		return false
	}

	allRepoPolicies := githubpolicy.Capabilities(c.cfg.GitHub.Repos)
	repoPolicies := make([]githubpolicy.RepoPolicyCapability, 0, len(allRepoPolicies))
	for _, rp := range allRepoPolicies {
		if repoAllowed(rp.Repo) {
			repoPolicies = append(repoPolicies, rp)
		}
	}

	allBoxes := sshpolicy.BoxCapabilities(c.cfg.Boxes)
	boxes := make([]sshpolicy.BoxCapability, 0, len(allBoxes))
	for _, b := range allBoxes {
		var kept []string
		for _, acct := range b.Accounts {
			shellPerm := "ssh:" + b.Name + ":" + acct
			execPerm, sftpPerm := shellPerm+":exec", shellPerm+":sftp"
			allowed := !c.refusedLocked(p, shellPerm, b.Name) ||
				!c.refusedLocked(p, execPerm, b.Name) ||
				!c.refusedLocked(p, sftpPerm, b.Name) ||
				slices.ContainsFunc(extraPairs, func(pair grants.Pair) bool {
					return (pair.Permission == shellPerm || pair.Permission == execPerm || pair.Permission == sftpPerm) &&
						pair.Target.Box == b.Name
				})
			if allowed {
				kept = append(kept, acct)
			}
		}
		if len(kept) > 0 {
			b.Accounts = kept
			boxes = append(boxes, b)
		}
	}

	allSecrets := secretpolicy.Capabilities(c.cfg.Secrets)
	secrets := make([]secretpolicy.SecretCapability, 0, len(allSecrets))
	for _, sec := range allSecrets {
		rawAllowed := sec.Raw && (!c.refusedLocked(p, secretpolicy.PermTokenRaw, sec.Name) ||
			slices.ContainsFunc(extraPairs, func(pair grants.Pair) bool {
				return pair.Permission == secretpolicy.PermTokenRaw && pair.Target.Secret == sec.Name
			}))
		var keptDests []string
		for _, dest := range sec.Destinations {
			allowed := !c.refusedLocked(p, secretpolicy.PermTokenUse, sec.Name+"@"+dest) ||
				slices.ContainsFunc(extraPairs, func(pair grants.Pair) bool {
					return pair.Permission == secretpolicy.PermTokenUse &&
						pair.Target.Secret == sec.Name && pair.Target.Destination == dest
				})
			if allowed {
				keptDests = append(keptDests, dest)
			}
		}
		if rawAllowed || len(keptDests) > 0 {
			sec.Raw = rawAllowed
			sec.Destinations = keptDests
			secrets = append(secrets, sec)
		}
	}

	allAWS := c.cfg.AWS.DescribeTemplates()
	awsTemplates := make([]aws.TemplateDescription, 0, len(allAWS))
	for _, tmpl := range allAWS {
		if tmpl.Refused = c.refusedLocked(p, aws.Permission, tmpl.Name); tmpl.Refused {
			tmpl.AllowedTargets = c.awsAllowedTargetsLocked(p, tmpl.Name)
		}
		hasExtra := slices.ContainsFunc(extraPairs, func(pair grants.Pair) bool {
			return aws.IsPermission(pair.Permission) && pair.Target.AWS.Template == tmpl.Name
		})
		if !tmpl.Refused || len(tmpl.AllowedTargets) > 0 || hasExtra {
			awsTemplates = append(awsTemplates, tmpl)
		}
	}

	allHetzner := hetznerpolicy.Capabilities(c.cfg.Hetzner.Projects)
	totalHetznerPerms := len(hetznerpolicy.ProjectPermissions())
	hetznerProjects := make([]hetznerpolicy.HetznerProjectCapability, 0, len(allHetzner))
	for _, hp := range allHetzner {
		hp.RefusedPermissions, hp.AllowedGrants = c.hetznerMarksLocked(p, hp.Name)
		hasExtra := slices.ContainsFunc(extraPairs, func(pair grants.Pair) bool {
			return hetznerpolicy.IsPermission(pair.Permission) && pair.Target.Project == hp.Name
		})
		if len(hp.RefusedPermissions) < totalHetznerPerms || len(hp.AllowedGrants) > 0 || hasExtra {
			hetznerProjects = append(hetznerProjects, hp)
		}
	}

	var cfCap *cloudflare.Capability
	if c.cf != nil {
		allCF := c.cf.Capability()
		var keptScopes []cloudflare.ScopeInfo
		for _, sc := range allCF.Scopes {
			perm := cloudflare.PermissionPrefix + sc.Name
			allowed := slices.ContainsFunc(rules, func(r config.CredentialRule) bool {
				return cloudflare.IsPermission(r.Permission) &&
					(r.Cloudflare.Scope == "*" || r.Cloudflare.Scope == sc.Name)
			}) || slices.ContainsFunc(extraPairs, func(pair grants.Pair) bool {
				return pair.Permission == perm
			})
			if allowed {
				keptScopes = append(keptScopes, sc)
			}
		}
		if len(keptScopes) > 0 {
			cfCap = &cloudflare.Capability{
				Destination: allCF.Destination,
				APIBaseURL:  allCF.APIBaseURL,
				Scopes:      keptScopes,
			}
		}
	}

	return repoPolicies, boxes, secrets, awsTemplates, hetznerProjects, cfCap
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
