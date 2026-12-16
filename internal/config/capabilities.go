package config

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// Capability placeholders. {repo} is the OWNER/REPO the request names;
// {agent} is the requesting agent's name, as in credential group rules.
const (
	RepoPlaceholder  = "{repo}"
	AgentPlaceholder = "{agent}"
)

const (
	// MaxCapabilityNameLength bounds a capability name.
	MaxCapabilityNameLength = 64
	// MaxCapabilityPairs bounds the pairs one capability expands to.
	MaxCapabilityPairs = 64
	// maxCapabilityDescription bounds a capability description.
	maxCapabilityDescription = 512
)

// Sample values substituted for the placeholders when a capability's pairs
// are checked at config load. Two distinct pairs of samples preserve
// placeholder identity when checking for duplicate templates.
const (
	sampleRepo   = "owner-a/repo-a"
	sampleRepoB  = "owner-b/repo-b"
	sampleAgent  = "agent-a"
	sampleAgentB = "agent-b"
)

var reKebabName = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// CapabilityConfig is one entry under the top-level `capabilities:` map: a
// named set of pairs an agent can request together.
type CapabilityConfig struct {
	Description string   `yaml:"description"`
	Pairs       []string `yaml:"pairs"`
	Clients     []string `yaml:"clients,omitempty"`
}

// CapabilityPair is one pair of a capability, as configured:
// "<permission>[=<target>]", where the target may use {repo} and {agent}.
type CapabilityPair struct {
	Permission string
	Target     string
}

func (p CapabilityPair) String() string {
	if p.Target == "" {
		return p.Permission
	}
	return p.Permission + "=" + p.Target
}

// Capability is a validated capability.
type Capability struct {
	Name        string
	Description string
	Pairs       []CapabilityPair
	// Clients limits which clients see and can request the capability;
	// empty is every client.
	Clients []string
	// UsesRepo is set when a pair uses {repo}: a request then names
	// OWNER/REPO as the capability's target.
	UsesRepo bool
}

// CapabilityRef names a capability and the target a request gave it: the
// canonical OWNER/REPO for a capability using {repo}, empty otherwise.
type CapabilityRef struct {
	Name   string
	Target string
}

// IsZero reports whether r names no capability.
func (r CapabilityRef) IsZero() bool { return r.Name == "" }

func (r CapabilityRef) String() string {
	if r.Target == "" {
		return r.Name
	}
	return r.Name + "=" + r.Target
}

// AppliesTo reports whether agents of client see and can request c.
func (c Capability) AppliesTo(client string) bool {
	return len(c.Clients) == 0 || slices.Contains(c.Clients, client)
}

// TargetFormat is the target a request for c names: OWNER/REPO, or nothing.
func (c Capability) TargetFormat() string {
	if c.UsesRepo {
		return "OWNER/REPO"
	}
	return ""
}

// Expand returns c's pairs for a request naming repo (canonical OWNER/REPO,
// empty when c uses no {repo}) by agent.
func (c Capability) Expand(repo, agent string) []CapabilityPair {
	out := make([]CapabilityPair, len(c.Pairs))
	for i, p := range c.Pairs {
		target := strings.ReplaceAll(p.Target, RepoPlaceholder, repo)
		out[i] = CapabilityPair{Permission: p.Permission, Target: strings.ReplaceAll(target, AgentPlaceholder, agent)}
	}
	return out
}

// ParseTarget checks the target of a request for c and returns its
// canonical form: a GitHub OWNER/REPO for a capability using {repo},
// nothing otherwise.
func (c Capability) ParseTarget(raw string) (string, error) {
	if !c.UsesRepo {
		if raw != "" {
			return "", ErrCapabilityTarget
		}
		return "", nil
	}
	target, err := githubpolicy.ParseRepoTarget(raw)
	if err != nil {
		return "", errors.Join(ErrCapabilityTarget, err)
	}
	return target.String(), nil
}

// ErrCapabilityTarget reports a request target a capability does not take.
var ErrCapabilityTarget = errors.New("invalid capability target")

// CapabilityReason classifies why a capability failed validation.
type CapabilityReason string

const (
	CapabilityInvalidName        CapabilityReason = "invalid_name"
	CapabilityBuiltinClash       CapabilityReason = "builtin_clash"
	CapabilityInvalidDescription CapabilityReason = "invalid_description"
	CapabilityNoPairs            CapabilityReason = "no_pairs"
	CapabilityTooManyPairs       CapabilityReason = "too_many_pairs"
	CapabilityInvalidPair        CapabilityReason = "invalid_pair"
	CapabilityNested             CapabilityReason = "nested"
	CapabilityUnknownPlaceholder CapabilityReason = "unknown_placeholder"
	CapabilityMisplacedRepo      CapabilityReason = "misplaced_repo"
	CapabilityDuplicatePair      CapabilityReason = "duplicate_pair"
	CapabilityInvalidClients     CapabilityReason = "invalid_clients"
	CapabilityUnknownClient      CapabilityReason = "unknown_client"
	CapabilityInvalidRule        CapabilityReason = "invalid_rule"
)

// ErrInvalidCapability is unwrapped by every *CapabilityError.
var ErrInvalidCapability = errors.New("invalid capability")

// CapabilityError describes a typed capabilities: validation failure. Index
// is the zero-based pair index for pair failures.
type CapabilityError struct {
	Reason CapabilityReason
	Name   string
	Index  int
	Client string
	Err    error
}

func (e *CapabilityError) Error() string {
	at := fmt.Sprintf("config: capabilities.%s", e.Name)
	pair := fmt.Sprintf("%s.pairs[%d]", at, e.Index)
	switch e.Reason {
	case CapabilityInvalidName:
		return fmt.Sprintf("config: invalid capability name %q: use lowercase letters, digits and single hyphens, at most %d characters", e.Name, MaxCapabilityNameLength)
	case CapabilityBuiltinClash:
		return fmt.Sprintf("config: capability name %q is a built-in permission", e.Name)
	case CapabilityInvalidDescription:
		return at + ".description must be one line of plain text, at most 512 bytes"
	case CapabilityNoPairs:
		return at + ".pairs must not be empty"
	case CapabilityTooManyPairs:
		return fmt.Sprintf("%s.pairs must have at most %d pairs", at, MaxCapabilityPairs)
	case CapabilityInvalidPair:
		return fmt.Sprintf("%s is not a valid pair: %v", pair, e.Err)
	case CapabilityNested:
		return pair + " names a capability; capabilities list permissions, not other capabilities"
	case CapabilityUnknownPlaceholder:
		return pair + " uses an unknown placeholder; only {repo} and {agent} are supported, in the target"
	case CapabilityMisplacedRepo:
		return pair + ": {repo} must be the OWNER/REPO part of a GitHub target, used once"
	case CapabilityDuplicatePair:
		return pair + " repeats an earlier pair"
	case CapabilityInvalidClients:
		return at + ".clients must be a non-empty list of client names, each named once"
	case CapabilityUnknownClient:
		return fmt.Sprintf("%s.clients names unknown client %q; clients must be configured under clients:", at, e.Client)
	case CapabilityInvalidRule:
		return fmt.Sprintf("credential group rule naming capability %q: %v", e.Name, e.Err)
	default:
		return ErrInvalidCapability.Error()
	}
}

func (e *CapabilityError) Unwrap() []error {
	if e.Err != nil {
		return []error{ErrInvalidCapability, e.Err}
	}
	return []error{ErrInvalidCapability}
}

// ValidCapabilityName reports whether name is a valid capability name:
// lowercase letters and digits in hyphen-separated words, no colon.
func ValidCapabilityName(name string) bool {
	return len(name) <= MaxCapabilityNameLength && reKebabName.MatchString(name)
}

// isBuiltinName reports whether name is taken by a built-in permission:
// one Baxter grants, a forbidden OIDC scope, or a built-in Baxter
// permission of the owner UI.
func isBuiltinName(name string) bool {
	if _, forbidden := forbiddenRulePerms[name]; forbidden {
		return true
	}
	return name == BuiltinPermSessions || name == BuiltinPermRevoke || grants.ValidateScope(name, nil) == nil
}

func (c *Config) validateCapabilities() error {
	names := make([]string, 0, len(c.Capabilities))
	for name := range c.Capabilities {
		names = append(names, name)
	}
	slices.Sort(names)
	compiled := make(map[string]Capability, len(names))
	for _, name := range names {
		capability, err := c.compileCapability(name, c.Capabilities[name])
		if err != nil {
			return err
		}
		compiled[name] = capability
	}
	c.compiledCapabilities = compiled
	return nil
}

func (c *Config) compileCapability(name string, cc CapabilityConfig) (Capability, error) {
	if !ValidCapabilityName(name) {
		return Capability{}, &CapabilityError{Reason: CapabilityInvalidName, Name: name}
	}
	if isBuiltinName(name) {
		return Capability{}, &CapabilityError{Reason: CapabilityBuiltinClash, Name: name}
	}
	desc := strings.TrimSpace(cc.Description)
	if desc == "" || desc != cc.Description || len(desc) > maxCapabilityDescription ||
		strings.ContainsFunc(desc, func(r rune) bool { return r != ' ' && grantval.ContainsDisallowedRune(string(r)) }) {
		return Capability{}, &CapabilityError{Reason: CapabilityInvalidDescription, Name: name}
	}
	if len(cc.Pairs) == 0 {
		return Capability{}, &CapabilityError{Reason: CapabilityNoPairs, Name: name}
	}
	if len(cc.Pairs) > MaxCapabilityPairs {
		return Capability{}, &CapabilityError{Reason: CapabilityTooManyPairs, Name: name}
	}
	if cc.Clients != nil && len(cc.Clients) == 0 {
		return Capability{}, &CapabilityError{Reason: CapabilityInvalidClients, Name: name}
	}
	for i, client := range cc.Clients {
		if slices.Contains(cc.Clients[:i], client) {
			return Capability{}, &CapabilityError{Reason: CapabilityInvalidClients, Name: name}
		}
		if _, ok := c.Clients[client]; !ok {
			return Capability{}, &CapabilityError{Reason: CapabilityUnknownClient, Name: name, Client: client}
		}
	}
	out := Capability{Name: name, Description: desc, Clients: slices.Clone(cc.Clients)}
	cat := c.catalog
	var seen [][3]grants.Pair
	fixedRepos := make(map[string]string)
	for i, raw := range cc.Pairs {
		perm, target, hasEq := strings.Cut(raw, "=")
		if hasEq && target == "" {
			return Capability{}, &CapabilityError{Reason: CapabilityInvalidPair, Name: name, Index: i, Err: errors.New("empty target after '='")}
		}
		if strings.ContainsAny(perm, "{}") {
			return Capability{}, &CapabilityError{Reason: CapabilityUnknownPlaceholder, Name: name, Index: i}
		}
		if _, nested := c.Capabilities[perm]; nested {
			return Capability{}, &CapabilityError{Reason: CapabilityNested, Name: name, Index: i}
		}
		if err := grants.ValidateScope(perm, cat); err != nil {
			return Capability{}, &CapabilityError{Reason: CapabilityInvalidPair, Name: name, Index: i, Err: err}
		}
		usesRepo, reason := checkPlaceholders(perm, target)
		if reason != "" {
			return Capability{}, &CapabilityError{Reason: reason, Name: name, Index: i}
		}
		out.UsesRepo = out.UsesRepo || usesRepo
		if githubpolicy.IsPermission(perm) && !usesRepo {
			slug := target
			if j := strings.IndexAny(slug, "@# "); j >= 0 {
				slug = slug[:j]
			}
			lower := strings.ToLower(slug)
			if prev, exists := fixedRepos[lower]; exists && prev != slug {
				return Capability{}, &CapabilityError{
					Reason: CapabilityInvalidPair,
					Name:   name,
					Index:  i,
					Err:    fmt.Errorf("conflicting repository spelling %q (previously %q)", slug, prev),
				}
			}
			fixedRepos[lower] = slug
		}
		pairCat, err := validateCapabilityPairCatalog(perm, target, cat)
		if err != nil {
			return Capability{}, &CapabilityError{Reason: CapabilityInvalidPair, Name: name, Index: i, Err: err}
		}
		key, err := parseCapabilityTemplateKey(perm, target, pairCat)
		if err != nil {
			return Capability{}, &CapabilityError{Reason: CapabilityInvalidPair, Name: name, Index: i, Err: err}
		}
		if slices.Contains(seen, key) {
			return Capability{}, &CapabilityError{Reason: CapabilityDuplicatePair, Name: name, Index: i}
		}
		seen = append(seen, key)
		out.Pairs = append(out.Pairs, CapabilityPair{Permission: perm, Target: target})
	}
	return out, nil
}

// validateCapabilityPairCatalog checks fixed resource references against cat
// at load time and returns the catalog to pass to parseCapabilityTemplateKey.
// Dynamic {agent} resource identifiers (and variable {agent} forwarding
// origins) defer catalog lookup until expansion for the enrolled agent while
// fixed secrets, AWS templates, and Hetzner projects (including hcloud:dns
// projects split on '/') are validated immediately.
func validateCapabilityPairCatalog(perm, target string, cat *grants.Catalog) (*grants.Catalog, error) {
	if cat == nil || !strings.Contains(target, AgentPlaceholder) {
		return cat, nil
	}
	switch {
	case aws.IsPermission(perm):
		tmpl, _, _ := strings.Cut(target, "@")
		if strings.Contains(tmpl, AgentPlaceholder) {
			return nil, nil
		}
	case perm == secretpolicy.PermTokenRaw:
		return nil, nil
	case perm == secretpolicy.PermTokenUse:
		if idx := strings.IndexByte(target, '@'); idx >= 0 && !strings.HasPrefix(target, "https://") {
			secretName := target[:idx]
			origin := target[idx+1:]
			if strings.Contains(secretName, AgentPlaceholder) {
				return nil, nil
			}
			if strings.Contains(origin, AgentPlaceholder) {
				if _, ok := cat.Secrets[secretName]; !ok {
					return nil, fmt.Errorf("unknown secret %q", secretName)
				}
				return nil, nil
			}
			return cat, nil
		}
		return nil, nil
	case perm == hetznerpolicy.PermHCloudDNS:
		proj, _, _ := strings.Cut(target, "/")
		if strings.Contains(proj, AgentPlaceholder) {
			return nil, nil
		}
	case hetznerpolicy.IsPermission(perm):
		proj := target
		if i := strings.IndexByte(proj, '['); i >= 0 {
			labelPart := proj[i+1:]
			proj = proj[:i]
			if strings.Contains(proj, AgentPlaceholder) {
				return nil, nil
			}
			if labelKey, _, ok := strings.Cut(labelPart, "="); ok && strings.Contains(labelKey, AgentPlaceholder) {
				if _, ok := cat.HetznerProjects[proj]; !ok {
					return nil, fmt.Errorf("unknown hetzner project %q", proj)
				}
				return nil, nil
			}
			return cat, nil
		}
		if strings.Contains(proj, AgentPlaceholder) {
			return nil, nil
		}
	}
	return cat, nil
}

// parseCapabilityTemplateKey validates a capability pair template against
// cat using three sample substitutions so that distinct templates (for
// example "{repo}" vs "owner/repo", or "agent/{agent}/*" vs "agent/agent/*")
// produce distinct canonical keys while equivalent templates match.
func parseCapabilityTemplateKey(perm, target string, cat *grants.Catalog) ([3]grants.Pair, error) {
	samples := [3][2]string{
		{sampleRepo, sampleAgent},
		{sampleRepoB, sampleAgent},
		{sampleRepo, sampleAgentB},
	}
	var key [3]grants.Pair
	for i, s := range samples {
		expanded := strings.ReplaceAll(strings.ReplaceAll(target, RepoPlaceholder, s[0]), AgentPlaceholder, s[1])
		pair, err := grants.ParsePair(perm, expanded, cat)
		if err != nil {
			return [3]grants.Pair{}, err
		}
		key[i] = pair
	}
	return key, nil
}

// checkPlaceholders checks the placeholders in one capability pair's
// target: only {repo} and {agent}; {repo} only once, as the OWNER/REPO of a
// GitHub target. It reports whether the pair uses {repo}, or the reason
// the target is refused.
func checkPlaceholders(perm, target string) (bool, CapabilityReason) {
	rest := strings.ReplaceAll(strings.ReplaceAll(target, RepoPlaceholder, ""), AgentPlaceholder, "")
	if strings.ContainsAny(rest, "{}") {
		return false, CapabilityUnknownPlaceholder
	}
	n := strings.Count(target, RepoPlaceholder)
	if n == 0 {
		return false, ""
	}
	after := strings.TrimPrefix(target, RepoPlaceholder)
	if n != 1 || !githubpolicy.IsPermission(perm) || after == target ||
		(after != "" && after[0] != '@' && after[0] != ' ') {
		return false, CapabilityMisplacedRepo
	}
	return true, ""
}

// capability returns the named capability, compiled at validation, or
// compiled now for a config that was not validated.
func (c *Config) capability(name string) (Capability, bool) {
	if c.compiledCapabilities != nil {
		capability, ok := c.compiledCapabilities[name]
		return capability, ok
	}
	cc, ok := c.Capabilities[name]
	if !ok {
		return Capability{}, false
	}
	capability, err := c.compileCapability(name, cc)
	return capability, err == nil
}

// CapabilityFor returns the capability name for agents of client. A
// capability limited to other clients is not returned.
func (c *Config) CapabilityFor(name, client string) (Capability, bool) {
	capability, ok := c.capability(name)
	if !ok || !capability.AppliesTo(client) {
		return Capability{}, false
	}
	return capability, true
}

// CapabilitiesFor returns the capabilities that apply to client, sorted by
// name.
func (c *Config) CapabilitiesFor(client string) []Capability {
	names := make([]string, 0, len(c.Capabilities))
	for name := range c.Capabilities {
		names = append(names, name)
	}
	slices.Sort(names)
	var out []Capability
	for _, name := range names {
		if capability, ok := c.CapabilityFor(name, client); ok {
			out = append(out, capability)
		}
	}
	return out
}

// PairPolicyStatus classifies whether a pair is allowed by policy and
// provider availability. It is shared between capability discovery and
// request submission so both agree.
type PairPolicyStatus int

const (
	PairPolicyDenied PairPolicyStatus = iota
	PairPolicySigningUnconfigured
	PairPolicyStanding
	PairPolicyAutoApproved
	PairPolicyManual
	PairPolicyAutoOnly
)

// CheckPairPolicy evaluates policy and provider availability for terms.
func (c *Config) CheckPairPolicy(terms ApprovalPair, signingConfigured bool) PairPolicyStatus {
	if (terms.Pair.Permission == sshpolicy.PermSignCommit || terms.Pair.Permission == sshpolicy.PermSignTag) && !signingConfigured {
		return PairPolicySigningUnconfigured
	}
	if _, standing := c.StandingAccess(terms); standing {
		return PairPolicyStanding
	}
	if c.IsAutoApproved(terms) {
		return PairPolicyAutoApproved
	}
	if c.HasApprover([]ApprovalPair{terms}) {
		return PairPolicyManual
	}
	if c.HasAutoPolicy(terms) {
		return PairPolicyAutoOnly
	}
	return PairPolicyDenied
}

// CapabilityAvailability describes whether discovery proved a capability
// requestable, proved it unrequestable, or hit a search limit and could not
// verify unavailability (in which case it stays listed).
type CapabilityAvailability int

const (
	CapabilityUnavailable CapabilityAvailability = iota
	CapabilityAvailable
	CapabilityUnverified
)

// VisibleCapability is a capability shown in discovery together with whether
// availability could not be verified due to a search limit.
type VisibleCapability struct {
	Capability
	AvailabilityUnverified bool
}

// VisibleCapabilitiesFor returns the capabilities an agent of client with
// agentName sees in gw caps, sorted by name: those that apply to client
// and are not provably unrequestable.
func (c *Config) VisibleCapabilitiesFor(client, agentName string, signingConfigured bool) []Capability {
	detailed := c.VisibleCapabilitiesDetailedFor(client, agentName, signingConfigured)
	out := make([]Capability, len(detailed))
	for i, vc := range detailed {
		out[i] = vc.Capability
	}
	return out
}

// VisibleCapabilitiesDetailedFor returns the capabilities visible in
// discovery along with whether each entry's availability could not be
// verified because a search limit was reached.
func (c *Config) VisibleCapabilitiesDetailedFor(client, agentName string, signingConfigured bool) []VisibleCapability {
	return c.VisibleCapabilitiesForSession(client, agentName, signingConfigured, nil)
}

// VisibleCapabilitiesForSession returns the capabilities visible in
// discovery for an active session holding held live grant pairs. A
// capability that is visible without held grants keeps its stateless
// status; a capability that would otherwise be hidden stays visible as
// unverified whenever a live session grant overlaps any of its members on
// a policy-permitted target.
func (c *Config) VisibleCapabilitiesForSession(client, agentName string, signingConfigured bool, held []grants.Pair) []VisibleCapability {
	var out []VisibleCapability
	for _, capability := range c.CapabilitiesFor(client) {
		switch c.CapabilityAvailabilityForSession(capability, client, agentName, signingConfigured, held) {
		case CapabilityAvailable:
			out = append(out, VisibleCapability{Capability: capability})
		case CapabilityUnverified:
			out = append(out, VisibleCapability{Capability: capability, AvailabilityUnverified: true})
		}
	}
	return out
}

// CapabilityVisibleFor reports whether an agent of client with agentName
// should see capability in discovery: it is hidden only when provably
// unrequestable.
func (c *Config) CapabilityVisibleFor(capability Capability, client, agentName string, signingConfigured bool) bool {
	return c.CapabilityAvailabilityFor(capability, client, agentName, signingConfigured) != CapabilityUnavailable
}

// CapabilityAvailabilityFor determines whether capability is provably
// available, provably unavailable, or unverified (a search limit was hit)
// for an agent of client with agentName, without considering held grants.
func (c *Config) CapabilityAvailabilityFor(capability Capability, client, agentName string, signingConfigured bool) CapabilityAvailability {
	if !capability.AppliesTo(client) {
		return CapabilityUnavailable
	}
	paths := c.activeClientPaths(client)
	if len(paths) == 0 {
		return CapabilityUnavailable
	}
	agent := effectiveAgentName(agentName)
	catalog := c.Catalog()
	if !capability.UsesRepo {
		if c.capabilityRequestableForTarget(capability, client, agent, "", signingConfigured, catalog) {
			return CapabilityAvailable
		}
		return CapabilityUnavailable
	}
	return c.capabilityHasRequestableRepo(capability, client, agent, signingConfigured, paths, catalog)
}

// CapabilityAvailabilityForSession determines availability for an agent
// session currently holding held live grant pairs. Held grants can only
// make an otherwise-hidden capability visible as CapabilityUnverified,
// never hidden and never verified.
func (c *Config) CapabilityAvailabilityForSession(capability Capability, client, agentName string, signingConfigured bool, held []grants.Pair) CapabilityAvailability {
	if avail := c.CapabilityAvailabilityFor(capability, client, agentName, signingConfigured); avail != CapabilityUnavailable {
		return avail
	}
	if len(held) == 0 {
		return CapabilityUnavailable
	}
	if c.capabilityOverlapsHeld(capability, client, agentName, signingConfigured, held) {
		return CapabilityUnverified
	}
	return CapabilityUnavailable
}

// CapabilityForRequest returns capability for an agent of client with
// agentName requesting it with rawTarget via gw add. A capability
// restricted to other clients, or one for which the agent has neither a
// usable target nor any matching pair for the supplied or candidate
// targets, is treated as unknown so the refusal never reveals what other
// clients have.
func (c *Config) CapabilityForRequest(name, client, agentName, rawTarget string, signingConfigured bool) (Capability, bool) {
	capability, ok := c.CapabilityFor(name, client)
	if !ok {
		return Capability{}, false
	}
	if c.CapabilityVisibleFor(capability, client, agentName, signingConfigured) {
		return capability, true
	}
	paths := c.activeClientPaths(client)
	if len(paths) == 0 {
		return Capability{}, false
	}
	agent := effectiveAgentName(agentName)
	catalog := c.Catalog()
	if target, err := capability.ParseTarget(rawTarget); err == nil {
		if c.capabilityAnyPairCovered(capability, client, agent, target, catalog) {
			return capability, true
		}
	}
	// If any active capability rule names this capability, or any rule
	// covers at least one pair for some sample target, treat the
	// capability as known so partial/unconfigured refusals keep detailed
	// per-pair diagnostics.
	for _, p := range paths {
		for _, r := range c.rulesForGroup(p.group) {
			if r.Capability == capability.Name {
				return capability, true
			}
		}
	}
	if !capability.UsesRepo {
		if c.capabilityAnyPairCovered(capability, client, agent, "", catalog) {
			return capability, true
		}
		return Capability{}, false
	}
	for _, cp := range capability.Pairs {
		pats, unverified := c.matchingRepoPatternsForMember(capability, cp, client, agent, paths, catalog)
		if len(pats) > 0 || unverified {
			return capability, true
		}
	}
	return Capability{}, false
}

func effectiveAgentName(agentName string) string {
	if agentName != "" {
		return agentName
	}
	return sampleAgent
}

func (c *Config) activeClientPaths(client string) []accessPath {
	var out []accessPath
	for _, p := range c.clientPaths(client) {
		if p.entry.None || (c.intentsAllowed() && p.entry.Auto) || len(p.entry.Principals) > 0 {
			out = append(out, p)
		}
	}
	return out
}

func (c *Config) capabilityRequestableForTarget(capability Capability, client, agent, repo string, signingConfigured bool, catalog *grants.Catalog) bool {
	ref := CapabilityRef{Name: capability.Name, Target: repo}
	var seen []grants.Pair
	var manual []ApprovalPair
	for _, cp := range capability.Expand(repo, agent) {
		pair, err := grants.ParsePair(cp.Permission, cp.Target, catalog)
		if err != nil {
			return false
		}
		if slices.Contains(seen, pair) {
			continue
		}
		seen = append(seen, pair)
		terms := ApprovalPair{
			Pair:       pair,
			AgentName:  agent,
			Client:     client,
			Capability: ref,
		}
		if pair.Permission == secretpolicy.PermTokenRaw {
			terms.MaxRedemptions = 1
		}
		switch c.CheckPairPolicy(terms, signingConfigured) {
		case PairPolicyStanding, PairPolicyAutoApproved, PairPolicyAutoOnly:
			continue
		case PairPolicyManual:
			manual = append(manual, terms)
		default:
			return false
		}
	}
	if len(seen) == 0 {
		return false
	}
	if len(manual) > 0 && !c.HasApprover(manual) {
		return false
	}
	return true
}

// pairOverlapsHeld reports whether any live session grant pair in held
// overlaps member, including exact/covering grants, agent-bound AWS grants
// (regardless of source IP), and scoped Hetzner/storage project grants.
func pairOverlapsHeld(member grants.Pair, held []grants.Pair) bool {
	for _, hp := range held {
		if grants.Covers(hp, member) || grants.Covers(member, hp) {
			return true
		}
		if member.Target.Kind == grants.TargetHetznerProject &&
			hp.Target.Kind == grants.TargetHetznerProject &&
			member.Target.Project == hp.Target.Project {
			mUnlabeled := member
			mUnlabeled.Target.HasLabel = false
			mUnlabeled.Target.LabelKey = ""
			mUnlabeled.Target.LabelValue = ""
			hUnlabeled := hp
			hUnlabeled.Target.HasLabel = false
			hUnlabeled.Target.LabelKey = ""
			hUnlabeled.Target.LabelValue = ""
			if grants.Covers(hUnlabeled, mUnlabeled) || grants.Covers(mUnlabeled, hUnlabeled) {
				return true
			}
		}
	}
	return false
}

// capabilityIndividuallyAllowedWithHeld checks that every expanded member
// parses and passes per-pair policy (without requiring a shared batch
// approver) and reports whether any member overlaps a live grant in held.
func (c *Config) capabilityIndividuallyAllowedWithHeld(capability Capability, client, agent, repo string, signingConfigured bool, catalog *grants.Catalog, held []grants.Pair) (allowed bool, overlapped bool) {
	ref := CapabilityRef{Name: capability.Name, Target: repo}
	var seen []grants.Pair
	for _, cp := range capability.Expand(repo, agent) {
		pair, err := grants.ParsePair(cp.Permission, cp.Target, catalog)
		if err != nil {
			return false, false
		}
		if slices.Contains(seen, pair) {
			continue
		}
		seen = append(seen, pair)
		terms := ApprovalPair{
			Pair:       pair,
			AgentName:  agent,
			Client:     client,
			Capability: ref,
		}
		if pair.Permission == secretpolicy.PermTokenRaw {
			terms.MaxRedemptions = 1
		}
		switch c.CheckPairPolicy(terms, signingConfigured) {
		case PairPolicyStanding, PairPolicyAutoApproved, PairPolicyManual, PairPolicyAutoOnly:
		default:
			return false, false
		}
		if pairOverlapsHeld(pair, held) {
			overlapped = true
		}
	}
	return len(seen) > 0, overlapped
}

// capabilityOverlapsHeld reports whether an otherwise-hidden capability
// has at least one policy-permitted target where a live session grant
// overlaps any of its members.
func (c *Config) capabilityOverlapsHeld(capability Capability, client, agentName string, signingConfigured bool, held []grants.Pair) bool {
	if !capability.AppliesTo(client) || len(held) == 0 {
		return false
	}
	paths := c.activeClientPaths(client)
	if len(paths) == 0 {
		return false
	}
	agent := effectiveAgentName(agentName)
	catalog := c.Catalog()
	if !capability.UsesRepo {
		allowed, overlapped := c.capabilityIndividuallyAllowedWithHeld(capability, client, agent, "", signingConfigured, catalog, held)
		return allowed && overlapped
	}
	fixedOverlapped := false
	for _, cp := range capability.Pairs {
		if strings.Contains(cp.Target, RepoPlaceholder) {
			continue
		}
		expanded := strings.ReplaceAll(cp.Target, AgentPlaceholder, agent)
		pair, err := grants.ParsePair(cp.Permission, expanded, catalog)
		if err != nil {
			return false
		}
		if (pair.Permission == sshpolicy.PermSignCommit || pair.Permission == sshpolicy.PermSignTag) && !signingConfigured {
			return false
		}
		if pairOverlapsHeld(pair, held) {
			fixedOverlapped = true
		}
	}
	var heldRepos []string
	for _, hp := range held {
		if hp.Target.Owner == "" || hp.Target.Repo == "" {
			continue
		}
		repo := strings.ToLower(hp.Target.Owner + "/" + hp.Target.Repo)
		if slices.Contains(heldRepos, repo) {
			continue
		}
		heldRepos = append(heldRepos, repo)
		if allowed, overlapped := c.capabilityIndividuallyAllowedWithHeld(capability, client, agent, repo, signingConfigured, catalog, held); allowed && overlapped {
			return true
		}
	}
	if !fixedOverlapped {
		return false
	}
	// A non-{repo} member overlaps a held grant; check whether the {repo}
	// members can all match at least one policy-permitted repository.
	for _, p := range paths {
		for _, r := range c.rulesForGroup(p.group) {
			if r.Capability != capability.Name {
				continue
			}
			rp, ok := splitRepoPattern(r.RepoRule.RepoPattern)
			if !ok {
				continue
			}
			o, stO := intersectGlobs([]string{rp.ownerPat}, segmentOwner)
			if stO == globBudgetExhausted {
				return true
			}
			if stO != globMatched {
				continue
			}
			rn, stR := intersectGlobs([]string{rp.repoPat}, segmentRepo)
			if stR == globBudgetExhausted {
				return true
			}
			if stR != globMatched {
				continue
			}
			if allowed, _ := c.capabilityIndividuallyAllowedWithHeld(capability, client, agent, o+"/"+rn, signingConfigured, catalog, held); allowed {
				return true
			}
		}
	}
	var repoMemberPats [][]repoPatternPair
	for _, cp := range capability.Pairs {
		if !strings.Contains(cp.Target, RepoPlaceholder) {
			continue
		}
		pats, unverified := c.matchingRepoPatternsForMember(capability, cp, client, agent, paths, catalog)
		if unverified {
			return true
		}
		if len(pats) == 0 {
			return false
		}
		repoMemberPats = append(repoMemberPats, pats)
	}
	if len(repoMemberPats) == 0 {
		allowed, _ := c.capabilityIndividuallyAllowedWithHeld(capability, client, agent, "", signingConfigured, catalog, held)
		return allowed
	}
	slices.SortFunc(repoMemberPats, func(a, b []repoPatternPair) int {
		return len(a) - len(b)
	})
	const maxLeafChecks = 4096
	leaves := 0
	var ownerPats, repoPats []string
	var dfs func(idx int) bool
	dfs = func(idx int) bool {
		if idx == len(repoMemberPats) {
			leaves++
			if leaves > maxLeafChecks {
				return true
			}
			o, stO := intersectGlobs(ownerPats, segmentOwner)
			if stO == globBudgetExhausted {
				return true
			}
			if stO != globMatched {
				return false
			}
			rn, stR := intersectGlobs(repoPats, segmentRepo)
			if stR == globBudgetExhausted {
				return true
			}
			if stR != globMatched {
				return false
			}
			allowed, _ := c.capabilityIndividuallyAllowedWithHeld(capability, client, agent, o+"/"+rn, signingConfigured, catalog, held)
			return allowed
		}
		for _, rp := range repoMemberPats[idx] {
			if leaves >= maxLeafChecks {
				return true
			}
			prevO, prevR := len(ownerPats), len(repoPats)
			if rp.ownerPat != "*" {
				ownerPats = append(ownerPats, rp.ownerPat)
			}
			if rp.repoPat != "*" {
				repoPats = append(repoPats, rp.repoPat)
			}
			_, stO := intersectGlobs(ownerPats, segmentOwner)
			switch stO {
			case globBudgetExhausted:
				ownerPats, repoPats = ownerPats[:prevO], repoPats[:prevR]
				return true
			case globMatched:
				_, stR := intersectGlobs(repoPats, segmentRepo)
				switch stR {
				case globBudgetExhausted:
					ownerPats, repoPats = ownerPats[:prevO], repoPats[:prevR]
					return true
				case globMatched:
					if dfs(idx + 1) {
						return true
					}
				}
			}
			ownerPats, repoPats = ownerPats[:prevO], repoPats[:prevR]
		}
		return false
	}
	return dfs(0)
}

func (c *Config) capabilityAnyPairCovered(capability Capability, client, agent, repo string, catalog *grants.Catalog) bool {
	ref := CapabilityRef{Name: capability.Name, Target: repo}
	for _, cp := range capability.Expand(repo, agent) {
		pair, err := grants.ParsePair(cp.Permission, cp.Target, catalog)
		if err != nil {
			continue
		}
		terms := ApprovalPair{
			Pair:       pair,
			AgentName:  agent,
			Client:     client,
			Capability: ref,
		}
		if pair.Permission == secretpolicy.PermTokenRaw {
			terms.MaxRedemptions = 1
		}
		if st := c.CheckPairPolicy(terms, true); st != PairPolicyDenied {
			return true
		}
	}
	return false
}

type repoPatternPair struct {
	ownerPat string
	repoPat  string
}

func splitRepoPattern(pat string) (repoPatternPair, bool) {
	if pat == "" || pat == "*" {
		return repoPatternPair{ownerPat: "*", repoPat: "*"}, true
	}
	o, r, ok := strings.Cut(pat, "/")
	if !ok || o == "" || r == "" {
		return repoPatternPair{}, false
	}
	return repoPatternPair{ownerPat: strings.ToLower(o), repoPat: strings.ToLower(r)}, true
}

func (c *Config) matchingRepoPatternsForMember(capability Capability, cp CapabilityPair, client, agent string, paths []accessPath, catalog *grants.Catalog) ([]repoPatternPair, bool) {
	var out []repoPatternPair
	unverified := false
	add := func(rp repoPatternPair) {
		if !slices.Contains(out, rp) {
			out = append(out, rp)
		}
	}
	for _, p := range paths {
		for _, r := range c.rulesForGroup(p.group) {
			if r.Capability == capability.Name {
				if rp, ok := splitRepoPattern(r.RepoRule.RepoPattern); ok {
					add(rp)
				}
				continue
			}
			if r.Capability != "" || !strings.HasPrefix(r.Permission, githubpolicy.PermissionPrefix) {
				continue
			}
			rp, ok := splitRepoPattern(r.RepoRule.RepoPattern)
			if !ok {
				continue
			}
			o, stO := intersectGlobs([]string{rp.ownerPat}, segmentOwner)
			rn, stR := intersectGlobs([]string{rp.repoPat}, segmentRepo)
			if stO == globBudgetExhausted || stR == globBudgetExhausted {
				unverified = true
				continue
			}
			if stO != globMatched || stR != globMatched {
				continue
			}
			sampleTarget := strings.ReplaceAll(strings.ReplaceAll(cp.Target, RepoPlaceholder, o+"/"+rn), AgentPlaceholder, agent)
			pair, err := grants.ParsePair(cp.Permission, sampleTarget, catalog)
			if err != nil {
				continue
			}
			terms := ApprovalPair{Pair: pair, AgentName: agent, Client: client}
			if r.MatchesApprovalPair(terms) {
				add(rp)
				continue
			}
			if p.entry.None {
				if _, ok := c.standingPair(p.entry, r, terms); ok {
					add(rp)
				}
			}
		}
	}
	return out, unverified
}

// capabilityHasRequestableRepo checks named capability rules directly first
// (so group ordering never hides a covered capability), then searches across
// all {repo}-using members simultaneously using the exact GitHub segment
// automata. It returns CapabilityUnavailable only when no valid target can
// exist; hitting any search limit returns CapabilityUnverified so discovery
// never hides a requestable capability.
func (c *Config) capabilityHasRequestableRepo(capability Capability, client, agent string, signingConfigured bool, paths []accessPath, catalog *grants.Catalog) CapabilityAvailability {
	// First check non-{repo} members: if any is provably unrequestable (e.g.
	// unconfigured signing or missing dynamic {agent} resource), fail fast.
	for _, cp := range capability.Pairs {
		if strings.Contains(cp.Target, RepoPlaceholder) {
			continue
		}
		expanded := strings.ReplaceAll(cp.Target, AgentPlaceholder, agent)
		pair, err := grants.ParsePair(cp.Permission, expanded, catalog)
		if err != nil {
			return CapabilityUnavailable
		}
		if (pair.Permission == sshpolicy.PermSignCommit || pair.Permission == sshpolicy.PermSignTag) && !signingConfigured {
			return CapabilityUnavailable
		}
	}

	// Check named capability rules directly without enumerating per-member
	// combinations so group names and combination caps never hide them.
	sawLimit := false
	for _, p := range paths {
		for _, r := range c.rulesForGroup(p.group) {
			if r.Capability != capability.Name {
				continue
			}
			rp, ok := splitRepoPattern(r.RepoRule.RepoPattern)
			if !ok {
				continue
			}
			o, stO := intersectGlobs([]string{rp.ownerPat}, segmentOwner)
			if stO == globBudgetExhausted {
				sawLimit = true
				continue
			}
			if stO != globMatched {
				continue
			}
			rn, stR := intersectGlobs([]string{rp.repoPat}, segmentRepo)
			if stR == globBudgetExhausted {
				sawLimit = true
				continue
			}
			if stR != globMatched {
				continue
			}
			if c.capabilityRequestableForTarget(capability, client, agent, o+"/"+rn, signingConfigured, catalog) {
				return CapabilityAvailable
			}
		}
	}

	var repoMemberPats [][]repoPatternPair
	for _, cp := range capability.Pairs {
		if !strings.Contains(cp.Target, RepoPlaceholder) {
			continue
		}
		pats, unverified := c.matchingRepoPatternsForMember(capability, cp, client, agent, paths, catalog)
		if unverified {
			sawLimit = true
		}
		if len(pats) == 0 && !unverified {
			return CapabilityUnavailable
		}
		if len(pats) > 0 {
			repoMemberPats = append(repoMemberPats, pats)
		}
	}
	if len(repoMemberPats) == 0 {
		if sawLimit {
			return CapabilityUnverified
		}
		if c.capabilityRequestableForTarget(capability, client, agent, "", signingConfigured, catalog) {
			return CapabilityAvailable
		}
		return CapabilityUnavailable
	}
	// Order members with fewest candidate patterns first to prune early.
	slices.SortFunc(repoMemberPats, func(a, b []repoPatternPair) int {
		return len(a) - len(b)
	})

	const maxLeafChecks = 4096
	leaves := 0
	var ownerPats, repoPats []string
	var dfs func(idx int) bool
	dfs = func(idx int) bool {
		if idx == len(repoMemberPats) {
			leaves++
			if leaves > maxLeafChecks {
				sawLimit = true
				return false
			}
			o, stO := intersectGlobs(ownerPats, segmentOwner)
			if stO == globBudgetExhausted {
				sawLimit = true
				return false
			}
			if stO != globMatched {
				return false
			}
			r, stR := intersectGlobs(repoPats, segmentRepo)
			if stR == globBudgetExhausted {
				sawLimit = true
				return false
			}
			if stR != globMatched {
				return false
			}
			return c.capabilityRequestableForTarget(capability, client, agent, o+"/"+r, signingConfigured, catalog)
		}
		for _, rp := range repoMemberPats[idx] {
			if leaves >= maxLeafChecks {
				sawLimit = true
				return false
			}
			prevO, prevR := len(ownerPats), len(repoPats)
			if rp.ownerPat != "*" {
				ownerPats = append(ownerPats, rp.ownerPat)
			}
			if rp.repoPat != "*" {
				repoPats = append(repoPats, rp.repoPat)
			}
			// Prune only when the partial intersection is proven empty.
			_, stO := intersectGlobs(ownerPats, segmentOwner)
			switch stO {
			case globBudgetExhausted:
				sawLimit = true
			case globMatched:
				_, stR := intersectGlobs(repoPats, segmentRepo)
				switch stR {
				case globBudgetExhausted:
					sawLimit = true
				case globMatched:
					if dfs(idx + 1) {
						return true
					}
				}
			}
			ownerPats = ownerPats[:prevO]
			repoPats = repoPats[:prevR]
		}
		return false
	}
	if dfs(0) {
		return CapabilityAvailable
	}
	if sawLimit {
		return CapabilityUnverified
	}
	return CapabilityUnavailable
}

func validOwnerSegment(s string) bool {
	return s != "" && githubpolicy.ValidOwner(s)
}

func validRepoSegment(s string) bool {
	if s == "" {
		return false
	}
	_, err := githubpolicy.ParseRepoTarget("owner/" + s)
	return err == nil
}

// parseCapabilityRule parses a credential group rule naming capability:
// "<name>" for a capability without {repo}, "<name> [<repo-pattern>]"
// otherwise, where the pattern follows GitHub rule repository patterns
// ("*", "acme/*", "acme/app"; no pattern is "*").
func parseCapabilityRule(raw string, capability Capability, target string) (CredentialRule, error) {
	fail := func(err error) (CredentialRule, error) {
		return CredentialRule{}, &CapabilityError{Reason: CapabilityInvalidRule, Name: capability.Name, Err: err}
	}
	if strings.Contains(target, " ") {
		return fail(errors.New("a capability rule takes at most one repository pattern and no options"))
	}
	rule := CredentialRule{Raw: raw, Permission: capability.Name, Capability: capability.Name}
	if !capability.UsesRepo {
		if target != "" {
			return fail(errors.New("the capability takes no target"))
		}
		return rule, nil
	}
	pattern := "*"
	if target != "" {
		var err error
		if pattern, err = githubpolicy.ValidateRuleRepoPattern(target); err != nil {
			return fail(err)
		}
	}
	rule.Target = target
	rule.RepoRule = githubpolicy.RepoRule{RepoPattern: pattern}
	return rule, nil
}

// capabilityRuleCovers reports whether a rule naming a capability covers
// terms: the pair was requested through that capability, for an agent of a
// client the capability applies to, on a target the rule's pattern
// matches, and the capability as configured now expands to that pair. It
// never covers more than listing the expanded pairs would.
func (c *Config) capabilityRuleCovers(rule CredentialRule, terms ApprovalPair) bool {
	ref := terms.Capability
	if ref.Name != rule.Capability {
		return false
	}
	capability, ok := c.CapabilityFor(ref.Name, terms.Client)
	if !ok {
		return false
	}
	if capability.UsesRepo {
		if ref.Target == "" || rule.RepoRule.RepoPattern != "*" && !grantval.MatchGlobNoSep(rule.RepoRule.RepoPattern, strings.ToLower(ref.Target)) {
			return false
		}
	} else if ref.Target != "" {
		return false
	}
	catalog := c.Catalog()
	for _, p := range capability.Expand(ref.Target, terms.agentName()) {
		if pair, err := grants.ParsePair(p.Permission, p.Target, catalog); err == nil && pair == terms.Pair {
			return true
		}
	}
	return false
}

// Catalog returns the configured resources pairs are validated against.
func (c *Config) Catalog() *grants.Catalog {
	if c.catalog != nil {
		return c.catalog
	}
	return c.buildCatalog()
}

func (c *Config) buildCatalog() *grants.Catalog {
	cat := &grants.Catalog{
		AWSTemplates:     aws.CatalogTemplates(c.AWS),
		CloudflareScopes: cloudflare.CatalogScopes(c.Cloudflare),
		Boxes:            sshpolicy.CatalogBoxes(c.Boxes),
		Secrets:          secretpolicy.CatalogSecrets(c.Secrets),
		HetznerProjects:  hetznerpolicy.CatalogProjects(c.Hetzner),
	}
	for name, secret := range c.Secrets {
		if secret.Raw {
			if cat.RawSecrets == nil {
				cat.RawSecrets = make(map[string]struct{})
			}
			cat.RawSecrets[name] = struct{}{}
		}
	}
	return cat
}
