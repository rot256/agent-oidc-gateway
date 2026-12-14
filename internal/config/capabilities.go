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
// are checked at config load.
const (
	sampleRepo  = "owner/repo"
	sampleAgent = "agent"
)

var reCapabilityName = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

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
	return len(name) <= MaxCapabilityNameLength && reCapabilityName.MatchString(name)
}

// isBuiltinName reports whether name is taken by a built-in permission:
// one the gateway grants, a forbidden OIDC scope, or a built-in gateway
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
	var seen []grants.Pair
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
		if err := grants.ValidateScope(perm, nil); err != nil {
			return Capability{}, &CapabilityError{Reason: CapabilityInvalidPair, Name: name, Index: i, Err: err}
		}
		usesRepo, reason := checkPlaceholders(perm, target)
		if reason != "" {
			return Capability{}, &CapabilityError{Reason: reason, Name: name, Index: i}
		}
		out.UsesRepo = out.UsesRepo || usesRepo
		sample := strings.ReplaceAll(strings.ReplaceAll(target, RepoPlaceholder, sampleRepo), AgentPlaceholder, sampleAgent)
		pair, err := grants.ParsePair(perm, sample, nil)
		if err != nil {
			return Capability{}, &CapabilityError{Reason: CapabilityInvalidPair, Name: name, Index: i, Err: err}
		}
		if slices.Contains(seen, pair) {
			return Capability{}, &CapabilityError{Reason: CapabilityDuplicatePair, Name: name, Index: i}
		}
		seen = append(seen, pair)
		out.Pairs = append(out.Pairs, CapabilityPair{Permission: perm, Target: target})
	}
	return out, nil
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

// VisibleCapabilitiesFor returns the capabilities agents of client see in
// gw caps, sorted by name: those that apply to client and have policy
// coverage for client.
func (c *Config) VisibleCapabilitiesFor(client string) []Capability {
	var out []Capability
	for _, capability := range c.CapabilitiesFor(client) {
		if c.CapabilityVisibleFor(capability, client) {
			out = append(out, capability)
		}
	}
	return out
}

// CapabilityVisibleFor reports whether agents of client can see capability
// in gw caps: the capability applies to client, and at least one access
// mapping for client covers it (either by a capability rule naming it, or
// by permission rules covering every pair it expands to for some target).
func (c *Config) CapabilityVisibleFor(capability Capability, client string) bool {
	if !capability.AppliesTo(client) {
		return false
	}
	paths := c.activeClientPaths(client)
	if len(paths) == 0 {
		return false
	}
	for _, p := range paths {
		for _, r := range c.rulesForGroup(p.group) {
			if r.Capability == capability.Name {
				return true
			}
		}
	}
	return c.capabilityCoveredByPairRules(capability, client, paths)
}

// CapabilityForRequest returns capability for an agent of client requesting
// it with gw add. A capability restricted to other clients, or one for
// which client has neither a capability rule nor any matching pair rule, is
// treated as unknown so the refusal never reveals what other clients have.
func (c *Config) CapabilityForRequest(name, client string) (Capability, bool) {
	capability, ok := c.CapabilityFor(name, client)
	if !ok {
		return Capability{}, false
	}
	if c.CapabilityVisibleFor(capability, client) {
		return capability, true
	}
	paths := c.activeClientPaths(client)
	if len(paths) == 0 {
		return Capability{}, false
	}
	catalog := c.Catalog()
	targets := []string{""}
	if capability.UsesRepo {
		targets = c.candidateReposForPaths(paths)
	}
	for _, repo := range targets {
		for _, cp := range capability.Expand(repo, sampleAgent) {
			if pair, err := grants.ParsePair(cp.Permission, cp.Target, catalog); err == nil &&
				c.pairRuleCoversForClient(pair, sampleAgent, client, paths) {
				return capability, true
			}
		}
	}
	return Capability{}, false
}

func (c *Config) activeClientPaths(client string) []accessPath {
	var out []accessPath
	for _, p := range c.clientPaths(client) {
		if p.entry.None || len(p.entry.Principals) > 0 {
			out = append(out, p)
		}
	}
	return out
}

func (c *Config) pairRuleCoversForClient(pair grants.Pair, agent, client string, paths []accessPath) bool {
	terms := ApprovalPair{
		Pair:      pair,
		AgentName: agent,
		Client:    client,
	}
	if _, ok := c.StandingAccess(terms); ok {
		return true
	}
	for _, p := range paths {
		for _, r := range c.rulesForGroup(p.group) {
			if r.Capability == "" && r.MatchesApprovalPair(terms) {
				return true
			}
		}
	}
	return false
}

func (c *Config) candidateReposForPaths(paths []accessPath) []string {
	var out []string
	add := func(raw string) {
		if target, err := githubpolicy.ParseRepoTarget(raw); err == nil {
			s := target.String()
			if !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	for _, p := range paths {
		for _, r := range c.rulesForGroup(p.group) {
			if r.Capability != "" || !strings.HasPrefix(r.Permission, githubpolicy.PermissionPrefix) {
				continue
			}
			pat := r.RepoRule.RepoPattern
			if pat == "*" || pat == "" {
				add(sampleRepo)
				continue
			}
			add(strings.ReplaceAll(pat, "*", "abc"))
			if strings.Contains(pat, "*") {
				add(strings.ReplaceAll(pat, "*", ""))
			}
		}
	}
	return out
}

func (c *Config) capabilityCoveredByPairRules(capability Capability, client string, paths []accessPath) bool {
	catalog := c.Catalog()
	checkTarget := func(repo string) bool {
		for _, cp := range capability.Expand(repo, sampleAgent) {
			pair, err := grants.ParsePair(cp.Permission, cp.Target, catalog)
			if err != nil {
				return false
			}
			if !c.pairRuleCoversForClient(pair, sampleAgent, client, paths) {
				return false
			}
		}
		return true
	}
	if !capability.UsesRepo {
		return checkTarget("")
	}
	for _, repo := range c.candidateReposForPaths(paths) {
		if checkTarget(repo) {
			return true
		}
	}
	return false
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
