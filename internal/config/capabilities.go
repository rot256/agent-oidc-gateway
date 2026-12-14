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
	cat := c.catalog
	var seen [][3]grants.Pair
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
		key, err := parseCapabilityTemplateKey(perm, target, cat)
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

// VisibleCapabilitiesFor returns the capabilities an agent of client with
// agentName sees in gw caps, sorted by name: those that apply to client
// and can actually be requested by that agent (every expanded pair is
// allowed for some target and the manual subset shares a batch approver).
func (c *Config) VisibleCapabilitiesFor(client, agentName string) []Capability {
	var out []Capability
	for _, capability := range c.CapabilitiesFor(client) {
		if c.CapabilityVisibleFor(capability, client, agentName) {
			out = append(out, capability)
		}
	}
	return out
}

// CapabilityVisibleFor reports whether an agent of client with agentName
// can request capability for at least one target: every expanded pair is
// allowed (auto-approved or manually approvable) and any manual pairs
// share at least one common approver.
func (c *Config) CapabilityVisibleFor(capability Capability, client, agentName string) bool {
	if !capability.AppliesTo(client) {
		return false
	}
	paths := c.activeClientPaths(client)
	if len(paths) == 0 {
		return false
	}
	agent := effectiveAgentName(agentName)
	catalog := c.Catalog()
	checkTarget := func(repo string) bool {
		return c.capabilityRequestableForTarget(capability, client, agent, repo, catalog)
	}
	if !capability.UsesRepo {
		return checkTarget("")
	}
	for _, repo := range c.candidateReposForCapability(capability, paths) {
		if checkTarget(repo) {
			return true
		}
	}
	return false
}

// CapabilityForRequest returns capability for an agent of client with
// agentName requesting it with rawTarget via gw add. A capability
// restricted to other clients, or one for which the agent has neither a
// usable target nor any matching pair for the supplied or candidate
// targets, is treated as unknown so the refusal never reveals what other
// clients have.
func (c *Config) CapabilityForRequest(name, client, agentName, rawTarget string) (Capability, bool) {
	capability, ok := c.CapabilityFor(name, client)
	if !ok {
		return Capability{}, false
	}
	if c.CapabilityVisibleFor(capability, client, agentName) {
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
	targets := []string{""}
	if capability.UsesRepo {
		targets = c.candidateReposForCapability(capability, paths)
	}
	for _, repo := range targets {
		if c.capabilityAnyPairCovered(capability, client, agent, repo, catalog) {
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
		if p.entry.None || len(p.entry.Principals) > 0 {
			out = append(out, p)
		}
	}
	return out
}

func (c *Config) capabilityRequestableForTarget(capability Capability, client, agent, repo string, catalog *grants.Catalog) bool {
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
		if c.IsAutoApproved(terms) {
			continue
		}
		if len(c.ApprovalPaths(terms)) == 0 {
			return false
		}
		manual = append(manual, terms)
	}
	if len(seen) == 0 {
		return false
	}
	if len(manual) > 0 && !c.HasApprover(manual) {
		return false
	}
	return true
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
		if c.IsAutoApproved(terms) || len(c.ApprovalPaths(terms)) > 0 {
			return true
		}
	}
	return false
}

// candidateReposForCapability computes candidate OWNER/REPO witnesses from
// active rules for client (both capability rules naming capability and
// GitHub permission rules), including pairwise intersections of wildcard
// owner and repo patterns so split rules like "acme/*" and "*/app" yield
// a common matching repository.
func (c *Config) candidateReposForCapability(capability Capability, paths []accessPath) []string {
	var exact []string
	var ownerPats, repoPats []string
	addUnique := func(dst *[]string, s string) {
		if s != "" && !slices.Contains(*dst, s) {
			*dst = append(*dst, s)
		}
	}
	addExact := func(raw string) {
		if target, err := githubpolicy.ParseRepoTarget(raw); err == nil {
			addUnique(&exact, target.String())
		}
	}
	for _, p := range paths {
		for _, r := range c.rulesForGroup(p.group) {
			var pat string
			switch {
			case r.Capability == capability.Name:
				pat = r.RepoRule.RepoPattern
			case r.Capability == "" && strings.HasPrefix(r.Permission, githubpolicy.PermissionPrefix):
				pat = r.RepoRule.RepoPattern
			default:
				continue
			}
			if pat == "*" || pat == "" {
				addUnique(&ownerPats, "*")
				addUnique(&repoPats, "*")
				continue
			}
			ownerPat, repoPat, ok := strings.Cut(pat, "/")
			if !ok {
				continue
			}
			if !strings.Contains(ownerPat, "*") && !strings.Contains(repoPat, "*") {
				addExact(ownerPat + "/" + repoPat)
				continue
			}
			addUnique(&ownerPats, ownerPat)
			addUnique(&repoPats, repoPat)
		}
	}
	owners := candidateGlobWitnesses(ownerPats, "owner", validOwnerSegment)
	repos := candidateGlobWitnesses(repoPats, "repo", validRepoSegment)
	out := slices.Clone(exact)
	for _, o := range owners {
		for _, r := range repos {
			addUnique(&out, o+"/"+r)
		}
	}
	return out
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

func candidateGlobWitnesses(pats []string, fallback string, valid func(string) bool) []string {
	var out []string
	add := func(s string) {
		if valid(s) && !slices.Contains(out, s) {
			out = append(out, s)
		}
	}
	for _, p := range pats {
		if p == "*" {
			add(fallback)
			continue
		}
		if !strings.Contains(p, "*") {
			add(p)
			continue
		}
		add(strings.ReplaceAll(p, "*", ""))
		add(strings.ReplaceAll(p, "*", "a"))
	}
	// Pairwise glob intersections handle patterns like "foo*" and "*bar".
	for i := range pats {
		if !strings.Contains(pats[i], "*") || pats[i] == "*" {
			continue
		}
		for j := i + 1; j < len(pats); j++ {
			if !strings.Contains(pats[j], "*") || pats[j] == "*" {
				continue
			}
			if w, ok := intersectTwoGlobs(pats[i], pats[j], valid); ok {
				add(w)
			}
		}
	}
	// Multi-wildcard heuristic: concatenate literal parts of all non-trivial
	// wildcard patterns in case three or more patterns constrain one segment.
	var parts []string
	for _, p := range pats {
		if strings.Contains(p, "*") && p != "*" {
			for seg := range strings.SplitSeq(p, "*") {
				if seg != "" && !slices.Contains(parts, seg) {
					parts = append(parts, seg)
				}
			}
		}
	}
	if len(parts) > 1 {
		add(strings.Join(parts, ""))
	}
	return out
}

// intersectTwoGlobs finds a short string matching both glob patterns p1
// and p2 (where '*' matches any sequence of zero or more characters) that
// satisfies valid, using BFS over the product NFA state space.
func intersectTwoGlobs(p1, p2 string, valid func(string) bool) (string, bool) {
	// Collect candidate alphabet characters from both patterns plus 'a'.
	var alpha []byte
	addChar := func(b byte) {
		if !slices.Contains(alpha, b) {
			alpha = append(alpha, b)
		}
	}
	addChar('a')
	for i := range len(p1) {
		if p1[i] != '*' {
			addChar(p1[i])
		}
	}
	for i := range len(p2) {
		if p2[i] != '*' {
			addChar(p2[i])
		}
	}
	type state struct{ i, j int }
	type node struct {
		st state
		s  string
	}
	advanceStars := func(st state) []state {
		var res []state
		var walk func(state)
		walk = func(cur state) {
			if slices.Contains(res, cur) {
				return
			}
			res = append(res, cur)
			if cur.i < len(p1) && p1[cur.i] == '*' {
				walk(state{cur.i + 1, cur.j})
			}
			if cur.j < len(p2) && p2[cur.j] == '*' {
				walk(state{cur.i, cur.j + 1})
			}
		}
		walk(st)
		return res
	}
	visited := make(map[state]bool)
	var queue []node
	for _, st := range advanceStars(state{0, 0}) {
		visited[st] = true
		queue = append(queue, node{st: st})
	}
	const maxSteps = 2048
	for steps := 0; len(queue) > 0 && steps < maxSteps; steps++ {
		cur := queue[0]
		queue = queue[1:]
		if cur.st.i == len(p1) && cur.st.j == len(p2) && valid(cur.s) {
			return cur.s, true
		}
		if len(cur.s) >= 64 {
			continue
		}
		for _, ch := range alpha {
			var nextI []int
			if cur.st.i < len(p1) {
				if p1[cur.st.i] == '*' {
					nextI = append(nextI, cur.st.i)
				} else if p1[cur.st.i] == ch {
					nextI = append(nextI, cur.st.i+1)
				}
			}
			var nextJ []int
			if cur.st.j < len(p2) {
				if p2[cur.st.j] == '*' {
					nextJ = append(nextJ, cur.st.j)
				} else if p2[cur.st.j] == ch {
					nextJ = append(nextJ, cur.st.j+1)
				}
			}
			for _, ni := range nextI {
				for _, nj := range nextJ {
					for _, ns := range advanceStars(state{ni, nj}) {
						if !visited[ns] {
							visited[ns] = true
							queue = append(queue, node{st: ns, s: cur.s + string(ch)})
						}
					}
				}
			}
		}
	}
	return "", false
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
