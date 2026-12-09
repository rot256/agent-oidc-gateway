package config

import (
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	// BuiltinPermSessions is the built-in access-list permission controlling
	// access to the sessions page (/) and audit log (/log) (§5.7).
	BuiltinPermSessions = "gateway:sessions"
	// BuiltinPermRevoke is the built-in access-list permission controlling
	// revoking any grant or session and revoking all sessions (§5.7).
	BuiltinPermRevoke = "gateway:revoke"
)

// AccessEntry is one entry under the top-level `access:` map (§5.7).
// In YAML it is "none", a principal list, or a mapping with approvers and a raw cap.
type AccessEntry struct {
	None           bool
	Principals     []string
	MaxRedemptions *int32
}

func (a *AccessEntry) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.MappingNode:
		var entry AccessEntry
		var haveApprovers bool
		for i := 0; i < len(value.Content); i += 2 {
			field, node := value.Content[i].Value, value.Content[i+1]
			switch field {
			case "approvers":
				if haveApprovers {
					return errors.New("duplicate access approvers")
				}
				if node.Kind != yaml.ScalarNode && node.Kind != yaml.SequenceNode {
					return errors.New("access approvers must be \"none\" or a list of principals")
				}
				var approvers AccessEntry
				if err := approvers.UnmarshalYAML(node); err != nil {
					return err
				}
				entry.None, entry.Principals = approvers.None, approvers.Principals
				haveApprovers = true
			case "max_redemptions":
				if entry.MaxRedemptions != nil {
					return errors.New("duplicate access max_redemptions")
				}
				var limit int32
				if node.Kind != yaml.ScalarNode || node.Tag != "!!int" || node.Decode(&limit) != nil || limit <= 0 {
					return errors.New("access max_redemptions must be a positive integer up to 2147483647")
				}
				entry.MaxRedemptions = &limit
			default:
				return fmt.Errorf("unknown access entry field %q", field)
			}
		}
		if !haveApprovers {
			return errors.New("access entry requires approvers")
		}
		*a = entry
		return nil
	case yaml.ScalarNode:
		s := strings.TrimSpace(value.Value)
		if s == "none" {
			*a = AccessEntry{None: true}
			return nil
		}
		return fmt.Errorf("access entry scalar must be \"none\" (got %q)", s)
	case yaml.SequenceNode:
		var principals []string
		if err := value.Decode(&principals); err != nil {
			return fmt.Errorf("decode access principal list: %w", err)
		}
		if len(principals) == 0 {
			return errors.New("access principal list must not be empty")
		}
		out := make([]string, len(principals))
		for i, p := range principals {
			p = strings.TrimSpace(p)
			if err := ValidatePrincipal(p); err != nil {
				return err
			}
			out[i] = p
		}
		*a = AccessEntry{Principals: out}
		return nil
	default:
		return errors.New("access entry must be \"none\" or a list of principals (user:<name> or idp:<group>)")
	}
}

// ValidatePrincipal checks that p has a valid "user:<name>" or "idp:<group>"
// prefix with a non-empty, well-formed suffix (§5.7). Bare names are reserved
// for future gateway-defined groups and are refused here.
func ValidatePrincipal(p string) error {
	if p == "" || !utf8.ValidString(p) {
		return fmt.Errorf("invalid principal %q: must be user:<name> or idp:<group>", p)
	}
	var suffix string
	switch {
	case strings.HasPrefix(p, "user:"):
		suffix = strings.TrimPrefix(p, "user:")
	case strings.HasPrefix(p, "idp:"):
		suffix = strings.TrimPrefix(p, "idp:")
	default:
		return fmt.Errorf("invalid principal %q: must start with \"user:\" or \"idp:\"", p)
	}
	if strings.TrimSpace(suffix) == "" || suffix != strings.TrimSpace(suffix) {
		return fmt.Errorf("invalid principal %q: empty or padded name", p)
	}
	for _, r := range suffix {
		if unicode.IsControl(r) {
			return fmt.Errorf("invalid principal %q: contains control character", p)
		}
	}
	return nil
}

// MatchesPrincipals reports whether the signed-in user (username, groups)
// belongs to at least one principal in principals ("user:<username>" or
// "idp:<group>") (§5.7).
func MatchesPrincipals(principals []string, username string, groups []string) bool {
	if username == "" {
		return false
	}
	for _, p := range principals {
		if u, ok := strings.CutPrefix(p, "user:"); ok {
			if u == username {
				return true
			}
			continue
		}
		if g, ok := strings.CutPrefix(p, "idp:"); ok {
			if slices.Contains(groups, g) {
				return true
			}
		}
	}
	return false
}

// CredentialRule is a parsed pattern from `credential_groups:` (§5.7).
type CredentialRule struct {
	Raw        string
	Permission string
	Target     string
	Cloudflare cloudflare.Rule // cloudflare:<scope> <target>

	githubpolicy.RepoRule        // github:<perm> [target]
	secretpolicy.DestinationRule // token:use [target]
	hetznerpolicy.ProjectRule    // hcloud:<perm> or hetzner:storage:<perm> [target]
}

var forbiddenRulePerms = map[string]struct{}{
	"openid":         {},
	"profile":        {},
	"email":          {},
	"groups":         {},
	"offline_access": {},
}

// RuleWhitespaceError reports disallowed whitespace (anything other than ASCII
// space U+0020) in a credential group rule token.
type RuleWhitespaceError struct {
	Rule  string
	Rune  rune
	Where string
}

func (e *RuleWhitespaceError) Error() string {
	return fmt.Sprintf("invalid credential group rule %q: disallowed whitespace %U (%q) in %s (tokens must be separated by ASCII space U+0020)", e.Rule, e.Rune, e.Rune, e.Where)
}

func checkRuleTokenWhitespace(raw, token, where string) error {
	for _, r := range token {
		if unicode.IsSpace(r) && r != ' ' {
			return &RuleWhitespaceError{Rule: raw, Rune: r, Where: where}
		}
	}
	return nil
}

// ParseCredentialRule strictly parses and validates one entry in a
// `credential_groups:` list (§5.7). Tokens are separated by ASCII spaces
// (U+0020) only; any other whitespace in a permission name, non-ref target, or
// option fails with *RuleWhitespaceError.
func ParseCredentialRule(raw string) (CredentialRule, error) {
	if !utf8.ValidString(raw) {
		return CredentialRule{}, fmt.Errorf("invalid credential group rule %q: invalid UTF-8", raw)
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' })
	if len(fields) == 0 {
		return CredentialRule{}, fmt.Errorf("invalid credential group rule %q: expected \"<permission>\" or \"<permission> <target>\"", raw)
	}
	perm := fields[0]
	if err := checkRuleTokenWhitespace(raw, perm, "permission"); err != nil {
		return CredentialRule{}, err
	}
	var target string
	var opts []string
	if len(fields) >= 2 {
		target = fields[1]
	}
	if len(fields) >= 3 {
		opts = fields[2:]
	}
	if perm == githubpolicy.PermContentsWrite {
		repoPart, _, _ := strings.Cut(target, "@")
		if err := checkRuleTokenWhitespace(raw, repoPart, "target"); err != nil {
			return CredentialRule{}, err
		}
		for _, opt := range opts {
			if err := checkRuleTokenWhitespace(raw, opt, "option"); err != nil {
				return CredentialRule{}, err
			}
		}
	} else {
		if err := checkRuleTokenWhitespace(raw, target, "target"); err != nil {
			return CredentialRule{}, err
		}
		for _, opt := range opts {
			if err := checkRuleTokenWhitespace(raw, opt, "option"); err != nil {
				return CredentialRule{}, err
			}
		}
		for _, r := range raw {
			if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) {
				return CredentialRule{}, fmt.Errorf("invalid credential group rule %q: contains control or format character", raw)
			}
		}
	}
	if !strings.HasPrefix(perm, githubpolicy.PermissionPrefix) && len(fields) > 2 {
		return CredentialRule{}, fmt.Errorf("invalid credential group rule %q: expected \"<permission>\" or \"<permission> <target>\"", raw)
	}

	if _, bad := forbiddenRulePerms[perm]; bad {
		return CredentialRule{}, fmt.Errorf("credential group rule %q uses forbidden OIDC scope %q", raw, perm)
	}

	switch {
	case perm == BuiltinPermSessions || perm == BuiltinPermRevoke:
		if target != "" {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %s does not take a target", raw, perm)
		}
		return CredentialRule{Raw: raw, Permission: perm}, nil

	case perm == sshpolicy.PermSignCommit:
		if err := sshpolicy.ValidateSignRule(target); err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm}, nil

	case strings.HasPrefix(perm, githubpolicy.PermissionPrefix):
		ruleTarget, rr, err := githubpolicy.ParseRule(perm, target, opts)
		if err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm, Target: ruleTarget, RepoRule: rr}, nil

	case aws.IsPermission(perm):
		if err := aws.ValidateRule(target); err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm, Target: target}, nil

	case perm == secretpolicy.PermTokenRaw:
		if _, err := secretpolicy.ParseRawTarget(target, nil); err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm, Target: target}, nil

	case perm == secretpolicy.PermTokenUse:
		ruleTarget, dr := secretpolicy.ParseRule(target)
		return CredentialRule{Raw: raw, Permission: perm, Target: ruleTarget, DestinationRule: dr}, nil

	case cloudflare.IsPermission(perm):
		cf, err := cloudflare.ParseRule(perm, target)
		if err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm, Target: cf.Target, Cloudflare: cf}, nil
	case hetznerpolicy.IsRulePermission(perm):
		ruleTarget, pr, err := hetznerpolicy.ParseRule(perm, target)
		if err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm, Target: ruleTarget, ProjectRule: pr}, nil

	case strings.HasPrefix(perm, sshpolicy.PermissionPrefix):
		if err := sshpolicy.ValidateRule(perm); err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm, Target: target}, nil

	default:
		return CredentialRule{}, fmt.Errorf("credential group rule %q: unknown permission %q", raw, perm)
	}
}

// MatchesPair reports whether pair falls inside this credential group rule (§5.7).
func (r CredentialRule) MatchesPair(pair grants.Pair) bool {
	return r.MatchesApprovalPair(ApprovalPair{Pair: pair})
}

// MatchesApprovalPair reports whether terms fall inside this credential group rule (§5.7).
// A bare github:contents:write or github:* rule without an explicit @<pattern>
// covers any branch (@*) in matching repositories, never tags; narrower branch
// or tag scope is written explicitly with @<pattern> (such as @agent/{agent}/*
// or @tag:v*).
func (r CredentialRule) MatchesApprovalPair(terms ApprovalPair) bool {
	pair := terms.Pair
	switch {
	case aws.IsPermission(r.Permission):
		return aws.IsPermission(pair.Permission) && pair.Target.Kind == grants.TargetAWS &&
			aws.MatchesTarget(r.Target, pair.Target.AWS)

	case r.Permission == sshpolicy.PermSignCommit:
		return pair.Permission == sshpolicy.PermSignCommit

	case strings.HasPrefix(r.Permission, githubpolicy.PermissionPrefix):
		return r.RepoRule.MatchesRepo(r.Permission, terms.agentName(), pair)

	case r.Permission == secretpolicy.PermTokenRaw:
		return pair.Permission == r.Permission && pair.Target.Kind == grants.TargetRawSecret && pair.Target.Secret == r.Target

	case r.Permission == secretpolicy.PermTokenUse:
		return r.DestinationRule.MatchesDestination(r.Target, pair)

	case hetznerpolicy.IsRulePermission(r.Permission):
		return r.ProjectRule.MatchesProject(r.Permission, r.Target, pair)

	case strings.HasPrefix(r.Permission, sshpolicy.PermissionPrefix):
		return sshpolicy.MatchesBox(r.Permission, r.Target, pair)

	case cloudflare.IsPermission(r.Permission):
		return r.Cloudflare.MatchesPair(pair)

	default:
		return false
	}
}

func (c *Config) validateACL() error {
	for _, p := range c.Unlock {
		if err := ValidatePrincipal(strings.TrimSpace(p)); err != nil {
			return fmt.Errorf("config: unlock: %w", err)
		}
	}

	compiled := make(map[string][]CredentialRule, len(c.CredentialGroups))
	groupHasBuiltin := make(map[string]bool, len(c.CredentialGroups))
	groupHasRaw := make(map[string]bool, len(c.CredentialGroups))
	for name, rawRules := range c.CredentialGroups {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" || trimmed != name || strings.ContainsAny(trimmed, " \t\r\n") {
			return fmt.Errorf("config: invalid credential_groups name %q", name)
		}
		if trimmed == BuiltinPermSessions || trimmed == BuiltinPermRevoke {
			return fmt.Errorf("config: credential_groups cannot redefine built-in permission %q", trimmed)
		}
		if len(rawRules) == 0 {
			return fmt.Errorf("config: credential_groups.%s must not be empty", name)
		}
		rules := make([]CredentialRule, 0, len(rawRules))
		for _, raw := range rawRules {
			rule, err := ParseCredentialRule(raw)
			if err != nil {
				return fmt.Errorf("config: credential_groups.%s: %w", name, err)
			}
			if rule.Permission == BuiltinPermSessions || rule.Permission == BuiltinPermRevoke {
				groupHasBuiltin[name] = true
			}
			if rule.Permission == secretpolicy.PermTokenRaw {
				groupHasRaw[name] = true
			}
			rules = append(rules, rule)
		}
		compiled[name] = rules
	}

	for groupName, entry := range c.Access {
		if entry == nil {
			return fmt.Errorf("config: access.%s must not be null", groupName)
		}
		isBuiltin := groupName == BuiltinPermSessions || groupName == BuiltinPermRevoke
		if !isBuiltin {
			if _, ok := compiled[groupName]; !ok {
				return fmt.Errorf("config: access references unknown credential group %q", groupName)
			}
		}
		if entry.MaxRedemptions != nil && (!groupHasRaw[groupName] || isBuiltin || groupHasBuiltin[groupName] || *entry.MaxRedemptions <= 0) {
			return fmt.Errorf("config: access.%s.max_redemptions requires an exact raw rule and no built-in permission", groupName)
		}
		if entry.None {
			if groupHasRaw[groupName] && entry.MaxRedemptions == nil {
				return fmt.Errorf("config: access.%s requires max_redemptions for automatic raw grants", groupName)
			}
			if isBuiltin || groupHasBuiltin[groupName] {
				return fmt.Errorf("config: access.%s cannot be \"none\" for built-in gateway permissions", groupName)
			}
			continue
		}
		if len(entry.Principals) == 0 {
			return fmt.Errorf("config: access.%s must be \"none\" or a non-empty principal list", groupName)
		}
		for _, p := range entry.Principals {
			if err := ValidatePrincipal(p); err != nil {
				return fmt.Errorf("config: access.%s: %w", groupName, err)
			}
		}
	}

	c.compiledGroups = compiled
	return nil
}

func (c *Config) rulesForGroup(groupName string) []CredentialRule {
	if c.compiledGroups != nil {
		return c.compiledGroups[groupName]
	}
	rawRules := c.CredentialGroups[groupName]
	if len(rawRules) == 0 {
		return nil
	}
	out := make([]CredentialRule, 0, len(rawRules))
	for _, raw := range rawRules {
		if r, err := ParseCredentialRule(raw); err == nil {
			out = append(out, r)
		}
	}
	return out
}

// HasBuiltinPermission reports whether (username, groups) is granted a built-in
// gateway permission ("gateway:sessions" or "gateway:revoke") via `access:` (§5.7).
func (c *Config) HasBuiltinPermission(perm, username string, groups []string) bool {
	if username == "" {
		return false
	}
	if entry := c.Access[perm]; entry != nil && !entry.None {
		if MatchesPrincipals(entry.Principals, username, groups) {
			return true
		}
	}
	for groupName, entry := range c.Access {
		if entry == nil || entry.None || groupName == BuiltinPermSessions || groupName == BuiltinPermRevoke {
			continue
		}
		if !MatchesPrincipals(entry.Principals, username, groups) {
			continue
		}
		for _, r := range c.rulesForGroup(groupName) {
			if r.Permission == perm {
				return true
			}
		}
	}
	return false
}

// CanAccessUI reports whether (username, groups) appears in any `access:` list
// (any credential group or built-in gateway permission) (§5.7, §10b).
func (c *Config) CanAccessUI(username string, groups []string) bool {
	if username == "" {
		return false
	}
	for _, entry := range c.Access {
		if entry == nil || entry.None {
			continue
		}
		if MatchesPrincipals(entry.Principals, username, groups) {
			return true
		}
	}
	return false
}

// ForbidsAutoApproval reports whether pair must not use an automatic
// (access: none) authorization path — specifically, an aws:assume template
// with source_ip_from_agent enabled (the default) and no operator source_ips ceiling.
func (c *Config) ForbidsAutoApproval(pair grants.Pair) bool {
	if !aws.IsPermission(pair.Permission) || pair.Target.Kind != grants.TargetAWS {
		return false
	}
	tmpl, ok := c.AWS.Templates[pair.Target.AWS.Template]
	return ok && tmpl.EffectiveSourceIPFromAgent() && len(tmpl.SourceIPs) == 0
}

// ApprovalPair holds the request-specific terms used by access paths.
// MaxRedemptions is zero for an unlimited raw grant, or for non-raw pairs.
// BranchPrefix is the requesting identity's agent/<name>/ prefix, if known.
// AgentName is the requesting identity's bare allocated name used to expand
// `{agent}` in GitHub credential group rules.
type ApprovalPair struct {
	Pair           grants.Pair
	MaxRedemptions int
	BranchPrefix   agentpki.BranchPrefix
	AgentName      string
}

func (a ApprovalPair) agentName() string {
	if a.AgentName != "" {
		return a.AgentName
	}
	if !a.BranchPrefix.IsZero() {
		if rest, ok := strings.CutPrefix(a.BranchPrefix.String(), "agent/"); ok {
			return strings.TrimSuffix(rest, "/")
		}
	}
	return ""
}

func (c *Config) matchesAccess(group string, entry *AccessEntry, terms ApprovalPair) bool {
	if entry == nil || group == BuiltinPermSessions || group == BuiltinPermRevoke {
		return false
	}
	if terms.Pair.Permission == secretpolicy.PermTokenRaw {
		n := terms.MaxRedemptions
		if n < 0 || n > math.MaxInt32 {
			return false
		}
		if entry.MaxRedemptions != nil {
			if n == 0 || n > int(*entry.MaxRedemptions) {
				return false
			}
		} else if entry.None {
			return false
		}
	} else if entry.None && c.ForbidsAutoApproval(terms.Pair) {
		return false
	}
	return slices.ContainsFunc(c.rulesForGroup(group), func(rule CredentialRule) bool {
		return rule.MatchesApprovalPair(terms)
	})
}

// IsAutoApprovedPair checks a pair without a finite raw budget.
func (c *Config) IsAutoApprovedPair(pair grants.Pair) bool {
	return c.IsAutoApproved(ApprovalPair{Pair: pair})
}

// IsAutoApproved reports whether one whole automatic path covers the terms.
func (c *Config) IsAutoApproved(terms ApprovalPair) bool {
	for group, entry := range c.Access {
		if entry != nil && entry.None && c.matchesAccess(group, entry, terms) {
			return true
		}
	}
	return false
}

// ApprovalFreeRules returns the sorted, deduplicated credential rules covered
// by `access: none` groups, without revealing group names or approvers (§5.1a).
func (c *Config) ApprovalFreeRules() []string {
	var out []string
	for groupName, entry := range c.Access {
		if entry == nil || !entry.None || groupName == BuiltinPermSessions || groupName == BuiltinPermRevoke {
			continue
		}
		for _, r := range c.rulesForGroup(groupName) {
			if r.Permission == BuiltinPermSessions || r.Permission == BuiltinPermRevoke || r.Permission == secretpolicy.PermTokenRaw {
				continue
			}
			if aws.IsPermission(r.Permission) {
				if target, err := aws.ParseTarget(r.Target); err == nil {
					if c.ForbidsAutoApproval(grants.Pair{
						Permission: r.Permission,
						Target:     grants.Target{Kind: grants.TargetAWS, AWS: target},
					}) {
						continue
					}
				}
			}
			if r.Target == "" {
				out = append(out, r.Permission)
			} else {
				out = append(out, r.Permission+" "+r.Target)
			}
		}
	}
	if len(out) == 0 {
		return nil
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// CanApprovePair checks a pair without a finite raw budget.
func (c *Config) CanApprovePair(username string, groups []string, pair grants.Pair) bool {
	return c.CanApprove(username, groups, ApprovalPair{Pair: pair})
}

// CanApprove checks the current actor against a complete approval path.
func (c *Config) CanApprove(username string, groups []string, terms ApprovalPair) bool {
	if username == "" {
		return false
	}
	for group, entry := range c.Access {
		if !c.matchesAccess(group, entry, terms) {
			continue
		}
		if entry.None && terms.Pair.Permission != secretpolicy.PermTokenRaw ||
			!entry.None && MatchesPrincipals(entry.Principals, username, groups) {
			return true
		}
	}
	return false
}

// ApprovalPaths describes the matching paths for the review digest. Include
// the raw cap and principals from the same entry so edits cannot swap them.
func (c *Config) ApprovalPaths(terms ApprovalPair) []string {
	var paths []string
	for group, entry := range c.Access {
		if !c.matchesAccess(group, entry, terms) {
			continue
		}
		if terms.Pair.Permission == secretpolicy.PermTokenRaw {
			principals := slices.Clone(entry.Principals)
			slices.Sort(principals)
			var cap int32
			if entry.MaxRedemptions != nil {
				cap = *entry.MaxRedemptions
			}
			paths = append(paths, fmt.Sprintf("%q %t %d %q", group, entry.None, cap, principals))
		} else if entry.None {
			paths = append(paths, "none")
		} else {
			paths = append(paths, entry.Principals...)
		}
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// HasApproverForPairs checks pairs without a finite raw budget.
func (c *Config) HasApproverForPairs(pairs []grants.Pair) bool {
	terms := make([]ApprovalPair, len(pairs))
	for i, pair := range pairs {
		terms[i].Pair = pair
	}
	return c.HasApprover(terms)
}

// HasApprover reports whether one user could approve every pair. Pairs
// covered only by user principals must share a name.
func (c *Config) HasApprover(pairs []ApprovalPair) bool {
	var candidates map[string]bool
	for _, terms := range pairs {
		names := make(map[string]bool)
		groupAccess := false
		for name, entry := range c.Access {
			if !c.matchesAccess(name, entry, terms) {
				continue
			}
			if entry.None {
				if terms.Pair.Permission == secretpolicy.PermTokenRaw {
					continue
				}
				groupAccess = true
				break
			}
			for _, principal := range entry.Principals {
				if name, ok := strings.CutPrefix(principal, "user:"); ok {
					names[name] = true
				} else if strings.HasPrefix(principal, "idp:") {
					groupAccess = true
				}
			}
		}
		if groupAccess {
			continue
		}
		if candidates == nil {
			candidates = names
		} else {
			for name := range candidates {
				if !names[name] {
					delete(candidates, name)
				}
			}
		}
		if len(candidates) == 0 {
			return false
		}
	}
	return len(pairs) > 0
}
