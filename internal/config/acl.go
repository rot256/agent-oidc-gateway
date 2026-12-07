package config

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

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
// In YAML it is either the scalar "none" (auto-granted without human approval)
// or a non-empty list of principals ("user:<name>" or "idp:<group>").
type AccessEntry struct {
	None       bool
	Principals []string
}

func (a *AccessEntry) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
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

// ParseCredentialRule strictly parses and validates one entry in a
// `credential_groups:` list (§5.7).
func ParseCredentialRule(raw string) (CredentialRule, error) {
	if !utf8.ValidString(raw) {
		return CredentialRule{}, fmt.Errorf("invalid credential group rule %q: invalid UTF-8", raw)
	}
	for _, r := range raw {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) || unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) {
			return CredentialRule{}, fmt.Errorf("invalid credential group rule %q: contains control or format character", raw)
		}
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 || len(fields) > 2 {
		return CredentialRule{}, fmt.Errorf("invalid credential group rule %q: expected \"<permission>\" or \"<permission> <target>\"", raw)
	}
	perm := fields[0]
	var target string
	if len(fields) == 2 {
		target = fields[1]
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
		ruleTarget, rr, err := githubpolicy.ParseRule(perm, target)
		if err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm, Target: ruleTarget, RepoRule: rr}, nil

	case aws.IsPermission(perm):
		if err := aws.ValidateRule(target); err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm, Target: target}, nil

	case secretpolicy.IsPermission(perm):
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
	switch {
	case aws.IsPermission(r.Permission):
		return aws.IsPermission(pair.Permission) && pair.Target.Kind == grants.TargetAWS &&
			aws.MatchesTarget(r.Target, pair.Target.AWS)

	case r.Permission == sshpolicy.PermSignCommit:
		return pair.Permission == sshpolicy.PermSignCommit

	case strings.HasPrefix(r.Permission, githubpolicy.PermissionPrefix):
		return r.RepoRule.MatchesRepo(r.Permission, r.Target, pair)

	case secretpolicy.IsPermission(r.Permission):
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
		if entry.None {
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
// with source_ip_from_agent enabled and no operator source_ips ceiling.
func (c *Config) ForbidsAutoApproval(pair grants.Pair) bool {
	if !aws.IsPermission(pair.Permission) || pair.Target.Kind != grants.TargetAWS {
		return false
	}
	tmpl, ok := c.AWS.Templates[pair.Target.AWS.Template]
	return ok && tmpl.SourceIPFromAgent && len(tmpl.SourceIPs) == 0
}

// IsAutoApprovedPair reports whether pair falls inside any credential group
// whose `access:` entry is "none" (§5.7).
func (c *Config) IsAutoApprovedPair(pair grants.Pair) bool {
	if c.ForbidsAutoApproval(pair) {
		return false
	}
	for groupName, entry := range c.Access {
		if entry == nil || !entry.None {
			continue
		}
		for _, r := range c.rulesForGroup(groupName) {
			if r.MatchesPair(pair) {
				return true
			}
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
			if r.Permission == BuiltinPermSessions || r.Permission == BuiltinPermRevoke {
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

// CanApprovePair reports whether (username, groups) may approve pair according
// to `credential_groups:` and `access:` (§5.7). Deny-by-default.
func (c *Config) CanApprovePair(username string, groups []string, pair grants.Pair) bool {
	if username == "" {
		return false
	}
	forbidAuto := c.ForbidsAutoApproval(pair)
	for groupName, entry := range c.Access {
		if entry == nil || groupName == BuiltinPermSessions || groupName == BuiltinPermRevoke {
			continue
		}
		if entry.None && forbidAuto {
			continue
		}
		if !entry.None && !MatchesPrincipals(entry.Principals, username, groups) {
			continue
		}
		for _, r := range c.rulesForGroup(groupName) {
			if r.MatchesPair(pair) {
				return true
			}
		}
	}
	return false
}

// ApprovalPrincipals returns the effective approval rules for one pair.
// The "none" entry represents an approval-free rule.
func (c *Config) ApprovalPrincipals(pair grants.Pair) []string {
	var principals []string
	for group, entry := range c.Access {
		if entry == nil || group == BuiltinPermSessions || group == BuiltinPermRevoke ||
			!slices.ContainsFunc(c.rulesForGroup(group), func(rule CredentialRule) bool { return rule.MatchesPair(pair) }) {
			continue
		}
		if entry.None {
			if !c.ForbidsAutoApproval(pair) {
				principals = append(principals, "none")
			}
		} else {
			principals = append(principals, entry.Principals...)
		}
	}
	slices.Sort(principals)
	return slices.Compact(principals)
}

// HasApproverForPairs reports whether the ACL could authorize one user
// to approve every pair. A group can supply access independently of the
// user's name; pairs covered only by user principals must share a name.
func (c *Config) HasApproverForPairs(pairs []grants.Pair) bool {
	var candidates map[string]bool
	for _, pair := range pairs {
		forbidAuto := c.ForbidsAutoApproval(pair)
		names := make(map[string]bool)
		groupAccess := false
		for name, entry := range c.Access {
			if entry == nil || !slices.ContainsFunc(c.rulesForGroup(name), func(rule CredentialRule) bool {
				return rule.MatchesPair(pair)
			}) {
				continue
			}
			if entry.None {
				if forbidAuto {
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
