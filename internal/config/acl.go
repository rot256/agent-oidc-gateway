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
	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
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
// In YAML it is "none", a principal list, or a mapping with approvers, a
// raw cap and lifetimes.
type AccessEntry struct {
	None           bool
	Principals     []string
	MaxRedemptions *int32
	// Lifetimes overrides the gateway-wide default and maximum grant
	// lifetime for the pairs this entry's rules cover.
	Lifetimes LifetimeBounds
}

// ruleLifetimesPath names an access entry's lifetimes in decoding errors,
// which do not know the entry's group.
const ruleLifetimesPath = "access.<group>.lifetimes"

// AccessEntryReason classifies why a YAML `access:` entry failed decoding.
type AccessEntryReason string

const (
	AccessEntryDuplicateApprovers      AccessEntryReason = "duplicate_approvers"
	AccessEntryInvalidApprovers        AccessEntryReason = "invalid_approvers"
	AccessEntryDuplicateMaxRedemptions AccessEntryReason = "duplicate_max_redemptions"
	AccessEntryInvalidMaxRedemptions   AccessEntryReason = "invalid_max_redemptions"
	AccessEntryUnknownField            AccessEntryReason = "unknown_field"
	AccessEntryMissingApprovers        AccessEntryReason = "missing_approvers"
	AccessEntryInvalidScalar           AccessEntryReason = "invalid_scalar"
	AccessEntryEmptyPrincipals         AccessEntryReason = "empty_principals"
	AccessEntryInvalidType             AccessEntryReason = "invalid_type"
)

// ErrInvalidAccessEntry is unwrapped by all *AccessEntryError failures.
var ErrInvalidAccessEntry = errors.New("invalid access entry")

// AccessEntryError describes a typed YAML decoding error on an `access:` entry.
type AccessEntryError struct {
	Reason AccessEntryReason
	Field  string
	Value  string
}

func (e *AccessEntryError) Error() string {
	switch e.Reason {
	case AccessEntryDuplicateApprovers:
		return "duplicate access approvers"
	case AccessEntryInvalidApprovers:
		return `access approvers must be "none" or a list of principals`
	case AccessEntryDuplicateMaxRedemptions:
		return "duplicate access max_redemptions"
	case AccessEntryInvalidMaxRedemptions:
		return "access max_redemptions must be a positive integer up to 2147483647"
	case AccessEntryUnknownField:
		return fmt.Sprintf("unknown access entry field %q", e.Field)
	case AccessEntryMissingApprovers:
		return "access entry requires approvers"
	case AccessEntryInvalidScalar:
		return fmt.Sprintf("access entry scalar must be \"none\" (got %q)", e.Value)
	case AccessEntryEmptyPrincipals:
		return "access principal list must not be empty"
	default:
		return `access entry must be "none" or a list of principals (user:<name> or idp:<group>)`
	}
}

func (e *AccessEntryError) Unwrap() error { return ErrInvalidAccessEntry }

// PrincipalReason classifies why an ACL principal string failed validation.
type PrincipalReason string

const (
	PrincipalInvalidUTF8   PrincipalReason = "invalid_utf8"
	PrincipalBadPrefix     PrincipalReason = "bad_prefix"
	PrincipalEmptyOrPadded PrincipalReason = "empty_or_padded"
	PrincipalControlRune   PrincipalReason = "control_rune"
)

// ErrInvalidPrincipal is unwrapped by all *PrincipalError failures.
var ErrInvalidPrincipal = errors.New("invalid principal")

// PrincipalError describes a typed ACL principal validation failure.
type PrincipalError struct {
	Reason PrincipalReason
	Value  string
}

func (e *PrincipalError) Error() string {
	switch e.Reason {
	case PrincipalBadPrefix:
		return fmt.Sprintf("invalid principal %q: must start with \"user:\" or \"idp:\"", e.Value)
	case PrincipalEmptyOrPadded:
		return fmt.Sprintf("invalid principal %q: empty or padded name", e.Value)
	case PrincipalControlRune:
		return fmt.Sprintf("invalid principal %q: contains control character", e.Value)
	default:
		return fmt.Sprintf("invalid principal %q: must be user:<name> or idp:<group>", e.Value)
	}
}

func (e *PrincipalError) Unwrap() error { return ErrInvalidPrincipal }

// CredentialRuleReason classifies why a credential_groups rule failed parsing.
type CredentialRuleReason string

const (
	CredentialRuleInvalidUTF8       CredentialRuleReason = "invalid_utf8"
	CredentialRuleFormat            CredentialRuleReason = "format"
	CredentialRuleControlOrFormat   CredentialRuleReason = "control_or_format"
	CredentialRuleForbiddenScope    CredentialRuleReason = "forbidden_scope"
	CredentialRuleUnexpectedTarget  CredentialRuleReason = "unexpected_target"
	CredentialRuleUnknownPermission CredentialRuleReason = "unknown_permission"
)

// ErrInvalidCredentialRule is unwrapped by *CredentialRuleError and *RuleWhitespaceError.
var ErrInvalidCredentialRule = errors.New("invalid credential group rule")

// CredentialRuleError describes a typed credential_groups rule parsing failure.
type CredentialRuleError struct {
	Reason     CredentialRuleReason
	Rule       string
	Permission string
}

func (e *CredentialRuleError) Error() string {
	switch e.Reason {
	case CredentialRuleInvalidUTF8:
		return fmt.Sprintf("invalid credential group rule %q: invalid UTF-8", e.Rule)
	case CredentialRuleControlOrFormat:
		return fmt.Sprintf("invalid credential group rule %q: contains control or format character", e.Rule)
	case CredentialRuleForbiddenScope:
		return fmt.Sprintf("credential group rule %q uses forbidden OIDC scope %q", e.Rule, e.Permission)
	case CredentialRuleUnexpectedTarget:
		return fmt.Sprintf("credential group rule %q: %s does not take a target", e.Rule, e.Permission)
	case CredentialRuleUnknownPermission:
		return fmt.Sprintf("credential group rule %q: unknown permission %q", e.Rule, e.Permission)
	default:
		return fmt.Sprintf("invalid credential group rule %q: expected \"<permission>\" or \"<permission> <target>\"", e.Rule)
	}
}

func (e *CredentialRuleError) Unwrap() error { return ErrInvalidCredentialRule }

// ACLReason classifies why `credential_groups` or `access` config validation failed.
type ACLReason string

const (
	ACLInvalidGroupName      ACLReason = "invalid_group_name"
	ACLRedefinesBuiltin      ACLReason = "redefines_builtin"
	ACLEmptyGroup            ACLReason = "empty_group"
	ACLNullAccessEntry       ACLReason = "null_access_entry"
	ACLUnknownGroup          ACLReason = "unknown_group"
	ACLInvalidMaxRedemptions ACLReason = "invalid_max_redemptions"
	ACLAutoBuiltinDisallowed ACLReason = "auto_builtin_disallowed"
	ACLAutoApprovalOnly      ACLReason = "auto_approval_only"
	ACLEmptyPrincipals       ACLReason = "empty_principals"
)

// ErrInvalidACL is unwrapped by all *ACLError failures.
var ErrInvalidACL = errors.New("invalid ACL configuration")

// ACLError describes a typed ACL configuration validation failure.
type ACLError struct {
	Reason ACLReason
	Group  string
}

func (e *ACLError) Error() string {
	switch e.Reason {
	case ACLInvalidGroupName:
		return fmt.Sprintf("config: invalid credential_groups name %q", e.Group)
	case ACLRedefinesBuiltin:
		return fmt.Sprintf("config: credential_groups cannot redefine built-in permission %q", e.Group)
	case ACLEmptyGroup:
		return fmt.Sprintf("config: credential_groups.%s must not be empty", e.Group)
	case ACLNullAccessEntry:
		return fmt.Sprintf("config: access.%s must not be null", e.Group)
	case ACLUnknownGroup:
		return fmt.Sprintf("config: access references unknown credential group %q", e.Group)
	case ACLInvalidMaxRedemptions:
		return fmt.Sprintf("config: access.%s.max_redemptions requires an exact raw rule and no built-in permission", e.Group)
	case ACLAutoBuiltinDisallowed:
		return fmt.Sprintf("config: access.%s cannot be \"none\" for built-in gateway permissions", e.Group)
	case ACLAutoApprovalOnly:
		return fmt.Sprintf("config: access.%s cannot be \"none\": token:redeem and token:delete on a stored secret always need a human approver", e.Group)
	case ACLEmptyPrincipals:
		return fmt.Sprintf("config: access.%s must be \"none\" or a non-empty principal list", e.Group)
	default:
		return ErrInvalidACL.Error()
	}
}

func (e *ACLError) Unwrap() error { return ErrInvalidACL }

func (a *AccessEntry) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.MappingNode:
		var entry AccessEntry
		var haveApprovers, haveLifetimes bool
		for i := 0; i < len(value.Content); i += 2 {
			field, node := value.Content[i].Value, value.Content[i+1]
			switch field {
			case "approvers":
				if haveApprovers {
					return &AccessEntryError{Reason: AccessEntryDuplicateApprovers}
				}
				if node.Kind != yaml.ScalarNode && node.Kind != yaml.SequenceNode {
					return &AccessEntryError{Reason: AccessEntryInvalidApprovers}
				}
				var approvers AccessEntry
				if err := approvers.UnmarshalYAML(node); err != nil {
					return err
				}
				entry.None, entry.Principals = approvers.None, approvers.Principals
				haveApprovers = true
			case "max_redemptions":
				if entry.MaxRedemptions != nil {
					return &AccessEntryError{Reason: AccessEntryDuplicateMaxRedemptions}
				}
				var limit int32
				if node.Kind != yaml.ScalarNode || node.Tag != "!!int" || node.Decode(&limit) != nil || limit <= 0 {
					return &AccessEntryError{Reason: AccessEntryInvalidMaxRedemptions}
				}
				entry.MaxRedemptions = &limit
			case "lifetimes":
				if haveLifetimes {
					err := &LifetimesError{Reason: LifetimesDuplicateField, Path: "access.<group>", Field: field}
					return cfgval.Check(err.Error(), err)
				}
				lifetimes, err := decodeRuleLifetimes(node, ruleLifetimesPath)
				if err != nil {
					return cfgval.Check(err.Error(), err)
				}
				entry.Lifetimes, haveLifetimes = lifetimes, true
			default:
				return &AccessEntryError{Reason: AccessEntryUnknownField, Field: field}
			}
		}
		if !haveApprovers {
			return &AccessEntryError{Reason: AccessEntryMissingApprovers}
		}
		*a = entry
		return nil
	case yaml.ScalarNode:
		s := strings.TrimSpace(value.Value)
		if s == "none" {
			*a = AccessEntry{None: true}
			return nil
		}
		return &AccessEntryError{Reason: AccessEntryInvalidScalar, Value: s}
	case yaml.SequenceNode:
		var principals []string
		if err := value.Decode(&principals); err != nil {
			return fmt.Errorf("decode access principal list: %w", err)
		}
		if len(principals) == 0 {
			return &AccessEntryError{Reason: AccessEntryEmptyPrincipals}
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
		return &AccessEntryError{Reason: AccessEntryInvalidType}
	}
}

// ValidatePrincipal checks that p has a valid "user:<name>" or "idp:<group>"
// prefix with a non-empty, well-formed suffix (§5.7). Bare names are reserved
// for future gateway-defined groups and are refused here.
func ValidatePrincipal(p string) error {
	if p == "" || !utf8.ValidString(p) {
		return &PrincipalError{Reason: PrincipalInvalidUTF8, Value: p}
	}
	var suffix string
	switch {
	case strings.HasPrefix(p, "user:"):
		suffix = strings.TrimPrefix(p, "user:")
	case strings.HasPrefix(p, "idp:"):
		suffix = strings.TrimPrefix(p, "idp:")
	default:
		return &PrincipalError{Reason: PrincipalBadPrefix, Value: p}
	}
	if strings.TrimSpace(suffix) == "" || suffix != strings.TrimSpace(suffix) {
		return &PrincipalError{Reason: PrincipalEmptyOrPadded, Value: p}
	}
	for _, r := range suffix {
		if unicode.IsControl(r) {
			return &PrincipalError{Reason: PrincipalControlRune, Value: p}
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

func (e *RuleWhitespaceError) Unwrap() error { return ErrInvalidCredentialRule }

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
		return CredentialRule{}, &CredentialRuleError{Reason: CredentialRuleInvalidUTF8, Rule: raw}
	}
	fields := strings.FieldsFunc(raw, func(r rune) bool { return r == ' ' })
	if len(fields) == 0 {
		return CredentialRule{}, &CredentialRuleError{Reason: CredentialRuleFormat, Rule: raw}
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
				return CredentialRule{}, &CredentialRuleError{Reason: CredentialRuleControlOrFormat, Rule: raw}
			}
		}
	}
	if !strings.HasPrefix(perm, githubpolicy.PermissionPrefix) && len(fields) > 2 {
		return CredentialRule{}, &CredentialRuleError{Reason: CredentialRuleFormat, Rule: raw}
	}

	if _, bad := forbiddenRulePerms[perm]; bad {
		return CredentialRule{}, &CredentialRuleError{Reason: CredentialRuleForbiddenScope, Rule: raw, Permission: perm}
	}

	switch {
	case perm == BuiltinPermSessions || perm == BuiltinPermRevoke:
		if target != "" {
			return CredentialRule{}, &CredentialRuleError{Reason: CredentialRuleUnexpectedTarget, Rule: raw, Permission: perm}
		}
		return CredentialRule{Raw: raw, Permission: perm}, nil

	case perm == sshpolicy.PermSignCommit:
		if err := sshpolicy.ValidateSignRule(target); err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm}, nil

	case perm == logpolicy.PermLogs, secretpolicy.IsStoredPermission(perm):
		// Stored secrets are named by random references nobody can know
		// in advance, so a token:redeem or token:delete rule covers every
		// stored secret: it says who may approve sharing one.
		if target != "" {
			return CredentialRule{}, &CredentialRuleError{Reason: CredentialRuleUnexpectedTarget, Rule: raw, Permission: perm}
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
		return CredentialRule{}, &CredentialRuleError{Reason: CredentialRuleUnknownPermission, Rule: raw, Permission: perm}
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

	case r.Permission == logpolicy.PermLogs:
		return pair.Permission == logpolicy.PermLogs

	case secretpolicy.IsStoredPermission(r.Permission):
		return pair.Permission == r.Permission && pair.Target.Kind == grants.TargetStoredSecret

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
	groupApprovalOnly := make(map[string]bool, len(c.CredentialGroups))
	for name, rawRules := range c.CredentialGroups {
		trimmed := strings.TrimSpace(name)
		if trimmed == "" || trimmed != name || strings.ContainsAny(trimmed, " \t\r\n") {
			return &ACLError{Reason: ACLInvalidGroupName, Group: name}
		}
		if trimmed == BuiltinPermSessions || trimmed == BuiltinPermRevoke {
			return &ACLError{Reason: ACLRedefinesBuiltin, Group: trimmed}
		}
		if len(rawRules) == 0 {
			return &ACLError{Reason: ACLEmptyGroup, Group: name}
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
			if grants.ClassifyStanding(rule.Permission) == grants.StandingApprovalOnly {
				groupApprovalOnly[name] = true
			}
			rules = append(rules, rule)
		}
		compiled[name] = rules
	}

	for groupName, entry := range c.Access {
		if entry == nil {
			return &ACLError{Reason: ACLNullAccessEntry, Group: groupName}
		}
		isBuiltin := groupName == BuiltinPermSessions || groupName == BuiltinPermRevoke
		if !isBuiltin {
			if _, ok := compiled[groupName]; !ok {
				return &ACLError{Reason: ACLUnknownGroup, Group: groupName}
			}
		}
		if entry.MaxRedemptions != nil && (!groupHasRaw[groupName] || isBuiltin || groupHasBuiltin[groupName] || *entry.MaxRedemptions <= 0) {
			return &ACLError{Reason: ACLInvalidMaxRedemptions, Group: groupName}
		}
		if entry.Lifetimes != (LifetimeBounds{}) {
			path := "access." + groupName + ".lifetimes"
			if isBuiltin {
				return &LifetimesError{Reason: LifetimesOnBuiltinPermission, Path: path}
			}
			if err := entry.Lifetimes.validate(path); err != nil {
				return err
			}
		}
		if entry.None {
			if isBuiltin || groupHasBuiltin[groupName] {
				return &ACLError{Reason: ACLAutoBuiltinDisallowed, Group: groupName}
			}
			if groupApprovalOnly[groupName] {
				return &ACLError{Reason: ACLAutoApprovalOnly, Group: groupName}
			}
			continue
		}
		if len(entry.Principals) == 0 {
			return &ACLError{Reason: ACLEmptyPrincipals, Group: groupName}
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
		if entry.MaxRedemptions != nil && (n == 0 || n > int(*entry.MaxRedemptions)) {
			return false
		}
	}
	return slices.ContainsFunc(c.rulesForGroup(group), func(rule CredentialRule) bool {
		return rule.MatchesApprovalPair(terms)
	})
}

// PolicyRules returns the credential rules of every access path, the
// approval-free entries and the entries with approvers, in no particular
// order. A rule on several paths appears once per path.
func (c *Config) PolicyRules() []CredentialRule {
	var out []CredentialRule
	for group, entry := range c.Access {
		if entry == nil || group == BuiltinPermSessions || group == BuiltinPermRevoke ||
			!entry.None && len(entry.Principals) == 0 {
			continue
		}
		out = append(out, c.rulesForGroup(group)...)
	}
	return out
}

// RawRedemptionCaps returns, descending and without duplicates, the
// max_redemptions configured on the access entries whose rules cover the
// raw pair in terms, the approval-free entries when approvalFree is set and
// the entries with approvers otherwise, so a missing raw secret can be
// named with a budget a configured rule on that path admits.
func (c *Config) RawRedemptionCaps(terms ApprovalPair, approvalFree bool) []int {
	var caps []int
	for group, entry := range c.Access {
		if entry == nil || entry.MaxRedemptions == nil || entry.None != approvalFree ||
			group == BuiltinPermSessions || group == BuiltinPermRevoke {
			continue
		}
		if slices.ContainsFunc(c.rulesForGroup(group), func(rule CredentialRule) bool {
			return rule.MatchesApprovalPair(terms)
		}) {
			caps = append(caps, int(*entry.MaxRedemptions))
		}
	}
	slices.Sort(caps)
	caps = slices.Compact(caps)
	slices.Reverse(caps)
	return caps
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

// Standing is an approval-free rule that gives an identity access to a pair
// at use time, without a request or grant (§5.1a).
type Standing struct {
	Group string      // access group whose approvers are "none"
	Rule  string      // the credential rule text
	Pair  grants.Pair // what the rule grants for this use; covers the used pair
}

// isStanding reports whether an approval-free rule in group is standing
// access: every permission it names is eligible (grants.StandingEligible),
// a Hetzner rule names one pair per project for some permission it covers,
// and a raw secret rule has no redemption budget. A budget is a term only a
// request can apply, so a budgeted raw rule lets a request be approved at
// once instead.
func (c *Config) isStanding(group string, r CredentialRule) bool {
	if c.rawBudgeted(group, r) {
		return false
	}
	if hetznerpolicy.IsRulePermission(r.Permission) {
		return r.ProjectRule.HasStandingPairs(r.Permission)
	}
	perms := []string{r.Permission}
	if strings.HasPrefix(r.Permission, githubpolicy.PermissionPrefix) {
		perms = githubpolicy.RulePermissions(r.Permission)
	}
	for _, perm := range perms {
		if !grants.StandingEligible(perm) {
			return false
		}
	}
	return true
}

// rawBudgeted reports whether r is a raw secret rule whose group sets a
// redemption budget (max_redemptions).
func (c *Config) rawBudgeted(group string, r CredentialRule) bool {
	entry := c.Access[group]
	return r.Permission == secretpolicy.PermTokenRaw && entry != nil && entry.MaxRedemptions != nil
}

// standingPair returns what rule r in group grants as standing access for
// terms. Both the used pair's permission and the granted pair's permission
// must be eligible for standing access (grants.StandingEligible); the
// rule's shape decides the rest.
func (c *Config) standingPair(group string, r CredentialRule, terms ApprovalPair) (grants.Pair, bool) {
	pair := terms.Pair
	if !grants.StandingEligible(pair.Permission) || c.rawBudgeted(group, r) {
		return grants.Pair{}, false
	}
	var standing grants.Pair
	var ok bool
	switch {
	case strings.HasPrefix(r.Permission, githubpolicy.PermissionPrefix):
		standing, ok = r.RepoRule.StandingPair(r.Permission, terms.agentName(), pair)
	case hetznerpolicy.IsRulePermission(r.Permission):
		for _, candidate := range r.ProjectRule.StandingPairs(r.Permission, r.Target, pair.Target.Project) {
			if grants.Covers(candidate, pair) {
				standing, ok = candidate, true
				break
			}
		}
	default:
		standing, ok = pair, r.MatchesApprovalPair(terms)
	}
	if !ok || !grants.StandingEligible(standing.Permission) {
		return grants.Pair{}, false
	}
	return standing, true
}

// standingGroups returns the approval-free credential groups in name order.
func (c *Config) standingGroups() []string {
	var names []string
	for name, entry := range c.Access {
		if entry != nil && entry.None && name != BuiltinPermSessions && name != BuiltinPermRevoke {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// StandingAccess returns the first approval-free rule, in group name and
// rule order, that gives standing access to terms.
func (c *Config) StandingAccess(terms ApprovalPair) (Standing, bool) {
	for _, group := range c.standingGroups() {
		for _, r := range c.rulesForGroup(group) {
			if pair, ok := c.standingPair(group, r, terms); ok {
				return Standing{Group: group, Rule: r.Raw, Pair: pair}, true
			}
		}
	}
	return Standing{}, false
}

// StandingStillAllowed reports whether the same group and rule still give
// the same standing access to terms.
func (c *Config) StandingStillAllowed(st Standing, terms ApprovalPair) bool {
	if entry := c.Access[st.Group]; entry == nil || !entry.None {
		return false
	}
	for _, r := range c.rulesForGroup(st.Group) {
		if r.Raw != st.Rule {
			continue
		}
		if pair, ok := c.standingPair(st.Group, r, terms); ok && pair == st.Pair {
			return true
		}
	}
	return false
}

// StandingHetzner returns the standing access on one configured Hetzner
// project: the pair of each approval-free Hetzner rule that names one on the
// project. A project that is not configured has none.
func (c *Config) StandingHetzner(project string) []Standing {
	if _, ok := c.Hetzner.Projects[project]; !ok {
		return nil
	}
	var out []Standing
	for _, group := range c.standingGroups() {
		for _, r := range c.rulesForGroup(group) {
			if !hetznerpolicy.IsRulePermission(r.Permission) {
				continue
			}
			for _, pair := range r.ProjectRule.StandingPairs(r.Permission, r.Target, project) {
				if grants.StandingEligible(pair.Permission) &&
					!slices.ContainsFunc(out, func(st Standing) bool { return st.Pair == pair }) {
					out = append(out, Standing{Group: group, Rule: r.Raw, Pair: pair})
				}
			}
		}
	}
	return out
}

// StandingAWSTargets returns the targets of the approval-free AWS rules, in
// group name and rule order.
func (c *Config) StandingAWSTargets() []string {
	var out []string
	for _, group := range c.standingGroups() {
		for _, r := range c.rulesForGroup(group) {
			if aws.IsPermission(r.Permission) && c.isStanding(group, r) {
				out = append(out, r.Target)
			}
		}
	}
	return out
}

// RuleSummary names a credential rule without its group or approvers.
type RuleSummary struct {
	Permission string `json:"permission"`
	Target     string `json:"target,omitempty"`
}

// StandingRules returns the sorted, deduplicated rules that give standing
// access, and the other approval-free rules, whose pairs a request grants
// at once. Group names and approvers are not listed (§5.1a).
func (c *Config) StandingRules() (standing, instant []RuleSummary) {
	for _, group := range c.standingGroups() {
		for _, r := range c.rulesForGroup(group) {
			summary := RuleSummary{Permission: r.Permission, Target: r.Target}
			if c.isStanding(group, r) {
				standing = append(standing, summary)
			} else {
				instant = append(instant, summary)
			}
		}
	}
	order := func(a, b RuleSummary) int {
		if n := strings.Compare(a.Permission, b.Permission); n != 0 {
			return n
		}
		return strings.Compare(a.Target, b.Target)
	}
	slices.SortFunc(standing, order)
	slices.SortFunc(instant, order)
	return slices.Compact(standing), slices.Compact(instant)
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
