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
// In YAML it is "none", a principal list, a mapping with approvers, a raw
// cap, lifetimes and clients, or a list of such mappings. "none" and a
// principal list are a mapping with only approvers; a single mapping is a
// list of one.
type AccessEntry struct {
	None              bool
	Auto              bool
	Principals        []string
	Decider           string
	AutoMinConfidence *float64
	AutoFallback      AutoFallback
	MaxRedemptions    *int32
	// Lifetimes overrides Baxter-wide default and maximum grant
	// lifetime for the pairs this entry's rules cover.
	Lifetimes LifetimeBounds
	// Clients limits the mapping to agents enrolled with these clients'
	// bootstrap tokens. Empty applies to every client.
	Clients []string
	// Mappings is the list form: each mapping has its own clients,
	// approvers, raw cap and lifetimes. When it is set, the fields above
	// are unset.
	Mappings []AccessEntry
}

// paths returns the entry's mappings: the list form's, or the entry
// itself.
func (a *AccessEntry) paths() []*AccessEntry {
	if a == nil {
		return nil
	}
	if len(a.Mappings) == 0 {
		return []*AccessEntry{a}
	}
	out := make([]*AccessEntry, len(a.Mappings))
	for i := range a.Mappings {
		out[i] = &a.Mappings[i]
	}
	return out
}

// AppliesToClient reports whether the mapping applies to agents of client:
// it names no clients, or names client.
func (a *AccessEntry) AppliesToClient(client string) bool {
	return len(a.Clients) == 0 || slices.Contains(a.Clients, client)
}

// ruleLifetimesPath names an access entry's lifetimes in decoding errors,
// which do not know the entry's group.
const ruleLifetimesPath = "access.<group>.lifetimes"

// AccessEntryReason classifies why a YAML `access:` entry failed decoding.
type AccessEntryReason string

const (
	AccessEntryDuplicateApprovers         AccessEntryReason = "duplicate_approvers"
	AccessEntryInvalidApprovers           AccessEntryReason = "invalid_approvers"
	AccessEntryDuplicateMaxRedemptions    AccessEntryReason = "duplicate_max_redemptions"
	AccessEntryInvalidMaxRedemptions      AccessEntryReason = "invalid_max_redemptions"
	AccessEntryUnknownField               AccessEntryReason = "unknown_field"
	AccessEntryMissingApprovers           AccessEntryReason = "missing_approvers"
	AccessEntryInvalidScalar              AccessEntryReason = "invalid_scalar"
	AccessEntryEmptyPrincipals            AccessEntryReason = "empty_principals"
	AccessEntryInvalidType                AccessEntryReason = "invalid_type"
	AccessEntryDuplicateClients           AccessEntryReason = "duplicate_clients"
	AccessEntryInvalidClients             AccessEntryReason = "invalid_clients"
	AccessEntryMixedList                  AccessEntryReason = "mixed_list"
	AccessEntryDuplicateAuto              AccessEntryReason = "duplicate_auto"
	AccessEntryDuplicateDecider           AccessEntryReason = "duplicate_decider"
	AccessEntryInvalidDecider             AccessEntryReason = "invalid_decider"
	AccessEntryDuplicateAutoMinConfidence AccessEntryReason = "duplicate_auto_min_confidence"
	AccessEntryInvalidAutoMinConfidence   AccessEntryReason = "invalid_auto_min_confidence"
	AccessEntryDuplicateAutoFallback      AccessEntryReason = "duplicate_auto_fallback"
	AccessEntryInvalidAutoFallback        AccessEntryReason = "invalid_auto_fallback"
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
		return `access approvers must be "none", "auto", or a list of principals (and optionally "auto")`
	case AccessEntryDuplicateMaxRedemptions:
		return "duplicate access max-redemptions"
	case AccessEntryInvalidMaxRedemptions:
		return "access max-redemptions must be a positive integer up to 2147483647"
	case AccessEntryUnknownField:
		return fmt.Sprintf("unknown access entry field %q", e.Field)
	case AccessEntryMissingApprovers:
		return "access entry requires approvers"
	case AccessEntryInvalidScalar:
		return fmt.Sprintf("access entry scalar must be \"none\" or \"auto\" (got %q)", e.Value)
	case AccessEntryEmptyPrincipals:
		return "access principal list must not be empty"
	case AccessEntryDuplicateClients:
		return "duplicate access clients"
	case AccessEntryInvalidClients:
		return "access clients must be a non-empty list of client names, each named once"
	case AccessEntryMixedList:
		return "an access list holds either principals or mappings, not both"
	case AccessEntryDuplicateAuto:
		return `duplicate "auto" in access approvers`
	case AccessEntryDuplicateDecider:
		return "duplicate access decider"
	case AccessEntryInvalidDecider:
		return "access decider must be a non-empty decider name"
	case AccessEntryDuplicateAutoMinConfidence:
		return "duplicate access auto-min-confidence"
	case AccessEntryInvalidAutoMinConfidence:
		return "access auto-min-confidence must be a number in (0, 1]"
	case AccessEntryDuplicateAutoFallback:
		return "duplicate access auto-fallback"
	case AccessEntryInvalidAutoFallback:
		return `access auto-fallback must be "escalate" or "refuse"`
	default:
		return `access entry must be "none", "auto", or a list of principals (user:<name> or idp:<group>)`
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

// CredentialRuleReason classifies why a credential-groups rule failed parsing.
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

// CredentialRuleError describes a typed credential-groups rule parsing failure.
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
		return fmt.Sprintf("credential group rule %q: unknown permission %q; a set of pairs is defined under capabilities:", e.Rule, e.Permission)
	default:
		return fmt.Sprintf("invalid credential group rule %q: expected \"<permission>\" or \"<permission> <target>\"", e.Rule)
	}
}

func (e *CredentialRuleError) Unwrap() error { return ErrInvalidCredentialRule }

// ACLReason classifies why `credential-groups` or `access` config validation failed.
type ACLReason string

const (
	ACLInvalidGroupName        ACLReason = "invalid_group_name"
	ACLRedefinesBuiltin        ACLReason = "redefines_builtin"
	ACLEmptyGroup              ACLReason = "empty_group"
	ACLNullAccessEntry         ACLReason = "null_access_entry"
	ACLUnknownGroup            ACLReason = "unknown_group"
	ACLInvalidMaxRedemptions   ACLReason = "invalid_max_redemptions"
	ACLAutoBuiltinDisallowed   ACLReason = "auto_builtin_disallowed"
	ACLEmptyPrincipals         ACLReason = "empty_principals"
	ACLUnknownClient           ACLReason = "unknown_client"
	ACLClientsOnBuiltin        ACLReason = "clients_on_builtin"
	ACLOverlappingMappings     ACLReason = "overlapping_mappings"
	ACLUnknownDecider          ACLReason = "unknown_decider"
	ACLMissingDecider          ACLReason = "missing_decider"
	ACLAutoOptionWithoutAuto   ACLReason = "auto_option_without_auto"
	ACLAutoMinConfidenceNotJev ACLReason = "auto_min_confidence_not_jev"
	ACLInvalidAutoFallback     ACLReason = "invalid_auto_fallback"
)

// ErrInvalidACL is unwrapped by all *ACLError failures.
var ErrInvalidACL = errors.New("invalid ACL configuration")

// ACLError describes a typed ACL configuration validation failure.
type ACLError struct {
	Reason  ACLReason
	Group   string
	Client  string
	Decider string
}

func (e *ACLError) Error() string {
	switch e.Reason {
	case ACLInvalidGroupName:
		return fmt.Sprintf("config: invalid credential-groups name %q: use lowercase letters and digits in hyphen-separated words", e.Group)
	case ACLRedefinesBuiltin:
		return fmt.Sprintf("config: credential-groups cannot redefine built-in permission %q", e.Group)
	case ACLEmptyGroup:
		return fmt.Sprintf("config: credential-groups.%s must not be empty", e.Group)
	case ACLNullAccessEntry:
		return fmt.Sprintf("config: access.%s must not be null", e.Group)
	case ACLUnknownGroup:
		return fmt.Sprintf("config: access references unknown credential group %q", e.Group)
	case ACLInvalidMaxRedemptions:
		return fmt.Sprintf("config: access.%s.max-redemptions requires an exact raw rule and no built-in permission", e.Group)
	case ACLAutoBuiltinDisallowed:
		return fmt.Sprintf("config: access.%s cannot be \"none\" or \"auto\" for built-in Baxter permissions", e.Group)
	case ACLEmptyPrincipals:
		return fmt.Sprintf("config: access.%s must be \"none\", \"auto\", or a non-empty principal list", e.Group)
	case ACLUnknownClient:
		return fmt.Sprintf("config: access.%s names unknown client %q; clients must be configured under clients:", e.Group, e.Client)
	case ACLClientsOnBuiltin:
		return fmt.Sprintf("config: access.%s covers a built-in Baxter permission and takes one mapping without clients", e.Group)
	case ACLOverlappingMappings:
		return fmt.Sprintf("config: access.%s has two mappings for the same clients; merge them into one mapping", e.Group)
	case ACLUnknownDecider:
		return fmt.Sprintf("config: access.%s names unknown decider %q; deciders must be configured under deciders:", e.Group, e.Decider)
	case ACLMissingDecider:
		return fmt.Sprintf("config: access.%s uses \"auto\" approver and requires decider: naming a configured decider", e.Group)
	case ACLAutoOptionWithoutAuto:
		return fmt.Sprintf("config: access.%s sets decider/auto-* options without \"auto\" in approvers", e.Group)
	case ACLAutoMinConfidenceNotJev:
		return fmt.Sprintf("config: access.%s.auto-min-confidence is only supported for deciders with kind: jev", e.Group)
	case ACLInvalidAutoFallback:
		return fmt.Sprintf("config: access.%s.auto-fallback must be %q or %q", e.Group, AutoFallbackEscalate, AutoFallbackRefuse)
	default:
		return ErrInvalidACL.Error()
	}
}

func (e *ACLError) Unwrap() error { return ErrInvalidACL }

func (a *AccessEntry) UnmarshalYAML(value *yaml.Node) error {
	switch value.Kind {
	case yaml.MappingNode:
		var entry AccessEntry
		var haveApprovers, haveLifetimes, haveClients, haveDecider, haveAutoMinConf, haveAutoFallback bool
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
				entry.None, entry.Auto, entry.Principals = approvers.None, approvers.Auto, approvers.Principals
				haveApprovers = true
			case "decider":
				if haveDecider {
					return &AccessEntryError{Reason: AccessEntryDuplicateDecider}
				}
				if node.Kind != yaml.ScalarNode || node.Tag != "!!str" || strings.TrimSpace(node.Value) == "" || node.Value != strings.TrimSpace(node.Value) {
					return &AccessEntryError{Reason: AccessEntryInvalidDecider}
				}
				entry.Decider, haveDecider = node.Value, true
			case "auto-min-confidence":
				if haveAutoMinConf {
					return &AccessEntryError{Reason: AccessEntryDuplicateAutoMinConfidence}
				}
				var conf float64
				if node.Kind != yaml.ScalarNode || (node.Tag != "!!float" && node.Tag != "!!int") || node.Decode(&conf) != nil ||
					math.IsNaN(conf) || math.IsInf(conf, 0) || conf <= 0 || conf > 1 {
					return &AccessEntryError{Reason: AccessEntryInvalidAutoMinConfidence}
				}
				entry.AutoMinConfidence, haveAutoMinConf = &conf, true
			case "auto-fallback":
				if haveAutoFallback {
					return &AccessEntryError{Reason: AccessEntryDuplicateAutoFallback}
				}
				fallback := AutoFallback(node.Value)
				if node.Kind != yaml.ScalarNode || node.Tag != "!!str" || (fallback != AutoFallbackEscalate && fallback != AutoFallbackRefuse) {
					return &AccessEntryError{Reason: AccessEntryInvalidAutoFallback}
				}
				entry.AutoFallback, haveAutoFallback = fallback, true
			case "max-redemptions":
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
			case "clients":
				if haveClients {
					return &AccessEntryError{Reason: AccessEntryDuplicateClients}
				}
				clients, err := decodeClientList(node)
				if err != nil {
					return err
				}
				entry.Clients, haveClients = clients, true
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
		switch s {
		case "none":
			*a = AccessEntry{None: true}
			return nil
		case "auto":
			*a = AccessEntry{Auto: true}
			return nil
		}
		return &AccessEntryError{Reason: AccessEntryInvalidScalar, Value: s}
	case yaml.SequenceNode:
		if len(value.Content) > 0 && value.Content[0].Kind == yaml.MappingNode {
			mappings := make([]AccessEntry, len(value.Content))
			for i, node := range value.Content {
				if node.Kind != yaml.MappingNode {
					return &AccessEntryError{Reason: AccessEntryMixedList}
				}
				if err := mappings[i].UnmarshalYAML(node); err != nil {
					return err
				}
			}
			*a = AccessEntry{Mappings: mappings}
			return nil
		}
		for _, node := range value.Content {
			if node.Kind == yaml.MappingNode {
				return &AccessEntryError{Reason: AccessEntryMixedList}
			}
		}
		var principals []string
		if err := value.Decode(&principals); err != nil {
			return fmt.Errorf("decode access principal list: %w", err)
		}
		if len(principals) == 0 {
			return &AccessEntryError{Reason: AccessEntryEmptyPrincipals}
		}
		var out []string
		var hasAuto bool
		for _, p := range principals {
			p = strings.TrimSpace(p)
			if p == "auto" {
				if hasAuto {
					return &AccessEntryError{Reason: AccessEntryDuplicateAuto}
				}
				hasAuto = true
				continue
			}
			if err := ValidatePrincipal(p); err != nil {
				return err
			}
			out = append(out, p)
		}
		*a = AccessEntry{Auto: hasAuto, Principals: out}
		return nil
	default:
		return &AccessEntryError{Reason: AccessEntryInvalidType}
	}
}

// decodeClientList decodes an access mapping's clients: a non-empty list of
// names, each named once. Whether each is configured is checked with the
// rest of the config.
func decodeClientList(node *yaml.Node) ([]string, error) {
	if node.Kind != yaml.SequenceNode || len(node.Content) == 0 {
		return nil, &AccessEntryError{Reason: AccessEntryInvalidClients}
	}
	out := make([]string, 0, len(node.Content))
	for _, item := range node.Content {
		if item.Kind != yaml.ScalarNode || item.Tag != "!!str" || slices.Contains(out, item.Value) {
			return nil, &AccessEntryError{Reason: AccessEntryInvalidClients}
		}
		out = append(out, item.Value)
	}
	return out, nil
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

// CredentialRule is a parsed pattern from `credential-groups:` (§5.7).
type CredentialRule struct {
	Raw        string
	Permission string
	Target     string
	Cloudflare cloudflare.Rule // cloudflare:<scope> <target>
	// Capability is set on a rule naming a configured capability
	// ("<capability> [repo-pattern]"): Permission is then the
	// capability's name and RepoRule.RepoPattern its {repo} pattern.
	Capability string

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
// `credential-groups:` list (§5.7). Tokens are separated by ASCII spaces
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

	case sshpolicy.IsSignPermission(perm):
		if err := sshpolicy.ValidateSignRule(perm, target); err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm}, nil

	case perm == logpolicy.PermLogs, perm == githubpolicy.PermFull, secretpolicy.IsStoredPermission(perm):
		// Stored secrets are named by random references nobody can know
		// in advance, so a token:redeem or token:delete rule covers every
		// stored secret: it says who may approve sharing one, or with
		// "none" that gw add grants it at once.
		if target != "" || len(opts) != 0 {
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

	case sshpolicy.IsSignPermission(r.Permission):
		return pair.Permission == r.Permission

	case r.Permission == githubpolicy.PermFull:
		return pair.Permission == githubpolicy.PermFull && pair.Target.Kind == grants.TargetNone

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

// accessPath is one mapping of a credential group's access entry.
type accessPath struct {
	group string
	entry *AccessEntry
}

// groupPaths returns every mapping of the credential groups' access
// entries, sorted by group name and in list order. The built-in Baxter
// permissions are left out.
func (c *Config) groupPaths() []accessPath {
	names := make([]string, 0, len(c.Access))
	for name, entry := range c.Access {
		if entry != nil && name != BuiltinPermSessions && name != BuiltinPermRevoke {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	var out []accessPath
	for _, name := range names {
		for _, entry := range c.Access[name].paths() {
			out = append(out, accessPath{group: name, entry: entry})
		}
	}
	return out
}

// clientPaths returns the mappings that apply to agents of client.
func (c *Config) clientPaths(client string) []accessPath {
	var out []accessPath
	for _, p := range c.groupPaths() {
		if p.entry.AppliesToClient(client) {
			out = append(out, p)
		}
	}
	return out
}

func (c *Config) validateACL() error {
	for _, p := range c.Unlock {
		if err := ValidatePrincipal(strings.TrimSpace(p)); err != nil {
			return fmt.Errorf("config: unlock: %w", err)
		}
	}
	if err := c.validateCapabilities(); err != nil {
		return err
	}

	compiled := make(map[string][]CredentialRule, len(c.CredentialGroups))
	groupHasBuiltin := make(map[string]bool, len(c.CredentialGroups))
	groupHasRaw := make(map[string]bool, len(c.CredentialGroups))
	for name, rawRules := range c.CredentialGroups {
		if name == BuiltinPermSessions || name == BuiltinPermRevoke {
			return &ACLError{Reason: ACLRedefinesBuiltin, Group: name}
		}
		if !reKebabName.MatchString(name) {
			return &ACLError{Reason: ACLInvalidGroupName, Group: name}
		}
		if len(rawRules) == 0 {
			return &ACLError{Reason: ACLEmptyGroup, Group: name}
		}
		rules := make([]CredentialRule, 0, len(rawRules))
		for _, raw := range rawRules {
			rule, err := c.parseGroupRule(raw)
			if err != nil {
				return fmt.Errorf("config: credential-groups.%s: %w", name, err)
			}
			if rule.Permission == BuiltinPermSessions || rule.Permission == BuiltinPermRevoke {
				groupHasBuiltin[name] = true
			}
			if rule.Permission == secretpolicy.PermTokenRaw {
				groupHasRaw[name] = true
			} else if rule.Capability != "" {
				if cap, ok := c.capability(rule.Capability); ok && slices.ContainsFunc(cap.Pairs, func(p CapabilityPair) bool {
					return p.Permission == secretpolicy.PermTokenRaw
				}) {
					groupHasRaw[name] = true
				}
			}
			rules = append(rules, rule)
		}
		compiled[name] = rules
	}

	for groupName, group := range c.Access {
		if group == nil {
			return &ACLError{Reason: ACLNullAccessEntry, Group: groupName}
		}
		isBuiltin := groupName == BuiltinPermSessions || groupName == BuiltinPermRevoke
		if !isBuiltin {
			if _, ok := compiled[groupName]; !ok {
				return &ACLError{Reason: ACLUnknownGroup, Group: groupName}
			}
		}
		if (isBuiltin || groupHasBuiltin[groupName]) && (len(group.Mappings) != 0 || len(group.Clients) != 0) {
			return &ACLError{Reason: ACLClientsOnBuiltin, Group: groupName}
		}
		var clientSets []string
		for _, entry := range group.paths() {
			if err := c.validateAccessMapping(groupName, entry, isBuiltin, groupHasRaw[groupName], groupHasBuiltin[groupName]); err != nil {
				return err
			}
			set := slices.Clone(entry.Clients)
			slices.Sort(set)
			key := strings.Join(set, "\x00")
			if slices.Contains(clientSets, key) {
				return &ACLError{Reason: ACLOverlappingMappings, Group: groupName}
			}
			clientSets = append(clientSets, key)
		}
	}

	c.compiledGroups = compiled
	return nil
}

// validateAccessMapping checks one mapping of the access entry of group.
func (c *Config) validateAccessMapping(groupName string, entry *AccessEntry, isBuiltin, hasRaw, hasBuiltin bool) error {
	if entry.MaxRedemptions != nil && (!hasRaw || isBuiltin || hasBuiltin || *entry.MaxRedemptions <= 0) {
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
	for _, client := range entry.Clients {
		if _, ok := c.Clients[client]; !ok {
			return &ACLError{Reason: ACLUnknownClient, Group: groupName, Client: client}
		}
	}
	if entry.None {
		if isBuiltin || hasBuiltin {
			return &ACLError{Reason: ACLAutoBuiltinDisallowed, Group: groupName}
		}
		if entry.Auto || entry.Decider != "" || entry.AutoMinConfidence != nil || entry.AutoFallback != "" {
			return &ACLError{Reason: ACLAutoOptionWithoutAuto, Group: groupName}
		}
		return nil
	}
	if entry.Auto {
		if isBuiltin || hasBuiltin {
			return &ACLError{Reason: ACLAutoBuiltinDisallowed, Group: groupName}
		}
		deciderName, ok := c.resolveDeciderName(entry)
		if !ok {
			if entry.Decider != "" {
				return &ACLError{Reason: ACLUnknownDecider, Group: groupName, Decider: entry.Decider}
			}
			return &ACLError{Reason: ACLMissingDecider, Group: groupName}
		}
		dCfg := c.Deciders[deciderName]
		if entry.AutoMinConfidence != nil {
			conf := *entry.AutoMinConfidence
			if math.IsNaN(conf) || math.IsInf(conf, 0) || conf <= 0 || conf > 1 {
				return &AccessEntryError{Reason: AccessEntryInvalidAutoMinConfidence}
			}
			if dCfg.Kind != DeciderKindJev {
				return &ACLError{Reason: ACLAutoMinConfidenceNotJev, Group: groupName}
			}
		}
		if entry.AutoFallback != "" && entry.AutoFallback != AutoFallbackEscalate && entry.AutoFallback != AutoFallbackRefuse {
			return &ACLError{Reason: ACLInvalidAutoFallback, Group: groupName}
		}
	} else {
		if entry.Decider != "" || entry.AutoMinConfidence != nil || entry.AutoFallback != "" {
			return &ACLError{Reason: ACLAutoOptionWithoutAuto, Group: groupName}
		}
		if len(entry.Principals) == 0 {
			return &ACLError{Reason: ACLEmptyPrincipals, Group: groupName}
		}
	}
	for _, p := range entry.Principals {
		if err := ValidatePrincipal(p); err != nil {
			return fmt.Errorf("config: access.%s: %w", groupName, err)
		}
	}
	return nil
}

func (c *Config) resolveDeciderName(entry *AccessEntry) (string, bool) {
	if entry == nil {
		return "", false
	}
	if entry.Decider != "" {
		_, ok := c.Deciders[entry.Decider]
		return entry.Decider, ok
	}
	if len(c.Deciders) == 1 {
		for name := range c.Deciders {
			return name, true
		}
	}
	return "", false
}

// parseGroupRule parses one credential group rule: a rule naming a
// configured capability, or a permission rule.
func (c *Config) parseGroupRule(raw string) (CredentialRule, error) {
	name, target, _ := strings.Cut(raw, " ")
	if capability, ok := c.capability(name); ok {
		return parseCapabilityRule(raw, capability, target)
	}
	return ParseCredentialRule(raw)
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
		if r, err := c.parseGroupRule(raw); err == nil {
			out = append(out, r)
		}
	}
	return out
}

// HasBuiltinPermission reports whether (username, groups) is granted a built-in
// Baxter permission ("gateway:sessions" or "gateway:revoke") via `access:` (§5.7).
func (c *Config) HasBuiltinPermission(perm, username string, groups []string) bool {
	if username == "" {
		return false
	}
	if entry := c.Access[perm]; entry != nil && !entry.None {
		if MatchesPrincipals(entry.Principals, username, groups) {
			return true
		}
	}
	for _, p := range c.groupPaths() {
		if p.entry.None || !MatchesPrincipals(p.entry.Principals, username, groups) {
			continue
		}
		for _, r := range c.rulesForGroup(p.group) {
			if r.Permission == perm {
				return true
			}
		}
	}
	return false
}

// CanAccessUI reports whether (username, groups) appears in any `access:` list
// (any credential group or built-in Baxter permission) (§5.7, §10b).
func (c *Config) CanAccessUI(username string, groups []string) bool {
	if username == "" {
		return false
	}
	for _, group := range c.Access {
		for _, entry := range group.paths() {
			if !entry.None && MatchesPrincipals(entry.Principals, username, groups) {
				return true
			}
		}
	}
	return false
}

// ApprovalPair holds the request-specific terms used by access paths.
// MaxRedemptions is zero for an unlimited raw grant, or for non-raw pairs.
// BranchPrefix is the requesting identity's agent/<name>/ prefix, if known.
// AgentName is the requesting identity's bare allocated name used to expand
// `{agent}` in GitHub credential group rules. Client is the client the
// requesting identity enrolled with: only access mappings for it apply.
// Capability names the capability the pair was requested through, if any:
// only then can a rule naming that capability cover it.
type ApprovalPair struct {
	Pair           grants.Pair
	MaxRedemptions int
	BranchPrefix   agentpki.BranchPrefix
	AgentName      string
	Client         string
	Capability     CapabilityRef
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

func (c *Config) matchesAccess(p accessPath, terms ApprovalPair) bool {
	entry := p.entry
	if entry == nil || p.group == BuiltinPermSessions || p.group == BuiltinPermRevoke || !entry.AppliesToClient(terms.Client) {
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
	return slices.ContainsFunc(c.rulesForGroup(p.group), func(rule CredentialRule) bool {
		return c.ruleMatches(rule, terms)
	})
}

// ruleMatches reports whether rule covers terms: a capability rule covers a
// pair requested through its capability on a matching target, when the
// capability still expands to that pair; a permission rule covers the pair.
func (c *Config) ruleMatches(rule CredentialRule, terms ApprovalPair) bool {
	if rule.Capability != "" {
		return c.capabilityRuleCovers(rule, terms)
	}
	return rule.MatchesApprovalPair(terms)
}

// PolicyRules returns the permission rules of every access path that
// applies to client, the approval-free mappings and the mappings with
// approvers, in no particular order. A rule on several paths appears once
// per path. Capability rules are left out: they cover a capability as a
// whole, never a pair on its own.
func (c *Config) PolicyRules(client string) []CredentialRule {
	var out []CredentialRule
	for _, p := range c.clientPaths(client) {
		if !p.entry.None && (!p.entry.Auto || !c.intentsAllowed()) && len(p.entry.Principals) == 0 {
			continue
		}
		for _, r := range c.rulesForGroup(p.group) {
			if r.Capability == "" {
				out = append(out, r)
			}
		}
	}
	return out
}

// RawRedemptionCaps returns, descending and without duplicates, the
// max-redemptions configured on the access mappings whose rules cover the
// raw pair in terms, the approval-free mappings when approvalFree is set
// and the mappings with approvers otherwise, so a missing raw secret can be
// named with a budget a configured rule on that path admits.
func (c *Config) RawRedemptionCaps(terms ApprovalPair, approvalFree bool) []int {
	var caps []int
	for _, p := range c.clientPaths(terms.Client) {
		if p.entry.MaxRedemptions == nil || p.entry.None != approvalFree {
			continue
		}
		if slices.ContainsFunc(c.rulesForGroup(p.group), func(rule CredentialRule) bool {
			return c.ruleMatches(rule, terms)
		}) {
			caps = append(caps, int(*p.entry.MaxRedemptions))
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
	for _, p := range c.groupPaths() {
		if p.entry.None && c.matchesAccess(p, terms) {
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

// isStanding reports whether an approval-free rule of mapping entry is
// standing access: every permission it names is eligible
// (grants.StandingEligible), a Hetzner rule names one pair per project for
// some permission it covers, and a raw secret rule has no redemption
// budget. A budget is a term only a request can apply, so a budgeted raw
// rule lets a request be approved at once instead. A capability rule is
// never standing: it covers a request for the capability, and a use names
// a single pair.
func (c *Config) isStanding(entry *AccessEntry, r CredentialRule) bool {
	if r.Capability != "" || rawBudgeted(entry, r) {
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

// rawBudgeted reports whether r is a raw secret rule whose mapping sets a
// redemption budget (max-redemptions).
func rawBudgeted(entry *AccessEntry, r CredentialRule) bool {
	return r.Permission == secretpolicy.PermTokenRaw && entry != nil && entry.MaxRedemptions != nil
}

// standingPair returns what rule r of mapping entry grants as standing
// access for terms. Both the used pair's permission and the granted pair's
// permission must be eligible for standing access (grants.StandingEligible);
// the rule's shape decides the rest.
func (c *Config) standingPair(entry *AccessEntry, r CredentialRule, terms ApprovalPair) (grants.Pair, bool) {
	pair := terms.Pair
	if r.Capability != "" || !grants.StandingEligible(pair.Permission) || rawBudgeted(entry, r) {
		return grants.Pair{}, false
	}
	var standing grants.Pair
	var ok bool
	switch {
	case r.Permission == githubpolicy.PermFull:
		standing, ok = pair, r.MatchesApprovalPair(terms)
	case strings.HasPrefix(r.Permission, githubpolicy.PermissionPrefix):
		standing, ok = r.RepoRule.StandingPair(r.Permission, terms.agentName(), pair)
		// The rule is a ceiling. Materialize only the requested read or ref.
		// Receive-pack admission precedes per-ref checks and needs the pattern.
		if ok && (pair.Permission != githubpolicy.PermContentsWrite || pair.Target.Kind != grants.TargetRepo) {
			standing = pair
		}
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

// standingPaths returns the approval-free mappings that apply to client, in
// group name and list order.
func (c *Config) standingPaths(client string) []accessPath {
	var out []accessPath
	for _, p := range c.clientPaths(client) {
		if p.entry.None {
			out = append(out, p)
		}
	}
	return out
}

// StandingAccess returns the first approval-free rule, in group name and
// rule order, that gives standing access to terms.
func (c *Config) StandingAccess(terms ApprovalPair) (Standing, bool) {
	for _, p := range c.standingPaths(terms.Client) {
		for _, r := range c.rulesForGroup(p.group) {
			if pair, ok := c.standingPair(p.entry, r, terms); ok {
				return Standing{Group: p.group, Rule: r.Raw, Pair: pair}, true
			}
		}
	}
	return Standing{}, false
}

// StandingStillAllowed reports whether the same group and rule still give
// the same standing access to terms, through an approval-free mapping for
// the terms' client.
func (c *Config) StandingStillAllowed(st Standing, terms ApprovalPair) bool {
	for _, p := range c.standingPaths(terms.Client) {
		if p.group != st.Group {
			continue
		}
		for _, r := range c.rulesForGroup(st.Group) {
			if r.Raw != st.Rule {
				continue
			}
			if pair, ok := c.standingPair(p.entry, r, terms); ok && pair == st.Pair {
				return true
			}
		}
	}
	return false
}

// StandingHetzner returns the standing access on one configured Hetzner
// project for agents of client: the pair of each approval-free Hetzner rule
// that names one on the project. A project that is not configured has none.
func (c *Config) StandingHetzner(project, client string) []Standing {
	if _, ok := c.Hetzner.Projects[project]; !ok {
		return nil
	}
	var out []Standing
	for _, p := range c.standingPaths(client) {
		for _, r := range c.rulesForGroup(p.group) {
			if !hetznerpolicy.IsRulePermission(r.Permission) {
				continue
			}
			for _, pair := range r.ProjectRule.StandingPairs(r.Permission, r.Target, project) {
				if grants.StandingEligible(pair.Permission) &&
					!slices.ContainsFunc(out, func(st Standing) bool { return st.Pair == pair }) {
					out = append(out, Standing{Group: p.group, Rule: r.Raw, Pair: pair})
				}
			}
		}
	}
	return out
}

// StandingAWSTargets returns the targets of the approval-free AWS rules for
// agents of client, in group name and rule order.
func (c *Config) StandingAWSTargets(client string) []string {
	var out []string
	for _, p := range c.standingPaths(client) {
		for _, r := range c.rulesForGroup(p.group) {
			if aws.IsPermission(r.Permission) && c.isStanding(p.entry, r) {
				out = append(out, r.Target)
			}
		}
	}
	return out
}

// StandingRepoPatterns returns, sorted and without duplicates, the
// repository patterns of the approval-free GitHub rules that give agents of
// client standing access.
func (c *Config) StandingRepoPatterns(client string) []string {
	var out []string
	for _, p := range c.standingPaths(client) {
		for _, r := range c.rulesForGroup(p.group) {
			if r.Capability == "" && strings.HasPrefix(r.Permission, githubpolicy.PermissionPrefix) && c.isStanding(p.entry, r) {
				out = append(out, r.RepoRule.RepoPattern)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// RuleSummary names a credential rule without its group or approvers.
type RuleSummary struct {
	Permission string `json:"permission"`
	Target     string `json:"target,omitempty"`
}

// StandingRules returns the sorted, deduplicated rules that give agents of
// client standing access, and the other approval-free rules for them,
// whose pairs or capabilities a request grants at once. Group names and
// approvers are not listed (§5.1a). A capability rule is listed with the
// capability's name as its permission.
func (c *Config) StandingRules(client string) (standing, instant []RuleSummary) {
	for _, p := range c.standingPaths(client) {
		for _, r := range c.rulesForGroup(p.group) {
			summary := RuleSummary{Permission: r.Permission, Target: r.Target}
			if c.isStanding(p.entry, r) {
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
	for _, p := range c.groupPaths() {
		if !c.matchesAccess(p, terms) {
			continue
		}
		if p.entry.None && terms.Pair.Permission != secretpolicy.PermTokenRaw ||
			!p.entry.None && MatchesPrincipals(p.entry.Principals, username, groups) {
			return true
		}
	}
	return false
}

// ApprovalPaths describes the matching paths for the review digest. Include
// the raw cap and principals from the same mapping so edits cannot swap them.
func (c *Config) ApprovalPaths(terms ApprovalPair) []string {
	var paths []string
	for _, p := range c.groupPaths() {
		entry := p.entry
		if !c.matchesAccess(p, terms) {
			continue
		}
		if terms.Pair.Permission == secretpolicy.PermTokenRaw {
			principals := slices.Clone(entry.Principals)
			slices.Sort(principals)
			var cap int32
			if entry.MaxRedemptions != nil {
				cap = *entry.MaxRedemptions
			}
			paths = append(paths, fmt.Sprintf("%q %t %d %q", p.group, entry.None, cap, principals))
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
		for _, p := range c.groupPaths() {
			entry := p.entry
			if !c.matchesAccess(p, terms) {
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
