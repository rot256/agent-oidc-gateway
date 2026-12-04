package config

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"go.yaml.in/yaml/v3"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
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
	Raw             string
	Permission      string
	Target          string
	RepoPattern     string // lowercased owner/repo pattern (github:*)
	BranchPattern   string // case-preserved branch pattern (github:* with '@')
	HasBranch       bool
	PRPattern       string // PR number pattern (github:* with '#')
	HasPR           bool
	SecretPattern   string // secret name pattern (token:use)
	OriginPattern   string // canonical https:// origin pattern (token:use)
	HasOrigin       bool
	Cloudflare      cloudflare.Rule // cloudflare:<scope> <target>
	ProjectPattern  string          // Hetzner project name pattern (hcloud:*)
	LabelKeyPattern string          // Hetzner label key pattern (hcloud:* with '[k=v]')
	LabelValPattern string          // Hetzner label value pattern (hcloud:* with '[k=v]')
	HasLabel        bool
	ZonePattern     string // lowercased DNS zone pattern (hcloud:dns)
	RecordPattern   string // lowercased DNS record-name pattern (hcloud:dns)
	HasZone         bool
	HasRecord       bool
}

var validHCloudRulePerms = map[string]struct{}{
	"hcloud:*":         {},
	"hcloud:read":      {},
	"hcloud:write":     {},
	"hcloud:dangerous": {},
	"hcloud:dns":       {},
}

var validHetznerStorageRulePerms = map[string]struct{}{
	"hetzner:storage:*":         {},
	"hetzner:storage:read":      {},
	"hetzner:storage:write":     {},
	"hetzner:storage:dangerous": {},
}

var validGitHubRulePerms = map[string]struct{}{
	"github:*":        {},
	"github:read":     {},
	"github:write":    {},
	"github:pr":       {},
	"github:comment":  {},
	"github:merge":    {},
	"github:ci-rerun": {},
	"github:issue":    {},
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

	case perm == grants.PermSignCommit:
		if target != "" {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: sign:commit does not take a target", raw)
		}
		return CredentialRule{Raw: raw, Permission: perm}, nil

	case strings.HasPrefix(perm, "github:"):
		if _, ok := validGitHubRulePerms[perm]; !ok {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: unknown github permission %q", raw, perm)
		}
		return parseGitHubCredentialRule(raw, perm, target)

	case perm == aws.Permission:
		if _, err := aws.ParseTarget(target); err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm, Target: target}, nil

	case perm == grants.PermTokenUse:
		return parseTokenUseCredentialRule(raw, perm, target)

	case cloudflare.IsPermission(perm):
		cf, err := cloudflare.ParseRule(perm, target)
		if err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm, Target: cf.Target, Cloudflare: cf}, nil
	case strings.HasPrefix(perm, "hcloud:"):
		if _, ok := validHCloudRulePerms[perm]; !ok {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: unknown hcloud permission %q", raw, perm)
		}
		return parseHCloudCredentialRule(raw, perm, target)

	case strings.HasPrefix(perm, "hetzner:storage:"):
		if _, ok := validHetznerStorageRulePerms[perm]; !ok {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: unknown hetzner:storage permission %q", raw, perm)
		}
		return parseHCloudCredentialRule(raw, perm, target)

	case strings.HasPrefix(perm, "ssh:"):
		if err := validateSSHRulePerm(perm); err != nil {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %w", raw, err)
		}
		return CredentialRule{Raw: raw, Permission: perm, Target: target}, nil

	default:
		return CredentialRule{}, fmt.Errorf("credential group rule %q: unknown permission %q", raw, perm)
	}
}

func parseGitHubCredentialRule(raw, perm, target string) (CredentialRule, error) {
	if target == "" || target == "*" {
		return CredentialRule{Raw: raw, Permission: perm, Target: target, RepoPattern: "*"}, nil
	}
	atIdx := strings.IndexByte(target, '@')
	hashIdx := strings.IndexByte(target, '#')
	if atIdx >= 0 && hashIdx >= 0 {
		return CredentialRule{}, fmt.Errorf("credential group rule %q: target cannot specify both branch (@) and PR (#)", raw)
	}
	if atIdx >= 0 {
		repoPat := strings.ToLower(target[:atIdx])
		branchPat := target[atIdx+1:]
		if repoPat == "" || branchPat == "" {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: empty repo or branch pattern", raw)
		}
		return CredentialRule{
			Raw:           raw,
			Permission:    perm,
			Target:        repoPat + "@" + branchPat,
			RepoPattern:   repoPat,
			BranchPattern: branchPat,
			HasBranch:     true,
		}, nil
	}
	if hashIdx >= 0 {
		repoPat := strings.ToLower(target[:hashIdx])
		prPat := target[hashIdx+1:]
		if repoPat == "" || prPat == "" {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: empty repo or PR pattern", raw)
		}
		return CredentialRule{
			Raw:         raw,
			Permission:  perm,
			Target:      repoPat + "#" + prPat,
			RepoPattern: repoPat,
			PRPattern:   prPat,
			HasPR:       true,
		}, nil
	}
	repoPat := strings.ToLower(target)
	return CredentialRule{
		Raw:         raw,
		Permission:  perm,
		Target:      repoPat,
		RepoPattern: repoPat,
	}, nil
}

func parseTokenUseCredentialRule(raw, perm, target string) (CredentialRule, error) {
	if target == "" || target == "*" {
		return CredentialRule{Raw: raw, Permission: perm, Target: target}, nil
	}
	if strings.HasPrefix(strings.ToLower(target), "https://") {
		originPat := strings.ToLower(target)
		if !strings.Contains(originPat, "*") {
			if canon, err := grants.CanonicalHTTPSOrigin(target); err == nil {
				originPat = canon
			}
		}
		return CredentialRule{
			Raw:           raw,
			Permission:    perm,
			Target:        originPat,
			OriginPattern: originPat,
			HasOrigin:     true,
		}, nil
	}
	if atIdx := strings.IndexByte(target, '@'); atIdx >= 0 {
		secretPat := target[:atIdx]
		originPat := target[atIdx+1:]
		if !strings.Contains(originPat, "*") {
			if canon, err := grants.CanonicalHTTPSOrigin(originPat); err == nil {
				originPat = canon
			}
		} else {
			originPat = strings.ToLower(originPat)
		}
		return CredentialRule{
			Raw:           raw,
			Permission:    perm,
			Target:        secretPat + "@" + originPat,
			SecretPattern: secretPat,
			OriginPattern: originPat,
			HasOrigin:     true,
		}, nil
	}
	return CredentialRule{
		Raw:           raw,
		Permission:    perm,
		Target:        target,
		SecretPattern: target,
	}, nil
}

func parseHCloudCredentialRule(raw, perm, target string) (CredentialRule, error) {
	if target == "" || target == "*" {
		return CredentialRule{Raw: raw, Permission: perm, Target: target, ProjectPattern: "*"}, nil
	}
	if perm == grants.PermHCloudDNS {
		return parseHCloudDNSCredentialRule(raw, perm, target)
	}
	openIdx := strings.IndexByte(target, '[')
	closeIdx := strings.IndexByte(target, ']')
	if openIdx >= 0 || closeIdx >= 0 {
		if perm == grants.PermHCloudRead || perm == grants.PermHetznerStorageRead {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: %s does not take a label selector", raw, perm)
		}
		if openIdx <= 0 || closeIdx != len(target)-1 || strings.IndexByte(target[openIdx+1:], '[') >= 0 {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: invalid label target %q", raw, target)
		}
		projPat := target[:openIdx]
		if strings.ContainsAny(projPat, "/=") {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: invalid project pattern %q", raw, projPat)
		}
		inner := target[openIdx+1 : closeIdx]
		kPat, vPat, ok := strings.Cut(inner, "=")
		if !ok || kPat == "" || vPat == "" || strings.Contains(vPat, "=") {
			return CredentialRule{}, fmt.Errorf("credential group rule %q: invalid label selector %q", raw, inner)
		}
		return CredentialRule{
			Raw:             raw,
			Permission:      perm,
			Target:          target,
			ProjectPattern:  projPat,
			LabelKeyPattern: kPat,
			LabelValPattern: vPat,
			HasLabel:        true,
		}, nil
	}
	if strings.ContainsAny(target, "/=") {
		return CredentialRule{}, fmt.Errorf("credential group rule %q: invalid project target %q", raw, target)
	}
	return CredentialRule{
		Raw:            raw,
		Permission:     perm,
		Target:         target,
		ProjectPattern: target,
	}, nil
}

func parseHCloudDNSCredentialRule(raw, perm, target string) (CredentialRule, error) {
	if strings.ContainsAny(target, "[]=") {
		return CredentialRule{}, fmt.Errorf("credential group rule %q: hcloud:dns target cannot contain label brackets", raw)
	}
	parts := strings.Split(target, "/")
	if len(parts) < 1 || len(parts) > 3 {
		return CredentialRule{}, fmt.Errorf("credential group rule %q: invalid hcloud:dns target %q", raw, target)
	}
	projPat := parts[0]
	if projPat == "" {
		return CredentialRule{}, fmt.Errorf("credential group rule %q: empty project pattern", raw)
	}
	if len(parts) == 1 {
		return CredentialRule{
			Raw:            raw,
			Permission:     perm,
			Target:         projPat,
			ProjectPattern: projPat,
		}, nil
	}
	zonePat := strings.ToLower(parts[1])
	if zonePat == "" {
		return CredentialRule{}, fmt.Errorf("credential group rule %q: empty zone pattern", raw)
	}
	if len(parts) == 2 {
		return CredentialRule{
			Raw:            raw,
			Permission:     perm,
			Target:         projPat + "/" + zonePat,
			ProjectPattern: projPat,
			ZonePattern:    zonePat,
			HasZone:        true,
		}, nil
	}
	recPat := strings.ToLower(parts[2])
	if recPat == "" {
		return CredentialRule{}, fmt.Errorf("credential group rule %q: empty record-name pattern", raw)
	}
	return CredentialRule{
		Raw:            raw,
		Permission:     perm,
		Target:         projPat + "/" + zonePat + "/" + recPat,
		ProjectPattern: projPat,
		ZonePattern:    zonePat,
		RecordPattern:  recPat,
		HasZone:        true,
		HasRecord:      true,
	}, nil
}

func validateSSHRulePerm(perm string) error {
	if perm == "ssh:*" {
		return nil
	}
	parts := strings.Split(perm, ":")
	if len(parts) < 3 || len(parts) > 4 {
		return fmt.Errorf("invalid ssh permission pattern %q", perm)
	}
	if parts[1] == "" || parts[2] == "" {
		return fmt.Errorf("invalid ssh permission pattern %q", perm)
	}
	if len(parts) == 4 && parts[3] != "exec" && parts[3] != "sftp" && parts[3] != "*" {
		return fmt.Errorf("invalid ssh permission mode %q in %q", parts[3], perm)
	}
	return nil
}

// MatchesPair reports whether pair falls inside this credential group rule (§5.7).
func (r CredentialRule) MatchesPair(pair grants.Pair) bool {
	switch {
	case r.Permission == aws.Permission:
		rule, err := aws.ParseTarget(r.Target)
		return err == nil && pair.Permission == aws.Permission && pair.Target.Kind == grants.TargetAWS &&
			rule.Matches(pair.Target.AWS)

	case r.Permission == grants.PermSignCommit:
		return pair.Permission == grants.PermSignCommit

	case strings.HasPrefix(r.Permission, "github:"):
		if !strings.HasPrefix(pair.Permission, "github:") {
			return false
		}
		if r.Permission != "github:*" && r.Permission != pair.Permission {
			return false
		}
		switch pair.Target.Kind {
		case grants.TargetRepo:
		case grants.TargetRepoBranch:
			if pair.Target.Branch == "" {
				return false
			}
		case grants.TargetRepoPR:
			if pair.Target.PR <= 0 {
				return false
			}
		default:
			return false
		}
		if pair.Target.Owner == "" || pair.Target.Repo == "" {
			return false
		}
		if strings.ContainsAny(pair.Target.Owner, "/@#") || strings.ContainsAny(pair.Target.Repo, "/@#") {
			return false
		}
		if r.Target == "" || r.Target == "*" {
			return true
		}
		repo := strings.ToLower(pair.Target.Owner + "/" + pair.Target.Repo)
		if !matchGlobNoSep(r.RepoPattern, repo) {
			return false
		}
		if r.HasBranch {
			if pair.Target.Kind != grants.TargetRepoBranch {
				return false
			}
			if !strings.Contains(r.BranchPattern, "*") {
				return pair.Target.Branch == r.BranchPattern
			}
			return matchGlob(r.BranchPattern, pair.Target.Branch)
		}
		if r.HasPR {
			if pair.Target.Kind != grants.TargetRepoPR {
				return false
			}
			prStr := strconv.Itoa(pair.Target.PR)
			if !strings.Contains(r.PRPattern, "*") {
				return prStr == r.PRPattern
			}
			return matchGlob(r.PRPattern, prStr)
		}
		return true

	case r.Permission == grants.PermTokenUse:
		if pair.Permission != grants.PermTokenUse {
			return false
		}
		if pair.Target.Kind != grants.TargetDestination {
			return false
		}
		if pair.Target.Secret == "" && pair.Target.Destination == "" {
			return false
		}
		if r.Target == "" || r.Target == "*" {
			return true
		}
		if r.SecretPattern != "" {
			if pair.Target.Secret == "" || !matchGlob(r.SecretPattern, pair.Target.Secret) {
				return false
			}
		}
		if r.HasOrigin {
			if pair.Target.Destination == "" || !matchGlob(r.OriginPattern, pair.Target.Destination) {
				return false
			}
		}
		return true

	case strings.HasPrefix(r.Permission, "hcloud:"):
		if !strings.HasPrefix(pair.Permission, "hcloud:") {
			return false
		}
		if r.Permission != "hcloud:*" && r.Permission != pair.Permission {
			return false
		}
		if pair.Target.Project == "" || strings.ContainsAny(pair.Target.Project, "[]=/") {
			return false
		}
		if pair.Permission == grants.PermHCloudDNS {
			if pair.Target.Kind != grants.TargetHCloudDNS || pair.Target.Zone == "" {
				return false
			}
			if r.HasLabel {
				return false
			}
			if r.Target == "" || r.Target == "*" {
				return true
			}
			if !matchGlobNoHetznerSep(r.ProjectPattern, pair.Target.Project) {
				return false
			}
			if r.HasZone {
				if !matchGlobNoHetznerSep(r.ZonePattern, strings.ToLower(pair.Target.Zone)) {
					return false
				}
			}
			if r.HasRecord {
				if pair.Target.RecordName == "" {
					return false
				}
				if !matchExactOrGlob(r.RecordPattern, strings.ToLower(pair.Target.RecordName)) {
					return false
				}
			}
			return true
		}
		if pair.Target.Kind != grants.TargetHetznerProject {
			return false
		}
		if r.Target == "" || r.Target == "*" {
			return true
		}
		if !matchGlobNoHetznerSep(r.ProjectPattern, pair.Target.Project) {
			return false
		}
		if r.HasLabel {
			if !pair.Target.HasLabel {
				return false
			}
			if !matchExactOrGlob(r.LabelKeyPattern, pair.Target.LabelKey) {
				return false
			}
			if !matchExactOrGlob(r.LabelValPattern, pair.Target.LabelValue) {
				return false
			}
		}
		return true

	case strings.HasPrefix(r.Permission, "hetzner:storage:"):
		if !strings.HasPrefix(pair.Permission, "hetzner:storage:") {
			return false
		}
		if r.Permission != "hetzner:storage:*" && r.Permission != pair.Permission {
			return false
		}
		if pair.Target.Kind != grants.TargetHetznerProject || pair.Target.Project == "" {
			return false
		}
		if strings.ContainsAny(pair.Target.Project, "[]=/") {
			return false
		}
		if r.Target == "" || r.Target == "*" {
			return true
		}
		if !matchGlobNoHetznerSep(r.ProjectPattern, pair.Target.Project) {
			return false
		}
		if r.HasLabel {
			if !pair.Target.HasLabel {
				return false
			}
			if !matchExactOrGlob(r.LabelKeyPattern, pair.Target.LabelKey) {
				return false
			}
			if !matchExactOrGlob(r.LabelValPattern, pair.Target.LabelValue) {
				return false
			}
		}
		return true

	case strings.HasPrefix(r.Permission, "ssh:"):
		if !strings.HasPrefix(pair.Permission, "ssh:") {
			return false
		}
		if pair.Target.Kind != grants.TargetBox || pair.Target.Box == "" {
			return false
		}
		if !matchSSHPermission(r.Permission, pair.Permission) {
			return false
		}
		if r.Target != "" && !matchGlob(r.Target, pair.Target.Box) {
			return false
		}
		return true

	case cloudflare.IsPermission(r.Permission):
		return pair.Target.Kind == grants.TargetCloudflare && r.Cloudflare.Matches(pair.Permission, pair.Target.Cloudflare)

	default:
		return false
	}
}

func matchSSHPermission(pattern, actual string) bool {
	actParts := strings.Split(actual, ":")
	if len(actParts) < 3 || len(actParts) > 4 {
		return false
	}
	if actParts[1] == "" || actParts[2] == "" {
		return false
	}
	if len(actParts) == 4 && actParts[3] == "" {
		return false
	}
	if pattern == "ssh:*" {
		return true
	}
	patParts := strings.Split(pattern, ":")
	// A 3-part rule like "ssh:box1:agent" covers both exec and sftp modes.
	if len(patParts) == 3 {
		return matchGlob(patParts[1], actParts[1]) && matchGlob(patParts[2], actParts[2])
	}
	if len(patParts) == 4 {
		if !matchGlob(patParts[1], actParts[1]) || !matchGlob(patParts[2], actParts[2]) {
			return false
		}
		if patParts[3] == "*" {
			return true
		}
		return len(actParts) == 4 && actParts[3] == patParts[3]
	}
	return false
}

// matchGlobNoSep matches pattern against s with '*' never crossing '@' or '#'.
func matchGlobNoSep(pattern, s string) bool {
	return matchGlobWithDeny(pattern, s, "@#")
}

// matchGlobNoHetznerSep matches pattern against s with '*' never crossing '[', ']', '/', or '='.
func matchGlobNoHetznerSep(pattern, s string) bool {
	return matchGlobWithDeny(pattern, s, "[]/=")
}

func matchExactOrGlob(pattern, s string) bool {
	if !strings.Contains(pattern, "*") {
		return s == pattern
	}
	return matchGlob(pattern, s)
}

// matchGlob matches pattern (supporting '*' wildcards) against s in linear/quadratic
// worst-case time without recursion.
func matchGlob(pattern, s string) bool {
	return matchGlobWithDeny(pattern, s, "")
}

func matchGlobWithDeny(pattern, s, denyChars string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && pattern[pi] == s[si] {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			if denyChars != "" && strings.IndexByte(denyChars, s[matchIdx]) >= 0 {
				return false
			}
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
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

// IsAutoApprovedPair reports whether pair falls inside any credential group
// whose `access:` entry is "none" (§5.7).
func (c *Config) IsAutoApprovedPair(pair grants.Pair) bool {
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
	for groupName, entry := range c.Access {
		if entry == nil || groupName == BuiltinPermSessions || groupName == BuiltinPermRevoke {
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
