package githubpolicy

import (
	"regexp"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// GitHub Projects (v2) permissions. A project belongs to a user or an
// organization, not to a repository, so their target is OWNER/NUMBER.
// Write implies read on the same project, as on GitHub. Neither the github:*
// rule wildcard nor the github:read shorthand covers them: both are about
// repositories.
const (
	PermProjectsRead  = "github:projects:read"
	PermProjectsWrite = "github:projects:write"
)

// IsProjectPermission reports whether perm is one of the two GitHub project
// permissions.
func IsProjectPermission(perm string) bool {
	return perm == PermProjectsRead || perm == PermProjectsWrite
}

// MaxProjectNumber is the largest project number GitHub accepts (a GraphQL
// Int, as gh parses it).
const MaxProjectNumber = 2147483647

var reProjectNumber = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)

// ParseProjectNumber parses a canonical project number: decimal, no sign or
// leading zero, 1 to MaxProjectNumber.
func ParseProjectNumber(raw string) (int, bool) {
	if !reProjectNumber.MatchString(raw) {
		return 0, false
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n > MaxProjectNumber {
		return 0, false
	}
	return int(n), true
}

// ValidOwnerLogin reports whether login is a valid GitHub user or
// organization login.
func ValidOwnerLogin(login string) bool {
	return reOwner.MatchString(login)
}

// ParseProjectTarget parses an `owner/number` project target into its
// canonical form: the owner lowercased (GitHub logins are case-insensitive).
func ParseProjectTarget(raw string) (grantval.Target, error) {
	if raw == "" || len(raw) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(raw) {
		return grantval.Target{}, &TargetError{Reason: TargetReasonInvalid, Value: raw}
	}
	owner, number, ok := strings.Cut(raw, "/")
	if !ok || strings.Contains(number, "/") {
		return grantval.Target{}, &TargetError{Reason: TargetReasonProjectFormat, Value: raw}
	}
	if !reOwner.MatchString(owner) {
		return grantval.Target{}, &TargetError{Reason: TargetReasonInvalidOwner, Value: owner}
	}
	n, ok := ParseProjectNumber(number)
	if !ok {
		return grantval.Target{}, &TargetError{Reason: TargetReasonInvalidProjectNumber, Value: number}
	}
	return grantval.Target{Kind: grantval.TargetProject, Owner: strings.ToLower(owner), ProjectNumber: n}, nil
}

// ProjectPair is the pair for perm on the project owner/number.
func ProjectPair(perm, owner string, number int) grantval.Pair {
	return grantval.Pair{Permission: perm, Target: grantval.Target{
		Kind: grantval.TargetProject, Owner: strings.ToLower(owner), ProjectNumber: number,
	}}
}

var reProjectNumberPattern = regexp.MustCompile(`^(?:\*|[1-9][0-9]{0,9})$`)

// parseProjectRule parses the target of a `github:projects:<read|write>`
// credential group rule: `*` (or no target), `<owner-pattern>/*`, or
// `<owner-pattern>/<number>`, the owner pattern using login characters plus
// '*' wildcards like a repository rule's owner.
func parseProjectRule(perm, target string, opts []string) (string, RepoRule, error) {
	if len(opts) > 0 {
		return "", RepoRule{}, &RuleError{Reason: RuleReasonOptionsUnsupported, Value: perm}
	}
	if strings.ContainsAny(target, "{}") {
		return "", RepoRule{}, &RuleError{Reason: RuleReasonPlaceholderDisallowed, Value: perm}
	}
	if strings.Contains(target, "@") {
		return "", RepoRule{}, &RuleError{Reason: RuleReasonRefUnsupported, Value: perm}
	}
	if target == "" || target == "*" {
		return target, RepoRule{RepoPattern: "*"}, nil
	}
	if len(target) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(target) {
		return "", RepoRule{}, &RuleError{Reason: RuleReasonInvalidProjectPattern, Value: target}
	}
	owner, number, ok := strings.Cut(target, "/")
	if !ok || strings.Contains(number, "/") {
		return "", RepoRule{}, &RuleError{Reason: RuleReasonProjectPatternFormat, Value: target}
	}
	if !reOwnerPattern.MatchString(owner) || (!strings.Contains(owner, "*") && !reOwner.MatchString(owner)) {
		return "", RepoRule{}, &RuleError{Reason: RuleReasonInvalidOwnerPattern, Value: owner}
	}
	if !reProjectNumberPattern.MatchString(number) {
		return "", RepoRule{}, &RuleError{Reason: RuleReasonInvalidProjectPattern, Value: target}
	}
	if number != "*" {
		if _, ok := ParseProjectNumber(number); !ok {
			return "", RepoRule{}, &RuleError{Reason: RuleReasonInvalidProjectPattern, Value: target}
		}
	}
	pat := strings.ToLower(owner) + "/" + number
	return pat, RepoRule{RepoPattern: pat}, nil
}

// matchesProject reports whether a project pair falls inside a project rule
// with permission rulePerm and patterns r. Only the rule's own permission
// matches: github:* and github:read are repository rules.
func (r RepoRule) matchesProject(rulePerm string, pair grantval.Pair) bool {
	if rulePerm != pair.Permission || pair.Target.Kind != grantval.TargetProject {
		return false
	}
	if pair.Target.Owner == "" || pair.Target.ProjectNumber <= 0 || strings.ContainsAny(pair.Target.Owner, "/@#") {
		return false
	}
	if r.RepoPattern == "" || r.RepoPattern == "*" {
		return true
	}
	return grantval.MatchGlobNoSep(r.RepoPattern, pair.Target.String())
}

// coversProject reports whether a held project pair covers req: the same
// project, with write covering read.
func coversProject(held, req grantval.Pair) bool {
	if held.Target.Kind != grantval.TargetProject || req.Target.Kind != grantval.TargetProject ||
		held.Target.Owner == "" || held.Target.ProjectNumber <= 0 ||
		held.Target.Owner != req.Target.Owner || held.Target.ProjectNumber != req.Target.ProjectNumber {
		return false
	}
	switch held.Permission {
	case PermProjectsWrite:
		return req.Permission == PermProjectsWrite || req.Permission == PermProjectsRead
	case PermProjectsRead:
		return req.Permission == PermProjectsRead
	default:
		return false
	}
}

// ProjectRuleCoversOwner reports whether a project credential group rule
// with canonical target ruleTarget (as ParseRule returns it) can cover a
// project of the lowercased owner login.
// ProjectRuleCoversAllOfOwner reports whether a project credential group
// rule with canonical target ruleTarget covers every project of the
// lowercased owner login: no target, `*` or `<owner-pattern>/*`.
func ProjectRuleCoversAllOfOwner(ruleTarget, owner string) bool {
	if ruleTarget == "" || ruleTarget == "*" {
		return true
	}
	ownerPattern, number, ok := strings.Cut(ruleTarget, "/")
	return ok && number == "*" && grantval.MatchGlobNoSep(ownerPattern, owner)
}

// ProjectRuleNumber is the project number a rule with canonical target
// ruleTarget names for the lowercased owner login, or false when the rule
// names no single number of the owner.
func ProjectRuleNumber(ruleTarget, owner string) (int, bool) {
	ownerPattern, number, ok := strings.Cut(ruleTarget, "/")
	if !ok || !grantval.MatchGlobNoSep(ownerPattern, owner) {
		return 0, false
	}
	return ParseProjectNumber(number)
}

func ProjectRuleCoversOwner(ruleTarget, owner string) bool {
	if ruleTarget == "" || ruleTarget == "*" {
		return true
	}
	ownerPattern, _, ok := strings.Cut(ruleTarget, "/")
	return ok && grantval.MatchGlobNoSep(ownerPattern, owner)
}
