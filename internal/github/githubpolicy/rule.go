package githubpolicy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

var (
	reOwnerPattern = regexp.MustCompile(`^[A-Za-z0-9*-]+$`)
	reRepoPattern  = regexp.MustCompile(`^[A-Za-z0-9._*-]+$`)
)

// RuleReason classifies why a GitHub credential group rule failed validation.
type RuleReason string

const (
	RuleReasonUnknownPermission     RuleReason = "unknown_permission"
	RuleReasonOptionsUnsupported    RuleReason = "options_unsupported"
	RuleReasonRefUnsupported        RuleReason = "ref_unsupported"
	RuleReasonPlaceholderDisallowed RuleReason = "placeholder_disallowed"
	RuleReasonInvalidRepoPattern    RuleReason = "invalid_repo_pattern"
	RuleReasonRepoPatternFormat     RuleReason = "repo_pattern_format"
	RuleReasonInvalidOwnerPattern   RuleReason = "invalid_owner_pattern"
	RuleReasonInvalidNamePattern    RuleReason = "invalid_name_pattern"
	RuleReasonEmptyPattern          RuleReason = "empty_pattern"
	RuleReasonProjectPatternFormat  RuleReason = "project_pattern_format"
	RuleReasonInvalidProjectPattern RuleReason = "invalid_project_pattern"
)

// ErrInvalidRule is unwrapped by all *RuleError validation failures.
var ErrInvalidRule = errors.New("invalid github rule")

// RuleError describes a typed GitHub credential group rule validation failure.
type RuleError struct {
	Reason RuleReason
	Value  string
}

func (e *RuleError) Error() string {
	switch e.Reason {
	case RuleReasonUnknownPermission:
		return fmt.Sprintf("unknown github permission %q", e.Value)
	case RuleReasonOptionsUnsupported:
		return fmt.Sprintf("permission %q does not support rule options", e.Value)
	case RuleReasonRefUnsupported:
		return fmt.Sprintf("permission %q is repository-scoped and does not accept @branch or @tag patterns", e.Value)
	case RuleReasonPlaceholderDisallowed:
		if e.Value != "" {
			return fmt.Sprintf("permission %q does not support {agent} placeholders", e.Value)
		}
		return "{agent} placeholder is only allowed in branch or tag patterns"
	case RuleReasonRepoPatternFormat:
		return fmt.Sprintf("invalid repository pattern %q: expected * or owner/repo", e.Value)
	case RuleReasonInvalidOwnerPattern:
		return fmt.Sprintf("invalid repository owner pattern %q", e.Value)
	case RuleReasonInvalidNamePattern:
		return fmt.Sprintf("invalid repository name pattern %q", e.Value)
	case RuleReasonEmptyPattern:
		return "empty repo or ref pattern"
	case RuleReasonProjectPatternFormat:
		return fmt.Sprintf("invalid project pattern %q: expected * or owner/number", e.Value)
	case RuleReasonInvalidProjectPattern:
		return fmt.Sprintf("invalid project pattern %q: the number must be * or a project number", e.Value)
	default:
		return fmt.Sprintf("invalid repository pattern %q", e.Value)
	}
}

func (e *RuleError) Unwrap() error {
	return ErrInvalidRule
}

// validateRuleRepoPattern validates and lowercases a GitHub repository pattern
// before any '@': either "*" or "<owner-pattern>/<repo-pattern>" using valid
// GitHub owner/repo characters plus '*' wildcards.
func validateRuleRepoPattern(raw string) (string, error) {
	if raw == "*" {
		return "*", nil
	}
	if raw == "" || len(raw) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(raw) {
		return "", &RuleError{Reason: RuleReasonInvalidRepoPattern, Value: raw}
	}
	owner, repo, ok := strings.Cut(raw, "/")
	if !ok || strings.Contains(repo, "/") {
		return "", &RuleError{Reason: RuleReasonRepoPatternFormat, Value: raw}
	}
	if !reOwnerPattern.MatchString(owner) || (!strings.Contains(owner, "*") && !reOwner.MatchString(owner)) {
		return "", &RuleError{Reason: RuleReasonInvalidOwnerPattern, Value: owner}
	}
	if !reRepoPattern.MatchString(repo) ||
		(!strings.Contains(repo, "*") && (!reRepo.MatchString(repo) || repo == "." || repo == ".." || strings.HasSuffix(strings.ToLower(repo), ".git"))) {
		return "", &RuleError{Reason: RuleReasonInvalidNamePattern, Value: repo}
	}
	return strings.ToLower(owner) + "/" + strings.ToLower(repo), nil
}

// PermissionPrefix starts every GitHub permission name, including the
// credential group rule wildcard github:*.
const PermissionPrefix = "github:"

// ruleWildcard is the credential group rule permission that covers every
// github:* permission.
const ruleWildcard = PermissionPrefix + "*"

// RepoRule holds the parsed patterns and options of a
// `github:<perm> [target] [delete] [update]` credential group rule.
type RepoRule struct {
	RepoPattern   string // lowercased owner/repo pattern (e.g. "*", "acme/*", "acme/app")
	BranchPattern string // case-preserved branch pattern (may contain {agent} and/or trailing '*')
	TagPattern    string // case-preserved tag pattern (may contain {agent} and/or trailing '*')
	HasBranch     bool
	HasTag        bool
	AllowDelete   bool
	AllowUpdate   bool
}

// ParseRule parses a `github:<perm> [target] [options...]` credential group
// rule into its canonical target+options string and RepoRule.
func ParseRule(perm, target string, opts []string) (string, RepoRule, error) {
	if IsProjectPermission(perm) {
		return parseProjectRule(perm, target, opts)
	}
	if perm != ruleWildcard && !IsPermission(perm) {
		return "", RepoRule{}, &RuleError{Reason: RuleReasonUnknownPermission, Value: perm}
	}

	if perm != PermContentsWrite {
		if len(opts) > 0 {
			return "", RepoRule{}, &RuleError{Reason: RuleReasonOptionsUnsupported, Value: perm}
		}
		if strings.Contains(target, "@") {
			return "", RepoRule{}, &RuleError{Reason: RuleReasonRefUnsupported, Value: perm}
		}
		if strings.ContainsAny(target, "{}") {
			return "", RepoRule{}, &RuleError{Reason: RuleReasonPlaceholderDisallowed, Value: perm}
		}
		if target == "" || target == "*" {
			return target, RepoRule{RepoPattern: "*"}, nil
		}
		repoPat, err := validateRuleRepoPattern(target)
		if err != nil {
			return "", RepoRule{}, err
		}
		return repoPat, RepoRule{RepoPattern: repoPat}, nil
	}

	// github:contents:write
	if target == "" || target == "*" {
		allowDelete, _, err := parseWriteOptions(opts, false)
		if err != nil {
			return "", RepoRule{}, err
		}
		rr := RepoRule{
			RepoPattern:   "*",
			BranchPattern: "*",
			HasBranch:     true,
			AllowDelete:   allowDelete,
		}
		return formatRuleTarget(target, rr), rr, nil
	}

	if repoRaw, refPart, hasAt := strings.Cut(target, "@"); hasAt {
		if repoRaw == "" || refPart == "" {
			return "", RepoRule{}, &RuleError{Reason: RuleReasonEmptyPattern, Value: target}
		}
		if strings.ContainsAny(repoRaw, "{}") {
			return "", RepoRule{}, &RuleError{Reason: RuleReasonPlaceholderDisallowed}
		}
		repoPat, err := validateRuleRepoPattern(repoRaw)
		if err != nil {
			return "", RepoRule{}, err
		}
		if tagPat, isTag := strings.CutPrefix(refPart, "tag:"); isTag {
			if err := ValidateRuleTagPattern(tagPat); err != nil {
				return "", RepoRule{}, err
			}
			allowDelete, allowUpdate, err := parseWriteOptions(opts, true)
			if err != nil {
				return "", RepoRule{}, err
			}
			rr := RepoRule{
				RepoPattern: repoPat,
				TagPattern:  tagPat,
				HasTag:      true,
				AllowDelete: allowDelete,
				AllowUpdate: allowUpdate,
			}
			return formatRuleTarget(repoPat+"@tag:"+tagPat, rr), rr, nil
		}
		if err := ValidateRuleBranchPattern(refPart); err != nil {
			return "", RepoRule{}, err
		}
		allowDelete, _, err := parseWriteOptions(opts, false)
		if err != nil {
			return "", RepoRule{}, err
		}
		rr := RepoRule{
			RepoPattern:   repoPat,
			BranchPattern: refPart,
			HasBranch:     true,
			AllowDelete:   allowDelete,
		}
		return formatRuleTarget(repoPat+"@"+refPart, rr), rr, nil
	}

	// Bare repo pattern on github:contents:write (e.g. "acme/*") covers all
	// branches (never tags) in matching repos.
	if strings.ContainsAny(target, "{}") {
		return "", RepoRule{}, &RuleError{Reason: RuleReasonPlaceholderDisallowed}
	}
	repoPat, err := validateRuleRepoPattern(target)
	if err != nil {
		return "", RepoRule{}, err
	}
	allowDelete, _, err := parseWriteOptions(opts, false)
	if err != nil {
		return "", RepoRule{}, err
	}
	rr := RepoRule{
		RepoPattern:   repoPat,
		BranchPattern: "*",
		HasBranch:     true,
		AllowDelete:   allowDelete,
	}
	return formatRuleTarget(repoPat, rr), rr, nil
}

func formatRuleTarget(base string, rr RepoRule) string {
	var parts []string
	if base != "" {
		parts = append(parts, base)
	}
	if rr.AllowDelete {
		parts = append(parts, "delete")
	}
	if rr.AllowUpdate {
		parts = append(parts, "update")
	}
	return strings.Join(parts, " ")
}

// MatchesRepo reports whether pair falls inside the GitHub rule with
// permission rulePerm, requesting agentName (for {agent} expansion), and
// patterns r.
func (r RepoRule) MatchesRepo(rulePerm, agentName string, pair grantval.Pair) bool {
	if !strings.HasPrefix(pair.Permission, PermissionPrefix) {
		return false
	}
	if IsProjectPermission(rulePerm) || IsProjectPermission(pair.Permission) {
		return r.matchesProject(rulePerm, pair)
	}
	switch rulePerm {
	case ruleWildcard:
		if !IsPermission(pair.Permission) {
			return false
		}
	case PermRead:
		if pair.Permission != PermRead && !IsReadPermission(pair.Permission) {
			return false
		}
	default:
		if rulePerm != pair.Permission {
			return false
		}
	}

	if pair.Target.Owner == "" || pair.Target.Repo == "" {
		return false
	}
	if strings.ContainsAny(pair.Target.Owner, "/@#") || strings.ContainsAny(pair.Target.Repo, "/@#") {
		return false
	}
	if r.RepoPattern != "" && r.RepoPattern != "*" {
		repo := strings.ToLower(pair.Target.Owner + "/" + pair.Target.Repo)
		if !grantval.MatchGlobNoSep(r.RepoPattern, repo) {
			return false
		}
	}

	if pair.Permission == PermContentsWrite {
		if pair.Target.AllowDelete && !r.AllowDelete {
			return false
		}
		if pair.Target.AllowUpdate && !r.AllowUpdate {
			return false
		}
		switch pair.Target.Kind {
		case grantval.TargetRepoBranch:
			if pair.Target.Branch == "" || r.HasTag {
				return false
			}
			pat := r.BranchPattern
			if !r.HasBranch {
				if rulePerm != ruleWildcard {
					return false
				}
				pat = "*"
			}
			expanded, ok := ExpandAgentPattern(pat, agentName)
			if !ok {
				return false
			}
			return PatternCovers(expanded, pair.Target.Branch)

		case grantval.TargetRepoTag:
			if pair.Target.Tag == "" || !r.HasTag {
				return false
			}
			expanded, ok := ExpandAgentPattern(r.TagPattern, agentName)
			if !ok {
				return false
			}
			return PatternCovers(expanded, pair.Target.Tag)

		default:
			return false
		}
	}

	return pair.Target.Kind == grantval.TargetRepo
}

// StandingPair returns the pair that this rule grants as standing access for
// a use of pair by agentName: the pair's repository with the rule's own scope.
// For github:contents:write that is the rule's branch or tag pattern, with
// {agent} expanded and the rule's delete and update options. A repository-wide
// github:contents:write pair (a push before its refs are known) selects the
// rule's ref scope on that repository. Other permissions return pair itself.
// As on GitHub, write implies read: a read pair is also covered by the
// standing pair of a matching write rule.
func (r RepoRule) StandingPair(rulePerm, agentName string, pair grantval.Pair) (grantval.Pair, bool) {
	if IsProjectPermission(pair.Permission) {
		if r.MatchesRepo(rulePerm, agentName, pair) {
			return pair, true
		}
		if pair.Permission != PermProjectsRead {
			return grantval.Pair{}, false
		}
		write := grantval.Pair{Permission: PermProjectsWrite, Target: pair.Target}
		if r.MatchesRepo(rulePerm, agentName, write) {
			return write, true
		}
		return grantval.Pair{}, false
	}
	if !IsConcretePermission(pair.Permission) {
		return grantval.Pair{}, false
	}
	if pair.Permission != PermContentsWrite {
		if r.MatchesRepo(rulePerm, agentName, pair) {
			return pair, true
		}
		write, ok := writeFor(pair.Permission)
		if !ok {
			return grantval.Pair{}, false
		}
		standing, ok := r.StandingPair(rulePerm, agentName, grantval.Pair{Permission: write, Target: grantval.Target{
			Kind: grantval.TargetRepo, Owner: pair.Target.Owner, Repo: pair.Target.Repo,
		}})
		if !ok || !Covers(standing, pair) {
			return grantval.Pair{}, false
		}
		return standing, true
	}
	if rulePerm != PermContentsWrite && rulePerm != ruleWildcard {
		return grantval.Pair{}, false
	}
	target := grantval.Target{
		Owner:       pair.Target.Owner,
		Repo:        pair.Target.Repo,
		AllowDelete: r.AllowDelete,
		AllowUpdate: r.AllowUpdate,
	}
	switch {
	case r.HasTag:
		tag, ok := ExpandAgentPattern(r.TagPattern, agentName)
		if !ok {
			return grantval.Pair{}, false
		}
		target.Kind, target.Tag = grantval.TargetRepoTag, tag
	case r.HasBranch:
		branch, ok := ExpandAgentPattern(r.BranchPattern, agentName)
		if !ok {
			return grantval.Pair{}, false
		}
		target.Kind, target.Branch = grantval.TargetRepoBranch, branch
	default:
		target.Kind, target.Branch = grantval.TargetRepoBranch, "*"
	}
	standing := grantval.Pair{Permission: PermContentsWrite, Target: target}
	if !r.MatchesRepo(rulePerm, agentName, standing) {
		return grantval.Pair{}, false
	}
	if pair.Target.Kind != grantval.TargetRepo && !Covers(standing, pair) {
		return grantval.Pair{}, false
	}
	return standing, true
}

func writeFor(read string) (string, bool) {
	switch read {
	case PermContentsRead:
		return PermContentsWrite, true
	case PermPullRequestsRead:
		return PermPullRequestsWrite, true
	case PermIssuesRead:
		return PermIssuesWrite, true
	case PermActionsRead:
		return PermActionsWrite, true
	default:
		return "", false
	}
}
