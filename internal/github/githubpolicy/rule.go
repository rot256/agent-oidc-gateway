package githubpolicy

import (
	"errors"
	"fmt"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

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
	if repl, removed := RemovedPermissionReplacement(perm); removed {
		return "", RepoRule{}, &RemovedPermissionError{Permission: perm, Replacement: repl}
	}
	if perm != ruleWildcard && !IsPermission(perm) {
		return "", RepoRule{}, fmt.Errorf("unknown github permission %q", perm)
	}
	if strings.Contains(target, "#") {
		return "", RepoRule{}, errors.New("per-item #PR targets are not supported")
	}

	if perm != PermContentsWrite {
		if len(opts) > 0 {
			for _, opt := range opts {
				if opt == "force" {
					return "", RepoRule{}, &RemovedRuleOptionError{
						Option:      "force",
						Replacement: `use a GitHub repository ruleset ("Block force pushes") to control force pushes`,
					}
				}
			}
			return "", RepoRule{}, fmt.Errorf("permission %q does not support rule options", perm)
		}
		if strings.Contains(target, "@") {
			return "", RepoRule{}, fmt.Errorf("permission %q is repository-scoped and does not accept @branch or @tag patterns", perm)
		}
		if strings.ContainsAny(target, "{}") {
			return "", RepoRule{}, fmt.Errorf("permission %q does not support {agent} placeholders", perm)
		}
		if target == "" || target == "*" {
			return target, RepoRule{RepoPattern: "*"}, nil
		}
		repoPat := strings.ToLower(target)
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
		repoPat := strings.ToLower(repoRaw)
		if repoPat == "" || refPart == "" {
			return "", RepoRule{}, errors.New("empty repo or ref pattern")
		}
		if strings.ContainsAny(repoPat, "{}") {
			return "", RepoRule{}, errors.New("{agent} placeholder is only allowed in branch or tag patterns")
		}
		if tagPat, isTag := strings.CutPrefix(refPart, "tag:"); isTag {
			if err := ValidateRuleRefPattern(tagPat); err != nil {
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
		if err := ValidateRuleRefPattern(refPart); err != nil {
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
		return "", RepoRule{}, errors.New("{agent} placeholder is only allowed in branch or tag patterns")
	}
	allowDelete, _, err := parseWriteOptions(opts, false)
	if err != nil {
		return "", RepoRule{}, err
	}
	repoPat := strings.ToLower(target)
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
