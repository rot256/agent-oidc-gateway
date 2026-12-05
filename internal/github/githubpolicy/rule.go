package githubpolicy

import (
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// PermissionPrefix starts every GitHub permission name, including the
// credential group rule wildcard github:*.
const PermissionPrefix = "github:"

// ruleWildcard is the credential group rule permission that covers every
// github:* permission.
const ruleWildcard = PermissionPrefix + "*"

// RepoRule holds the parsed patterns of a `github:<perm> [target]`
// credential group rule. config.CredentialRule embeds it.
type RepoRule struct {
	RepoPattern   string // lowercased owner/repo pattern (github:*)
	BranchPattern string // case-preserved branch pattern (github:* with '@')
	HasBranch     bool
	PRPattern     string // PR number pattern (github:* with '#')
	HasPR         bool
}

// ParseRule parses a `github:<perm> [target]` credential group rule into
// its canonical rule target and patterns: an owner/repo pattern, optionally
// narrowed by `@branch` or `#pr` patterns. The owner/repo part is lowercased;
// branch and PR patterns keep their case. The error text omits the rule;
// config adds it.
func ParseRule(perm, target string) (string, RepoRule, error) {
	if perm != ruleWildcard && !IsPermission(perm) {
		return "", RepoRule{}, fmt.Errorf("unknown github permission %q", perm)
	}
	if target == "" || target == "*" {
		return target, RepoRule{RepoPattern: "*"}, nil
	}
	atIdx := strings.IndexByte(target, '@')
	hashIdx := strings.IndexByte(target, '#')
	if atIdx >= 0 && hashIdx >= 0 {
		return "", RepoRule{}, errors.New("target cannot specify both branch (@) and PR (#)")
	}
	if atIdx >= 0 {
		repoPat := strings.ToLower(target[:atIdx])
		branchPat := target[atIdx+1:]
		if repoPat == "" || branchPat == "" {
			return "", RepoRule{}, errors.New("empty repo or branch pattern")
		}
		return repoPat + "@" + branchPat, RepoRule{
			RepoPattern:   repoPat,
			BranchPattern: branchPat,
			HasBranch:     true,
		}, nil
	}
	if hashIdx >= 0 {
		repoPat := strings.ToLower(target[:hashIdx])
		prPat := target[hashIdx+1:]
		if repoPat == "" || prPat == "" {
			return "", RepoRule{}, errors.New("empty repo or PR pattern")
		}
		return repoPat + "#" + prPat, RepoRule{
			RepoPattern: repoPat,
			PRPattern:   prPat,
			HasPR:       true,
		}, nil
	}
	repoPat := strings.ToLower(target)
	return repoPat, RepoRule{
		RepoPattern: repoPat,
	}, nil
}

// MatchesRepo reports whether pair falls inside the GitHub rule with
// permission rulePerm (a github:* permission or the github:* wildcard),
// canonical rule target ruleTarget and patterns r.
func (r RepoRule) MatchesRepo(rulePerm, ruleTarget string, pair grantval.Pair) bool {
	if !strings.HasPrefix(pair.Permission, PermissionPrefix) {
		return false
	}
	if rulePerm != ruleWildcard && rulePerm != pair.Permission {
		return false
	}
	switch pair.Target.Kind {
	case grantval.TargetRepo:
	case grantval.TargetRepoBranch:
		if pair.Target.Branch == "" {
			return false
		}
	case grantval.TargetRepoPR:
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
	if ruleTarget == "" || ruleTarget == "*" {
		return true
	}
	repo := strings.ToLower(pair.Target.Owner + "/" + pair.Target.Repo)
	if !grantval.MatchGlobNoSep(r.RepoPattern, repo) {
		return false
	}
	if r.HasBranch {
		if pair.Target.Kind != grantval.TargetRepoBranch {
			return false
		}
		if !strings.Contains(r.BranchPattern, "*") {
			return pair.Target.Branch == r.BranchPattern
		}
		return grantval.MatchGlob(r.BranchPattern, pair.Target.Branch)
	}
	if r.HasPR {
		if pair.Target.Kind != grantval.TargetRepoPR {
			return false
		}
		prStr := strconv.Itoa(pair.Target.PR)
		if !strings.Contains(r.PRPattern, "*") {
			return prStr == r.PRPattern
		}
		return grantval.MatchGlob(r.PRPattern, prStr)
	}
	return true
}
