package githubpolicy

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// Repo-scoped permissions (§5.1). PermissionCapabilities and PermLabel
// describe the same permissions; a new permission goes in all three.
var repoPermissions = map[string]struct{}{
	"github:read":     {},
	"github:write":    {},
	"github:pr":       {},
	"github:comment":  {},
	"github:merge":    {},
	"github:ci-rerun": {},
	"github:issue":    {},
}

// IsPermission reports whether perm is a repo-scoped GitHub permission.
func IsPermission(perm string) bool {
	_, ok := repoPermissions[perm]
	return ok
}

var (
	reOwner    = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	reRepo     = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	rePRNumber = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
)

// ParseRepoTarget parses `owner/name`, `owner/name@branch`, or `owner/name#123`
// into its canonical form (§5.1).
func ParseRepoTarget(raw string) (grantval.Target, error) {
	if raw == "" || len(raw) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(raw) {
		return grantval.Target{}, fmt.Errorf("invalid repo target %q", raw)
	}

	atIdx := strings.IndexByte(raw, '@')
	hashIdx := strings.IndexByte(raw, '#')
	if atIdx >= 0 && hashIdx >= 0 {
		return grantval.Target{}, fmt.Errorf("repo target %q cannot specify both branch and PR", raw)
	}

	var repoPart, branch string
	var prNum int
	kind := grantval.TargetRepo

	switch {
	case atIdx >= 0:
		repoPart = raw[:atIdx]
		branch = raw[atIdx+1:]
		if err := validateBranch(branch); err != nil {
			return grantval.Target{}, err
		}
		kind = grantval.TargetRepoBranch
	case hashIdx >= 0:
		repoPart = raw[:hashIdx]
		prStr := raw[hashIdx+1:]
		if !rePRNumber.MatchString(prStr) {
			return grantval.Target{}, fmt.Errorf("invalid PR number %q", prStr)
		}
		n, err := strconv.Atoi(prStr)
		if err != nil || n <= 0 {
			return grantval.Target{}, fmt.Errorf("invalid PR number %q", prStr)
		}
		prNum = n
		kind = grantval.TargetRepoPR
	default:
		repoPart = raw
	}

	owner, name, ok := strings.Cut(repoPart, "/")
	if !ok || strings.Contains(name, "/") {
		return grantval.Target{}, fmt.Errorf("repo target must be owner/name (got %q)", raw)
	}
	if !reOwner.MatchString(owner) {
		return grantval.Target{}, fmt.Errorf("invalid repo owner %q", owner)
	}
	if !reRepo.MatchString(name) || name == "." || name == ".." || strings.HasSuffix(strings.ToLower(name), ".git") {
		return grantval.Target{}, fmt.Errorf("invalid repo name %q", name)
	}

	return grantval.Target{
		Kind:   kind,
		Owner:  strings.ToLower(owner),
		Repo:   strings.ToLower(name),
		Branch: branch,
		PR:     prNum,
	}, nil
}

// validateBranch enforces git-check-ref-format --branch rules for a branch name.
func validateBranch(b string) error {
	if b == "" || len(b) > 255 {
		return fmt.Errorf("invalid branch name %q", b)
	}
	if strings.HasPrefix(b, "-") || b == "HEAD" || strings.HasPrefix(b, "refs/") {
		return fmt.Errorf("invalid branch name %q", b)
	}
	if strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") ||
		strings.HasPrefix(b, ".") || strings.HasSuffix(b, ".") ||
		strings.Contains(b, "//") || strings.Contains(b, "..") ||
		strings.Contains(b, "@{") || b == "@" {
		return fmt.Errorf("invalid branch name %q", b)
	}
	for _, r := range b {
		if r <= 0x20 || r == 0x7f || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) || unicode.IsSpace(r) {
			return fmt.Errorf("invalid control/format character in branch %q", b)
		}
		if strings.ContainsRune("~^:?*[\\", r) {
			return fmt.Errorf("invalid character %q in branch %q", r, b)
		}
	}
	for seg := range strings.SplitSeq(b, "/") {
		if seg == "" || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return fmt.Errorf("invalid branch segment %q in %q", seg, b)
		}
	}
	return nil
}

// CoversRepo reports whether the held repo-wide target `owner/name` covers
// the requested narrowed target `owner/name@branch` or `owner/name#123`.
// grants.Covers calls it only for the exact same permission.
func CoversRepo(held, req grantval.Target) bool {
	return held.Kind == grantval.TargetRepo &&
		(req.Kind == grantval.TargetRepoBranch || req.Kind == grantval.TargetRepoPR) &&
		held.Owner == req.Owner &&
		held.Repo == req.Repo
}

// WideIndexTarget returns the canonical repo-wide target string `owner/name`
// of a branch or PR target, under which a covering repo-wide grant is
// indexed, and false for any other target. The string is Target.String() of
// the repo-wide target, so it matches the index key of that grant.
func WideIndexTarget(t grantval.Target) (string, bool) {
	if t.Kind == grantval.TargetRepoBranch || t.Kind == grantval.TargetRepoPR {
		return grantval.Target{Kind: grantval.TargetRepo, Owner: t.Owner, Repo: t.Repo}.String(), true
	}
	return "", false
}
