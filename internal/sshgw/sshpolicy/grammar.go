package sshpolicy

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// PermSignCommit is the permission for signing commits with the configured
// signing key (§7). It takes no target.
const PermSignCommit = "sign:commit"

// PermSignTag is the permission for signing annotated tags with the configured
// signing key. It takes no target and is independent of sign:commit.
const PermSignTag = "sign:tag"

// IsSignPermission reports whether perm is one of the built-in signing
// permissions (sign:commit or sign:tag).
func IsSignPermission(perm string) bool {
	return perm == PermSignCommit || perm == PermSignTag
}

// PermissionPrefix starts every SSH box permission name
// (`ssh:<box>:<account>[:exec]`), including the credential group rule
// wildcard ssh:*.
const PermissionPrefix = "ssh:"

var (
	reBox     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	reAccount = regexp.MustCompile(`^[a-z_][a-z0-9._-]{0,31}$`)
)

// ValidBoxName reports whether s is a valid configured box identifier.
func ValidBoxName(s string) bool {
	return reBox.MatchString(s)
}

// ValidAccountName reports whether s is a valid SSH box account identifier.
func ValidAccountName(s string) bool {
	return reAccount.MatchString(s)
}

// ParsePermission parses an `ssh:<box>:<account>[:exec]` permission.
// With a non-nil catalog the box and account must be configured.
func ParsePermission(perm string, cat *grantval.Catalog) (box, account, mode string, err error) {
	parts := strings.Split(perm, ":")
	if len(parts) != 3 && len(parts) != 4 {
		return "", "", "", fmt.Errorf("invalid ssh permission %q", perm)
	}
	box, account = parts[1], parts[2]
	if !reBox.MatchString(box) {
		return "", "", "", fmt.Errorf("invalid box name %q in %q", box, perm)
	}
	if !reAccount.MatchString(account) {
		return "", "", "", fmt.Errorf("invalid account name %q in %q", account, perm)
	}
	if len(parts) == 4 {
		mode = parts[3]
		if mode != "exec" {
			return "", "", "", fmt.Errorf("invalid ssh permission suffix %q in %q", mode, perm)
		}
	}
	if cat != nil {
		accounts, ok := cat.Boxes[box]
		if !ok {
			return "", "", "", fmt.Errorf("unknown box %q", box)
		}
		if _, ok := accounts[account]; !ok {
			return "", "", "", fmt.Errorf("unknown account %q on box %q", account, box)
		}
	}
	return box, account, mode, nil
}

// ParseSignPair parses a built-in signing permission (sign:commit or
// sign:tag), which takes no target.
func ParseSignPair(permission, rawTarget string) (grantval.Pair, error) {
	if !IsSignPermission(permission) {
		return grantval.Pair{}, fmt.Errorf("unknown signing permission %q", permission)
	}
	if rawTarget != "" {
		return grantval.Pair{}, fmt.Errorf("permission %q does not take a target (got %q)", permission, rawTarget)
	}
	return grantval.Pair{Permission: permission, Target: grantval.Target{Kind: grantval.TargetNone}}, nil
}

// ParsePair parses an `ssh:<box>:<account>[:exec]` permission and its
// box target, which defaults to the permission's box and must equal it.
func ParsePair(permission, rawTarget string, cat *grantval.Catalog) (grantval.Pair, error) {
	box, _, _, err := ParsePermission(permission, cat)
	if err != nil {
		return grantval.Pair{}, err
	}
	if rawTarget == "" {
		rawTarget = box
	}
	target, err := ParseBoxTarget(rawTarget, cat)
	if err != nil {
		return grantval.Pair{}, fmt.Errorf("permission %q: %w", permission, err)
	}
	if target.Box != box {
		return grantval.Pair{}, fmt.Errorf("permission %q target %q must match box %q", permission, target.Box, box)
	}
	return grantval.Pair{Permission: permission, Target: target}, nil
}

// ParseBoxTarget parses and validates a box target name.
func ParseBoxTarget(raw string, cat *grantval.Catalog) (grantval.Target, error) {
	if len(raw) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(raw) || !reBox.MatchString(raw) {
		return grantval.Target{}, fmt.Errorf("invalid box target %q", raw)
	}
	if cat != nil {
		if _, ok := cat.Boxes[raw]; !ok {
			return grantval.Target{}, fmt.Errorf("unknown box %q", raw)
		}
	}
	return grantval.Target{Kind: grantval.TargetBox, Box: raw}, nil
}

// CoversMode reports whether the held `ssh:<box>:<account>` pair covers its
// narrowed `:exec` variant on the same box.
func CoversMode(held, req grantval.Pair) bool {
	return held.Target == req.Target && held.Target.Kind == grantval.TargetBox &&
		strings.HasPrefix(held.Permission, "ssh:") && strings.Count(held.Permission, ":") == 2 &&
		req.Permission == held.Permission+":exec"
}

// WidePair returns the base box pair that can cover an exec pair.
func WidePair(p grantval.Pair) (grantval.Pair, bool) {
	if p.Target.Kind != grantval.TargetBox || !strings.HasPrefix(p.Permission, "ssh:") {
		return grantval.Pair{}, false
	}
	if base, ok := strings.CutSuffix(p.Permission, ":exec"); ok && strings.Count(base, ":") == 2 {
		p.Permission = base
		return p, true
	}
	return grantval.Pair{}, false
}
