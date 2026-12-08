package sshpolicy

import (
	"errors"
	"fmt"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// ValidateSignRule validates the target of a sign:commit credential group
// rule, which takes none. The error text omits the rule; config adds it.
func ValidateSignRule(target string) error {
	if target != "" {
		return errors.New("sign:commit does not take a target")
	}
	return nil
}

// ValidateRule validates the permission pattern of an `ssh:...` credential
// group rule: ssh:*, ssh:<boxglob>:<acctglob> or
// ssh:<boxglob>:<acctglob>:<exec|*>. The rule target (a box glob) is
// kept raw. The error text omits the rule; config adds it.
func ValidateRule(perm string) error {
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
	if len(parts) == 4 {
		if parts[3] == "sftp" {
			return errors.New("sftp mode is no longer supported; use :exec or whole-account ssh:<box>:<account>")
		}
		if parts[3] != "exec" && parts[3] != "*" {
			return fmt.Errorf("invalid ssh permission mode %q in %q", parts[3], perm)
		}
	}
	return nil
}

// MatchesBox reports whether pair falls inside the SSH rule with
// permission pattern rulePerm and box glob ruleTarget (empty matches any
// box).
func MatchesBox(rulePerm, ruleTarget string, pair grantval.Pair) bool {
	if !strings.HasPrefix(pair.Permission, "ssh:") {
		return false
	}
	if pair.Target.Kind != grantval.TargetBox || pair.Target.Box == "" {
		return false
	}
	if !matchSSHPermission(rulePerm, pair.Permission) {
		return false
	}
	if ruleTarget != "" && !grantval.MatchGlob(ruleTarget, pair.Target.Box) {
		return false
	}
	return true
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
	// A 3-part rule like "ssh:box1:agent" covers the exec mode as well.
	if len(patParts) == 3 {
		return grantval.MatchGlob(patParts[1], actParts[1]) && grantval.MatchGlob(patParts[2], actParts[2])
	}
	if len(patParts) == 4 {
		if !grantval.MatchGlob(patParts[1], actParts[1]) || !grantval.MatchGlob(patParts[2], actParts[2]) {
			return false
		}
		if patParts[3] == "*" {
			return true
		}
		return len(actParts) == 4 && actParts[3] == patParts[3]
	}
	return false
}
