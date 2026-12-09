package githubpolicy

import (
	"errors"
	"strings"
)

// AgentPlaceholder is the template token in GitHub credential group rules that
// expands to the requesting agent's bare allocated name.
const AgentPlaceholder = "{agent}"

func validateRefName(kind RefKind, name string) error {
	if kind == RefKindTag {
		return ValidateUTF8TagName(name)
	}
	return ValidateUTF8BranchName(name)
}

func validateRefPattern(kind RefKind, pattern string) error {
	if pattern == "" {
		return &RefNameError{Kind: kind, Reason: RefNameEmpty, Value: pattern}
	}
	if pattern == "*" {
		return nil
	}
	prefix, hasStar := strings.CutSuffix(pattern, "*")
	if !hasStar {
		return validateRefName(kind, pattern)
	}
	if strings.Contains(prefix, "*") {
		return &RefNameError{Kind: kind, Reason: RefNameInvalidWildcard, Value: pattern}
	}
	// A prefix pattern ending in '*' can match a valid Git ref name iff
	// prefix + "x" is a valid ref name of the same kind.
	if err := validateRefName(kind, prefix+"x"); err != nil {
		var refErr *RefNameError
		if errors.As(err, &refErr) {
			return &RefNameError{Kind: kind, Reason: refErr.Reason, Value: pattern}
		}
		return err
	}
	return nil
}

// ValidateBranchPattern validates an exact Git branch name or a prefix pattern
// ending in a single trailing '*'.
func ValidateBranchPattern(pattern string) error {
	return validateRefPattern(RefKindBranch, pattern)
}

// ValidateTagPattern validates an exact Git tag name or a prefix pattern ending
// in a single trailing '*'.
func ValidateTagPattern(pattern string) error {
	return validateRefPattern(RefKindTag, pattern)
}

func validateRuleRefPattern(kind RefKind, pattern string) error {
	if pattern == "" {
		return &RefNameError{Kind: kind, Reason: RefNameEmpty, Value: pattern}
	}
	// Substitute valid placeholder occurrences with a valid agent name, then
	// reject any leftover '{' or '}' so typos like {agents} fail validation.
	expanded := strings.ReplaceAll(pattern, AgentPlaceholder, "agent")
	if strings.ContainsAny(expanded, "{}") {
		return &RefNameError{Kind: kind, Reason: RefNameInvalidPlaceholder, Value: pattern}
	}
	if err := validateRefPattern(kind, expanded); err != nil {
		var refErr *RefNameError
		if errors.As(err, &refErr) {
			return &RefNameError{Kind: kind, Reason: refErr.Reason, Value: pattern}
		}
		return err
	}
	return nil
}

// ValidateRuleBranchPattern validates a credential-group rule branch pattern,
// allowing the {agent} placeholder and an optional trailing '*'.
func ValidateRuleBranchPattern(pattern string) error {
	return validateRuleRefPattern(RefKindBranch, pattern)
}

// ValidateRuleTagPattern validates a credential-group rule tag pattern,
// allowing the {agent} placeholder and an optional trailing '*'.
func ValidateRuleTagPattern(pattern string) error {
	return validateRuleRefPattern(RefKindTag, pattern)
}

// ExpandAgentPattern substitutes {agent} with agentName in pattern.
// If pattern contains {agent} and agentName is empty, ok is false.
func ExpandAgentPattern(pattern, agentName string) (string, bool) {
	if !strings.Contains(pattern, AgentPlaceholder) {
		return pattern, true
	}
	if agentName == "" {
		return "", false
	}
	return strings.ReplaceAll(pattern, AgentPlaceholder, agentName), true
}

// MatchRefPattern reports whether a concrete ref name (branch or tag without
// refs/heads/ or refs/tags/) matches pattern (exact or trailing '*').
func MatchRefPattern(pattern, ref string) bool {
	if pattern == "" || ref == "" {
		return false
	}
	if prefix, ok := strings.CutSuffix(pattern, "*"); ok {
		return strings.HasPrefix(ref, prefix)
	}
	return pattern == ref
}

// PatternCovers reports whether every concrete ref matched by reqPattern is
// also matched by heldPattern (both exact or trailing '*').
func PatternCovers(heldPattern, reqPattern string) bool {
	if heldPattern == "" || reqPattern == "" {
		return false
	}
	if heldPrefix, heldWild := strings.CutSuffix(heldPattern, "*"); heldWild {
		if reqPrefix, reqWild := strings.CutSuffix(reqPattern, "*"); reqWild {
			return strings.HasPrefix(reqPrefix, heldPrefix)
		}
		return strings.HasPrefix(reqPattern, heldPrefix)
	}
	if strings.HasSuffix(reqPattern, "*") {
		return false
	}
	return heldPattern == reqPattern
}

// BranchOwnerFromPattern extracts the agent name from a branch name or pattern
// under "agent/<name>/..." (or exact "agent/<name>"). It returns false when
// the pattern is not inside a single named agent's prefix (e.g. "agent/*" or
// "main").
func BranchOwnerFromPattern(pattern string) (string, bool) {
	rest, ok := strings.CutPrefix(pattern, "agent/")
	if !ok || rest == "" {
		return "", false
	}
	owner, _, _ := strings.Cut(rest, "/")
	if owner == "" || strings.Contains(owner, "*") {
		return "", false
	}
	return owner, true
}
