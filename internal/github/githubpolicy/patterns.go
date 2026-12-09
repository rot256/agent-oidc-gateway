package githubpolicy

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// AgentPlaceholder is the template token in GitHub credential group rules that
// expands to the requesting agent's bare allocated name.
const AgentPlaceholder = "{agent}"

// ValidateRefPattern validates an exact Git branch or tag name, or a prefix
// pattern ending in a single trailing '*'.
func ValidateRefPattern(pattern string) error {
	if pattern == "" || len(pattern) > 255 || !utf8.ValidString(pattern) {
		return fmt.Errorf("invalid ref pattern %q", pattern)
	}
	if pattern == "*" {
		return nil
	}
	prefix, hasStar := strings.CutSuffix(pattern, "*")
	if !hasStar {
		return ValidateBranchName(pattern)
	}
	if strings.Contains(prefix, "*") {
		return fmt.Errorf("invalid ref pattern %q: wildcard '*' is only allowed at the end", pattern)
	}
	if strings.HasPrefix(prefix, "-") || strings.HasPrefix(prefix, "refs/") ||
		strings.HasPrefix(prefix, "/") || strings.HasPrefix(prefix, ".") ||
		strings.Contains(prefix, "//") || strings.Contains(prefix, "..") ||
		strings.Contains(prefix, "@{") || prefix == "@" {
		return fmt.Errorf("invalid ref pattern %q", pattern)
	}
	for _, r := range prefix {
		if r <= 0x20 || r == 0x7f || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) || unicode.IsSpace(r) {
			return fmt.Errorf("invalid control/format character in ref pattern %q", pattern)
		}
		if strings.ContainsRune("~^:?*[\\", r) {
			return fmt.Errorf("invalid character %q in ref pattern %q", r, pattern)
		}
	}
	// Check completed path segments (everything before the last '/').
	if slash := strings.LastIndexByte(prefix, '/'); slash >= 0 {
		for seg := range strings.SplitSeq(prefix[:slash], "/") {
			if seg == "" || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".lock") {
				return fmt.Errorf("invalid ref pattern segment %q in %q", seg, pattern)
			}
		}
		// Partial trailing segment after the last '/' cannot start with '.'.
		tail := prefix[slash+1:]
		if strings.HasPrefix(tail, ".") {
			return fmt.Errorf("invalid ref pattern segment %q in %q", tail, pattern)
		}
	}
	return nil
}

// ValidateRuleRefPattern validates a credential-group rule branch or tag
// pattern, allowing the {agent} placeholder and an optional trailing '*'.
func ValidateRuleRefPattern(pattern string) error {
	if pattern == "" || len(pattern) > 255 {
		return fmt.Errorf("invalid ref pattern %q", pattern)
	}
	// Substitute valid placeholder occurrences with a valid agent name, then
	// reject any leftover '{' or '}' so typos like {agents} fail validation.
	expanded := strings.ReplaceAll(pattern, AgentPlaceholder, "agent")
	if strings.ContainsAny(expanded, "{}") {
		return fmt.Errorf("invalid placeholder in ref pattern %q (only %s is supported)", pattern, AgentPlaceholder)
	}
	return ValidateRefPattern(expanded)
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
