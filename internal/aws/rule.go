package aws

// ValidateRule validates the target of an aws:assume credential group rule.
// An empty target is rejected.
func ValidateRule(target string) error {
	_, err := ParseTarget(target)
	return err
}

// MatchesTarget reports whether an aws:assume credential group rule with
// target ruleTarget allows the requested AWS target. An unparsable rule
// target matches nothing.
func MatchesTarget(ruleTarget string, request Target) bool {
	rule, err := ParseTarget(ruleTarget)
	return err == nil && rule.Matches(request)
}
