package grants

import "testing"

// An approval-free rule never makes an unclassified permission standing
// access: eligibility is an explicit allowlist, false by default.
func TestStandingEligibleDefaultsFalse(t *testing.T) {
	for _, perm := range []string{"github:admin", "hcloud:root", "example:new", "", "*"} {
		if got := ClassifyStanding(perm); got != StandingUndecided {
			t.Errorf("ClassifyStanding(%q) = %v, want undecided", perm, got)
		}
		if StandingEligible(perm) {
			t.Errorf("StandingEligible(%q) = true for an unclassified permission", perm)
		}
	}
	// Operator policy decides: raw secrets (without a budget) and dangerous
	// Hetzner permissions may be standing access.
	for _, perm := range []string{"token:raw", "hcloud:dangerous", "hetzner:storage:dangerous"} {
		if !StandingEligible(perm) {
			t.Errorf("StandingEligible(%q) = false, want standing access", perm)
		}
	}
	for _, perm := range []string{"aws:assume", "gateway:logs"} {
		if StandingEligible(perm) {
			t.Errorf("StandingEligible(%q) = true, want instant only", perm)
		}
	}
}
