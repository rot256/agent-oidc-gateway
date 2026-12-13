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
	// Operator policy decides: raw secrets (without a budget), AWS and
	// dangerous Hetzner permissions may be standing access.
	for _, perm := range []string{"token:raw", "aws:assume", "hcloud:dangerous", "hetzner:storage:dangerous", "sign:commit", "sign:tag"} {
		if !StandingEligible(perm) {
			t.Errorf("StandingEligible(%q) = false, want standing access", perm)
		}
	}
	if StandingEligible("gateway:logs") {
		t.Error("StandingEligible(gateway:logs) = true, want instant only")
	}
}
