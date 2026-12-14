package statuspage

import (
	"slices"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

// capabilityNote is one line under a capability's name: a warning carried
// by one of its pairs, kept visible while the pairs are collapsed.
type capabilityNote struct {
	Text  string
	Class string
}

// capabilityGroupView is a set of pairs requested through one capability:
// its name, target and description, the warnings of its pairs, and the
// pairs themselves, collapsed by default.
type capabilityGroupView struct {
	Name        string
	Target      string
	Description string
	// Term is when the group's access ends, on the Agents page.
	Term string
	// Partial marks a set whose pairs are not all live any more; Ended
	// names the pairs that are not.
	Partial  bool
	Ended    []string
	Warnings []capabilityNote
	List     permissionListView
}

// splitCapabilityInputs separates the inputs requested through a
// capability, grouped by capability and target in first-seen order, from
// the others. refs[i] is the capability of inputs[i].
func splitCapabilityInputs(inputs []permissionInput, refs []config.CapabilityRef) (groups []config.CapabilityRef, grouped map[config.CapabilityRef][]permissionInput, rest []permissionInput) {
	grouped = make(map[config.CapabilityRef][]permissionInput)
	for i, in := range inputs {
		ref := refs[i]
		if ref.IsZero() {
			rest = append(rest, in)
			continue
		}
		if _, ok := grouped[ref]; !ok {
			groups = append(groups, ref)
		}
		grouped[ref] = append(grouped[ref], in)
	}
	return groups, grouped, rest
}

// buildCapabilityGroup renders the inputs of one capability as a
// collapsed list under list's terms, with the warnings of its pairs.
func buildCapabilityGroup(ref config.CapabilityRef, description string, inputs []permissionInput, colliding map[string]bool, list permissionListView) (capabilityGroupView, bool) {
	entries, ok := buildPermissionEntriesWith(inputs, colliding, list.SharedTerm, list.SharedApprover)
	if !ok {
		return capabilityGroupView{}, false
	}
	list.Entries = entries
	list.CardClass = "capability-pairs"
	return capabilityGroupView{
		Name: ref.Name, Target: ref.Target, Description: description,
		Warnings: capabilityWarnings(inputs),
		List:     list,
	}, true
}

// capabilityWarnings returns, once each, the warnings the pairs of inputs
// show on their own rows.
func capabilityWarnings(inputs []permissionInput) []capabilityNote {
	var out []capabilityNote
	add := func(text, class string) {
		note := capabilityNote{Text: text, Class: class}
		if !slices.Contains(out, note) {
			out = append(out, note)
		}
	}
	for _, in := range inputs {
		row := in.Row
		switch {
		case row.DefaultBranch.IsDefault():
			add("Can reach the default branch.", "danger-text")
		case row.DefaultBranch.IsUnchecked():
			add("Default branch: couldn't check", "warning-text")
		}
		if row.BranchOwner != "" {
			add("Includes a branch that belongs to agent "+row.BranchOwner+".", "danger-text")
		}
		if row.AllowDelete {
			if row.IsTag {
				add("Allows deleting matching tags.", "danger-text")
			} else {
				add("Allows deleting matching branches.", "danger-text")
			}
		}
		if row.AllowUpdate {
			add("Allows overwriting existing tags.", "danger-text")
		}
		if row.CanApprovePR {
			add("Can approve pull requests as the gateway's GitHub account.", "warning-text")
		}
		if row.Raw {
			add("Shares a raw secret: the agent's process receives the secret value.", "danger-text")
		} else if row.Dangerous && !row.DefaultBranch.IsDefault() {
			add("Includes a dangerous permission: "+row.Action+".", "danger-text")
		}
		if row.Unverified {
			add("A target could not be verified.", "danger-text")
		}
	}
	return out
}

// plainEntries lists inputs one row each, for a list whose rows could not
// be grouped by repository.
func plainEntries(inputs []permissionInput) []permissionEntry {
	entries := make([]permissionEntry, 0, len(inputs))
	for _, in := range inputs {
		r := in.Row
		entries = append(entries, permissionEntry{Row: &r})
	}
	return entries
}

// sessionCapability returns the agent's access from capability ref, or the
// zero value when the snapshot has none.
func sessionCapability(view credservice.SessionView, ref config.CapabilityRef) credservice.CapabilityAccess {
	for _, access := range view.Capabilities {
		if access.Name == ref.Name && access.Target == ref.Target {
			return access
		}
	}
	return credservice.CapabilityAccess{}
}
