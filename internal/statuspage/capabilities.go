package statuspage

import (
	"fmt"
	"slices"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

const (
	rawSecretWarningText = "When the agent redeems this grant, its process receives the secret value. It can be copied and used outside the gateway. Revoking access cannot recall copies. Rotate the secret to invalidate them."
	prApprovalWarning    = "Can approve pull requests."
)

// permissionWarning is one warning line generated once per pair and shared
// between expanded permission rows and collapsed capability summaries.
type permissionWarning struct {
	Target      string
	Prefix      string
	Code        string
	CodeBdi     bool
	Bold        string
	BoldClass   string
	Suffix      string
	Class       string
	SkipWithTip bool
}

// capabilityGroupView is a set of pairs requested through one capability:
// its name, target and description, shared lifetime terms when distinct
// from the page heading, the warnings of its pairs, and the pairs
// themselves, collapsed by default.
type capabilityGroupView struct {
	Name        string
	Target      string
	Description string
	// SharedTerm carries the group's full lifetime (label, pill class, and
	// note) when a mixed request has no page-wide shared lifetime.
	SharedTerm *grantTerm
	// Term is when the group's access ends, on the Agents page.
	Term string
	// Partial marks a set whose pairs are not all live any more; Ended
	// names the pairs that are not.
	Partial  bool
	Ended    []string
	Warnings []permissionWarning
	List     permissionListView
}

// pairWarnings produces the canonical warnings for one permission row. Both
// the expanded row view and the collapsed capability summary render from
// this single source so warnings cannot drift between views.
func pairWarnings(row permissionRow) []permissionWarning {
	var out []permissionWarning
	switch {
	case row.DefaultBranch.IsDefault():
		if row.DefaultBranchPattern {
			if row.DefaultBranchName != "" {
				out = append(out, permissionWarning{
					Target: row.Target, Prefix: "Pattern can match the default branch (", Code: row.DefaultBranchName, Suffix: ").", Class: "danger-text",
				})
			} else {
				out = append(out, permissionWarning{
					Target: row.Target, Suffix: "Pattern can match the default branch.", Class: "danger-text",
				})
			}
		} else {
			out = append(out, permissionWarning{
				Target: row.Target, Suffix: "Default branch of this repository.", Class: "danger-text",
			})
		}
	case row.DefaultBranch.IsUnchecked():
		out = append(out, permissionWarning{
			Target: row.Target, Suffix: "Default branch: couldn't check", Class: "warning-text",
		})
	}
	if row.BranchOwner != "" {
		out = append(out, permissionWarning{
			Target: row.Target, Prefix: "Branch belongs to agent ", Code: row.BranchOwner, CodeBdi: true, Suffix: ".", Class: "danger-text",
		})
	}
	if row.AllowDelete {
		msg := "Allows deleting matching branches."
		if row.IsTag {
			msg = "Allows deleting matching tags."
		}
		out = append(out, permissionWarning{Target: row.Target, Suffix: msg, Class: "danger-text"})
	}
	if row.AllowUpdate {
		out = append(out, permissionWarning{Target: row.Target, Suffix: "Allows overwriting existing tags.", Class: "danger-text"})
	}
	if row.CanApprovePR {
		out = append(out, permissionWarning{Target: row.Target, Suffix: prApprovalWarning, Class: "warning-text"})
	}
	if row.StoredGone {
		out = append(out, permissionWarning{Target: row.Target, Suffix: "This stored secret has been deleted.", Class: "danger-text"})
	} else if row.Unverified {
		msg := row.RepoProblem
		if msg == "" {
			kind := row.EvidenceKind
			if kind == "" {
				kind = "Target"
			}
			msg = kind + " identity could not be verified."
		}
		out = append(out, permissionWarning{Target: row.Target, Suffix: msg, Class: "danger-text"})
	}
	if row.StoredRedeem && !row.StoredGone && row.StoredBy != "" {
		out = append(out, permissionWarning{Target: row.Target, Suffix: "The agent receives the secret value through gw run.", Class: "warning-text"})
	}
	if row.ReportedIP != "" {
		out = append(out, permissionWarning{
			Target: row.Target,
			Prefix: "Agent-reported IP ",
			Code:   row.ReportedIP,
			Suffix: " (unverified). Credentials are restricted to this address.",
			Class:  "warning-text",
		})
	}
	if row.Raw {
		out = append(out, permissionWarning{
			Target: row.Target, Suffix: rawSecretWarningText, Class: "danger-text", SkipWithTip: true,
		})
		rem := ""
		if row.RemainingRedemptions != nil && !row.Extension {
			rem = fmt.Sprintf(" (%d remaining)", *row.RemainingRedemptions)
		}
		if row.MaxRedemptions > 0 {
			out = append(out, permissionWarning{
				Target: row.Target,
				Suffix: fmt.Sprintf("Redemption Limit %d%s", row.MaxRedemptions, rem),
			})
		} else {
			out = append(out, permissionWarning{
				Target:    row.Target,
				Prefix:    "Redemption Limit ",
				Bold:      "Unlimited",
				BoldClass: "warning-text",
				Suffix:    rem,
			})
		}
	} else if row.RawDeliverable {
		out = append(out, permissionWarning{
			Target: row.Target,
			Suffix: "This secret can also be shared through a separate raw grant. This permission only forwards requests.",
			Class:  "warning-text",
		})
	}
	if row.GitHubToken {
		out = append(out, permissionWarning{Suffix: row.GitHubTokenWarning, Class: "danger-text", SkipWithTip: true})
	} else if !row.Raw && row.Dangerous && !row.DefaultBranch.IsDefault() {
		out = append(out, permissionWarning{
			Target: row.Target,
			Suffix: "Dangerous permission: " + row.Action + ".",
			Class:  "danger-text",
		})
	}
	return out
}

// capabilityGroupKey groups pairs by capability name, target, and recorded
// definition identity so concurrent live generations with the same name and
// target stay separate.
type capabilityGroupKey struct {
	Ref   config.CapabilityRef
	DefID string
}

// splitCapabilityInputs separates the inputs requested through a
// capability, grouped by capability, target, and definition identity in
// first-seen order, from the others. keys[i] identifies inputs[i].
func splitCapabilityInputs(inputs []permissionInput, keys []capabilityGroupKey) (groups []capabilityGroupKey, grouped map[capabilityGroupKey][]permissionInput, rest []permissionInput) {
	grouped = make(map[capabilityGroupKey][]permissionInput)
	for i, in := range inputs {
		key := keys[i]
		if key.Ref.IsZero() {
			rest = append(rest, in)
			continue
		}
		if _, ok := grouped[key]; !ok {
			groups = append(groups, key)
		}
		grouped[key] = append(grouped[key], in)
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

// capabilityWarnings collects every pair warning in inputs, preserving
// distinct targets and deduplicating identical (target, warning) entries.
func capabilityWarnings(inputs []permissionInput) []permissionWarning {
	var out []permissionWarning
	for _, in := range inputs {
		for _, w := range pairWarnings(in.Row) {
			w.SkipWithTip = false
			if !slices.Contains(out, w) {
				out = append(out, w)
			}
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

// sessionCapability returns the agent's access matching key by definition
// identity or own GrantIDs first, falling back to borrowed pair coverage
// only when neither matches.
func sessionCapability(view credservice.SessionView, key capabilityGroupKey, groupInputs []permissionInput) credservice.CapabilityAccess {
	grantIDs := make(map[string]struct{}, len(groupInputs))
	for _, in := range groupInputs {
		if in.Row.Grant != nil && in.Row.Grant.GrantID != "" {
			grantIDs[in.Row.Grant.GrantID] = struct{}{}
		}
	}
	var byBorrowed, fallback *credservice.CapabilityAccess
	for i := range view.Capabilities {
		access := &view.Capabilities[i]
		if access.Name != key.Ref.Name || access.Target != key.Ref.Target {
			continue
		}
		if key.DefID != "" && access.DefID != "" && access.DefID == key.DefID {
			return *access
		}
		if fallback == nil {
			fallback = access
		}
		if len(grantIDs) == 0 {
			continue
		}
		for _, gid := range access.GrantIDs {
			if _, ok := grantIDs[gid]; ok {
				return *access
			}
		}
		if byBorrowed == nil {
			for _, p := range access.Pairs {
				if _, ok := grantIDs[p.GrantID]; ok {
					byBorrowed = access
					break
				}
			}
		}
	}
	if byBorrowed != nil {
		return *byBorrowed
	}
	if fallback != nil {
		return *fallback
	}
	return credservice.CapabilityAccess{}
}
