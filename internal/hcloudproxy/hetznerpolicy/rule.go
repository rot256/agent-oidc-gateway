package hetznerpolicy

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// Permission name prefixes of the Hetzner Cloud and Hetzner Storage Box
// permissions, including the credential group rule wildcards hcloud:* and
// hetzner:storage:*.
const (
	hcloudPermissionPrefix  = "hcloud:"
	storagePermissionPrefix = "hetzner:storage:"
)

var validHCloudRulePerms = map[string]struct{}{
	"hcloud:*":         {},
	"hcloud:read":      {},
	"hcloud:write":     {},
	"hcloud:dangerous": {},
	"hcloud:dns":       {},
}

var validHetznerStorageRulePerms = map[string]struct{}{
	"hetzner:storage:*":         {},
	"hetzner:storage:read":      {},
	"hetzner:storage:write":     {},
	"hetzner:storage:dangerous": {},
}

// IsRulePermission reports whether the credential group rule permission
// perm belongs to Hetzner: it starts with hcloud: or hetzner:storage:.
// Other hetzner: permissions are not Hetzner rules.
func IsRulePermission(perm string) bool {
	return strings.HasPrefix(perm, hcloudPermissionPrefix) || strings.HasPrefix(perm, storagePermissionPrefix)
}

// ProjectRule holds the parsed patterns of an `hcloud:<perm> [target]` or
// `hetzner:storage:<perm> [target]` credential group rule.
// config.CredentialRule embeds it.
type ProjectRule struct {
	ProjectPattern  string // Hetzner project name pattern (hcloud:*)
	LabelKeyPattern string // Hetzner label key pattern (hcloud:* with '[k=v]')
	LabelValPattern string // Hetzner label value pattern (hcloud:* with '[k=v]')
	HasLabel        bool
	ZonePattern     string // lowercased DNS zone pattern (hcloud:dns)
	RecordPattern   string // lowercased DNS record-name pattern (hcloud:dns)
	HasZone         bool
	HasRecord       bool
}

// ParseRule parses an `hcloud:<perm> [target]` or `hetzner:storage:<perm>
// [target]` credential group rule (perm must satisfy IsRulePermission) into
// its canonical rule target and patterns: any project, a project pattern
// optionally narrowed by a `[<key>=<value>]` label pattern, or for
// hcloud:dns a `<project>[/<zone>[/<record>]]` pattern with the zone and
// record lowercased. The error text omits the rule; config adds it.
func ParseRule(perm, target string) (string, ProjectRule, error) {
	if strings.HasPrefix(perm, hcloudPermissionPrefix) {
		if _, ok := validHCloudRulePerms[perm]; !ok {
			return "", ProjectRule{}, fmt.Errorf("unknown hcloud permission %q", perm)
		}
	} else if _, ok := validHetznerStorageRulePerms[perm]; !ok {
		return "", ProjectRule{}, fmt.Errorf("unknown hetzner:storage permission %q", perm)
	}
	return parseHCloudCredentialRule(perm, target)
}

func parseHCloudCredentialRule(perm, target string) (string, ProjectRule, error) {
	if target == "" || target == "*" {
		return target, ProjectRule{ProjectPattern: "*"}, nil
	}
	if perm == PermHCloudDNS {
		return parseHCloudDNSCredentialRule(target)
	}
	openIdx := strings.IndexByte(target, '[')
	closeIdx := strings.IndexByte(target, ']')
	if openIdx >= 0 || closeIdx >= 0 {
		if perm == PermHCloudRead || perm == PermHetznerStorageRead {
			return "", ProjectRule{}, fmt.Errorf("%s does not take a label selector", perm)
		}
		if openIdx <= 0 || closeIdx != len(target)-1 || strings.IndexByte(target[openIdx+1:], '[') >= 0 {
			return "", ProjectRule{}, fmt.Errorf("invalid label target %q", target)
		}
		projPat := target[:openIdx]
		if strings.ContainsAny(projPat, "/=") {
			return "", ProjectRule{}, fmt.Errorf("invalid project pattern %q", projPat)
		}
		inner := target[openIdx+1 : closeIdx]
		kPat, vPat, ok := strings.Cut(inner, "=")
		if !ok || kPat == "" || vPat == "" || strings.Contains(vPat, "=") {
			return "", ProjectRule{}, fmt.Errorf("invalid label selector %q", inner)
		}
		return target, ProjectRule{
			ProjectPattern:  projPat,
			LabelKeyPattern: kPat,
			LabelValPattern: vPat,
			HasLabel:        true,
		}, nil
	}
	if strings.ContainsAny(target, "/=") {
		return "", ProjectRule{}, fmt.Errorf("invalid project target %q", target)
	}
	return target, ProjectRule{
		ProjectPattern: target,
	}, nil
}

func parseHCloudDNSCredentialRule(target string) (string, ProjectRule, error) {
	if strings.ContainsAny(target, "[]=") {
		return "", ProjectRule{}, errors.New("hcloud:dns target cannot contain label brackets")
	}
	parts := strings.Split(target, "/")
	if len(parts) < 1 || len(parts) > 3 {
		return "", ProjectRule{}, fmt.Errorf("invalid hcloud:dns target %q", target)
	}
	projPat := parts[0]
	if projPat == "" {
		return "", ProjectRule{}, errors.New("empty project pattern")
	}
	if len(parts) == 1 {
		return projPat, ProjectRule{
			ProjectPattern: projPat,
		}, nil
	}
	zonePat := strings.ToLower(parts[1])
	if zonePat == "" {
		return "", ProjectRule{}, errors.New("empty zone pattern")
	}
	if len(parts) == 2 {
		return projPat + "/" + zonePat, ProjectRule{
			ProjectPattern: projPat,
			ZonePattern:    zonePat,
			HasZone:        true,
		}, nil
	}
	recPat := strings.ToLower(parts[2])
	if recPat == "" {
		return "", ProjectRule{}, errors.New("empty record-name pattern")
	}
	return projPat + "/" + zonePat + "/" + recPat, ProjectRule{
		ProjectPattern: projPat,
		ZonePattern:    zonePat,
		RecordPattern:  recPat,
		HasZone:        true,
		HasRecord:      true,
	}, nil
}

// MatchesProject reports whether pair falls inside the Hetzner rule with
// permission rulePerm (a Hetzner permission or the hcloud:* or
// hetzner:storage:* wildcard), rule target ruleTarget and patterns r. An
// hcloud: rule matches only hcloud: pairs and a hetzner:storage: rule only
// hetzner:storage: pairs.
func (r ProjectRule) MatchesProject(rulePerm, ruleTarget string, pair grantval.Pair) bool {
	switch {
	case strings.HasPrefix(rulePerm, hcloudPermissionPrefix):
		if !strings.HasPrefix(pair.Permission, hcloudPermissionPrefix) {
			return false
		}
		if rulePerm != "hcloud:*" && rulePerm != pair.Permission {
			return false
		}
		if pair.Target.Project == "" || strings.ContainsAny(pair.Target.Project, "[]=/") {
			return false
		}
		if pair.Permission == PermHCloudDNS {
			if pair.Target.Kind != grantval.TargetHCloudDNS || pair.Target.Zone == "" {
				return false
			}
			if r.HasLabel {
				return false
			}
			if ruleTarget == "" || ruleTarget == "*" {
				return true
			}
			if !matchGlobNoHetznerSep(r.ProjectPattern, pair.Target.Project) {
				return false
			}
			if r.HasZone {
				if !matchGlobNoHetznerSep(r.ZonePattern, strings.ToLower(pair.Target.Zone)) {
					return false
				}
			}
			if r.HasRecord {
				if pair.Target.RecordName == "" {
					return false
				}
				if !grantval.MatchExactOrGlob(r.RecordPattern, strings.ToLower(pair.Target.RecordName)) {
					return false
				}
			}
			return true
		}
		if pair.Target.Kind != grantval.TargetHetznerProject {
			return false
		}
		if ruleTarget == "" || ruleTarget == "*" {
			return true
		}
		if !matchGlobNoHetznerSep(r.ProjectPattern, pair.Target.Project) {
			return false
		}
		if r.HasLabel {
			if !pair.Target.HasLabel {
				return false
			}
			if !grantval.MatchExactOrGlob(r.LabelKeyPattern, pair.Target.LabelKey) {
				return false
			}
			if !grantval.MatchExactOrGlob(r.LabelValPattern, pair.Target.LabelValue) {
				return false
			}
		}
		return true

	case strings.HasPrefix(rulePerm, storagePermissionPrefix):
		if !strings.HasPrefix(pair.Permission, storagePermissionPrefix) {
			return false
		}
		if rulePerm != "hetzner:storage:*" && rulePerm != pair.Permission {
			return false
		}
		if pair.Target.Kind != grantval.TargetHetznerProject || pair.Target.Project == "" {
			return false
		}
		if strings.ContainsAny(pair.Target.Project, "[]=/") {
			return false
		}
		if ruleTarget == "" || ruleTarget == "*" {
			return true
		}
		if !matchGlobNoHetznerSep(r.ProjectPattern, pair.Target.Project) {
			return false
		}
		if r.HasLabel {
			if !pair.Target.HasLabel {
				return false
			}
			if !grantval.MatchExactOrGlob(r.LabelKeyPattern, pair.Target.LabelKey) {
				return false
			}
			if !grantval.MatchExactOrGlob(r.LabelValPattern, pair.Target.LabelValue) {
				return false
			}
		}
		return true

	default:
		return false
	}
}

// matchGlobNoHetznerSep matches pattern against s with '*' never crossing '[', ']', '/', or '='.
func matchGlobNoHetznerSep(pattern, s string) bool {
	return grantval.MatchGlobWithDeny(pattern, s, "[]/=")
}

// GrantsOn returns the grants, as permission=target, that the rule with
// permission rulePerm (a Hetzner permission or a wildcard), rule target
// ruleTarget and patterns r allows on project: the rule's target with its
// project pattern replaced by project. Zone, record and label value
// patterns stay as written; an hcloud:dns rule naming no zone gives
// <project>/<zone>. A label rule gives one grant per key in
// scopeLabelKeys, the project's configured scope label keys, that its key
// pattern matches, since ParseHetznerProjectTarget refuses any other key.
// It returns nil when the rule does not cover project.
func (r ProjectRule) GrantsOn(rulePerm, ruleTarget, project string, scopeLabelKeys []string) []string {
	if ruleTarget != "" && ruleTarget != "*" && !matchGlobNoHetznerSep(r.ProjectPattern, project) {
		return nil
	}
	var out []string
	for _, perm := range concretePermissions(rulePerm) {
		switch {
		case perm == PermHCloudDNS:
			if r.HasLabel {
				continue
			}
			target := project + "/<zone>"
			if r.HasZone {
				target = project + "/" + r.ZonePattern
			}
			if r.HasRecord {
				target += "/" + r.RecordPattern
			}
			out = append(out, perm+"="+target)
		case r.HasLabel:
			if perm == PermHCloudRead || perm == PermHetznerStorageRead {
				continue
			}
			for _, key := range scopeLabelKeys {
				if grantval.MatchExactOrGlob(r.LabelKeyPattern, key) {
					out = append(out, perm+"="+project+"["+key+"="+r.LabelValPattern+"]")
				}
			}
		default:
			out = append(out, perm+"="+project)
		}
	}
	return out
}

// concretePermissions lists the permissions a rule permission names: the
// members of a family wildcard, or the permission itself.
func concretePermissions(rulePerm string) []string {
	switch rulePerm {
	case "hcloud:*":
		return []string{PermHCloudRead, PermHCloudWrite, PermHCloudDangerous, PermHCloudDNS}
	case "hetzner:storage:*":
		return []string{PermHetznerStorageRead, PermHetznerStorageWrite, PermHetznerStorageDangerous}
	default:
		return []string{rulePerm}
	}
}

// hasStandingPair reports whether the rule names one pair per project for
// the concrete permission perm: exact names for any label, DNS zone and
// record. A '*' in a label, zone or record pattern leaves the concrete name
// to the request, so such a rule is not standing access for perm.
func (r ProjectRule) hasStandingPair(perm string) bool {
	exact := func(s string) bool { return !strings.Contains(s, "*") }
	switch {
	case !IsPermission(perm):
		return false
	case perm == PermHCloudDNS:
		return r.HasZone && exact(r.ZonePattern) && (!r.HasRecord || exact(r.RecordPattern))
	case r.HasLabel:
		return exact(r.LabelKeyPattern) && exact(r.LabelValPattern)
	default:
		return true
	}
}

// HasStandingPairs reports whether the rule names one pair per project for
// at least one permission it covers, so that it can be standing access.
func (r ProjectRule) HasStandingPairs(rulePerm string) bool {
	return slices.ContainsFunc(concretePermissions(rulePerm), r.hasStandingPair)
}

// StandingPairs returns the pairs that this rule grants on project as
// standing access: one per permission it covers that names one pair, when
// the project matches. A family wildcard such as hcloud:* gives each of its
// members that does.
func (r ProjectRule) StandingPairs(rulePerm, ruleTarget, project string) []grantval.Pair {
	if project == "" {
		return nil
	}
	var out []grantval.Pair
	for _, perm := range concretePermissions(rulePerm) {
		if !r.hasStandingPair(perm) {
			continue
		}
		target := grantval.Target{Kind: grantval.TargetHetznerProject, Project: project}
		switch {
		case perm == PermHCloudDNS:
			target = grantval.Target{Kind: grantval.TargetHCloudDNS, Project: project, Zone: r.ZonePattern, RecordName: r.RecordPattern}
		case r.HasLabel:
			target.HasLabel, target.LabelKey, target.LabelValue = true, r.LabelKeyPattern, r.LabelValPattern
		}
		pair := grantval.Pair{Permission: perm, Target: target}
		if r.MatchesProject(rulePerm, ruleTarget, pair) {
			out = append(out, pair)
		}
	}
	return out
}
