package hetznerpolicy

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// Hetzner Cloud (hcloud:*) and Hetzner Storage Box (hetzner:storage:*)
// permission names.
const (
	PermHCloudRead              = "hcloud:read"
	PermHCloudWrite             = "hcloud:write"
	PermHCloudDangerous         = "hcloud:dangerous"
	PermHCloudDNS               = "hcloud:dns"
	PermHetznerStorageRead      = "hetzner:storage:read"
	PermHetznerStorageWrite     = "hetzner:storage:write"
	PermHetznerStorageDangerous = "hetzner:storage:dangerous"
)

// IsPermission reports whether permission governs Hetzner API proxy access.
func IsPermission(permission string) bool {
	switch permission {
	case PermHCloudRead, PermHCloudWrite, PermHCloudDangerous, PermHCloudDNS,
		PermHetznerStorageRead, PermHetznerStorageWrite, PermHetznerStorageDangerous:
		return true
	default:
		return false
	}
}

// ParsePair parses a Hetzner permission and its target: a project (read
// permissions), a project with an optional label selector (write and
// dangerous permissions) or a project DNS zone or record (hcloud:dns).
func ParsePair(permission, rawTarget string, cat *grantval.Catalog) (grantval.Pair, error) {
	switch permission {
	case PermHCloudRead, PermHetznerStorageRead:
		target, err := ParseHetznerProjectTarget(rawTarget, false, cat)
		if err != nil {
			return grantval.Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return grantval.Pair{Permission: permission, Target: target}, nil
	case PermHCloudWrite, PermHCloudDangerous, PermHetznerStorageWrite, PermHetznerStorageDangerous:
		target, err := ParseHetznerProjectTarget(rawTarget, true, cat)
		if err != nil {
			return grantval.Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return grantval.Pair{Permission: permission, Target: target}, nil
	case PermHCloudDNS:
		target, err := ParseHCloudDNSTarget(rawTarget, cat)
		if err != nil {
			return grantval.Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return grantval.Pair{Permission: permission, Target: target}, nil
	}
	return grantval.Pair{}, fmt.Errorf("unknown permission %q", permission)
}

var (
	reHetznerProject  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	reHetznerLabelSeg = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$`)
	reDNSLabel        = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ValidHetznerProjectName reports whether s is a valid configured Hetzner project identifier.
func ValidHetznerProjectName(s string) bool {
	return reHetznerProject.MatchString(s)
}

// ValidHetznerLabelKey reports whether key satisfies Hetzner's label key rules
// (optional DNS subdomain prefix up to 253 chars + "/" + 1..63 char name; the
// "hetzner.cloud/" prefix is reserved).
func ValidHetznerLabelKey(key string) bool {
	if key == "" || grantval.ContainsDisallowedRune(key) {
		return false
	}
	if prefix, name, hasSlash := strings.Cut(key, "/"); hasSlash {
		if strings.Contains(name, "/") || prefix == "" || len(prefix) > 253 {
			return false
		}
		if strings.EqualFold(prefix, "hetzner.cloud") {
			return false
		}
		for seg := range strings.SplitSeq(prefix, ".") {
			if !reDNSLabel.MatchString(seg) {
				return false
			}
		}
		return reHetznerLabelSeg.MatchString(name)
	}
	return reHetznerLabelSeg.MatchString(key)
}

// ValidHetznerLabelValue reports whether val satisfies Hetzner's label value rules.
// When allowEmpty is false (e.g. in ownership grants), empty values are rejected.
func ValidHetznerLabelValue(val string, allowEmpty bool) bool {
	if val == "" {
		return allowEmpty
	}
	if grantval.ContainsDisallowedRune(val) {
		return false
	}
	return reHetznerLabelSeg.MatchString(val)
}

// ParseHetznerProjectTarget parses `<project>` or (when allowLabel is true)
// `<project>[<label>=<value>]` into a canonical TargetHetznerProject.
func ParseHetznerProjectTarget(raw string, allowLabel bool, cat *grantval.Catalog) (grantval.Target, error) {
	if raw == "" || len(raw) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(raw) {
		return grantval.Target{}, fmt.Errorf("invalid hetzner project target %q", raw)
	}
	openIdx := strings.IndexByte(raw, '[')
	closeIdx := strings.IndexByte(raw, ']')
	if openIdx < 0 && closeIdx < 0 {
		if !ValidHetznerProjectName(raw) {
			return grantval.Target{}, fmt.Errorf("invalid hetzner project name %q", raw)
		}
		if cat != nil {
			if _, ok := cat.HetznerProjects[raw]; !ok {
				return grantval.Target{}, fmt.Errorf("unknown hetzner project %q", raw)
			}
		}
		return grantval.Target{Kind: grantval.TargetHetznerProject, Project: raw}, nil
	}
	if !allowLabel {
		return grantval.Target{}, fmt.Errorf("label selector not allowed on target %q", raw)
	}
	if openIdx <= 0 || closeIdx != len(raw)-1 || strings.IndexByte(raw[openIdx+1:], '[') >= 0 {
		return grantval.Target{}, fmt.Errorf("invalid hetzner label target %q (expected <project>[<label>=<value>])", raw)
	}
	project := raw[:openIdx]
	if !ValidHetznerProjectName(project) {
		return grantval.Target{}, fmt.Errorf("invalid hetzner project name %q", project)
	}
	inner := raw[openIdx+1 : closeIdx]
	labelKey, labelVal, ok := strings.Cut(inner, "=")
	if !ok || strings.Contains(labelVal, "=") {
		return grantval.Target{}, fmt.Errorf("invalid hetzner label selector %q (expected <label>=<value>)", inner)
	}
	if !ValidHetznerLabelKey(labelKey) {
		return grantval.Target{}, fmt.Errorf("invalid hetzner label key %q", labelKey)
	}
	if cat != nil {
		keys, ok := cat.HetznerProjects[project]
		if !ok {
			return grantval.Target{}, fmt.Errorf("unknown hetzner project %q", project)
		}
		if !slices.Contains(keys, labelKey) {
			return grantval.Target{}, fmt.Errorf("label key %q is not configured in hetzner.projects.%s.scope_label_keys", labelKey, project)
		}
	}
	if !ValidHetznerLabelValue(labelVal, false) {
		return grantval.Target{}, fmt.Errorf("invalid hetzner label value %q", labelVal)
	}
	return grantval.Target{
		Kind:       grantval.TargetHetznerProject,
		Project:    project,
		LabelKey:   labelKey,
		LabelValue: labelVal,
		HasLabel:   true,
	}, nil
}

// CanonicalDNSZoneName validates and lowercases a Hetzner DNS zone name
// (no trailing dot, at least two DNS labels, no wildcards, max 253 bytes).
func CanonicalDNSZoneName(raw string) (string, error) {
	if raw == "" || len(raw) > 253 || grantval.ContainsDisallowedRune(raw) {
		return "", fmt.Errorf("invalid DNS zone name %q", raw)
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, ".") || strings.HasSuffix(lower, ".") || strings.Contains(lower, "..") {
		return "", fmt.Errorf("invalid DNS zone name %q", raw)
	}
	labels := strings.Split(lower, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("DNS zone name %q must include a public suffix", raw)
	}
	for _, lbl := range labels {
		if !reDNSLabel.MatchString(lbl) {
			return "", fmt.Errorf("invalid DNS zone label %q in %q", lbl, raw)
		}
	}
	return lower, nil
}

// CanonicalDNSRecordName validates and lowercases a Hetzner DNS RRSet record
// name ("@" for zone apex, or dot-separated relative labels without trailing
// dot or wildcards).
func CanonicalDNSRecordName(raw string) (string, error) {
	if raw == "" || len(raw) > 253 || grantval.ContainsDisallowedRune(raw) {
		return "", fmt.Errorf("invalid DNS record name %q", raw)
	}
	if raw == "@" {
		return "@", nil
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, ".") || strings.HasSuffix(lower, ".") || strings.Contains(lower, "..") {
		return "", fmt.Errorf("invalid DNS record name %q", raw)
	}
	for seg := range strings.SplitSeq(lower, ".") {
		if len(seg) == 0 || len(seg) > 63 {
			return "", fmt.Errorf("invalid DNS record label %q in %q", seg, raw)
		}
		if seg[0] == '-' || seg[len(seg)-1] == '-' {
			return "", fmt.Errorf("invalid DNS record label %q in %q", seg, raw)
		}
		for i := 0; i < len(seg); i++ {
			c := seg[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
				return "", fmt.Errorf("invalid character %q in DNS record name %q", c, raw)
			}
		}
	}
	return lower, nil
}

// ParseHCloudDNSTarget parses `<project>/<zone>` or `<project>/<zone>/<record-name>`
// into a canonical TargetHCloudDNS.
func ParseHCloudDNSTarget(raw string, cat *grantval.Catalog) (grantval.Target, error) {
	if raw == "" || len(raw) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(raw) {
		return grantval.Target{}, fmt.Errorf("invalid hcloud:dns target %q", raw)
	}
	parts := strings.Split(raw, "/")
	if len(parts) != 2 && len(parts) != 3 {
		return grantval.Target{}, fmt.Errorf("invalid hcloud:dns target %q (expected <project>/<zone> or <project>/<zone>/<record-name>)", raw)
	}
	project := parts[0]
	if !ValidHetznerProjectName(project) {
		return grantval.Target{}, fmt.Errorf("invalid hetzner project name %q", project)
	}
	if cat != nil {
		if _, ok := cat.HetznerProjects[project]; !ok {
			return grantval.Target{}, fmt.Errorf("unknown hetzner project %q", project)
		}
	}
	zone, err := CanonicalDNSZoneName(parts[1])
	if err != nil {
		return grantval.Target{}, err
	}
	var recordName string
	if len(parts) == 3 {
		recordName, err = CanonicalDNSRecordName(parts[2])
		if err != nil {
			return grantval.Target{}, err
		}
	}
	return grantval.Target{
		Kind:       grantval.TargetHCloudDNS,
		Project:    project,
		Zone:       zone,
		RecordName: recordName,
	}, nil
}

// Covers reports whether the held Hetzner pair covers the requested one
// beyond exact equality: an unlabeled project-wide write or dangerous
// grant covers its labeled variants (and write covers read) on the same
// project, and a zone-wide hcloud:dns grant covers the records of its
// zone. It is false for every other pair.
func Covers(held, req grantval.Pair) bool {
	if held.Target.Kind == grantval.TargetHetznerProject && req.Target.Kind == grantval.TargetHetznerProject &&
		held.Target.Project == req.Target.Project && !held.Target.HasLabel {
		// Unlabeled project-wide hcloud:write covers hcloud:read and labeled hcloud:write.
		if held.Permission == PermHCloudWrite && (req.Permission == PermHCloudRead || req.Permission == PermHCloudWrite) {
			return true
		}
		// Unlabeled project-wide hcloud:dangerous covers labeled hcloud:dangerous.
		if held.Permission == PermHCloudDangerous && req.Permission == PermHCloudDangerous {
			return true
		}
		// Unlabeled project-wide hetzner:storage:write covers storage read and labeled storage write.
		if held.Permission == PermHetznerStorageWrite && (req.Permission == PermHetznerStorageRead || req.Permission == PermHetznerStorageWrite) {
			return true
		}
		// Unlabeled project-wide hetzner:storage:dangerous covers labeled storage dangerous.
		if held.Permission == PermHetznerStorageDangerous && req.Permission == PermHetznerStorageDangerous {
			return true
		}
	}
	if held.Permission == PermHCloudDNS && req.Permission == PermHCloudDNS &&
		held.Target.Kind == grantval.TargetHCloudDNS && req.Target.Kind == grantval.TargetHCloudDNS &&
		held.Target.Project == req.Target.Project && held.Target.Zone == req.Target.Zone &&
		held.Target.RecordName == "" {
		return true
	}
	return false
}
