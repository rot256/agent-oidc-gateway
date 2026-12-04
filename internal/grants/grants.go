package grants

import (
	"cmp"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
)

const (
	// MaxTargetLength bounds any raw target string to prevent memory bloat and
	// unreadable approval rows while comfortably fitting max-length GitHub
	// owner/repo@branch targets (39+1+100+1+255=396 bytes) and origins.
	MaxTargetLength = 512
	// MaxPermissionLength bounds any permission/scope string.
	MaxPermissionLength = 128
)

// containsDisallowedRune reports whether s is invalid UTF-8 or contains any
// Unicode control (Cc), format/bidi/zero-width (Cf), surrogate/private-use
// (Cs/Co), or whitespace character that could spoof approve-page rows.
func containsDisallowedRune(s string) bool {
	if !utf8.ValidString(s) {
		return true
	}
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) ||
			unicode.IsSpace(r) {
			return true
		}
	}
	return false
}

// TargetKind classifies the canonical target type of a (permission, target) pair (§5.1).
type TargetKind int

const (
	TargetNone TargetKind = iota
	TargetRepo
	TargetRepoBranch
	TargetRepoPR
	TargetBox
	TargetDestination
	TargetAWS
	TargetCloudflare
	TargetHetznerProject
	TargetHCloudDNS
)

// Target is a strictly validated, canonicalized target for a grant pair.
type Target struct {
	Kind TargetKind

	// Repo target fields (owner/name, owner/name@branch, owner/name#123).
	Owner  string
	Repo   string
	Branch string
	PR     int

	// Box target field (boxes.<name>).
	Box string

	AWS aws.Target

	// Destination target fields (token:use).
	Secret      string // optional registered secret name
	Destination string // canonical https://host[:port]

	// Cloudflare target field (cloudflare:<scope>): a lowercase zone name or "account".
	Cloudflare string
	// Hetzner project target fields (hcloud:*).
	Project    string
	LabelKey   string
	LabelValue string
	HasLabel   bool

	// Hetzner DNS target fields (hcloud:dns).
	Zone       string
	RecordName string
}

// String returns the canonical string form of Target.
func (t Target) String() string {
	switch t.Kind {
	case TargetNone:
		return ""
	case TargetRepo:
		return t.Owner + "/" + t.Repo
	case TargetRepoBranch:
		return t.Owner + "/" + t.Repo + "@" + t.Branch
	case TargetRepoPR:
		return fmt.Sprintf("%s/%s#%d", t.Owner, t.Repo, t.PR)
	case TargetBox:
		return t.Box
	case TargetAWS:
		return t.AWS.String()
	case TargetDestination:
		if t.Secret != "" {
			return t.Secret + "@" + t.Destination
		}
		return t.Destination
	case TargetCloudflare:
		return t.Cloudflare
	case TargetHetznerProject:
		if t.HasLabel {
			return t.Project + "[" + t.LabelKey + "=" + t.LabelValue + "]"
		}
		return t.Project
	case TargetHCloudDNS:
		if t.RecordName != "" {
			return t.Project + "/" + t.Zone + "/" + t.RecordName
		}
		return t.Project + "/" + t.Zone
	default:
		return ""
	}
}

// Pair is one canonical (permission, target) entry in a grant or request (§5.2).
type Pair struct {
	Permission string
	Target     Target
}

func (p Pair) String() string {
	t := p.Target.String()
	if t == "" {
		return p.Permission
	}
	return p.Permission + " " + t
}

// Catalog supplies configured boxes and tokenized secrets so permissions and
// targets referencing them can be strictly validated against the instance config.
// A nil Catalog validates syntax only.
type Catalog struct {
	AWSTemplates map[string]struct{}
	// Boxes maps box name -> set of configured account names.
	Boxes map[string]map[string]struct{}
	// Secrets maps secret name -> set of canonical https://host[:port] origins.
	Secrets map[string]map[string]struct{}
	// CloudflareScopes is the set of configured Cloudflare scope names.
	CloudflareScopes map[string]struct{}
	// HetznerProjects is the set of configured Hetzner project names.
	HetznerProjects map[string]struct{}
}

// Forbidden OIDC/identity scopes that the gateway must never accept or forward (§5.2).
var forbiddenPermissions = map[string]struct{}{
	"openid":         {},
	"profile":        {},
	"email":          {},
	"groups":         {},
	"offline_access": {},
}

// Repo-scoped permissions (§5.1).
var repoPermissions = map[string]struct{}{
	"github:read":     {},
	"github:write":    {},
	"github:pr":       {},
	"github:comment":  {},
	"github:merge":    {},
	"github:ci-rerun": {},
	"github:issue":    {},
}

// Meta permissions set via lifetime/refresh options, not as raw (permission, target) pairs.
const (
	PermRefresh                 = "gateway:refresh"
	PermLifetime3d              = "gateway:lifetime:3d"
	PermLifetime7d              = "gateway:lifetime:7d"
	PermSignCommit              = "sign:commit"
	PermTokenUse                = "token:use"
	PermHCloudRead              = "hcloud:read"
	PermHCloudWrite             = "hcloud:write"
	PermHCloudDangerous         = "hcloud:dangerous"
	PermHCloudDNS               = "hcloud:dns"
	PermHetznerStorageRead      = "hetzner:storage:read"
	PermHetznerStorageWrite     = "hetzner:storage:write"
	PermHetznerStorageDangerous = "hetzner:storage:dangerous"
)

// IsHetznerPermission reports whether permission governs Hetzner API proxy access.
func IsHetznerPermission(permission string) bool {
	switch permission {
	case PermHCloudRead, PermHCloudWrite, PermHCloudDangerous, PermHCloudDNS,
		PermHetznerStorageRead, PermHetznerStorageWrite, PermHetznerStorageDangerous:
		return true
	default:
		return false
	}
}

// ValidateScope validates a single Pocket ID permission/scope string before
// sending it to Pocket ID (§5.1, §5.2). Allows gateway permissions including
// gateway:refresh and gateway:lifetime:*; rejects OIDC identity scopes.
func ValidateScope(scope string, cat *Catalog) error {
	if scope == "" || len(scope) > MaxPermissionLength || containsDisallowedRune(scope) {
		return fmt.Errorf("invalid scope %q", scope)
	}
	if _, bad := forbiddenPermissions[scope]; bad {
		return fmt.Errorf("scope %q is forbidden", scope)
	}
	if _, ok := repoPermissions[scope]; ok {
		return nil
	}
	switch scope {
	case aws.Permission, PermSignCommit, PermTokenUse, PermRefresh, PermLifetime3d, PermLifetime7d,
		PermHCloudRead, PermHCloudWrite, PermHCloudDangerous, PermHCloudDNS,
		PermHetznerStorageRead, PermHetznerStorageWrite, PermHetznerStorageDangerous:
		return nil
	}
	if strings.HasPrefix(scope, "ssh:") {
		_, _, _, err := parseSSHPermission(scope, cat)
		return err
	}
	if cloudflare.IsPermission(scope) {
		_, err := cloudflare.ParsePermission(scope, cloudflareScopes(cat))
		return err
	}
	return fmt.Errorf("unknown permission %q", scope)
}

// ParsePair strictly validates a (permission, target) pair and returns its
// canonical form.
func ParsePair(permission, rawTarget string, cat *Catalog) (Pair, error) {
	if permission == "" || len(permission) > MaxPermissionLength || containsDisallowedRune(permission) {
		return Pair{}, fmt.Errorf("invalid permission %q", permission)
	}
	if len(rawTarget) > MaxTargetLength {
		return Pair{}, fmt.Errorf("target exceeds maximum length of %d bytes", MaxTargetLength)
	}
	if rawTarget != "" && containsDisallowedRune(rawTarget) {
		return Pair{}, fmt.Errorf("target contains disallowed control or format characters")
	}
	if _, bad := forbiddenPermissions[permission]; bad {
		return Pair{}, fmt.Errorf("permission %q is forbidden", permission)
	}
	switch permission {
	case PermRefresh, PermLifetime3d, PermLifetime7d:
		return Pair{}, fmt.Errorf("permission %q is controlled by lifetime/refresh options, not pairs", permission)
	}

	if _, isRepo := repoPermissions[permission]; isRepo {
		target, err := ParseRepoTarget(rawTarget)
		if err != nil {
			return Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return Pair{Permission: permission, Target: target}, nil
	}

	if permission == PermSignCommit {
		if rawTarget != "" {
			return Pair{}, fmt.Errorf("permission %q does not take a target (got %q)", permission, rawTarget)
		}
		return Pair{Permission: permission, Target: Target{Kind: TargetNone}}, nil
	}

	if permission == aws.Permission {
		target, err := aws.ParseTarget(rawTarget)
		if err != nil {
			return Pair{}, err
		}
		if cat != nil {
			if _, ok := cat.AWSTemplates[target.Template]; !ok {
				return Pair{}, fmt.Errorf("unknown AWS template %q", target.Template)
			}
		}
		return Pair{Permission: permission, Target: Target{Kind: TargetAWS, AWS: target}}, nil
	}

	if permission == PermTokenUse {
		target, err := ParseDestinationTarget(rawTarget, cat)
		if err != nil {
			return Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return Pair{Permission: permission, Target: target}, nil
	}

	switch permission {
	case PermHCloudRead, PermHetznerStorageRead:
		target, err := ParseHetznerProjectTarget(rawTarget, false, cat)
		if err != nil {
			return Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return Pair{Permission: permission, Target: target}, nil
	case PermHCloudWrite, PermHCloudDangerous, PermHetznerStorageWrite, PermHetznerStorageDangerous:
		target, err := ParseHetznerProjectTarget(rawTarget, true, cat)
		if err != nil {
			return Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return Pair{Permission: permission, Target: target}, nil
	case PermHCloudDNS:
		target, err := ParseHCloudDNSTarget(rawTarget, cat)
		if err != nil {
			return Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return Pair{Permission: permission, Target: target}, nil
	}

	if strings.HasPrefix(permission, "ssh:") {
		box, _, _, err := parseSSHPermission(permission, cat)
		if err != nil {
			return Pair{}, err
		}
		if rawTarget == "" {
			rawTarget = box
		}
		target, err := ParseBoxTarget(rawTarget, cat)
		if err != nil {
			return Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		if target.Box != box {
			return Pair{}, fmt.Errorf("permission %q target %q must match box %q", permission, target.Box, box)
		}
		return Pair{Permission: permission, Target: target}, nil
	}

	if cloudflare.IsPermission(permission) {
		if _, err := cloudflare.ParsePermission(permission, cloudflareScopes(cat)); err != nil {
			return Pair{}, err
		}
		target, err := cloudflare.ParseTarget(rawTarget)
		if err != nil {
			return Pair{}, fmt.Errorf("permission %q: %w", permission, err)
		}
		return Pair{Permission: permission, Target: Target{Kind: TargetCloudflare, Cloudflare: target}}, nil
	}

	return Pair{}, fmt.Errorf("unknown permission %q", permission)
}

// cloudflareScopes returns the configured scopes, or nil (syntax only) for a
// nil catalog. A catalog without Cloudflare yields an empty set.
func cloudflareScopes(cat *Catalog) map[string]struct{} {
	if cat == nil {
		return nil
	}
	if cat.CloudflareScopes == nil {
		return map[string]struct{}{}
	}
	return cat.CloudflareScopes
}

var (
	reOwner           = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	reRepo            = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	reBox             = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	reAccount         = regexp.MustCompile(`^[a-z_][a-z0-9._-]{0,31}$`)
	reSecret          = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	reHetznerProject  = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	reHetznerLabelSeg = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,61}[A-Za-z0-9])?$`)
	reDNSLabel        = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
	rePRNumber        = regexp.MustCompile(`^[1-9][0-9]{0,9}$`)
)

// ValidHetznerProjectName reports whether s is a valid configured Hetzner project identifier.
func ValidHetznerProjectName(s string) bool {
	return reHetznerProject.MatchString(s)
}

// ValidHetznerLabelKey reports whether key satisfies Hetzner's label key rules
// (optional DNS subdomain prefix up to 253 chars + "/" + 1..63 char name; the
// "hetzner.cloud/" prefix is reserved).
func ValidHetznerLabelKey(key string) bool {
	if key == "" || containsDisallowedRune(key) {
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
	if containsDisallowedRune(val) {
		return false
	}
	return reHetznerLabelSeg.MatchString(val)
}

// ParseHetznerProjectTarget parses `<project>` or (when allowLabel is true)
// `<project>[<label>=<value>]` into a canonical TargetHetznerProject.
func ParseHetznerProjectTarget(raw string, allowLabel bool, cat *Catalog) (Target, error) {
	if raw == "" || len(raw) > MaxTargetLength || containsDisallowedRune(raw) {
		return Target{}, fmt.Errorf("invalid hetzner project target %q", raw)
	}
	openIdx := strings.IndexByte(raw, '[')
	closeIdx := strings.IndexByte(raw, ']')
	if openIdx < 0 && closeIdx < 0 {
		if !ValidHetznerProjectName(raw) {
			return Target{}, fmt.Errorf("invalid hetzner project name %q", raw)
		}
		if cat != nil {
			if _, ok := cat.HetznerProjects[raw]; !ok {
				return Target{}, fmt.Errorf("unknown hetzner project %q", raw)
			}
		}
		return Target{Kind: TargetHetznerProject, Project: raw}, nil
	}
	if !allowLabel {
		return Target{}, fmt.Errorf("label selector not allowed on target %q", raw)
	}
	if openIdx <= 0 || closeIdx != len(raw)-1 || strings.IndexByte(raw[openIdx+1:], '[') >= 0 {
		return Target{}, fmt.Errorf("invalid hetzner label target %q (expected <project>[<label>=<value>])", raw)
	}
	project := raw[:openIdx]
	if !ValidHetznerProjectName(project) {
		return Target{}, fmt.Errorf("invalid hetzner project name %q", project)
	}
	if cat != nil {
		if _, ok := cat.HetznerProjects[project]; !ok {
			return Target{}, fmt.Errorf("unknown hetzner project %q", project)
		}
	}
	inner := raw[openIdx+1 : closeIdx]
	labelKey, labelVal, ok := strings.Cut(inner, "=")
	if !ok || strings.Contains(labelVal, "=") {
		return Target{}, fmt.Errorf("invalid hetzner label selector %q (expected <label>=<value>)", inner)
	}
	if !ValidHetznerLabelKey(labelKey) {
		return Target{}, fmt.Errorf("invalid hetzner label key %q", labelKey)
	}
	if !ValidHetznerLabelValue(labelVal, false) {
		return Target{}, fmt.Errorf("invalid hetzner label value %q", labelVal)
	}
	return Target{
		Kind:       TargetHetznerProject,
		Project:    project,
		LabelKey:   labelKey,
		LabelValue: labelVal,
		HasLabel:   true,
	}, nil
}

// CanonicalDNSZoneName validates and lowercases a Hetzner DNS zone name
// (no trailing dot, at least two DNS labels, no wildcards, max 253 bytes).
func CanonicalDNSZoneName(raw string) (string, error) {
	if raw == "" || len(raw) > 253 || containsDisallowedRune(raw) {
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
	if raw == "" || len(raw) > 253 || containsDisallowedRune(raw) {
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
func ParseHCloudDNSTarget(raw string, cat *Catalog) (Target, error) {
	if raw == "" || len(raw) > MaxTargetLength || containsDisallowedRune(raw) {
		return Target{}, fmt.Errorf("invalid hcloud:dns target %q", raw)
	}
	parts := strings.Split(raw, "/")
	if len(parts) != 2 && len(parts) != 3 {
		return Target{}, fmt.Errorf("invalid hcloud:dns target %q (expected <project>/<zone> or <project>/<zone>/<record-name>)", raw)
	}
	project := parts[0]
	if !ValidHetznerProjectName(project) {
		return Target{}, fmt.Errorf("invalid hetzner project name %q", project)
	}
	if cat != nil {
		if _, ok := cat.HetznerProjects[project]; !ok {
			return Target{}, fmt.Errorf("unknown hetzner project %q", project)
		}
	}
	zone, err := CanonicalDNSZoneName(parts[1])
	if err != nil {
		return Target{}, err
	}
	var recordName string
	if len(parts) == 3 {
		recordName, err = CanonicalDNSRecordName(parts[2])
		if err != nil {
			return Target{}, err
		}
	}
	return Target{
		Kind:       TargetHCloudDNS,
		Project:    project,
		Zone:       zone,
		RecordName: recordName,
	}, nil
}

// ValidBoxName reports whether s is a valid configured box identifier.
func ValidBoxName(s string) bool {
	return reBox.MatchString(s)
}

// ValidAccountName reports whether s is a valid SSH box account identifier.
func ValidAccountName(s string) bool {
	return reAccount.MatchString(s)
}

func parseSSHPermission(perm string, cat *Catalog) (box, account, mode string, err error) {
	parts := strings.Split(perm, ":")
	if len(parts) != 3 && len(parts) != 4 {
		return "", "", "", fmt.Errorf("invalid ssh permission %q", perm)
	}
	box, account = parts[1], parts[2]
	if !reBox.MatchString(box) {
		return "", "", "", fmt.Errorf("invalid box name %q in %q", box, perm)
	}
	if !reAccount.MatchString(account) {
		return "", "", "", fmt.Errorf("invalid account name %q in %q", account, perm)
	}
	if len(parts) == 4 {
		mode = parts[3]
		if mode != "exec" && mode != "sftp" {
			return "", "", "", fmt.Errorf("invalid ssh permission suffix %q in %q", mode, perm)
		}
	}
	if cat != nil {
		accounts, ok := cat.Boxes[box]
		if !ok {
			return "", "", "", fmt.Errorf("unknown box %q", box)
		}
		if _, ok := accounts[account]; !ok {
			return "", "", "", fmt.Errorf("unknown account %q on box %q", account, box)
		}
	}
	return box, account, mode, nil
}

// ParseRepoTarget parses `owner/name`, `owner/name@branch`, or `owner/name#123`
// into its canonical form (§5.1).
func ParseRepoTarget(raw string) (Target, error) {
	if raw == "" || len(raw) > MaxTargetLength || containsDisallowedRune(raw) {
		return Target{}, fmt.Errorf("invalid repo target %q", raw)
	}

	atIdx := strings.IndexByte(raw, '@')
	hashIdx := strings.IndexByte(raw, '#')
	if atIdx >= 0 && hashIdx >= 0 {
		return Target{}, fmt.Errorf("repo target %q cannot specify both branch and PR", raw)
	}

	var repoPart, branch string
	var prNum int
	kind := TargetRepo

	switch {
	case atIdx >= 0:
		repoPart = raw[:atIdx]
		branch = raw[atIdx+1:]
		if err := validateBranch(branch); err != nil {
			return Target{}, err
		}
		kind = TargetRepoBranch
	case hashIdx >= 0:
		repoPart = raw[:hashIdx]
		prStr := raw[hashIdx+1:]
		if !rePRNumber.MatchString(prStr) {
			return Target{}, fmt.Errorf("invalid PR number %q", prStr)
		}
		n, err := strconv.Atoi(prStr)
		if err != nil || n <= 0 {
			return Target{}, fmt.Errorf("invalid PR number %q", prStr)
		}
		prNum = n
		kind = TargetRepoPR
	default:
		repoPart = raw
	}

	owner, name, ok := strings.Cut(repoPart, "/")
	if !ok || strings.Contains(name, "/") {
		return Target{}, fmt.Errorf("repo target must be owner/name (got %q)", raw)
	}
	if !reOwner.MatchString(owner) {
		return Target{}, fmt.Errorf("invalid repo owner %q", owner)
	}
	if !reRepo.MatchString(name) || name == "." || name == ".." || strings.HasSuffix(strings.ToLower(name), ".git") {
		return Target{}, fmt.Errorf("invalid repo name %q", name)
	}

	return Target{
		Kind:   kind,
		Owner:  strings.ToLower(owner),
		Repo:   strings.ToLower(name),
		Branch: branch,
		PR:     prNum,
	}, nil
}

// validateBranch enforces git-check-ref-format --branch rules for a branch name.
func validateBranch(b string) error {
	if b == "" || len(b) > 255 {
		return fmt.Errorf("invalid branch name %q", b)
	}
	if strings.HasPrefix(b, "-") || b == "HEAD" || strings.HasPrefix(b, "refs/") {
		return fmt.Errorf("invalid branch name %q", b)
	}
	if strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") ||
		strings.HasPrefix(b, ".") || strings.HasSuffix(b, ".") ||
		strings.Contains(b, "//") || strings.Contains(b, "..") ||
		strings.Contains(b, "@{") || b == "@" {
		return fmt.Errorf("invalid branch name %q", b)
	}
	for _, r := range b {
		if r <= 0x20 || r == 0x7f || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) || unicode.IsSpace(r) {
			return fmt.Errorf("invalid control/format character in branch %q", b)
		}
		if strings.ContainsRune("~^:?*[\\", r) {
			return fmt.Errorf("invalid character %q in branch %q", r, b)
		}
	}
	for seg := range strings.SplitSeq(b, "/") {
		if seg == "" || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return fmt.Errorf("invalid branch segment %q in %q", seg, b)
		}
	}
	return nil
}

// ParseBoxTarget parses and validates a box target name.
func ParseBoxTarget(raw string, cat *Catalog) (Target, error) {
	if len(raw) > MaxTargetLength || containsDisallowedRune(raw) || !reBox.MatchString(raw) {
		return Target{}, fmt.Errorf("invalid box target %q", raw)
	}
	if cat != nil {
		if _, ok := cat.Boxes[raw]; !ok {
			return Target{}, fmt.Errorf("unknown box %q", raw)
		}
	}
	return Target{Kind: TargetBox, Box: raw}, nil
}

// ParseDestinationTarget parses a tokenized-secret destination target: either
// `https://host[:port]` or `<secret>@https://host[:port]` (§6a).
func ParseDestinationTarget(raw string, cat *Catalog) (Target, error) {
	if raw == "" || len(raw) > MaxTargetLength || containsDisallowedRune(raw) {
		return Target{}, fmt.Errorf("invalid destination target %q", raw)
	}
	var secretName, rawURL string
	if idx := strings.IndexByte(raw, '@'); idx >= 0 && !strings.HasPrefix(raw, "https://") {
		secretName = raw[:idx]
		rawURL = raw[idx+1:]
		if !reSecret.MatchString(secretName) {
			return Target{}, fmt.Errorf("invalid secret name %q", secretName)
		}
	} else {
		rawURL = raw
	}

	canonicalOrigin, err := CanonicalHTTPSOrigin(rawURL)
	if err != nil {
		return Target{}, err
	}

	if cat != nil {
		if secretName != "" {
			dests, ok := cat.Secrets[secretName]
			if !ok {
				return Target{}, fmt.Errorf("unknown secret %q", secretName)
			}
			if _, ok := dests[canonicalOrigin]; !ok {
				return Target{}, fmt.Errorf("destination %q is not registered for secret %q", canonicalOrigin, secretName)
			}
		} else {
			// Match against any registered secret allowing this exact origin.
			var matched []string
			for name, dests := range cat.Secrets {
				if _, ok := dests[canonicalOrigin]; ok {
					matched = append(matched, name)
				}
			}
			if len(matched) == 0 {
				return Target{}, fmt.Errorf("destination %q is not registered for any secret", canonicalOrigin)
			}
			if len(matched) > 1 {
				slices.Sort(matched)
				return Target{}, fmt.Errorf("destination %q matches multiple secrets (%s); qualify as <secret>@%s", canonicalOrigin, strings.Join(matched, ", "), canonicalOrigin)
			}
			secretName = matched[0]
		}
	}

	return Target{
		Kind:        TargetDestination,
		Secret:      secretName,
		Destination: canonicalOrigin,
	}, nil
}

// CanonicalHTTPSOrigin validates and canonicalizes an exact `https://host[:port]`
// origin (lowercase host, default port :443 omitted, no path/query/fragment/userinfo).
func CanonicalHTTPSOrigin(raw string) (string, error) {
	if raw == "" || len(raw) > MaxTargetLength || containsDisallowedRune(raw) {
		return "", fmt.Errorf("invalid destination %q", raw)
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("invalid destination %q: %w", raw, err)
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("destination must be exact https://host[:port] (got %q)", raw)
	}
	if u.Path != "" && u.Path != "/" {
		return "", fmt.Errorf("destination must not contain a path (got %q)", raw)
	}
	host := strings.ToLower(u.Hostname())
	if host == "" {
		return "", fmt.Errorf("destination missing host (got %q)", raw)
	}
	port := u.Port()
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 1 || p > 65535 {
			return "", fmt.Errorf("invalid port in destination %q", raw)
		}
		if port == "443" {
			port = ""
		}
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port != "" {
		return "https://" + host + ":" + port, nil
	}
	return "https://" + host, nil
}

// Covers reports whether held pair `held` covers requested pair `req`.
// A repo-wide target `owner/name` covers narrowed targets `owner/name@branch`
// and `owner/name#123` for the exact same permission; `ssh:<box>:<account>`
// covers its narrowed `:exec` and `:sftp` variants on the same box; all other
// targets require exact equality.
func Covers(held, req Pair) bool {
	if held.Target == req.Target && held.Target.Kind == TargetBox &&
		strings.HasPrefix(held.Permission, "ssh:") && strings.Count(held.Permission, ":") == 2 &&
		(req.Permission == held.Permission+":exec" || req.Permission == held.Permission+":sftp") {
		return true
	}
	if held.Target.Kind == TargetHetznerProject && req.Target.Kind == TargetHetznerProject &&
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
		held.Target.Kind == TargetHCloudDNS && req.Target.Kind == TargetHCloudDNS &&
		held.Target.Project == req.Target.Project && held.Target.Zone == req.Target.Zone &&
		held.Target.RecordName == "" {
		return true
	}
	if held.Permission != req.Permission {
		return false
	}
	if held.Target == req.Target {
		return true
	}
	if held.Target.Kind == TargetRepo &&
		(req.Target.Kind == TargetRepoBranch || req.Target.Kind == TargetRepoPR) &&
		held.Target.Owner == req.Target.Owner &&
		held.Target.Repo == req.Target.Repo {
		return true
	}
	return false
}

// CanonicalizePairs deduplicates and sorts pairs deterministically.
func CanonicalizePairs(pairs []Pair) ([]Pair, error) {
	if len(pairs) == 0 {
		return nil, errors.New("at least one (permission, target) pair is required")
	}
	sorted := append([]Pair(nil), pairs...)
	slices.SortFunc(sorted, func(a, b Pair) int {
		if c := cmp.Compare(a.Permission, b.Permission); c != 0 {
			return c
		}
		return cmp.Compare(a.Target.String(), b.Target.String())
	})
	out := make([]Pair, 0, len(sorted))
	for _, p := range sorted {
		if len(out) == 0 || out[len(out)-1] != p {
			out = append(out, p)
		}
	}
	return out, nil
}

// SubtractHeld returns the pairs from requested that are not already covered by held.
func SubtractHeld(requested, held []Pair) []Pair {
	var missing []Pair
	for _, req := range requested {
		covered := false
		for _, h := range held {
			if Covers(h, req) {
				covered = true
				break
			}
		}
		if !covered {
			missing = append(missing, req)
		}
	}
	return missing
}

// ScopesForRequest derives the sorted, deduplicated list of Pocket ID scopes
// for a set of canonical pairs plus the lifetime and refresh flags (§5.1, §5.3).
func ScopesForRequest(pairs []Pair, lifetime string, refresh bool) ([]string, error) {
	seen := make(map[string]struct{}, len(pairs)+2)
	for _, p := range pairs {
		seen[p.Permission] = struct{}{}
	}
	if refresh {
		seen[PermRefresh] = struct{}{}
	}
	switch lifetime {
	case "", "default", "12h":
		// Default 12h lease needs no gateway:lifetime:* scope.
	case "3d":
		seen[PermLifetime3d] = struct{}{}
	case "7d":
		seen[PermLifetime7d] = struct{}{}
	default:
		return nil, fmt.Errorf("unsupported lifetime %q (allowed: default, 3d, 7d)", lifetime)
	}
	scopes := make([]string, 0, len(seen))
	for s := range seen {
		scopes = append(scopes, s)
	}
	slices.Sort(scopes)
	return scopes, nil
}
