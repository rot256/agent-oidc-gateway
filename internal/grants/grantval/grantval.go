// Package grantval holds the canonical (permission, target) value types shared by
// the grants dispatcher and the credential backends, the PermissionCapability
// row the backends describe their permissions with, plus the small string
// helpers their grammars and access rules have in common. It imports only
// leaf packages (aws, strictjson, termtext) so every backend can use it.
package grantval

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
)

const (
	// MaxTargetLength bounds any raw target string to prevent memory bloat and
	// unreadable approval rows while comfortably fitting max-length GitHub
	// owner/repo@branch targets (39+1+100+1+255=396 bytes) and origins.
	MaxTargetLength = 512
	// MaxPermissionLength bounds any permission/scope string.
	MaxPermissionLength = 128
	// StoredRefPrefix starts the reference of a secret stored with bx
	// tokenize: bxref:stored/<id>.
	StoredRefPrefix = "bxref:stored/"
	// LegacyStoredRefPrefix is the deprecated gwref:stored/<id> alias kept for
	// one release cycle and removed in a later release alongside
	// internal/gwclient/legacy.go.
	LegacyStoredRefPrefix = "gwref:stored/"
)

// ContainsDisallowedRune reports whether s is invalid UTF-8 or contains any
// Unicode control (Cc), format/bidi/zero-width (Cf), surrogate/private-use
// (Cs/Co), or whitespace character that could spoof approve-page rows.
func ContainsDisallowedRune(s string) bool {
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
	TargetRepoTag
	TargetBox
	TargetDestination
	TargetAWS
	TargetCloudflare
	TargetHetznerProject
	TargetHCloudDNS
	TargetRawSecret
	// TargetStoredSecret is a secret stored with gw tokenize, named by its
	// Bxtion-issued gwref:stored/<id> reference.
	TargetStoredSecret
	// TargetProject is a GitHub Projects (v2) project: Owner and ProjectNumber.
	TargetProject
	// TargetKindCount is the number of canonical target kinds.
	TargetKindCount
)

// Target is a strictly validated, canonicalized target for a grant pair.
type Target struct {
	Kind TargetKind

	// Repo target fields (owner/name, owner/name@branch[ delete], owner/name@tag:pattern[ delete][ update]).
	Owner       string
	Repo        string
	Branch      string
	Tag         string
	AllowDelete bool
	AllowUpdate bool

	// ProjectNumber is the number of a GitHub project (owner/number), with
	// Owner holding the project's owner login.
	ProjectNumber int

	// Box target field (boxes.<name>).
	Box string

	AWS aws.Target

	// Secret target fields (token:raw and token:use). For a stored
	// secret (token:redeem, token:delete) Secret is the reference's id.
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
		s := t.Owner + "/" + t.Repo + "@" + t.Branch
		if t.AllowDelete {
			s += " delete"
		}
		return s
	case TargetRepoTag:
		s := t.Owner + "/" + t.Repo + "@tag:" + t.Tag
		if t.AllowDelete {
			s += " delete"
		}
		if t.AllowUpdate {
			s += " update"
		}
		return s
	case TargetProject:
		return t.Owner + "/" + strconv.Itoa(t.ProjectNumber)
	case TargetBox:
		return t.Box
	case TargetAWS:
		return t.AWS.String()
	case TargetRawSecret:
		return t.Secret
	case TargetStoredSecret:
		return StoredRefPrefix + t.Secret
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

// RequestHint returns the canonical `gw add` hint for this pair using
// FormatRequestHint.
func (p Pair) RequestHint() string {
	return FormatRequestHint([]HintPair{{
		Permission: p.Permission,
		Target:     p.Target.String(),
	}})
}

// CapabilityTargetKind classifies whether a permission in the capabilities
// catalog takes a target, so clients render syntax without parsing TargetFormat.
type CapabilityTargetKind string

const (
	// CapabilityTargetKindNone indicates the permission takes no target
	// (bare permission name, e.g. github:token, sign:commit, gateway:logs).
	CapabilityTargetKindNone CapabilityTargetKind = "none"
	// CapabilityTargetKindRequired indicates the permission requires a target
	// described by TargetSyntax (and optional TargetNote / TargetExamples).
	CapabilityTargetKindRequired CapabilityTargetKind = "required"
)

// PermissionCapability describes one grantable permission class (§5.1a).
type PermissionCapability struct {
	Permission     string               `json:"permission"`
	Description    string               `json:"description"`
	TargetFormat   string               `json:"target_format"`
	TargetKind     CapabilityTargetKind `json:"target_kind,omitempty"`
	TargetSyntax   string               `json:"target_syntax,omitempty"`
	TargetNote     string               `json:"target_note,omitempty"`
	TargetExamples []string             `json:"target_examples,omitempty"`
	Label          string               `json:"label,omitempty"`
	Dangerous      bool                 `json:"dangerous,omitempty"`
}

// Catalog supplies configured boxes and tokenized secrets so permissions and
// targets referencing them can be strictly validated against the instance config.
// A nil Catalog validates syntax only.
type Catalog struct {
	AWSTemplates map[string]struct{}
	// Boxes maps box name -> set of configured account names.
	Boxes map[string]map[string]struct{}
	// Secrets maps secret name -> set of canonical https://host[:port] origins.
	Secrets    map[string]map[string]struct{}
	RawSecrets map[string]struct{}
	// CloudflareScopes is the set of configured Cloudflare scope names.
	CloudflareScopes map[string]struct{}
	// HetznerProjects maps each configured project to its reserved scope label keys.
	HetznerProjects map[string][]string
}

// MatchGlobNoSep matches pattern against s with '*' never crossing '@' or '#'.
func MatchGlobNoSep(pattern, s string) bool {
	return MatchGlobWithDeny(pattern, s, "@#")
}

// MatchExactOrGlob compares s to pattern exactly unless pattern contains '*'.
func MatchExactOrGlob(pattern, s string) bool {
	if !strings.Contains(pattern, "*") {
		return s == pattern
	}
	return MatchGlob(pattern, s)
}

// MatchGlob matches pattern (supporting '*' wildcards) against s in linear/quadratic
// worst-case time without recursion.
func MatchGlob(pattern, s string) bool {
	return MatchGlobWithDeny(pattern, s, "")
}

// MatchGlobWithDeny is MatchGlob where '*' never matches a byte in denyChars.
func MatchGlobWithDeny(pattern, s, denyChars string) bool {
	pi, si := 0, 0
	starIdx, matchIdx := -1, 0
	for si < len(s) {
		if pi < len(pattern) && pattern[pi] == s[si] {
			pi++
			si++
		} else if pi < len(pattern) && pattern[pi] == '*' {
			starIdx = pi
			matchIdx = si
			pi++
		} else if starIdx != -1 {
			if denyChars != "" && strings.IndexByte(denyChars, s[matchIdx]) >= 0 {
				return false
			}
			pi = starIdx + 1
			matchIdx++
			si = matchIdx
		} else {
			return false
		}
	}
	for pi < len(pattern) && pattern[pi] == '*' {
		pi++
	}
	return pi == len(pattern)
}
