package githubpolicy

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// GitHub repository permissions mirroring GitHub's own repository permission
// categories, plus github:read as a shorthand for all four read permissions.
const (
	PermRead              = "github:read"
	PermContentsRead      = "github:contents:read"
	PermContentsWrite     = "github:contents:write"
	PermPullRequestsRead  = "github:pull-requests:read"
	PermPullRequestsWrite = "github:pull-requests:write"
	PermIssuesRead        = "github:issues:read"
	PermIssuesWrite       = "github:issues:write"
	PermActionsRead       = "github:actions:read"
	PermActionsWrite      = "github:actions:write"
)

// ReadPermissions returns the four concrete GitHub read permissions in
// canonical listing order.
func ReadPermissions() []string {
	return []string{
		PermActionsRead,
		PermContentsRead,
		PermIssuesRead,
		PermPullRequestsRead,
	}
}

// IsReadPermission reports whether perm is one of the four concrete GitHub
// read permissions.
func IsReadPermission(perm string) bool {
	switch perm {
	case PermContentsRead, PermPullRequestsRead, PermIssuesRead, PermActionsRead:
		return true
	default:
		return false
	}
}

// concretePermissions lists the concrete (non-shorthand) GitHub repository
// permissions.
var concretePermissions = []string{
	PermContentsRead, PermContentsWrite,
	PermPullRequestsRead, PermPullRequestsWrite,
	PermIssuesRead, PermIssuesWrite,
	PermActionsRead, PermActionsWrite,
}

// IsConcretePermission reports whether perm is a concrete (non-shorthand)
// GitHub repository permission.
func IsConcretePermission(perm string) bool {
	return slices.Contains(concretePermissions, perm)
}

// RulePermissions returns the permissions a credential group rule with
// permission rulePerm names: every concrete permission for the github:*
// wildcard, rulePerm itself otherwise.
func RulePermissions(rulePerm string) []string {
	if rulePerm == ruleWildcard {
		return slices.Clone(concretePermissions)
	}
	return []string{rulePerm}
}

// IsPermission reports whether perm is a valid GitHub permission, including
// the github:read shorthand.
func IsPermission(perm string) bool {
	return perm == PermRead || IsConcretePermission(perm)
}

var (
	// reOwner matches a user or organization login (alphanumerics and
	// dashes), optionally followed by the "_<shortcode>" GitHub appends to
	// Enterprise Managed User logins (3 to 8 alphanumerics).
	reOwner = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*(?:_[A-Za-z0-9]{3,8})?$`)
	reRepo  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// maxOwnerLen is GitHub's limit on account names, an Enterprise Managed
// User's underscore and shortcode included.
const maxOwnerLen = 39

// ValidOwner reports whether owner is a valid GitHub account name: a user
// or organization login, or an Enterprise Managed User login
// "<handle>_<shortcode>"
// (https://docs.github.com/en/enterprise-cloud@latest/admin/managing-iam/iam-configuration-reference/username-considerations-for-external-authentication).
func ValidOwner(owner string) bool {
	return len(owner) <= maxOwnerLen && reOwner.MatchString(owner)
}

// TargetReason classifies why a GitHub grant target failed validation.
type TargetReason string

const (
	TargetReasonInvalid        TargetReason = "invalid"
	TargetReasonUnexpectedRef  TargetReason = "unexpected_ref"
	TargetReasonFormat         TargetReason = "format"
	TargetReasonInvalidOwner   TargetReason = "invalid_owner"
	TargetReasonInvalidRepo    TargetReason = "invalid_repo"
	TargetReasonUnknownPerm    TargetReason = "unknown_permission"
	TargetReasonInvalidSpacing TargetReason = "invalid_spacing"
	TargetReasonEmptyRef       TargetReason = "empty_ref"
	// TargetReasonProjectFormat: a project target is not owner/number.
	TargetReasonProjectFormat TargetReason = "project_format"
	// TargetReasonInvalidProjectNumber: a project number is not 1 to
	// MaxProjectNumber in canonical decimal.
	TargetReasonInvalidProjectNumber TargetReason = "invalid_project_number"
)

// ErrInvalidTarget is unwrapped by all *TargetError validation failures.
var ErrInvalidTarget = errors.New("invalid github target")

// TargetError describes a typed GitHub grant target validation failure.
type TargetError struct {
	Reason TargetReason
	Value  string
}

func (e *TargetError) Error() string {
	switch e.Reason {
	case TargetReasonUnexpectedRef:
		return fmt.Sprintf("repo target %q must be owner/name without branch or tag suffix", e.Value)
	case TargetReasonFormat:
		return fmt.Sprintf("repo target must be owner/name (got %q)", e.Value)
	case TargetReasonInvalidOwner:
		return fmt.Sprintf("invalid repo owner %q", e.Value)
	case TargetReasonInvalidRepo:
		return fmt.Sprintf("invalid repo name %q", e.Value)
	case TargetReasonUnknownPerm:
		return fmt.Sprintf("unknown github permission %q", e.Value)
	case TargetReasonInvalidSpacing:
		return fmt.Sprintf("invalid spacing in contents:write target %q", e.Value)
	case TargetReasonEmptyRef:
		return fmt.Sprintf("github:contents:write target %q has an empty @<branch-pattern> or @tag:<tag-pattern>", e.Value)
	case TargetReasonProjectFormat:
		return fmt.Sprintf("project target must be owner/number (got %q)", e.Value)
	case TargetReasonInvalidProjectNumber:
		return fmt.Sprintf("invalid project number %q", e.Value)
	default:
		return fmt.Sprintf("invalid repo target %q", e.Value)
	}
}

func (e *TargetError) Unwrap() error {
	return ErrInvalidTarget
}

// WriteOptionReason classifies why a github:contents:write option failed validation.
type WriteOptionReason string

const (
	WriteOptionDuplicate   WriteOptionReason = "duplicate"
	WriteOptionUnsupported WriteOptionReason = "unsupported"
	WriteOptionUnknown     WriteOptionReason = "unknown"
)

// ErrInvalidWriteOption is unwrapped by all *WriteOptionError failures.
var ErrInvalidWriteOption = errors.New("invalid contents:write option")

// WriteOptionError reports an invalid option on a github:contents:write target
// or credential group rule.
type WriteOptionError struct {
	Reason WriteOptionReason
	Option string
}

func (e *WriteOptionError) Error() string {
	switch e.Reason {
	case WriteOptionDuplicate:
		return fmt.Sprintf("duplicate %q option", e.Option)
	case WriteOptionUnsupported:
		return fmt.Sprintf("option %q is only supported on @tag: targets", e.Option)
	default:
		return fmt.Sprintf("unknown contents:write option %q", e.Option)
	}
}

func (e *WriteOptionError) Unwrap() error {
	return ErrInvalidWriteOption
}

// ParseRepoTarget parses a bare `owner/name` repository target into its
// canonical lowercased TargetRepo form.
func ParseRepoTarget(raw string) (grantval.Target, error) {
	if raw == "" || len(raw) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(raw) {
		return grantval.Target{}, &TargetError{Reason: TargetReasonInvalid, Value: raw}
	}
	if strings.Contains(raw, "@") {
		return grantval.Target{}, &TargetError{Reason: TargetReasonUnexpectedRef, Value: raw}
	}
	owner, name, ok := strings.Cut(raw, "/")
	if !ok || strings.Contains(name, "/") {
		return grantval.Target{}, &TargetError{Reason: TargetReasonFormat, Value: raw}
	}
	if !ValidOwner(owner) {
		return grantval.Target{}, &TargetError{Reason: TargetReasonInvalidOwner, Value: owner}
	}
	if !reRepo.MatchString(name) || name == "." || name == ".." || strings.HasSuffix(strings.ToLower(name), ".git") {
		return grantval.Target{}, &TargetError{Reason: TargetReasonInvalidRepo, Value: name}
	}
	return grantval.Target{
		Kind:  grantval.TargetRepo,
		Owner: strings.ToLower(owner),
		Repo:  strings.ToLower(name),
	}, nil
}

// ParsePairTarget strictly validates and canonicalizes a GitHub target for perm.
// Only github:contents:write accepts branch/tag patterns and delete/update
// options; the project permissions take owner/number; all other GitHub
// permissions accept bare owner/name only.
func ParsePairTarget(perm, raw string) (grantval.Target, error) {
	if IsProjectPermission(perm) {
		return ParseProjectTarget(raw)
	}
	if !IsPermission(perm) {
		return grantval.Target{}, &TargetError{Reason: TargetReasonUnknownPerm, Value: perm}
	}
	if perm != PermContentsWrite {
		return ParseRepoTarget(raw)
	}
	return ParseContentsWriteTarget(raw)
}

// splitTargetAndOptions splits a contents:write target string into its
// `owner/repo[@ref]` part and ASCII-space-separated option tokens, rejecting
// empty input, leading/trailing spaces, and consecutive spaces. Ref pattern
// character and UTF-8 rules are enforced by ValidateBranchPattern /
// ValidateTagPattern so grants match git-compatible ref rules.
func splitTargetAndOptions(raw string) (string, []string, error) {
	if raw == "" {
		return "", nil, &TargetError{Reason: TargetReasonInvalid, Value: raw}
	}
	if strings.HasPrefix(raw, " ") || strings.HasSuffix(raw, " ") || strings.Contains(raw, "  ") {
		return "", nil, &TargetError{Reason: TargetReasonInvalidSpacing, Value: raw}
	}
	parts := strings.Split(raw, " ")
	return parts[0], parts[1:], nil
}

// ParseContentsWriteTarget parses `owner/name[ delete]` (canonicalized to
// `owner/name@*[ delete]`, covering any branch, never tags),
// `owner/name@<branch-pattern>[ delete]`, or
// `owner/name@tag:<tag-pattern>[ delete][ update]`.
func ParseContentsWriteTarget(raw string) (grantval.Target, error) {
	targetPart, opts, err := splitTargetAndOptions(raw)
	if err != nil {
		return grantval.Target{}, err
	}
	repoPart, refPart, hasAt := strings.Cut(targetPart, "@")
	repoTarget, err := ParseRepoTarget(repoPart)
	if err != nil {
		return grantval.Target{}, err
	}

	isTag := false
	pattern := "*"
	if hasAt {
		if refPart == "" {
			return grantval.Target{}, &TargetError{Reason: TargetReasonEmptyRef, Value: raw}
		}
		pattern = refPart
		if tagPat, ok := strings.CutPrefix(refPart, "tag:"); ok {
			isTag = true
			pattern = tagPat
		}
		if isTag {
			if err := ValidateTagPattern(pattern); err != nil {
				return grantval.Target{}, err
			}
		} else if err := ValidateBranchPattern(pattern); err != nil {
			return grantval.Target{}, err
		}
	}

	allowDelete, allowUpdate, err := parseWriteOptions(opts, isTag)
	if err != nil {
		return grantval.Target{}, err
	}
	if isTag {
		return grantval.Target{
			Kind:        grantval.TargetRepoTag,
			Owner:       repoTarget.Owner,
			Repo:        repoTarget.Repo,
			Tag:         pattern,
			AllowDelete: allowDelete,
			AllowUpdate: allowUpdate,
		}, nil
	}
	return grantval.Target{
		Kind:        grantval.TargetRepoBranch,
		Owner:       repoTarget.Owner,
		Repo:        repoTarget.Repo,
		Branch:      pattern,
		AllowDelete: allowDelete,
	}, nil
}

func parseWriteOptions(opts []string, isTag bool) (allowDelete, allowUpdate bool, err error) {
	for _, opt := range opts {
		switch opt {
		case "delete":
			if allowDelete {
				return false, false, &WriteOptionError{Reason: WriteOptionDuplicate, Option: opt}
			}
			allowDelete = true
		case "update":
			if !isTag {
				return false, false, &WriteOptionError{Reason: WriteOptionUnsupported, Option: opt}
			}
			if allowUpdate {
				return false, false, &WriteOptionError{Reason: WriteOptionDuplicate, Option: opt}
			}
			allowUpdate = true
		default:
			return false, false, &WriteOptionError{Reason: WriteOptionUnknown, Option: opt}
		}
	}
	return allowDelete, allowUpdate, nil
}

// RefKind identifies whether a Git ref name or pattern refers to a branch or tag.
type RefKind string

const (
	RefKindBranch RefKind = "branch"
	RefKindTag    RefKind = "tag"
)

// RefNameReason classifies why a Git branch name, tag name, or ref pattern
// failed validation.
type RefNameReason string

const (
	RefNameEmpty              RefNameReason = "empty"
	RefNameReserved           RefNameReason = "reserved"
	RefNameInvalidUTF8        RefNameReason = "invalid_utf8"
	RefNameLeadingSlash       RefNameReason = "leading_slash"
	RefNameTrailingSlash      RefNameReason = "trailing_slash"
	RefNameTrailingDot        RefNameReason = "trailing_dot"
	RefNameDoubleSlash        RefNameReason = "double_slash"
	RefNameDoubleDot          RefNameReason = "double_dot"
	RefNameReflogSyntax       RefNameReason = "reflog_syntax"
	RefNameControlByte        RefNameReason = "control_byte"
	RefNameForbiddenChar      RefNameReason = "forbidden_char"
	RefNameLeadingDotSegment  RefNameReason = "leading_dot_segment"
	RefNameLockSuffix         RefNameReason = "lock_suffix"
	RefNameInvalidWildcard    RefNameReason = "invalid_wildcard"
	RefNameInvalidPlaceholder RefNameReason = "invalid_placeholder"
)

var (
	// ErrInvalidRefName is unwrapped by all *RefNameError validation failures.
	ErrInvalidRefName = errors.New("invalid ref name")
	// ErrReservedBranchName is unwrapped by *RefNameError when a branch name is
	// reserved by Git ("HEAD" or starting with "-").
	ErrReservedBranchName = errors.New("reserved branch name")
)

// RefNameError describes a typed Git ref name or pattern validation failure.
type RefNameError struct {
	Kind   RefKind
	Reason RefNameReason
	Value  string
}

func (e *RefNameError) Error() string {
	kind := e.Kind
	if kind == "" {
		kind = RefKindBranch
	}
	if e.Reason == RefNameReserved {
		return fmt.Sprintf("reserved %s name %q", kind, e.Value)
	}
	return fmt.Sprintf("invalid %s name %q (%s)", kind, e.Value, e.Reason)
}

func (e *RefNameError) Unwrap() []error {
	if e.Reason == RefNameReserved {
		return []error{ErrInvalidRefName, ErrReservedBranchName}
	}
	return []error{ErrInvalidRefName}
}

func validateRefComponents(kind RefKind, name string) error {
	if name == "" {
		return &RefNameError{Kind: kind, Reason: RefNameEmpty, Value: name}
	}
	if name[0] == '/' {
		return &RefNameError{Kind: kind, Reason: RefNameLeadingSlash, Value: name}
	}
	if name[len(name)-1] == '/' {
		return &RefNameError{Kind: kind, Reason: RefNameTrailingSlash, Value: name}
	}
	if name[len(name)-1] == '.' {
		return &RefNameError{Kind: kind, Reason: RefNameTrailingDot, Value: name}
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c <= 0x20 || c == 0x7f {
			return &RefNameError{Kind: kind, Reason: RefNameControlByte, Value: name}
		}
		switch c {
		case '~', '^', ':', '?', '*', '[', '\\':
			return &RefNameError{Kind: kind, Reason: RefNameForbiddenChar, Value: name}
		case '/':
			if i+1 < len(name) && name[i+1] == '/' {
				return &RefNameError{Kind: kind, Reason: RefNameDoubleSlash, Value: name}
			}
		case '.':
			if i+1 < len(name) && name[i+1] == '.' {
				return &RefNameError{Kind: kind, Reason: RefNameDoubleDot, Value: name}
			}
		case '@':
			if i+1 < len(name) && name[i+1] == '{' {
				return &RefNameError{Kind: kind, Reason: RefNameReflogSyntax, Value: name}
			}
		}
	}
	for seg := range strings.SplitSeq(name, "/") {
		if strings.HasPrefix(seg, ".") {
			return &RefNameError{Kind: kind, Reason: RefNameLeadingDotSegment, Value: name}
		}
		if strings.HasSuffix(seg, ".lock") {
			return &RefNameError{Kind: kind, Reason: RefNameLockSuffix, Value: name}
		}
	}
	return nil
}

// ValidateTagName enforces `git check-ref-format refs/tags/<tag>` rules for an
// exact Git tag name (without the refs/tags/ prefix).
func ValidateTagName(tag string) error {
	return validateRefComponents(RefKindTag, tag)
}

// ValidateBranchName enforces `git check-ref-format --branch <branch>` rules
// for an exact Git branch name (without the refs/heads/ prefix).
func ValidateBranchName(b string) error {
	if b == "" {
		return &RefNameError{Kind: RefKindBranch, Reason: RefNameEmpty, Value: b}
	}
	if b == "HEAD" || b[0] == '-' {
		return &RefNameError{Kind: RefKindBranch, Reason: RefNameReserved, Value: b}
	}
	return validateRefComponents(RefKindBranch, b)
}

// ValidateUTF8BranchName enforces `git check-ref-format --branch <branch>`
// rules and requires valid UTF-8 for branch names carried in JSON/UTF-8 APIs.
func ValidateUTF8BranchName(b string) error {
	if !utf8.ValidString(b) {
		return &RefNameError{Kind: RefKindBranch, Reason: RefNameInvalidUTF8, Value: b}
	}
	return ValidateBranchName(b)
}

// ValidateUTF8TagName enforces `git check-ref-format refs/tags/<tag>` rules
// and requires valid UTF-8 for tag names carried in JSON/UTF-8 APIs.
func ValidateUTF8TagName(tag string) error {
	if !utf8.ValidString(tag) {
		return &RefNameError{Kind: RefKindTag, Reason: RefNameInvalidUTF8, Value: tag}
	}
	return ValidateTagName(tag)
}

// Covers reports whether a held GitHub grant pair covers req, including:
//   - pattern containment and delete/update superset for github:contents:write,
//   - write implies read within each category on the same repository (mirroring
//     GitHub, including any github:contents:write pattern covering github:contents:read).
func Covers(held, req grantval.Pair) bool {
	if IsProjectPermission(held.Permission) {
		return coversProject(held, req)
	}
	if !IsConcretePermission(held.Permission) || !IsConcretePermission(req.Permission) {
		return false
	}
	if held.Target.Owner == "" || held.Target.Repo == "" ||
		held.Target.Owner != req.Target.Owner || held.Target.Repo != req.Target.Repo {
		return false
	}

	switch held.Permission {
	case PermContentsWrite:
		if req.Permission == PermContentsRead && req.Target.Kind == grantval.TargetRepo {
			return held.Target.Kind == grantval.TargetRepoBranch || held.Target.Kind == grantval.TargetRepoTag
		}
		if req.Permission != PermContentsWrite || held.Target.Kind != req.Target.Kind {
			return false
		}
		if req.Target.AllowDelete && !held.Target.AllowDelete {
			return false
		}
		if req.Target.AllowUpdate && !held.Target.AllowUpdate {
			return false
		}
		switch held.Target.Kind {
		case grantval.TargetRepoBranch:
			return PatternCovers(held.Target.Branch, req.Target.Branch)
		case grantval.TargetRepoTag:
			return PatternCovers(held.Target.Tag, req.Target.Tag)
		default:
			return false
		}

	case PermPullRequestsWrite:
		return (req.Permission == PermPullRequestsWrite || req.Permission == PermPullRequestsRead) &&
			held.Target.Kind == grantval.TargetRepo && req.Target.Kind == grantval.TargetRepo

	case PermIssuesWrite:
		return (req.Permission == PermIssuesWrite || req.Permission == PermIssuesRead) &&
			held.Target.Kind == grantval.TargetRepo && req.Target.Kind == grantval.TargetRepo

	case PermActionsWrite:
		return (req.Permission == PermActionsWrite || req.Permission == PermActionsRead) &&
			held.Target.Kind == grantval.TargetRepo && req.Target.Kind == grantval.TargetRepo

	default:
		return held == req
	}
}
