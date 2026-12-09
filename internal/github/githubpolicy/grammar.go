package githubpolicy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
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

// IsConcretePermission reports whether perm is a concrete (non-shorthand)
// GitHub repository permission.
func IsConcretePermission(perm string) bool {
	switch perm {
	case PermContentsRead, PermContentsWrite,
		PermPullRequestsRead, PermPullRequestsWrite,
		PermIssuesRead, PermIssuesWrite,
		PermActionsRead, PermActionsWrite:
		return true
	default:
		return false
	}
}

// IsPermission reports whether perm is a valid GitHub permission, including
// the github:read shorthand.
func IsPermission(perm string) bool {
	return perm == PermRead || IsConcretePermission(perm)
}

var (
	reOwner = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	reRepo  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// ParseRepoTarget parses a bare `owner/name` repository target into its
// canonical lowercased TargetRepo form.
func ParseRepoTarget(raw string) (grantval.Target, error) {
	if raw == "" || len(raw) > grantval.MaxTargetLength || grantval.ContainsDisallowedRune(raw) {
		return grantval.Target{}, fmt.Errorf("invalid repo target %q", raw)
	}
	if strings.Contains(raw, "@") {
		return grantval.Target{}, fmt.Errorf("repo target %q must be owner/name without branch or tag suffix", raw)
	}
	owner, name, ok := strings.Cut(raw, "/")
	if !ok || strings.Contains(name, "/") {
		return grantval.Target{}, fmt.Errorf("repo target must be owner/name (got %q)", raw)
	}
	if !reOwner.MatchString(owner) {
		return grantval.Target{}, fmt.Errorf("invalid repo owner %q", owner)
	}
	if !reRepo.MatchString(name) || name == "." || name == ".." || strings.HasSuffix(strings.ToLower(name), ".git") {
		return grantval.Target{}, fmt.Errorf("invalid repo name %q", name)
	}
	return grantval.Target{
		Kind:  grantval.TargetRepo,
		Owner: strings.ToLower(owner),
		Repo:  strings.ToLower(name),
	}, nil
}

// ParsePairTarget strictly validates and canonicalizes a GitHub target for perm.
// Only github:contents:write accepts branch/tag patterns and delete/update
// options; all other GitHub permissions accept bare owner/name only.
func ParsePairTarget(perm, raw string) (grantval.Target, error) {
	if !IsPermission(perm) {
		return grantval.Target{}, fmt.Errorf("unknown github permission %q", perm)
	}
	if perm != PermContentsWrite {
		return ParseRepoTarget(raw)
	}
	return ParseContentsWriteTarget(raw)
}

// splitTargetAndOptions splits a contents:write target string into its
// `owner/repo@ref` part and space-separated option tokens, rejecting control
// characters, non-ASCII spaces, leading/trailing spaces, and consecutive spaces.
func splitTargetAndOptions(raw string) (string, []string, error) {
	if raw == "" || len(raw) > grantval.MaxTargetLength || !utf8.ValidString(raw) {
		return "", nil, fmt.Errorf("invalid contents:write target %q", raw)
	}
	for _, r := range raw {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) {
			return "", nil, fmt.Errorf("target contains disallowed control or format characters")
		}
		if unicode.IsSpace(r) && r != ' ' {
			return "", nil, fmt.Errorf("target contains disallowed whitespace")
		}
	}
	if strings.HasPrefix(raw, " ") || strings.HasSuffix(raw, " ") || strings.Contains(raw, "  ") {
		return "", nil, fmt.Errorf("invalid spacing in contents:write target %q", raw)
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
			return grantval.Target{}, fmt.Errorf("github:contents:write target %q has an empty @<branch-pattern> or @tag:<tag-pattern>", raw)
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
				return false, false, errors.New(`duplicate "delete" option`)
			}
			allowDelete = true
		case "update":
			if !isTag {
				return false, false, errors.New(`option "update" is only supported on @tag: targets`)
			}
			if allowUpdate {
				return false, false, errors.New(`duplicate "update" option`)
			}
			allowUpdate = true
		default:
			return false, false, fmt.Errorf("unknown contents:write option %q", opt)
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
