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

var (
	// ErrRemovedPermission is returned when a config rule or request uses a
	// removed legacy GitHub permission name.
	ErrRemovedPermission = errors.New("removed GitHub permission")

	// ErrRemovedRuleOption is returned when a config rule or request uses a
	// removed GitHub rule option such as branch "force".
	ErrRemovedRuleOption = errors.New("removed GitHub rule option")
)

// RemovedPermissionError identifies a removed GitHub permission and its
// replacement.
type RemovedPermissionError struct {
	Permission  string
	Replacement string
}

func (e *RemovedPermissionError) Error() string {
	return fmt.Sprintf("permission %q was removed; %s", e.Permission, e.Replacement)
}

func (e *RemovedPermissionError) Unwrap() error { return ErrRemovedPermission }

// RemovedRuleOptionError identifies a removed GitHub rule option and what
// replaces it.
type RemovedRuleOptionError struct {
	Option      string
	Replacement string
}

func (e *RemovedRuleOptionError) Error() string {
	return fmt.Sprintf("option %q was removed; %s", e.Option, e.Replacement)
}

func (e *RemovedRuleOptionError) Unwrap() error { return ErrRemovedRuleOption }

var removedPermissionReplacements = map[string]string{
	"github:write":           `use github:contents:write with a branch or tag pattern (for example "github:contents:write OWNER/REPO@agent/{agent}/*")`,
	"github:pr":              `use github:pull-requests:write (and github:pull-requests:read for reads)`,
	"github:comment":         `use github:issues:write for issue comments and github:pull-requests:write for pull request comments`,
	"github:merge":           `use github:pull-requests:write and github:contents:write on the target base branch`,
	"github:ci-rerun":        `use github:actions:write`,
	"github:issue":           `use github:issues:write (and github:issues:read for reads)`,
	"github:workflows:write": `SSH git pushes use github:contents:write (which already allows workflow file changes); use a GitHub push ruleset ("Restrict file paths") to restrict .github/workflows/`,
	"github:workflows:read":  `use github:contents:read`,
	"github:workflows":       `SSH git pushes use github:contents:write (which already allows workflow file changes); use a GitHub push ruleset ("Restrict file paths") to restrict .github/workflows/`,
}

// RemovedPermissionReplacement reports whether perm is a removed legacy GitHub
// permission and returns its replacement guidance.
func RemovedPermissionReplacement(perm string) (string, bool) {
	repl, ok := removedPermissionReplacements[perm]
	return repl, ok
}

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
	if strings.ContainsAny(raw, "@#") {
		return grantval.Target{}, fmt.Errorf("repo target %q must be owner/name without branch, tag, or PR suffix", raw)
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
	if repl, removed := RemovedPermissionReplacement(perm); removed {
		return grantval.Target{}, &RemovedPermissionError{Permission: perm, Replacement: repl}
	}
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

// ParseContentsWriteTarget parses `owner/name@<branch-pattern>[ delete]` or
// `owner/name@tag:<tag-pattern>[ delete][ update]`.
func ParseContentsWriteTarget(raw string) (grantval.Target, error) {
	targetPart, opts, err := splitTargetAndOptions(raw)
	if err != nil {
		return grantval.Target{}, err
	}
	if strings.Contains(targetPart, "#") {
		return grantval.Target{}, fmt.Errorf("per-item #PR targets are not supported in %q", raw)
	}
	repoPart, refPart, hasAt := strings.Cut(targetPart, "@")
	if !hasAt || refPart == "" {
		return grantval.Target{}, fmt.Errorf("github:contents:write target %q requires an explicit @<branch-pattern> or @tag:<tag-pattern>", raw)
	}
	repoTarget, err := ParseRepoTarget(repoPart)
	if err != nil {
		return grantval.Target{}, err
	}

	isTag := false
	pattern := refPart
	if tagPat, ok := strings.CutPrefix(refPart, "tag:"); ok {
		isTag = true
		pattern = tagPat
	}
	if err := ValidateRefPattern(pattern); err != nil {
		return grantval.Target{}, err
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
		case "force":
			if isTag {
				return false, false, &RemovedRuleOptionError{
					Option:      "force",
					Replacement: `use "update" on tag targets/rules to allow overwriting tags`,
				}
			}
			return false, false, &RemovedRuleOptionError{
				Option:      "force",
				Replacement: `use a GitHub repository ruleset ("Block force pushes") to control force pushes`,
			}
		default:
			return false, false, fmt.Errorf("unknown contents:write option %q", opt)
		}
	}
	return allowDelete, allowUpdate, nil
}

// ExpandLegacyBareWriteTarget expands an older client's bare repo-wide
// github:contents:write target (`OWNER/REPO` or `OWNER/REPO delete`) into the
// agent's explicit default branch pattern (`OWNER/REPO@agent/<agentName>/*`),
// preserving the repository's original spelling and any options.
func ExpandLegacyBareWriteTarget(rawTarget, agentName string) (string, bool) {
	if agentName == "" || rawTarget == "" || strings.ContainsAny(rawTarget, "@#") {
		return rawTarget, false
	}
	targetPart, opts, err := splitTargetAndOptions(rawTarget)
	if err != nil {
		return rawTarget, false
	}
	if _, err := ParseRepoTarget(targetPart); err != nil {
		return rawTarget, false
	}
	expanded := targetPart + "@agent/" + agentName + "/*"
	if len(opts) > 0 {
		expanded += " " + strings.Join(opts, " ")
	}
	return expanded, true
}

// validateBranch enforces git-check-ref-format --branch rules for an exact branch or tag name.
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
