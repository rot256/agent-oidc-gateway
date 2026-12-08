// Package gitgw implements git fetch and push over the gateway's direct SSH
// server (`git@`), backed by per-repo bare mirrors, a gateway-controlled
// pre-receive hook enforcing branch/fast-forward policy, and single-use
// in-memory SSH upstream operations (§6.1-§6.4).
package gitgw

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
	"unicode"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

const (
	DirectionFetch = "fetch"
	DirectionPush  = "push"

	maxPreReceiveBytes = 1 << 20 // 1 MiB
	maxPreReceiveLines = 1000
)

// ParsedCommand is a strictly validated git@ SSH exec request.
type ParsedCommand struct {
	Direction string // DirectionFetch or DirectionPush
	GitCmd    string // "git-upload-pack" or "git-receive-pack"
	Owner     string // case-preserving owner
	Repo      string // case-preserving repo (without .git)
}

// RepoSlug returns the canonical lowercase `owner/repo` string.
func (c ParsedCommand) RepoSlug() string {
	return strings.ToLower(c.Owner + "/" + c.Repo)
}

// UpstreamExecCommand returns the case-preserving upstream SSH exec command, e.g.
// `git-upload-pack 'owner/repo.git'`.
func (c ParsedCommand) UpstreamExecCommand() string {
	return c.GitCmd + " '" + c.Owner + "/" + c.Repo + ".git'"
}

var (
	reOwner = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	reRepo  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// ParseExecCommand strictly parses a git@ SSH exec command.
// It accepts only `git-upload-pack '<owner>/<repo>.git'` or
// `git-receive-pack '<owner>/<repo>.git'` (with optional single leading `/`
// for ssh:// URLs and optional `.git` suffix), rejecting extra arguments,
// path traversal, shell metacharacters, or malformed repo names.
func ParseExecCommand(raw string) (ParsedCommand, error) {
	var (
		dir    string
		gitCmd string
		rest   string
	)
	switch {
	case strings.HasPrefix(raw, "git-upload-pack '"):
		dir = DirectionFetch
		gitCmd = "git-upload-pack"
		rest = raw[len("git-upload-pack '"):]
	case strings.HasPrefix(raw, "git-receive-pack '"):
		dir = DirectionPush
		gitCmd = "git-receive-pack"
		rest = raw[len("git-receive-pack '"):]
	default:
		return ParsedCommand{}, errors.New("unsupported git command")
	}

	if !strings.HasSuffix(rest, "'") {
		return ParsedCommand{}, errors.New("malformed git command arguments")
	}
	inner := rest[:len(rest)-1]
	if inner == "" || strings.Contains(inner, "'") {
		return ParsedCommand{}, errors.New("malformed repository argument")
	}

	// Allow a single leading slash emitted by ssh://git@host:port/owner/repo.git.
	inner = strings.TrimPrefix(inner, "/")
	// Strip a single trailing .git suffix if present.
	slug := strings.TrimSuffix(inner, ".git")

	owner, repo, ok := strings.Cut(slug, "/")
	if !ok || strings.Contains(repo, "/") {
		return ParsedCommand{}, errors.New("repository must be owner/repo")
	}
	if !reOwner.MatchString(owner) {
		return ParsedCommand{}, errors.New("invalid repository owner")
	}
	if !reRepo.MatchString(repo) || repo == "." || repo == ".." {
		return ParsedCommand{}, errors.New("invalid repository name")
	}

	target, err := githubpolicy.ParseRepoTarget(owner + "/" + repo)
	if err != nil || target.Kind != grants.TargetRepo {
		return ParsedCommand{}, errors.New("invalid repository target")
	}

	return ParsedCommand{
		Direction: dir,
		GitCmd:    gitCmd,
		Owner:     owner,
		Repo:      repo,
	}, nil
}

// ValidGitProtocol reports whether v is a safe GIT_PROTOCOL value (e.g. "version=2").
func ValidGitProtocol(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '=' || c == ':' || c == '_' || c == '.' || c == '-' || c == ',' {
			continue
		}
		return false
	}
	return true
}

// RefUpdate represents one `<old-oid> <new-oid> <refname>` line from pre-receive.
type RefUpdate struct {
	OldOID string
	NewOID string
	Ref    string
}

// LogString returns a concise log representation of a ref update.
func (u RefUpdate) LogString() string {
	return u.Ref + ":" + shortOID(u.OldOID) + "->" + shortOID(u.NewOID)
}

func shortOID(oid string) string {
	if IsZeroOID(oid) {
		return "0000000"
	}
	if len(oid) > 12 {
		return oid[:12]
	}
	return oid
}

// IsZeroOID reports whether oid is an all-zero Git object ID (40 or 64 zeros).
func IsZeroOID(oid string) bool {
	if len(oid) != 40 && len(oid) != 64 {
		return false
	}
	for i := 0; i < len(oid); i++ {
		if oid[i] != '0' {
			return false
		}
	}
	return true
}

func isHexOID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// ParsePreReceiveInput parses git pre-receive stdin lines (`<old> <new> <ref>`).
func ParsePreReceiveInput(r io.Reader) ([]RefUpdate, error) {
	limited := io.LimitReader(r, maxPreReceiveBytes+1)
	raw, err := io.ReadAll(limited)
	if err != nil {
		return nil, fmt.Errorf("read pre-receive input: %w", err)
	}
	if len(raw) > maxPreReceiveBytes {
		return nil, errors.New("pre-receive input exceeds size limit")
	}

	var (
		updates []RefUpdate
		seen    = make(map[string]struct{})
	)
	sc := bufio.NewScanner(strings.NewReader(string(raw)))
	sc.Buffer(make([]byte, 0, 4096), maxPreReceiveBytes)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line == "" {
			continue
		}
		if len(updates) >= maxPreReceiveLines {
			return nil, errors.New("too many ref updates in single push")
		}
		fields := strings.Split(line, " ")
		if len(fields) != 3 {
			return nil, errors.New("malformed pre-receive ref update line")
		}
		oldOID, newOID, ref := fields[0], fields[1], fields[2]
		if !isHexOID(oldOID) || !isHexOID(newOID) || len(oldOID) != len(newOID) {
			return nil, errors.New("invalid object ID in ref update")
		}
		if ref == "" {
			return nil, errors.New("empty ref name in ref update")
		}
		if _, dup := seen[ref]; dup {
			return nil, fmt.Errorf("duplicate ref %q in push", ref)
		}
		seen[ref] = struct{}{}
		updates = append(updates, RefUpdate{
			OldOID: oldOID,
			NewOID: newOID,
			Ref:    ref,
		})
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("scan pre-receive input: %w", err)
	}
	if len(updates) == 0 {
		return nil, errors.New("no ref updates supplied")
	}
	return updates, nil
}

// ValidateAgentBranchRef enforces that ref is strictly inside the identity's
// typed `refs/heads/agent/<name>/...` namespace and is a valid git branch name.
// It rejects default branches, tags, notes, other identities' prefixes, and
// malformed branch names.
func ValidateAgentBranchRef(branchPrefix agentpki.BranchPrefix, ref string) error {
	prefix := branchPrefix.RefsPrefix()
	if prefix == "" {
		return errors.New("missing agent branch prefix")
	}
	suffix, ok := strings.CutPrefix(ref, prefix)
	if !ok {
		return fmt.Errorf("ref %q is outside allowed prefix %q", ref, prefix)
	}
	if err := validateBranchSuffix(suffix); err != nil {
		return fmt.Errorf("invalid branch name in %q: %w", ref, err)
	}
	return nil
}

// ValidateBranchRef enforces that ref is a valid `refs/heads/<branch>` ref name
// and returns the branch name without the `refs/heads/` prefix. It rejects
// tags, notes, HEAD, and malformed branch names.
func ValidateBranchRef(ref string) (string, error) {
	branch, ok := strings.CutPrefix(ref, "refs/heads/")
	if !ok {
		return "", fmt.Errorf("ref %q is not a branch under refs/heads/", ref)
	}
	if err := validateBranchSuffix(branch); err != nil {
		return "", fmt.Errorf("invalid branch name in %q: %w", ref, err)
	}
	return branch, nil
}

// ValidHeadsRef reports whether ref is a safe `refs/heads/<branch>` ref name
// (used to validate upstream HEAD symrefs before updating the mirror's HEAD).
func ValidHeadsRef(ref string) bool {
	_, err := ValidateBranchRef(ref)
	return err == nil
}

func validateBranchSuffix(b string) error {
	if b == "" || len(b) > 255 {
		return errors.New("branch name length out of range")
	}
	if strings.HasPrefix(b, "-") || b == "HEAD" || strings.HasPrefix(b, "refs/") {
		return errors.New("reserved branch name")
	}
	if strings.HasPrefix(b, "/") || strings.HasSuffix(b, "/") ||
		strings.HasPrefix(b, ".") || strings.HasSuffix(b, ".") ||
		strings.Contains(b, "//") || strings.Contains(b, "..") ||
		strings.Contains(b, "@{") || b == "@" {
		return errors.New("disallowed ref syntax")
	}
	for _, r := range b {
		if r <= 0x20 || r == 0x7f || unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) ||
			unicode.Is(unicode.Cs, r) || unicode.Is(unicode.Co, r) || unicode.IsSpace(r) {
			return errors.New("disallowed control or whitespace character")
		}
		if strings.ContainsRune("~^:?*[\\", r) {
			return errors.New("disallowed ref character")
		}
	}
	for seg := range strings.SplitSeq(b, "/") {
		if seg == "" || strings.HasPrefix(seg, ".") || strings.HasSuffix(seg, ".lock") {
			return errors.New("disallowed ref segment")
		}
	}
	return nil
}
