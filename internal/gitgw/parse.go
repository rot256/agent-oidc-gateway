// Package gitgw implements a stateless git-over-SSH relay (`git@`) that
// enforces session and grant authorization, relays fetches verbatim to GitHub,
// and checks receive-pack command lists before forwarding pushes upstream.
package gitgw

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

const (
	DirectionFetch = "fetch"
	DirectionPush  = "push"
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
	// ErrUnsupportedCommand is returned for an exec command that is not a
	// git upload-pack or receive-pack.
	ErrUnsupportedCommand = errors.New("unsupported git command")
	// ErrLFSUnsupported is returned for the SSH commands git-lfs runs
	// (git-lfs-authenticate, git-lfs-transfer): the gateway relays git
	// objects only, never Git LFS objects.
	ErrLFSUnsupported = errors.New("git LFS is not supported by the gateway")
	// ErrInvalidRepositoryPath is returned for a git upload-pack or
	// receive-pack command whose repository argument is not a GitHub
	// owner/repo path.
	ErrInvalidRepositoryPath = errors.New("invalid repository path")
)

// lfsCommands are the SSH exec commands git-lfs runs against a Git remote.
var lfsCommands = []string{"git-lfs-authenticate", "git-lfs-transfer"}

// IsLFSCommand reports whether raw is an SSH exec command git-lfs runs.
func IsLFSCommand(raw string) bool {
	name, _, _ := strings.Cut(raw, " ")
	return slices.Contains(lfsCommands, name)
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
	case IsLFSCommand(raw):
		return ParsedCommand{}, ErrLFSUnsupported
	default:
		return ParsedCommand{}, ErrUnsupportedCommand
	}

	if !strings.HasSuffix(rest, "'") {
		return ParsedCommand{}, fmt.Errorf("%w: malformed git command arguments", ErrInvalidRepositoryPath)
	}
	inner := rest[:len(rest)-1]
	if inner == "" || strings.Contains(inner, "'") {
		return ParsedCommand{}, fmt.Errorf("%w: malformed repository argument", ErrInvalidRepositoryPath)
	}

	// Allow a single leading slash emitted by ssh://git@host:port/owner/repo.git.
	inner = strings.TrimPrefix(inner, "/")
	// Strip a single trailing .git suffix if present.
	slug := strings.TrimSuffix(inner, ".git")

	owner, repo, ok := strings.Cut(slug, "/")
	if !ok || strings.Contains(repo, "/") {
		return ParsedCommand{}, fmt.Errorf("%w: repository must be owner/repo", ErrInvalidRepositoryPath)
	}
	if !reOwner.MatchString(owner) {
		return ParsedCommand{}, fmt.Errorf("%w: invalid repository owner", ErrInvalidRepositoryPath)
	}
	if !reRepo.MatchString(repo) || repo == "." || repo == ".." {
		return ParsedCommand{}, fmt.Errorf("%w: invalid repository name", ErrInvalidRepositoryPath)
	}

	target, err := githubpolicy.ParseRepoTarget(owner + "/" + repo)
	if err != nil || target.Kind != grants.TargetRepo {
		return ParsedCommand{}, fmt.Errorf("%w: invalid repository target", ErrInvalidRepositoryPath)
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

// RefUpdate represents one `<old-oid> <new-oid> <refname>` ref update command.
type RefUpdate struct {
	OldOID string
	NewOID string
	Ref    string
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

// ErrDisallowedRefNamespace is returned when a pushed ref is outside the
// allowed refs/heads/ and refs/tags/ namespaces.
var ErrDisallowedRefNamespace = errors.New("ref is not under refs/heads/ or refs/tags/")

// ValidateBranchRef enforces that ref is a valid `refs/heads/<branch>` ref name
// and returns the branch name without the `refs/heads/` prefix. It rejects
// tags, notes, HEAD, and malformed branch names.
func ValidateBranchRef(ref string) (string, error) {
	branch, ok := strings.CutPrefix(ref, "refs/heads/")
	if !ok {
		return "", fmt.Errorf("%w: %q is not under refs/heads/", ErrDisallowedRefNamespace, ref)
	}
	if err := githubpolicy.ValidateBranchName(branch); err != nil {
		return "", fmt.Errorf("invalid branch name in %q: %w", ref, err)
	}
	return branch, nil
}
