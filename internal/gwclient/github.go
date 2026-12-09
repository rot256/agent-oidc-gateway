package gwclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
)

var (
	// ErrGitHubRequestTooLarge indicates the JSON-encoded request body exceeds
	// the gateway's 256 KiB limit (including JSON escaping).
	ErrGitHubRequestTooLarge = errors.New("encoded request exceeds 256 KiB limit")
	// ErrRepoSelection indicates invalid or ambiguous repository selection input
	// (distinct from operational working-directory or git execution errors).
	ErrRepoSelection = errors.New("repository selection failed")

	reGitHubOwner = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	reGitHubRepo  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
)

// NonGitHubHostError indicates a repository target resolved to a host other
// than github.com.
type NonGitHubHostError struct {
	Host string
}

func (e *NonGitHubHostError) Error() string {
	if e != nil {
		if host := SanitizeDisplayText(e.Host); host != "" {
			return fmt.Sprintf("the gateway supports github.com only; run gh directly for %s", host)
		}
	}
	return "the gateway supports github.com only; run gh directly for other hosts"
}

func sanitizeGrantNeeds(in []GrantNeed) []GrantNeed {
	const maxNeeds = 16
	var out []GrantNeed
	for _, n := range in {
		if len(out) >= maxNeeds {
			break
		}
		if !isValidGrantNeed(n) {
			continue
		}
		out = append(out, n)
	}
	return out
}

func isValidGrantNeed(n GrantNeed) bool {
	if !githubpolicy.IsPermission(n.Permission) {
		return false
	}
	if SanitizeDisplayText(n.Permission) != n.Permission || ScrubSecrets(n.Permission) != n.Permission {
		return false
	}
	if n.Target == "" || !utf8.ValidString(n.Target) {
		return false
	}
	if _, err := githubpolicy.ParseRepoTarget(n.Target); err != nil {
		return false
	}
	if SanitizeDisplayText(n.Target) != n.Target || ScrubSecrets(n.Target) != n.Target {
		return false
	}
	for _, r := range n.Target {
		if unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

// IsMissingGrantError reports whether err is a gateway 403 grant_missing denial.
func IsMissingGrantError(err error) bool {
	var apiErr *RemoteAPIError
	return errors.As(err, &apiErr) && apiErr.Status == http.StatusForbidden && apiErr.Code == "grant_missing"
}

// IsAuthenticationError reports whether err indicates missing, expired, or
// rejected workspace enrollment authentication (as opposed to a policy or
// grant refusal on an authenticated identity).
func IsAuthenticationError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrWorkspaceNotFound) ||
		errors.Is(err, ErrNotEnrolled) ||
		errors.Is(err, ErrCertificateExpired) ||
		errors.Is(err, ErrCertificateNotYetValid) ||
		errors.Is(err, ErrGenerationRetired) {
		return true
	}
	if isClientCertAlert(err) {
		return true
	}
	var apiErr *RemoteAPIError
	if errors.As(err, &apiErr) {
		if apiErr.Status == http.StatusUnauthorized {
			return true
		}
		if apiErr.Status == http.StatusForbidden {
			switch apiErr.Code {
			case "client_disabled", "enrollment_expired", "identity_inactive", "cutoff_active":
				return true
			}
		}
	}
	return false
}

// FormatGrantHint formats a safe, POSIX-shell-quoted `gw request` command hint
// when err is a gateway 403 grant_missing error carrying validated GitHub Need
// selectors.
func FormatGrantHint(err error) string {
	var apiErr *RemoteAPIError
	if !errors.As(err, &apiErr) || apiErr.Status != http.StatusForbidden || apiErr.Code != "grant_missing" || len(apiErr.Need) == 0 {
		return ""
	}
	parts := make([]string, 0, len(apiErr.Need))
	for _, n := range apiErr.Need {
		if !isValidGrantNeed(n) {
			continue
		}
		pair := SanitizeDisplayText(n.Permission + "=" + n.Target)
		parts = append(parts, shellQuote(pair))
	}
	if len(parts) == 0 {
		return ""
	}
	return SanitizeDisplayText("run: gw request " + strings.Join(parts, " "))
}

// FormatGitHubAPIError formats a safe diagnostic for errors returned by
// /gw/v1/github/* routes, appending a safe `gw request` hint when applicable.
func FormatGitHubAPIError(err error) string {
	if err == nil {
		return ""
	}
	var apiErr *RemoteAPIError
	if errors.As(err, &apiErr) {
		msg := apiErr.Error()
		if apiErr.Status == http.StatusNotFound && apiErr.Code == "not_found" {
			msg = "gateway error (404 not_found): GitHub target not found"
		}
		if apiErr.Status == http.StatusTooManyRequests && apiErr.RetryAfter > 0 {
			msg = fmt.Sprintf("%s (retry after %ds)", msg, apiErr.RetryAfter)
		}
		if hint := FormatGrantHint(apiErr); hint != "" {
			msg = msg + "; " + hint
		}
		return SanitizeDisplayText(msg)
	}
	return SanitizeDisplayText(err.Error())
}

// EncodeGitHubRequest marshals a typed GitHub operation input to JSON and
// verifies that the exact encoded wire payload (including JSON escaping such
// as \u003c) fits within githubapi.MaxRequestBytes (256 KiB).
func EncodeGitHubRequest(in any) ([]byte, error) {
	payload, err := json.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("encode GitHub request: %w", err)
	}
	if len(payload) > githubapi.MaxRequestBytes {
		return nil, ErrGitHubRequestTooLarge
	}
	return payload, nil
}

// CallGitHubRaw sends a pre-encoded typed request body to
// POST /gw/v1/github/{operation} over the session's pinned mTLS connection.
func (s *GatewaySession) CallGitHubRaw(ctx context.Context, operation string, payload []byte, dst any) error {
	if err := s.requireInitialized(); err != nil {
		return err
	}
	if !isSafeSinglePathSegment(operation) {
		return &RemoteAPIError{Status: http.StatusNotFound, Code: "not_found"}
	}
	if len(payload) > githubapi.MaxRequestBytes {
		return ErrGitHubRequestTooLarge
	}
	return doJSONRequest(
		ctx,
		s.HTTPClient,
		http.MethodPost,
		s.Endpoint.Origin.Canonical+githubapi.Prefix+operation,
		"",
		rawJSONBody(payload),
		githubapi.MaxResultBytes,
		dst,
	)
}

func validateOwnerRepo(owner, repo string) (string, error) {
	if !reGitHubOwner.MatchString(owner) {
		return "", fmt.Errorf("%w: invalid repository owner", ErrRepoSelection)
	}
	if !reGitHubRepo.MatchString(repo) || repo == "." || repo == ".." || strings.HasSuffix(strings.ToLower(repo), ".git") {
		return "", fmt.Errorf("%w: invalid repository name", ErrRepoSelection)
	}
	return owner + "/" + repo, nil
}

// NormalizeGitHubHost normalizes a GitHub host name for comparison, mirroring
// gh 2.46.0's ghrepo/ghinstance normalization: lowercase and strip a single
// leading "www." prefix. Trailing dots are preserved (matching gh 2.46.0,
// which treats "github.com." as a separate host).
func NormalizeGitHubHost(host string) string {
	return strings.TrimPrefix(strings.ToLower(host), "www.")
}

// IsGitHubHost reports whether host refers to github.com after normalization.
func IsGitHubHost(host string) bool {
	return NormalizeGitHubHost(host) == "github.com"
}

// isGitHubSSHHost reports whether host refers to github.com over SSH,
// mirroring gh 2.46.0's SSH translator which maps ssh.github.com (used for
// SSH over port 443) to github.com.
func isGitHubSSHHost(host string) bool {
	return IsGitHubHost(host) || strings.EqualFold(host, "ssh.github.com")
}

// NonGitHubHostFromEnv returns GH_HOST when it targets a host other than
// github.com (after gh-style host normalization), or "" otherwise.
func NonGitHubHostFromEnv(getenv GetenvFunc) string {
	ghHost := defaultGetenv(getenv)("GH_HOST")
	if ghHost == "" || IsGitHubHost(ghHost) {
		return ""
	}
	return ghHost
}

// ParseGitHubRepoSpec parses a `-R/--repo`, `GH_REPO`, or positional `repo view`
// repository selector using `gh 2.46.0`'s exact selector grammar
// (`[HOST/]OWNER/REPO` or a `gh`-recognized URL), accepting exact `github.com`
// targets only and preserving the supplied `OWNER/REPO` casing.
func ParseGitHubRepoSpec(raw string) (string, error) {
	return parseGitHubRepoSpec(raw, "")
}

// ResolveGitHubRepoSpec parses a repository selector like ParseGitHubRepoSpec
// while rejecting unqualified `OWNER/REPO` selectors with NonGitHubHostError
// whenever `GH_HOST` selects a host other than github.com. Explicit
// `github.com/OWNER/REPO` and `https://github.com/...` selectors override
// `GH_HOST` and resolve to github.com.
func ResolveGitHubRepoSpec(raw string, getenv GetenvFunc) (string, error) {
	return parseGitHubRepoSpec(raw, NonGitHubHostFromEnv(getenv))
}

// ghIsURL, ghIsSupportedProtocol, ghIsPossibleProtocol, ghParseURL, and
// ghRepoInfoFromURL are ported verbatim from cli/go-gh/v2 v2.6.0
// internal/git/url.go and pkg/repository/repository.go (paired with
// cli/cli v2.46.0 internal/ghrepo/repo.go) so explicit `-R`, `GH_REPO`, and
// positional `repo view` selectors match `gh 2.46.0`'s case-sensitive scheme,
// SCP `git@`, path-segment, and `.git`-trimming rules.
func ghIsURL(u string) bool {
	return strings.HasPrefix(u, "git@") || ghIsSupportedProtocol(u)
}

func ghIsSupportedProtocol(u string) bool {
	return strings.HasPrefix(u, "ssh:") ||
		strings.HasPrefix(u, "git+ssh:") ||
		strings.HasPrefix(u, "git:") ||
		strings.HasPrefix(u, "http:") ||
		strings.HasPrefix(u, "git+https:") ||
		strings.HasPrefix(u, "https:")
}

func ghIsPossibleProtocol(u string) bool {
	return ghIsSupportedProtocol(u) ||
		strings.HasPrefix(u, "ftp:") ||
		strings.HasPrefix(u, "ftps:") ||
		strings.HasPrefix(u, "file:")
}

func ghParseURL(rawURL string) (*url.URL, error) {
	if !ghIsPossibleProtocol(rawURL) &&
		strings.ContainsRune(rawURL, ':') &&
		!strings.ContainsRune(rawURL, '\\') {
		rawURL = "ssh://" + strings.Replace(rawURL, ":", "/", 1)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme == "git+ssh" {
		u.Scheme = "ssh"
	}
	if u.Scheme == "git+https" {
		u.Scheme = "https"
	}
	if u.Scheme != "ssh" {
		return u, nil
	}
	if strings.HasPrefix(u.Path, "//") {
		u.Path = strings.TrimPrefix(u.Path, "/")
	}
	if idx := strings.Index(u.Host, ":"); idx >= 0 {
		u.Host = u.Host[0:idx]
	}
	return u, nil
}

func ghRepoInfoFromURL(u *url.URL) (host, owner, name string, err error) {
	if u.Hostname() == "" {
		return "", "", "", fmt.Errorf("no hostname detected")
	}
	parts := strings.SplitN(strings.Trim(u.Path, "/"), "/", 3)
	if len(parts) != 2 {
		return "", "", "", fmt.Errorf("invalid path: %s", u.Path)
	}
	return u.Hostname(), parts[0], strings.TrimSuffix(parts[1], ".git"), nil
}

func parseGitHubRepoSpec(raw string, nonGitHubHost string) (string, error) {
	if raw == "" || !utf8.ValidString(raw) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("%w: expected the \"[HOST/]OWNER/REPO\" format", ErrRepoSelection)
	}
	if ghIsURL(raw) {
		u, err := ghParseURL(raw)
		if err != nil {
			return "", fmt.Errorf("%w: expected the \"[HOST/]OWNER/REPO\" format", ErrRepoSelection)
		}
		isGHHost := IsGitHubHost
		if u.Scheme == "ssh" {
			isGHHost = isGitHubSSHHost
		}
		if host := u.Hostname(); host != "" && !isGHHost(host) {
			return "", fmt.Errorf("%w: %w", ErrRepoSelection, &NonGitHubHostError{Host: host})
		}
		if u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "ssh" && (u.User != nil || u.Port() != "")) {
			return "", fmt.Errorf("%w: expected the \"[HOST/]OWNER/REPO\" format", ErrRepoSelection)
		}
		host, owner, name, err := ghRepoInfoFromURL(u)
		if err != nil {
			return "", fmt.Errorf("%w: expected the \"[HOST/]OWNER/REPO\" format", ErrRepoSelection)
		}
		if !isGHHost(host) {
			return "", fmt.Errorf("%w: %w", ErrRepoSelection, &NonGitHubHostError{Host: host})
		}
		return validateOwnerRepo(owner, name)
	}

	parts := strings.SplitN(raw, "/", 4)
	for _, p := range parts {
		if len(p) == 0 {
			return "", fmt.Errorf("%w: expected the \"[HOST/]OWNER/REPO\" format", ErrRepoSelection)
		}
	}
	switch len(parts) {
	case 3:
		if !IsGitHubHost(parts[0]) {
			return "", fmt.Errorf("%w: %w", ErrRepoSelection, &NonGitHubHostError{Host: parts[0]})
		}
		return validateOwnerRepo(parts[1], parts[2])
	case 2:
		if nonGitHubHost != "" {
			return "", fmt.Errorf("%w: %w", ErrRepoSelection, &NonGitHubHostError{Host: nonGitHubHost})
		}
		return validateOwnerRepo(parts[0], parts[1])
	default:
		return "", fmt.Errorf("%w: expected the \"[HOST/]OWNER/REPO\" format", ErrRepoSelection)
	}
}

func isSCPRemoteLike(s string) bool {
	if strings.Contains(s, "://") {
		return false
	}
	colon := strings.IndexByte(s, ':')
	if colon <= 0 {
		return false
	}
	slash := strings.IndexByte(s, '/')
	// Must have ':' before the first '/' (e.g. git@github.com:owner/repo.git)
	// and must have a '/' after ':' so Windows-like or bare host:path without repo fails.
	return (slash < 0 || colon < slash) && strings.Contains(s[colon+1:], "/")
}

// parseRemoteURLToRepo parses an explicit Git remote URL (HTTPS/SSH/Git or SCP
// syntax). Bare local filesystem paths (without a host) return an error so
// local remotes like `../backup` or `foo/bar` are never mistaken for GitHub.
func parseRemoteURLToRepo(raw string) (ownerRepo string, host string, isGitHub bool, err error) {
	if raw == "" || !utf8.ValidString(raw) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "", "", false, errors.New("invalid remote URL")
	}
	var path string
	var isSSH bool
	switch {
	case strings.Contains(raw, "://"):
		u, parseErr := url.Parse(raw)
		if parseErr != nil || u.Scheme == "" || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
			return "", "", false, errors.New("invalid remote URL")
		}
		switch strings.ToLower(u.Scheme) {
		case "https", "http", "git":
		case "ssh", "git+ssh":
			isSSH = true
		default:
			return "", "", false, errors.New("unsupported remote URL scheme")
		}
		host = u.Hostname()
		path = u.Path
	case isSCPRemoteLike(raw):
		colon := strings.IndexByte(raw, ':')
		hostPart := raw[:colon]
		if at := strings.LastIndexByte(hostPart, '@'); at >= 0 {
			hostPart = hostPart[at+1:]
		}
		if hostPart == "" || strings.ContainsAny(hostPart, "/\\ \t") {
			return "", "", false, errors.New("invalid SCP remote host")
		}
		host = hostPart
		path = raw[colon+1:]
		isSSH = true
	default:
		return "", "", false, errors.New("not a remote URL with host")
	}

	if isSSH {
		if !isGitHubSSHHost(host) {
			return "", host, false, nil
		}
	} else if !IsGitHubHost(host) {
		return "", host, false, nil
	}

	trimmed := strings.TrimPrefix(path, "/")
	trimmed = strings.TrimSuffix(trimmed, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 {
		return "", host, true, errors.New("invalid GitHub repository path")
	}
	repoName := parts[1]
	if len(repoName) > 4 && strings.EqualFold(repoName[len(repoName)-4:], ".git") {
		repoName = repoName[:len(repoName)-4]
	}
	validated, valErr := validateOwnerRepo(parts[0], repoName)
	if valErr != nil {
		return "", host, true, valErr
	}
	return validated, host, true, nil
}

// ResolveGitHubRepo selects the target `owner/repo` on github.com following
// §5.1 precedence:
//  1. explicit `-R/--repo` flag
//  2. `GH_REPO` environment variable
//  3. unambiguous default GitHub remote in the enclosing Git repository
//     (honoring `remote.<name>.gh-resolved` and reading raw `remote.<name>.url`
//     so synthetic `insteadOf` transport URLs do not mask the GitHub origin).
func ResolveGitHubRepo(ctx context.Context, cwd string, flagRepo string, flagRepoSet bool, getenv GetenvFunc) (string, error) {
	getenv = defaultGetenv(getenv)
	if flagRepoSet {
		return ResolveGitHubRepoSpec(flagRepo, getenv)
	}
	if envRepo := getenv("GH_REPO"); envRepo != "" {
		return ResolveGitHubRepoSpec(envRepo, getenv)
	}
	if ghHost := NonGitHubHostFromEnv(getenv); ghHost != "" {
		return "", fmt.Errorf("%w: %w", ErrRepoSelection, &NonGitHubHostError{Host: ghHost})
	}

	if err := ctx.Err(); err != nil {
		return "", err
	}
	dir, err := resolveWorkingDir(cwd)
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	gitBin, err := lookPathExcludingSelf("git", getenv)
	if err != nil {
		return "", errors.New("could not determine GitHub repository (git not found in PATH); pass -R owner/repo")
	}

	// Verify we are inside a Git repository before reading effective repo config.
	if _, _, revErr := runSanitizedGit(ctx, gitBin, dir, "rev-parse", "--git-dir"); revErr != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		return "", fmt.Errorf("%w: could not determine base repository; pass -R owner/repo", ErrRepoSelection)
	}

	// Query repository-local, included, and worktree config (system and global
	// config remain disabled by minimalSanitizedGitEnv).
	out, _, cfgErr := runSanitizedGit(ctx, gitBin, dir, "config", "--includes", "--null", "--get-regexp", `^remote\..*\.(url|pushurl|gh-resolved)$`)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return "", ctxErr
	}
	if cfgErr != nil && len(out) == 0 {
		return "", fmt.Errorf("%w: could not determine base repository from git remotes; pass -R owner/repo", ErrRepoSelection)
	}
	return selectRepoFromGitConfigNull(out)
}

type remoteConfigEntry struct {
	urls       []string
	pushURLs   []string
	ghResolved string
	fetchRepo  string
}

func selectRepoFromGitConfigNull(raw []byte) (string, error) {
	remotes := make(map[string]*remoteConfigEntry)
	for record := range bytes.SplitSeq(raw, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		nl := bytes.IndexByte(record, '\n')
		if nl <= 0 {
			continue
		}
		key := string(record[:nl])
		val := string(record[nl+1:])
		if !strings.HasPrefix(key, "remote.") {
			continue
		}
		rest := key[len("remote."):]
		dot := strings.LastIndexByte(rest, '.')
		if dot <= 0 {
			continue
		}
		remName := rest[:dot]
		prop := rest[dot+1:]
		ent := remotes[remName]
		if ent == nil {
			ent = &remoteConfigEntry{}
			remotes[remName] = ent
		}
		switch prop {
		case "url":
			ent.urls = append(ent.urls, val)
		case "pushurl":
			ent.pushURLs = append(ent.pushURLs, val)
		case "gh-resolved":
			ent.ghResolved = strings.TrimSpace(val)
		}
	}

	if len(remotes) == 0 {
		return "", fmt.Errorf("%w: could not determine base repository: no git remotes configured; pass -R owner/repo", ErrRepoSelection)
	}

	// Enumerate only remotes that have a valid raw github.com fetch URL (`urls[0]`),
	// matching `gh 2.46.0` (`git remote -v` + `context.TranslateRemotes`):
	// orphan `gh-resolved` keys without a URL and non-GitHub remotes (along with
	// any `gh-resolved` markers attached to them) are ignored.
	var ghRemoteNames []string
	var nonGHRemoteNames []string
	nonGHHosts := make(map[string]string)
	hasAnyFetchRemote := false
	for name, ent := range remotes {
		if len(ent.urls) == 0 {
			continue
		}
		hasAnyFetchRemote = true
		fetchRepo, host, isGH, err := parseRemoteURLToRepo(ent.urls[0])
		if err != nil {
			if isGH {
				return "", fmt.Errorf("%w: invalid GitHub URL on remote %s; pass -R owner/repo", ErrRepoSelection, name)
			}
			continue
		}
		if !isGH {
			nonGHRemoteNames = append(nonGHRemoteNames, name)
			nonGHHosts[name] = host
			continue
		}
		ent.fetchRepo = fetchRepo
		ghRemoteNames = append(ghRemoteNames, name)
	}

	if !hasAnyFetchRemote {
		return "", fmt.Errorf("%w: could not determine base repository: no git remotes configured; pass -R owner/repo", ErrRepoSelection)
	}
	if len(ghRemoteNames) == 0 {
		if len(nonGHRemoteNames) > 0 {
			sort.Slice(nonGHRemoteNames, func(i, j int) bool {
				if (nonGHRemoteNames[i] == "origin") != (nonGHRemoteNames[j] == "origin") {
					return nonGHRemoteNames[i] == "origin"
				}
				return nonGHRemoteNames[i] < nonGHRemoteNames[j]
			})
			return "", fmt.Errorf("%w: %w", ErrRepoSelection, &NonGitHubHostError{Host: nonGHHosts[nonGHRemoteNames[0]]})
		}
		return "", fmt.Errorf("%w: no github.com remote found; pass -R owner/repo", ErrRepoSelection)
	}

	// Deterministic priority order when deduplicating same-repo spellings:
	// origin first, then alphabetical.
	sort.Slice(ghRemoteNames, func(i, j int) bool {
		if (ghRemoteNames[i] == "origin") != (ghRemoteNames[j] == "origin") {
			return ghRemoteNames[i] == "origin"
		}
		return ghRemoteNames[i] < ghRemoteNames[j]
	})

	// 1. Check explicit `remote.<name>.gh-resolved` default repository markers on
	// validated GitHub fetch remotes. Fail closed on malformed or conflicting markers.
	var resolvedOrder []string
	resolvedSeen := make(map[string]string)
	for _, name := range ghRemoteNames {
		ent := remotes[name]
		if ent.ghResolved == "" || ent.ghResolved == "false" {
			continue
		}
		var repo string
		if ent.ghResolved == "base" {
			repo = ent.fetchRepo
		} else {
			parsed, err := ParseGitHubRepoSpec(ent.ghResolved)
			if err != nil {
				return "", fmt.Errorf("%w: invalid remote.%s.gh-resolved default repository: %w", ErrRepoSelection, name, err)
			}
			repo = parsed
		}
		canon := strings.ToLower(repo)
		if _, ok := resolvedSeen[canon]; !ok {
			resolvedSeen[canon] = repo
			resolvedOrder = append(resolvedOrder, canon)
		}
	}
	if len(resolvedOrder) == 1 {
		return resolvedSeen[resolvedOrder[0]], nil
	}
	if len(resolvedOrder) > 1 {
		return "", fmt.Errorf("%w: multiple default GitHub remotes configured; pass -R owner/repo", ErrRepoSelection)
	}

	// 2. Otherwise require all GitHub fetch and push URLs across all GitHub
	// remotes to agree on one unambiguous repository.
	var ghOrder []string
	ghSeen := make(map[string]string)
	addCandidate := func(repo string) {
		canon := strings.ToLower(repo)
		if _, ok := ghSeen[canon]; !ok {
			ghSeen[canon] = repo
			ghOrder = append(ghOrder, canon)
		}
	}
	for _, name := range ghRemoteNames {
		ent := remotes[name]
		addCandidate(ent.fetchRepo)
		for _, extraURL := range ent.urls[1:] {
			repo, _, isGH, err := parseRemoteURLToRepo(extraURL)
			if err != nil {
				if isGH {
					return "", fmt.Errorf("%w: invalid GitHub URL on remote %s; pass -R owner/repo", ErrRepoSelection, name)
				}
				continue
			}
			if isGH {
				addCandidate(repo)
			}
		}
		for _, pushURL := range ent.pushURLs {
			repo, _, isGH, err := parseRemoteURLToRepo(pushURL)
			if err != nil {
				if isGH {
					return "", fmt.Errorf("%w: invalid GitHub push URL on remote %s; pass -R owner/repo", ErrRepoSelection, name)
				}
				continue
			}
			if isGH {
				addCandidate(repo)
			}
		}
	}
	switch len(ghOrder) {
	case 0:
		return "", fmt.Errorf("%w: no github.com remote found; pass -R owner/repo", ErrRepoSelection)
	case 1:
		return ghSeen[ghOrder[0]], nil
	default:
		return "", fmt.Errorf("%w: multiple GitHub remotes configured; pass -R owner/repo to disambiguate", ErrRepoSelection)
	}
}

// CurrentGitBranch returns the current local Git branch name (for example
// `agent/app-00000000/fix`) in cwd using a sanitized git invocation.
func CurrentGitBranch(ctx context.Context, cwd string, getenv GetenvFunc) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	dir, err := resolveWorkingDir(cwd)
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	gitBin, err := lookPathExcludingSelf("git", getenv)
	if err != nil {
		return "", errors.New("could not determine current branch (git not found in PATH); pass --head <branch>")
	}
	out, _, err := runSanitizedGit(ctx, gitBin, dir, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return "", ctxErr
		}
		return "", errors.New("could not determine current branch (not on a local branch); pass --head <branch>")
	}
	branch := strings.TrimRight(string(out), "\r\n")
	if branch == "" || !utf8.ValidString(branch) || strings.IndexFunc(branch, unicode.IsControl) >= 0 {
		return "", errors.New("invalid current branch name; pass --head <branch>")
	}
	return branch, nil
}

const uncommittedProbeTimeout = 3 * time.Second

// GitUncommittedChangeCount returns the number of porcelain working-tree change
// lines in cwd using a bounded, filter-safe local git probe, or 0 if cwd is not
// in a Git working tree or configures repository filter/diff programs that
// status could invoke. If ctx is canceled, ctx.Err() is returned.
func GitUncommittedChangeCount(ctx context.Context, cwd string, getenv GetenvFunc) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	dir, err := resolveWorkingDir(cwd)
	if err != nil {
		return 0, nil
	}
	gitBin, err := lookPathExcludingSelf("git", getenv)
	if err != nil {
		return 0, nil
	}

	// Refuse to run `git status` if repository/worktree/included config defines
	// any clean/smudge/process filter or external diff/textconv command that
	// index refresh could spawn outside the typed gateway path.
	filterCfg, _, _ := runSanitizedGit(ctx, gitBin, dir, "config", "--includes", "--null", "--get-regexp", `^(filter\.|diff\..*\.(command|textconv)$|diff\.external$)`)
	if ctxErr := ctx.Err(); ctxErr != nil {
		return 0, ctxErr
	}
	if len(filterCfg) > 0 {
		return 0, nil
	}

	probeCtx, cancel := context.WithTimeout(ctx, uncommittedProbeTimeout)
	defer cancel()

	cmd := exec.CommandContext(probeCtx, gitBin,
		"--no-lazy-fetch",
		"-C", dir,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.untrackedCache=false",
		"-c", "core.quotePath=false",
		"-c", "diff.external=",
		"status",
		"--porcelain",
		"--no-ahead-behind",
		"--no-renames",
		"--ignore-submodules=all",
	)
	cmd.Env = minimalSanitizedGitEnv()
	cmd.Stderr = io.Discard
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return 0, nil
	}
	if err := cmd.Start(); err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return 0, ctxErr
		}
		return 0, nil
	}

	// Stream stdout in fixed-size chunks so memory stays O(1) regardless of worktree size.
	var buf [4096]byte
	count := 0
	lineNonEmpty := false
	for {
		n, readErr := stdout.Read(buf[:])
		for _, b := range buf[:n] {
			if b == '\n' {
				if lineNonEmpty {
					count++
					lineNonEmpty = false
				}
			} else {
				lineNonEmpty = true
			}
		}
		if readErr != nil {
			if readErr == io.EOF && lineNonEmpty {
				count++
			}
			break
		}
	}
	waitErr := cmd.Wait()
	if ctxErr := ctx.Err(); ctxErr != nil {
		return 0, ctxErr
	}
	if waitErr != nil {
		return 0, nil
	}
	return count, nil
}
