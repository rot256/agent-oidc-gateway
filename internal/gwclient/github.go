package gwclient

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
)

var (
	// ErrGitHubRequestTooLarge indicates the JSON-encoded request body exceeds
	// the gateway's 256 KiB limit (including JSON escaping).
	ErrGitHubRequestTooLarge = errors.New("encoded request exceeds 256 KiB limit")
	// ErrNonGitHubHost indicates a repository selector targeted a host other than github.com.
	ErrNonGitHubHost = errors.New("only github.com repositories are supported")

	reGitHubOwner = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	reGitHubRepo  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	reNeedPerm    = regexp.MustCompile(`^[a-z0-9][a-z0-9:-]{0,63}$`)
)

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
	if !reNeedPerm.MatchString(n.Permission) || ScrubSecrets(n.Permission) != n.Permission {
		return false
	}
	if n.Target == "" {
		return true
	}
	if len(n.Target) > 256 || !utf8.ValidString(n.Target) {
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

// FormatGrantHint formats a safe `gw request` command hint when err is a
// gateway 403 grant_missing error carrying validated Need selectors.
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
		if n.Target != "" {
			parts = append(parts, n.Permission+"="+n.Target)
		} else {
			parts = append(parts, n.Permission)
		}
	}
	if len(parts) == 0 {
		return ""
	}
	return fmt.Sprintf("run \"gw request %s\"", strings.Join(parts, " "))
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
		maxAuthenticatedResponseBytes,
		dst,
	)
}

func validateOwnerRepo(owner, repo string) (string, error) {
	if !reGitHubOwner.MatchString(owner) {
		return "", fmt.Errorf("invalid repository owner")
	}
	if !reGitHubRepo.MatchString(repo) || repo == "." || repo == ".." || strings.HasSuffix(strings.ToLower(repo), ".git") {
		return "", fmt.Errorf("invalid repository name")
	}
	return owner + "/" + repo, nil
}

// ParseGitHubRepoSpec parses a `-R/--repo` or `GH_REPO` repository selector in
// `[HOST/]OWNER/REPO` or GitHub HTTPS/SSH URL form, accepting github.com only
// and preserving the supplied `OWNER/REPO` casing.
func ParseGitHubRepoSpec(raw string) (string, error) {
	if raw == "" || !utf8.ValidString(raw) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "", fmt.Errorf("expected the \"[HOST/]OWNER/REPO\" format")
	}
	if strings.Contains(raw, "://") || isSCPRemoteLike(raw) {
		repo, isGitHub, err := parseRemoteURLToRepo(raw)
		if err != nil {
			return "", fmt.Errorf("expected the \"[HOST/]OWNER/REPO\" format")
		}
		if !isGitHub {
			return "", ErrNonGitHubHost
		}
		return repo, nil
	}

	parts := strings.Split(raw, "/")
	switch len(parts) {
	case 2:
		return validateOwnerRepo(parts[0], parts[1])
	case 3:
		if !strings.EqualFold(parts[0], "github.com") {
			return "", ErrNonGitHubHost
		}
		return validateOwnerRepo(parts[1], parts[2])
	default:
		return "", fmt.Errorf("expected the \"[HOST/]OWNER/REPO\" format")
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
func parseRemoteURLToRepo(raw string) (ownerRepo string, isGitHub bool, err error) {
	if raw == "" || !utf8.ValidString(raw) || strings.IndexFunc(raw, unicode.IsControl) >= 0 {
		return "", false, errors.New("invalid remote URL")
	}
	var host, path string
	switch {
	case strings.Contains(raw, "://"):
		u, parseErr := url.Parse(raw)
		if parseErr != nil || u.Scheme == "" || u.Hostname() == "" || u.RawQuery != "" || u.Fragment != "" {
			return "", false, errors.New("invalid remote URL")
		}
		switch strings.ToLower(u.Scheme) {
		case "https", "http", "ssh", "git", "git+ssh":
		default:
			return "", false, errors.New("unsupported remote URL scheme")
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
			return "", false, errors.New("invalid SCP remote host")
		}
		host = hostPart
		path = raw[colon+1:]
	default:
		return "", false, errors.New("not a remote URL with host")
	}

	if !strings.EqualFold(host, "github.com") {
		return "", false, nil
	}

	trimmed := strings.TrimPrefix(path, "/")
	trimmed = strings.TrimSuffix(trimmed, "/")
	parts := strings.Split(trimmed, "/")
	if len(parts) != 2 {
		return "", true, errors.New("invalid GitHub repository path")
	}
	repoName := strings.TrimSuffix(parts[1], ".git")
	if strings.HasSuffix(parts[1], ".GIT") && repoName == parts[1] {
		repoName = parts[1][:len(parts[1])-4]
	}
	validated, valErr := validateOwnerRepo(parts[0], repoName)
	if valErr != nil {
		return "", true, valErr
	}
	return validated, true, nil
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
		return ParseGitHubRepoSpec(flagRepo)
	}
	if envRepo := getenv("GH_REPO"); envRepo != "" {
		return ParseGitHubRepoSpec(envRepo)
	}

	dir, err := resolveWorkingDir(cwd)
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	gitBin, err := findTrustedGit(getenv)
	if err != nil {
		return "", errors.New("could not determine GitHub repository (trusted git unavailable); pass -R owner/repo")
	}

	// Verify we are inside a Git repository before reading local config.
	if _, _, revErr := runSanitizedGit(ctx, gitBin, dir, "rev-parse", "--git-dir"); revErr != nil {
		return "", errors.New("could not determine base repository; pass -R owner/repo")
	}

	out, _, cfgErr := runSanitizedGit(ctx, gitBin, dir, "config", "--local", "--null", "--get-regexp", `^remote\..*\.(url|gh-resolved)$`)
	if cfgErr != nil && len(out) == 0 {
		return "", errors.New("could not determine base repository from git remotes; pass -R owner/repo")
	}
	return selectRepoFromGitConfigNull(out)
}

type remoteConfigEntry struct {
	urls       []string
	ghResolved string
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
		case "gh-resolved":
			ent.ghResolved = strings.TrimSpace(val)
		}
	}

	if len(remotes) == 0 {
		return "", errors.New("could not determine base repository: no git remotes configured; pass -R owner/repo")
	}

	names := make([]string, 0, len(remotes))
	for name := range remotes {
		names = append(names, name)
	}
	// Deterministic priority order when deduplicating same-repo spellings:
	// origin first, then alphabetical.
	sort.Slice(names, func(i, j int) bool {
		if (names[i] == "origin") != (names[j] == "origin") {
			return names[i] == "origin"
		}
		return names[i] < names[j]
	})

	// 1. Check explicit `remote.<name>.gh-resolved` default repository markers.
	var resolvedOrder []string
	resolvedSeen := make(map[string]string)
	for _, name := range names {
		ent := remotes[name]
		if ent.ghResolved == "" || ent.ghResolved == "false" {
			continue
		}
		var repo string
		if ent.ghResolved == "base" {
			var found string
			for _, u := range ent.urls {
				r, isGH, err := parseRemoteURLToRepo(u)
				if err == nil && isGH {
					if found != "" && !strings.EqualFold(found, r) {
						return "", errors.New("ambiguous GitHub URLs on configured default remote; pass -R owner/repo")
					}
					if found == "" {
						found = r
					}
				}
			}
			if found == "" {
				return "", errors.New("configured default remote does not point to github.com; pass -R owner/repo")
			}
			repo = found
		} else {
			parsed, err := ParseGitHubRepoSpec(ent.ghResolved)
			if err != nil {
				return "", fmt.Errorf("invalid remote.%s.gh-resolved default repository: %w", name, err)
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
		return "", errors.New("multiple default GitHub remotes configured; pass -R owner/repo")
	}

	// 2. Otherwise require all GitHub remotes to agree on one unambiguous repository.
	var ghOrder []string
	ghSeen := make(map[string]string)
	for _, name := range names {
		ent := remotes[name]
		for _, u := range ent.urls {
			repo, isGH, err := parseRemoteURLToRepo(u)
			if err != nil {
				if isGH {
					return "", fmt.Errorf("invalid GitHub URL on remote %s; pass -R owner/repo", name)
				}
				continue
			}
			if !isGH {
				continue
			}
			canon := strings.ToLower(repo)
			if _, ok := ghSeen[canon]; !ok {
				ghSeen[canon] = repo
				ghOrder = append(ghOrder, canon)
			}
		}
	}
	switch len(ghOrder) {
	case 0:
		return "", errors.New("no github.com remote found; pass -R owner/repo")
	case 1:
		return ghSeen[ghOrder[0]], nil
	default:
		return "", errors.New("multiple GitHub remotes configured; pass -R owner/repo to disambiguate")
	}
}

// CurrentGitBranch returns the current local Git branch name (for example
// `agent/app-00000000/fix`) in cwd using a sanitized trusted git invocation.
func CurrentGitBranch(ctx context.Context, cwd string, getenv GetenvFunc) (string, error) {
	dir, err := resolveWorkingDir(cwd)
	if err != nil {
		return "", fmt.Errorf("resolve working directory: %w", err)
	}
	gitBin, err := findTrustedGit(getenv)
	if err != nil {
		return "", errors.New("could not determine current branch (trusted git unavailable); pass --head <branch>")
	}
	out, _, err := runSanitizedGit(ctx, gitBin, dir, "symbolic-ref", "--quiet", "--short", "HEAD")
	if err != nil {
		return "", errors.New("could not determine current branch (not on a local branch); pass --head <branch>")
	}
	branch := strings.TrimRight(string(out), "\r\n")
	if branch == "" || !utf8.ValidString(branch) || strings.IndexFunc(branch, unicode.IsControl) >= 0 {
		return "", errors.New("invalid current branch name; pass --head <branch>")
	}
	return branch, nil
}

// GitUncommittedChangeCount returns the number of porcelain working-tree change
// lines in cwd using a sanitized trusted git invocation, or 0 if cwd is not in
// a Git working tree.
func GitUncommittedChangeCount(ctx context.Context, cwd string, getenv GetenvFunc) int {
	dir, err := resolveWorkingDir(cwd)
	if err != nil {
		return 0
	}
	gitBin, err := findTrustedGit(getenv)
	if err != nil {
		return 0
	}
	out, _, err := runSanitizedGit(ctx, gitBin, dir, "status", "--porcelain")
	if err != nil {
		return 0
	}
	count := 0
	for line := range strings.SplitSeq(string(out), "\n") {
		if line != "" {
			count++
		}
	}
	return count
}
