package github

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/logscrub"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	// DefaultMaxCompressedLogBytes caps the downloaded ci_log archive/body size.
	DefaultMaxCompressedLogBytes int64 = 10 << 20 // 10 MiB
	// DefaultMaxExpandedLogBytes caps total decompressed ci_log bytes across all archive entries.
	DefaultMaxExpandedLogBytes int64 = 20 << 20 // 20 MiB
	// DefaultMaxLogExcerptBytes caps the excerpt returned to the agent.
	DefaultMaxLogExcerptBytes = 16 << 10 // 16 KiB

	maxAPIResponseBytes int64 = 4 << 20 // 4 MiB
	maxZipEntries             = 500
	defaultHTTPTimeout        = 30 * time.Second
	githubAPIVersion          = "2022-11-28"
	userAgent                 = "agent-oidc-gateway"
)

var (
	// ErrInvalidInput indicates a malformed tool argument (repo, branch, number, SHA, etc.).
	ErrInvalidInput = errors.New("invalid input")
	// ErrPolicyDenied indicates a request violates gateway GitHub policy (wrong prefix,
	// non-default base, unowned PR, or disallowed CI trigger).
	ErrPolicyDenied = errors.New("policy denied")
	// ErrRedirectBlocked indicates an unexpected HTTP redirect from the GitHub API.
	ErrRedirectBlocked = errors.New("github: unexpected redirect")
	// ErrUpstream indicates a transport or protocol error talking to GitHub.
	ErrUpstream = errors.New("github: upstream error")
	// ErrNotConfigured indicates GitHub credentials are not available.
	ErrNotConfigured = errors.New("github: not configured")

	reOwner = regexp.MustCompile(`^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$`)
	reRepo  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	reSHA   = regexp.MustCompile(`^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$`)
)

// APIError represents a non-2xx HTTP status returned by GitHub's REST API.
type APIError struct {
	StatusCode int
	Message    string
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("github api error (status %d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("github api error (status %d)", e.StatusCode)
}

// Authorizer is the subset of credservice.Service needed for grant checks.
type Authorizer interface {
	IsLocked() bool
	Authorize(ctx context.Context, identity credservice.Identity, pair grants.Pair) (*credservice.AuthorizationResult, error)
	Capabilities(ctx context.Context, identity credservice.Identity) (*credservice.CapabilitiesResult, error)
	CapturePROwnership(ctx context.Context, identity credservice.Identity, owner, repo string, number int) (*credservice.PROwnershipCandidate, error)
	VerifyOwnedPR(ctx context.Context, identity credservice.Identity, cand *credservice.PROwnershipCandidate, meta credservice.OwnedPRMetadata) (*credservice.AuthorizationResult, error)
}

// ConfigProvider returns the active decrypted gateway Config once unlocked.
type ConfigProvider interface {
	Config() *config.Config
}

// Option configures a GitHub Service (primarily for tests).
type Option func(*Service)

// WithConfigProvider overrides where GitHub credentials and repo policies are read from.
func WithConfigProvider(p ConfigProvider) Option {
	return func(s *Service) { s.cfgProvider = p }
}

// WithBaseURL overrides the GitHub API base URL (intended for tests against a fake server).
func WithBaseURL(rawURL string) Option {
	return func(s *Service) { s.baseURLOverride = strings.TrimRight(strings.TrimSpace(rawURL), "/") }
}

// WithAllowInsecureHTTP permits plain http:// API and redirect URLs (for httptest servers only).
func WithAllowInsecureHTTP() Option {
	return func(s *Service) { s.allowInsecureHTTP = true }
}

// WithHTTPClient provides a custom base HTTP client (its transport and timeout are reused
// with redirect-blocking policies applied).
func WithHTTPClient(c *http.Client) Option {
	return func(s *Service) { s.baseHTTPClient = c }
}

// WithLogLimits overrides the compressed, expanded, and excerpt byte limits for ci_log.
func WithLogLimits(compressed, expanded int64, excerpt int) Option {
	return func(s *Service) {
		if compressed > 0 {
			s.maxCompressedLogBytes = compressed
		}
		if expanded > 0 {
			s.maxExpandedLogBytes = expanded
		}
		if excerpt > 0 {
			s.maxLogExcerptBytes = excerpt
		}
	}
}

// Service implements the gateway's typed GitHub REST tools (§6.4, §6.5).
type Service struct {
	auth                  Authorizer
	cfgProvider           ConfigProvider
	log                   *auditlog.Logger
	baseURLOverride       string
	allowInsecureHTTP     bool
	baseHTTPClient        *http.Client
	apiClient             *http.Client
	logRedirectClient     *http.Client
	maxCompressedLogBytes int64
	maxExpandedLogBytes   int64
	maxLogExcerptBytes    int
}

// NewService constructs a typed GitHub REST tool service backed by auth.
// If auth also implements ConfigProvider (such as *credservice.Manager), it is
// used automatically once unlocked.
func NewService(auth Authorizer, log *auditlog.Logger, opts ...Option) *Service {
	s := &Service{
		auth:                  auth,
		log:                   log,
		maxCompressedLogBytes: DefaultMaxCompressedLogBytes,
		maxExpandedLogBytes:   DefaultMaxExpandedLogBytes,
		maxLogExcerptBytes:    DefaultMaxLogExcerptBytes,
	}
	if cp, ok := auth.(ConfigProvider); ok {
		s.cfgProvider = cp
	}
	for _, opt := range opts {
		if opt != nil {
			opt(s)
		}
	}

	var transport http.RoundTripper
	timeout := defaultHTTPTimeout
	if s.baseHTTPClient != nil {
		transport = s.baseHTTPClient.Transport
		if s.baseHTTPClient.Timeout > 0 {
			timeout = s.baseHTTPClient.Timeout
		}
	}
	if transport == nil {
		t := http.DefaultTransport.(*http.Transport).Clone()
		t.TLSClientConfig = tlsutil.OutboundClientConfig()
		transport = t
	}

	s.apiClient = &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return ErrRedirectBlocked
		},
	}
	s.logRedirectClient = &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	return s
}

// CloseIdleConnections drops idle GitHub API and log download connections.
func (s *Service) CloseIdleConnections() {
	s.apiClient.CloseIdleConnections() // both clients share the transport
}

func (s *Service) logInfo(msg string, args ...any) {
	if s.log != nil {
		s.log.Info(msg, args...)
	}
}

func (s *Service) logWarn(msg string, args ...any) {
	if s.log != nil {
		s.log.Warn(msg, args...)
	}
}

func (s *Service) githubConfig() (*githubpolicy.GitHubConfig, string, error) {
	if s.auth == nil {
		return nil, "", ErrNotConfigured
	}
	if s.auth.IsLocked() {
		return nil, "", credservice.ErrLocked
	}
	if s.cfgProvider == nil {
		return nil, "", ErrNotConfigured
	}
	cfg := s.cfgProvider.Config()
	if cfg == nil {
		return nil, "", credservice.ErrLocked
	}
	token := strings.TrimSpace(cfg.GitHub.Token)
	if token == "" {
		return nil, "", ErrNotConfigured
	}
	baseURL := cfg.GitHub.EffectiveAPIBaseURL()
	if s.baseURLOverride != "" {
		baseURL = s.baseURLOverride
	}
	if err := s.validateBaseURL(baseURL); err != nil {
		return nil, "", err
	}
	return &cfg.GitHub, baseURL, nil
}

func (s *Service) validateBaseURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("%w: invalid base URL", ErrNotConfigured)
	}
	if u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" {
		return fmt.Errorf("%w: base URL must be an origin without path or query", ErrNotConfigured)
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		if s.allowInsecureHTTP {
			return nil
		}
		return fmt.Errorf("%w: base URL must use https", ErrNotConfigured)
	default:
		return fmt.Errorf("%w: unsupported base URL scheme", ErrNotConfigured)
	}
}

// ValidateRepo strictly validates an owner/repo string against regex and path-injection rules.
// It preserves case for exact repository identity resolution.
func ValidateRepo(raw string) (owner, repo string, err error) {
	if raw == "" || strings.ContainsAny(raw, "@#?%\\") {
		return "", "", fmt.Errorf("%w: invalid repository %q", ErrInvalidInput, raw)
	}
	target, err := githubpolicy.ParseRepoTarget(raw)
	if err != nil || target.Kind != grants.TargetRepo {
		return "", "", fmt.Errorf("%w: repository must be owner/repo", ErrInvalidInput)
	}
	if !reOwner.MatchString(target.Owner) || !reRepo.MatchString(target.Repo) ||
		target.Repo == "." || target.Repo == ".." {
		return "", "", fmt.Errorf("%w: invalid repository", ErrInvalidInput)
	}
	owner, repo, _ = strings.Cut(raw, "/")
	return owner, repo, nil
}

// ValidateBranch validates a git branch name against ref-format and injection rules.
func ValidateBranch(owner, repo, branch string) error {
	if branch == "" || strings.ContainsAny(branch, ":@#?%\\") {
		return fmt.Errorf("%w: invalid branch name", ErrInvalidInput)
	}
	t, err := githubpolicy.ParseRepoTarget(owner + "/" + repo + "@" + branch)
	if err != nil || t.Kind != grants.TargetRepoBranch {
		return fmt.Errorf("%w: invalid branch name", ErrInvalidInput)
	}
	return nil
}

// ValidateSHA validates a 40-char SHA-1 or 64-char SHA-256 hex commit hash.
func ValidateSHA(sha string) error {
	if !reSHA.MatchString(sha) {
		return fmt.Errorf("%w: expected_head_sha must be a 40- or 64-character hex commit SHA", ErrInvalidInput)
	}
	return nil
}

func (s *Service) buildEndpointURL(baseURL string, segments []string, query url.Values) (string, error) {
	if err := s.validateBaseURL(baseURL); err != nil {
		return "", err
	}
	var b strings.Builder
	b.WriteString(strings.TrimRight(baseURL, "/"))
	for _, seg := range segments {
		if seg == "" {
			return "", fmt.Errorf("%w: empty path segment", ErrInvalidInput)
		}
		b.WriteByte('/')
		b.WriteString(url.PathEscape(seg))
	}
	if len(query) > 0 {
		b.WriteByte('?')
		b.WriteString(query.Encode())
	}
	return b.String(), nil
}

func isAuthEnded(auth *credservice.AuthorizationResult) bool {
	if auth == nil || auth.Done == nil {
		return false
	}
	select {
	case <-auth.Done:
		return true
	default:
		return false
	}
}

// contextForAuth returns the context for one upstream request made under
// auth. The request must not outlive the grant, nor start once its revoke
// has returned.
func contextForAuth(ctx context.Context, auth *credservice.AuthorizationResult) (context.Context, context.CancelFunc, error) {
	if isAuthEnded(auth) {
		return nil, nil, credservice.ErrAccessDenied
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	if auth != nil && auth.Ctx != nil {
		// Derive from the grant's context: cancelling a parent cancels its
		// children before cancel returns, so once RevokeGrant (or session
		// revoke, or expiry) is done, this context is already cancelled and
		// the transport refuses to send. A watcher goroutine would only
		// cancel at some later point, letting a request (a write, even) go
		// out after the revoke returned. The caller's cancellation is
		// forwarded; its values are not needed by the transport.
		reqCtx, cancel := context.WithCancel(auth.Ctx)
		stop := context.AfterFunc(ctx, cancel)
		return reqCtx, func() {
			stop()
			cancel()
		}, nil
	}
	if auth == nil || auth.Done == nil {
		return ctx, func() {}, nil
	}
	reqCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		select {
		case <-auth.Done:
			cancel()
		case <-reqCtx.Done():
		}
	}()
	return reqCtx, func() {
		cancel()
		<-done
	}, nil
}

func (s *Service) doJSON(
	ctx context.Context,
	auth *credservice.AuthorizationResult,
	tool, owner, repo, method string,
	segments []string,
	query url.Values,
	reqBody any,
	respOut any,
) (int, error) {
	return s.doJSONPage(ctx, auth, tool, owner, repo, method, segments, query, reqBody, respOut, nil)
}

func (s *Service) doJSONPage(
	ctx context.Context, auth *credservice.AuthorizationResult,
	tool, owner, repo, method string, segments []string, query url.Values,
	reqBody, respOut any, more *bool,
) (int, error) {
	reqCtx, cancel, err := contextForAuth(ctx, auth)
	if err != nil {
		return 0, err
	}
	defer cancel()

	ghCfg, baseURL, err := s.githubConfig()
	if err != nil {
		return 0, err
	}
	canonRepo := owner + "/" + repo

	endpoint, err := s.buildEndpointURL(baseURL, segments, query)
	if err != nil {
		return 0, err
	}

	var bodyReader io.Reader
	if reqBody != nil {
		b, err := json.Marshal(reqBody)
		if err != nil {
			return 0, fmt.Errorf("marshal request: %w", err)
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(reqCtx, method, endpoint, bodyReader)
	if err != nil {
		return 0, fmt.Errorf("%w: build request", ErrUpstream)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(ghCfg.Token))
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	req.Header.Set("User-Agent", userAgent)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	if err := checkProviderDispatch(ctx, auth); err != nil {
		return 0, err
	}
	resp, err := s.apiClient.Do(req)
	if err != nil {
		if isAuthEnded(auth) {
			s.logWarn("github_tool_denied",
				"session", auth.SessionID,
				"grant", auth.GrantID,
				"tool", tool,
				"repo", canonRepo,
				"reason", "grant_revoked",
			)
			return 0, credservice.ErrAccessDenied
		}
		s.logWarn("github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"repo", canonRepo,
			"status", 0,
			"code", "upstream_error",
		)
		if errors.Is(err, ErrRedirectBlocked) {
			return 0, ErrRedirectBlocked
		}
		return 0, ErrUpstream
	}
	defer resp.Body.Close()

	rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, maxAPIResponseBytes+1))
	if readErr != nil {
		if isAuthEnded(auth) {
			s.logWarn("github_tool_denied",
				"session", auth.SessionID,
				"grant", auth.GrantID,
				"tool", tool,
				"repo", canonRepo,
				"reason", "grant_revoked",
			)
			return 0, credservice.ErrAccessDenied
		}
		s.logWarn("github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"repo", canonRepo,
			"status", resp.StatusCode,
			"code", "read_error",
		)
		return resp.StatusCode, ErrUpstream
	}
	// The grant may have ended after the pre-send check while the request was
	// in flight; cancelling the request context cannot take back a response
	// that had already arrived, so re-check before letting it through. The
	// status is dropped as well so no caller acts on what a revoked request
	// returned.
	if isAuthEnded(auth) {
		s.logWarn("github_tool_denied",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"repo", canonRepo,
			"reason", "grant_revoked",
		)
		return 0, credservice.ErrAccessDenied
	}
	if int64(len(rawBody)) > maxAPIResponseBytes {
		s.logWarn("github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"repo", canonRepo,
			"status", resp.StatusCode,
			"code", "response_too_large",
		)
		return resp.StatusCode, fmt.Errorf("%w: response exceeds size limit", ErrUpstream)
	}

	if resp.StatusCode >= 400 {
		s.logWarn("github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"repo", canonRepo,
			"status", resp.StatusCode,
		)
		return resp.StatusCode, parseGitHubAPIError(resp.StatusCode, rawBody, ghCfg.Token)
	}

	s.logInfo("github_tool_call",
		"session", auth.SessionID,
		"grant", auth.GrantID,
		"tool", tool,
		"repo", canonRepo,
		"status", resp.StatusCode,
	)

	if respOut != nil && resp.StatusCode != http.StatusNoContent && len(bytes.TrimSpace(rawBody)) > 0 {
		if err := json.Unmarshal(rawBody, respOut); err != nil {
			return resp.StatusCode, fmt.Errorf("%w: decode response", ErrUpstream)
		}
	}
	if more != nil {
		// Use only the relation, never the URL supplied by the upstream.
		for _, header := range resp.Header.Values("Link") {
			for link := range strings.SplitSeq(header, ",") {
				if strings.Contains(link, `; rel="next"`) {
					*more = true
				}
			}
		}
	}
	return resp.StatusCode, nil
}

func parseGitHubAPIError(statusCode int, body []byte, secretToken string) error {
	var parsed struct {
		Message string `json:"message"`
	}
	msg := ""
	if err := json.Unmarshal(body, &parsed); err == nil {
		msg = strings.TrimSpace(parsed.Message)
	}
	if tok := strings.TrimSpace(secretToken); tok != "" && strings.Contains(msg, tok) {
		msg = "[REDACTED]"
	}
	if len(msg) > 256 {
		msg = msg[:256]
	}
	return &APIError{StatusCode: statusCode, Message: msg}
}

func (s *Service) fetchLogBytes(
	ctx context.Context,
	auth *credservice.AuthorizationResult,
	reauth func() (*credservice.AuthorizationResult, error),
	tool, owner, repo string,
	segments []string,
) ([]byte, error) {
	reqCtx, cancel, err := contextForAuth(ctx, auth)
	if err != nil {
		return nil, err
	}
	defer cancel()

	ghCfg, baseURL, err := s.githubConfig()
	if err != nil {
		return nil, err
	}
	canonRepo := owner + "/" + repo

	endpoint, err := s.buildEndpointURL(baseURL, segments, nil)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build request", ErrUpstream)
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(ghCfg.Token))
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	req.Header.Set("User-Agent", userAgent)

	if err := checkProviderDispatch(ctx, auth); err != nil {
		return nil, err
	}
	resp, err := s.logRedirectClient.Do(req)
	if err != nil {
		if isAuthEnded(auth) {
			s.logWarn("github_tool_denied",
				"session", auth.SessionID,
				"grant", auth.GrantID,
				"tool", tool,
				"repo", canonRepo,
				"reason", "grant_revoked",
			)
			return nil, credservice.ErrAccessDenied
		}
		s.logWarn("github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"repo", canonRepo,
			"status", 0,
			"code", "upstream_error",
		)
		return nil, ErrUpstream
	}
	// As in doJSON: nothing read after the grant ended, not even an error
	// status or message, reaches the caller.
	if isAuthEnded(auth) {
		_ = resp.Body.Close()
		return nil, credservice.ErrAccessDenied
	}

	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		loc := strings.TrimSpace(resp.Header.Get("Location"))
		_ = resp.Body.Close()
		s.logInfo("github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"repo", canonRepo,
			"status", resp.StatusCode,
		)
		if loc == "" {
			return nil, fmt.Errorf("%w: redirect missing Location header", ErrUpstream)
		}
		targetURL, err := req.URL.Parse(loc)
		if err != nil || targetURL.Host == "" || targetURL.User != nil {
			return nil, fmt.Errorf("%w: invalid redirect target", ErrUpstream)
		}
		switch targetURL.Scheme {
		case "https":
		case "http":
			if !s.allowInsecureHTTP {
				return nil, fmt.Errorf("%w: redirect target must use https", ErrUpstream)
			}
		default:
			return nil, fmt.Errorf("%w: unsupported redirect scheme", ErrUpstream)
		}

		// Re-check the grant before following the log download redirect.
		if reauth != nil {
			auth, err = reauth()
			if err != nil {
				return nil, err
			}
		}
		redirCtx, redirCancel, err := contextForAuth(ctx, auth)
		if err != nil {
			return nil, err
		}
		defer redirCancel()

		// Follow redirect server-side WITHOUT sending the GitHub token or any credentials.
		redirReq, err := http.NewRequestWithContext(redirCtx, http.MethodGet, targetURL.String(), nil)
		if err != nil {
			return nil, fmt.Errorf("%w: build redirect request", ErrUpstream)
		}
		redirReq.Header.Set("User-Agent", userAgent)

		if err := checkProviderDispatch(ctx, auth); err != nil {
			return nil, err
		}
		redirResp, err := s.apiClient.Do(redirReq)
		if err != nil {
			if isAuthEnded(auth) {
				s.logWarn("github_tool_denied",
					"session", auth.SessionID,
					"grant", auth.GrantID,
					"tool", tool,
					"repo", canonRepo,
					"reason", "grant_revoked",
				)
				return nil, credservice.ErrAccessDenied
			}
			if errors.Is(err, ErrRedirectBlocked) {
				return nil, ErrRedirectBlocked
			}
			return nil, ErrUpstream
		}
		defer redirResp.Body.Close()
		if isAuthEnded(auth) {
			return nil, credservice.ErrAccessDenied
		}

		if redirResp.StatusCode != http.StatusOK {
			return nil, &APIError{StatusCode: redirResp.StatusCode, Message: "failed to fetch log archive"}
		}
		data, err := readBounded(redirResp.Body, s.maxCompressedLogBytes, "ci log exceeds compressed size limit")
		if isAuthEnded(auth) {
			return nil, credservice.ErrAccessDenied
		}
		return data, err
	}

	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		s.logWarn("github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"repo", canonRepo,
			"status", resp.StatusCode,
		)
		return nil, parseGitHubAPIError(resp.StatusCode, body, ghCfg.Token)
	}

	s.logInfo("github_tool_call",
		"session", auth.SessionID,
		"grant", auth.GrantID,
		"tool", tool,
		"repo", canonRepo,
		"status", resp.StatusCode,
	)
	data, err := readBounded(resp.Body, s.maxCompressedLogBytes, "ci log exceeds compressed size limit")
	if isAuthEnded(auth) {
		return nil, credservice.ErrAccessDenied
	}
	return data, err
}

func readBounded(r io.Reader, limit int64, limitMsg string) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, fmt.Errorf("%w: read log body", ErrUpstream)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: %s", ErrUpstream, limitMsg)
	}
	return data, nil
}

type logEntry struct {
	name    string
	content string
}

func extractFailedLogExcerpt(raw []byte, maxExpanded int64, maxExcerpt int) (jobName, excerpt string, truncated bool, err error) {
	if len(raw) >= 4 && bytes.Equal(raw[:4], []byte{'P', 'K', 0x03, 0x04}) {
		zr, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
		if err != nil {
			return "", "", false, fmt.Errorf("%w: invalid zip archive", ErrUpstream)
		}
		if len(zr.File) > maxZipEntries {
			return "", "", false, fmt.Errorf("%w: ci log archive exceeds entry limit", ErrUpstream)
		}

		var (
			entries       []logEntry
			totalExpanded int64
		)
		for _, f := range zr.File {
			if f.FileInfo().IsDir() {
				continue
			}
			remaining := maxExpanded - totalExpanded
			if remaining < 0 || f.UncompressedSize64 > uint64(remaining) {
				return "", "", false, fmt.Errorf("%w: ci log exceeds expanded size limit", ErrUpstream)
			}
			rc, err := f.Open()
			if err != nil {
				return "", "", false, fmt.Errorf("%w: open zip entry", ErrUpstream)
			}
			b, readErr := io.ReadAll(io.LimitReader(rc, remaining+1))
			_ = rc.Close()
			if readErr != nil {
				return "", "", false, fmt.Errorf("%w: read zip entry", ErrUpstream)
			}
			totalExpanded += int64(len(b))
			if totalExpanded > maxExpanded {
				return "", "", false, fmt.Errorf("%w: ci log exceeds expanded size limit", ErrUpstream)
			}
			entries = append(entries, logEntry{name: logscrub.Scrub(f.Name), content: logscrub.Scrub(string(b))})
		}
		return selectFailedExcerpt(entries, maxExcerpt)
	}

	if int64(len(raw)) > maxExpanded {
		return "", "", false, fmt.Errorf("%w: ci log exceeds expanded size limit", ErrUpstream)
	}
	ex, trunc := truncateTail(logscrub.Scrub(string(raw)), maxExcerpt)
	return "", ex, trunc, nil
}

func hasFailureMarker(text string) bool {
	return strings.Contains(text, "##[error]") ||
		strings.Contains(text, "Process completed with exit code") ||
		strings.Contains(text, "--- FAIL:") ||
		strings.Contains(text, "FAIL\t") ||
		strings.Contains(text, "Error:")
}

func selectFailedExcerpt(entries []logEntry, maxExcerpt int) (jobName, excerpt string, truncated bool, err error) {
	if len(entries) == 0 {
		return "", "", false, nil
	}
	slices.SortFunc(entries, func(a, b logEntry) int {
		return strings.Compare(a.name, b.name)
	})

	var topFailed, nestedFailed, topAll []logEntry
	for _, e := range entries {
		isTop := !strings.Contains(e.name, "/")
		if isTop {
			topAll = append(topAll, e)
		}
		if hasFailureMarker(e.content) {
			if isTop {
				topFailed = append(topFailed, e)
			} else {
				nestedFailed = append(nestedFailed, e)
			}
		}
	}

	var chosen []logEntry
	switch {
	case len(topFailed) > 0:
		chosen = topFailed
	case len(nestedFailed) > 0:
		chosen = nestedFailed
	case len(topAll) > 0:
		chosen = topAll
	default:
		chosen = entries
	}

	if len(chosen) == 1 {
		ex, trunc := truncateTail(chosen[0].content, maxExcerpt)
		return chosen[0].name, ex, trunc, nil
	}

	var b strings.Builder
	names := make([]string, 0, len(chosen))
	for i, e := range chosen {
		names = append(names, e.name)
		if i > 0 {
			b.WriteString("\n")
		}
		fmt.Fprintf(&b, "=== %s ===\n", e.name)
		b.WriteString(e.content)
		if !strings.HasSuffix(e.content, "\n") {
			b.WriteByte('\n')
		}
	}
	ex, trunc := truncateTail(b.String(), maxExcerpt)
	return strings.Join(names, ", "), ex, trunc, nil
}

func truncateTail(s string, maxBytes int) (string, bool) {
	if maxBytes <= 0 || len(s) <= maxBytes {
		return s, false
	}
	// Keep the tail of the log where failure details appear, aligned to a line break if possible.
	tail := s[len(s)-maxBytes:]
	if idx := strings.IndexByte(tail, '\n'); idx >= 0 && idx < len(tail)-1 {
		tail = tail[idx+1:]
	}
	return tail, true
}

type companionAuthKey struct{}

func checkProviderDispatch(ctx context.Context, auth *credservice.AuthorizationResult) error {
	if companion, ok := ctx.Value(companionAuthKey{}).(*credservice.AuthorizationResult); ok {
		if isAuthEnded(companion) {
			return credservice.ErrAccessDenied
		}
		return credservice.CheckAgentOperation(ctx, auth, companion)
	}
	return credservice.CheckAgentOperation(ctx, auth)
}
