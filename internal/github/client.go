package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/strictjson"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	// DefaultMaxCompressedLogBytes caps the downloaded ci_log archive/body size.
	DefaultMaxCompressedLogBytes int64 = 10 << 20 // 10 MiB
	// DefaultMaxExpandedLogBytes caps total decompressed ci_log bytes across all archive entries.
	DefaultMaxExpandedLogBytes int64 = 20 << 20 // 20 MiB
	// DefaultMaxLogExcerptBytes caps the excerpt returned to the agent for raw job/run logs.
	DefaultMaxLogExcerptBytes = 16 << 10 // 16 KiB
	// DefaultMaxStepLogExcerptBytes caps the formatted step-log excerpt returned for `gw gh run view --log`.
	DefaultMaxStepLogExcerptBytes = 256 << 10 // 256 KiB

	maxAPIResponseBytes int64 = 4 << 20 // 4 MiB
	maxZipEntries             = 500
	defaultHTTPTimeout        = 30 * time.Second
	githubAPIVersion          = "2022-11-28"
	userAgent                 = "agent-oidc-gateway"
)

var (
	// ErrInvalidInput indicates a malformed tool argument (repo, branch, number, SHA, etc.).
	ErrInvalidInput = errors.New("invalid input")
	// ErrInvalidUTF8 indicates an outgoing GitHub API request contains invalid UTF-8 bytes.
	ErrInvalidUTF8 = errors.New("request contains invalid UTF-8")
	// ErrInvalidJSON indicates an outgoing GitHub API request could not be encoded as valid JSON.
	ErrInvalidJSON = errors.New("request contains invalid JSON")
	// ErrPolicyDenied indicates a request violates Bxtion GitHub policy (wrong prefix,
	// non-default base, unowned PR, or disallowed CI trigger).
	ErrPolicyDenied = errors.New("policy denied")
	// ErrRedirectBlocked indicates an unexpected HTTP redirect from the
	// GitHub API, which is not followed. A RedirectError carries its status.
	ErrRedirectBlocked = errors.New("github: unexpected redirect")
	// ErrUpstream indicates a transport or protocol error talking to GitHub.
	ErrUpstream = errors.New("github: upstream error")
	// errLogStorage: the storage GitHub redirects a log download to (a
	// short-lived signed URL) did not return the archive, for a reason a
	// new request can fix: the URL expired (403) or the storage failed.
	// A new request gets a new URL, so retrying can help.
	errLogStorage = errors.New("github: log storage did not return the log archive")
	// errLogStorageMissing: the log storage answered 404 or 410 for the
	// signed URL: it does not have the log, which a new URL to the same
	// blob does not change.
	errLogStorageMissing = errors.New("github: log storage does not have the log")
	// errLogStorageNotFound is errLogStorageMissing for a 404, which gh
	// reports for a job log as it does GitHub's own 404.
	errLogStorageNotFound = fmt.Errorf("%w: not found", errLogStorageMissing)
	// errLogTooLarge: a log download, or the logs it expands to, exceed the
	// Bxtion's own size limits (WithLogLimits). The limit is Bxtion's,
	// not a failure of GitHub's.
	errLogTooLarge = errors.New("github: logs exceed Bxtion's size limit")
	// errLogDownloadInterrupted: a log download stopped because the
	// operation ended (the agent went away or the operation deadline
	// passed), not because of GitHub. It fails the request as the upstream
	// error it is wrapped in.
	errLogDownloadInterrupted = fmt.Errorf("%w: log download interrupted", ErrUpstream)
	// errLogsExpired: GitHub answered 410 Gone for a log download, as it
	// does for logs past their retention period.
	errLogsExpired = errors.New("github: logs are past their retention period")
	// ErrNotConfigured indicates GitHub credentials are not available.
	ErrNotConfigured = errors.New("github: not configured")

	reRepo = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)
	reSHA  = regexp.MustCompile(`^[0-9a-fA-F]{40}(?:[0-9a-fA-F]{24})?$`)
)

// APIError represents a non-2xx HTTP status returned by GitHub's REST API.
type APIError struct {
	StatusCode int
	Message    string
	// RateLimited: GitHub refused the request for a rate limit, which it
	// may answer with 403 as well as 429. It is read from the response
	// headers GitHub documents for rate limits (Retry-After, or
	// X-RateLimit-Remaining of 0), never from the message.
	RateLimited bool
	// RetryAfter is how long GitHub asks the client to wait before
	// retrying a rate-limited request (githubpolicy.RateLimitWait).
	RetryAfter time.Duration
}

func (e *APIError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("github api error (status %d): %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("github api error (status %d)", e.StatusCode)
}

// RedirectError is a GitHub REST answer redirecting the request, which
// Bxtion does not follow. It matches ErrRedirectBlocked.
type RedirectError struct {
	StatusCode int
}

func (e *RedirectError) Error() string {
	return fmt.Sprintf("github: unexpected redirect (status %d)", e.StatusCode)
}

func (e *RedirectError) Is(target error) bool { return target == ErrRedirectBlocked }

// Permanent reports whether GitHub says the resource moved for good (301
// Moved Permanently or 308 Permanent Redirect), as for a renamed
// repository or a transferred issue, rather than for this request only.
func (e *RedirectError) Permanent() bool {
	return e.StatusCode == http.StatusMovedPermanently || e.StatusCode == http.StatusPermanentRedirect
}

// Authorizer is the subset of credservice.Service needed for grant checks.
type Authorizer interface {
	IsLocked() bool
	Authorize(ctx context.Context, identity credservice.Identity, pair grants.Pair) (*credservice.AuthorizationResult, error)
	Capabilities(ctx context.Context, identity credservice.Identity) (*credservice.CapabilitiesResult, error)
}

// ConfigProvider returns the active decrypted Bxtion Config once unlocked.
type ConfigProvider interface {
	Config() *config.Config
}

// Option configures a GitHub Service (primarily for tests).
type Option func(*Service)

// WithBaseURL overrides the GitHub API base URL (intended for tests against a fake server).
func WithBaseURL(rawURL string) Option {
	return func(s *Service) { s.baseURLOverride = strings.TrimRight(strings.TrimSpace(rawURL), "/") }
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
			s.maxStepLogExcerptBytes = excerpt
		}
	}
}

// Service implements Bxtion's typed GitHub REST tools (§6.4, §6.5).
type Service struct {
	auth                   Authorizer
	cfgProvider            ConfigProvider
	log                    *auditlog.Logger
	baseURLOverride        string
	proxyOrigins           map[string]string
	baseHTTPClient         *http.Client
	apiClient              *http.Client
	logRedirectClient      *http.Client
	maxCompressedLogBytes  int64
	maxExpandedLogBytes    int64
	maxLogExcerptBytes     int
	maxStepLogExcerptBytes int
	logSlots               chan struct{}

	scopeMu      sync.Mutex
	scopeClosed  bool
	scopeRunning bool
	scopePending bool
	scopeCancel  context.CancelFunc
	scopeDone    chan struct{}
}

// NewService constructs a typed GitHub REST tool service backed by auth.
// If auth also implements ConfigProvider (such as *credservice.Manager), it is
// used automatically once unlocked.
func NewService(auth Authorizer, log *auditlog.Logger, opts ...Option) *Service {
	s := &Service{
		auth:                   auth,
		log:                    log,
		maxCompressedLogBytes:  DefaultMaxCompressedLogBytes,
		maxExpandedLogBytes:    DefaultMaxExpandedLogBytes,
		maxLogExcerptBytes:     DefaultMaxLogExcerptBytes,
		maxStepLogExcerptBytes: DefaultMaxStepLogExcerptBytes,
		logSlots:               make(chan struct{}, 4),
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

func appendClientAttr(client string, args []any) []any {
	if client == "" {
		return args
	}
	out := make([]any, 0, len(args)+2)
	out = append(out, args...)
	return append(out, "client", client)
}

func (s *Service) logInfo(client, msg string, args ...any) {
	if s.log != nil {
		s.log.Info(msg, appendClientAttr(client, args)...)
	}
}

func (s *Service) logWarn(client, msg string, args ...any) {
	if s.log != nil {
		s.log.Warn(msg, appendClientAttr(client, args)...)
	}
}

func (s *Service) githubConfig() (*githubpolicy.GitHubConfig, string, error) {
	ghCfg, baseURL, _, err := s.githubConfigWithGeneration()
	return ghCfg, baseURL, err
}

func (s *Service) githubConfigWithGeneration() (*githubpolicy.GitHubConfig, string, uint64, error) {
	if s.auth == nil {
		return nil, "", 0, ErrNotConfigured
	}
	if s.auth.IsLocked() {
		return nil, "", 0, credservice.ErrLocked
	}
	if s.cfgProvider == nil {
		return nil, "", 0, ErrNotConfigured
	}
	cfg := s.cfgProvider.Config()
	if cfg == nil {
		return nil, "", 0, credservice.ErrLocked
	}
	token := strings.TrimSpace(cfg.GitHub.Token.Reveal())
	if token == "" {
		return nil, "", 0, ErrNotConfigured
	}
	baseURL := cfg.GitHub.EffectiveAPIBaseURL()
	if s.baseURLOverride != "" {
		baseURL = s.baseURLOverride
	}
	if err := s.validateBaseURL(baseURL); err != nil {
		return nil, "", 0, err
	}
	return &cfg.GitHub, baseURL, cfg.Generation, nil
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
	if !githubpolicy.ValidOwner(target.Owner) || !reRepo.MatchString(target.Repo) ||
		target.Repo == "." || target.Repo == ".." {
		return "", "", fmt.Errorf("%w: invalid repository", ErrInvalidInput)
	}
	owner, repo, _ = strings.Cut(raw, "/")
	return owner, repo, nil
}

// ValidateBranch validates a git branch name for GitHub JSON/HTTP APIs.
func ValidateBranch(branch string) error {
	if err := githubpolicy.ValidateUTF8BranchName(branch); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidInput, err)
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
	return s.doAPI(ctx, auth, tool, method, segments, query, reqBody, respOut, more, "application/vnd.github+json", maxAPIResponseBytes, nil)
}

type rawAPIResponse []byte

// doAPI shares the same dispatch fence and redirect policy for JSON and
// fixed raw media types. Raw responses use a smaller download bound. When
// header is not nil, a successful response's headers are stored there.
func (s *Service) doAPI(
	ctx context.Context, auth *credservice.AuthorizationResult,
	tool, method string, segments []string, query url.Values,
	reqBody, respOut any, more *bool, mediaType string, limit int64, header *http.Header,
) (int, error) {
	reqCtx, cancel, err := contextForAuth(ctx, auth)
	if err != nil {
		return 0, err
	}
	defer cancel()
	if companion, ok := ctx.Value(companionAuthKey{}).(*credservice.AuthorizationResult); ok {
		unbind, err := companion.BindRequestCancellation(cancel)
		if err != nil {
			return 0, err
		}
		defer unbind()
	}

	ghCfg, baseURL, err := s.githubConfig()
	if err != nil {
		return 0, err
	}

	endpoint, err := s.buildEndpointURL(baseURL, segments, query)
	if err != nil {
		return 0, err
	}

	var bodyReader io.Reader
	if reqBody != nil {
		b, err := marshalRequestBody(reqBody)
		if err != nil {
			return 0, err
		}
		bodyReader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(reqCtx, method, endpoint, bodyReader)
	if err != nil {
		return 0, fmt.Errorf("%w: build request", ErrUpstream)
	}
	token := strings.TrimSpace(ghCfg.Token.Reveal())
	// Never log request headers or credentials injected here.
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", mediaType)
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
			s.logWarn(auth.Client, "github_tool_denied",
				"session", auth.SessionID,
				"grant", auth.GrantID,
				"tool", tool,
				"reason", auditlog.DenialGrantRevoked,
			)
			return 0, credservice.ErrAccessDenied
		}
		s.logWarn(auth.Client, "github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"status", 0,
			"code", "upstream_error",
		)
		if errors.Is(err, ErrRedirectBlocked) {
			// The client returns the redirect's response with the error.
			if resp != nil {
				return resp.StatusCode, &RedirectError{StatusCode: resp.StatusCode}
			}
			return 0, ErrRedirectBlocked
		}
		return 0, ErrUpstream
	}
	defer resp.Body.Close()

	rawBody, readErr := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if readErr != nil {
		if isAuthEnded(auth) {
			s.logWarn(auth.Client, "github_tool_denied",
				"session", auth.SessionID,
				"grant", auth.GrantID,
				"tool", tool,
				"reason", auditlog.DenialGrantRevoked,
			)
			return 0, credservice.ErrAccessDenied
		}
		s.logWarn(auth.Client, "github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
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
		s.logWarn(auth.Client, "github_tool_denied",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"reason", auditlog.DenialGrantRevoked,
		)
		return 0, credservice.ErrAccessDenied
	}
	if int64(len(rawBody)) > limit {
		s.logWarn(auth.Client, "github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"status", resp.StatusCode,
			"code", "response_too_large",
		)
		return resp.StatusCode, fmt.Errorf("%w: %w", ErrUpstream, errResultLimit)
	}

	if resp.StatusCode >= 400 {
		s.logWarn(auth.Client, "github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"status", resp.StatusCode,
		)
		return resp.StatusCode, newGitHubAPIError(resp, rawBody)
	}

	s.logInfo(auth.Client, "github_tool_call",
		"session", auth.SessionID,
		"grant", auth.GrantID,
		"tool", tool,
		"status", resp.StatusCode,
	)

	if header != nil {
		*header = resp.Header.Clone()
	}
	if raw, ok := respOut.(*rawAPIResponse); ok {
		*raw = rawBody
	} else if respOut != nil && resp.StatusCode != http.StatusNoContent && len(bytes.TrimSpace(rawBody)) > 0 {
		if err := strictjson.Unmarshal(rawBody, respOut); err != nil {
			return resp.StatusCode, fmt.Errorf("%w: decode response: %w", ErrUpstream, err)
		}
	}
	if more != nil {
		*more = hasNextPage(resp.Header)
	}
	return resp.StatusCode, nil
}

// Use only the relation, never the URL supplied by the upstream.
func hasNextPage(header http.Header) bool {
	for _, line := range header.Values("Link") {
		for link := range strings.SplitSeq(line, ",") {
			if strings.Contains(link, `; rel="next"`) {
				return true
			}
		}
	}
	return false
}

// newGitHubAPIError is the error for a GitHub REST error response whose
// body (bounded) is body. A rate limit is read from the headers GitHub
// documents for it (githubpolicy.RateLimitWait), never from the message.
func newGitHubAPIError(resp *http.Response, body []byte) *APIError {
	apiErr := parseGitHubAPIError(resp.StatusCode, body)
	apiErr.RetryAfter, apiErr.RateLimited = githubpolicy.RateLimitWait(resp.StatusCode, resp.Header, time.Now())
	return apiErr
}

func parseGitHubAPIError(statusCode int, body []byte) *APIError {
	var parsed struct {
		Message string `json:"message"`
	}
	msg := ""
	if err := strictjson.Unmarshal(body, &parsed); err == nil {
		msg = strings.TrimSpace(parsed.Message)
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
	tool string,
	segments []string,
	maxCompressed int64,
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

	endpoint, err := s.buildEndpointURL(baseURL, segments, nil)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, fmt.Errorf("%w: build request", ErrUpstream)
	}
	// Never log request headers or credentials injected here.
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(ghCfg.Token.Reveal()))
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", githubAPIVersion)
	req.Header.Set("User-Agent", userAgent)

	if err := checkProviderDispatch(ctx, auth); err != nil {
		return nil, err
	}
	resp, err := s.logRedirectClient.Do(req)
	if err != nil {
		if isAuthEnded(auth) {
			s.logWarn(auth.Client, "github_tool_denied",
				"session", auth.SessionID,
				"grant", auth.GrantID,
				"tool", tool,
				"reason", auditlog.DenialGrantRevoked,
			)
			return nil, credservice.ErrAccessDenied
		}
		if reqCtx.Err() != nil {
			return nil, errLogDownloadInterrupted
		}
		s.logWarn(auth.Client, "github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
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
		s.logInfo(auth.Client, "github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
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
			return nil, fmt.Errorf("%w: redirect target must use https", ErrUpstream)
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
				s.logWarn(auth.Client, "github_tool_denied",
					"session", auth.SessionID,
					"grant", auth.GrantID,
					"tool", tool,
					"reason", auditlog.DenialGrantRevoked,
				)
				return nil, credservice.ErrAccessDenied
			}
			if errors.Is(err, ErrRedirectBlocked) {
				return nil, ErrRedirectBlocked
			}
			if redirCtx.Err() != nil {
				return nil, errLogDownloadInterrupted
			}
			return nil, ErrUpstream
		}
		defer redirResp.Body.Close()
		if isAuthEnded(auth) {
			return nil, credservice.ErrAccessDenied
		}

		if redirResp.StatusCode != http.StatusOK {
			// The redirect target is GitHub's log storage, not the API:
			// its refusal (an expired signed URL answers 403) says nothing
			// about Bxtion's credential.
			s.logWarn(auth.Client, "github_tool_call",
				"session", auth.SessionID,
				"grant", auth.GrantID,
				"tool", tool,
				"status", redirResp.StatusCode,
				"code", "log_storage_error",
			)
			switch redirResp.StatusCode {
			case http.StatusNotFound:
				return nil, errLogStorageNotFound
			case http.StatusGone:
				return nil, errLogStorageMissing
			}
			return nil, errLogStorage
		}
		data, err := readLogBody(redirCtx, redirResp.Body, maxCompressed)
		if isAuthEnded(auth) {
			return nil, credservice.ErrAccessDenied
		}
		return data, err
	}

	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		s.logWarn(auth.Client, "github_tool_call",
			"session", auth.SessionID,
			"grant", auth.GrantID,
			"tool", tool,
			"status", resp.StatusCode,
		)
		if resp.StatusCode == http.StatusGone {
			return nil, errLogsExpired
		}
		return nil, newGitHubAPIError(resp, body)
	}

	s.logInfo(auth.Client, "github_tool_call",
		"session", auth.SessionID,
		"grant", auth.GrantID,
		"tool", tool,
		"status", resp.StatusCode,
	)
	data, err := readLogBody(reqCtx, resp.Body, maxCompressed)
	if isAuthEnded(auth) {
		return nil, credservice.ErrAccessDenied
	}
	return data, err
}

// readLogBody reads a log download of at most limit bytes. A read that
// fails because ctx ended is errLogDownloadInterrupted, any other read
// failure GitHub's; a longer body is Bxtion's limit.
func readLogBody(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		if ctx.Err() != nil {
			return nil, errLogDownloadInterrupted
		}
		return nil, fmt.Errorf("%w: read log body", ErrUpstream)
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("%w: compressed size", errLogTooLarge)
	}
	return data, nil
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

func validateRequestUTF8(in any) error {
	if in == nil {
		return nil
	}
	return validateUTF8Value(reflect.ValueOf(in))
}

func validateUTF8Value(v reflect.Value) error {
	if !v.IsValid() {
		return nil
	}
	if v.CanInterface() {
		if raw, ok := v.Interface().(json.RawMessage); ok {
			if !utf8.Valid(raw) {
				return ErrInvalidUTF8
			}
			return nil
		}
	}
	switch v.Kind() {
	case reflect.String:
		if !utf8.ValidString(v.String()) {
			return ErrInvalidUTF8
		}
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			return validateUTF8Value(v.Elem())
		}
	case reflect.Struct:
		t := v.Type()
		for i := range v.NumField() {
			f := t.Field(i)
			if (!f.IsExported() && !f.Anonymous) || f.Tag.Get("json") == "-" {
				continue
			}
			if err := validateUTF8Value(v.Field(i)); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Type().Elem().Kind() == reflect.Uint8 {
			return nil
		}
		for i := range v.Len() {
			if err := validateUTF8Value(v.Index(i)); err != nil {
				return err
			}
		}
	case reflect.Map:
		iter := v.MapRange()
		for iter.Next() {
			if err := validateUTF8Value(iter.Key()); err != nil {
				return err
			}
			if err := validateUTF8Value(iter.Value()); err != nil {
				return err
			}
		}
	}
	return nil
}

func marshalRequestBody(in any) ([]byte, error) {
	if err := validateRequestUTF8(in); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	b, err := strictjson.Marshal(in)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidJSON, err)
	}
	return b, nil
}

// PolicyDeniedError is a refusal by Bxtion GitHub policy whose Message
// tells the agent what to do instead. It unwraps to ErrPolicyDenied.
type PolicyDeniedError struct {
	Message string
}

func (e *PolicyDeniedError) Error() string { return ErrPolicyDenied.Error() + ": " + e.Message }
func (e *PolicyDeniedError) Unwrap() error { return ErrPolicyDenied }

// pullRequestNotIssue refuses an issue operation on pull request number,
// naming the pull request command that does it and the grant it needs.
func pullRequestNotIssue(number int, owner, repo, command string) error {
	return &PolicyDeniedError{Message: fmt.Sprintf(
		"#%d is a pull request, not an issue. Use bx gh pr %s %d -R %s/%s (needs github:pull-requests:write=%s/%s).",
		number, command, number, owner, repo, owner, repo)}
}
