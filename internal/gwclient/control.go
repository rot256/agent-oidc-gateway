package gwclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/logscrub"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	// RouteCapabilities is the mTLS-authenticated capabilities inventory route.
	RouteCapabilities = "/gw/v1/capabilities"
	// RouteDocsPrefix is the prefix for mTLS-authenticated embedded docs topics.
	RouteDocsPrefix = "/gw/v1/docs/"
	// RouteRequests is the mTLS-authenticated grant request submission and list route.
	RouteRequests = "/gw/v1/requests"
	// RouteRelease is the mTLS-authenticated grant release route.
	RouteRelease = "/gw/v1/release"

	// DefaultDocsTopic is the topic fetched when "gw docs" is called without an argument.
	DefaultDocsTopic = "overview"
	// MaxWaitPollSeconds is the maximum per-call long-poll duration accepted by the server.
	MaxWaitPollSeconds = 60

	maxAuthenticatedResponseBytes = 4 << 20
	defaultRequestPageLimit       = 20
	maxRequestListPages           = 256

	maxConsecutiveWaitConflicts  = 8
	maxConsecutiveWaitRateLimits = 24
	maxRapidPendingPolls         = 64
	defaultMinWaitPollInterval   = 250 * time.Millisecond
	defaultMaxRapidPollBackoff   = 2 * time.Second
	defaultConflictInitBackoff   = 200 * time.Millisecond
	defaultConflictMaxBackoff    = 2 * time.Second
	defaultRateLimitInitBackoff  = time.Second
	defaultRateLimitMaxBackoff   = 5 * time.Second
	defaultMaxRateLimitBudget    = 75 * time.Second

	defaultAutoIPURL    = "https://checkip.amazonaws.com"
	autoIPTimeout       = 10 * time.Second
	maxAutoIPRespLength = 256
)

// RequestState represents the lifecycle state of a grant request.
type RequestState string

const (
	RequestStatePending  RequestState = "pending"
	RequestStateApproved RequestState = "approved"
	RequestStateDeclined RequestState = "declined"
	RequestStateExpired  RequestState = "expired"
	RequestStateCanceled RequestState = "canceled"
)

// PairIssue describes one rejected pair in a batch error response, identified
// by its zero-based position in the submitted batch.
type PairIssue struct {
	Index      int    `json:"index"`
	Code       string `json:"code"`
	Message    string `json:"message"`
	Usage      string `json:"usage"`
	Suggestion string `json:"suggestion"`
}

// PairInput is one requested (permission, target) pair and optional per-pair terms.
type PairInput struct {
	Permission     string `json:"permission"`
	Target         string `json:"target"`
	Lifetime       string `json:"lifetime,omitempty"`
	Refresh        *bool  `json:"refresh,omitempty"`
	SourceIP       string `json:"source_ip,omitempty"`
	MaxRedemptions *int   `json:"max_redemptions,omitempty"`
}

// RequestDefaults holds optional batch-wide default terms for POST /gw/v1/requests.
type RequestDefaults struct {
	Lifetime       string `json:"lifetime,omitempty"`
	Refresh        *bool  `json:"refresh,omitempty"`
	SourceIP       string `json:"source_ip,omitempty"`
	MaxRedemptions *int   `json:"max_redemptions,omitempty"`
}

// RequestSubmissionInput is the JSON body sent to POST /gw/v1/requests.
type RequestSubmissionInput struct {
	Pairs    []PairInput     `json:"pairs"`
	Defaults RequestDefaults `json:"defaults,omitzero"`
	Reason   string          `json:"reason,omitempty"`
}

// RequestPairResult describes the effective terms and outcome of a requested or live pair.
type RequestPairResult struct {
	Permission           string     `json:"permission"`
	Target               string     `json:"target"`
	RepoFullName         string     `json:"repo_full_name,omitempty"`
	RepoID               int64      `json:"repo_id,omitempty"`
	SourceIP             string     `json:"source_ip,omitempty"`
	Lifetime             string     `json:"lifetime"`
	AccessDuration       string     `json:"access_duration,omitempty"`
	Refresh              bool       `json:"refresh"`
	Scope                *[]string  `json:"scope,omitempty"`
	Outcome              string     `json:"outcome,omitempty"`
	GrantID              string     `json:"grant_id,omitempty"`
	ExpiresAt            *time.Time `json:"expires_at,omitempty"`
	MaxRedemptions       int        `json:"max_redemptions,omitempty"`
	RemainingRedemptions *int       `json:"remaining_redemptions,omitempty"`
}

// RequestSubmission is the JSON response returned by POST /gw/v1/requests.
type RequestSubmission struct {
	Status      RequestState        `json:"status"`
	Pairs       []RequestPairResult `json:"pairs"`
	RequestID   string              `json:"request_id,omitempty"`
	ApprovalURL string              `json:"approval_url,omitempty"`
}

// RequestView describes a pending or recent terminal request returned by
// GET /gw/v1/requests and GET /gw/v1/requests/{id}.
type RequestView struct {
	RequestID      string              `json:"request_id"`
	Status         RequestState        `json:"status"`
	ApprovalURL    string              `json:"approval_url,omitempty"`
	CreatedAt      time.Time           `json:"created_at"`
	ExpiresAt      time.Time           `json:"expires_at"`
	TerminalAt     *time.Time          `json:"terminal_at,omitempty"`
	TerminalReason string              `json:"terminal_reason,omitempty"`
	Reason         string              `json:"reason,omitempty"`
	Pairs          []RequestPairResult `json:"pairs"`
}

// RequestPage is one paginated page from GET /gw/v1/requests.
type RequestPage struct {
	Requests   []RequestView `json:"requests"`
	NextCursor string        `json:"next_cursor,omitempty"`
}

// ReleasePair selects grants for an exact permission and target (optionally
// narrowed by SourceIP for aws:assume).
type ReleasePair struct {
	Permission string `json:"permission"`
	Target     string `json:"target"`
	SourceIP   string `json:"source_ip,omitempty"`
}

// ReleaseInput is the JSON body sent to POST /gw/v1/release.
type ReleaseInput struct {
	All      bool          `json:"all,omitempty"`
	GrantIDs []string      `json:"grant_ids,omitempty"`
	Pairs    []ReleasePair `json:"pairs,omitempty"`
}

// ReleaseResponse is the JSON response returned by POST /gw/v1/release.
type ReleaseResponse struct {
	ReleasedGrantIDs   []string            `json:"released_grant_ids"`
	CanceledRequestIDs []string            `json:"canceled_request_ids"`
	Remaining          []RequestPairResult `json:"remaining"`
}

// PermissionCapability describes one requestable permission in the catalog.
type PermissionCapability struct {
	Permission   string `json:"permission"`
	Description  string `json:"description"`
	TargetFormat string `json:"target_format"`
}

// RepoPolicyCapability describes configured GitHub repository constraints.
type RepoPolicyCapability struct {
	Repo           string   `json:"repo"`
	ProtectedPaths []string `json:"protected_paths,omitempty"`
	AllowedBases   []string `json:"allowed_bases,omitempty"`
}

// BoxCapability describes a configured SSH box target.
type BoxCapability struct {
	Name        string   `json:"name"`
	Host        string   `json:"host,omitempty"`
	Accounts    []string `json:"accounts"`
	Description string   `json:"description,omitempty"`
}

// AWSTemplateCapability describes a configured AWS role template.
type AWSTemplateCapability struct {
	Name              string   `json:"name"`
	Description       string   `json:"description,omitempty"`
	SourceIPs         []string `json:"source_ips,omitempty"`
	SourceIPFromAgent bool     `json:"source_ip_from_agent,omitempty"`
	AllowedRegions    []string `json:"allowed_regions,omitempty"`
}

// SecretCapability describes how a configured secret can be used.
type SecretCapability struct {
	Name         string   `json:"name"`
	Destinations []string `json:"destinations,omitempty"`
	Description  string   `json:"description,omitempty"`
	Upgrade      bool     `json:"upgrade,omitempty"`
	Raw          bool     `json:"raw,omitempty"`
}

// HetznerProjectCapability describes a configured Hetzner project.
type HetznerProjectCapability struct {
	Name           string   `json:"name"`
	Description    string   `json:"description,omitempty"`
	AgentLabelKeys []string `json:"agent_label_keys,omitempty"`
	ScopeLabelKeys []string `json:"scope_label_keys,omitempty"`
}

// CommitIdentityCapability describes the author/committer identity used for gateway commit signing.
type CommitIdentityCapability struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

// LifetimesCapability describes grant lifetime options on the gateway.
type LifetimesCapability struct {
	Default string   `json:"default"`
	Maximum string   `json:"maximum"`
	Options []string `json:"options"`
}

// AgentCapability describes operator-advertised agent connection settings.
type AgentCapability struct {
	HTTPSOrigin    string `json:"https_origin,omitempty"`
	SSHHost        string `json:"ssh_host,omitempty"`
	SSHPort        int    `json:"ssh_port,omitempty"`
	KnownHostsPath string `json:"known_hosts_path,omitempty"`
}

// CloudflareScopeCapability describes one configured Cloudflare scope.
type CloudflareScopeCapability struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

// CloudflareCapability describes Cloudflare proxy settings and scopes.
type CloudflareCapability struct {
	Destination string                      `json:"destination"`
	APIBaseURL  string                      `json:"api_base_url"`
	Scopes      []CloudflareScopeCapability `json:"scopes"`
}

// CapabilitiesResponse is the JSON payload returned by GET /gw/v1/capabilities.
type CapabilitiesResponse struct {
	GatewayVersion         string                     `json:"gateway_version"`
	MinGWVersion           string                     `json:"min_gw_version"`
	PrincipalID            string                     `json:"principal_id"`
	Name                   string                     `json:"name"`
	Client                 string                     `json:"client"`
	EnrolledAt             time.Time                  `json:"enrolled_at"`
	NotBefore              time.Time                  `json:"not_before"`
	NotAfter               time.Time                  `json:"not_after"`
	EnrollmentExpiresAt    time.Time                  `json:"enrollment_expires_at"`
	Permissions            []PermissionCapability     `json:"permissions"`
	GitHubScope            string                     `json:"github_scope"`
	RepoPolicies           []RepoPolicyCapability     `json:"repo_policies"`
	Boxes                  []BoxCapability            `json:"boxes"`
	AWSTemplates           []AWSTemplateCapability    `json:"aws_templates,omitempty"`
	Secrets                []SecretCapability         `json:"secrets"`
	HetznerProjects        []HetznerProjectCapability `json:"hetzner_projects,omitempty"`
	ApprovalFree           []string                   `json:"approval_free,omitempty"`
	SigningPublicKey       string                     `json:"signing_public_key,omitempty"`
	CommitIdentity         *CommitIdentityCapability  `json:"commit_identity,omitempty"`
	Lifetimes              LifetimesCapability        `json:"lifetimes"`
	Agent                  *AgentCapability           `json:"agent,omitempty"`
	SSHCertificateLifetime string                     `json:"ssh_certificate_lifetime,omitempty"`
	BranchPrefix           string                     `json:"branch_prefix,omitempty"`
	LiveGrants             []RequestPairResult        `json:"live_grants"`
	Cloudflare             *CloudflareCapability      `json:"cloudflare,omitempty"`
}

func getCapabilities(ctx context.Context, client *http.Client, origin string) (CapabilitiesResponse, error) {
	var resp CapabilitiesResponse
	if err := doJSONRequest(ctx, client, http.MethodGet, origin+RouteCapabilities, "", nil, maxAuthenticatedResponseBytes, &resp); err != nil {
		return CapabilitiesResponse{}, err
	}
	return resp, nil
}

// GetCapabilities fetches GET /gw/v1/capabilities over the session's pinned
// mTLS connection, updates the stored advisory enrollment_expires_at deadline,
// and emits a <=3-day expiry warning in CallModeControl if newly brought within
// the warning window.
func (s *GatewaySession) GetCapabilities(ctx context.Context) (CapabilitiesResponse, error) {
	if err := s.requireInitialized(); err != nil {
		return CapabilitiesResponse{}, err
	}
	caps, err := getCapabilities(ctx, s.HTTPClient, s.Endpoint.Origin.Canonical)
	if err != nil {
		return CapabilitiesResponse{}, err
	}
	if !caps.EnrollmentExpiresAt.IsZero() {
		_ = s.UpdateEnrollmentExpiresAtContext(ctx, caps.EnrollmentExpiresAt)
		s.maybeEmitExpiryWarning(caps.EnrollmentExpiresAt)
	}
	return caps, nil
}

// GetDocs fetches GET /gw/v1/docs/{topic} over pinned mTLS. An empty topic
// defaults to DefaultDocsTopic ("overview").
func (s *GatewaySession) GetDocs(ctx context.Context, topic string) (string, error) {
	if err := s.requireInitialized(); err != nil {
		return "", err
	}
	if topic == "" {
		topic = DefaultDocsTopic
	}
	if !isSafeSinglePathSegment(topic) {
		return "", &RemoteAPIError{Status: http.StatusNotFound, Code: "topic_not_found"}
	}
	targetURL, err := s.buildPathURL(RouteDocsPrefix+topic, nil)
	if err != nil {
		return "", err
	}
	return doTextGet(ctx, s.HTTPClient, targetURL, maxAuthenticatedResponseBytes)
}

// SubmitRequest sends POST /gw/v1/requests over pinned mTLS. All pair and
// policy validation happens server-side.
func (s *GatewaySession) SubmitRequest(ctx context.Context, in RequestSubmissionInput) (RequestSubmission, error) {
	if err := s.requireInitialized(); err != nil {
		return RequestSubmission{}, err
	}
	var out RequestSubmission
	if err := doJSONRequest(ctx, s.HTTPClient, http.MethodPost, s.Endpoint.Origin.Canonical+RouteRequests, "", in, maxAuthenticatedResponseBytes, &out); err != nil {
		return RequestSubmission{}, err
	}
	return out, nil
}

// SubmitRequestRaw sends pre-encoded JSON bytes verbatim to POST /gw/v1/requests
// over pinned mTLS without re-marshaling, preserving exact field names,
// ordering, and duplicate keys for server-side strict JSON validation.
func (s *GatewaySession) SubmitRequestRaw(ctx context.Context, payload []byte) (RequestSubmission, error) {
	if err := s.requireInitialized(); err != nil {
		return RequestSubmission{}, err
	}
	var out RequestSubmission
	if err := doJSONRequest(ctx, s.HTTPClient, http.MethodPost, s.Endpoint.Origin.Canonical+RouteRequests, "", rawJSONBody(payload), maxAuthenticatedResponseBytes, &out); err != nil {
		return RequestSubmission{}, err
	}
	return out, nil
}

// ListRequests fetches one page of GET /gw/v1/requests over pinned mTLS.
func (s *GatewaySession) ListRequests(ctx context.Context, limit int, cursor string) (RequestPage, error) {
	if err := s.requireInitialized(); err != nil {
		return RequestPage{}, err
	}
	q := url.Values{}
	if limit > 0 {
		q.Set("limit", strconv.Itoa(limit))
	}
	if cursor != "" {
		q.Set("cursor", cursor)
	}
	targetURL, err := s.buildPathURL(RouteRequests, q)
	if err != nil {
		return RequestPage{}, err
	}
	var out RequestPage
	if err := doJSONRequest(ctx, s.HTTPClient, http.MethodGet, targetURL, "", nil, maxAuthenticatedResponseBytes, &out); err != nil {
		return RequestPage{}, err
	}
	return out, nil
}

// ListAllRequests paginates GET /gw/v1/requests using defaultRequestPageLimit
// until NextCursor is empty, failing explicitly on cursor cycles or page-limit
// exhaustion.
func (s *GatewaySession) ListAllRequests(ctx context.Context) ([]RequestView, error) {
	return s.listAllRequestsWithMaxPages(ctx, defaultRequestPageLimit, maxRequestListPages)
}

func (s *GatewaySession) listAllRequestsWithMaxPages(ctx context.Context, pageLimit, maxPages int) ([]RequestView, error) {
	if pageLimit <= 0 || pageLimit > 100 {
		pageLimit = defaultRequestPageLimit
	}
	var all []RequestView
	cursor := ""
	seen := map[string]struct{}{"": {}}

	for pageNum := 0; pageNum < maxPages; pageNum++ {
		page, err := s.ListRequests(ctx, pageLimit, cursor)
		if err != nil {
			return nil, err
		}
		all = append(all, page.Requests...)
		if page.NextCursor == "" {
			return all, nil
		}
		if _, dup := seen[page.NextCursor]; dup {
			return nil, errors.New("gateway returned repeating pagination cursor")
		}
		seen[page.NextCursor] = struct{}{}
		cursor = page.NextCursor
	}
	return nil, errors.New("gateway request listing exceeded maximum page limit")
}

// GetRequestStatus fetches GET /gw/v1/requests/{id} with an optional long-poll
// wait in seconds (0..60). When waitSeconds > 0, it uses a client deadline longer
// than the server's wait window.
func (s *GatewaySession) GetRequestStatus(ctx context.Context, requestID string, waitSeconds int) (RequestView, error) {
	if err := s.requireInitialized(); err != nil {
		return RequestView{}, err
	}
	if !isSafeSinglePathSegment(requestID) {
		return RequestView{}, &RemoteAPIError{Status: http.StatusNotFound, Code: "request_not_found"}
	}
	if waitSeconds < 0 {
		waitSeconds = 0
	}
	if waitSeconds > MaxWaitPollSeconds {
		waitSeconds = MaxWaitPollSeconds
	}

	var q url.Values
	client := s.HTTPClient
	if waitSeconds > 0 {
		q = url.Values{"wait": {strconv.Itoa(waitSeconds)}}
		var err error
		client, err = s.longPollHTTPClient(time.Duration(waitSeconds) * time.Second)
		if err != nil {
			return RequestView{}, err
		}
	}

	targetURL, err := s.buildPathURL(RouteRequests+"/"+requestID, q)
	if err != nil {
		return RequestView{}, err
	}
	var out RequestView
	if err := doJSONRequest(ctx, client, http.MethodGet, targetURL, "", nil, maxAuthenticatedResponseBytes, &out); err != nil {
		return RequestView{}, err
	}
	return out, nil
}

type waitBackoffPolicy struct {
	minPollInterval      time.Duration
	rapidInitBackoff     time.Duration
	maxRapidPollBackoff  time.Duration
	maxRapidPendingPolls int
	conflictInitBackoff  time.Duration
	conflictMaxBackoff   time.Duration
	rateLimitInitBackoff time.Duration
	rateLimitMaxBackoff  time.Duration
	maxRateLimitBudget   time.Duration
}

func defaultWaitBackoffPolicy() waitBackoffPolicy {
	return waitBackoffPolicy{
		minPollInterval:      defaultMinWaitPollInterval,
		rapidInitBackoff:     defaultMinWaitPollInterval,
		maxRapidPollBackoff:  defaultMaxRapidPollBackoff,
		maxRapidPendingPolls: maxRapidPendingPolls,
		conflictInitBackoff:  defaultConflictInitBackoff,
		conflictMaxBackoff:   defaultConflictMaxBackoff,
		rateLimitInitBackoff: defaultRateLimitInitBackoff,
		rateLimitMaxBackoff:  defaultRateLimitMaxBackoff,
		maxRateLimitBudget:   defaultMaxRateLimitBudget,
	}
}

// WaitRequestStatus repeatedly long-polls GET /gw/v1/requests/{id}?wait=N
// (with 1 <= N <= 60 seconds per call) until the request reaches a terminal
// state (approved, declined, expired, canceled) or ctx is canceled.
func (s *GatewaySession) WaitRequestStatus(ctx context.Context, requestID string, pollSeconds int) (RequestView, error) {
	return s.waitRequestStatusWithPolicy(ctx, requestID, pollSeconds, defaultWaitBackoffPolicy())
}

func (s *GatewaySession) waitRequestStatusWithPolicy(ctx context.Context, requestID string, pollSeconds int, pol waitBackoffPolicy) (RequestView, error) {
	if pollSeconds <= 0 || pollSeconds > MaxWaitPollSeconds {
		pollSeconds = MaxWaitPollSeconds
	}
	initRapid := pol.rapidInitBackoff
	if initRapid <= 0 {
		initRapid = pol.minPollInterval
	}
	consecutiveConflicts := 0
	conflictBackoff := pol.conflictInitBackoff

	consecutiveRateLimits := 0
	rateLimitBackoff := pol.rateLimitInitBackoff
	var rateLimitWaited time.Duration

	rapidPendingPolls := 0
	rapidBackoff := initRapid

	for {
		if err := ctx.Err(); err != nil {
			return RequestView{}, err
		}
		callStart := time.Now()
		view, err := s.GetRequestStatus(ctx, requestID, pollSeconds)
		elapsed := time.Since(callStart)

		if err == nil {
			consecutiveConflicts = 0
			conflictBackoff = pol.conflictInitBackoff
			consecutiveRateLimits = 0
			rateLimitBackoff = pol.rateLimitInitBackoff
			rateLimitWaited = 0

			if view.Status != RequestStatePending {
				return view, nil
			}
			// Guard against tight spin when a server returns 200 pending
			// immediately (e.g. near expiry deadline clamp or rapid wakeups).
			if elapsed < pol.minPollInterval {
				rapidPendingPolls++
				if pol.maxRapidPendingPolls > 0 && rapidPendingPolls > pol.maxRapidPendingPolls {
					return RequestView{}, errors.New("gateway returned too many immediate pending poll responses")
				}
				if err := sleepContext(ctx, rapidBackoff); err != nil {
					return RequestView{}, err
				}
				rapidBackoff = min(rapidBackoff*2, pol.maxRapidPollBackoff)
			} else {
				rapidPendingPolls = 0
				rapidBackoff = initRapid
			}
			continue
		}
		if ctx.Err() != nil {
			return RequestView{}, ctx.Err()
		}

		var apiErr *RemoteAPIError
		if errors.As(err, &apiErr) {
			// An unrelated server config reload wakes active long-polls with
			// 409 access_changed; back off briefly and re-poll under the new version.
			if apiErr.Status == http.StatusConflict && apiErr.Code == "access_changed" && consecutiveConflicts < maxConsecutiveWaitConflicts {
				consecutiveConflicts++
				if sErr := sleepContext(ctx, conflictBackoff); sErr != nil {
					return RequestView{}, sErr
				}
				conflictBackoff = min(conflictBackoff*2, pol.conflictMaxBackoff)
				continue
			}

			// Two concurrent long-polls per identity return 429 limit_reached.
			// Compare RetryAfter as an integer before converting to time.Duration.
			if apiErr.Status == http.StatusTooManyRequests &&
				(apiErr.Code == "limit_reached" || apiErr.Code == "rate_limited") &&
				consecutiveRateLimits < maxConsecutiveWaitRateLimits {
				var delay time.Duration
				if apiErr.RetryAfter > 0 {
					if apiErr.RetryAfter > MaxWaitPollSeconds {
						return RequestView{}, err
					}
					delay = time.Duration(apiErr.RetryAfter) * time.Second
				} else {
					delay = rateLimitBackoff
					rateLimitBackoff = min(rateLimitBackoff*2, pol.rateLimitMaxBackoff)
				}
				if rateLimitWaited+delay > pol.maxRateLimitBudget {
					return RequestView{}, err
				}
				consecutiveRateLimits++
				rateLimitWaited += delay
				if sErr := sleepContext(ctx, delay); sErr != nil {
					return RequestView{}, sErr
				}
				continue
			}
		}
		return RequestView{}, err
	}
}

func sleepContext(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		return ctx.Err()
	}
	timer := time.NewTimer(d)
	select {
	case <-ctx.Done():
		timer.Stop()
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

// Release sends POST /gw/v1/release over pinned mTLS.
func (s *GatewaySession) Release(ctx context.Context, in ReleaseInput) (ReleaseResponse, error) {
	if err := s.requireInitialized(); err != nil {
		return ReleaseResponse{}, err
	}
	var out ReleaseResponse
	if err := doJSONRequest(ctx, s.HTTPClient, http.MethodPost, s.Endpoint.Origin.Canonical+RouteRelease, "", in, maxAuthenticatedResponseBytes, &out); err != nil {
		return ReleaseResponse{}, err
	}
	return out, nil
}

func (s *GatewaySession) requireInitialized() error {
	if s == nil || s.HTTPClient == nil || s.Endpoint.Origin.Canonical == "" {
		return errors.New("gateway session is not initialized")
	}
	return nil
}

func (s *GatewaySession) buildPathURL(path string, query url.Values) (string, error) {
	u, err := url.Parse(s.Endpoint.Origin.Canonical)
	if err != nil {
		return "", fmt.Errorf("parse session origin: %w", err)
	}
	u.Path = path
	if len(query) > 0 {
		u.RawQuery = query.Encode()
	}
	return u.String(), nil
}

func isSafeSinglePathSegment(seg string) bool {
	if seg == "" || seg == "." || seg == ".." {
		return false
	}
	if !utf8.ValidString(seg) {
		return false
	}
	for _, r := range seg {
		if r == '/' || r == '\\' || unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func doTextGet(ctx context.Context, client *http.Client, urlStr string, maxBytes int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, urlStr, nil)
	if err != nil {
		return "", fmt.Errorf("build request: %w", err)
	}
	req.Header.Set("Accept", "text/markdown, application/json;q=0.9")

	resp, err := doGatewayRequest(client, req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", fmt.Errorf("read gateway response: %w", err)
	}
	if int64(len(raw)) > maxBytes {
		return "", errResponseTooLarge
	}
	if resp.StatusCode != http.StatusOK {
		return "", parseRemoteAPIError(resp, raw)
	}
	if !utf8.Valid(raw) {
		return "", errors.New("gateway documentation response is not valid UTF-8")
	}
	return string(raw), nil
}

func normalizeCRLFWithMap(s string) (string, []int) {
	posMap := make([]int, len(s)+1)
	if !strings.Contains(s, "\r\n") {
		for i := range posMap {
			posMap[i] = i
		}
		return s, posMap
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		posMap[i] = b.Len()
		if s[i] == '\r' && i+1 < len(s) && s[i+1] == '\n' {
			b.WriteByte('\n')
			posMap[i+1] = b.Len()
			i += 2
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	posMap[len(s)] = b.Len()
	return b.String(), posMap
}

func filterDisplayRunesWithMap(s string, multiline bool) (string, []int) {
	posMap := make([]int, len(s)+1)
	var b strings.Builder
	b.Grow(len(s))
	markSkipped := func(start, end, dst int) {
		for j := start; j < end; j++ {
			posMap[j] = dst
		}
	}
	for i := 0; i < len(s); {
		cur := b.Len()
		r, width := utf8.DecodeRuneInString(s[i:])
		if nextPos, ok := logscrub.SkipTerminalEscape(s, i, r, width); ok {
			markSkipped(i, nextPos, cur)
			i = nextPos
			continue
		}
		markSkipped(i, i+width, cur)
		if multiline {
			if r == '\n' || r == '\t' {
				b.WriteRune(r)
			} else if r != '\r' && r != '\u2028' && r != '\u2029' && !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) {
				b.WriteRune(r)
			}
		} else {
			if r == '\t' || r == '\n' || r == '\r' || r == '\u2028' || r == '\u2029' {
				b.WriteByte(' ')
			} else if !unicode.IsControl(r) && !unicode.Is(unicode.Cf, r) {
				b.WriteRune(r)
			}
		}
		i += width
	}
	posMap[len(s)] = b.Len()
	return b.String(), posMap
}

func filterDisplayRunes(s string, multiline bool) string {
	norm, _ := normalizeCRLFWithMap(s)
	out, _ := filterDisplayRunesWithMap(norm, multiline)
	return out
}

func crlfNormalizedSecrets(knownSecrets []string) []string {
	if len(knownSecrets) == 0 {
		return nil
	}
	out := make([]string, 0, len(knownSecrets))
	for _, secret := range knownSecrets {
		if secret == "" {
			continue
		}
		out = append(out, strings.ReplaceAll(secret, "\r\n", "\n"))
	}
	return out
}

func displayNormalizedSecrets(knownSecrets []string, multiline bool) []string {
	if len(knownSecrets) == 0 {
		return nil
	}
	out := make([]string, 0, len(knownSecrets))
	for _, secret := range knownSecrets {
		if secret == "" {
			continue
		}
		norm := filterDisplayRunes(secret, multiline)
		// Avoid redacting ordinary spaces when a control- or whitespace-only
		// secret collapses to whitespace; raw matches were already scrubbed.
		if strings.TrimSpace(norm) != "" {
			out = append(out, norm)
		}
	}
	return out
}

func sanitizeDisplay(s string, multiline bool, knownSecrets []string) string {
	if s == "" {
		return ""
	}
	norm, rawToNorm := normalizeCRLFWithMap(s)
	filtered, normToFiltered := filterDisplayRunesWithMap(norm, multiline)

	var spans []secretSpan
	for _, sp := range collectSecretSpans(s, knownSecrets) {
		spans = append(spans, secretSpan{
			start: normToFiltered[rawToNorm[sp.start]],
			end:   normToFiltered[rawToNorm[sp.end]],
			isPEM: sp.isPEM,
		})
	}
	if norm != s || len(knownSecrets) > 0 {
		for _, sp := range collectSecretSpans(norm, crlfNormalizedSecrets(knownSecrets)) {
			spans = append(spans, secretSpan{
				start: normToFiltered[sp.start],
				end:   normToFiltered[sp.end],
				isPEM: sp.isPEM,
			})
		}
	}
	spans = append(spans, collectSecretSpans(filtered, displayNormalizedSecrets(knownSecrets, multiline))...)
	return applySecretSpans(filtered, spans)
}

// FormatSafeDiagnostic checks message against knownSecrets before any display
// normalization so secrets containing newlines, tabs, or control characters are
// caught, masks the entire diagnostic if any known secret matches, and applies
// single-line display sanitization to safe messages.
func FormatSafeDiagnostic(message string, knownSecrets ...string) string {
	normMsg := strings.ReplaceAll(message, "\r\n", "\n")
	for _, value := range knownSecrets {
		if value == "" {
			continue
		}
		normVal := strings.ReplaceAll(value, "\r\n", "\n")
		if strings.Contains(message, value) || strings.Contains(normMsg, normVal) {
			return "[REDACTED]"
		}
	}
	clean := SanitizeDisplayText(message)
	for _, value := range knownSecrets {
		if value == "" {
			continue
		}
		if strings.Contains(clean, value) {
			return "[REDACTED]"
		}
		if norm := SanitizeDisplayText(value); strings.TrimSpace(norm) != "" && strings.Contains(clean, norm) {
			return "[REDACTED]"
		}
	}
	return SanitizeDisplayText(message, knownSecrets...)
}

// SanitizeDisplayText scrubs gateway bearer tokens and private keys, removes
// ANSI/C1 terminal escape sequences, normalizes line breaks and tabs to single
// spaces, and strips all C0/C1 control characters, line/paragraph separators,
// and Unicode format/BiDi characters (unicode.Cf).
func SanitizeDisplayText(s string, knownSecrets ...string) string {
	return sanitizeDisplay(s, false, knownSecrets)
}

// SanitizeMultilineDisplayText scrubs gateway bearer tokens and private keys,
// normalizes CRLF to LF, removes ANSI/C1 terminal escape sequences, preserves
// LF and TAB for Markdown layout/indentation, and strips bare CR, U+2028/U+2029,
// C0/C1 controls, and Unicode format/BiDi characters (unicode.Cf).
func SanitizeMultilineDisplayText(s string, knownSecrets ...string) string {
	return sanitizeDisplay(s, true, knownSecrets)
}

func sanitizeStringSlice(in []string, knownSecrets ...string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = SanitizeDisplayText(v, knownSecrets...)
	}
	return out
}

func sanitizePairResult(p RequestPairResult, knownSecrets ...string) RequestPairResult {
	p.Permission = SanitizeDisplayText(p.Permission, knownSecrets...)
	p.Target = SanitizeDisplayText(p.Target, knownSecrets...)
	p.RepoFullName = SanitizeDisplayText(p.RepoFullName, knownSecrets...)
	p.SourceIP = SanitizeDisplayText(p.SourceIP, knownSecrets...)
	p.Lifetime = SanitizeDisplayText(p.Lifetime, knownSecrets...)
	p.AccessDuration = SanitizeDisplayText(p.AccessDuration, knownSecrets...)
	p.Outcome = SanitizeDisplayText(p.Outcome, knownSecrets...)
	p.GrantID = SanitizeDisplayText(p.GrantID, knownSecrets...)
	if p.Scope != nil {
		sc := sanitizeStringSlice(*p.Scope, knownSecrets...)
		p.Scope = &sc
	}
	return p
}

// SanitizeCapabilities returns a copy of caps with every string field passed
// through SanitizeDisplayText so JSON and text serialization never emit
// gateway tokens, private keys, terminal controls, bare CR, or BiDi overrides.
func SanitizeCapabilities(caps CapabilitiesResponse, knownSecrets ...string) CapabilitiesResponse {
	caps.GatewayVersion = SanitizeDisplayText(caps.GatewayVersion, knownSecrets...)
	caps.MinGWVersion = SanitizeDisplayText(caps.MinGWVersion, knownSecrets...)
	caps.PrincipalID = SanitizeDisplayText(caps.PrincipalID, knownSecrets...)
	caps.Name = SanitizeDisplayText(caps.Name, knownSecrets...)
	caps.Client = SanitizeDisplayText(caps.Client, knownSecrets...)
	caps.GitHubScope = SanitizeDisplayText(caps.GitHubScope, knownSecrets...)
	caps.SigningPublicKey = SanitizeDisplayText(caps.SigningPublicKey, knownSecrets...)
	caps.SSHCertificateLifetime = SanitizeDisplayText(caps.SSHCertificateLifetime, knownSecrets...)
	caps.BranchPrefix = SanitizeDisplayText(caps.BranchPrefix, knownSecrets...)
	caps.ApprovalFree = sanitizeStringSlice(caps.ApprovalFree, knownSecrets...)

	caps.Lifetimes.Default = SanitizeDisplayText(caps.Lifetimes.Default, knownSecrets...)
	caps.Lifetimes.Maximum = SanitizeDisplayText(caps.Lifetimes.Maximum, knownSecrets...)
	caps.Lifetimes.Options = sanitizeStringSlice(caps.Lifetimes.Options, knownSecrets...)

	if caps.CommitIdentity != nil {
		ci := *caps.CommitIdentity
		ci.Name = SanitizeDisplayText(ci.Name, knownSecrets...)
		ci.Email = SanitizeDisplayText(ci.Email, knownSecrets...)
		caps.CommitIdentity = &ci
	}
	if caps.Agent != nil {
		ag := *caps.Agent
		ag.HTTPSOrigin = SanitizeDisplayText(ag.HTTPSOrigin, knownSecrets...)
		ag.SSHHost = SanitizeDisplayText(ag.SSHHost, knownSecrets...)
		ag.KnownHostsPath = SanitizeDisplayText(ag.KnownHostsPath, knownSecrets...)
		caps.Agent = &ag
	}
	if caps.Permissions != nil {
		perms := make([]PermissionCapability, len(caps.Permissions))
		for i, p := range caps.Permissions {
			perms[i] = PermissionCapability{
				Permission:   SanitizeDisplayText(p.Permission, knownSecrets...),
				Description:  SanitizeDisplayText(p.Description, knownSecrets...),
				TargetFormat: SanitizeDisplayText(p.TargetFormat, knownSecrets...),
			}
		}
		caps.Permissions = perms
	}
	if caps.RepoPolicies != nil {
		rps := make([]RepoPolicyCapability, len(caps.RepoPolicies))
		for i, rp := range caps.RepoPolicies {
			rps[i] = RepoPolicyCapability{
				Repo:           SanitizeDisplayText(rp.Repo, knownSecrets...),
				ProtectedPaths: sanitizeStringSlice(rp.ProtectedPaths, knownSecrets...),
				AllowedBases:   sanitizeStringSlice(rp.AllowedBases, knownSecrets...),
			}
		}
		caps.RepoPolicies = rps
	}
	if caps.Boxes != nil {
		boxes := make([]BoxCapability, len(caps.Boxes))
		for i, b := range caps.Boxes {
			boxes[i] = BoxCapability{
				Name:        SanitizeDisplayText(b.Name, knownSecrets...),
				Host:        SanitizeDisplayText(b.Host, knownSecrets...),
				Accounts:    sanitizeStringSlice(b.Accounts, knownSecrets...),
				Description: SanitizeDisplayText(b.Description, knownSecrets...),
			}
		}
		caps.Boxes = boxes
	}
	if caps.AWSTemplates != nil {
		tmpls := make([]AWSTemplateCapability, len(caps.AWSTemplates))
		for i, t := range caps.AWSTemplates {
			tmpls[i] = AWSTemplateCapability{
				Name:              SanitizeDisplayText(t.Name, knownSecrets...),
				Description:       SanitizeDisplayText(t.Description, knownSecrets...),
				SourceIPs:         sanitizeStringSlice(t.SourceIPs, knownSecrets...),
				SourceIPFromAgent: t.SourceIPFromAgent,
				AllowedRegions:    sanitizeStringSlice(t.AllowedRegions, knownSecrets...),
			}
		}
		caps.AWSTemplates = tmpls
	}
	if caps.Secrets != nil {
		secs := make([]SecretCapability, len(caps.Secrets))
		for i, sec := range caps.Secrets {
			secs[i] = SecretCapability{
				Name:         SanitizeDisplayText(sec.Name, knownSecrets...),
				Destinations: sanitizeStringSlice(sec.Destinations, knownSecrets...),
				Description:  SanitizeDisplayText(sec.Description, knownSecrets...),
				Upgrade:      sec.Upgrade,
				Raw:          sec.Raw,
			}
		}
		caps.Secrets = secs
	}
	if caps.HetznerProjects != nil {
		hps := make([]HetznerProjectCapability, len(caps.HetznerProjects))
		for i, hp := range caps.HetznerProjects {
			hps[i] = HetznerProjectCapability{
				Name:           SanitizeDisplayText(hp.Name, knownSecrets...),
				Description:    SanitizeDisplayText(hp.Description, knownSecrets...),
				AgentLabelKeys: sanitizeStringSlice(hp.AgentLabelKeys, knownSecrets...),
				ScopeLabelKeys: sanitizeStringSlice(hp.ScopeLabelKeys, knownSecrets...),
			}
		}
		caps.HetznerProjects = hps
	}
	if caps.Cloudflare != nil {
		cf := CloudflareCapability{
			Destination: SanitizeDisplayText(caps.Cloudflare.Destination, knownSecrets...),
			APIBaseURL:  SanitizeDisplayText(caps.Cloudflare.APIBaseURL, knownSecrets...),
		}
		if caps.Cloudflare.Scopes != nil {
			cf.Scopes = make([]CloudflareScopeCapability, len(caps.Cloudflare.Scopes))
			for i, sc := range caps.Cloudflare.Scopes {
				cf.Scopes[i] = CloudflareScopeCapability{
					Name:        SanitizeDisplayText(sc.Name, knownSecrets...),
					Description: SanitizeDisplayText(sc.Description, knownSecrets...),
				}
			}
		}
		caps.Cloudflare = &cf
	}
	if caps.LiveGrants != nil {
		lgs := make([]RequestPairResult, len(caps.LiveGrants))
		for i, g := range caps.LiveGrants {
			lgs[i] = sanitizePairResult(g, knownSecrets...)
		}
		caps.LiveGrants = lgs
	}
	return caps
}

// ResolveAutoSourceIPv4 queries checkURL (default https://checkip.amazonaws.com)
// over IPv4 and returns the canonical IPv4 egress address. If IPv4 egress is
// unavailable or returns a non-IPv4 address, it directs the caller to pass an
// explicit --source-ip (such as an IPv6 address).
func ResolveAutoSourceIPv4(ctx context.Context, getenv GetenvFunc, checkURL string) (string, error) {
	return resolveAutoSourceIPv4(ctx, getenv, checkURL, nil)
}

func resolveAutoSourceIPv4(ctx context.Context, getenv GetenvFunc, checkURL string, rootCAs *x509.CertPool) (string, error) {
	getenv = defaultGetenv(getenv)
	if checkURL == "" {
		checkURL = defaultAutoIPURL
	}
	u, err := url.Parse(checkURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.Host == "" {
		return "", errors.New("invalid source IP check URL")
	}

	reqCtx, cancel := context.WithTimeout(ctx, autoIPTimeout)
	defer cancel()

	dialer := &net.Dialer{Timeout: autoIPTimeout}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(dCtx context.Context, _, addr string) (net.Conn, error) {
			return dialer.DialContext(dCtx, "tcp4", addr)
		},
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    rootCAs,
		},
		TLSHandshakeTimeout:   autoIPTimeout,
		ResponseHeaderTimeout: autoIPTimeout,
		DisableKeepAlives:     true,
	}

	httpsProxy := getenv("HTTPS_PROXY")
	if httpsProxy == "" {
		httpsProxy = getenv("https_proxy")
	}
	noProxy := getenv("NO_PROXY")
	if noProxy == "" {
		noProxy = getenv("no_proxy")
	}
	if httpsProxy != "" {
		pd, err := tlsutil.NewProxyDialer(tlsutil.ProxyConfig{
			HTTPSProxy:  httpsProxy,
			NOProxy:     noProxy,
			ProxyCAFile: getenv(EnvProxyCAFile),
			DialTimeout: autoIPTimeout,
		})
		if err != nil {
			return "", fmt.Errorf("configure proxy for source IP check: %w", err)
		}
		transport.DialContext = func(dCtx context.Context, _, addr string) (net.Conn, error) {
			return pd.DialContext(dCtx, "tcp4", addr)
		}
	}

	client := &http.Client{
		Transport: transport,
		Timeout:   autoIPTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are disallowed for source IP lookup")
		},
	}
	defer client.CloseIdleConnections()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, checkURL, nil)
	if err != nil {
		return "", fmt.Errorf("build source IP request: %w", err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("resolve IPv4 source IP failed (%v); pass an explicit --source-ip (required for IPv6 egress)", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("resolve IPv4 source IP returned HTTP %d; pass an explicit --source-ip", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxAutoIPRespLength+1))
	if err != nil {
		return "", fmt.Errorf("read source IP response: %w", err)
	}
	if len(raw) > maxAutoIPRespLength {
		return "", errors.New("source IP lookup response exceeds maximum size; pass an explicit --source-ip")
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(string(bytes.TrimSpace(raw))))
	if err != nil || !addr.Is4() {
		return "", errors.New("source IP lookup did not return an IPv4 address; pass an explicit --source-ip for IPv6 egress")
	}
	return addr.String(), nil
}
