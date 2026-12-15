package gwclient

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/requestid"
)

const (
	// RouteCapabilities is the mTLS-authenticated capabilities inventory route.
	RouteCapabilities = "/gw/v1/capabilities"
	// RouteDocsPrefix is the prefix for mTLS-authenticated embedded docs topics.
	RouteDocsPrefix = "/gw/v1/docs/"
	// RouteRequests is the mTLS-authenticated grant request submission and list route.
	RouteRequests = "/gw/v1/requests"
	// RoutePendingRequests is the mTLS-authenticated pending approval unit status/wait route.
	RoutePendingRequests = "/gw/v1/requests/pending"
	// RouteRelease is the mTLS-authenticated grant release route.
	RouteRelease = "/gw/v1/release"
	// RouteLogs is the mTLS-authenticated Bxtion log route (gateway:logs).
	RouteLogs = "/gw/v1/logs"

	// DefaultDocsTopic is the topic fetched when "gw docs" is called without an argument.
	DefaultDocsTopic = "overview"
	// MaxWaitPollSeconds is the maximum per-call long-poll duration accepted by the server.
	MaxWaitPollSeconds = 60

	maxAuthenticatedResponseBytes = 4 << 20
	// maxLogsResponseBytes bounds GET /gw/v1/logs. Bxtion keeps at most
	// 32 MiB of log lines.
	maxLogsResponseBytes    = 64 << 20
	defaultRequestPageLimit = 20
	maxRequestListPages     = 256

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
	// a Bxtion restarting under a wait: gw keeps polling for this long
	// in all before it reports Bxtion unreachable.
	defaultOutageInitBackoff = time.Second
	defaultOutageMaxBackoff  = 5 * time.Second
	defaultMaxOutageBudget   = 30 * time.Second
)

// RequestState represents the lifecycle state of a grant request.
type RequestState = grantval.RequestState

const (
	RequestStatePending  RequestState = grantval.RequestStatePending
	RequestStateApproved RequestState = grantval.RequestStateApproved
	RequestStateDeclined RequestState = grantval.RequestStateDeclined
	RequestStateExpired  RequestState = grantval.RequestStateExpired
	RequestStateCanceled RequestState = grantval.RequestStateCanceled
)

// Disposition describes how a submitted pair was handled in a request batch.
type Disposition = grantval.Disposition

const (
	DispositionGrantedNow      Disposition = grantval.DispositionGrantedNow
	DispositionHeld            Disposition = grantval.DispositionHeld
	DispositionSentForApproval Disposition = grantval.DispositionSentForApproval
	// DispositionStanding marks an added pair that is standing access: an
	// approval-free rule covers it at use time, so it needs no grant (§5.1a).
	DispositionStanding Disposition = grantval.DispositionStanding
)

// PairOutcome describes the effect of a requested pair relative to existing grants.
type PairOutcome = grantval.PairOutcome

const (
	PairOutcomeNew       PairOutcome = grantval.PairOutcomeNew
	PairOutcomeExtension PairOutcome = grantval.PairOutcomeExtension
	PairOutcomeHeld      PairOutcome = grantval.PairOutcomeHeld
	PairOutcomeStanding  PairOutcome = grantval.PairOutcomeStanding
)

// IntentDeleteStatus is the status returned by DELETE /gw/v1/intents/{id}.
type IntentDeleteStatus = grantval.IntentDeleteStatus

const (
	IntentDeleteRevoked  IntentDeleteStatus = grantval.IntentDeleteRevoked
	IntentDeleteCanceled IntentDeleteStatus = grantval.IntentDeleteCanceled
)

// PairIssue describes one rejected pair in a batch error response, identified
// by its zero-based position in the submitted batch.
type PairIssue struct {
	Index       int          `json:"index"`
	Code        errcode.Code `json:"code"`
	RawCode     string       `json:"-"`
	Message     string       `json:"message"`
	Usage       string       `json:"usage"`
	Suggestion  string       `json:"suggestion"`
	Alternative *GrantNeed   `json:"alternative"`
	// Capability names the capability the refused input requested, and
	// Pair the expanded pair the issue is about.
	Capability string `json:"capability"`
	Pair       string `json:"pair"`
}

// DisplayCode returns the wire error code for display, preferring the
// registered Code and falling back to RawCode for unrecognized codes from a
// newer server.
func (p PairIssue) DisplayCode() string {
	if !p.Code.IsZero() {
		return p.Code.String()
	}
	return p.RawCode
}

// AlternativeHint returns the `gw add` command for the allowed pair the
// Bxtion named instead of a refused one, or "" when it named none. The
// hint is terminal-safe and must not be sanitized again.
func (p PairIssue) AlternativeHint() string {
	if p.Alternative == nil {
		return ""
	}
	return formatGrantHintNeeds(sanitizeGrantNeeds([]GrantNeed{*p.Alternative}))
}

// PairInput is one requested (permission, target) pair and optional per-pair terms.
type PairInput struct {
	Permission     string `json:"permission"`
	Target         string `json:"target"`
	Lifetime       string `json:"lifetime,omitempty"`
	Refresh        *bool  `json:"refresh,omitzero"`
	SourceIP       string `json:"source_ip,omitempty"`
	MaxRedemptions *int   `json:"max_redemptions,omitzero"`
}

// RequestDefaults holds optional batch-wide default terms for POST /gw/v1/requests.
type RequestDefaults struct {
	Lifetime       string `json:"lifetime,omitempty"`
	Refresh        *bool  `json:"refresh,omitzero"`
	SourceIP       string `json:"source_ip,omitempty"`
	MaxRedemptions *int   `json:"max_redemptions,omitzero"`
}

// RequestSubmissionInput is the JSON body sent to POST /gw/v1/requests.
type RequestSubmissionInput struct {
	Pairs    []PairInput        `json:"pairs,omitempty"`
	Defaults RequestDefaults    `json:"defaults,omitzero"`
	Intent   *CreateIntentInput `json:"intent,omitzero"`
}

// RequestPairResult describes the effective terms and outcome of a requested or live pair.
type RequestPairResult struct {
	Permission           string      `json:"permission"`
	Target               string      `json:"target"`
	RepoFullName         string      `json:"repo_full_name,omitempty"`
	RepoID               int64       `json:"repo_id,omitzero"`
	SourceIP             string      `json:"source_ip,omitempty"`
	SourceIPs            []string    `json:"source_ips,omitempty"`
	RawDeliverable       bool        `json:"raw_deliverable,omitempty"`
	Lifetime             string      `json:"lifetime"`
	AccessDuration       string      `json:"access_duration,omitempty"`
	MaxLifetime          string      `json:"max_lifetime,omitempty"`
	Refresh              bool        `json:"refresh"`
	Scope                *[]string   `json:"scope,omitzero"`
	Disposition          Disposition `json:"disposition,omitempty"`
	Outcome              PairOutcome `json:"outcome,omitempty"`
	GrantID              string      `json:"grant_id,omitempty"`
	ExpiresAt            *time.Time  `json:"expires_at,omitzero"`
	Deadline             *time.Time  `json:"deadline,omitzero"`
	MaxRedemptions       int         `json:"max_redemptions,omitzero"`
	RemainingRedemptions *int        `json:"remaining_redemptions,omitzero"`
	// Capability names the capability the pair was requested through.
	Capability *CapabilityRef `json:"capability,omitzero"`
}

// CapabilityRef names a capability and the target it was requested for.
type CapabilityRef struct {
	Name   string `json:"name"`
	Target string `json:"target,omitempty"`
}

// CapabilityDescription describes a capability the agent can request: its
// name, description, the target a request names (OWNER/REPO or none) and
// the pairs it expands to.
type CapabilityDescription struct {
	Name                   string   `json:"name"`
	Description            string   `json:"description"`
	TargetFormat           string   `json:"target_format,omitempty"`
	Pairs                  []string `json:"pairs"`
	AvailabilityUnverified bool     `json:"availability_unverified,omitzero"`
}

// CapabilityAccess is the agent's access from one capability on one
// target: grants requested through it, or standing access covering it.
type CapabilityAccess struct {
	Name        string                 `json:"name"`
	Description string                 `json:"description,omitempty"`
	Target      string                 `json:"target,omitempty"`
	Standing    bool                   `json:"standing,omitempty"`
	Partial     bool                   `json:"partial,omitempty"`
	ExpiresAt   *time.Time             `json:"expires_at,omitzero"`
	Deadline    *time.Time             `json:"deadline,omitzero"`
	Pairs       []CapabilityAccessPair `json:"pairs"`
}

// CapabilityAccessPair is one pair of a capability and whether it is live.
type CapabilityAccessPair struct {
	Permission string `json:"permission"`
	Target     string `json:"target,omitempty"`
	Live       bool   `json:"live"`
	Standing   bool   `json:"standing,omitempty"`
	GrantID    string `json:"grant_id,omitempty"`
}

// RequestSubmission is the JSON response returned by POST /gw/v1/requests.
type RequestSubmission struct {
	Status      RequestState        `json:"status"`
	Pairs       []RequestPairResult `json:"pairs"`
	RequestID   string              `json:"request_id,omitempty"`
	PendingID   string              `json:"pending_id,omitempty"`
	ApprovalURL string              `json:"approval_url,omitempty"`
	// ExpiresAt is when a pending request expires undecided.
	ExpiresAt         time.Time `json:"expires_at,omitzero"`
	IntentID          string    `json:"intent_id,omitempty"`
	IntentLifetime    string    `json:"intent_lifetime,omitempty"`
	IntentMaxLifetime string    `json:"intent_max_lifetime,omitempty"`
	IntentRefresh     *bool     `json:"intent_refresh,omitzero"`
}

// RequestView describes a pending or recent terminal request returned by
// GET /gw/v1/requests, GET /gw/v1/requests/{id}, and GET /gw/v1/requests/pending/{id}.
type RequestView struct {
	RequestID         string              `json:"request_id"`
	IntentID          string              `json:"intent_id,omitempty"`
	PendingID         string              `json:"pending_id,omitempty"`
	PendingGeneration string              `json:"pending_generation,omitempty"`
	Status            RequestState        `json:"status"`
	ApprovalURL       string              `json:"approval_url,omitempty"`
	CreatedAt         time.Time           `json:"created_at"`
	ExpiresAt         time.Time           `json:"expires_at"`
	TerminalAt        *time.Time          `json:"terminal_at,omitzero"`
	TerminalReason    string              `json:"terminal_reason,omitempty"`
	Pairs             []RequestPairResult `json:"pairs"`
}

// ProtocolError indicates Bxtion sent an invalid response.
type ProtocolError struct {
	Problem string
}

func (e *ProtocolError) Error() string {
	return "invalid Bxtion response: " + e.Problem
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
	All      bool          `json:"all,omitzero"`
	GrantIDs []string      `json:"grant_ids,omitempty"`
	Pairs    []ReleasePair `json:"pairs,omitempty"`
}

// ReleaseResponse is the JSON response returned by POST /gw/v1/release.
type ReleaseResponse struct {
	ReleasedGrantIDs []string            `json:"released_grant_ids"`
	Remaining        []RequestPairResult `json:"remaining"`
}

// PermissionCapability describes one requestable permission in the catalog.
type PermissionCapability struct {
	Permission     string                        `json:"permission"`
	Description    string                        `json:"description"`
	TargetFormat   string                        `json:"target_format"`
	TargetKind     grantval.CapabilityTargetKind `json:"target_kind,omitempty"`
	TargetSyntax   string                        `json:"target_syntax,omitempty"`
	TargetNote     string                        `json:"target_note,omitempty"`
	TargetExamples []string                      `json:"target_examples,omitempty"`
	Label          string                        `json:"label,omitempty"`
	Dangerous      bool                          `json:"dangerous,omitempty"`
}

// RepoPolicyCapability describes configured GitHub repository constraints.
type RepoPolicyCapability struct {
	Repo         string   `json:"repo"`
	AllowedBases []string `json:"allowed_bases,omitempty"`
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
	SourceIPFromAgent bool     `json:"source_ip_from_agent"`
	AllowedRegions    []string `json:"allowed_regions,omitempty"`
	// Refused is set when Bxtion policy refuses this agent a request for
	// the template without a resource restriction.
	Refused bool `json:"refused,omitempty"`
	// AllowedTargets lists the resource-restricted targets
	// (<template>@<arn>) policy allows when it refuses the template
	// without a restriction.
	AllowedTargets []string `json:"allowed_targets,omitempty"`
}

// SecretCapability describes how a configured secret can be used.
type SecretCapability struct {
	Name         string   `json:"name"`
	Destinations []string `json:"destinations,omitempty"`
	Description  string   `json:"description,omitempty"`
	Upgrade      bool     `json:"upgrade,omitzero"`
	Raw          bool     `json:"raw,omitzero"`
}

// HetznerProjectCapability describes a configured Hetzner project.
type HetznerProjectCapability struct {
	Name           string   `json:"name"`
	Description    string   `json:"description,omitempty"`
	AgentLabelKeys []string `json:"agent_label_keys,omitempty"`
	ScopeLabelKeys []string `json:"scope_label_keys,omitempty"`
	// RefusedPermissions lists the permissions policy refuses this agent
	// on the whole project (target <project>).
	RefusedPermissions []string `json:"refused_permissions,omitempty"`
	// AllowedGrants lists the narrower grants policy allows on the project
	// as permission=target (label-restricted targets, DNS zones or
	// records); a target may hold patterns ('*') or <zone>.
	AllowedGrants []string `json:"allowed_grants,omitempty"`
	// Standing lists the project's standing access as gw add pairs.
	Standing []string `json:"standing,omitempty"`
}

// RuleSummary names an approval-free policy rule: a permission and its
// target pattern.
type RuleSummary struct {
	Permission string `json:"permission"`
	Target     string `json:"target,omitempty"`
}

// CommitIdentityCapability describes the author/committer identity used for Bxtion commit signing.
type CommitIdentityCapability struct {
	Name  string `json:"name"`
	Email string `json:"email"`
}

// LifetimesCapability describes Bxtion's grant lifetimes: the
// Bxtion-wide idle timeout (empty for grants fixed to the maximum) and
// maximum lifetime, and the rules that set their own. When several rules
// cover a pair, the smallest maximum applies with its rule's idle timeout.
type LifetimesCapability struct {
	Idle  string             `json:"idle,omitempty"`
	Max   string             `json:"max"`
	Rules []RuleLifetimeTerm `json:"rules,omitempty"`
}

// RuleLifetimeTerm is the idle timeout and maximum lifetime of grants
// under one credential rule that sets its own lifetimes.
type RuleLifetimeTerm struct {
	Permission string `json:"permission"`
	Target     string `json:"target,omitempty"`
	Idle       string `json:"idle,omitempty"`
	Max        string `json:"max"`
}

// AgentCapability describes operator-advertised agent connection settings.
type AgentCapability struct {
	HTTPSOrigin    string `json:"https_origin,omitempty"`
	SSHHost        string `json:"ssh_host,omitempty"`
	SSHPort        int    `json:"ssh_port,omitzero"`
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
	GatewayVersion           string                     `json:"gateway_version"`
	MinGWVersion             string                     `json:"min_gw_version"`
	PrincipalID              string                     `json:"principal_id"`
	Name                     string                     `json:"name"`
	Client                   string                     `json:"client"`
	EnrolledAt               time.Time                  `json:"enrolled_at"`
	NotBefore                time.Time                  `json:"not_before"`
	NotAfter                 time.Time                  `json:"not_after"`
	EnrollmentExpiresAt      time.Time                  `json:"enrollment_expires_at"`
	Permissions              []PermissionCapability     `json:"permissions"`
	GitHubScope              string                     `json:"github_scope"`
	RepoPolicies             []RepoPolicyCapability     `json:"repo_policies"`
	Boxes                    []BoxCapability            `json:"boxes"`
	AWSTemplates             []AWSTemplateCapability    `json:"aws_templates,omitempty"`
	Secrets                  []SecretCapability         `json:"secrets"`
	HetznerProjects          []HetznerProjectCapability `json:"hetzner_projects,omitempty"`
	Standing                 []RuleSummary              `json:"standing,omitempty"`
	Instant                  []RuleSummary              `json:"instant,omitempty"`
	SigningPublicKey         string                     `json:"signing_public_key,omitempty"`
	SignCommitRefused        bool                       `json:"sign_commit_refused,omitempty"`
	SignTagRefused           bool                       `json:"sign_tag_refused,omitempty"`
	SignCommitRequiresIntent bool                       `json:"sign_commit_requires_intent,omitempty"`
	SignTagRequiresIntent    bool                       `json:"sign_tag_requires_intent,omitempty"`
	HasAutoRules             bool                       `json:"has_auto_rules,omitempty"`
	CommitIdentity           *CommitIdentityCapability  `json:"commit_identity,omitzero"`
	Lifetimes                LifetimesCapability        `json:"lifetimes"`
	Agent                    *AgentCapability           `json:"agent,omitzero"`
	SSHCertificateLifetime   string                     `json:"ssh_certificate_lifetime,omitempty"`
	BranchPrefix             string                     `json:"branch_prefix,omitempty"`
	LiveGrants               []RequestPairResult        `json:"live_grants"`
	Cloudflare               *CloudflareCapability      `json:"cloudflare,omitzero"`
	Capabilities             []CapabilityDescription    `json:"capabilities"`
	CapabilityAccess         []CapabilityAccess         `json:"capability_access"`
}

func getCapabilities(ctx context.Context, client *http.Client, origin string) (CapabilitiesResponse, error) {
	var resp CapabilitiesResponse
	if err := doJSONRequest(ctx, client, http.MethodGet, origin+RouteCapabilities, "", nil, maxAuthenticatedResponseBytes, &resp); err != nil {
		return CapabilitiesResponse{}, err
	}
	return resp, nil
}

// GetCapabilities fetches GET /gw/v1/capabilities over the session's pinned
// mTLS connection and emits a <=3-day expiry warning in CallModeControl if
// within the warning window.
func (s *GatewaySession) GetCapabilities(ctx context.Context) (CapabilitiesResponse, error) {
	if err := s.requireInitialized(); err != nil {
		return CapabilitiesResponse{}, err
	}
	var caps CapabilitiesResponse
	if err := s.doJSONRequest(ctx, s.HTTPClient, http.MethodGet, s.Endpoint.Origin.Canonical+RouteCapabilities, nil, maxAuthenticatedResponseBytes, &caps); err != nil {
		return CapabilitiesResponse{}, err
	}
	if !caps.EnrollmentExpiresAt.IsZero() {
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
		return "", &RemoteAPIError{Status: http.StatusNotFound, Code: errcode.TopicNotFound}
	}
	targetURL, err := s.buildPathURL(RouteDocsPrefix+topic, nil)
	if err != nil {
		return "", err
	}
	return s.doTextGet(ctx, s.HTTPClient, targetURL, maxAuthenticatedResponseBytes)
}

// GatewayLog is Bxtion's log of the last 24 hours: JSON lines, oldest
// first.
type GatewayLog struct {
	Lines []byte
	// Truncated reports that Bxtion dropped the oldest lines of the
	// window to stay within its size limit.
	Truncated bool
}

// GetLogs sends GET /gw/v1/logs over pinned mTLS. It needs a gateway:logs
// grant.
func (s *GatewaySession) GetLogs(ctx context.Context) (GatewayLog, error) {
	if err := s.requireInitialized(); err != nil {
		return GatewayLog{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.Endpoint.Origin.Canonical+RouteLogs, nil)
	if err != nil {
		return GatewayLog{}, wrapTransportError("could not build Bxtion request", err)
	}
	req.Header.Set("Accept", "application/x-ndjson, application/json;q=0.9")
	client, err := s.logsHTTPClient()
	if err != nil {
		return GatewayLog{}, err
	}
	defer client.CloseIdleConnections()
	resp, err := s.doRequest(client, req)
	if err != nil {
		return GatewayLog{}, err
	}
	defer resp.Body.Close()
	raw, err := readBoundedGatewayResponse(resp, maxLogsResponseBytes)
	if err != nil {
		return GatewayLog{}, err
	}
	return GatewayLog{Lines: raw, Truncated: resp.Header.Get(enrollproto.LogsTruncatedHeader) == "true"}, nil
}

// SubmitRequest sends POST /gw/v1/requests over pinned mTLS. All pair and
// policy validation happens server-side.
func (s *GatewaySession) SubmitRequest(ctx context.Context, in RequestSubmissionInput) (RequestSubmission, error) {
	if err := s.requireInitialized(); err != nil {
		return RequestSubmission{}, err
	}
	var out RequestSubmission
	if err := s.doJSONRequest(ctx, s.HTTPClient, http.MethodPost, s.Endpoint.Origin.Canonical+RouteRequests, in, maxAuthenticatedResponseBytes, &out); err != nil {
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
	if err := s.doJSONRequest(ctx, s.HTTPClient, http.MethodPost, s.Endpoint.Origin.Canonical+RouteRequests, rawJSONBody(payload), maxAuthenticatedResponseBytes, &out); err != nil {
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
	if err := s.doJSONRequest(ctx, s.HTTPClient, http.MethodGet, targetURL, nil, maxAuthenticatedResponseBytes, &out); err != nil {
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
			return nil, errors.New("repeating pagination cursor from Bxtion")
		}
		seen[page.NextCursor] = struct{}{}
		cursor = page.NextCursor
	}
	return nil, errors.New("request listing from Bxtion exceeded maximum page limit")
}

// GetRequestStatus fetches GET /gw/v1/requests/{id} with an optional long-poll
// wait in seconds (0..60). When waitSeconds > 0, it uses a client deadline longer
// than the server's wait window.
func (s *GatewaySession) GetRequestStatus(ctx context.Context, requestID string, waitSeconds int) (RequestView, error) {
	return s.getStatusPath(ctx, RouteRequests, requestID, "", waitSeconds)
}

// GetPendingStatus fetches GET /gw/v1/requests/pending/{id} with an optional
// long-poll wait in seconds (0..60) for a pending approval unit generation.
func (s *GatewaySession) GetPendingStatus(ctx context.Context, pendingID, generation string, waitSeconds int) (RequestView, error) {
	return s.getStatusPath(ctx, RoutePendingRequests, pendingID, generation, waitSeconds)
}

func (s *GatewaySession) getStatusPath(ctx context.Context, baseRoute, id, generation string, waitSeconds int) (RequestView, error) {
	if err := s.requireInitialized(); err != nil {
		return RequestView{}, err
	}
	if baseRoute == RoutePendingRequests && id == "" {
		return RequestView{}, &ProtocolError{Problem: "pending request is missing pending_id"}
	}
	if !requestid.Valid(id) {
		return RequestView{}, &RemoteAPIError{Status: http.StatusNotFound, Code: errcode.RequestNotFound}
	}
	if waitSeconds < 0 {
		waitSeconds = 0
	}
	if waitSeconds > MaxWaitPollSeconds {
		waitSeconds = MaxWaitPollSeconds
	}

	q := make(url.Values)
	if baseRoute == RoutePendingRequests {
		if generation == "" {
			return RequestView{}, &ProtocolError{Problem: "pending request is missing pending_generation"}
		}
		q.Set("generation", generation)
	}
	client := s.HTTPClient
	if waitSeconds > 0 {
		q.Set("wait", strconv.Itoa(waitSeconds))
		var err error
		client, err = s.longPollHTTPClient(time.Duration(waitSeconds) * time.Second)
		if err != nil {
			return RequestView{}, err
		}
	}

	targetURL, err := s.buildPathURL(baseRoute+"/"+id, q)
	if err != nil {
		return RequestView{}, err
	}
	var out RequestView
	if err := s.doJSONRequest(ctx, client, http.MethodGet, targetURL, nil, maxAuthenticatedResponseBytes, &out); err != nil {
		return RequestView{}, err
	}
	if baseRoute == RoutePendingRequests && (out.PendingID != id || out.PendingGeneration != generation) {
		return RequestView{}, &ProtocolError{Problem: "status does not match the pending request"}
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
	outageInitBackoff    time.Duration
	outageMaxBackoff     time.Duration
	maxOutageBudget      time.Duration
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
		outageInitBackoff:    defaultOutageInitBackoff,
		outageMaxBackoff:     defaultOutageMaxBackoff,
		maxOutageBudget:      defaultMaxOutageBudget,
	}
}

// WaitRequestStatus repeatedly long-polls GET /gw/v1/requests/{id}?wait=N
// (with 1 <= N <= 60 seconds per call) until the request reaches a terminal
// state (approved, declined, expired, canceled) or ctx is canceled.
func (s *GatewaySession) WaitRequestStatus(ctx context.Context, requestID string, pollSeconds int) (RequestView, error) {
	return s.waitStatusWithPolicy(ctx, RouteRequests, requestID, "", pollSeconds, defaultWaitBackoffPolicy())
}

// WaitPendingStatus repeatedly long-polls GET /gw/v1/requests/pending/{id}
// (with 1 <= N <= 60 seconds per call) until the pending approval unit reaches a
// terminal state (approved, declined, expired, canceled) or ctx is canceled.
func (s *GatewaySession) WaitPendingStatus(ctx context.Context, pendingID, generation string, pollSeconds int) (RequestView, error) {
	return s.waitStatusWithPolicy(ctx, RoutePendingRequests, pendingID, generation, pollSeconds, defaultWaitBackoffPolicy())
}

func (s *GatewaySession) waitRequestStatusWithPolicy(ctx context.Context, requestID string, pollSeconds int, pol waitBackoffPolicy) (RequestView, error) {
	return s.waitStatusWithPolicy(ctx, RouteRequests, requestID, "", pollSeconds, pol)
}

func (s *GatewaySession) waitStatusWithPolicy(ctx context.Context, baseRoute, id, generation string, pollSeconds int, pol waitBackoffPolicy) (RequestView, error) {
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

	// An outage (Bxtion shutting down or unreachable) is retried
	// until outageDeadline, measured from its first failure: polls and
	// sleeps alike count against it.
	outageBackoff := pol.outageInitBackoff
	var outageDeadline time.Time
	var outageErr error

	for {
		if err := ctx.Err(); err != nil {
			return RequestView{}, err
		}
		callStart := time.Now()
		pollCtx, wait := ctx, pollSeconds
		cancelPoll := func() {}
		if !outageDeadline.IsZero() {
			// While Bxtion is out, ask without waiting and give up at
			// the deadline; a healthy answer resumes long polls.
			pollCtx, cancelPoll = context.WithDeadline(ctx, outageDeadline)
			wait = 0
		}
		view, err := s.getStatusPath(pollCtx, baseRoute, id, generation, wait)
		pollCutOff := !outageDeadline.IsZero() && errors.Is(pollCtx.Err(), context.DeadlineExceeded)
		cancelPoll()
		elapsed := time.Since(callStart)

		if err == nil {
			consecutiveConflicts = 0
			conflictBackoff = pol.conflictInitBackoff
			consecutiveRateLimits = 0
			rateLimitBackoff = pol.rateLimitInitBackoff
			rateLimitWaited = 0
			outageBackoff = pol.outageInitBackoff
			outageDeadline, outageErr = time.Time{}, nil

			if view.Status != RequestStatePending {
				return view, nil
			}
			// Guard against tight spin when a server returns 200 pending
			// immediately (e.g. near expiry deadline clamp or rapid wakeups).
			if elapsed < pol.minPollInterval {
				rapidPendingPolls++
				if pol.maxRapidPendingPolls > 0 && rapidPendingPolls > pol.maxRapidPendingPolls {
					return RequestView{}, errors.New("too many immediate pending responses from Bxtion")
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
		// A poll cut off at the outage deadline ends the retries with the
		// outage that started them: what it returned came from the
		// cut-off (the deadline, or whatever was in flight), not from a
		// Bxtion answering.
		if pollCutOff {
			return RequestView{}, outageErr
		}

		// a Bxtion instance that rejects the workspace's enrollment answered: it
		// is not an outage, and retrying cannot help.
		if errors.Is(err, ErrEnrollmentRejected) {
			return RequestView{}, err
		}

		// Bxtion stopping (shutting down, or its connection lost) may
		// be a restart: keep polling for a while, so the wait reports
		// what the restarted Bxtion says about the request.
		var transportErr *TransportError
		if errors.Is(err, ErrGatewayShuttingDown) || errors.As(err, &transportErr) {
			if outageDeadline.IsZero() {
				if outageBackoff <= 0 || pol.maxOutageBudget <= 0 {
					return RequestView{}, err
				}
				// The outage starts at the failure, not when the poll
				// began: a healthy long poll may have waited up to its
				// full duration before Bxtion went away.
				outageDeadline = time.Now().Add(pol.maxOutageBudget)
			}
			outageErr = err
			remaining := time.Until(outageDeadline)
			if remaining <= 0 {
				return RequestView{}, outageErr
			}
			if sErr := sleepContext(ctx, min(outageBackoff, remaining)); sErr != nil {
				return RequestView{}, sErr
			}
			outageBackoff = min(outageBackoff*2, pol.outageMaxBackoff)
			continue
		}
		outageBackoff, outageDeadline, outageErr = pol.outageInitBackoff, time.Time{}, nil

		var apiErr *RemoteAPIError
		if errors.As(err, &apiErr) {
			// Pending requests live in Bxtion's memory: one it no
			// longer knows, while gw waits on it, was lost when the
			// Bxtion restarted.
			if baseRoute == RoutePendingRequests && apiErr.Status == http.StatusNotFound && apiErr.Code == errcode.RequestNotFound {
				return RequestView{}, ErrPendingRequestLost
			}
			// An unrelated server config reload wakes active long-polls with
			// 409 access_changed; back off briefly and re-poll under the new version.
			if apiErr.Status == http.StatusConflict && apiErr.Code == errcode.AccessChanged && consecutiveConflicts < maxConsecutiveWaitConflicts {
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
				(apiErr.Code == errcode.LimitReached || apiErr.Code == errcode.RateLimited) &&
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

// ClearPendingResponse is the JSON response returned by DELETE /gw/v1/requests.
type ClearPendingResponse struct {
	CanceledRequestIDs []string `json:"canceled_request_ids"`
}

// ClearPending sends DELETE /gw/v1/requests over pinned mTLS to cancel the
// identity's pending request without touching active grants.
func (s *GatewaySession) ClearPending(ctx context.Context) (ClearPendingResponse, error) {
	if err := s.requireInitialized(); err != nil {
		return ClearPendingResponse{}, err
	}
	var out ClearPendingResponse
	if err := doJSONRequest(ctx, s.HTTPClient, http.MethodDelete, s.Endpoint.Origin.Canonical+RouteRequests, "", nil, maxAuthenticatedResponseBytes, &out); err != nil {
		return ClearPendingResponse{}, err
	}
	return out, nil
}

// Release sends POST /gw/v1/release over pinned mTLS.
func (s *GatewaySession) Release(ctx context.Context, in ReleaseInput) (ReleaseResponse, error) {
	if err := s.requireInitialized(); err != nil {
		return ReleaseResponse{}, err
	}
	var out ReleaseResponse
	if err := s.doJSONRequest(ctx, s.HTTPClient, http.MethodPost, s.Endpoint.Origin.Canonical+RouteRelease, in, maxAuthenticatedResponseBytes, &out); err != nil {
		return ReleaseResponse{}, err
	}
	return out, nil
}

func (s *GatewaySession) requireInitialized() error {
	if s == nil || s.HTTPClient == nil || s.Endpoint.Origin.Canonical == "" {
		return errors.New("the Bxtion session is not initialized")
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

func sanitizeStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	for i, v := range in {
		out[i] = SanitizeDisplayText(v)
	}
	return out
}

func copyStringSlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	copy(out, in)
	return out
}

func sanitizeDisplaySlice(in []string) []string {
	if in == nil {
		return nil
	}
	out := make([]string, len(in))
	for i, s := range in {
		out[i] = SanitizeDisplayText(s)
	}
	return out
}

func sanitizePairResult(p RequestPairResult) RequestPairResult {
	p.Permission = SanitizeDisplayText(p.Permission)
	p.RepoFullName = SanitizeDisplayText(p.RepoFullName)
	p.SourceIP = SanitizeDisplayText(p.SourceIP)
	p.SourceIPs = sanitizeStringSlice(p.SourceIPs)
	p.Lifetime = SanitizeDisplayText(p.Lifetime)
	p.AccessDuration = SanitizeDisplayText(p.AccessDuration)
	p.MaxLifetime = SanitizeDisplayText(p.MaxLifetime)
	p.Disposition = Disposition(SanitizeDisplayText(string(p.Disposition)))
	p.Outcome = PairOutcome(SanitizeDisplayText(string(p.Outcome)))
	p.GrantID = SanitizeDisplayText(p.GrantID)
	if p.Scope != nil {
		sc := sanitizeStringSlice(*p.Scope)
		p.Scope = &sc
	}
	return p
}

// SanitizeCapabilities returns a copy of caps with prose and metadata string
// fields passed through SanitizeDisplayText while preserving exact identifier
// names (allowed_bases, grant targets, and standing and instant rule targets) verbatim.
func SanitizeCapabilities(caps CapabilitiesResponse) CapabilitiesResponse {
	caps.GatewayVersion = SanitizeDisplayText(caps.GatewayVersion)
	caps.MinGWVersion = SanitizeDisplayText(caps.MinGWVersion)
	caps.PrincipalID = SanitizeDisplayText(caps.PrincipalID)
	caps.Name = SanitizeDisplayText(caps.Name)
	caps.Client = SanitizeDisplayText(caps.Client)
	caps.GitHubScope = SanitizeDisplayText(caps.GitHubScope)
	caps.SigningPublicKey = SanitizeDisplayText(caps.SigningPublicKey)
	caps.SSHCertificateLifetime = SanitizeDisplayText(caps.SSHCertificateLifetime)
	caps.BranchPrefix = SanitizeDisplayText(caps.BranchPrefix)
	caps.Standing = sanitizeRuleSummaries(caps.Standing)
	caps.Instant = sanitizeRuleSummaries(caps.Instant)

	caps.Lifetimes.Idle = SanitizeDisplayText(caps.Lifetimes.Idle)
	caps.Lifetimes.Max = SanitizeDisplayText(caps.Lifetimes.Max)
	if caps.Lifetimes.Rules != nil {
		rules := make([]RuleLifetimeTerm, len(caps.Lifetimes.Rules))
		for i, r := range caps.Lifetimes.Rules {
			rules[i] = RuleLifetimeTerm{
				Permission: SanitizeDisplayText(r.Permission), Target: r.Target,
				Idle: SanitizeDisplayText(r.Idle), Max: SanitizeDisplayText(r.Max),
			}
		}
		caps.Lifetimes.Rules = rules
	}

	if caps.CommitIdentity != nil {
		ci := *caps.CommitIdentity
		ci.Name = SanitizeDisplayText(ci.Name)
		ci.Email = SanitizeDisplayText(ci.Email)
		caps.CommitIdentity = &ci
	}
	if caps.Agent != nil {
		ag := *caps.Agent
		ag.HTTPSOrigin = SanitizeDisplayText(ag.HTTPSOrigin)
		ag.SSHHost = SanitizeDisplayText(ag.SSHHost)
		ag.KnownHostsPath = SanitizeDisplayText(ag.KnownHostsPath)
		caps.Agent = &ag
	}
	if caps.Permissions != nil {
		perms := make([]PermissionCapability, len(caps.Permissions))
		for i, p := range caps.Permissions {
			perms[i] = PermissionCapability{
				Permission:     SanitizeDisplayText(p.Permission),
				Description:    SanitizeDisplayText(p.Description),
				TargetFormat:   SanitizeDisplayText(p.TargetFormat),
				TargetKind:     grantval.CapabilityTargetKind(SanitizeDisplayText(string(p.TargetKind))),
				TargetSyntax:   SanitizeDisplayText(p.TargetSyntax),
				TargetNote:     SanitizeDisplayText(p.TargetNote),
				TargetExamples: sanitizeDisplaySlice(p.TargetExamples),
				Label:          SanitizeDisplayText(p.Label),
				Dangerous:      p.Dangerous,
			}
		}
		caps.Permissions = perms
	}
	if caps.RepoPolicies != nil {
		rps := make([]RepoPolicyCapability, len(caps.RepoPolicies))
		for i, rp := range caps.RepoPolicies {
			rps[i] = RepoPolicyCapability{
				Repo:         rp.Repo,
				AllowedBases: copyStringSlice(rp.AllowedBases),
			}
		}
		caps.RepoPolicies = rps
	}
	if caps.Boxes != nil {
		boxes := make([]BoxCapability, len(caps.Boxes))
		for i, b := range caps.Boxes {
			boxes[i] = BoxCapability{
				Name:        SanitizeDisplayText(b.Name),
				Host:        SanitizeDisplayText(b.Host),
				Accounts:    sanitizeStringSlice(b.Accounts),
				Description: SanitizeDisplayText(b.Description),
			}
		}
		caps.Boxes = boxes
	}
	if caps.AWSTemplates != nil {
		tmpls := make([]AWSTemplateCapability, len(caps.AWSTemplates))
		for i, t := range caps.AWSTemplates {
			tmpls[i] = AWSTemplateCapability{
				Name:              SanitizeDisplayText(t.Name),
				Description:       SanitizeDisplayText(t.Description),
				SourceIPs:         sanitizeStringSlice(t.SourceIPs),
				SourceIPFromAgent: t.SourceIPFromAgent,
				AllowedRegions:    sanitizeStringSlice(t.AllowedRegions),
				Refused:           t.Refused,
				AllowedTargets:    sanitizeStringSlice(t.AllowedTargets),
			}
		}
		caps.AWSTemplates = tmpls
	}
	if caps.Secrets != nil {
		secs := make([]SecretCapability, len(caps.Secrets))
		for i, sec := range caps.Secrets {
			secs[i] = SecretCapability{
				Name:         SanitizeDisplayText(sec.Name),
				Destinations: sanitizeStringSlice(sec.Destinations),
				Description:  SanitizeDisplayText(sec.Description),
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
				Name:               SanitizeDisplayText(hp.Name),
				Description:        SanitizeDisplayText(hp.Description),
				AgentLabelKeys:     sanitizeStringSlice(hp.AgentLabelKeys),
				ScopeLabelKeys:     sanitizeStringSlice(hp.ScopeLabelKeys),
				RefusedPermissions: sanitizeStringSlice(hp.RefusedPermissions),
				AllowedGrants:      sanitizeStringSlice(hp.AllowedGrants),
				Standing:           copyStringSlice(hp.Standing),
			}
		}
		caps.HetznerProjects = hps
	}
	if caps.Cloudflare != nil {
		cf := CloudflareCapability{
			Destination: SanitizeDisplayText(caps.Cloudflare.Destination),
			APIBaseURL:  SanitizeDisplayText(caps.Cloudflare.APIBaseURL),
		}
		if caps.Cloudflare.Scopes != nil {
			cf.Scopes = make([]CloudflareScopeCapability, len(caps.Cloudflare.Scopes))
			for i, sc := range caps.Cloudflare.Scopes {
				cf.Scopes[i] = CloudflareScopeCapability{
					Name:        SanitizeDisplayText(sc.Name),
					Description: SanitizeDisplayText(sc.Description),
				}
			}
		}
		caps.Cloudflare = &cf
	}
	if caps.LiveGrants != nil {
		lgs := make([]RequestPairResult, len(caps.LiveGrants))
		for i, g := range caps.LiveGrants {
			lgs[i] = sanitizePairResult(g)
		}
		caps.LiveGrants = lgs
	}
	return caps
}

// sanitizeRuleSummaries sanitizes permission names and keeps targets verbatim
// for escaping at render time, like grant targets.
func sanitizeRuleSummaries(rules []RuleSummary) []RuleSummary {
	if rules == nil {
		return nil
	}
	out := make([]RuleSummary, len(rules))
	for i, r := range rules {
		out[i] = RuleSummary{Permission: SanitizeDisplayText(r.Permission), Target: r.Target}
	}
	return out
}
