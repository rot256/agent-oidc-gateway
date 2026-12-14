package gwclient

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

// defaultControlTimeout bounds an ordinary control-plane exchange. It is a
// variable so tests can shorten it.
var defaultControlTimeout = 30 * time.Second

const (
	maxControlResponseBytes = 256 << 10
	renewAgeThreshold       = 24 * time.Hour
	renewRemainingThreshold = 24 * time.Hour
	enrollmentWarnThreshold = 3 * 24 * time.Hour
)

// CallMode controls whether advisory renewal failures and <=3-day enrollment
// expiry warnings are emitted.
type CallMode int

const (
	// CallModeControl is for gw's own control verbs (request, status, release,
	// caps, docs, tokenize) already using an enrolled identity.
	CallModeControl CallMode = iota
	// CallModeWrapper is for named tool wrappers, gw run, and protocol helpers.
	// Advisory renewal failures continue silently and enrollment expiry warnings
	// are never printed.
	CallModeWrapper
)

// GrantNeed names a missing grant returned by the gateway when safe to
// disclose. SourceIP is set for an AWS grant bound to a source address,
// MaxRedemptions for a raw secret's redemption budget. Refused is set when
// gateway policy refuses a request for the pair, so the agent must ask the
// human; Alternative is then an allowed pair serving the same purpose, if
// there is one. Standing is set on an alternative that standing access
// covers, so the agent uses it without gw add.
type GrantNeed struct {
	Permission     string     `json:"permission"`
	Target         string     `json:"target"`
	Capability     bool       `json:"capability,omitzero"`
	SourceIP       string     `json:"source_ip,omitempty"`
	MaxRedemptions int        `json:"max_redemptions,omitzero"`
	Refused        bool       `json:"refused,omitzero"`
	Standing       bool       `json:"standing,omitzero"`
	Alternative    *GrantNeed `json:"alternative,omitempty"`
}

// ErrCertificateExpired indicates the local enrolled client certificate is
// expired or outside its validity window.
var ErrCertificateExpired = errors.New("client certificate expired")

// ErrCertificateNotYetValid indicates the local enrolled client certificate's
// NotBefore is in the future.
var ErrCertificateNotYetValid = errors.New("client certificate is not valid")

// ReplaceReason says why gw init needs --replace.
type ReplaceReason int

const (
	// ReplaceOtherOrigin: the workspace is enrolled with another gateway.
	ReplaceOtherOrigin ReplaceReason = iota + 1
	// ReplaceParentDirectory: the workspace holding the enrollment to
	// replace was found in a parent directory, not in GW_DIR or the
	// current directory.
	ReplaceParentDirectory
)

// ReplaceRequiredError reports a workspace gw init does not change unless
// asked to with --replace.
type ReplaceRequiredError struct {
	Reason    ReplaceReason
	Workspace string // the workspace directory
	Origin    string // ReplaceOtherOrigin: the gateway it is enrolled with
	Name      string // ReplaceOtherOrigin: its agent name
}

func (e *ReplaceRequiredError) Error() string {
	if e.Reason == ReplaceOtherOrigin {
		return fmt.Sprintf("workspace %s is enrolled with another gateway (%s) as %s; gw init does not replace it unless you run \"gw init --replace\". To keep it, set %s to a separate directory for this gateway",
			SanitizeDisplayText(e.Workspace), SanitizeDisplayText(e.Origin), SanitizeDisplayText(e.Name), EnvDir)
	}
	return fmt.Sprintf("the gw workspace %s is in a parent directory, not in %s or the current directory; gw init does not replace its enrollment unless you run \"gw init --replace\". To enroll this directory on its own, set %s to a directory for it",
		SanitizeDisplayText(e.Workspace), EnvDir, EnvDir)
}

// ErrGatewayLocked is matched by errors.Is when the gateway responds with
// HTTP 503 and error code "locked".
var ErrGatewayLocked = errors.New("the gateway is locked; an operator must unlock it before agents can use it")

// ErrGatewayShuttingDown is matched by errors.Is when the gateway responds with
// HTTP 503 and error code "shutting_down".
var ErrGatewayShuttingDown = errors.New("the gateway is shutting down")

// ErrOriginMismatch indicates the workspace is enrolled for a different gateway
// origin than GW_ORIGIN.
var ErrOriginMismatch = errors.New("workspace origin mismatch")

type originMismatchError struct {
	enrolled   string
	configured string
}

func (e *originMismatchError) Error() string {
	return fmt.Sprintf("workspace is enrolled for %s, not %s; run \"gw init\" to re-enroll or set %s", e.enrolled, e.configured, EnvDir)
}

func (e *originMismatchError) Unwrap() error            { return ErrOriginMismatch }
func (e *originMismatchError) hasRemediationHint() bool { return true }

// remediationHinted is implemented by errors that declare structurally whether
// their message already carries an actionable remediation hint.
type remediationHinted interface {
	hasRemediationHint() bool
}

type hintedError struct {
	err error
}

func (e *hintedError) Error() string            { return e.err.Error() }
func (e *hintedError) Unwrap() error            { return e.err }
func (e *hintedError) hasRemediationHint() bool { return true }

func withHint(err error) error {
	if err == nil {
		return nil
	}
	return &hintedError{err: err}
}

func hasRemediationHint(err error) bool {
	var h remediationHinted
	if errors.As(err, &h) && h.hasRemediationHint() {
		return true
	}
	return errors.Is(err, ErrWorkspaceNotFound) ||
		errors.Is(err, ErrNotEnrolled) ||
		errors.Is(err, ErrGenerationRetired) ||
		errors.Is(err, ErrGatewayLocked)
}

// RemoteAPIError represents a structured JSON error returned by the gateway
// over a verified pinned HTTPS connection.
type RemoteAPIError struct {
	Status       int
	Code         string
	RetryAfter   int
	minGWVersion string
	Pairs        []PairIssue
	Need         []GrantNeed
	// ProjectTitle and ItemURL describe a project_not_found refusal: the
	// title that matched no project and the issue or pull request being
	// edited, if any.
	ProjectTitle string
	ItemURL      string
	// policyMessage is the gateway's explanation of a permission_denied
	// refusal: what to do instead, or to ask the human.
	policyMessage string
	// targetMessage is the gateway's explanation of an invalid_target
	// refusal: why the named target does not fit the permission.
	targetMessage        string
	awsCandidates        []AWSSelection
	awsOmittedCandidates int
}

// ErrPendingRequestGone indicates that a selected pending request is no longer available.
var ErrPendingRequestGone = errors.New("this pending request is no longer available; run \"gw wait\" to check the latest request")

// ErrPendingRequestLost indicates that the gateway no longer knows the
// pending request gw was waiting on: pending requests do not survive a
// gateway restart.
var ErrPendingRequestLost = errors.New("the gateway no longer has this request: pending requests do not survive a gateway restart; run \"gw add\" again")

func (e *RemoteAPIError) isPendingRequestGone() bool {
	return e != nil && e.Status == http.StatusGone && e.Code == codePendingRequestGone
}

func (e *RemoteAPIError) isLocked() bool {
	return e != nil && e.Status == http.StatusServiceUnavailable && e.Code == codeLocked
}

// invalidTarget reports whether the gateway refused the target as not
// fitting the permission (HTTP 400 "invalid_target"), with its explanation.
func (e *RemoteAPIError) invalidTarget() (string, bool) {
	if e == nil || e.Status != http.StatusBadRequest || e.Code != codeInvalidTarget {
		return "", false
	}
	return e.targetMessage, true
}

func (e *RemoteAPIError) isShuttingDown() bool {
	return e != nil && e.Status == http.StatusServiceUnavailable && e.Code == "shutting_down"
}

// Error formats a safe diagnostic mapped from Status and Code without echoing
// untrusted remote message bodies. Unknown gateway codes are still shown
// (sanitized and bounded) so operators and agents can identify them.
func (e *RemoteAPIError) Error() string {
	if e == nil {
		return ""
	}
	if e.isPendingRequestGone() {
		return ErrPendingRequestGone.Error()
	}
	if e.isLocked() {
		return ErrGatewayLocked.Error()
	}
	if e.Status == http.StatusUpgradeRequired {
		if e.minGWVersion != "" {
			return fmt.Sprintf("gw %s is too old. Upgrade gw to %s or later.", buildinfo.Version, e.minGWVersion)
		}
		return fmt.Sprintf("gateway rejected gw %s. Upgrade gw.", buildinfo.Version)
	}
	if desc, _, ok := safeRemoteErrorInfo(e.Status, e.Code); ok {
		if e.policyMessage != "" {
			return fmt.Sprintf("gateway error (%d %s): %s: %s", e.Status, e.Code, desc, e.policyMessage)
		}
		return fmt.Sprintf("gateway error (%d %s): %s", e.Status, e.Code, desc)
	}
	if code := SanitizeDisplayText(strings.TrimSpace(e.Code)); code != "" {
		if len(code) > 64 {
			code = code[:64]
		}
		return fmt.Sprintf("gateway error (%d %s)", e.Status, code)
	}
	return fmt.Sprintf("gateway error (HTTP %d)", e.Status)
}

func (e *RemoteAPIError) hasRemediationHint() bool {
	if e == nil {
		return false
	}
	if e.isLocked() || e.Status == http.StatusUpgradeRequired {
		return true
	}
	_, hasHint, ok := safeRemoteErrorInfo(e.Status, e.Code)
	return ok && (hasHint || e.grantHint() != "")
}

// Unwrap exposes ErrPendingRequestGone when the pending request a wait was
// bound to has been replaced or removed, ErrGatewayLocked for HTTP 503
// "locked" responses, ErrGatewayShuttingDown for HTTP 503 "shutting_down"
// responses, and agentpki.ErrInvalidSlug for HTTP 400 "invalid_slug"
// responses.
func (e *RemoteAPIError) Unwrap() error {
	if e == nil {
		return nil
	}
	if e.isPendingRequestGone() {
		return ErrPendingRequestGone
	}
	if e.isLocked() {
		return ErrGatewayLocked
	}
	if e.isShuttingDown() {
		return ErrGatewayShuttingDown
	}
	if e.Status == http.StatusBadRequest && e.Code == "invalid_slug" {
		return agentpki.ErrInvalidSlug
	}
	return nil
}

// remoteErrorInfo describes one gateway error code gw explains.
type remoteErrorInfo struct {
	status  int
	code    string
	desc    string
	hasHint bool
}

// remoteErrors lists the gateway error codes gw recognizes, with the
// diagnostic it prints for each. The agent skill drift test checks every
// code against skill/ (see RemoteErrorCodes).
var remoteErrors = []remoteErrorInfo{
	{http.StatusUnauthorized, "unauthorized", "authentication required or bootstrap token rejected", false},
	{http.StatusUnauthorized, "certificate_expired", "client certificate expired; run \"gw init\" to enroll a new identity", true},
	{http.StatusUnauthorized, "issuer_changed", "client certificate issuer changed; run \"gw init\" to re-enroll", true},
	{http.StatusUnauthorized, "certificate_invalid", "client certificate does not match active enrollment", false},
	{http.StatusForbidden, "client_disabled", "enrollment is disabled; run \"gw init\" to enroll a new identity", true},
	{http.StatusForbidden, "enrollment_expired", "enrollment has expired; run \"gw init\" to enroll a new identity", true},
	{http.StatusForbidden, "identity_inactive", "this identity no longer has active access", false},
	{http.StatusForbidden, "permission_denied", "request denied by gateway policy", false},
	{http.StatusForbidden, "grant_missing", "a matching grant is required", false},
	{http.StatusForbidden, "cutoff_active", "gateway clock has not passed client cutoff", false},
	{http.StatusBadRequest, "invalid_input", "invalid operation input", false},
	{http.StatusBadRequest, "label_not_found", "a supplied label does not exist in this repository", false},
	{http.StatusNotFound, "project_owner_unknown", "the project owner is neither a user nor an organization the gateway's GitHub credential can see", false},
	{http.StatusNotFound, "project_resource_not_found", "the URL names no issue or pull request the gateway's GitHub credential can see", false},
	{http.StatusNotFound, "project_item_not_found", "the item ID names no project item GitHub can resolve", false},
	{http.StatusNotFound, "project_draft_not_found", "the draft issue ID names no draft issue GitHub can resolve", false},
	{http.StatusNotFound, "project_id_not_found", "the project ID names no project GitHub can resolve", false},
	{http.StatusNotFound, "org_project_not_found", "the organization has no project with this number, or none the gateway's GitHub credential can see", false},
	{http.StatusNotFound, "user_project_not_found", "the user has no project with this number, or none the gateway's GitHub credential can see", false},
	{http.StatusBadRequest, "project_not_found", "a project title matches no open project linked to the repository or owned by its organization", false},
	{http.StatusBadRequest, "upstream_rejected", "GitHub rejected the request; check the target and supplied fields", true},
	{http.StatusUnprocessableEntity, "upstream_rejected", "GitHub rejected the request; check the target and supplied fields", true},
	{http.StatusBadRequest, "origin_mismatch", "request origin does not match gateway origin", false},
	{http.StatusBadRequest, "invalid_slug", "invalid workspace slug (" + agentpki.SlugFormatHint + ")", false},
	{http.StatusBadRequest, "invalid_csr", "invalid enrollment CSR", false},
	{http.StatusBadRequest, "invalid_json", "invalid JSON request body", false},
	{http.StatusBadRequest, "invalid_query", "invalid request query parameters", false},
	{http.StatusBadRequest, "invalid_request", "invalid request parameters", false},
	{http.StatusBadRequest, "invalid_pairs", "one or more pairs in the request are invalid", false},
	{http.StatusBadRequest, "too_many_pairs", "too many pairs in batch (maximum 128)", false},
	{http.StatusBadRequest, "invalid_public_key", "gateway rejected the SSH public key", false},
	{http.StatusNotFound, "not_found", "gateway route not found", false},
	{http.StatusNotFound, "ssh_not_configured", "SSH is not configured on this gateway", false},
	{http.StatusNotFound, "github_not_configured", "GitHub is not configured on this gateway", false},
	{http.StatusNotFound, "repository_moved", "GitHub reports that the repository was renamed or transferred; use its current name", true},
	{http.StatusNotFound, "issue_transferred", "GitHub reports that the issue was transferred to another repository", false},
	{http.StatusNotFound, "topic_not_found", "documentation topic not found; run \"gw docs\" for overview", true},
	{http.StatusNotFound, "request_not_found", "request not found", false},
	{http.StatusNotFound, "grant_not_found", "no live grant matches the specified ID", false},
	{http.StatusNotFound, "stored_missing", "no stored secret matches this reference", false},
	{http.StatusMethodNotAllowed, "method_not_allowed", "HTTP method not allowed", false},
	{http.StatusConflict, "issuer_mismatch", "gateway client issuer changed during enrollment; retry \"gw init\"", true},
	{http.StatusConflict, "config_changed", "gateway configuration changed during request; retry", true},
	{http.StatusConflict, "access_changed", "access changed during the request; retry", true},
	{http.StatusConflict, "quota_exceeded", "gateway name allocation quota exceeded; reuse a stable slug with \"gw init --name <slug>\" or wait for old enrollments to expire", true},
	{http.StatusConflict, "lifetime_slug_quota_exceeded", "client lifetime workspace slug cap reached; reuse an existing slug with \"gw init --name <slug>\"", true},
	{http.StatusConflict, "head_changed", "pull request head changed; review the current tip before merging", true},
	{http.StatusConflict, "base_changed", "pull request base branch changed before merging; retry after checking the target branch", true},
	{http.StatusConflict, "merge_queue", "pull request uses a merge queue; merge it on GitHub", true},
	{http.StatusConflict, "merge_refused", "GitHub refused to merge this pull request", false},
	{http.StatusNotFound, "repo_not_found", "GitHub repository not found, or the gateway's GitHub credential cannot access it; check OWNER/REPO", true},
	{http.StatusConflict, "repository_identity_changed", "the repository is no longer the one the grant was approved for (deleted and recreated, or another repository took its name); remove the grant with \"gw rm\" and request it again with \"gw add\"", true},
	{http.StatusConflict, "pending_repository_identity_changed", "the repository is no longer the one the pending request named (deleted and recreated, or another repository took its name); clear the pending request with \"gw clear\" and run \"gw add\" again", true},
	{http.StatusConflict, "workflow_ambiguous", "more than one workflow matches; use its ID or file name", true},
	{http.StatusConflict, "pr_closed", "the pull request is closed", false},
	{http.StatusConflict, "pr_revision_changed", "the pull request changed while loading the result; retry the request", true},
	{http.StatusConflict, "issues_disabled", "issues are disabled for this repository", false},
	{http.StatusConflict, "run_in_progress", "workflow run is still in progress; logs will be available when it is complete", true},
	{http.StatusConflict, "job_in_progress", "workflow job is still in progress; logs will be available when it is complete", true},
	{http.StatusForbidden, "upstream_forbidden", "GitHub refused the request; the gateway's GitHub credential may lack the permission, GitHub may not allow this action on the target, or GitHub may be applying a secondary rate limit; retrying immediately will not help", false},
	{http.StatusGone, "upstream_gone", "GitHub no longer has these logs, for example because they are past their retention period", false},
	{http.StatusUnprocessableEntity, "too_many_job_logs", "more than 25 jobs need their logs downloaded one by one; select one job with --job", true},
	{http.StatusRequestEntityTooLarge, "body_too_large", "request body exceeds size limit", false},
	{http.StatusRequestEntityTooLarge, "value_too_large", "secret exceeds 64 KiB limit", false},
	{http.StatusTooManyRequests, "tokenize_limit", "this identity already has 64 stored secrets; delete unused secrets with \"gw tokenize --delete\" and try again", true},
	{http.StatusTooManyRequests, "tokenize_capacity", "gateway stored secret memory limit reached; delete unused secrets with \"gw tokenize --delete\" and try again", true},
	{http.StatusTooManyRequests, "rate_limited", "rate limit exceeded; retry later", true},
	{http.StatusTooManyRequests, "limit_reached", "gateway limit reached for this identity or client; retry or release unused access", true},
	{http.StatusBadGateway, "upstream_unavailable", "gateway could not verify target with upstream service; retry", true},
	{http.StatusBadGateway, "request_interrupted", "gateway could not finish checking this request; retry", true},
	{http.StatusBadGateway, "labels_refused", "GitHub did not accept the requested issue labels", false},
	{http.StatusBadGateway, "checks_forbidden", "GitHub does not let the gateway's credential read checks; it needs Checks and Commit statuses read access", false},
	{http.StatusBadGateway, "result_too_large", "complete GitHub result exceeds the gateway limit", false},
	{http.StatusServiceUnavailable, "shutting_down", "gateway is shutting down", false},
	{http.StatusServiceUnavailable, "store_fenced", "gateway namespace store is fenced pending operator verification", false},
	{http.StatusServiceUnavailable, "store_unavailable", "gateway namespace store is unavailable", false},
	{http.StatusServiceUnavailable, "issuer_unavailable", "gateway client issuer is unavailable", false},
	{http.StatusServiceUnavailable, "clock_not_advanced", "gateway clock is not ready for enrollment", false},
	{http.StatusServiceUnavailable, "certificate_expired", "gateway could not publish a valid certificate; retry", true},
	{http.StatusInternalServerError, "internal_error", "gateway could not complete the request", false},
	{http.StatusInternalServerError, "invalid_raw_value", "the raw secret cannot be delivered as an environment value", false},
}

// Gateway error codes gw handles where they occur rather than through
// remoteErrors.
const (
	codePendingRequestGone = "pending_request_gone"
	codeLocked             = "locked"
	codeRawSizeLimit       = "raw_size_limit"
	codeStoredMissing      = "stored_missing"
	codeGrantExpiring      = "grant_expiring"
	codeBearerLimit        = "bearer_limit"
	codeAWSTargetRequired  = "aws_target_required"
	codeAWSPolicyTooLarge  = "aws_policy_too_large"
	codeSourceIPRequired   = "source_ip_required"
	codeInvalidTarget      = "invalid_target"
)

// RemoteErrorCodes returns every gateway error code gw recognizes, in table
// order followed by the codes handled where they occur.
func RemoteErrorCodes() []string {
	var codes []string
	for _, e := range remoteErrors {
		if !slices.Contains(codes, e.code) {
			codes = append(codes, e.code)
		}
	}
	return append(codes, codePendingRequestGone, codeLocked, codeRawSizeLimit, codeGrantExpiring, codeBearerLimit,
		codeAWSTargetRequired, codeAWSPolicyTooLarge, codeInvalidTarget)
}

func safeRemoteErrorInfo(status int, code string) (desc string, hasHint bool, ok bool) {
	for _, e := range remoteErrors {
		if e.status == status && e.code == code {
			return e.desc, e.hasHint, true
		}
	}
	return "", false, false
}

type apiErrorEnvelope struct {
	Error struct {
		Code                 string          `json:"code"`
		Message              string          `json:"message"`
		Pairs                []PairIssue     `json:"pairs"`
		Need                 []GrantNeed     `json:"need"`
		AWSCandidates        json.RawMessage `json:"candidates"`
		AWSOmittedCandidates int             `json:"omitted_candidates"`
		ProjectTitle         string          `json:"project_title"`
		ItemURL              string          `json:"item_url"`
	} `json:"error"`
}

// InitOptions configures Init (gw init [--name <slug>]).
type InitOptions struct {
	Cwd      string
	Slug     string // optional; defaults to normalized workspace basename
	Getenv   GetenvFunc
	Now      func() time.Time
	Warnings io.Writer // optional destination for cleanup warnings
	// Replace allows replacing an enrollment with another gateway, or one
	// in a workspace found in a parent directory rather than in GW_DIR or
	// the current directory (gw init --replace).
	Replace bool
}

// InitResult reports the public metadata of a completed enrollment.
type InitResult struct {
	WorkspacePath       string
	Generation          string
	Origin              string
	Name                string
	Client              string
	PrincipalID         string
	NotBefore           time.Time
	NotAfter            time.Time
	EnrollmentExpiresAt time.Time
	Replaced            bool
	// Unchanged reports that the workspace was already validly enrolled
	// with this gateway; nothing was changed.
	Unchanged bool
}

// SessionOptions configures OpenGatewaySession.
type SessionOptions struct {
	Cwd                string
	Mode               CallMode
	ExpectedGeneration string // optional; when set, fails if workspace current != ExpectedGeneration
	Getenv             GetenvFunc
	Now                func() time.Time
	Warnings           io.Writer // stderr for CallModeControl warnings only
	// DetectSourceIP finds the public source IP that standing AWS access
	// binds credentials to; nil uses PublicIPv4.
	DetectSourceIP func(context.Context, GetenvFunc) (string, error)
	checkWorkspace func(*Workspace) error
}

// GatewaySession holds an authenticated pinned mTLS client and validated
// workspace state for one short-lived gw invocation.
type GatewaySession struct {
	Workspace   *Workspace
	Generation  *LoadedGeneration
	Endpoint    EndpointConfig
	HTTPClient  *http.Client
	Renewed     bool
	nowFn       func() time.Time
	renewPosted bool

	genMu        sync.RWMutex
	mode         CallMode
	warnings     io.Writer
	warnMu       sync.Mutex
	warnedExpiry bool

	pollMu      sync.Mutex
	pollClients map[time.Duration]*http.Client
}

func (s *GatewaySession) generation() *LoadedGeneration {
	if s == nil {
		return nil
	}
	s.genMu.RLock()
	g := s.Generation
	s.genMu.RUnlock()
	return g
}

// Close releases pooled idle connections and the workspace directory fd.
func (s *GatewaySession) Close() error {
	if s == nil {
		return nil
	}
	if s.HTTPClient != nil {
		s.HTTPClient.CloseIdleConnections()
	}
	s.pollMu.Lock()
	for _, c := range s.pollClients {
		c.CloseIdleConnections()
	}
	s.pollClients = nil
	s.pollMu.Unlock()
	if s.Workspace != nil {
		return s.Workspace.Close()
	}
	return nil
}

func (s *GatewaySession) longPollHTTPClient(waitDur time.Duration) (*http.Client, error) {
	gen := s.generation()
	if gen == nil {
		return nil, errors.New("session generation is not loaded")
	}
	s.pollMu.Lock()
	defer s.pollMu.Unlock()
	if c := s.pollClients[waitDur]; c != nil {
		return c, nil
	}
	certCopy := gen.ClientTLSCert
	c, err := newSessionMTLSClient(
		s.Endpoint,
		&certCopy,
		s.nowFn,
		tlsutil.PinnedHTTPClientOptions{
			ResponseHeaderTimeout: waitDur + 15*time.Second,
			RequestTimeout:        waitDur + 20*time.Second,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("create pinned long-poll mTLS client: %w", err)
	}
	if s.pollClients == nil {
		s.pollClients = make(map[time.Duration]*http.Client)
	}
	s.pollClients[waitDur] = c
	return c, nil
}

// logsHTTPClient returns a client for GET /gw/v1/logs. The response can be
// 32 MiB, so the whole exchange may take up to the gateway's
// enrollproto.LogsTransferTimeout rather than the usual control timeout;
// the response headers must still arrive within the control timeout.
func (s *GatewaySession) logsHTTPClient() (*http.Client, error) {
	gen := s.generation()
	if gen == nil {
		return nil, errors.New("session generation is not loaded")
	}
	certCopy := gen.ClientTLSCert
	c, err := newSessionMTLSClient(s.Endpoint, &certCopy, s.nowFn, tlsutil.PinnedHTTPClientOptions{
		ResponseHeaderTimeout: defaultControlTimeout,
		RequestTimeout:        enrollproto.LogsTransferTimeout + defaultControlTimeout,
	})
	if err != nil {
		return nil, fmt.Errorf("create pinned logs mTLS client: %w", err)
	}
	return c, nil
}

func (s *GatewaySession) observeResponse(resp *http.Response) {
	if s == nil || resp == nil {
		return
	}
	raw := strings.TrimSpace(resp.Header.Get(enrollproto.EnrollmentExpiresHeader))
	if raw == "" {
		return
	}
	if exp, err := time.Parse(time.RFC3339Nano, raw); err == nil {
		s.maybeEmitExpiryWarning(exp.UTC())
	}
}

func (s *GatewaySession) maybeEmitExpiryWarning(exp time.Time) {
	if s == nil || s.mode != CallModeControl || s.warnings == nil || exp.IsZero() {
		return
	}
	s.warnMu.Lock()
	defer s.warnMu.Unlock()
	if s.warnedExpiry {
		return
	}
	if emitEnrollmentExpiryWarning(s.warnings, exp, s.now()) {
		s.warnedExpiry = true
	}
}

func emitEnrollmentExpiryWarning(w io.Writer, exp, now time.Time) bool {
	if w == nil || exp.IsZero() {
		return false
	}
	rem := exp.Sub(now)
	switch {
	case rem <= 0:
		msg := fmt.Sprintf(
			"gw: warning: enrollment deadline (%s) has passed; if the gateway rejects this identity, run \"gw init\"",
			exp.UTC().Format(time.RFC3339),
		)
		fmt.Fprintln(w, SanitizeDisplayText(msg))
		return true
	case rem <= enrollmentWarnThreshold:
		msg := fmt.Sprintf(
			"gw: warning: enrollment expires in %s (%s); run \"gw init\" after it expires, or set %s to enroll a separate workspace sooner",
			formatRemainingDuration(rem),
			exp.UTC().Format(time.RFC3339),
			EnvDir,
		)
		fmt.Fprintln(w, SanitizeDisplayText(msg))
		return true
	default:
		return false
	}
}

func (s *GatewaySession) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

// NeedsRenewal reports whether gen should request a daily renewal at now:
// after 24h since issuance, or sooner if an unexpired leaf has <=24h left.
// The gateway itself decides whether the leaf can be extended against its
// enrollment deadline.
func NeedsRenewal(gen *LoadedGeneration, now time.Time) bool {
	if gen == nil {
		return false
	}
	now = now.UTC()
	if now.Before(gen.NotBefore) || !now.Before(gen.NotAfter) {
		return false
	}
	// Server sets NotBefore = FloorWholeSecond(issuedAt - 1m).
	issuedAt := gen.NotBefore.Add(time.Minute)
	if now.Sub(issuedAt) >= renewAgeThreshold {
		return true
	}
	return gen.NotAfter.Sub(now) <= renewRemainingThreshold
}

// Init enrolls a workspace with the gateway using the operator-provisioned
// gwc_ token over a server-only pinned TLS 1.3 connection. If the workspace
// already has an enrollment, Init replaces it only when:
//   - it belongs to a different origin,
//   - its signed leaf certificate is locally expired,
//   - a pinned mTLS probe returns an authoritative server disable/expiry
//     ((403, client_disabled), (403, enrollment_expired), or
//     (401, certificate_expired)), or
//   - an mTLS handshake/transport failure (other than server-certificate
//     verification, cancellation/timeout, or local proxy configuration errors)
//     or pinned (401, unauthorized/issuer_changed) is followed by a separate
//     server-only pinned POST /gw/v1/enroll/check whose authenticated
//     issuer_spki differs from the installed issuer (and that digest is
//     echoed as expected_issuer_spki).
func Init(ctx context.Context, opts InitOptions) (InitResult, error) {
	getenv := defaultGetenv(opts.Getenv)
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}

	// Validate explicit slug and environment configuration before touching disk.
	var explicitSlug string
	if opts.Slug != "" {
		if err := agentpki.ValidateSlug(opts.Slug); err != nil {
			return InitResult{}, fmt.Errorf("invalid slug (%s): %w", agentpki.SlugFormatHint, err)
		}
		explicitSlug = opts.Slug
	}
	endpoint, err := LoadEndpointConfig(getenv)
	if err != nil {
		return InitResult{}, err
	}
	token, err := LoadBootstrapToken(getenv)
	if err != nil {
		return InitResult{}, err
	}

	ws, err := ResolveForInit(ctx, opts.Cwd, getenv)
	if err != nil {
		return InitResult{}, err
	}
	defer ws.Close()

	slug := explicitSlug
	if slug == "" {
		slug = deriveDefaultSlug(ws.Path, opts.Cwd, getenv)
	}

	lock, err := ws.LockExclusiveContext(ctx)
	if err != nil {
		return InitResult{}, err
	}
	defer lock.Unlock()

	existing, loadErr := ws.loadCurrentGenerationLocked()
	replaced := loadErr == nil
	var unreadable *UnreadableEnrollmentError
	switch {
	case errors.As(loadErr, &unreadable):
		// Nothing can use an enrollment gw cannot read: replace it.
		existing, replaced = nil, true
	case loadErr != nil && !errors.Is(loadErr, ErrNotEnrolled):
		return InitResult{}, fmt.Errorf("existing workspace state is invalid: %w", loadErr)
	}

	// An enrollment with another gateway is never replaced implicitly:
	// it is how a gw init aimed at a test gateway overwrote a workspace's
	// real enrollment.
	if existing != nil && existing.Record.Origin != endpoint.Origin.Canonical && !opts.Replace {
		return InitResult{}, &ReplaceRequiredError{Reason: ReplaceOtherOrigin, Workspace: ws.Path, Origin: existing.Record.Origin, Name: existing.Record.Name}
	}

	// A workspace found by walking up from the current directory belongs
	// to an enclosing directory; replacing its enrollment is never
	// implicit.
	parent := false
	if getenv(EnvDir) == "" {
		start, err := resolveWorkingDir(opts.Cwd)
		parent = err != nil || ws.Path != filepath.Join(start, DefaultStateDirName)
	}
	parentGuard := parent && replaced && !opts.Replace

	// Leave room for only one new stage. Refuse before contacting the
	// gateway if prior cleanup still cannot remove retired generations.
	// A parent directory's workspace is left alone until it may be used.
	if !parentGuard {
		if err := ws.pruneGenerationsLocked(); err != nil {
			return InitResult{}, safeWrap(fmt.Sprintf("cannot enroll until old workspace identities are cleaned up: %s. Unmount anything mounted there and remove leftover generations manually", SanitizeDisplayText(err.Error())), err)
		}
	}

	var expectedIssuerSPKI string
	if existing != nil && existing.Record.Origin == endpoint.Origin.Canonical {
		var active *CapabilitiesResponse
		expectedIssuerSPKI, active, err = checkReplacementEligibleLocked(ctx, existing, endpoint, token, nowFn)
		if err != nil {
			return InitResult{}, err
		}
		if active != nil {
			// Already validly enrolled with this gateway: nothing to do.
			return InitResult{
				WorkspacePath:       ws.Path,
				Generation:          existing.ID,
				Origin:              existing.Record.Origin,
				Name:                existing.Record.Name,
				Client:              existing.Record.Client,
				PrincipalID:         existing.Record.PrincipalID,
				NotBefore:           existing.NotBefore,
				NotAfter:            existing.NotAfter,
				EnrollmentExpiresAt: active.EnrollmentExpiresAt,
				Unchanged:           true,
			}, nil
		}
	}

	if parentGuard {
		return InitResult{}, &ReplaceRequiredError{Reason: ReplaceParentDirectory, Workspace: ws.Path}
	}

	// Generate fresh ML-DSA-65 private key and PKCS#10 CSR.
	privKey, keyPEM, err := generateMLDSA65Key()
	if err != nil {
		return InitResult{}, err
	}
	csrPEM, err := agentpki.CreateCSR(privKey)
	if err != nil {
		return InitResult{}, fmt.Errorf("create enrollment CSR: %w", err)
	}

	// Server-only pinned HTTPS client (never presents a client cert on bootstrap).
	bootstrapClient, err := tlsutil.NewPinnedGatewayHTTPClient(
		endpoint.Origin,
		endpoint.ServerPins,
		endpoint.ProxyDialer,
		tlsutil.PinnedHTTPClientOptions{
			Now:            nowFn,
			RequestTimeout: defaultControlTimeout,
		},
	)
	if err != nil {
		return InitResult{}, fmt.Errorf("create pinned gateway client: %w", err)
	}
	defer bootstrapClient.CloseIdleConnections()

	enrollResp, err := postEnroll(ctx, bootstrapClient, endpoint.Origin.Canonical, token, enrollproto.EnrollRequest{
		Origin:             endpoint.Origin.Canonical,
		Slug:               slug,
		CSR:                string(csrPEM),
		ExpectedIssuerSPKI: expectedIssuerSPKI,
	})
	if err != nil {
		return InitResult{}, err
	}

	rec, enrollmentExpiresAt, err := verifyAndBuildEnrollRecord(enrollResp, endpoint.Origin.Canonical, slug, expectedIssuerSPKI, privKey.PublicKey(), nowFn().UTC())
	if err != nil {
		return InitResult{}, err
	}

	genID, err := newGenerationID()
	if err != nil {
		return InitResult{}, err
	}
	loaded, err := ws.stageAndPublishGenerationLocked(genID, keyPEM, rec)
	if err != nil {
		return InitResult{}, err
	}

	if err := ws.pruneGenerationsLocked(); err != nil && opts.Warnings != nil {
		fmt.Fprintf(opts.Warnings, "gw: warning: could not remove old workspace identities (%s)\n", FormatClientError(err))
	}

	return InitResult{
		WorkspacePath:       ws.Path,
		Generation:          loaded.ID,
		Origin:              loaded.Record.Origin,
		Name:                loaded.Record.Name,
		Client:              loaded.Record.Client,
		PrincipalID:         loaded.Record.PrincipalID,
		NotBefore:           loaded.NotBefore,
		NotAfter:            loaded.NotAfter,
		EnrollmentExpiresAt: enrollmentExpiresAt,
		Replaced:            replaced,
	}, nil
}

// deriveDefaultSlug picks the default workspace slug: for standard .gw
// discovery, use the basename of the workspace directory holding .gw (stable
// regardless of which subdirectory gw init is invoked from); for custom GW_DIR,
// use the caller's working directory basename.
func deriveDefaultSlug(wsPath, cwd string, getenv GetenvFunc) string {
	if defaultGetenv(getenv)(EnvDir) == "" {
		return agentpki.NormalizeSlug(filepath.Base(filepath.Dir(wsPath)))
	}
	if resolved, err := resolveWorkingDir(cwd); err == nil {
		return agentpki.NormalizeSlug(filepath.Base(resolved))
	}
	return agentpki.NormalizeSlug(filepath.Base(filepath.Dir(wsPath)))
}

// checkReplacementEligibleLocked determines whether an existing installed
// generation may be replaced by gw init. Returns an optional
// expectedIssuerSPKI precondition when replacing an unexpired same-origin leaf
// after client-CA rotation.
//
// Uses read-only GET /gw/v1/capabilities as the mTLS liveness probe so checking
// an active enrollment never issues a leaf or charges the renewal throttle.
func checkReplacementEligibleLocked(
	ctx context.Context,
	existing *LoadedGeneration,
	endpoint EndpointConfig,
	bootstrapToken string,
	nowFn func() time.Time,
) (string, *CapabilitiesResponse, error) {
	now := nowFn().UTC()

	// Only the signed leaf certificate's expiry establishes local expiry.
	if !now.Before(existing.NotAfter) {
		return "", nil, nil
	}

	// Same-origin, locally unexpired leaf: probe gateway over pinned mTLS using
	// read-only GET /gw/v1/capabilities.
	capsResp, probeErr := probeActiveIdentityMTLS(ctx, existing, endpoint, nowFn)
	if probeErr == nil {
		if capsResp.PrincipalID != existing.Record.PrincipalID ||
			capsResp.Name != existing.Record.Name ||
			capsResp.Client != existing.Record.Client {
			return "", nil, errors.New("active enrollment probe returned mismatched identity; keeping current workspace state")
		}
		return "", &capsResp, nil
	}

	var apiErr *RemoteAPIError
	if errors.As(probeErr, &apiErr) {
		switch {
		case (apiErr.Status == http.StatusForbidden && (apiErr.Code == "client_disabled" || apiErr.Code == "enrollment_expired")) ||
			(apiErr.Status == http.StatusUnauthorized && apiErr.Code == "certificate_expired"):
			// Authoritative enrollment-specific status+code directly establishes invalidity.
			// Generic 403 identity_inactive is intentionally excluded so a transient
			// namespace fence or authority check never replaces a valid same-issuer identity.
			return "", nil, nil
		case apiErr.Status == http.StatusUpgradeRequired:
			return "", nil, apiErr
		case apiErr.Status == http.StatusServiceUnavailable:
			// Locked, store_fenced, unavailable, issuer_unavailable, or 503
			// certificate_expired are NEVER proof that the existing identity is dead.
			return "", nil, fmt.Errorf("cannot verify existing enrollment while gateway is unavailable (%w); keeping current workspace state", apiErr)
		case apiErr.Status == http.StatusUnauthorized && (apiErr.Code == "unauthorized" || apiErr.Code == "issuer_changed"):
			// Pinned 401 (no acceptable client cert requested or issuer changed):
			// permits separate server-only bootstrap issuer check.
			return withNoActive(runIssuerRotationBootstrapCheck(ctx, existing, endpoint, bootstrapToken, nowFn))
		default:
			return "", nil, fmt.Errorf("cannot verify existing enrollment (%w); keeping current workspace state", apiErr)
		}
	}

	// Non-HTTP error: server-certificate verification failures, local proxy
	// configuration errors, and caller cancellation/timeouts never enter the
	// server-only issuer check. Any other mTLS failure queries the gateway's
	// current client issuer SPKI over a separate server-only pinned connection
	// and permits replacement only on a verified issuer mismatch.
	if isServerCertError(probeErr) ||
		errors.Is(probeErr, context.Canceled) ||
		errors.Is(probeErr, context.DeadlineExceeded) {
		return "", nil, fmt.Errorf("cannot verify existing enrollment: %w; keeping current workspace state", probeErr)
	}
	if _, isProxyErr := proxyConfigErrorMessage(probeErr); isProxyErr {
		return "", nil, fmt.Errorf("cannot verify existing enrollment: %w; keeping current workspace state", probeErr)
	}

	return withNoActive(runIssuerRotationBootstrapCheck(ctx, existing, endpoint, bootstrapToken, nowFn))
}

func withNoActive(spki string, err error) (string, *CapabilitiesResponse, error) {
	return spki, nil, err
}

// probeActiveIdentityMTLS probes GET /gw/v1/capabilities over a fresh pinned
// mTLS connection.
func probeActiveIdentityMTLS(
	ctx context.Context,
	existing *LoadedGeneration,
	endpoint EndpointConfig,
	nowFn func() time.Time,
) (CapabilitiesResponse, error) {
	mtlsClient, err := tlsutil.NewPinnedGatewayHTTPClient(
		endpoint.Origin,
		endpoint.ServerPins,
		endpoint.ProxyDialer,
		tlsutil.PinnedHTTPClientOptions{
			ClientCert:     &existing.ClientTLSCert,
			Now:            nowFn,
			RequestTimeout: defaultControlTimeout,
		},
	)
	if err != nil {
		return CapabilitiesResponse{}, fmt.Errorf("create mTLS probe client: %w", err)
	}
	defer mtlsClient.CloseIdleConnections()

	return getCapabilities(ctx, mtlsClient, endpoint.Origin.Canonical)
}

func runIssuerRotationBootstrapCheck(
	ctx context.Context,
	existing *LoadedGeneration,
	endpoint EndpointConfig,
	bootstrapToken string,
	nowFn func() time.Time,
) (string, error) {
	// Distinct server-only pinned HTTPS connection (never sends client cert).
	checkClient, err := tlsutil.NewPinnedGatewayHTTPClient(
		endpoint.Origin,
		endpoint.ServerPins,
		endpoint.ProxyDialer,
		tlsutil.PinnedHTTPClientOptions{
			Now:            nowFn,
			RequestTimeout: defaultControlTimeout,
		},
	)
	if err != nil {
		return "", fmt.Errorf("create pinned bootstrap check client: %w", err)
	}
	defer checkClient.CloseIdleConnections()

	checkResp, err := postEnrollCheck(ctx, checkClient, endpoint.Origin.Canonical, bootstrapToken, enrollproto.CheckRequest{
		Origin: endpoint.Origin.Canonical,
	})
	if err != nil {
		return "", fmt.Errorf("bootstrap issuer check failed: %w; keeping current workspace state", err)
	}
	if checkResp.Origin != endpoint.Origin.Canonical {
		return "", errors.New("bootstrap issuer check returned mismatched origin; keeping current workspace state")
	}
	if _, err := agentpki.ValidateSPKIDigest(checkResp.IssuerSPKI); err != nil {
		return "", errors.New("bootstrap issuer check returned malformed issuer SPKI; keeping current workspace state")
	}
	if agentpki.EqualSPKIDigest(checkResp.IssuerSPKI, existing.Record.IssuerSPKI) {
		return "", fmt.Errorf("workspace identity (%s) uses the current gateway issuer and cannot be replaced; keeping current workspace state", existing.Record.Name)
	}
	return checkResp.IssuerSPKI, nil
}

func newSessionMTLSClient(
	endpoint EndpointConfig,
	cert *tls.Certificate,
	nowFn func() time.Time,
	opts tlsutil.PinnedHTTPClientOptions,
) (*http.Client, error) {
	opts.ClientCert = cert
	opts.Now = nowFn
	return tlsutil.NewPinnedGatewayHTTPClient(
		endpoint.Origin,
		endpoint.ServerPins,
		endpoint.ProxyDialer,
		opts,
	)
}

// OpenGatewaySession discovers the workspace, loads per-invocation pinned
// endpoint configuration, enforces origin equality (and ExpectedGeneration if
// specified), performs daily on-demand renewal under the workspace lock when
// eligible (switching to a fresh client transport after installing a renewed
// leaf), and emits <=3-day enrollment age or advisory renewal warnings ONLY
// when Mode == CallModeControl.
//
// Offline commands must never call OpenGatewaySession.
func OpenGatewaySession(ctx context.Context, opts SessionOptions) (*GatewaySession, error) {
	ws, err := DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if err != nil {
		return nil, err
	}
	return openGatewaySession(ctx, opts, ws)
}

// openGatewaySession takes ownership of an already validated workspace.
func openGatewaySession(ctx context.Context, opts SessionOptions, ws *Workspace) (*GatewaySession, error) {
	getenv := defaultGetenv(opts.Getenv)
	nowFn := opts.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	success := false
	defer func() {
		if !success {
			_ = ws.Close()
		}
	}()

	if opts.checkWorkspace != nil {
		if err := opts.checkWorkspace(ws); err != nil {
			return nil, err
		}
	}
	endpoint, err := LoadEndpointConfig(getenv)
	if err != nil {
		return nil, err
	}

	var gen *LoadedGeneration
	if opts.ExpectedGeneration != "" {
		gen, err = ws.LoadGenerationContext(ctx, opts.ExpectedGeneration)
	} else {
		gen, err = ws.LoadCurrentGenerationContext(ctx)
	}
	if err != nil {
		return nil, err
	}

	if gen.Record.Origin != endpoint.Origin.Canonical {
		return nil, &originMismatchError{enrolled: gen.Record.Origin, configured: endpoint.Origin.Canonical}
	}

	// Gate local refusal strictly on the signed leaf certificate's validity.
	now := nowFn().UTC()
	if !now.Before(gen.NotAfter) {
		return nil, withHint(fmt.Errorf("%w at %s; run \"gw init\" to enroll a new identity", ErrCertificateExpired, gen.NotAfter.Format(time.RFC3339)))
	}
	if now.Before(gen.NotBefore) {
		return nil, safeSentinel(ErrCertificateNotYetValid, fmt.Sprintf(" until %s", gen.NotBefore.Format(time.RFC3339)))
	}

	httpClient, err := newSessionMTLSClient(
		endpoint,
		&gen.ClientTLSCert,
		nowFn,
		tlsutil.PinnedHTTPClientOptions{
			RequestTimeout: defaultControlTimeout,
		},
	)
	if err != nil {
		return nil, fmt.Errorf("create pinned mTLS client: %w", err)
	}

	renewed := false
	renewPosted := false
	var enrollmentExpiresAt time.Time
	if NeedsRenewal(gen, now) {
		updatedGen, newClient, renewExp, didRenew, didPost, fatalErr, advisoryErr := performRenewal(ctx, ws, gen, endpoint, httpClient, nowFn)
		if fatalErr != nil {
			httpClient.CloseIdleConnections()
			if newClient != nil && newClient != httpClient {
				newClient.CloseIdleConnections()
			}
			return nil, fatalErr
		}
		gen = updatedGen
		httpClient = newClient
		enrollmentExpiresAt = renewExp
		renewed = didRenew
		renewPosted = didPost
		if advisoryErr != nil {
			// Recheck leaf validity at a fresh clock sample after waiting on
			// lock/network before deciding to continue with the current cert.
			freshNow := nowFn().UTC()
			if !freshNow.Before(gen.NotAfter) || freshNow.Before(gen.NotBefore) {
				httpClient.CloseIdleConnections()
				return nil, withHint(fmt.Errorf("%w at %s; run \"gw init\" to enroll a new identity", ErrCertificateExpired, gen.NotAfter.Format(time.RFC3339)))
			}
			if opts.Mode == CallModeControl && opts.Warnings != nil {
				msg := fmt.Sprintf("gw: warning: certificate renewal failed (%s); continuing with current certificate", FormatClientError(advisoryErr))
				fmt.Fprintln(opts.Warnings, SanitizeDisplayText(msg))
			}
		}
	}

	// Emit <=3d enrollment age warning ONLY on gw's own control verbs when a
	// response (renewal here, or the header on any control response) carries it.
	warnedExpiry := false
	if opts.Mode == CallModeControl && opts.Warnings != nil && !enrollmentExpiresAt.IsZero() {
		warnedExpiry = emitEnrollmentExpiryWarning(opts.Warnings, enrollmentExpiresAt, nowFn().UTC())
	}

	success = true
	return &GatewaySession{
		Workspace:    ws,
		Generation:   gen,
		Endpoint:     endpoint,
		HTTPClient:   httpClient,
		Renewed:      renewed,
		nowFn:        nowFn,
		renewPosted:  renewPosted,
		mode:         opts.Mode,
		warnings:     opts.Warnings,
		warnedExpiry: warnedExpiry,
	}, nil
}

// performRenewal serializes renewal under the workspace exclusive lock and
// separates fatal state/authority failures from advisory network/5xx/429
// failures. Same-generation leaf refreshes swap to a fresh transport; a
// generation replacement or origin change while waiting on the lock returns a
// fatal error instead of silently adopting a different identity or falling back
// to an old transport.
func performRenewal(
	ctx context.Context,
	ws *Workspace,
	gen *LoadedGeneration,
	endpoint EndpointConfig,
	curClient *http.Client,
	nowFn func() time.Time,
) (outGen *LoadedGeneration, outClient *http.Client, enrollmentExpiresAt time.Time, didRenew bool, didPost bool, fatalErr error, advisoryErr error) {
	lock, err := ws.LockExclusiveContext(ctx)
	if err != nil {
		return gen, curClient, time.Time{}, false, false, err, nil
	}
	defer lock.Unlock()

	// Reread the current generation under the workspace lock before renewing.
	fresh, err := ws.loadCurrentGenerationLocked()
	if err != nil {
		return gen, curClient, time.Time{}, false, false, err, nil
	}
	if fresh.ID != gen.ID {
		return gen, curClient, time.Time{}, false, false, withHint(fmt.Errorf("%w: workspace identity changed during renewal; retry the command", ErrGenerationRetired)), nil
	}
	if fresh.Record.Origin != endpoint.Origin.Canonical {
		return gen, curClient, time.Time{}, false, false, fmt.Errorf("workspace origin changed to %s", fresh.Record.Origin), nil
	}

	now := nowFn().UTC()
	if !now.Before(fresh.NotAfter) {
		return gen, curClient, time.Time{}, false, false, withHint(fmt.Errorf("%w at %s; run \"gw init\" to enroll a new identity", ErrCertificateExpired, fresh.NotAfter.Format(time.RFC3339))), nil
	}
	if now.Before(fresh.NotBefore) {
		return gen, curClient, time.Time{}, false, false, safeSentinel(ErrCertificateNotYetValid, fmt.Sprintf(" until %s", fresh.NotBefore.Format(time.RFC3339))), nil
	}

	// Same generation, leaf refreshed concurrently by another invocation: adopt
	// the refreshed leaf on a fresh client transport.
	if !bytes.Equal(fresh.LeafCert.Raw, gen.LeafCert.Raw) {
		newClient, err := newSessionMTLSClient(
			endpoint,
			&fresh.ClientTLSCert,
			nowFn,
			tlsutil.PinnedHTTPClientOptions{
				RequestTimeout: defaultControlTimeout,
			},
		)
		if err != nil {
			return gen, curClient, time.Time{}, false, false, err, nil
		}
		curClient.CloseIdleConnections()
		gen = fresh
		curClient = newClient
		if !NeedsRenewal(fresh, now) {
			return fresh, curClient, time.Time{}, false, false, nil, nil
		}
	} else if !NeedsRenewal(fresh, now) {
		return fresh, curClient, time.Time{}, false, false, nil, nil
	}

	resp, err := postRenew(ctx, curClient, endpoint.Origin.Canonical)
	if err != nil {
		if isFatalIdentityError(err) || isUpgradeRequired(err) {
			return gen, curClient, time.Time{}, false, true, err, nil
		}
		return fresh, curClient, time.Time{}, false, true, nil, err
	}

	updatedRec, renewExp, err := verifyAndBuildRenewRecord(resp, fresh, nowFn().UTC())
	if err != nil {
		return fresh, curClient, time.Time{}, false, true, nil, err
	}

	if !resp.Renewed && resp.IssuerCert == fresh.Record.IssuerCertPEM {
		return fresh, curClient, renewExp, false, true, nil, nil
	}

	updatedGen, err := ws.updateGenerationRecordLocked(fresh.ID, fresh.PrivateKey, updatedRec)
	if err != nil {
		return gen, curClient, renewExp, false, true, err, nil
	}

	if !resp.Renewed {
		return updatedGen, curClient, renewExp, false, true, nil, nil
	}

	// Switch to a fresh client transport using the newly installed leaf and
	// close old pooled connections.
	freshClient, err := newSessionMTLSClient(
		endpoint,
		&updatedGen.ClientTLSCert,
		nowFn,
		tlsutil.PinnedHTTPClientOptions{
			RequestTimeout: defaultControlTimeout,
		},
	)
	if err != nil {
		return updatedGen, curClient, renewExp, true, true, err, nil
	}
	curClient.CloseIdleConnections()
	return updatedGen, freshClient, renewExp, true, true, nil, nil
}

func isUpgradeRequired(err error) bool {
	var remote *RemoteAPIError
	return errors.As(err, &remote) && remote.Status == http.StatusUpgradeRequired
}

func isFatalIdentityError(err error) bool {
	var apiErr *RemoteAPIError
	if !errors.As(err, &apiErr) {
		return false
	}
	switch {
	case apiErr.Status == http.StatusForbidden && (apiErr.Code == "client_disabled" || apiErr.Code == "enrollment_expired"):
		return true
	case apiErr.Status == http.StatusUnauthorized && (apiErr.Code == "certificate_expired" || apiErr.Code == "issuer_changed"):
		return true
	default:
		return false
	}
}

func formatRemainingDuration(d time.Duration) string {
	if d < time.Minute {
		return "less than 1m"
	}
	totalMinutes := int(d / time.Minute)
	days := totalMinutes / (24 * 60)
	hours := (totalMinutes % (24 * 60)) / 60
	minutes := totalMinutes % 60
	switch {
	case days > 0 && hours > 0:
		return fmt.Sprintf("%dd %dh", days, hours)
	case days > 0:
		return fmt.Sprintf("%dd", days)
	case hours > 0 && minutes > 0:
		return fmt.Sprintf("%dh %dm", hours, minutes)
	case hours > 0:
		return fmt.Sprintf("%dh", hours)
	default:
		return fmt.Sprintf("%dm", minutes)
	}
}

func verifyAndBuildEnrollRecord(
	resp enrollproto.EnrollResponse,
	expectedOrigin, requestedSlug, expectedIssuerSPKI string,
	pubKey *mldsa.PublicKey,
	now time.Time,
) (GenerationRecord, time.Time, error) {
	if resp.Origin != expectedOrigin {
		return GenerationRecord{}, time.Time{}, errors.New("gateway returned mismatched origin")
	}
	if expectedIssuerSPKI != "" && !agentpki.EqualSPKIDigest(resp.IssuerSPKI, expectedIssuerSPKI) {
		return GenerationRecord{}, time.Time{}, errors.New("gateway returned unexpected issuer SPKI")
	}
	nonce, err := agentpki.ParseNonceHex(resp.Nonce)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("gateway returned invalid nonce")
	}
	enrolledAt, err := time.Parse(time.RFC3339Nano, resp.EnrolledAt)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("gateway returned invalid enrolled_at")
	}
	notBefore, err := time.Parse(time.RFC3339Nano, resp.NotBefore)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("gateway returned invalid not_before")
	}
	notAfter, err := time.Parse(time.RFC3339Nano, resp.NotAfter)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("gateway returned invalid not_after")
	}
	enrollmentExpiresAt, err := time.Parse(time.RFC3339Nano, resp.EnrollmentExpiresAt)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("gateway returned invalid enrollment_expires_at")
	}
	if !now.Before(enrollmentExpiresAt) {
		return GenerationRecord{}, time.Time{}, errors.New("gateway returned already-expired enrollment_expires_at")
	}

	claims := agentpki.IdentityClaims{
		Name:               resp.Name,
		Client:             resp.Client,
		EnrolledAtUnixNano: enrolledAt.UTC().UnixNano(),
		Nonce:              nonce,
		IssuerSPKIDigest:   resp.IssuerSPKI,
	}
	principal, err := agentpki.VerifyEnrolledLeaf(
		[]byte(resp.Certificate),
		[]byte(resp.IssuerCert),
		pubKey,
		claims,
		requestedSlug,
		resp.PrincipalID,
		now,
	)
	if err != nil {
		return GenerationRecord{}, time.Time{}, fmt.Errorf("verify enrolled certificate: %w", err)
	}
	if !principal.NotBefore().Equal(notBefore.UTC()) || !principal.NotAfter().Equal(notAfter.UTC()) {
		return GenerationRecord{}, time.Time{}, errors.New("gateway response validity timestamps do not match signed certificate")
	}

	return GenerationRecord{
		Version:        recordSchemaVersion,
		Origin:         resp.Origin,
		Name:           principal.Name(),
		Client:         principal.Client(),
		PrincipalID:    principal.ID(),
		Nonce:          resp.Nonce,
		IssuerSPKI:     principal.IssuerSPKIDigest(),
		LeafSPKI:       principal.LeafSPKIDigest(),
		EnrolledAt:     enrolledAt.UTC().Format(time.RFC3339Nano),
		NotBefore:      principal.NotBefore().Format(time.RFC3339Nano),
		NotAfter:       principal.NotAfter().Format(time.RFC3339Nano),
		CertificatePEM: resp.Certificate,
		IssuerCertPEM:  resp.IssuerCert,
		UpdatedAt:      now.UTC().Format(time.RFC3339Nano),
	}, enrollmentExpiresAt.UTC(), nil
}

func verifyAndBuildRenewRecord(
	resp enrollproto.RenewResponse,
	existing *LoadedGeneration,
	now time.Time,
) (GenerationRecord, time.Time, error) {
	if resp.Name != existing.Record.Name || resp.Client != existing.Record.Client || resp.PrincipalID != existing.Record.PrincipalID {
		return GenerationRecord{}, time.Time{}, errors.New("gateway renewal response does not match enrolled identity")
	}
	if !agentpki.EqualSPKIDigest(resp.IssuerSPKI, existing.Record.IssuerSPKI) {
		return GenerationRecord{}, time.Time{}, errors.New("gateway renewal response changed issuer SPKI")
	}
	issuerCert, err := agentpki.ParseAndValidateCACert([]byte(resp.IssuerCert))
	if err != nil {
		return GenerationRecord{}, time.Time{}, fmt.Errorf("gateway renewal response issuer cert invalid: %w", err)
	}
	if !agentpki.EqualSPKIDigest(agentpki.SPKIDigest(issuerCert.RawSubjectPublicKeyInfo), existing.Record.IssuerSPKI) {
		return GenerationRecord{}, time.Time{}, errors.New("gateway renewal response issuer cert SPKI mismatch")
	}
	enrollmentExpiresAt, err := time.Parse(time.RFC3339Nano, resp.EnrollmentExpiresAt)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("gateway renewal response enrollment_expires_at invalid")
	}

	rec := existing.Record
	rec.IssuerCertPEM = resp.IssuerCert
	rec.UpdatedAt = now.UTC().Format(time.RFC3339Nano)

	if !resp.Renewed {
		return rec, enrollmentExpiresAt.UTC(), nil
	}

	if resp.Certificate == "" || resp.NotBefore == "" || resp.NotAfter == "" {
		return GenerationRecord{}, time.Time{}, errors.New("gateway renewal response missing renewed certificate")
	}
	notBefore, err := time.Parse(time.RFC3339Nano, resp.NotBefore)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("gateway renewal response not_before invalid")
	}
	notAfter, err := time.Parse(time.RFC3339Nano, resp.NotAfter)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("gateway renewal response not_after invalid")
	}

	claims := agentpki.IdentityClaims{
		Name:               existing.Record.Name,
		Client:             existing.Record.Client,
		EnrolledAtUnixNano: existing.EnrolledAt.UnixNano(),
		Nonce:              existing.Nonce,
		LeafSPKIDigest:     existing.Record.LeafSPKI,
		IssuerSPKIDigest:   existing.Record.IssuerSPKI,
	}
	principal, err := agentpki.VerifyEnrolledLeaf(
		[]byte(resp.Certificate),
		[]byte(resp.IssuerCert),
		existing.PrivateKey.PublicKey(),
		claims,
		"",
		existing.Record.PrincipalID,
		now,
	)
	if err != nil {
		return GenerationRecord{}, time.Time{}, fmt.Errorf("verify renewed certificate: %w", err)
	}
	if !principal.NotBefore().Equal(notBefore.UTC()) || !principal.NotAfter().Equal(notAfter.UTC()) {
		return GenerationRecord{}, time.Time{}, errors.New("gateway renewal timestamps do not match signed certificate")
	}

	rec.CertificatePEM = resp.Certificate
	rec.NotBefore = principal.NotBefore().Format(time.RFC3339Nano)
	rec.NotAfter = principal.NotAfter().Format(time.RFC3339Nano)
	return rec, enrollmentExpiresAt.UTC(), nil
}
