package gwclient

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	maxControlResponseBytes = 256 << 10
	defaultControlTimeout   = 30 * time.Second
	renewAgeThreshold       = 24 * time.Hour
	renewRemainingThreshold = 24 * time.Hour
	enrollmentWarnThreshold = 3 * 24 * time.Hour

	maxMTLSProbeResetRetries = 3
	mtlsProbeResetBackoff    = 10 * time.Millisecond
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

// GrantNeed names a missing grant returned by the gateway when safe to disclose.
type GrantNeed struct {
	Permission string `json:"permission"`
	Target     string `json:"target"`
}

// ErrCertificateExpired indicates the local enrolled client certificate is
// expired or outside its validity window.
var ErrCertificateExpired = errors.New("client certificate expired")

// ErrCertificateNotYetValid indicates the local enrolled client certificate's
// NotBefore is in the future.
var ErrCertificateNotYetValid = errors.New("client certificate is not valid")

// ErrActiveEnrollment reports that gw init found a still-valid enrollment in
// the state directory.
var ErrActiveEnrollment = errors.New("workspace already has an active enrollment")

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
	Status               int
	Code                 string
	RetryAfter           int
	minGWVersion         string
	Pairs                []PairIssue
	Need                 []GrantNeed
	awsCandidates        []AWSSelection
	awsOmittedCandidates int
}

func (e *RemoteAPIError) isLocked() bool {
	return e != nil && e.Status == http.StatusServiceUnavailable && e.Code == "locked"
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
	return ok && hasHint
}

// Unwrap exposes ErrGatewayLocked for HTTP 503 "locked" responses,
// ErrGatewayShuttingDown for HTTP 503 "shutting_down" responses, and
// agentpki.ErrInvalidSlug for HTTP 400 "invalid_slug" responses.
func (e *RemoteAPIError) Unwrap() error {
	if e == nil {
		return nil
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

func safeRemoteErrorInfo(status int, code string) (desc string, hasHint bool, ok bool) {
	switch {
	case status == http.StatusUnauthorized && code == "unauthorized":
		return "authentication required or bootstrap token rejected", false, true
	case status == http.StatusUnauthorized && code == "certificate_expired":
		return "client certificate expired; run \"gw init\" to enroll a new identity", true, true
	case status == http.StatusUnauthorized && code == "issuer_changed":
		return "client certificate issuer changed; run \"gw init\" to re-enroll", true, true
	case status == http.StatusUnauthorized && code == "certificate_invalid":
		return "client certificate does not match active enrollment", false, true
	case status == http.StatusForbidden && code == "client_disabled":
		return "enrollment is disabled; run \"gw init\" to enroll a new identity", true, true
	case status == http.StatusForbidden && code == "enrollment_expired":
		return "enrollment has expired; run \"gw init\" to enroll a new identity", true, true
	case status == http.StatusForbidden && code == "identity_inactive":
		return "this identity no longer has active access", false, true
	case status == http.StatusForbidden && code == "permission_denied":
		return "request denied by gateway policy", false, true
	case status == http.StatusForbidden && code == "grant_missing":
		return "a matching grant is required", false, true
	case status == http.StatusForbidden && code == "cutoff_active":
		return "gateway clock has not passed client cutoff", false, true
	case status == http.StatusBadRequest && code == "invalid_input":
		return "invalid operation input", false, true
	case status == http.StatusBadRequest && code == "label_not_found":
		return "a supplied label does not exist in this repository", false, true
	case status == http.StatusBadRequest && code == "upstream_rejected":
		return "GitHub rejected the request; check the target and supplied fields", true, true
	case status == http.StatusBadRequest && code == "origin_mismatch":
		return "request origin does not match gateway origin", false, true
	case status == http.StatusBadRequest && code == "invalid_slug":
		return "invalid workspace slug (" + agentpki.SlugFormatHint + ")", false, true
	case status == http.StatusBadRequest && code == "invalid_csr":
		return "invalid enrollment CSR", false, true
	case status == http.StatusBadRequest && code == "invalid_json":
		return "invalid JSON request body", false, true
	case status == http.StatusBadRequest && code == "invalid_query":
		return "invalid request query parameters", false, true
	case status == http.StatusBadRequest && code == "invalid_request":
		return "invalid request parameters", false, true
	case status == http.StatusBadRequest && code == "invalid_pairs":
		return "one or more pairs in the request are invalid", false, true
	case status == http.StatusBadRequest && code == "too_many_pairs":
		return "too many pairs in batch (maximum 128)", false, true
	case status == http.StatusBadRequest && code == "invalid_public_key":
		return "gateway rejected the SSH public key", false, true
	case status == http.StatusNotFound && code == "not_found":
		return "gateway route not found", false, true
	case status == http.StatusNotFound && code == "ssh_not_configured":
		return "SSH is not configured on this gateway", false, true
	case status == http.StatusNotFound && code == "github_not_configured":
		return "GitHub is not configured on this gateway", false, true
	case status == http.StatusNotFound && code == "topic_not_found":
		return "documentation topic not found; run \"gw docs\" for overview", true, true
	case status == http.StatusNotFound && code == "request_not_found":
		return "request not found", false, true
	case status == http.StatusNotFound && code == "grant_not_found":
		return "no live grant matches the specified ID", false, true
	case status == http.StatusNotFound && code == "tokenize_not_found":
		return "stored secret not found", false, true
	case status == http.StatusNotFound && code == "own_missing":
		return "stored secret is missing or expired", false, true
	case status == http.StatusMethodNotAllowed && code == "method_not_allowed":
		return "HTTP method not allowed", false, true
	case status == http.StatusConflict && code == "issuer_mismatch":
		return "gateway client issuer changed during enrollment; retry \"gw init\"", true, true
	case status == http.StatusConflict && code == "config_changed":
		return "gateway configuration changed during request; retry", true, true
	case status == http.StatusConflict && code == "access_changed":
		return "access changed during the request; retry", true, true
	case status == http.StatusConflict && code == "quota_exceeded":
		return "gateway name allocation quota exceeded; reuse a stable slug with \"gw init --name <slug>\" or wait for old enrollments to expire", true, true
	case status == http.StatusConflict && code == "lifetime_slug_quota_exceeded":
		return "client lifetime workspace slug cap reached; reuse an existing slug with \"gw init --name <slug>\"", true, true
	case status == http.StatusConflict && code == "head_changed":
		return "pull request head changed; review the current tip before merging", true, true
	case status == http.StatusConflict && code == "merge_queue":
		return "pull request uses a merge queue; merge it on GitHub", true, true
	case status == http.StatusConflict && code == "merge_refused":
		return "GitHub refused to merge this pull request", false, true
	case status == http.StatusConflict && code == "workflow_ambiguous":
		return "more than one workflow matches; use its ID or file name", true, true
	case status == http.StatusConflict && code == "pr_closed":
		return "the pull request is closed", false, true
	case status == http.StatusConflict && code == "pr_revision_changed":
		return "the pull request changed while loading the result; retry the request", true, true
	case status == http.StatusConflict && code == "issues_disabled":
		return "issues are disabled for this repository", false, true
	case status == http.StatusConflict && code == "run_in_progress":
		return "workflow run is still in progress; logs will be available when it is complete", true, true
	case status == http.StatusConflict && code == "job_in_progress":
		return "workflow job is still in progress; logs will be available when it is complete", true, true
	case status == http.StatusRequestEntityTooLarge && code == "body_too_large":
		return "request body exceeds size limit", false, true
	case status == http.StatusRequestEntityTooLarge && code == "value_too_large":
		return "secret exceeds 64 KiB limit", false, true
	case status == http.StatusTooManyRequests && code == "tokenize_limit":
		return "this identity already has 64 stored secrets; delete unused secrets with \"gw tokenize --delete\" and try again", true, true
	case status == http.StatusTooManyRequests && code == "tokenize_capacity":
		return "gateway stored secret memory limit reached; delete unused secrets with \"gw tokenize --delete\" and try again", true, true
	case status == http.StatusTooManyRequests && code == "rate_limited":
		return "rate limit exceeded; retry later", true, true
	case status == http.StatusTooManyRequests && code == "limit_reached":
		return "gateway limit reached for this identity or client; retry or release unused access", true, true
	case status == http.StatusBadGateway && code == "upstream_unavailable":
		return "gateway could not verify target with upstream service; retry", true, true
	case status == http.StatusBadGateway && code == "request_interrupted":
		return "gateway could not finish checking this request; retry", true, true
	case status == http.StatusBadGateway && code == "labels_refused":
		return "GitHub did not accept the requested issue labels", false, true
	case status == http.StatusBadGateway && code == "result_too_large":
		return "complete GitHub result exceeds the gateway limit", false, true
	case status == http.StatusServiceUnavailable && code == "unavailable":
		return "gateway is unavailable", false, true
	case status == http.StatusServiceUnavailable && code == "shutting_down":
		return "gateway is shutting down", false, true
	case status == http.StatusServiceUnavailable && code == "store_fenced":
		return "gateway namespace store is fenced pending operator verification", false, true
	case status == http.StatusServiceUnavailable && code == "store_unavailable":
		return "gateway namespace store is unavailable", false, true
	case status == http.StatusServiceUnavailable && code == "issuer_unavailable":
		return "gateway client issuer is unavailable", false, true
	case status == http.StatusServiceUnavailable && code == "clock_not_advanced":
		return "gateway clock is not ready for enrollment", false, true
	case status == http.StatusServiceUnavailable && code == "certificate_expired":
		return "gateway could not publish a valid certificate; retry", true, true
	case status == http.StatusInternalServerError && code == "internal_error":
		return "gateway could not complete the request", false, true
	case status == http.StatusInternalServerError && code == "invalid_raw_value":
		return "the raw secret cannot be delivered as an environment value", false, true
	default:
		return "", false, false
	}
}

type apiErrorEnvelope struct {
	Error struct {
		Code                 string          `json:"code"`
		Message              string          `json:"message"`
		Pairs                []PairIssue     `json:"pairs"`
		Need                 []GrantNeed     `json:"need"`
		AWSCandidates        json.RawMessage `json:"candidates"`
		AWSOmittedCandidates int             `json:"omitted_candidates"`
	} `json:"error"`
}

// InitOptions configures Init (gw init [--name <slug>]).
type InitOptions struct {
	Cwd      string
	Slug     string // optional; defaults to normalized workspace basename
	Getenv   GetenvFunc
	Now      func() time.Time
	Warnings io.Writer // optional destination for cleanup warnings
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
}

// SessionOptions configures OpenGatewaySession.
type SessionOptions struct {
	Cwd                string
	Mode               CallMode
	ExpectedGeneration string // optional; when set, fails if workspace current != ExpectedGeneration
	Getenv             GetenvFunc
	Now                func() time.Time
	Warnings           io.Writer // stderr for CallModeControl warnings only
	checkWorkspace     func(*Workspace) error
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
			"gw: warning: recorded enrollment deadline (%s) has passed; if the gateway rejects this identity, run \"gw init\"",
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

// UpdateEnrollmentExpiresAt persists an updated advisory enrollment_expires_at
// timestamp from an authenticated gateway response (such as capabilities),
// serialized under the workspace lock and never overwriting a replaced
// generation.
func (s *GatewaySession) UpdateEnrollmentExpiresAt(newExp time.Time) error {
	return s.UpdateEnrollmentExpiresAtContext(context.Background(), newExp)
}

// UpdateEnrollmentExpiresAtContext persists an updated advisory
// enrollment_expires_at timestamp under the workspace lock, aborting if ctx is
// canceled while waiting for the lock. When the on-disk active generation
// already records newExp (or has been replaced), it returns under a shared
// read lock without acquiring an exclusive lock.
func (s *GatewaySession) UpdateEnrollmentExpiresAtContext(ctx context.Context, newExp time.Time) error {
	gen := s.generation()
	if s == nil || s.Workspace == nil || gen == nil {
		return errors.New("session is not initialized")
	}
	newExp = newExp.UTC()
	if newExp.IsZero() {
		return errors.New("enrollment_expires_at is zero")
	}

	shLock, err := s.Workspace.LockSharedContext(ctx)
	if err != nil {
		return err
	}
	curID, curErr := s.Workspace.CurrentGenerationID()
	unchanged := false
	if curErr == nil && curID == gen.ID {
		if fresh, lErr := s.Workspace.loadGenerationFilesLocked(curID); lErr == nil && fresh.EnrollmentExpiresAt.Equal(newExp) {
			unchanged = true
		}
	}
	_ = shLock.Unlock()
	if curErr != nil {
		return curErr
	}
	if curID != gen.ID || unchanged {
		return nil
	}

	lock, err := s.Workspace.LockExclusiveContext(ctx)
	if err != nil {
		return err
	}
	defer lock.Unlock()

	curID, err = s.Workspace.CurrentGenerationID()
	if err != nil {
		return err
	}
	if curID != gen.ID {
		return nil // never overwrite a replaced generation
	}
	return s.updateEnrollmentExpiresAtLocked(curID, newExp)
}

func (s *GatewaySession) updateEnrollmentExpiresAtLocked(curID string, newExp time.Time) error {
	fresh, err := s.Workspace.loadGenerationFilesLocked(curID)
	if err != nil {
		return err
	}
	if fresh.EnrollmentExpiresAt.Equal(newExp) {
		return nil
	}
	rec := fresh.Record
	rec.EnrollmentExpiresAt = newExp.Format(time.RFC3339Nano)
	rec.UpdatedAt = s.now().Format(time.RFC3339Nano)
	updated, err := s.Workspace.updateGenerationRecordLocked(fresh.ID, fresh.PrivateKey, rec)
	if err != nil {
		return err
	}
	s.genMu.Lock()
	s.Generation = updated
	s.genMu.Unlock()
	return nil
}

func (s *GatewaySession) now() time.Time {
	if s != nil && s.nowFn != nil {
		return s.nowFn().UTC()
	}
	return time.Now().UTC()
}

// NeedsRenewal reports whether gen should request a daily renewal at now:
// after 24h since issuance, or sooner if an unexpired leaf has <=24h left,
// and ONLY if its NotAfter can extend given the recorded enrollment_expires_at
// ceiling at certificate whole-second precision.
func NeedsRenewal(gen *LoadedGeneration, now time.Time) bool {
	if gen == nil {
		return false
	}
	now = now.UTC()
	if now.Before(gen.NotBefore) || !now.Before(gen.NotAfter) {
		return false
	}
	ceiling := agentpki.FloorWholeSecond(gen.EnrollmentExpiresAt)
	if !ceiling.After(gen.NotAfter) {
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
//   - a client-certificate TLS alert or pinned (401, unauthorized/issuer_changed)
//     is followed by a separate server-only pinned POST /gw/v1/enroll/check
//     whose authenticated issuer_spki differs from the installed issuer (and
//     that digest is echoed as expected_issuer_spki).
//
// Cached advisory enrollment_expires_at alone never authorizes replacement.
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
	if loadErr != nil && !errors.Is(loadErr, ErrNotEnrolled) {
		return InitResult{}, fmt.Errorf("existing workspace state is invalid: %w", loadErr)
	}

	// Leave room for only one new stage. Refuse before contacting the
	// gateway if prior cleanup still cannot remove retired generations.
	if err := ws.pruneGenerationsLocked(); err != nil {
		return InitResult{}, safeWrap(fmt.Sprintf("cannot enroll until old workspace identities are cleaned up: %s. Unmount anything mounted there and remove leftover generations manually", SanitizeDisplayText(err.Error())), err)
	}

	var expectedIssuerSPKI string
	if replaced {
		expectedIssuerSPKI, err = checkReplacementEligibleLocked(ctx, ws, existing, endpoint, token, nowFn)
		if err != nil {
			return InitResult{}, err
		}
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

	rec, err := verifyAndBuildEnrollRecord(enrollResp, endpoint.Origin.Canonical, slug, expectedIssuerSPKI, privKey.PublicKey(), nowFn().UTC())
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
		EnrollmentExpiresAt: loaded.EnrollmentExpiresAt,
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
	ws *Workspace,
	existing *LoadedGeneration,
	endpoint EndpointConfig,
	bootstrapToken string,
	nowFn func() time.Time,
) (string, error) {
	now := nowFn().UTC()

	// Different origin: eligible for replacement directly.
	if existing.Record.Origin != endpoint.Origin.Canonical {
		return "", nil
	}

	// Only the signed leaf certificate's expiry establishes local expiry.
	// Cached advisory enrollment_expires_at is NEVER treated as local authority
	// to discard or replace a still-valid leaf.
	if !now.Before(existing.NotAfter) {
		return "", nil
	}

	// Same-origin, locally unexpired leaf: probe gateway over pinned mTLS using
	// read-only GET /gw/v1/capabilities.
	capsResp, probeErr := probeActiveIdentityMTLS(ctx, existing, endpoint, nowFn)
	if probeErr == nil {
		if capsResp.PrincipalID != existing.Record.PrincipalID ||
			capsResp.Name != existing.Record.Name ||
			capsResp.Client != existing.Record.Client {
			return "", errors.New("active enrollment probe returned mismatched identity; keeping current workspace state")
		}
		if !capsResp.EnrollmentExpiresAt.IsZero() && !capsResp.EnrollmentExpiresAt.UTC().Equal(existing.EnrollmentExpiresAt) {
			rec := existing.Record
			rec.EnrollmentExpiresAt = capsResp.EnrollmentExpiresAt.UTC().Format(time.RFC3339Nano)
			rec.UpdatedAt = nowFn().UTC().Format(time.RFC3339Nano)
			if _, err := ws.updateGenerationRecordLocked(existing.ID, existing.PrivateKey, rec); err != nil {
				return "", fmt.Errorf("failed to persist active enrollment metadata: %w", err)
			}
		}
		_ = ws.saveCapabilitiesCacheLocked(existing.ID, ServicesFromCapabilities(capsResp))
		return "", safeSentinel(ErrActiveEnrollment, fmt.Sprintf(" (%s) for %s; use a different %s for another identity", existing.Record.Name, existing.Record.Origin, EnvDir))
	}

	var apiErr *RemoteAPIError
	if errors.As(probeErr, &apiErr) {
		switch {
		case (apiErr.Status == http.StatusForbidden && (apiErr.Code == "client_disabled" || apiErr.Code == "enrollment_expired")) ||
			(apiErr.Status == http.StatusUnauthorized && apiErr.Code == "certificate_expired"):
			// Authoritative enrollment-specific status+code directly establishes invalidity.
			// Generic 403 identity_inactive is intentionally excluded so a transient
			// namespace fence or authority check never replaces a valid same-issuer identity.
			return "", nil
		case apiErr.Status == http.StatusUpgradeRequired:
			return "", apiErr
		case apiErr.Status == http.StatusServiceUnavailable:
			// Locked, store_fenced, unavailable, issuer_unavailable, or 503
			// certificate_expired are NEVER proof that the existing identity is dead.
			return "", fmt.Errorf("cannot verify existing enrollment while gateway is unavailable (%s); keeping current workspace state", apiErr.Error())
		case apiErr.Status == http.StatusUnauthorized && (apiErr.Code == "unauthorized" || apiErr.Code == "issuer_changed"):
			// Pinned 401 (no acceptable client cert requested or issuer changed):
			// permits separate server-only bootstrap issuer check.
			return runIssuerRotationBootstrapCheck(ctx, existing, endpoint, bootstrapToken, nowFn)
		default:
			return "", fmt.Errorf("cannot verify existing enrollment (%s); keeping current workspace state", apiErr.Error())
		}
	}

	// Non-HTTP error: ONLY a remote client-certificate TLS alert permits the
	// separate server-only bootstrap check. DNS/TCP, pin/hostname mismatch,
	// timeout, ambiguous reset, or unclassified TLS failure is NEVER proof of
	// disable.
	if !isClientCertAlert(probeErr) {
		return "", fmt.Errorf("cannot verify existing enrollment: %s; keeping current workspace state", SanitizeDisplayText(probeErr.Error()))
	}

	return runIssuerRotationBootstrapCheck(ctx, existing, endpoint, bootstrapToken, nowFn)
}

// probeActiveIdentityMTLS probes GET /gw/v1/capabilities over a fresh pinned
// mTLS connection. In TLS 1.3 on fast links, a peer rejecting the client
// certificate immediately after Finished can close the socket and trigger a TCP
// RST/EPIPE before the client's HTTP write finishes draining the peer's TLS
// alert record. On a non-dial connection reset/EOF, this retries a bounded
// number of fresh connections to observe a qualifying TLS alert;
// dial/pin/hostname errors never retry and an ambiguous reset after retries
// still refuses replacement.
func probeActiveIdentityMTLS(
	ctx context.Context,
	existing *LoadedGeneration,
	endpoint EndpointConfig,
	nowFn func() time.Time,
) (CapabilitiesResponse, error) {
	var lastErr error
	for attempt := 0; attempt < maxMTLSProbeResetRetries; attempt++ {
		if attempt > 0 {
			timer := time.NewTimer(mtlsProbeResetBackoff)
			select {
			case <-ctx.Done():
				timer.Stop()
				return CapabilitiesResponse{}, ctx.Err()
			case <-timer.C:
			}
		}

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

		resp, probeErr := getCapabilities(ctx, mtlsClient, endpoint.Origin.Canonical)
		mtlsClient.CloseIdleConnections()
		if probeErr == nil {
			return resp, nil
		}
		lastErr = probeErr
		if !isRetryableReset(probeErr) {
			return CapabilitiesResponse{}, probeErr
		}
	}
	return CapabilitiesResponse{}, lastErr
}

func isRetryableReset(err error) bool {
	if err == nil {
		return false
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) && opErr.Op == "dial" {
		return false
	}
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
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

// isClientCertAlert reports whether err wraps a remote TLS alert specifically
// associated with client-certificate rejection by the peer.
func isClientCertAlert(err error) bool {
	if err == nil || isLocalServerCertError(err) {
		return false
	}
	alert, ok := remoteTLSAlertCode(err)
	return ok && isClientCertAlertCode(alert)
}

func isLocalServerCertError(err error) bool {
	if errors.Is(err, tlsutil.ErrServerCertVerification) {
		return true
	}
	var (
		certVerifyErr *tls.CertificateVerificationError
		unknownAuth   x509.UnknownAuthorityError
		certInvalid   x509.CertificateInvalidError
		hostErr       x509.HostnameError
		sysRootsErr   x509.SystemRootsError
	)
	return errors.As(err, &certVerifyErr) ||
		errors.As(err, &unknownAuth) ||
		errors.As(err, &certInvalid) ||
		errors.As(err, &hostErr) ||
		errors.As(err, &sysRootsErr)
}

func isClientCertAlertCode(code tls.AlertError) bool {
	switch code {
	case 42, // bad_certificate
		43,  // unsupported_certificate
		44,  // certificate_revoked
		45,  // certificate_expired
		46,  // certificate_unknown
		48,  // unknown_ca
		49,  // access_denied
		51,  // decrypt_error
		116: // certificate_required
		return true
	default:
		return false
	}
}

// remoteTLSAlertCode extracts a TLS alert code by concrete error type without
// inspecting error message text.
func remoteTLSAlertCode(err error) (tls.AlertError, bool) {
	var alert tls.AlertError
	if errors.As(err, &alert) {
		return alert, true
	}
	// Over TCP, Go's crypto/tls wraps remote peer alerts in
	// &net.OpError{Op: "remote error", Err: alert(code)} where alert is
	// crypto/tls's unexported uint8 alert type. Match the concrete type and
	// read its uint8 code instead of comparing error message strings.
	for e := err; e != nil; {
		var opErr *net.OpError
		if !errors.As(e, &opErr) {
			break
		}
		if opErr.Op == "remote error" && opErr.Err != nil {
			rv := reflect.ValueOf(opErr.Err)
			if rv.Kind() == reflect.Uint8 && rv.Type().PkgPath() == "crypto/tls" && rv.Type().Name() == "alert" {
				return tls.AlertError(rv.Uint()), true
			}
		}
		e = opErr.Err
	}
	return 0, false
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
	// Cached advisory enrollment_expires_at never locally blocks a valid leaf.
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
	if NeedsRenewal(gen, now) {
		updatedGen, newClient, didRenew, didPost, fatalErr, advisoryErr := performRenewal(ctx, ws, gen, endpoint, httpClient, nowFn)
		if fatalErr != nil {
			httpClient.CloseIdleConnections()
			if newClient != nil && newClient != httpClient {
				newClient.CloseIdleConnections()
			}
			return nil, fatalErr
		}
		gen = updatedGen
		httpClient = newClient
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

	// Emit <=3d enrollment age warning ONLY on gw's own control verbs.
	warnedExpiry := false
	if opts.Mode == CallModeControl && opts.Warnings != nil {
		warnedExpiry = emitEnrollmentExpiryWarning(opts.Warnings, gen.EnrollmentExpiresAt, nowFn().UTC())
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
) (outGen *LoadedGeneration, outClient *http.Client, didRenew bool, didPost bool, fatalErr error, advisoryErr error) {
	lock, err := ws.LockExclusiveContext(ctx)
	if err != nil {
		return gen, curClient, false, false, err, nil
	}
	defer lock.Unlock()

	// Reread the current generation under the workspace lock before renewing.
	fresh, err := ws.loadCurrentGenerationLocked()
	if err != nil {
		return gen, curClient, false, false, err, nil
	}
	if fresh.ID != gen.ID {
		return gen, curClient, false, false, withHint(fmt.Errorf("%w: workspace identity changed during renewal; retry the command", ErrGenerationRetired)), nil
	}
	if fresh.Record.Origin != endpoint.Origin.Canonical {
		return gen, curClient, false, false, fmt.Errorf("workspace origin changed to %s", fresh.Record.Origin), nil
	}

	now := nowFn().UTC()
	if !now.Before(fresh.NotAfter) {
		return gen, curClient, false, false, withHint(fmt.Errorf("%w at %s; run \"gw init\" to enroll a new identity", ErrCertificateExpired, fresh.NotAfter.Format(time.RFC3339))), nil
	}
	if now.Before(fresh.NotBefore) {
		return gen, curClient, false, false, safeSentinel(ErrCertificateNotYetValid, fmt.Sprintf(" until %s", fresh.NotBefore.Format(time.RFC3339))), nil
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
			return gen, curClient, false, false, err, nil
		}
		curClient.CloseIdleConnections()
		gen = fresh
		curClient = newClient
		if !NeedsRenewal(fresh, now) {
			return fresh, curClient, false, false, nil, nil
		}
	} else if !NeedsRenewal(fresh, now) {
		return fresh, curClient, false, false, nil, nil
	}

	resp, err := postRenew(ctx, curClient, endpoint.Origin.Canonical)
	if err != nil {
		if isFatalIdentityError(err) || isUpgradeRequired(err) {
			return gen, curClient, false, true, err, nil
		}
		return fresh, curClient, false, true, nil, err
	}

	updatedRec, err := verifyAndBuildRenewRecord(resp, fresh, nowFn().UTC())
	if err != nil {
		return fresh, curClient, false, true, nil, err
	}

	updatedGen, err := ws.updateGenerationRecordLocked(fresh.ID, fresh.PrivateKey, updatedRec)
	if err != nil {
		return gen, curClient, false, true, err, nil
	}

	if !resp.Renewed {
		return updatedGen, curClient, false, true, nil, nil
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
		return updatedGen, curClient, true, true, err, nil
	}
	curClient.CloseIdleConnections()
	return updatedGen, freshClient, true, true, nil, nil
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
) (GenerationRecord, error) {
	if resp.Origin != expectedOrigin {
		return GenerationRecord{}, errors.New("gateway returned mismatched origin")
	}
	if expectedIssuerSPKI != "" && !agentpki.EqualSPKIDigest(resp.IssuerSPKI, expectedIssuerSPKI) {
		return GenerationRecord{}, errors.New("gateway returned unexpected issuer SPKI")
	}
	nonce, err := agentpki.ParseNonceHex(resp.Nonce)
	if err != nil {
		return GenerationRecord{}, errors.New("gateway returned invalid nonce")
	}
	enrolledAt, err := time.Parse(time.RFC3339Nano, resp.EnrolledAt)
	if err != nil {
		return GenerationRecord{}, errors.New("gateway returned invalid enrolled_at")
	}
	notBefore, err := time.Parse(time.RFC3339Nano, resp.NotBefore)
	if err != nil {
		return GenerationRecord{}, errors.New("gateway returned invalid not_before")
	}
	notAfter, err := time.Parse(time.RFC3339Nano, resp.NotAfter)
	if err != nil {
		return GenerationRecord{}, errors.New("gateway returned invalid not_after")
	}
	enrollmentExpiresAt, err := time.Parse(time.RFC3339Nano, resp.EnrollmentExpiresAt)
	if err != nil {
		return GenerationRecord{}, errors.New("gateway returned invalid enrollment_expires_at")
	}
	if !now.Before(enrollmentExpiresAt) {
		return GenerationRecord{}, errors.New("gateway returned already-expired enrollment_expires_at")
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
		return GenerationRecord{}, fmt.Errorf("verify enrolled certificate: %w", err)
	}
	if !principal.NotBefore().Equal(notBefore.UTC()) || !principal.NotAfter().Equal(notAfter.UTC()) {
		return GenerationRecord{}, errors.New("gateway response validity timestamps do not match signed certificate")
	}

	return GenerationRecord{
		Version:             recordSchemaVersion,
		Origin:              resp.Origin,
		Name:                principal.Name(),
		Client:              principal.Client(),
		PrincipalID:         principal.ID(),
		Nonce:               resp.Nonce,
		IssuerSPKI:          principal.IssuerSPKIDigest(),
		LeafSPKI:            principal.LeafSPKIDigest(),
		EnrolledAt:          enrolledAt.UTC().Format(time.RFC3339Nano),
		NotBefore:           principal.NotBefore().Format(time.RFC3339Nano),
		NotAfter:            principal.NotAfter().Format(time.RFC3339Nano),
		EnrollmentExpiresAt: enrollmentExpiresAt.UTC().Format(time.RFC3339Nano),
		CertificatePEM:      resp.Certificate,
		IssuerCertPEM:       resp.IssuerCert,
		UpdatedAt:           now.UTC().Format(time.RFC3339Nano),
	}, nil
}

func verifyAndBuildRenewRecord(
	resp enrollproto.RenewResponse,
	existing *LoadedGeneration,
	now time.Time,
) (GenerationRecord, error) {
	if resp.Name != existing.Record.Name || resp.Client != existing.Record.Client || resp.PrincipalID != existing.Record.PrincipalID {
		return GenerationRecord{}, errors.New("gateway renewal response does not match enrolled identity")
	}
	if !agentpki.EqualSPKIDigest(resp.IssuerSPKI, existing.Record.IssuerSPKI) {
		return GenerationRecord{}, errors.New("gateway renewal response changed issuer SPKI")
	}
	issuerCert, err := agentpki.ParseAndValidateCACert([]byte(resp.IssuerCert))
	if err != nil {
		return GenerationRecord{}, fmt.Errorf("gateway renewal response issuer cert invalid: %w", err)
	}
	if !agentpki.EqualSPKIDigest(agentpki.SPKIDigest(issuerCert.RawSubjectPublicKeyInfo), existing.Record.IssuerSPKI) {
		return GenerationRecord{}, errors.New("gateway renewal response issuer cert SPKI mismatch")
	}
	enrollmentExpiresAt, err := time.Parse(time.RFC3339Nano, resp.EnrollmentExpiresAt)
	if err != nil {
		return GenerationRecord{}, errors.New("gateway renewal response enrollment_expires_at invalid")
	}

	rec := existing.Record
	rec.IssuerCertPEM = resp.IssuerCert
	rec.EnrollmentExpiresAt = enrollmentExpiresAt.UTC().Format(time.RFC3339Nano)
	rec.UpdatedAt = now.UTC().Format(time.RFC3339Nano)

	if !resp.Renewed {
		return rec, nil
	}

	if resp.Certificate == "" || resp.NotBefore == "" || resp.NotAfter == "" {
		return GenerationRecord{}, errors.New("gateway renewal response missing renewed certificate")
	}
	notBefore, err := time.Parse(time.RFC3339Nano, resp.NotBefore)
	if err != nil {
		return GenerationRecord{}, errors.New("gateway renewal response not_before invalid")
	}
	notAfter, err := time.Parse(time.RFC3339Nano, resp.NotAfter)
	if err != nil {
		return GenerationRecord{}, errors.New("gateway renewal response not_after invalid")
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
		return GenerationRecord{}, fmt.Errorf("verify renewed certificate: %w", err)
	}
	if !principal.NotBefore().Equal(notBefore.UTC()) || !principal.NotAfter().Equal(notAfter.UTC()) {
		return GenerationRecord{}, errors.New("gateway renewal timestamps do not match signed certificate")
	}

	rec.CertificatePEM = resp.Certificate
	rec.NotBefore = principal.NotBefore().Format(time.RFC3339Nano)
	rec.NotAfter = principal.NotAfter().Format(time.RFC3339Nano)
	return rec, nil
}
