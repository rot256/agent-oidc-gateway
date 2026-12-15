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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/agentpki"
	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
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

// GrantNeed names a missing grant returned by Bxtion when safe to
// disclose. SourceIP is set for an AWS grant bound to a source address,
// MaxRedemptions for a raw secret's redemption budget. Refused is set when
// Bxtion policy refuses a request for the pair, so the agent must ask the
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
	RequiresIntent bool       `json:"requires_intent,omitzero"`
	Standing       bool       `json:"standing,omitzero"`
	Alternative    *GrantNeed `json:"alternative,omitempty"`
}

// ErrCertificateExpired indicates the local enrolled client certificate is
// expired or outside its validity window.
var ErrCertificateExpired = errors.New("client certificate expired")

// ErrCertificateNotYetValid indicates the local enrolled client certificate's
// NotBefore is in the future.
var ErrCertificateNotYetValid = errors.New("client certificate is not valid")

// ErrGatewayLocked is matched by errors.Is when Bxtion responds with
// HTTP 503 and error code "locked".
var ErrGatewayLocked = errors.New("the Bxtion server is locked; an operator must unlock it before agents can use it")

// ErrGatewayShuttingDown is matched by errors.Is when Bxtion responds with
// HTTP 503 and error code "shutting_down".
var ErrGatewayShuttingDown = errors.New("the Bxtion server is shutting down")

// ErrOriginMismatch indicates the workspace is enrolled for a different Bxtion
// origin than GW_ORIGIN.
var ErrOriginMismatch = errors.New("workspace origin mismatch")

type originMismatchError struct {
	enrolled   string
	configured string
}

func (e *originMismatchError) Error() string {
	return fmt.Sprintf("workspace is enrolled for %s, not %s; run \"bx init --replace\" to replace it or set %s to a different directory", e.enrolled, e.configured, EnvDir)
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

// RemoteAPIError represents a structured JSON error returned by Bxtion
// over a verified pinned HTTPS connection.
type RemoteAPIError struct {
	Status       int
	Code         errcode.Code
	RawCode      string
	RetryAfter   int
	minGWVersion string
	Pairs        []PairIssue
	Need         []GrantNeed
	// ProjectTitle and ItemURL describe a project_not_found refusal: the
	// title that matched no project and the issue or pull request being
	// edited, if any.
	ProjectTitle string
	ItemURL      string
	// policyMessage is Bxtion's explanation of a permission_denied
	// refusal: what to do instead, or to ask the human.
	policyMessage string
	// targetMessage is Bxtion's explanation of an invalid_target
	// refusal: why the named target does not fit the permission.
	targetMessage string
	// reasonMessage is Bxtion's own description of an error whose
	// code it sends for several causes (gatewayReasonCodes), shown
	// instead of the code's fixed description.
	reasonMessage        string
	awsCandidates        []AWSSelection
	awsOmittedCandidates int
}

// ErrPendingRequestGone indicates that a selected pending request is no longer available.
var ErrPendingRequestGone = errors.New("this pending request is no longer available; run \"bx wait\" to check the latest request")

// ErrPendingRequestLost indicates that Bxtion no longer knows the
// pending request bx was waiting on: pending requests do not survive a
// Bxtion restart.
var ErrPendingRequestLost = errors.New("request no longer exists on Bxtion: pending requests do not survive a restart; run \"bx add\" again")

func (e *RemoteAPIError) isPendingRequestGone() bool {
	return e != nil && e.Status == http.StatusGone && e.Code == errcode.PendingRequestGone
}

func (e *RemoteAPIError) isLocked() bool {
	return e != nil && e.Status == http.StatusServiceUnavailable && e.Code == errcode.Locked
}

// invalidTarget reports whether Bxtion refused the target as not
// fitting the permission (HTTP 400 "invalid_target"), with its explanation.
func (e *RemoteAPIError) invalidTarget() (string, bool) {
	if e == nil || e.Status != http.StatusBadRequest || e.Code != errcode.InvalidTarget {
		return "", false
	}
	return e.targetMessage, true
}

func (e *RemoteAPIError) isShuttingDown() bool {
	return e != nil && e.Status == http.StatusServiceUnavailable && e.Code == errcode.ShuttingDown
}

// Error formats a safe diagnostic mapped from Status and Code without echoing
// untrusted remote message bodies. Unknown Bxtion codes are still shown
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
			return fmt.Sprintf("bx %s is too old. Upgrade bx to %s or later.", buildinfo.Version, e.minGWVersion)
		}
		return fmt.Sprintf("Bxtion rejected bx %s. Upgrade bx.", buildinfo.Version)
	}
	if !e.Code.IsZero() {
		if desc, _, ok := safeRemoteErrorInfo(e.Status, e.Code); ok {
			if e.reasonMessage != "" {
				return fmt.Sprintf("Bxtion error (%d %s): %s", e.Status, e.Code, e.reasonMessage)
			}
			if e.policyMessage != "" {
				return fmt.Sprintf("Bxtion error (%d %s): %s: %s", e.Status, e.Code, desc, e.policyMessage)
			}
			return fmt.Sprintf("Bxtion error (%d %s): %s", e.Status, e.Code, desc)
		}
	}
	rawCode := e.RawCode
	if rawCode == "" {
		rawCode = e.Code.String()
	}
	if code := SanitizeDisplayText(strings.TrimSpace(rawCode)); code != "" {
		if len(code) > 64 {
			code = code[:64]
		}
		return fmt.Sprintf("Bxtion error (%d %s)", e.Status, code)
	}
	return fmt.Sprintf("Bxtion error (HTTP %d)", e.Status)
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
// responses, and ErrIdentityRejected when Bxtion no longer accepts the
// identity (see rejectsIdentity).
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
	if e.rejectsIdentity() {
		return ErrIdentityRejected
	}
	return nil
}

// rejectsIdentity reports whether Bxtion answered that it no longer
// accepts the presented identity: the enrollment expired, its client was
// cut off or removed, or its certificate expired or comes from a rotated
// client CA. A 503 certificate_expired (Bxtion could not publish a
// certificate) and 403 identity_inactive are not rejections.
func (e *RemoteAPIError) rejectsIdentity() bool {
	switch {
	case e.Status == http.StatusForbidden && (e.Code == errcode.ClientDisabled || e.Code == errcode.EnrollmentExpired):
		return true
	case e.Status == http.StatusUnauthorized && (e.Code == errcode.CertificateExpired || e.Code == errcode.IssuerChanged):
		return true
	default:
		return false
	}
}

// remoteErrorInfo describes one Bxtion error code gw explains.
type remoteErrorInfo struct {
	status  int
	code    errcode.Code
	desc    string
	hasHint bool
}

// remoteErrors lists Bxtion error codes gw recognizes, with the
// diagnostic it prints for each. The agent skill drift test checks every
// code against skill/ (see RemoteErrorCodes).
var remoteErrors = []remoteErrorInfo{
	{http.StatusUnauthorized, errcode.Unauthorized, "authentication required or bootstrap token rejected", false},
	{http.StatusUnauthorized, errcode.CertificateExpired, "client certificate expired; run \"bx init\" to replace this identity", true},
	{http.StatusUnauthorized, errcode.IssuerChanged, "client certificate issuer changed; run \"bx init\" to replace this identity", true},
	{http.StatusUnauthorized, errcode.CertificateInvalid, "client certificate does not match active enrollment", false},
	{http.StatusForbidden, errcode.ClientDisabled, "enrollment is disabled; run \"bx init\" to replace this identity", true},
	{http.StatusForbidden, errcode.EnrollmentExpired, "enrollment has expired; run \"bx init\" to replace this identity", true},
	{http.StatusForbidden, errcode.IdentityInactive, "this identity no longer has active access", false},
	{http.StatusForbidden, errcode.PermissionDenied, "request denied by Bxtion policy", false},
	{http.StatusForbidden, errcode.GrantMissing, "a matching grant is required", false},
	{http.StatusForbidden, errcode.CutoffActive, "the Bxtion clock has not passed the client cutoff", false},
	{http.StatusBadRequest, errcode.InvalidInput, "invalid operation input", false},
	{http.StatusBadRequest, errcode.LabelNotFound, "a supplied label does not exist in this repository", false},
	{http.StatusNotFound, errcode.ProjectOwnerUnknown, "the project owner is neither a user nor an organization Bxtion's GitHub credential can see", false},
	{http.StatusNotFound, errcode.ProjectResourceNotFound, "the URL names no issue or pull request Bxtion's GitHub credential can see", false},
	{http.StatusNotFound, errcode.ProjectItemNotFound, "the item ID names no project item GitHub can resolve", false},
	{http.StatusNotFound, errcode.ProjectDraftNotFound, "the draft issue ID names no draft issue GitHub can resolve", false},
	{http.StatusNotFound, errcode.ProjectIDNotFound, "the project ID names no project GitHub can resolve", false},
	{http.StatusNotFound, errcode.OrgProjectNotFound, "the organization has no project with this number, or none Bxtion's GitHub credential can see", false},
	{http.StatusNotFound, errcode.UserProjectNotFound, "the user has no project with this number, or none Bxtion's GitHub credential can see", false},
	{http.StatusBadRequest, errcode.ProjectNotFound, "a project title matches no open project linked to the repository or owned by its organization", false},
	{http.StatusBadRequest, errcode.UpstreamRejected, "GitHub rejected the request; check the target and supplied fields", true},
	{http.StatusUnprocessableEntity, errcode.UpstreamRejected, "GitHub rejected the request; check the target and supplied fields", true},
	{http.StatusBadRequest, errcode.OriginMismatch, "request origin does not match Bxtion origin", false},
	{http.StatusBadRequest, errcode.InvalidCSR, "invalid enrollment CSR", false},
	{http.StatusBadRequest, errcode.InvalidJSON, "invalid JSON request body", false},
	{http.StatusBadRequest, errcode.InvalidQuery, "invalid request query parameters", false},
	{http.StatusBadRequest, errcode.InvalidRequest, "invalid request parameters", false},
	{http.StatusBadRequest, errcode.InvalidPairs, "one or more pairs in the request are invalid", false},
	{http.StatusBadRequest, errcode.TooManyPairs, "too many pairs in batch (maximum 128)", false},
	{http.StatusBadRequest, errcode.InvalidPublicKey, "Bxtion rejected the SSH public key", false},
	{http.StatusNotFound, errcode.NotFound, "Bxtion route not found", false},
	{http.StatusNotFound, errcode.SSHNotConfigured, "SSH is not configured on this Bxtion", false},
	{http.StatusNotFound, errcode.GithubNotConfigured, "GitHub is not configured on this Bxtion", false},
	{http.StatusNotFound, errcode.RepositoryMoved, "GitHub reports that the repository was renamed or transferred; use its current name", true},
	{http.StatusNotFound, errcode.IssueTransferred, "GitHub reports that the issue was transferred to another repository", false},
	{http.StatusNotFound, errcode.TopicNotFound, "documentation topic not found; run \"bx docs\" for overview", true},
	{http.StatusNotFound, errcode.RequestNotFound, "request not found", false},
	{http.StatusNotFound, errcode.GrantNotFound, "no live grant matches the specified ID", false},
	{http.StatusNotFound, errcode.StoredMissing, "no stored secret matches this reference", false},
	{http.StatusMethodNotAllowed, errcode.MethodNotAllowed, "HTTP method not allowed", false},
	{http.StatusConflict, errcode.IssuerMismatch, "Bxtion client issuer changed during enrollment; retry \"bx init\"", true},
	{http.StatusConflict, errcode.ConfigChanged, "Bxtion configuration changed during request; retry", true},
	{http.StatusConflict, errcode.AccessChanged, "access changed during the request; retry", true},
	{http.StatusConflict, errcode.QuotaExceeded, "Bxtion cannot enroll more agents for now; wait for old enrollments to expire or ask the Bxtion owner", true},
	{http.StatusConflict, errcode.HeadChanged, "pull request head changed; review the current tip before merging", true},
	{http.StatusConflict, errcode.BaseChanged, "pull request base branch changed before merging; retry after checking the target branch", true},
	{http.StatusConflict, errcode.MergeQueue, "pull request uses a merge queue; merge it on GitHub", true},
	{http.StatusConflict, errcode.MergeRefused, "GitHub refused to merge this pull request", false},
	{http.StatusNotFound, errcode.RepoNotFound, "GitHub repository not found, or Bxtion's GitHub credential cannot access it; check OWNER/REPO", true},
	{http.StatusConflict, errcode.RepositoryIdentityChanged, "the repository is no longer the one the grant was approved for (deleted and recreated, or another repository took its name); remove the grant with \"bx rm\" and request it again with \"bx add\"", true},
	{http.StatusConflict, errcode.PendingRepoChanged, "the repository is no longer the one the pending request named (deleted and recreated, or another repository took its name); clear the pending request with \"bx clear\" and run \"bx add\" again", true},
	{http.StatusConflict, errcode.WorkflowAmbiguous, "more than one workflow matches; use its ID or file name", true},
	{http.StatusConflict, errcode.PRClosed, "the pull request is closed", false},
	{http.StatusConflict, errcode.PRRevisionChanged, "the pull request changed while loading the result; retry the request", true},
	{http.StatusConflict, errcode.IssuesDisabled, "issues are disabled for this repository", false},
	{http.StatusConflict, errcode.RunInProgress, "workflow run is still in progress; logs will be available when it is complete", true},
	{http.StatusConflict, errcode.JobInProgress, "workflow job is still in progress; logs will be available when it is complete", true},
	{http.StatusForbidden, errcode.UpstreamForbidden, "GitHub refused the request; Bxtion's GitHub credential may lack the permission, GitHub may not allow this action on the target, or GitHub may be applying a secondary rate limit; retrying immediately will not help", false},
	{http.StatusGone, errcode.UpstreamGone, "GitHub no longer has these logs, for example because they are past their retention period", false},
	{http.StatusUnprocessableEntity, errcode.TooManyJobLogs, "more than 25 jobs need their logs downloaded one by one; select one job with --job", true},
	{http.StatusRequestEntityTooLarge, errcode.BodyTooLarge, "request body exceeds size limit", false},
	{http.StatusRequestEntityTooLarge, errcode.ValueTooLarge, "secret exceeds 64 KiB limit", false},
	{http.StatusTooManyRequests, errcode.TokenizeLimit, "this identity already has 64 stored secrets; delete unused secrets with \"bx tokenize --delete\" and try again", true},
	{http.StatusTooManyRequests, errcode.TokenizeCapacity, "Bxtion stored secret memory limit reached; delete unused secrets with \"bx tokenize --delete\" and try again", true},
	{http.StatusTooManyRequests, errcode.RateLimited, "rate limit exceeded; retry later", true},
	{http.StatusTooManyRequests, errcode.LimitReached, "Bxtion limit reached for this identity or client; retry or release unused access", true},
	{http.StatusBadGateway, errcode.UpstreamUnavailable, "Bxtion could not verify target with upstream service; retry", true},
	{http.StatusBadGateway, errcode.RequestInterrupted, "Bxtion could not finish checking this request; retry", true},
	{http.StatusBadGateway, errcode.LabelsRefused, "GitHub did not accept the requested issue labels", false},
	{http.StatusBadGateway, errcode.ChecksForbidden, "GitHub does not let Bxtion's credential read checks; it needs Checks and Commit statuses read access", false},
	{http.StatusBadGateway, errcode.ResultTooLarge, "complete GitHub result exceeds Bxtion limit", false},
	{http.StatusServiceUnavailable, errcode.ShuttingDown, "Bxtion is shutting down", false},
	{http.StatusServiceUnavailable, errcode.StoreFenced, "Bxtion namespace store is fenced pending operator verification", false},
	{http.StatusServiceUnavailable, errcode.StoreUnavailable, "Bxtion namespace store is unavailable", false},
	{http.StatusServiceUnavailable, errcode.IssuerUnavailable, "Bxtion client issuer is unavailable", false},
	{http.StatusServiceUnavailable, errcode.ClockNotAdvanced, "the Bxtion clock is not ready for enrollment", false},
	{http.StatusServiceUnavailable, errcode.CertificateExpired, "Bxtion could not publish a valid certificate; retry", true},
	{http.StatusInternalServerError, errcode.InternalError, "Bxtion could not complete the request", false},
	{http.StatusInternalServerError, errcode.InvalidRawValue, "the raw secret cannot be delivered as an environment value", false},
}

// gatewayReasonCodes are the codes Bxtion sends for several causes,
// each with its own message: upstream_unavailable for an unavailable GitHub,
// a failed repository lookup, GitHub's log storage, AWS or a Cloudflare
// lookup; upstream_forbidden for a refused request, a refused repository
// lookup or a token without a scope; upstream_gone and result_too_large
// for GitHub results and logs; tokenize_capacity for an identity's or the
// Bxtion's limit. The fixed description cannot say which cause it was,
// so gw shows Bxtion's message (written by Bxtion, never
// GitHub's) and keeps the code.
var gatewayReasonCodes = []errcode.Code{
	errcode.UpstreamUnavailable,
	errcode.UpstreamForbidden,
	errcode.UpstreamGone,
	errcode.ResultTooLarge,
	errcode.TokenizeCapacity,
}

// inlineRemoteErrorCodes lists codes handled directly at their call sites
// rather than through remoteErrors.
var inlineRemoteErrorCodes = []errcode.Code{
	errcode.PendingRequestGone,
	errcode.Locked,
	errcode.RawSizeLimit,
	errcode.GrantExpiring,
	errcode.BearerLimit,
	errcode.AWSTargetRequired,
	errcode.AWSPolicyTooLarge,
	errcode.InvalidTarget,
	errcode.SourceIPRequired,
}

// RemoteErrorCodes returns every Bxtion error code gw recognizes, in table
// order followed by the codes handled where they occur.
func RemoteErrorCodes() []string {
	var seen []errcode.Code
	for _, e := range remoteErrors {
		if !slices.Contains(seen, e.code) {
			seen = append(seen, e.code)
		}
	}
	for _, c := range inlineRemoteErrorCodes {
		if !slices.Contains(seen, c) {
			seen = append(seen, c)
		}
	}
	codes := make([]string, len(seen))
	for i, c := range seen {
		codes[i] = c.String()
	}
	return codes
}

func safeRemoteErrorInfo(status int, code errcode.Code) (desc string, hasHint bool, ok bool) {
	if code.IsZero() {
		return "", false, false
	}
	for _, e := range remoteErrors {
		if e.status == status && e.code == code {
			return e.desc, e.hasHint, true
		}
	}
	return "", false, false
}

type wirePairIssue struct {
	Index       int        `json:"index"`
	Code        string     `json:"code"`
	Message     string     `json:"message"`
	Usage       string     `json:"usage"`
	Suggestion  string     `json:"suggestion"`
	Alternative *GrantNeed `json:"alternative"`
	Capability  string     `json:"capability"`
	Pair        string     `json:"pair"`
}

type apiErrorEnvelope struct {
	Error struct {
		Code                 string          `json:"code"`
		Message              string          `json:"message"`
		Pairs                []wirePairIssue `json:"pairs"`
		Need                 []GrantNeed     `json:"need"`
		AWSCandidates        json.RawMessage `json:"candidates"`
		AWSOmittedCandidates int             `json:"omitted_candidates"`
		ProjectTitle         string          `json:"project_title"`
		ItemURL              string          `json:"item_url"`
	} `json:"error"`
}

// SessionOptions configures OpenGatewaySession.
type SessionOptions struct {
	Cwd                string
	Mode               CallMode
	ExpectedGeneration string // optional; when set, fails if workspace current != ExpectedGeneration
	Getenv             GetenvFunc
	Now                func() time.Time
	Warnings           io.Writer // stderr for CallModeControl warnings only
	// Notices receives the one line gw prints when it enrolls on its own,
	// in every mode; nil means os.Stderr.
	Notices io.Writer
	// LeftoverReported optionally shares an invocation-wide atomic guard so
	// abandoned staging directories are scanned at most once per invocation
	// even if session setup fails.
	LeftoverReported *atomic.Bool
	// LegacyWarner deduplicates deprecation warnings for legacy gw aliases
	// across one invocation.
	LegacyWarner *LegacyWarner
	// DetectSourceIP finds the public source IP that standing AWS access
	// binds credentials to; nil uses PublicIPv4.
	DetectSourceIP func(context.Context, GetenvFunc) (string, error)
	checkWorkspace func(*Workspace) error
	// nativeWhenNotEnrolled marks a wrapper that runs the native tool when
	// nothing is enrolled, so it never makes a first enrollment. It still
	// replaces an enrolled identity Bxtion rejects.
	nativeWhenNotEnrolled bool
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

	genMu            sync.RWMutex
	cwd              string
	getenv           GetenvFunc
	mode             CallMode
	warnings         io.Writer
	warnMu           sync.Mutex
	warnedExpiry     bool
	leftoverReported *atomic.Bool

	pollMu      sync.Mutex
	pollClients map[time.Duration]*http.Client
}

// rediscoverMigratedWorkspace re-runs workspace discovery after a concurrent
// .gw -> .bx migration invalidated s.Workspace.Path, swapping s.Workspace only
// when the rediscovered path resolves to the exact same directory inode.
func (s *GatewaySession) rediscoverMigratedWorkspace(ctx context.Context) error {
	if s == nil || s.Workspace == nil || s.Workspace.dirFD < 0 {
		return ErrWorkspaceRelocated
	}
	var oldSt syscall.Stat_t
	if err := syscall.Fstat(s.Workspace.dirFD, &oldSt); err != nil {
		return fmt.Errorf("stat open workspace descriptor: %w", err)
	}
	fresh, err := DiscoverExisting(ctx, s.cwd, s.getenv)
	if err != nil {
		return err
	}
	var newSt syscall.Stat_t
	if err := syscall.Fstat(fresh.dirFD, &newSt); err != nil {
		_ = fresh.Close()
		return fmt.Errorf("stat rediscovered workspace descriptor: %w", err)
	}
	if !sameFileIdentity(oldSt, newSt) {
		_ = fresh.Close()
		return ErrWorkspaceRelocated
	}
	s.genMu.Lock()
	oldWS := s.Workspace
	s.Workspace = fresh
	s.genMu.Unlock()
	if oldWS != nil {
		_ = oldWS.Close()
	}
	return nil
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

// WarnLeftoverStageDirs reports any abandoned temporary enrollment directories
// next to the session's workspace at most once per session/invocation, skipping
// if auto-enrollment already reported them during session setup. Concurrency is
// guarded atomically with all directory I/O performed outside any lock.
func (s *GatewaySession) WarnLeftoverStageDirs(w io.Writer) {
	if s == nil || s.Workspace == nil || w == nil {
		return
	}
	if s.leftoverReported != nil && !s.leftoverReported.CompareAndSwap(false, true) {
		return
	}
	WarnLeftoverStageDirs(w, s.Workspace.Path)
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
// 32 MiB, so the whole exchange may take up to Bxtion's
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
			"bx: warning: enrollment deadline (%s) has passed; if Bxtion rejects this identity, run \"bx init\"",
			exp.UTC().Format(time.RFC3339),
		)
		fmt.Fprintln(w, SanitizeDisplayText(msg))
		return true
	case rem <= enrollmentWarnThreshold:
		msg := fmt.Sprintf(
			"bx: warning: enrollment expires in %s (%s); run \"bx init\" after it expires, or set %s to enroll a separate workspace sooner",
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
// Bxtion itself decides whether the leaf can be extended against its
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

// OpenGatewaySession discovers the workspace (enrolling it first when it has
// no enrollment and a bootstrap token is set, see autoEnroll), loads per-invocation pinned
// endpoint configuration, enforces origin equality (and ExpectedGeneration if
// specified), performs daily on-demand renewal under the workspace lock when
// eligible (switching to a fresh client transport after installing a renewed
// leaf), and emits <=3-day enrollment age or advisory renewal warnings ONLY
// when Mode == CallModeControl.
//
// Offline commands must never call OpenGatewaySession.
func OpenGatewaySession(ctx context.Context, opts SessionOptions) (*GatewaySession, error) {
	if opts.LeftoverReported == nil {
		opts.LeftoverReported = new(atomic.Bool)
	}
	ws, enrolled, err := discoverOrEnrollTracked(ctx, opts)
	if err != nil {
		return nil, err
	}
	s, err := openGatewaySession(ctx, opts, ws)
	if err != nil {
		return nil, err
	}
	if enrolled {
		s.leftoverReported.Store(true)
	}
	return s, nil
}

// openGatewaySession takes ownership of an already validated workspace. When
// the workspace has no enrollment, or Bxtion no longer accepts it, it
// enrolls (see autoEnroll) and opens the session on the new identity.
func openGatewaySession(ctx context.Context, opts SessionOptions, ws *Workspace) (*GatewaySession, error) {
	if opts.LeftoverReported == nil {
		opts.LeftoverReported = new(atomic.Bool)
	}
	s, err := openGatewaySessionOnce(ctx, opts, ws)
	if err == nil || opts.ExpectedGeneration != "" || !needsEnrollment(err) ||
		(opts.nativeWhenNotEnrolled && errors.Is(err, ErrNotEnrolled)) {
		return s, err
	}
	if err := autoEnroll(ctx, opts, err); err != nil {
		return nil, err
	}
	ws, err = DiscoverExisting(ctx, opts.Cwd, opts.Getenv)
	if err != nil {
		return nil, err
	}
	s, err = openGatewaySessionOnce(ctx, opts, ws)
	if err != nil {
		return nil, err
	}
	s.leftoverReported.Store(true)
	return s, nil
}

func openGatewaySessionOnce(ctx context.Context, opts SessionOptions, ws *Workspace) (*GatewaySession, error) {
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

	if ws != nil && ws.LegacyStateDir {
		warnLegacyWorkspaceOnce(ws, opts.LegacyWarner, firstNonNilWriter(opts.Warnings, opts.Notices))
	}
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
		return nil, withHint(fmt.Errorf("%w at %s; run \"bx init\" to enroll a new identity", ErrCertificateExpired, gen.NotAfter.Format(time.RFC3339)))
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
				return nil, withHint(fmt.Errorf("%w at %s; run \"bx init\" to enroll a new identity", ErrCertificateExpired, gen.NotAfter.Format(time.RFC3339)))
			}
			if opts.Mode == CallModeControl && opts.Warnings != nil {
				msg := fmt.Sprintf("bx: warning: certificate renewal failed (%s); continuing with current certificate", FormatClientError(advisoryErr))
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

	leftoverFlag := opts.LeftoverReported
	if leftoverFlag == nil {
		leftoverFlag = new(atomic.Bool)
	}
	success = true
	return &GatewaySession{
		Workspace:        ws,
		Generation:       gen,
		Endpoint:         endpoint,
		HTTPClient:       httpClient,
		Renewed:          renewed,
		nowFn:            nowFn,
		renewPosted:      renewPosted,
		cwd:              opts.Cwd,
		getenv:           getenv,
		mode:             opts.Mode,
		warnings:         opts.Warnings,
		warnedExpiry:     warnedExpiry,
		leftoverReported: leftoverFlag,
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
		return gen, curClient, time.Time{}, false, false, withHint(fmt.Errorf("%w at %s; run \"bx init\" to enroll a new identity", ErrCertificateExpired, fresh.NotAfter.Format(time.RFC3339))), nil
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
	return errors.Is(err, ErrIdentityRejected)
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
	expectedOrigin, expectedIssuerSPKI string,
	pubKey *mldsa.PublicKey,
	now time.Time,
) (GenerationRecord, time.Time, error) {
	if resp.Origin != expectedOrigin {
		return GenerationRecord{}, time.Time{}, errors.New("origin returned by Bxtion does not match the request")
	}
	if expectedIssuerSPKI != "" && !agentpki.EqualSPKIDigest(resp.IssuerSPKI, expectedIssuerSPKI) {
		return GenerationRecord{}, time.Time{}, errors.New("unexpected issuer SPKI returned by Bxtion")
	}
	nonce, err := agentpki.ParseNonceHex(resp.Nonce)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("invalid nonce returned by Bxtion")
	}
	enrolledAt, err := time.Parse(time.RFC3339Nano, resp.EnrolledAt)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("invalid enrolled_at returned by Bxtion")
	}
	notBefore, err := time.Parse(time.RFC3339Nano, resp.NotBefore)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("invalid not_before returned by Bxtion")
	}
	notAfter, err := time.Parse(time.RFC3339Nano, resp.NotAfter)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("invalid not_after returned by Bxtion")
	}
	enrollmentExpiresAt, err := time.Parse(time.RFC3339Nano, resp.EnrollmentExpiresAt)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("invalid enrollment_expires_at returned by Bxtion")
	}
	if !now.Before(enrollmentExpiresAt) {
		return GenerationRecord{}, time.Time{}, errors.New("expired enrollment_expires_at returned by Bxtion")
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
		resp.PrincipalID,
		now,
	)
	if err != nil {
		return GenerationRecord{}, time.Time{}, fmt.Errorf("verify enrolled certificate: %w", err)
	}
	if !principal.NotBefore().Equal(notBefore.UTC()) || !principal.NotAfter().Equal(notAfter.UTC()) {
		return GenerationRecord{}, time.Time{}, errors.New("validity timestamps from Bxtion do not match the signed certificate")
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
		return GenerationRecord{}, time.Time{}, errors.New("renewal response from Bxtion does not match the enrolled identity")
	}
	if !agentpki.EqualSPKIDigest(resp.IssuerSPKI, existing.Record.IssuerSPKI) {
		return GenerationRecord{}, time.Time{}, errors.New("issuer SPKI changed in the renewal response from Bxtion")
	}
	issuerCert, err := agentpki.ParseAndValidateCACert([]byte(resp.IssuerCert))
	if err != nil {
		return GenerationRecord{}, time.Time{}, fmt.Errorf("invalid issuer certificate in the renewal response from Bxtion: %w", err)
	}
	if !agentpki.EqualSPKIDigest(agentpki.SPKIDigest(issuerCert.RawSubjectPublicKeyInfo), existing.Record.IssuerSPKI) {
		return GenerationRecord{}, time.Time{}, errors.New("issuer certificate SPKI mismatch in the renewal response from Bxtion")
	}
	enrollmentExpiresAt, err := time.Parse(time.RFC3339Nano, resp.EnrollmentExpiresAt)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("invalid enrollment_expires_at in the renewal response from Bxtion")
	}

	rec := existing.Record
	rec.IssuerCertPEM = resp.IssuerCert
	rec.UpdatedAt = now.UTC().Format(time.RFC3339Nano)

	if !resp.Renewed {
		return rec, enrollmentExpiresAt.UTC(), nil
	}

	if resp.Certificate == "" || resp.NotBefore == "" || resp.NotAfter == "" {
		return GenerationRecord{}, time.Time{}, errors.New("missing renewed certificate in the response from Bxtion")
	}
	notBefore, err := time.Parse(time.RFC3339Nano, resp.NotBefore)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("invalid not_before in the renewal response from Bxtion")
	}
	notAfter, err := time.Parse(time.RFC3339Nano, resp.NotAfter)
	if err != nil {
		return GenerationRecord{}, time.Time{}, errors.New("invalid not_after in the renewal response from Bxtion")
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
		existing.Record.PrincipalID,
		now,
	)
	if err != nil {
		return GenerationRecord{}, time.Time{}, fmt.Errorf("verify renewed certificate: %w", err)
	}
	if !principal.NotBefore().Equal(notBefore.UTC()) || !principal.NotAfter().Equal(notAfter.UTC()) {
		return GenerationRecord{}, time.Time{}, errors.New("renewal timestamps from Bxtion do not match the signed certificate")
	}

	rec.CertificatePEM = resp.Certificate
	rec.NotBefore = principal.NotBefore().Format(time.RFC3339Nano)
	rec.NotAfter = principal.NotAfter().Format(time.RFC3339Nano)
	return rec, enrollmentExpiresAt.UTC(), nil
}
