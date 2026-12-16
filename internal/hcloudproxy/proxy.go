package hcloudproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy"
)

const (
	// DefaultCloudBaseURL is the production Hetzner Cloud API base URL.
	DefaultCloudBaseURL = "https://api.hetzner.cloud/v1"
	// DefaultHetznerBaseURL is the production Hetzner API (Storage Boxes) base URL.
	DefaultHetznerBaseURL = "https://api.hetzner.com/v1"

	cloudPrefix          = "/hcloud/"
	hetznerPrefix        = "/hetzner/"
	defaultPreflightWait = 15 * time.Second

	// maxRequestBodyBytes is the fixed cap on request bodies buffered in memory
	// for policy inspection before dispatching to Hetzner.
	maxRequestBodyBytes int64 = 64 << 20

	// maxBufferedResponseBytes is the fixed cap on upstream responses buffered
	// in memory (pre-flight policy lookups and record-scoped DNS zone
	// projection).
	maxBufferedResponseBytes int64 = 64 << 20
)

var (
	// DecisionReasonBodyTooLarge is the audit decision reason logged when a
	// proxied Hetzner request body exceeds maxRequestBodyBytes.
	DecisionReasonBodyTooLarge = auditlog.DenialBodyTooLarge

	// DecisionReasonResponseTooLarge is the audit decision reason logged when a
	// buffered upstream Hetzner response exceeds maxBufferedResponseBytes.
	DecisionReasonResponseTooLarge = auditlog.DenialResponseTooLarge
)

// ErrRequestBodyTooLarge indicates a proxied Hetzner request body exceeds the
// Baxter's 64 MiB buffering limit.
var ErrRequestBodyTooLarge = errors.New("request body exceeds size limit")

// ErrResponseBodyTooLarge indicates a buffered upstream Hetzner response
// exceeds Baxter's 64 MiB buffering limit.
var ErrResponseBodyTooLarge = errors.New("upstream response exceeds size limit")

// HetznerAuthorizer is the credential-service subset needed by the Hetzner proxy.
type HetznerAuthorizer interface {
	IsLocked() bool
	AuthorizeHetznerToken(ctx context.Context, rawToken, project string) (*hetznerpolicy.HetznerAuthResult, error)
	// AdviseSession says whether policy refuses a pair the agent of a live
	// session lacks, for the advice in a missing-grant denial.
	AdviseSession(sessionID string, pair grants.Pair) credservice.PairAdvice
}

// Option customizes a Handler (base URL and CA overrides are for tests only).
type Option func(*Handler)

// WithCloudBaseURL overrides the Hetzner Cloud API base URL (tests only).
func WithCloudBaseURL(rawURL string) Option {
	return func(h *Handler) {
		if s := strings.TrimRight(strings.TrimSpace(rawURL), "/"); s != "" {
			h.cloudBaseURL = s
		}
	}
}

// WithHetznerBaseURL overrides the Hetzner API (api.hetzner.com) base URL (tests only).
func WithHetznerBaseURL(rawURL string) Option {
	return func(h *Handler) {
		if s := strings.TrimRight(strings.TrimSpace(rawURL), "/"); s != "" {
			h.hetznerBaseURL = s
		}
	}
}

// WithUpstreamCA pins a custom CA PEM for upstream HTTPS requests (tests only).
func WithUpstreamCA(caPEM string) Option {
	return func(h *Handler) {
		h.upstreamCA = caPEM
	}
}

// WithMaxRequestBodyBytes overrides the maximum buffered request body size (tests only).
func WithMaxRequestBodyBytes(limit int64) Option {
	return func(h *Handler) {
		if limit > 0 {
			h.maxBodyBytes = limit
		}
	}
}

// Handler serves policy-enforced reverse-proxy endpoints for the Hetzner APIs:
// /hcloud/<project>/v1/... and /hetzner/<project>/v1/...
type Handler struct {
	auth                 HetznerAuthorizer
	log                  *auditlog.Logger
	cloudBaseURL         string
	hetznerBaseURL       string
	upstreamCA           string
	matcher              *routeMatcher
	maxBodyBytes         int64
	maxBufferedRespBytes int64
	preflightContext     func(context.Context) (context.Context, context.CancelFunc)

	mu        sync.Mutex
	transport *http.Transport

	projectLocks sync.Map // project name -> chan struct{} (capacity 1)
}

// lockProject serializes mutations on one project across pre-flight and
// dispatch, so two Baxter requests can never interleave their checks and
// writes. It returns the unlock function, or an error when ctx ends first.
func (h *Handler) lockProject(ctx context.Context, project string) (func(), error) {
	v, _ := h.projectLocks.LoadOrStore(project, make(chan struct{}, 1))
	ch := v.(chan struct{})
	select {
	case ch <- struct{}{}:
		var once sync.Once
		return func() { once.Do(func() { <-ch }) }, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// NewHandler constructs a policy-aware Hetzner API proxy handler.
func NewHandler(auth HetznerAuthorizer, log *auditlog.Logger, opts ...Option) *Handler {
	h := &Handler{
		auth:                 auth,
		log:                  log,
		cloudBaseURL:         DefaultCloudBaseURL,
		hetznerBaseURL:       DefaultHetznerBaseURL,
		matcher:              defaultRouteMatcher,
		maxBodyBytes:         maxRequestBodyBytes,
		maxBufferedRespBytes: maxBufferedResponseBytes,
		preflightContext: func(ctx context.Context) (context.Context, context.CancelFunc) {
			return context.WithTimeout(ctx, defaultPreflightWait)
		},
	}
	for _, opt := range opts {
		if opt != nil {
			opt(h)
		}
	}
	return h
}

// CloseIdleConnections closes idle upstream connections on the cached transport.
func (h *Handler) CloseIdleConnections() {
	h.mu.Lock()
	tr := h.transport
	h.mu.Unlock()
	if tr != nil {
		tr.CloseIdleConnections()
	}
}

// ResetTransports drops the cached upstream transport and closes its idle
// connections so the next request builds a fresh one.
func (h *Handler) ResetTransports() {
	h.mu.Lock()
	old := h.transport
	h.transport = nil
	h.mu.Unlock()
	if old != nil {
		old.CloseIdleConnections()
	}
}

func writeLockedError(w http.ResponseWriter) {
	writeServiceUnavailableJSON(w, errcode.Body(errcode.Locked, "Baxter is locked."))
}

func writeStoreFencedError(w http.ResponseWriter) {
	writeServiceUnavailableJSON(w, errcode.Body(errcode.StoreFenced, "The namespace store is fenced pending operator verification."))
}

func writeShuttingDownError(w http.ResponseWriter) {
	writeServiceUnavailableJSON(w, errcode.Body(errcode.ShuttingDown, "Baxter is shutting down."))
}

// errorBody is a Baxter instance denial in Hetzner's own error shape, so hcloud and
// other Hetzner clients print its message. Its codes are Baxter's own,
// never Hetzner's, so no client takes a Hetzner-specific path (retrying,
// reading details) for them. A missing grant also names the pair to request
// in need, like Baxter's control API.
type errorBody struct {
	Error struct {
		Code    errcode.Code            `json:"code"`
		Message string                  `json:"message"`
		Need    []credservice.GrantNeed `json:"need,omitempty"`
	} `json:"error"`
}

// grantEndedMessage tells the agent the grant behind its token ended.
const grantEndedMessage = "access denied: the grant ended; check bx status and add it again"

// policyRefusedAdvice ends a refusal that no grant can lift.
const policyRefusedAdvice = "; Baxter policy does not allow it: ask the human"

// writePolicyError writes pErr. A missing grant gets the grant_missing code,
// need and what to do (the gw add command, or ask the human when policy
// refuses the pair); a refusal no grant can lift says to ask the human; a
// scope denial (the resource is outside the grant) carries only its
// message. Upstream failures (5xx) stay plain text, so Hetzner clients retry
// them by status as they would retry Hetzner's own.
func writePolicyError(w http.ResponseWriter, pErr *policyError, need *credservice.GrantNeed) {
	for k, vals := range pErr.headers {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	switch {
	case pErr.status == http.StatusTooManyRequests:
		writeUpstreamErrorBody(w, http.StatusTooManyRequests, "rate_limit_exceeded", pErr.message)
	case need != nil:
		writeErrorBody(w, pErr.status, errcode.GrantMissing, pErr.message+"; "+need.AdviceText(), need)
	case pErr.status >= http.StatusInternalServerError:
		http.Error(w, pErr.message, pErr.status)
	case pErr.grant != grantNone:
		writeErrorBody(w, pErr.status, errcode.GrantMissing, pErr.message, nil)
	case pErr.refused:
		writeErrorBody(w, pErr.status, errcode.PermissionDenied, pErr.message+policyRefusedAdvice, nil)
	case pErr.status == http.StatusForbidden:
		writeErrorBody(w, pErr.status, errcode.PermissionDenied, pErr.message, nil)
	default:
		writeErrorBody(w, pErr.status, errcode.InvalidRequest, pErr.message, nil)
	}
}

// writeUpstreamErrorBody writes a JSON error in Hetzner's shape using an
// upstream Hetzner error code (such as rate_limit_exceeded) rather than a
// Baxter policy code.
func writeUpstreamErrorBody(w http.ResponseWriter, status int, code, message string) {
	raw, err := json.Marshal(struct {
		Error struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}{
		Error: struct {
			Code    string `json:"code"`
			Message string `json:"message"`
		}{Code: code, Message: message},
	})
	if err != nil {
		panic(err) // fixed field types; cannot fail
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n'))
}

// captureRateLimitHeaders copies Hetzner's documented rate-limit headers from
// an upstream 429 response.
func captureRateLimitHeaders(src http.Header) http.Header {
	var dst http.Header
	for _, key := range []string{"RateLimit-Limit", "RateLimit-Remaining", "RateLimit-Reset", "Retry-After"} {
		if vals := src.Values(key); len(vals) > 0 {
			if dst == nil {
				dst = make(http.Header, 4)
			}
			for _, v := range vals {
				dst.Add(key, v)
			}
		}
	}
	return dst
}

// writeErrorBody writes a JSON error in Hetzner's shape.
func writeErrorBody(w http.ResponseWriter, status int, code errcode.Code, message string, need *credservice.GrantNeed) {
	var body errorBody
	body.Error.Code, body.Error.Message = code, message
	if need != nil {
		body.Error.Need = []credservice.GrantNeed{*need}
	}
	raw, err := json.Marshal(body)
	if err != nil {
		panic(err) // fixed field types; cannot fail
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write(append(raw, '\n'))
}

// writeGrantEnded reports that the grant behind the agent's token ended
// before the request completed.
func writeGrantEnded(w http.ResponseWriter) {
	writeErrorBody(w, http.StatusForbidden, errcode.GrantMissing, grantEndedMessage, nil)
}

func writeServiceUnavailableJSON(w http.ResponseWriter, payload string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, payload+"\n")
}

func (h *Handler) getTransport() (*http.Transport, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.transport != nil {
		return h.transport, nil
	}
	tr, err := tokenproxy.NewOutboundTransport(h.upstreamCA, nil)
	if err != nil {
		return nil, err
	}
	h.transport = tr
	return tr, nil
}

// RequestBodyLimit returns the maximum request body size buffered for policy
// inspection.
func (h *Handler) RequestBodyLimit() int64 {
	if h.maxBodyBytes > 0 {
		return h.maxBodyBytes
	}
	return maxRequestBodyBytes
}

func (h *Handler) bufferedResponseLimit() int64 {
	if h.maxBufferedRespBytes > 0 {
		return h.maxBufferedRespBytes
	}
	return maxBufferedResponseBytes
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tw := auditlog.NewResponseTracker(w)
	w = tw
	logMethod := auditlog.HTTPMethod(r.Method)
	defer func() {
		auditlog.FinishHTTPPanic(tw, recover(), func(stack []string) {
			h.logWarn("hcloud_proxy_panic", "method", logMethod, "stack", stack)
		})
	}()

	if h.auth.IsLocked() {
		writeLockedError(w)
		return
	}

	apiGroup, project, escapedSubpath, err := parseProxyPath(r.URL)
	if err != nil {
		h.logUnauthenticatedDenial(logMethod, auditlog.DenialInvalidPath, http.StatusBadRequest)
		http.Error(w, "invalid hcloud proxy path", http.StatusBadRequest)
		return
	}

	if strings.ContainsRune(r.URL.RawQuery, ';') {
		h.logUnauthenticatedDenial(logMethod, auditlog.DenialInvalidQuery, http.StatusBadRequest)
		http.Error(w, "invalid query string", http.StatusBadRequest)
		return
	}
	if _, err := url.ParseQuery(r.URL.RawQuery); err != nil {
		h.logUnauthenticatedDenial(logMethod, auditlog.DenialInvalidQuery, http.StatusBadRequest)
		http.Error(w, "invalid query string", http.StatusBadRequest)
		return
	}

	r = r.WithContext(bearer.RequestContext(r))
	if !bearer.PeerIP(r.Context()).IsValid() {
		h.logUnauthenticatedDenial(logMethod, auditlog.DenialTLSPeerRequired, http.StatusUnauthorized)
		http.Error(w, "TLS peer required", http.StatusUnauthorized)
		return
	}
	rawToken, reason := bearer.ExtractAuthorizationBearer(r)
	if !reason.IsZero() {
		status := http.StatusForbidden
		if reason == auditlog.DenialMissingToken {
			status = http.StatusUnauthorized
		}
		h.logUnauthenticatedDenial(logMethod, reason, status)
		http.Error(w, "token placement rejected", status)
		return
	}
	authRes, err := h.auth.AuthorizeHetznerToken(r.Context(), rawToken, project)
	if err != nil {
		switch {
		case errors.Is(err, credservice.ErrLocked):
			writeLockedError(w)
		case errors.Is(err, credservice.ErrStoreFenced):
			writeStoreFencedError(w)
		case errors.Is(err, credservice.ErrClosed):
			writeShuttingDownError(w)
		case errors.Is(err, credservice.ErrDestinationMismatch):
			h.logAlert(authRes.Client, "hcloud_project_mismatch",
				"alert", true,
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"reason", auditlog.DenialProjectMismatch,
				"approved_project", authRes.Project,
				"method", logMethod,
				"route", "unknown",
				"decision", "deny",
				"status", http.StatusForbidden,
			)
			http.Error(w, "project mismatch", http.StatusForbidden)
		case errors.Is(err, credservice.ErrInvalidToken):
			h.logUnauthenticatedDenial(logMethod, auditlog.DenialInvalidToken, http.StatusUnauthorized)
			http.Error(w, "invalid token", http.StatusUnauthorized)
		default:
			clientID, sessID, grantID := "", "", ""
			if authRes != nil {
				clientID = authRes.Client
				sessID = authRes.SessionID
				grantID = authRes.GrantID
			}
			h.logDecision(clientID, sessID, grantID, "", logMethod, "unknown", "deny", auditlog.DenialAccessDenied, http.StatusForbidden)
			writeGrantEnded(w)
		}
		return
	}

	// Deny-by-default route classification before any upstream work.
	matched, ok := h.matcher.Match(apiGroup, r.Method, escapedSubpath)
	if !ok {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, logMethod, "unknown", "deny", auditlog.DenialUnknownRoute, http.StatusForbidden)
		writeErrorBody(w, http.StatusForbidden, errcode.PermissionDenied, "route not allowed: Baxter does not support this Hetzner API operation", nil)
		return
	}

	// The grant watcher, not a socket deadline, ends front I/O at the
	// operation deadline: it rechecks the bearer first, and explicit reuse
	// may have extended it. A socket deadline would cancel the request at
	// the deadline it was set to.
	rc := http.NewResponseController(w)
	clearFrontDeadlines := func() {
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})
	}
	if !authRes.ExpiresAt.IsZero() {
		clearFrontDeadlines()
	}

	// Tie upstream work (pre-flight fetches, forwarded request, response stream)
	// directly to grant liveness so revocation cancels in-flight work immediately.
	upstreamCtx, cancelUpstream := context.WithCancel(r.Context())
	defer cancelUpstream()

	var (
		grantRevoked      atomic.Bool
		deadlineExpired   atomic.Bool
		onRevokeMu        sync.Mutex
		onRevokeFn        func()
		onUpstreamEndFn   func()
		operationDeadline = authRes.ExpiresAt
		deadlineNotify    = make(chan struct{}, 1)
		watchStopCh       = make(chan struct{})
		watchStopped      sync.Once
		watchWG           sync.WaitGroup
	)
	currentDeadline := func() time.Time {
		onRevokeMu.Lock()
		d := operationDeadline
		onRevokeMu.Unlock()
		return d
	}
	setOnRevoke := func(fn func()) {
		onRevokeMu.Lock()
		onRevokeFn = fn
		already := grantRevoked.Load() || deadlineExpired.Load()
		onRevokeMu.Unlock()
		if already && fn != nil {
			fn()
		}
	}
	setOnUpstreamEnd := func(fn func()) {
		onRevokeMu.Lock()
		onUpstreamEndFn = fn
		already := grantRevoked.Load() || deadlineExpired.Load()
		onRevokeMu.Unlock()
		if already && fn != nil {
			fn()
		}
	}
	stopGrantWatch := func() {
		watchStopped.Do(func() { close(watchStopCh) })
		watchWG.Wait()
	}
	triggerGrantEnd := sync.OnceFunc(func() {
		onRevokeMu.Lock()
		grantRevoked.Store(true)
		fn := onRevokeFn
		upFn := onUpstreamEndFn
		onRevokeMu.Unlock()
		cancelUpstream()
		if fn != nil {
			fn()
		}
		if upFn != nil {
			upFn()
		}
	})
	triggerDeadlineEnd := sync.OnceFunc(func() {
		onRevokeMu.Lock()
		deadlineExpired.Store(true)
		fn := onRevokeFn
		upFn := onUpstreamEndFn
		onRevokeMu.Unlock()
		cancelUpstream()
		if fn != nil {
			fn()
		}
		if upFn != nil {
			upFn()
		}
	})
	tryExpire := func() (time.Time, bool) {
		onRevokeMu.Lock()
		defer onRevokeMu.Unlock()
		if grantRevoked.Load() || deadlineExpired.Load() {
			return time.Time{}, true
		}
		if operationDeadline.IsZero() || time.Now().Before(operationDeadline) {
			return operationDeadline, false
		}
		deadlineExpired.Store(true)
		return time.Time{}, true
	}
	applyOperationDeadline := func(end time.Time) bool {
		onRevokeMu.Lock()
		if grantRevoked.Load() || deadlineExpired.Load() {
			onRevokeMu.Unlock()
			return false
		}
		if !end.IsZero() && !end.Equal(operationDeadline) {
			if operationDeadline.IsZero() {
				clearFrontDeadlines()
			}
			operationDeadline = end
			select {
			case deadlineNotify <- struct{}{}:
			default:
			}
		}
		expired := !operationDeadline.IsZero() && !time.Now().Before(operationDeadline)
		if expired {
			deadlineExpired.Store(true)
		}
		onRevokeMu.Unlock()
		if expired {
			triggerDeadlineEnd()
			return false
		}
		return true
	}
	// refreshDeadline rechecks the authorization once the operation deadline
	// has passed, following a deadline that explicit bearer reuse extended.
	recheckDeadline := authRes.Deadline
	refreshDeadline := func() bool {
		if recheckDeadline == nil {
			return false
		}
		end, ok := recheckDeadline(upstreamCtx)
		return ok && time.Now().Before(end) && applyOperationDeadline(end)
	}
	watchWG.Add(1)
	go func(initial *hetznerpolicy.HetznerAuthResult) {
		defer watchWG.Done()
		h.watchGrant(upstreamCtx, watchStopCh, deadlineNotify, initial, currentDeadline, refreshDeadline, tryExpire, triggerGrantEnd, triggerDeadlineEnd)
	}(authRes)
	defer stopGrantWatch()

	// Subscribe to the grants that can authorize this operation before reading
	// the body, acquiring the project lock, or running policy pre-flight GETs.
	// Project-wide bearers stay live as long as any grant on the project lives,
	// so watching only authRes.Ctx would leave pre-flight GETs and the project
	// lock stuck when the authorizing grant is revoked while another project
	// grant remains live.
	preflightWatch := startPreflightGrantWatch(authRes, buildPreflightRequirements(project, matched, nil), triggerGrantEnd)
	defer preflightWatch.stop()

	// Read the request body for policy inspection. The agenthttp router applies
	// http.MaxBytesReader at h.RequestBodyLimit() with the unwrapped
	// http.ResponseWriter so net/http stops draining past cap+1; this handler
	// relies on that wrapper and maps *http.MaxBytesError to HTTP 413.
	// Upstream responses buffered in memory (pre-flight policy lookups and
	// record-scoped DNS zone projection) are capped at maxBufferedResponseBytes;
	// all other upstream responses stream unbounded.
	var rawBody []byte
	if r.Body != nil && r.Body != http.NoBody {
		setOnRevoke(func() { _ = rc.SetReadDeadline(time.Now()) })
		bodyBytes, readErr := io.ReadAll(r.Body)
		setOnRevoke(nil)
		if readErr != nil {
			if grantRevoked.Load() || deadlineExpired.Load() || isGrantCanceled(authRes) {
				h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialGrantEnded, http.StatusForbidden)
				writeGrantEnded(w)
				return
			}
			var maxBytesErr *http.MaxBytesError
			if errors.As(readErr, &maxBytesErr) {
				_ = rc.SetReadDeadline(time.Now())
				if r.ProtoMajor == 1 {
					w.Header().Set("Connection", "close")
				}
				h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", DecisionReasonBodyTooLarge, http.StatusRequestEntityTooLarge)
				http.Error(w, ErrRequestBodyTooLarge.Error(), http.StatusRequestEntityTooLarge)
				return
			}
			h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialBodyReadError, http.StatusBadRequest)
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		rawBody = bodyBytes
	}
	if len(rawBody) > 0 {
		preflightWatch.update(buildPreflightRequirements(project, matched, rawBody))
	}
	if grantRevoked.Load() || deadlineExpired.Load() || isGrantCanceled(authRes) {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialGrantEnded, http.StatusForbidden)
		writeGrantEnded(w)
		return
	}

	tr, err := h.getTransport()
	if err != nil {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialInvalidUpstreamCA, http.StatusInternalServerError)
		http.Error(w, "upstream configuration error", http.StatusInternalServerError)
		return
	}

	baseURL, err := h.baseURLForAPI(apiGroup)
	if err != nil {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialInvalidUpstreamURL, http.StatusInternalServerError)
		http.Error(w, "upstream configuration error", http.StatusInternalServerError)
		return
	}

	budget := newResponseBudget(h.bufferedResponseLimit())
	client := &handlerUpstreamClient{
		h:            h,
		tr:           tr,
		baseURL:      baseURL,
		projectToken: authRes.TokenValue.Reveal(),
		budget:       budget,
		onZonesPage: func(items []map[string]any) {
			names := make([]string, 0, len(items))
			for _, item := range items {
				raw, ok, err := extractOptionalString(item, "name")
				if err != nil || !ok {
					continue
				}
				if canon, err := hetznerpolicy.CanonicalDNSZoneName(raw); err == nil {
					names = append(names, canon)
				}
			}
			preflightWatch.addProjectZones(names)
		},
	}

	// Mutations hold the project lock from the first pre-flight read until the
	// upstream call returns (Astra 8), so concurrent Baxter requests cannot
	// change labels or attachments between another request's checks and its
	// dispatch. Writers outside Baxter are not covered; the post-dispatch
	// check below detects those.
	unlockProject := func() {}
	if r.Method != http.MethodGet {
		unlock, lockErr := h.lockProject(upstreamCtx, project)
		if lockErr != nil {
			h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialGrantEnded, http.StatusForbidden)
			writeGrantEnded(w)
			return
		}
		unlockProject = unlock
		defer unlock()
	}

	var policyClient upstreamClient = client
	var evidence *policyEvidence
	if authRes.ConfirmUse != nil && len(authRes.Pairs) > 1 {
		evidence = &policyEvidence{
			client: client,
			single: make(map[[3]string]policyRead[map[string]any]),
			list:   make(map[[3]string]policyRead[[]map[string]any]),
		}
		policyClient = evidence
	}
	policyResolver := newScopeResolver(policyClient)
	policyResolver.onZoneResolved = preflightWatch.requireZone
	policyResolver.onManagedCertDomains = preflightWatch.requireManagedCertDomains
	policyResolver.onProjectZones = preflightWatch.requireProjectZones
	forwardBody, pErr := evaluatePolicyWithResolver(upstreamCtx, authRes.Pairs, authRes.ScopeLabelKeys, project, authRes.AgentLabelKeys, matched, rawBody, policyResolver)
	if pErr != nil {
		if grantRevoked.Load() || deadlineExpired.Load() || isGrantCanceled(authRes) {
			h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialGrantEnded, http.StatusForbidden)
			writeGrantEnded(w)
			return
		}
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", pErr.reason, pErr.status)
		var need *credservice.GrantNeed
		if pair, ok := pErr.missingPair(matched.Route.API, project); ok {
			n := credservice.NeedFor(pair, h.auth.AdviseSession(authRes.SessionID, pair))
			need = &n
		}
		writePolicyError(w, pErr, need)
		return
	}

	// Drop query strings on non-GET routes (no write operation in the vendored
	// Hetzner specs accepts query parameters; prevents query smuggling).
	outQuery := ""
	if r.Method == http.MethodGet {
		outQuery = r.URL.RawQuery
	}
	outURL, err := buildUpstreamURL(baseURL, matched.CanonicalPath, matched.EscapedPath, outQuery)
	if err != nil {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialInvalidRequest, http.StatusBadRequest)
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		return
	}

	var outBodyReader io.Reader = http.NoBody
	if len(forwardBody) > 0 {
		outBodyReader = &releaseOnEOFReader{b: forwardBody}
	}
	outReq, err := http.NewRequestWithContext(upstreamCtx, r.Method, outURL.String(), outBodyReader)
	if err != nil {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialInvalidRequest, http.StatusBadRequest)
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		return
	}
	outReq.URL = outURL
	outReq.Host = outURL.Host
	outReq.ContentLength = int64(len(forwardBody))
	outReq.GetBody = nil

	// Re-verify grant liveness right before forwarding upstream so a grant
	// revoked during pre-flight evaluation never dispatches the upstream call.
	var selected []context.Context
	ended := func() bool {
		if grantRevoked.Load() || deadlineExpired.Load() || isGrantCanceled(authRes) ||
			slices.ContainsFunc(selected, func(ctx context.Context) bool {
				return ctx.Err() != nil
			}) {
			return true
		}
		// The watcher may not have followed an extended deadline yet.
		deadline := currentDeadline()
		return !deadline.IsZero() && !time.Now().Before(deadline) && !refreshDeadline()
	}
	if ended() || upstreamCtx.Err() != nil {
		writeGrantEnded(w)
		return
	}
	confirmed := false
	confirmedPairs := authRes.Pairs
	if authRes.ConfirmUse != nil {
		used := authRes.Pairs
		if evidence != nil {
			live := liveAuthPairs(authRes)
			used = evidence.authorizedPairs(upstreamCtx, live, authRes.ScopeLabelKeys, project, authRes.AgentLabelKeys, matched, rawBody, forwardBody, len(live) != len(authRes.Pairs))
			evidence = nil
		}
		var end time.Time
		selected, end, confirmed = authRes.ConfirmUse(upstreamCtx, used)
		if confirmed && applyOperationDeadline(end) {
			confirmedPairs = used
			for _, grantCtx := range selected {
				if grantCtx.Err() != nil {
					confirmed = false
					break
				}
				done := make(chan struct{})
				stop := context.AfterFunc(grantCtx, func() {
					defer close(done)
					triggerGrantEnd()
				})
				// Join a callback that already started before releasing the
				// response writer to the HTTP server.
				defer func() {
					if !stop() {
						<-done
					}
				}()
			}
			// Selected grants now fence dispatch and streaming; drop the
			// broader pre-flight subscriptions so unrelated grants no longer
			// hold callbacks for this request.
			preflightWatch.stop()
		} else {
			confirmed = false
		}
	} else {
		recheck, err := h.auth.AuthorizeHetznerToken(upstreamCtx, rawToken, project)
		confirmed = err == nil && !h.isGrantEnded(recheck) &&
			recheck.SessionID == authRes.SessionID && recheck.GrantID == authRes.GrantID &&
			contextDone(recheck.Ctx) == contextDone(authRes.Ctx) && recheck.Done == authRes.Done
		if confirmed {
			authRes = recheck
			confirmedPairs = recheck.Pairs
			confirmed = applyOperationDeadline(recheck.ExpiresAt)
		}
		preflightWatch.stop()
	}
	// Release pre-flight state (evidence cache, resolver, zone names, and raw
	// request bytes) before dispatching upstream.
	evidence = nil
	policyResolver = nil
	policyClient = nil
	client.onZonesPage = nil
	rawBody = nil
	if !confirmed || ended() {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialGrantEnded, http.StatusForbidden)
		writeGrantEnded(w)
		return
	}
	// Forward only an explicit minimal header allowlist so method-override or
	// custom proxy headers can never reach upstream. Record-scoped zone reads
	// must be parsed as complete JSON for projection, so Range/If-Range and
	// non-identity encodings are withheld on those requests.
	projectZoneRead := zoneReadNeedsProjection(matched, summarizeGrantCapabilities(confirmedPairs, project, matched.Route.API))
	copyAllowedRequestHeaders(outReq.Header, r.Header, !projectZoneRead)
	if projectZoneRead {
		outReq.Header.Set("Accept-Encoding", "identity")
	}
	if len(forwardBody) > 0 {
		outReq.Header.Set("Content-Type", "application/json")
	}
	// outReq stays on upstreamCtx rather than a fixed context.WithDeadline so
	// FinishUse can extend operationDeadline for refreshable grants while
	// watchGrant still cancels upstreamCtx promptly at the active deadline or
	// on revocation.
	// Never log request headers or credentials injected here.
	outReq.Header.Set("Authorization", "Bearer "+authRes.TokenValue.Reveal())
	// RoundTrip never follows redirects; 3xx responses are returned as-is.
	resp, err := tr.RoundTrip(outReq)
	outReq = nil
	outBodyReader = nil
	unlockProject()
	if err != nil {
		forwardBody = nil
		if errors.Is(err, tokenproxy.ErrPrivateAddress) {
			h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialPrivateAddress, http.StatusForbidden)
			http.Error(w, "destination address is not public", http.StatusForbidden)
			return
		}
		if ended() {
			h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialGrantEnded, http.StatusForbidden)
			writeGrantEnded(w)
			return
		}
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialUpstreamError, http.StatusBadGateway)
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	// Release resp.Request so outReq.Body's bytes.Reader does not pin
	// forwardBody in memory for the duration of response streaming.
	resp.Request = nil
	defer resp.Body.Close()

	if ended() {
		forwardBody = nil
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialGrantEnded, http.StatusForbidden)
		writeGrantEnded(w)
		return
	}

	if r.Method != http.MethodGet && resp.StatusCode >= 200 && resp.StatusCode < 300 &&
		len(postDispatchScope(confirmedPairs, project, matched.Route)) > 0 {
		pairs, clientID, sessionID, grantID := confirmedPairs, authRes.Client, authRes.SessionID, authRes.GrantID
		postBody := forwardBody
		forwardBody = nil
		postClient := &handlerUpstreamClient{
			h:            h,
			tr:           tr,
			baseURL:      baseURL,
			projectToken: authRes.TokenValue.Reveal(),
			budget:       budget,
		}
		defer func() {
			h.verifyAfterDispatch(r.Context(), postClient, pairs, clientID, sessionID, grantID, project, matched, postBody)
			postBody = nil
		}()
	} else {
		forwardBody = nil
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialUnexpectedUpgrade, http.StatusBadGateway)
		http.Error(w, "unexpected protocol upgrade from upstream", http.StatusBadGateway)
		return
	}

	setOnUpstreamEnd(func() { _ = resp.Body.Close() })
	defer setOnUpstreamEnd(nil)
	defer setOnRevoke(nil)

	beginDisclosure := func() bool {
		if ended() {
			return false
		}
		setOnRevoke(func() {
			_ = rc.SetWriteDeadline(time.Now())
		})
		if authRes.FinishUse != nil {
			end, ok := authRes.FinishUse(upstreamCtx, resp.StatusCode >= 200 && resp.StatusCode < 300)
			if !ok || !applyOperationDeadline(end) {
				return false
			}
		}
		return !ended()
	}

	// Only record-scoped DNS zone reads buffer and project the full response
	// before sending headers, failing closed if the JSON body cannot be parsed.
	// All other routes stream directly with revocation cut-off; post-dispatch
	// scope checks re-read affected resources via fresh GETs and do not inspect
	// the response body.
	if projectZoneRead {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "allow", auditlog.DenialCode{}, resp.StatusCode)
		h.serveProjectedZoneResponse(w, resp, resp.Body, budget, matched, authRes, ended, beginDisclosure)
		return
	}

	copyResponseHeaders(w.Header(), resp.Header)
	if !beginDisclosure() {
		clear(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "deny", auditlog.DenialGrantEnded, http.StatusForbidden)
		writeGrantEnded(w)
		return
	}
	h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, r.Method, matched.Route.Template, "allow", auditlog.DenialCode{}, resp.StatusCode)
	h.streamResponse(w, rc, r.Method, resp, authRes, matched, ended)
}

func (h *Handler) logStreamAborted(authRes *hetznerpolicy.HetznerAuthResult, method string, matched *MatchedRoute) {
	h.logWarn("hcloud_proxy_stream_aborted",
		appendClientAttr(authRes.Client, []any{
			"reason", "grant_ended",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"project", authRes.Project,
			"method", auditlog.HTTPMethod(method),
			"route", matched.Route.Template,
		})...,
	)
}

func (h *Handler) streamResponse(
	w http.ResponseWriter,
	rc *http.ResponseController,
	method string,
	resp *http.Response,
	authRes *hetznerpolicy.HetznerAuthResult,
	matched *MatchedRoute,
	ended func() bool,
) {
	logAborted := func() {
		h.logStreamAborted(authRes, method, matched)
	}
	flushWritten := func() {
		if err := rc.Flush(); err != nil {
			if ended() {
				logAborted()
			}
			abortResponse()
		}
	}
	flush := func() {
		if ended() {
			logAborted()
			abortResponse()
		}
		flushWritten()
	}
	// A fixed-length response is complete once its whole body has been
	// written: net/http may already have put every byte on the wire, and the
	// client may be sending its next request on the connection. The final
	// flush (flushWritten) therefore skips the grant check; it fails only if
	// bytes are still buffered when revocation cuts the socket.

	remaining := resp.ContentLength
	fixedLength := remaining >= 0 && w.Header().Get("Content-Length") != ""

	w.WriteHeader(resp.StatusCode)
	if method == http.MethodHead || resp.StatusCode == http.StatusNoContent || resp.StatusCode == http.StatusNotModified ||
		(fixedLength && remaining == 0) {
		flushWritten()
		return
	}
	flush()

	buf := make([]byte, 32<<10)
	for {
		if ended() {
			logAborted()
			abortResponse()
		}
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if ended() {
				logAborted()
				abortResponse()
			}
			if written, writeErr := w.Write(buf[:n]); writeErr != nil || written != n {
				if ended() {
					logAborted()
				}
				abortResponse()
			}
			if fixedLength {
				remaining -= int64(n)
				if remaining == 0 {
					flushWritten()
					return
				}
			}
			flush()
		}
		if readErr != nil {
			// A clean upstream EOF can race revocation while Read is blocked.
			if ended() {
				logAborted()
			} else if readErr == io.EOF {
				break
			}
			abortResponse()
		}
	}
}

// abortResponse aborts a response whose headers have already been sent so
// net/http resets the stream or closes the connection instead of ending cleanly.
func abortResponse() {
	panic(http.ErrAbortHandler)
}

func writeBufferedResponse(w http.ResponseWriter, method string, status int, body []byte, onAbort func()) {
	// Frame the final bytes explicitly so HTTP/1 does not have a chunk
	// terminator left to send after the revocation hook is removed.
	if method != http.MethodHead && status != http.StatusNotModified {
		if status == http.StatusNoContent {
			w.Header().Del("Content-Length")
		} else {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
	}
	w.WriteHeader(status)
	if len(body) != 0 {
		if n, err := w.Write(body); err != nil || n != len(body) {
			if onAbort != nil {
				onAbort()
			}
			panic(http.ErrAbortHandler)
		}
	}
	if err := http.NewResponseController(w).Flush(); err != nil {
		if onAbort != nil {
			onAbort()
		}
		panic(http.ErrAbortHandler)
	}
}

func contextDone(ctx context.Context) <-chan struct{} {
	if ctx == nil {
		return nil
	}
	return ctx.Done()
}

func copyResponseHeaders(dst, src http.Header) {
	tokenproxy.CopySanitizedResponseHeaders(dst, src)
	dst.Set("Cache-Control", "no-store")
}

func isZoneRoute(rt Route) bool {
	return rt.API == APICloud && (rt.Template == "/zones" || strings.HasPrefix(rt.Template, "/zones/"))
}

// releaseOnEOFReader streams a buffered request body once and drops its slice
// reference on EOF or Close so net/http's transport does not retain the body
// while streaming the upstream response.
type releaseOnEOFReader struct {
	mu sync.Mutex
	b  []byte
}

func (r *releaseOnEOFReader) Read(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.b) == 0 {
		return 0, io.EOF
	}
	n := copy(p, r.b)
	r.b = r.b[n:]
	if len(r.b) == 0 {
		r.b = nil
	}
	return n, nil
}

func (r *releaseOnEOFReader) Close() error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.b = nil
	return nil
}

// responseBudget enforces a single shared cap across all buffered upstream
// responses for one request (pre-flight policy lookups, record-scoped zone
// projection, and deferred post-dispatch verification).
type responseBudget struct {
	mu        sync.Mutex
	remaining int64
	limit     int64
}

func newResponseBudget(limit int64) *responseBudget {
	return &responseBudget{remaining: limit, limit: limit}
}

type budgetReader struct {
	b        *responseBudget
	r        io.Reader
	exceeded bool
}

func (b *responseBudget) newReader(r io.Reader) *budgetReader {
	return &budgetReader{b: b, r: r}
}

func (br *budgetReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	br.b.mu.Lock()
	rem := br.b.remaining
	br.b.mu.Unlock()

	maxRead := len(p)
	if int64(maxRead) > rem+1 {
		maxRead = int(rem + 1)
	}
	n, err := br.r.Read(p[:maxRead])
	if n > 0 {
		br.b.mu.Lock()
		if int64(n) > br.b.remaining {
			br.b.remaining = 0
			br.b.mu.Unlock()
			br.exceeded = true
			return 0, fmt.Errorf("%w: exceeds %d bytes", ErrResponseBodyTooLarge, br.b.limit)
		}
		br.b.remaining -= int64(n)
		br.b.mu.Unlock()
	}
	return n, err
}

// decodeJSONObject decodes a single JSON object directly from r through the
// shared response budget without an intermediate ReadAll copy. It returns
// empty=true if r contains only whitespace/EOF.
func (b *responseBudget) decodeJSONObject(r io.Reader) (map[string]any, bool, error) {
	br := b.newReader(r)
	dec := json.NewDecoder(br)
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		if br.exceeded || errors.Is(err, ErrResponseBodyTooLarge) {
			return nil, false, fmt.Errorf("%w: exceeds %d bytes", ErrResponseBodyTooLarge, b.limit)
		}
		if errors.Is(err, io.EOF) {
			return nil, true, nil
		}
		return nil, false, err
	}
	if _, err := dec.Token(); err != io.EOF {
		if br.exceeded || errors.Is(err, ErrResponseBodyTooLarge) {
			return nil, false, fmt.Errorf("%w: exceeds %d bytes", ErrResponseBodyTooLarge, b.limit)
		}
		if err == nil {
			return nil, false, errors.New("trailing data after JSON object")
		}
		return nil, false, err
	}
	if br.exceeded {
		return nil, false, fmt.Errorf("%w: exceeds %d bytes", ErrResponseBodyTooLarge, b.limit)
	}
	if root == nil {
		return nil, false, errors.New("JSON value must be an object")
	}
	return root, false, nil
}

func (h *Handler) serveProjectedZoneResponse(
	w http.ResponseWriter,
	resp *http.Response,
	body io.Reader,
	budget *responseBudget,
	matched *MatchedRoute,
	authRes *hetznerpolicy.HetznerAuthResult,
	ended, beginDisclosure func() bool,
) {
	root, empty, readErr := budget.decodeJSONObject(body)
	if ended() {
		root = nil
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, matched.Route.Method, matched.Route.Template, "deny", auditlog.DenialGrantEnded, http.StatusForbidden)
		writeGrantEnded(w)
		return
	}
	if errors.Is(readErr, ErrResponseBodyTooLarge) {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, matched.Route.Method, matched.Route.Template, "deny", DecisionReasonResponseTooLarge, http.StatusBadGateway)
		http.Error(w, ErrResponseBodyTooLarge.Error(), http.StatusBadGateway)
		return
	}
	var filtered []byte
	err := readErr
	if err == nil && !empty {
		filtered, err = projectZoneObject(matched, resp.StatusCode, root)
		root = nil
	}
	if err != nil {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, authRes.Project, matched.Route.Method, matched.Route.Template, "deny", auditlog.DenialInvalidZoneResponse, http.StatusBadGateway)
		http.Error(w, "upstream returned an invalid zone response", http.StatusBadGateway)
		return
	}
	copyResponseHeaders(w.Header(), resp.Header)
	if !beginDisclosure() {
		clear(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		writeGrantEnded(w)
		return
	}
	w.Header().Del("Content-Length")
	writeBufferedResponse(w, matched.Route.Method, resp.StatusCode, filtered, func() {
		if ended() {
			h.logStreamAborted(authRes, matched.Route.Method, matched)
		}
	})
}

func (h *Handler) baseURLForAPI(api APIGroup) (string, error) {
	switch api {
	case APICloud:
		return h.cloudBaseURL, nil
	case APIHetzner:
		return h.hetznerBaseURL, nil
	default:
		return "", fmt.Errorf("unsupported api group %q", api)
	}
}

type handlerUpstreamClient struct {
	h            *Handler
	tr           *http.Transport
	baseURL      string
	projectToken string
	budget       *responseBudget
	onZonesPage  func([]map[string]any)
}

func (c *handlerUpstreamClient) GetResource(ctx context.Context, collectionPath, id, wrapperKey string) (map[string]any, error) {
	return c.h.fetchResource(ctx, c.tr, c.baseURL, c.projectToken, collectionPath, id, wrapperKey, c.budget)
}

func (c *handlerUpstreamClient) ListResources(ctx context.Context, collectionPath, listKey string, query url.Values) ([]map[string]any, error) {
	var onPage func([]map[string]any)
	if collectionPath == "/zones" && c.onZonesPage != nil {
		onPage = c.onZonesPage
	}
	return c.h.listResources(ctx, c.tr, c.baseURL, c.projectToken, collectionPath, listKey, query, c.budget, onPage)
}

func copyAllowedRequestHeaders(dst, src http.Header, allowRange bool) {
	keys := []string{"Accept", "Accept-Encoding", "User-Agent"}
	if allowRange {
		keys = append(keys, "Range", "If-Range")
	}
	for _, key := range keys {
		for _, v := range src.Values(key) {
			if strings.ContainsAny(v, "\r\n") {
				continue
			}
			dst.Add(key, v)
		}
	}
}

func (h *Handler) listResources(
	ctx context.Context,
	tr *http.Transport,
	baseURL, projectToken, collectionPath, listKey string,
	query url.Values,
	budget *responseBudget,
	onPage func([]map[string]any),
) ([]map[string]any, error) {
	const perPage = 50
	var all []map[string]any
	page := 1
	visitedPages := make(map[int]struct{})

	for {
		if _, seen := visitedPages[page]; seen {
			return nil, errUpstreamFailed
		}
		visitedPages[page] = struct{}{}

		q := url.Values{}
		for k, vals := range query {
			for _, v := range vals {
				q.Add(k, v)
			}
		}
		q.Set("per_page", strconv.Itoa(perPage))
		q.Set("page", strconv.Itoa(page))

		fetchCtx, cancel := h.preflightContext(ctx)
		targetURL, err := buildUpstreamURL(baseURL, collectionPath, collectionPath, q.Encode())
		if err != nil {
			cancel()
			return nil, errUpstreamFailed
		}
		req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, targetURL.String(), http.NoBody)
		if err != nil {
			cancel()
			return nil, errUpstreamFailed
		}
		req.URL = targetURL
		req.Host = targetURL.Host
		// Never log request headers or credentials injected here.
		req.Header.Set("Authorization", "Bearer "+projectToken)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("Accept-Encoding", "identity")

		resp, err := tr.RoundTrip(req)
		if err != nil {
			cancel()
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, errUpstreamFailed
		}
		if resp.StatusCode == http.StatusTooManyRequests {
			hdrs := captureRateLimitHeaders(resp.Header)
			_ = resp.Body.Close()
			cancel()
			return nil, &upstreamRateLimitError{headers: hdrs}
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			cancel()
			return nil, errUpstreamFailed
		}
		root, empty, readErr := budget.decodeJSONObject(resp.Body)
		_ = resp.Body.Close()
		cancel()

		if readErr != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			if errors.Is(readErr, ErrResponseBodyTooLarge) {
				return nil, readErr
			}
			return nil, errUpstreamFailed
		}
		if empty {
			return nil, errUpstreamFailed
		}
		rawItems, ok := root[listKey]
		if !ok {
			return nil, errUpstreamFailed
		}
		arr, ok := rawItems.([]any)
		if !ok {
			return nil, errUpstreamFailed
		}
		pageItems := make([]map[string]any, 0, len(arr))
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, errUpstreamFailed
			}
			pageItems = append(pageItems, m)
		}
		all = append(all, pageItems...)
		if onPage != nil && len(pageItems) > 0 {
			onPage(pageItems)
		}

		nextPage, err := extractNextPage(root, page)
		if err != nil {
			return nil, errUpstreamFailed
		}
		if nextPage <= 0 {
			break
		}
		if nextPage <= page {
			return nil, errUpstreamFailed
		}
		page = nextPage
	}
	return all, nil
}

// extractNextPage reads meta.pagination from the list response for page.
// Name and label matching relies on seeing every page, so the metadata must
// identify the requested page, the next page must be its immediate successor,
// and an available last_page must agree with the end of the list. Missing or
// inconsistent metadata is an error rather than the end of the results.
func extractNextPage(root map[string]any, page int) (int, error) {
	meta, ok := root["meta"].(map[string]any)
	if !ok {
		return 0, errors.New("list response missing meta")
	}
	pag, ok := meta["pagination"].(map[string]any)
	if !ok {
		return 0, errors.New("list response missing meta.pagination")
	}
	got, err := parsePositiveJSONInt64(pag["page"])
	if err != nil || got != int64(page) {
		return 0, errors.New("list response is not the requested page")
	}
	rawNext, ok := pag["next_page"]
	if !ok {
		return 0, errors.New("list response missing next_page")
	}
	rawLast, ok := pag["last_page"]
	if !ok {
		return 0, errors.New("list response missing last_page")
	}
	var last int64
	if rawLast != nil {
		if last, err = parsePositiveJSONInt64(rawLast); err != nil {
			return 0, err
		}
	}
	if rawNext == nil {
		if rawLast != nil && last != int64(page) {
			return 0, errors.New("list response ends before its last page")
		}
		return 0, nil
	}
	next, err := parsePositiveJSONInt64(rawNext)
	if err != nil {
		return 0, err
	}
	if next != int64(page)+1 {
		return 0, errors.New("list response skips pages")
	}
	if rawLast != nil && last < next {
		return 0, errors.New("list response next_page is past its last page")
	}
	return int(next), nil
}

func (h *Handler) fetchResource(
	ctx context.Context,
	tr *http.Transport,
	baseURL, projectToken, collectionPath, id, wrapperKey string,
	budget *responseBudget,
) (map[string]any, error) {
	fetchCtx, cancel := h.preflightContext(ctx)
	defer cancel()

	subpath := collectionPath + "/" + id
	escaped := collectionPath + "/" + url.PathEscape(id)
	targetURL, err := buildUpstreamURL(baseURL, subpath, escaped, "")
	if err != nil {
		return nil, errUpstreamFailed
	}

	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, targetURL.String(), http.NoBody)
	if err != nil {
		return nil, errUpstreamFailed
	}
	req.URL = targetURL
	req.Host = targetURL.Host
	// Never log request headers or credentials injected here.
	req.Header.Set("Authorization", "Bearer "+projectToken)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Encoding", "identity")

	resp, err := tr.RoundTrip(req)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, errUpstreamFailed
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, errUpstreamNotFound
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, &upstreamRateLimitError{headers: captureRateLimitHeaders(resp.Header)}
	}
	if resp.StatusCode != http.StatusOK {
		return nil, errUpstreamFailed
	}
	root, empty, err := budget.decodeJSONObject(resp.Body)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if errors.Is(err, ErrResponseBodyTooLarge) {
			return nil, err
		}
		return nil, errUpstreamFailed
	}
	if empty {
		return nil, errUpstreamFailed
	}
	rawWrapped, ok := root[wrapperKey]
	if !ok {
		return nil, errUpstreamFailed
	}
	wrapped, ok := rawWrapped.(map[string]any)
	if !ok {
		return nil, errUpstreamFailed
	}
	return wrapped, nil
}

func (h *Handler) watchGrant(
	ctx context.Context,
	stopCh <-chan struct{},
	deadlineCh <-chan struct{},
	authRes *hetznerpolicy.HetznerAuthResult,
	currentDeadline func() time.Time,
	refreshDeadline func() bool,
	tryExpire func() (time.Time, bool),
	onRevoke func(),
	onExpire func(),
) {
	if authRes == nil {
		return
	}
	var expiryCh <-chan time.Time
	var expiryTimer *time.Timer
	stopTimer := func() {
		if expiryTimer != nil {
			if !expiryTimer.Stop() {
				select {
				case <-expiryTimer.C:
				default:
				}
			}
			expiryTimer = nil
			expiryCh = nil
		}
	}
	defer stopTimer()

	armOrExpire := func() bool {
		for {
			end := currentDeadline()
			stopTimer()
			if end.IsZero() {
				return false
			}
			if d := time.Until(end); d > 0 {
				expiryTimer = time.NewTimer(d)
				expiryCh = expiryTimer.C
				return false
			}
			if refreshDeadline() {
				continue
			}
			if _, expired := tryExpire(); expired {
				onExpire()
				return true
			}
		}
	}
	if armOrExpire() {
		return
	}

	var tokenDone <-chan struct{}
	if authRes.Ctx != nil {
		tokenDone = authRes.Ctx.Done()
	}
	for {
		select {
		case <-stopCh:
			return
		case <-tokenDone:
			onRevoke()
			return
		case <-ctx.Done():
			return
		case <-authRes.Done:
			onRevoke()
			return
		case <-deadlineCh:
			if armOrExpire() {
				return
			}
		case <-expiryCh:
			expiryTimer = nil
			expiryCh = nil
			if armOrExpire() {
				return
			}
		}
	}
}

func isGrantCanceled(authRes *hetznerpolicy.HetznerAuthResult) bool {
	if authRes == nil {
		return true
	}
	if authRes.Ctx != nil && authRes.Ctx.Err() != nil {
		return true
	}
	if authRes.Done != nil {
		select {
		case <-authRes.Done:
			return true
		default:
		}
	}
	return false
}

type preflightRequirements struct {
	api                  APIGroup
	project              string
	class                RouteClass
	dnsRoute             bool
	template             string
	method               string
	zoneName             string
	rrName               string
	rrType               string
	zoneWideOnly         bool
	hasZoneLabels        bool
	needsVSwitch         bool
	needsManagedCertDNS  bool
	managedCertDomains   []string
	projectZones         []string
	projectZonesComplete bool
}

func buildPreflightRequirements(project string, matched *MatchedRoute, rawBody []byte) preflightRequirements {
	rt := matched.Route
	req := preflightRequirements{
		api:      rt.API,
		project:  project,
		class:    rt.Class,
		dnsRoute: rt.DNSRoute,
		template: rt.Template,
		method:   rt.Method,
		rrType:   matched.Params["rr_type"],
	}
	if rawRRName := matched.Params["rr_name"]; rawRRName != "" {
		if rt.DNSRoute {
			if canon, err := hetznerpolicy.CanonicalDNSRecordName(rawRRName); err == nil {
				req.rrName = canon
			} else {
				req.zoneWideOnly = true
			}
		} else {
			req.rrName = strings.ToLower(rawRRName)
		}
	}
	if idOrName := matched.Params["id_or_name"]; idOrName != "" && !isPositiveInt64(idOrName) {
		if canon, err := hetznerpolicy.CanonicalDNSZoneName(idOrName); err == nil {
			req.zoneName = canon
		}
	}
	if !isJSONContentEmpty(rawBody) {
		if rt.DNSRoute && rt.Template == "/zones" && rt.Method == http.MethodPost {
			if bodyObj, _, _, pErr := decodeAndValidateRouteBody(rt, rawBody); pErr == nil && bodyObj != nil {
				if rawName, ok, err := extractOptionalString(bodyObj, "name"); err == nil && ok {
					if canon, err := hetznerpolicy.CanonicalDNSZoneName(rawName); err == nil {
						req.zoneName = canon
					}
				}
				if labels, _ := extractLabelsMap(bodyObj["labels"]); len(labels) > 0 {
					req.hasZoneLabels = true
				}
			}
		} else if rt.DNSRoute && rt.Template == "/zones/{id_or_name}/rrsets" && rt.Method == http.MethodPost {
			if bodyObj, _, _, pErr := decodeAndValidateRouteBody(rt, rawBody); pErr == nil && bodyObj != nil {
				if rawName, ok, err := extractOptionalString(bodyObj, "name"); err == nil && ok {
					if canon, err := hetznerpolicy.CanonicalDNSRecordName(rawName); err == nil {
						req.rrName = canon
					} else {
						req.zoneWideOnly = true
					}
				}
				if rawType, ok, err := extractOptionalString(bodyObj, "type"); err == nil && ok {
					req.rrType = rawType
				}
			}
		} else if !rt.DNSRoute && (rt.Class == ClassCreate || rt.Class == ClassModify || rt.Class == ClassDelete || rt.Class == ClassAction) {
			if _, _, col, pErr := decodeAndValidateRouteBody(rt, rawBody); pErr == nil && col != nil {
				req.needsVSwitch = col.hasVSwitch
				req.needsManagedCertDNS = rt.ResourceType == "certificate" && rt.Class == ClassCreate && col.isManagedCert
				if req.needsManagedCertDNS {
					req.managedCertDomains = slices.Clone(col.managedCertDomains)
				}
			}
		}
	}
	return req
}

func canAuthorizePreflight(pairs []grants.Pair, req preflightRequirements) bool {
	if req.class == ClassRefused {
		return false
	}
	caps := summarizeGrantCapabilities(pairs, req.project, req.api)
	if req.dnsRoute {
		if req.template == "/zones/{id_or_name}" && req.method == http.MethodPut {
			return caps.writeAll || len(caps.writeLabels) > 0
		}
		if !caps.hasAnyDNS() {
			return false
		}
		if req.class == ClassDangerous {
			dangerAll, _, ok := effectiveDangerousScope(caps)
			if !ok {
				return false
			}
			if req.template == "/zones" && req.hasZoneLabels && dangerAll && !caps.writeAll {
				return false
			}
		}
		if isZoneWideDNSWriteRoute(req.template, req.method) || isForbiddenRecordScopedRRType(req.rrType) || req.zoneWideOnly {
			if req.zoneName != "" {
				return caps.allowsDNSZoneWide(req.zoneName)
			}
			return caps.hasAnyDNSZoneWide()
		}
		if req.zoneName != "" {
			if req.rrName != "" {
				return caps.allowsDNSRecord(req.zoneName, req.rrName)
			}
			return caps.allowsDNSZoneRead(req.zoneName)
		}
		if req.rrName != "" {
			return caps.allowsAnyDNSRecord(req.rrName)
		}
		return true
	}
	switch req.class {
	case ClassRead:
		if caps.canRead {
			return true
		}
		if !caps.hasAnyDNS() {
			return false
		}
		switch req.template {
		case "/zones/{id_or_name}":
			return req.zoneName == "" || caps.allowsDNSZoneRead(req.zoneName)
		case "/zones/{id_or_name}/actions", "/zones/{id_or_name}/actions/{action_id}",
			"/zones/{id_or_name}/rrsets", "/zones/{id_or_name}/zonefile":
			if req.zoneName != "" {
				return caps.allowsDNSZoneWide(req.zoneName)
			}
			return caps.hasAnyDNSZoneWide()
		case "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}":
			if req.zoneName != "" {
				return caps.allowsDNSRecord(req.zoneName, req.rrName)
			}
			return caps.allowsAnyDNSRecord(req.rrName)
		default:
			return false
		}
	case ClassDangerous:
		_, _, ok := effectiveDangerousScope(caps)
		return ok
	case ClassCreate, ClassModify, ClassDelete, ClassAction:
		if !caps.writeAll && len(caps.writeLabels) == 0 {
			return false
		}
		if req.needsVSwitch {
			dangerAll, _, _ := effectiveDangerousScope(caps)
			if !dangerAll {
				return false
			}
		}
		if req.needsManagedCertDNS {
			if len(req.managedCertDomains) == 0 {
				return false
			}
			for _, domain := range req.managedCertDomains {
				if req.projectZonesComplete {
					if !caps.coversCertificateDomain(domain, req.projectZones) {
						return false
					}
				} else if !caps.mayCoverCertificateDomain(domain, req.projectZones) {
					return false
				}
			}
		}
		return true
	default:
		return false
	}
}

type preflightGrantWatch struct {
	authRes      *hetznerpolicy.HetznerAuthResult
	req          atomic.Pointer[preflightRequirements]
	onEnd        func()
	stopOnce     sync.Once
	cancelChecks []func()
}

func startPreflightGrantWatch(authRes *hetznerpolicy.HetznerAuthResult, initial preflightRequirements, onEnd func()) *preflightGrantWatch {
	w := &preflightGrantWatch{
		authRes: authRes,
		onEnd:   onEnd,
	}
	w.req.Store(&initial)
	if authRes == nil || len(authRes.PairContexts) == 0 {
		return w
	}
	seen := make(map[context.Context]struct{})
	for _, pair := range authRes.Pairs {
		for _, grantCtx := range authRes.PairContexts[pair] {
			if grantCtx == nil {
				continue
			}
			if _, ok := seen[grantCtx]; ok {
				continue
			}
			seen[grantCtx] = struct{}{}
			done := make(chan struct{})
			stop := context.AfterFunc(grantCtx, func() {
				defer close(done)
				w.check()
			})
			w.cancelChecks = append(w.cancelChecks, func() {
				if !stop() {
					<-done
				}
			})
		}
	}
	w.check()
	return w
}

func (w *preflightGrantWatch) update(next preflightRequirements) {
	if w == nil {
		return
	}
	w.req.Store(&next)
	w.check()
}

func (w *preflightGrantWatch) requireZone(zoneName string) {
	if w == nil || zoneName == "" {
		return
	}
	cur := w.req.Load()
	if cur == nil {
		return
	}
	next := *cur
	next.zoneName = zoneName
	w.update(next)
}

func (w *preflightGrantWatch) requireManagedCertDomains(domains []string) {
	if w == nil {
		return
	}
	cur := w.req.Load()
	if cur == nil {
		return
	}
	next := *cur
	next.needsManagedCertDNS = true
	next.managedCertDomains = slices.Clone(domains)
	w.update(next)
}

func (w *preflightGrantWatch) addProjectZones(zones []string) {
	if w == nil || len(zones) == 0 {
		return
	}
	cur := w.req.Load()
	if cur == nil {
		return
	}
	next := *cur
	if next.projectZonesComplete {
		return
	}
	merged := make([]string, len(next.projectZones), len(next.projectZones)+len(zones))
	copy(merged, next.projectZones)
	merged = append(merged, zones...)
	next.projectZones = merged
	w.update(next)
}

func (w *preflightGrantWatch) requireProjectZones(zones []string) {
	if w == nil {
		return
	}
	cur := w.req.Load()
	if cur == nil {
		return
	}
	next := *cur
	next.projectZones = slices.Clone(zones)
	next.projectZonesComplete = true
	w.update(next)
}

func liveAuthPairs(authRes *hetznerpolicy.HetznerAuthResult) []grants.Pair {
	if authRes == nil || len(authRes.PairContexts) == 0 {
		if authRes == nil {
			return nil
		}
		return authRes.Pairs
	}
	live := make([]grants.Pair, 0, len(authRes.Pairs))
	for _, pair := range authRes.Pairs {
		ctxs := authRes.PairContexts[pair]
		if len(ctxs) == 0 {
			live = append(live, pair)
			continue
		}
		if slices.ContainsFunc(ctxs, func(ctx context.Context) bool { return ctx != nil && ctx.Err() == nil }) {
			live = append(live, pair)
		}
	}
	return live
}

func (w *preflightGrantWatch) check() {
	if w == nil || w.authRes == nil || len(w.authRes.PairContexts) == 0 {
		return
	}
	cur := w.req.Load()
	if cur == nil {
		return
	}
	req := *cur
	// Only cancel when the initial authorization could permit the operation
	// and grant endings have since left no live authorizing set; otherwise let
	// evaluatePolicy emit its specific denial reason.
	if !canAuthorizePreflight(w.authRes.Pairs, req) {
		return
	}
	live := liveAuthPairs(w.authRes)
	if !canAuthorizePreflight(live, req) && w.onEnd != nil {
		w.onEnd()
	}
}

func (w *preflightGrantWatch) stop() {
	if w == nil {
		return
	}
	w.stopOnce.Do(func() {
		for _, cancel := range w.cancelChecks {
			cancel()
		}
		w.cancelChecks = nil
		w.req.Store(nil)
		w.authRes = nil
	})
}

func (h *Handler) isGrantEnded(authRes *hetznerpolicy.HetznerAuthResult) bool {
	if isGrantCanceled(authRes) {
		return true
	}
	if !authRes.ExpiresAt.IsZero() && !time.Now().UTC().Before(authRes.ExpiresAt) {
		return true
	}
	return false
}

// parseProxyPath parses /hcloud/<project>/v1/<subpath> or
// /hetzner/<project>/v1/<subpath> strictly from the escaped URL path.
func parseProxyPath(u *url.URL) (api APIGroup, project, escapedSubpath string, err error) {
	escaped := u.EscapedPath()
	var rest string
	switch {
	case strings.HasPrefix(escaped, cloudPrefix):
		api = APICloud
		rest = strings.TrimPrefix(escaped, cloudPrefix)
	case strings.HasPrefix(escaped, hetznerPrefix):
		api = APIHetzner
		rest = strings.TrimPrefix(escaped, hetznerPrefix)
	default:
		return "", "", "", errors.New("path must start with /hcloud/<project>/v1/ or /hetzner/<project>/v1/")
	}

	rawProj, afterProj, ok := strings.Cut(rest, "/")
	if !ok || rawProj == "" || strings.ContainsAny(rawProj, "%\\@#? \t\r\n") {
		return "", "", "", errors.New("missing or invalid project segment")
	}
	if !hetznerpolicy.ValidHetznerProjectName(rawProj) {
		return "", "", "", errors.New("invalid hetzner project name")
	}

	version, tail, ok := strings.Cut(afterProj, "/")
	if !ok || version != "v1" || tail == "" {
		return "", rawProj, "", errors.New("path must include /v1/<resource>")
	}
	return api, rawProj, "/" + tail, nil
}

func buildUpstreamURL(baseURL, canonicalSubpath, escapedSubpath, rawQuery string) (*url.URL, error) {
	base, err := url.Parse(baseURL)
	if err != nil || base.Scheme != "https" || base.Host == "" {
		return nil, errors.New("invalid upstream base URL")
	}
	basePath := strings.TrimRight(base.Path, "/")
	out := &url.URL{
		Scheme:   base.Scheme,
		Host:     base.Host,
		Path:     basePath + canonicalSubpath,
		RawQuery: rawQuery,
	}
	rawFull := basePath + escapedSubpath
	if rawFull != out.Path {
		out.RawPath = rawFull
	}
	return out, nil
}

func appendClientAttr(client string, args []any) []any {
	if client == "" {
		return args
	}
	out := make([]any, 0, len(args)+2)
	out = append(out, args...)
	return append(out, "client", client)
}

func (h *Handler) logDecision(client, sessionID, grantID, project, method, route, decision string, reason auditlog.DenialCode, status int) {
	if h.log == nil {
		return
	}
	args := decisionArgs(client, sessionID, grantID, project, method, route, decision, reason, status)
	if decision == "allow" {
		h.log.Info("hcloud_proxy_request", args...)
	} else {
		h.log.Warn("hcloud_proxy_denied", args...)
	}
}

// logUnauthenticatedDenial logs a request refused before it presented a valid
// bearer. Such lines stay out of Baxter log window
// (auditlog.Unauthenticated).
func (h *Handler) logUnauthenticatedDenial(method string, reason auditlog.DenialCode, status int) {
	if h.log == nil {
		return
	}
	args := decisionArgs("", "", "", "", method, "unknown", "deny", reason, status)
	h.log.Warn("hcloud_proxy_denied", append(args, auditlog.Unauthenticated())...)
}

func decisionArgs(client, sessionID, grantID, project, method, route, decision string, reason auditlog.DenialCode, status int) []any {
	args := []any{
		"session", sessionID,
		"grant", grantID,
		"method", auditlog.HTTPMethod(method),
		"route", route,
		"decision", decision,
		"status", status,
	}
	if project != "" {
		args = append(args, "project", project)
	}
	if !reason.IsZero() {
		args = append(args, "reason", reason)
	}
	return appendClientAttr(client, args)
}

func (h *Handler) logWarn(msg string, args ...any) {
	if h.log != nil {
		h.log.Warn(msg, args...)
	}
}

func (h *Handler) logAlert(client, msg string, args ...any) {
	if h.log != nil {
		h.log.Error(msg, appendClientAttr(client, args)...)
	}
}
