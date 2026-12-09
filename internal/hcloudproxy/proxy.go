package hcloudproxy

import (
	"bytes"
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
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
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
	maxRequestBodyBytes  = 4 << 20  // 4 MiB cap for JSON API bodies
	maxPreflightBytes    = 4 << 20  // 4 MiB cap for pre-flight GET responses
	maxResponseBytes     = 16 << 20 // decoded Cloud and Storage Box API responses
	defaultPreflightWait = 15 * time.Second
	// defaultDispatchTimeout bounds the wait for upstream response headers
	// while a mutation holds its project's lock (hetzner.dispatch_timeout).
	defaultDispatchTimeout = 2 * time.Minute
)

// HetznerAuthorizer is the credential-service subset needed by the Hetzner proxy.
type HetznerAuthorizer interface {
	IsLocked() bool
	AuthorizeHetznerToken(ctx context.Context, rawToken, project string) (*hetznerpolicy.HetznerAuthResult, error)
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

// Handler serves policy-enforced reverse-proxy endpoints for the Hetzner APIs:
// /hcloud/<project>/v1/... and /hetzner/<project>/v1/...
type Handler struct {
	auth           HetznerAuthorizer
	log            *auditlog.Logger
	cloudBaseURL   string
	hetznerBaseURL string
	upstreamCA     string
	matcher        *routeMatcher

	mu        sync.Mutex
	transport *http.Transport

	projectLocks sync.Map // project name -> chan struct{} (capacity 1)
}

// lockProject serializes mutations on one project across pre-flight and
// dispatch, so two gateway requests can never interleave their checks and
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
		auth:           auth,
		log:            log,
		cloudBaseURL:   DefaultCloudBaseURL,
		hetznerBaseURL: DefaultHetznerBaseURL,
		matcher:        defaultRouteMatcher,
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

func writeLockedError(w http.ResponseWriter) {
	writeServiceUnavailableJSON(w, `{"error":{"code":"locked","message":"The gateway is locked."}}`)
}

func writeStoreFencedError(w http.ResponseWriter) {
	writeServiceUnavailableJSON(w, `{"error":{"code":"store_fenced","message":"The namespace store is fenced pending operator verification."}}`)
}

func writeShuttingDownError(w http.ResponseWriter) {
	writeServiceUnavailableJSON(w, `{"error":{"code":"shutting_down","message":"The gateway is shutting down."}}`)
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

func safeLogMethod(method string) string {
	switch method {
	case http.MethodGet,
		http.MethodHead,
		http.MethodPost,
		http.MethodPut,
		http.MethodPatch,
		http.MethodDelete,
		http.MethodOptions,
		http.MethodConnect,
		http.MethodTrace:
		return method
	default:
		return "other"
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	logMethod := safeLogMethod(r.Method)
	defer func() {
		if rec := recover(); rec != nil {
			if rec == http.ErrAbortHandler {
				panic(rec)
			}
			h.logWarn("hcloud_proxy_panic", "method", logMethod)
			http.Error(w, "internal server error", http.StatusInternalServerError)
		}
	}()

	if h.auth.IsLocked() {
		writeLockedError(w)
		return
	}

	apiGroup, project, escapedSubpath, err := parseProxyPath(r.URL)
	if err != nil {
		h.logDecision("", "", "", project, logMethod, "unknown", "", "deny", "invalid_path", http.StatusBadRequest)
		http.Error(w, "invalid hcloud proxy path", http.StatusBadRequest)
		return
	}

	if strings.ContainsRune(r.URL.RawQuery, ';') {
		h.logDecision("", "", "", project, logMethod, "unknown", "", "deny", "invalid_query", http.StatusBadRequest)
		http.Error(w, "invalid query string", http.StatusBadRequest)
		return
	}
	parsedQuery, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		h.logDecision("", "", "", project, logMethod, "unknown", "", "deny", "invalid_query", http.StatusBadRequest)
		http.Error(w, "invalid query string", http.StatusBadRequest)
		return
	}

	r = r.WithContext(bearer.RequestContext(r))
	if !bearer.PeerIP(r.Context()).IsValid() {
		h.logDecision("", "", "", project, logMethod, "unknown", "", "deny", "tls_peer_required", http.StatusUnauthorized)
		http.Error(w, "TLS peer required", http.StatusUnauthorized)
		return
	}
	rawToken, reason := bearer.ExtractHeader(r, parsedQuery, bearer.HetznerPrefix)
	if reason != "" {
		status := http.StatusForbidden
		if reason == "missing_token" {
			status = http.StatusUnauthorized
		}
		h.logDecision("", "", "", project, logMethod, "unknown", "", "deny", reason, status)
		http.Error(w, "token placement rejected", status)
		return
	}
	if !bearer.CheckPlacement(r, "Authorization", "Bearer "+rawToken) {
		h.logDecision("", "", "", project, logMethod, "unknown", "", "deny", "token_misplaced", http.StatusForbidden)
		http.Error(w, "token placement rejected", http.StatusForbidden)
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
				"project", project,
				"approved_project", authRes.Project,
				"method", logMethod,
				"route", "unknown",
				"resource_id", "",
				"decision", "deny",
				"status", http.StatusForbidden,
			)
			http.Error(w, "project mismatch", http.StatusForbidden)
		case errors.Is(err, credservice.ErrInvalidToken):
			h.logDecision("", "", "", project, logMethod, "unknown", "", "deny", "invalid_token", http.StatusUnauthorized)
			http.Error(w, "invalid token", http.StatusUnauthorized)
		default:
			clientID, sessID, grantID := "", "", ""
			if authRes != nil {
				clientID = authRes.Client
				sessID = authRes.SessionID
				grantID = authRes.GrantID
			}
			h.logDecision(clientID, sessID, grantID, project, logMethod, "unknown", "", "deny", "access_denied", http.StatusForbidden)
			http.Error(w, "access denied", http.StatusForbidden)
		}
		return
	}

	// Deny-by-default route classification before any upstream work.
	matched, ok := h.matcher.Match(apiGroup, r.Method, escapedSubpath)
	if !ok {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, logMethod, "unknown", "", "deny", "unknown_route", http.StatusForbidden)
		http.Error(w, "route not allowed", http.StatusForbidden)
		return
	}

	rc := http.NewResponseController(w)
	operationDeadline := authRes.ExpiresAt
	if !operationDeadline.IsZero() {
		_ = rc.SetReadDeadline(operationDeadline)
		_ = rc.SetWriteDeadline(operationDeadline)
	}

	// Tie upstream work (pre-flight fetches, forwarded request, response stream)
	// directly to grant liveness so revocation cancels in-flight work immediately.
	upstreamCtx, cancelUpstream := context.WithCancel(r.Context())
	defer cancelUpstream()

	var (
		grantRevoked atomic.Bool
		onRevokeMu   sync.Mutex
		onRevokeFn   func()
		watchStopCh  = make(chan struct{})
		watchStopped sync.Once
		watchWG      sync.WaitGroup
	)
	setOnRevoke := func(fn func()) {
		onRevokeMu.Lock()
		onRevokeFn = fn
		already := grantRevoked.Load()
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
		onRevokeMu.Unlock()
		cancelUpstream()
		if fn != nil {
			fn()
		}
	})
	applyOperationDeadline := func(end time.Time) bool {
		onRevokeMu.Lock()
		defer onRevokeMu.Unlock()
		if grantRevoked.Load() {
			return false
		}
		if !end.IsZero() && !end.Equal(operationDeadline) {
			_ = rc.SetReadDeadline(end)
			_ = rc.SetWriteDeadline(end)
			operationDeadline = end
		}
		return true
	}
	watchWG.Add(1)
	go func(initial *hetznerpolicy.HetznerAuthResult) {
		defer watchWG.Done()
		h.watchGrant(upstreamCtx, watchStopCh, initial, triggerGrantEnd)
	}(authRes)
	defer stopGrantWatch()

	// Read bounded request body and ensure the credential is never smuggled in it.
	var rawBody []byte
	if r.Body != nil && r.Body != http.NoBody {
		setOnRevoke(func() { _ = rc.SetReadDeadline(time.Now()) })
		limited := io.LimitReader(r.Body, maxRequestBodyBytes+1)
		bodyBytes, readErr := io.ReadAll(limited)
		setOnRevoke(nil)
		if readErr != nil {
			h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "body_read_error", http.StatusBadRequest)
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		if len(bodyBytes) > maxRequestBodyBytes {
			h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "body_too_large", http.StatusRequestEntityTooLarge)
			http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if containsRequestCredential(bodyBytes) {
			h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "token_in_body", http.StatusForbidden)
			http.Error(w, "token not allowed in request body", http.StatusForbidden)
			return
		}
		rawBody = bodyBytes
	}

	tr, err := h.getTransport()
	if err != nil {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "invalid_upstream_ca", http.StatusInternalServerError)
		http.Error(w, "upstream configuration error", http.StatusInternalServerError)
		return
	}

	baseURL, err := h.baseURLForAPI(apiGroup)
	if err != nil {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "invalid_upstream_url", http.StatusInternalServerError)
		http.Error(w, "upstream configuration error", http.StatusInternalServerError)
		return
	}

	client := &handlerUpstreamClient{
		h:            h,
		tr:           tr,
		baseURL:      baseURL,
		projectToken: authRes.TokenValue.Reveal(),
	}

	// Mutations hold the project lock from the first pre-flight read until the
	// upstream call returns (Astra 8), so concurrent gateway requests cannot
	// change labels or attachments between another request's checks and its
	// dispatch. Writers outside the gateway are not covered; the post-dispatch
	// check below detects those.
	unlockProject := func() {}
	if r.Method != http.MethodGet {
		unlock, lockErr := h.lockProject(upstreamCtx, project)
		if lockErr != nil {
			h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "grant_ended", http.StatusForbidden)
			http.Error(w, "access denied", http.StatusForbidden)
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
	forwardBody, pErr := evaluatePolicy(upstreamCtx, authRes.Pairs, authRes.ScopeLabelKeys, project, authRes.AgentLabelKeys, matched, rawBody, policyClient)
	if pErr != nil {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", pErr.reason, pErr.status)
		message := pErr.message
		if bearer.Contains([]byte(message)) {
			message = "request rejected"
		}
		http.Error(w, message, pErr.status)
		return
	}
	if containsRequestCredential(forwardBody) {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "token_in_body", http.StatusForbidden)
		http.Error(w, "token not allowed in request body", http.StatusForbidden)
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
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "invalid_request", http.StatusBadRequest)
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		return
	}

	var outBodyReader io.Reader = http.NoBody
	if len(forwardBody) > 0 {
		outBodyReader = bytes.NewReader(forwardBody)
	}
	// The wait for response headers has its own deadline, so a hung upstream
	// cannot hold the project lock indefinitely. It is a hang guard, not a
	// rate limit; the response body is read under the request context.
	dispatchCtx, cancelDispatch := context.WithCancel(upstreamCtx)
	defer cancelDispatch()
	dispatchTimeout := authRes.DispatchTimeout
	if dispatchTimeout <= 0 {
		dispatchTimeout = defaultDispatchTimeout
	}
	var dispatchTimedOut atomic.Bool
	dispatchTimer := time.AfterFunc(dispatchTimeout, func() {
		dispatchTimedOut.Store(true)
		cancelDispatch()
	})
	defer dispatchTimer.Stop()
	outReq, err := http.NewRequestWithContext(dispatchCtx, r.Method, outURL.String(), outBodyReader)
	if err != nil {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "invalid_request", http.StatusBadRequest)
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
		return
	}
	outReq.URL = outURL
	outReq.Host = outURL.Host
	outReq.ContentLength = int64(len(forwardBody))
	outReq.GetBody = nil

	// Forward only an explicit minimal header allowlist so method-override or
	// custom proxy headers can never reach upstream.
	copyAllowedRequestHeaders(outReq.Header, r.Header)
	outReq.Header.Set("Accept-Encoding", "identity")
	if len(forwardBody) > 0 {
		outReq.Header.Set("Content-Type", "application/json")
	}

	// Re-verify grant liveness right before forwarding upstream so a grant
	// revoked during pre-flight evaluation never dispatches the upstream call.
	var selected []context.Context
	ended := func() bool {
		return grantRevoked.Load() || h.isGrantEnded(authRes) ||
			(!operationDeadline.IsZero() && !time.Now().Before(operationDeadline)) || slices.ContainsFunc(selected, func(ctx context.Context) bool {
			return ctx.Err() != nil
		})
	}
	if ended() || dispatchCtx.Err() != nil {
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	confirmed := false
	if authRes.ConfirmUse != nil {
		used := authRes.Pairs
		if evidence != nil {
			used = evidence.authorizedPairs(upstreamCtx, used, authRes.ScopeLabelKeys, project, authRes.AgentLabelKeys, matched, rawBody, forwardBody)
		}
		var end time.Time
		selected, end, confirmed = authRes.ConfirmUse(dispatchCtx, used)
		if confirmed && applyOperationDeadline(end) {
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
		}
	} else {
		recheck, err := h.auth.AuthorizeHetznerToken(upstreamCtx, rawToken, project)
		confirmed = err == nil && !h.isGrantEnded(recheck) &&
			recheck.SessionID == authRes.SessionID && recheck.GrantID == authRes.GrantID &&
			contextDone(recheck.Ctx) == contextDone(authRes.Ctx) && recheck.Done == authRes.Done
		if confirmed {
			authRes = recheck
		}
	}
	if !confirmed || ended() {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "grant_ended", http.StatusForbidden)
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	if !operationDeadline.IsZero() {
		operationCtx, cancelOperation := context.WithDeadline(dispatchCtx, operationDeadline)
		defer cancelOperation()
		outReq = outReq.WithContext(operationCtx)
	}
	// Never log request headers or credentials injected here.
	outReq.Header.Set("Authorization", "Bearer "+authRes.TokenValue.Reveal())
	// RoundTrip never follows redirects; 3xx responses are returned as-is.
	resp, err := tr.RoundTrip(outReq)
	dispatchTimer.Stop()
	unlockProject()
	if err != nil && dispatchTimedOut.Load() {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "dispatch_timeout", http.StatusGatewayTimeout)
		http.Error(w, "upstream did not respond in time", http.StatusGatewayTimeout)
		return
	}
	if err != nil {
		if errors.Is(err, tokenproxy.ErrPrivateAddress) {
			h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "private_address", http.StatusForbidden)
			http.Error(w, "destination address is not public", http.StatusForbidden)
			return
		}
		if ended() {
			h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "grant_ended", http.StatusForbidden)
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "upstream_error", http.StatusBadGateway)
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if ended() {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "grant_ended", http.StatusForbidden)
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}

	if r.Method != http.MethodGet && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		pairs, clientID, sessionID, grantID := authRes.Pairs, authRes.Client, authRes.SessionID, authRes.GrantID
		defer func() {
			h.verifyAfterDispatch(r.Context(), client, pairs, clientID, sessionID, grantID, project, matched, forwardBody)
		}()
	}

	if tokenproxy.IsPartialResponse(resp) {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "partial_response", http.StatusBadGateway)
		http.Error(w, "upstream partial response not allowed", http.StatusBadGateway)
		return
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "unexpected_upgrade", http.StatusBadGateway)
		http.Error(w, "unexpected protocol upgrade from upstream", http.StatusBadGateway)
		return
	}

	setOnRevoke(func() { _ = resp.Body.Close() })
	defer setOnRevoke(nil)

	body, decoded, err := tokenproxy.DecodeResponseBody(r.Method, resp)
	if ended() {
		if body != nil {
			_ = body.Close()
		}
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "grant_ended", http.StatusForbidden)
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	if err != nil {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "unsupported_content_encoding", http.StatusBadGateway)
		http.Error(w, "unsupported upstream content encoding", http.StatusBadGateway)
		return
	}
	defer body.Close()

	redactor := tokenproxy.NewSecretRedactor(authRes.TokenValue.Reveal(), rawToken)
	beginDisclosure := func() bool {
		if ended() {
			return false
		}
		setOnRevoke(func() { _ = rc.SetWriteDeadline(time.Now()) })
		if authRes.FinishUse != nil {
			end, ok := authRes.FinishUse(upstreamCtx, resp.StatusCode >= 200 && resp.StatusCode < 300)
			if !ok || !applyOperationDeadline(end) {
				return false
			}
		}
		return !ended()
	}

	// Every DNS zone response, for every method and status, is buffered and
	// rewritten before any header is sent: TSIG keys are redacted wherever
	// they appear and record-scoped grants get minimal zone metadata. A body
	// that cannot be parsed is refused rather than passed through (N3).
	if isZoneRoute(matched.Route) {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "allow", "", resp.StatusCode)
		h.serveZoneResponse(w, resp, body, decoded, matched, authRes, project, redactor, ended, beginDisclosure)
		return
	}

	var raw []byte
	if r.Method != http.MethodHead && resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusNotModified {
		raw, err = io.ReadAll(io.LimitReader(body, maxResponseBytes+1))
	}
	valid := err == nil && len(raw) <= maxResponseBytes
	var cleaned []byte
	var bodyHit bool
	if valid {
		cleaned, bodyHit, err = scrubJSONResponse(raw, redactor)
		valid = err == nil
	}
	if ended() {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "grant_ended", http.StatusForbidden)
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	if !valid {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "deny", "invalid_response", http.StatusBadGateway)
		http.Error(w, "upstream returned an invalid response", http.StatusBadGateway)
		return
	}

	copyResponseHeaders(w.Header(), resp.Header, decoded)
	headerHit := redactor.RedactHeader(w.Header())
	if bodyHit || headerHit {
		location := "body"
		if headerHit {
			location = "headers"
		}
		h.logAlert(authRes.Client, "hcloud_response_secret_redacted",
			"alert", true,
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"project", project,
			"method", r.Method,
			"route", matched.Route.Template,
			"resource_id", matched.PrimaryID,
			"location", location,
		)
	}
	h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, r.Method, matched.Route.Template, matched.PrimaryID, "allow", "", resp.StatusCode)
	if len(raw) != 0 {
		w.Header().Set("Content-Type", "application/json")
	}
	if !beginDisclosure() {
		clear(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	writeBufferedResponse(w, r.Method, resp.StatusCode, cleaned)
}

func writeBufferedResponse(w http.ResponseWriter, method string, status int, body []byte) {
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
			panic(http.ErrAbortHandler)
		}
	}
	if err := http.NewResponseController(w).Flush(); err != nil {
		panic(http.ErrAbortHandler)
	}
}

// Read raw and decoded JSON tokens. Decoder.Token includes object keys and
// finds escaped credentials even when policy later rejects a duplicate key.
func containsRequestCredential(raw []byte) bool {
	if bearer.Contains(raw) {
		return true
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	for {
		token, err := dec.Token()
		if err != nil {
			return false
		}
		if value, ok := token.(string); ok && bearer.Contains([]byte(value)) {
			return true
		}
	}
}

func contextDone(ctx context.Context) <-chan struct{} {
	if ctx == nil {
		return nil
	}
	return ctx.Done()
}

// scrubJSONResponse matches decoded JSON strings so alternate JSON escaping
// cannot hide the credential. UseNumber preserves the original number lexemes.
func scrubJSONResponse(raw []byte, redactor *tokenproxy.SecretRedactor) ([]byte, bool, error) {
	if len(raw) == 0 {
		return nil, false, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var root any
	if !utf8.Valid(raw) || dec.Decode(&root) != nil || len(bytes.Trim(raw[dec.InputOffset():], " \t\r\n")) != 0 {
		return nil, false, errors.New("invalid response JSON")
	}

	var hit bool
	scrubString := func(s string) string {
		clean, matched := redactor.RedactString(s)
		hit = hit || matched
		return clean
	}
	var scrub func(any) any
	scrub = func(value any) any {
		switch v := value.(type) {
		case string:
			return scrubString(v)
		case map[string]any:
			clean := make(map[string]any, len(v))
			for k, item := range v {
				clean[scrubString(k)] = scrub(item)
			}
			return clean
		case []any:
			for i := range v {
				v[i] = scrub(v[i])
			}
		}
		return value
	}
	// Retain the literal-byte check for any match outside a string, such as
	// a numeric value. Fail closed if that replacement would break the JSON.
	encoded, err := json.Marshal(scrub(root))
	if err != nil {
		return nil, false, err
	}
	cleaned, literalHit := redactor.RedactString(string(encoded))
	if literalHit && !json.Valid([]byte(cleaned)) {
		return nil, false, errors.New("invalid redacted response JSON")
	}
	return []byte(cleaned), hit || literalHit, nil
}

func copyResponseHeaders(dst, src http.Header, decoded bool) {
	tokenproxy.CopySanitizedResponseHeaders(dst, src)
	dst.Set("Cache-Control", "no-store")
	if decoded {
		dst.Del("Content-Encoding")
		dst.Del("Content-Length")
	}
}

func isZoneRoute(rt Route) bool {
	return rt.API == APICloud && (rt.Template == "/zones" || strings.HasPrefix(rt.Template, "/zones/"))
}

func (h *Handler) serveZoneResponse(
	w http.ResponseWriter,
	resp *http.Response,
	body io.Reader,
	decoded bool,
	matched *MatchedRoute,
	authRes *hetznerpolicy.HetznerAuthResult,
	project string,
	redactor *tokenproxy.SecretRedactor,
	ended, beginDisclosure func() bool,
) {
	rawResp, readErr := io.ReadAll(io.LimitReader(body, maxPreflightBytes+1))
	if ended() {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, matched.Route.Method, matched.Route.Template, matched.PrimaryID, "deny", "grant_ended", http.StatusForbidden)
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	caps := summarizeGrantCapabilities(authRes.Pairs, project, APICloud)
	var filtered []byte
	err := readErr
	if err == nil && len(rawResp) > maxPreflightBytes {
		err = errors.New("zone response too large")
	}
	if err == nil {
		filtered, err = filterZoneResponse(matched, caps, resp.StatusCode, rawResp)
	}
	var cleaned []byte
	var hit bool
	if err == nil && !isJSONContentEmpty(filtered) {
		cleaned, hit, err = scrubJSONResponse(filtered, redactor)
	} else {
		cleaned = filtered
	}
	if err != nil {
		h.logDecision(authRes.Client, authRes.SessionID, authRes.GrantID, project, matched.Route.Method, matched.Route.Template, matched.PrimaryID, "deny", "invalid_zone_response", http.StatusBadGateway)
		http.Error(w, "upstream returned an invalid zone response", http.StatusBadGateway)
		return
	}
	copyResponseHeaders(w.Header(), resp.Header, decoded)
	headerHit := redactor.RedactHeader(w.Header())
	if hit || headerHit {
		location := "body"
		if headerHit {
			location = "headers"
		}
		h.logAlert(authRes.Client, "hcloud_response_secret_redacted",
			"alert", true,
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"project", project,
			"method", matched.Route.Method,
			"route", matched.Route.Template,
			"resource_id", matched.PrimaryID,
			"location", location,
		)
	}
	if !beginDisclosure() {
		clear(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	w.Header().Del("Content-Length")
	writeBufferedResponse(w, matched.Route.Method, resp.StatusCode, cleaned)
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
}

func (c *handlerUpstreamClient) GetResource(ctx context.Context, collectionPath, id, wrapperKey string) (map[string]any, error) {
	return c.h.fetchResource(ctx, c.tr, c.baseURL, c.projectToken, collectionPath, id, wrapperKey)
}

func (c *handlerUpstreamClient) ListResources(ctx context.Context, collectionPath, listKey string, query url.Values) ([]map[string]any, error) {
	return c.h.listResources(ctx, c.tr, c.baseURL, c.projectToken, collectionPath, listKey, query)
}

func copyAllowedRequestHeaders(dst, src http.Header) {
	for _, key := range []string{"Accept", "User-Agent"} {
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

		fetchCtx, cancel := context.WithTimeout(ctx, defaultPreflightWait)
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
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxPreflightBytes+1))
		_ = resp.Body.Close()
		cancel()

		if resp.StatusCode != http.StatusOK || tokenproxy.IsPartialResponse(resp) || readErr != nil || len(body) > maxPreflightBytes {
			return nil, errUpstreamFailed
		}

		dec := json.NewDecoder(bytes.NewReader(body))
		dec.UseNumber()
		var root map[string]any
		if err := dec.Decode(&root); err != nil {
			return nil, errUpstreamFailed
		}
		if _, err := dec.Token(); err != io.EOF {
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
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				return nil, errUpstreamFailed
			}
			all = append(all, m)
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
) (map[string]any, error) {
	fetchCtx, cancel := context.WithTimeout(ctx, defaultPreflightWait)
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
	if resp.StatusCode != http.StatusOK || tokenproxy.IsPartialResponse(resp) {
		return nil, errUpstreamFailed
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPreflightBytes+1))
	if err != nil || len(body) > maxPreflightBytes {
		return nil, errUpstreamFailed
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		return nil, errUpstreamFailed
	}
	if _, err := dec.Token(); err != io.EOF {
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

func (h *Handler) watchGrant(ctx context.Context, stopCh <-chan struct{}, authRes *hetznerpolicy.HetznerAuthResult, onEnd func()) {
	if authRes == nil {
		return
	}
	var expiryCh <-chan time.Time
	var expiryTimer *time.Timer
	if !authRes.ExpiresAt.IsZero() {
		d := authRes.ExpiresAt.Sub(time.Now().UTC())
		if d <= 0 {
			onEnd()
			return
		}
		expiryTimer = time.NewTimer(d)
		defer expiryTimer.Stop()
		expiryCh = expiryTimer.C
	}
	var tokenDone <-chan struct{}
	if authRes.Ctx != nil {
		tokenDone = authRes.Ctx.Done()
	}
	select {
	case <-stopCh:
		return
	case <-tokenDone:
		onEnd()
		return
	case <-ctx.Done():
		return
	case <-authRes.Done:
		onEnd()
		return
	case <-expiryCh:
		onEnd()
		return
	}
}

func (h *Handler) isGrantEnded(authRes *hetznerpolicy.HetznerAuthResult) bool {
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

func (h *Handler) logDecision(client, sessionID, grantID, project, method, route, resourceID, decision, reason string, status int) {
	if h.log == nil {
		return
	}
	args := []any{
		"session", sessionID,
		"grant", grantID,
		"project", project,
		"method", method,
		"route", route,
		"resource_id", resourceID,
		"decision", decision,
		"status", status,
	}
	if reason != "" {
		args = append(args, "reason", reason)
	}
	args = appendClientAttr(client, args)
	if decision == "allow" {
		h.log.Info("hcloud_proxy_request", args...)
	} else {
		h.log.Warn("hcloud_proxy_denied", args...)
	}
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
