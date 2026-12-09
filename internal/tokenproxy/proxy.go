package tokenproxy

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/logtext"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	forwardPrefix = "/fwd/https/"

	defaultRecheckInterval = 60 * time.Second
)

// trackedBody wraps a request body so closing or detaching it immediately
// unblocks any pending client read via the response controller's read deadline.
// This prevents HTTP/1.1 error responses (such as upstream dial failures or
// early upstream responses on Expect: 100-continue requests) from waiting on
// a stalled upload before delivering the response.
type trackedBody struct {
	rc      io.ReadCloser
	unblock func()

	done      atomic.Bool
	closed    chan struct{}
	closeOnce sync.Once

	mu       sync.Mutex
	isClosed bool
	detached bool
	inRead   bool
	readLeft chan struct{}
}

func newTrackedBody(rc io.ReadCloser, unblock func()) *trackedBody {
	return &trackedBody{
		rc:      rc,
		unblock: unblock,
		closed:  make(chan struct{}),
	}
}

func (b *trackedBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	if b.isClosed {
		b.mu.Unlock()
		return 0, http.ErrBodyReadAfterClose
	}
	if b.detached {
		b.mu.Unlock()
		<-b.closed
		return 0, http.ErrBodyReadAfterClose
	}
	left := make(chan struct{})
	b.inRead = true
	b.readLeft = left
	b.mu.Unlock()

	n, err := b.rc.Read(p)
	if err == io.EOF {
		b.done.Store(true)
	}

	b.mu.Lock()
	b.inRead = false
	b.readLeft = nil
	close(left)
	detached := b.detached && !b.isClosed
	b.mu.Unlock()

	if err != nil {
		if detached && err != io.EOF {
			// Hold the transport's upload goroutine until Close so it does not
			// tear down the upstream connection while the response body streams.
			<-b.closed
			return n, err
		}
		b.done.Store(true)
	}
	return n, err
}

// detach unblocks and waits for any in-flight Read on the underlying request
// body to return so net/http's body mutex is free before flushing response
// headers (notably Expect: 100-continue in Go's HTTP/1.1 server).
func (b *trackedBody) detach() {
	b.mu.Lock()
	if b.isClosed || b.detached {
		left := b.readLeft
		b.mu.Unlock()
		if left != nil {
			<-left
		}
		return
	}
	b.detached = true
	left := b.readLeft
	b.mu.Unlock()

	if !b.done.Load() && b.unblock != nil {
		b.unblock()
	}
	if left != nil {
		<-left
	}
}

func (b *trackedBody) Close() error {
	b.mu.Lock()
	b.isClosed = true
	b.mu.Unlock()

	b.closeOnce.Do(func() { close(b.closed) })
	if !b.done.Load() && b.unblock != nil {
		b.unblock()
	}
	err := b.rc.Close()
	b.done.Store(true)
	return err
}

func expectsContinue(r *http.Request) bool {
	if r.ProtoMajor != 1 || r.ProtoMinor < 1 || r.ContentLength == 0 {
		return false
	}
	for tok := range strings.SplitSeq(r.Header.Get("Expect"), ",") {
		if strings.EqualFold(strings.TrimSpace(tok), "100-continue") {
			return true
		}
	}
	return false
}

// TokenAuthorizer is the credential-service subset needed by the token proxy.
type TokenAuthorizer interface {
	IsLocked() bool
	// InjectionHeaders returns the canonical HTTP header names configured as
	// injection headers for forwarding secrets.
	InjectionHeaders() []string
	// AuthorizeToken inspects authority without recording activity. A non-nil
	// selection pins rechecks to the same backing.
	AuthorizeToken(ctx context.Context, rawToken, requestedDest string, selected *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error)
}

// Option customizes a Handler (primarily for tests).
type Option func(*Handler)

// WithResolver overrides DNS resolution used by the outbound dialer.
func WithResolver(r IPResolver) Option {
	return func(h *Handler) {
		h.resolver = r
	}
}

// WithClock overrides the clock used for upgrade grant expiry tracking and duration logging.
func WithClock(now func() time.Time) Option {
	return func(h *Handler) {
		if now != nil {
			h.now = now
		}
	}
}

// WithRecheckInterval overrides the periodic grant re-check interval for live upgraded connections.
func WithRecheckInterval(d time.Duration) Option {
	return func(h *Handler) {
		if d > 0 {
			h.recheckInterval = d
		}
	}
}

type transportKey struct {
	hasCA  bool
	caHash [32]byte
	http1  bool
}

// Handler serves the explicit reverse-proxy endpoint /fwd/https/<host[:port]>/<path>
// for tokenized API secrets (§6a).
type Handler struct {
	auth            TokenAuthorizer
	log             *auditlog.Logger
	resolver        IPResolver
	now             func() time.Time
	recheckInterval time.Duration

	mu         sync.Mutex
	transports map[transportKey]*http.Transport
}

// NewHandler constructs a tokenized-secret forwarding handler backed by auth.
func NewHandler(auth TokenAuthorizer, log *auditlog.Logger, opts ...Option) *Handler {
	h := &Handler{
		auth:            auth,
		log:             log,
		resolver:        net.DefaultResolver,
		now:             time.Now,
		recheckInterval: defaultRecheckInterval,
		transports:      make(map[transportKey]*http.Transport),
	}
	for _, opt := range opts {
		opt(h)
	}
	return h
}

// CloseIdleConnections closes idle upstream connections across all cached transports.
func (h *Handler) CloseIdleConnections() {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, tr := range h.transports {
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

const maxLoggedMethodLen = 64

func safeLogMethod(method string) string {
	return logtext.EscapeHashed(method, maxLoggedMethodLen)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tw := auditlog.NewResponseTracker(w)
	w = tw
	logMethod := safeLogMethod(r.Method)
	defer func() {
		auditlog.FinishHTTPPanic(tw, recover(), func(stack []string) {
			h.logWarn("", "token_proxy_panic", "method", logMethod, "stack", stack)
		})
	}()

	rc := http.NewResponseController(w)
	var (
		outBody io.Reader = http.NoBody
		reqBody *trackedBody
	)
	hasBody := r.Body != nil && r.Body != http.NoBody && (r.ContentLength != 0 || len(r.TransferEncoding) > 0)
	if hasBody {
		// Install body tracking and read-deadline unblock up front so any close
		// of the body (by an early denial, by the transport on dial/connect
		// failure, or by the handler on exit/revocation) immediately unblocks
		// a stalled client read.
		reqBody = newTrackedBody(r.Body, func() {
			_ = rc.SetReadDeadline(time.Now())
		})
		defer reqBody.Close()
		outBody = reqBody
	}
	abandonUpload := func() {
		if reqBody != nil {
			_ = reqBody.Close()
		}
	}

	if h.auth.IsLocked() {
		abandonUpload()
		writeLockedError(w)
		return
	}

	if strings.EqualFold(r.Method, http.MethodTrace) || strings.EqualFold(r.Method, http.MethodConnect) {
		abandonUpload()
		h.logWarn("", "token_proxy_denied",
			"reason", "method_not_allowed",
			"method", logMethod,
			"status", http.StatusMethodNotAllowed,
		)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	destOrigin, destHost, upstreamPath, rawUpstreamPath, err := parseForwardPath(r.URL)
	if err != nil {
		abandonUpload()
		h.logWarn("", "token_proxy_denied",
			"reason", "invalid_path",
			"method", logMethod,
			"status", http.StatusBadRequest,
		)
		http.Error(w, "invalid forward path", http.StatusBadRequest)
		return
	}

	if strings.ContainsRune(r.URL.RawQuery, ';') {
		abandonUpload()
		h.logWarn("", "token_proxy_denied",
			"reason", "invalid_query",
			"destination", destOrigin,
			"method", logMethod,
			"status", http.StatusBadRequest,
		)
		http.Error(w, "invalid query string", http.StatusBadRequest)
		return
	}
	if _, err := url.ParseQuery(r.URL.RawQuery); err != nil {
		abandonUpload()
		h.logWarn("", "token_proxy_denied",
			"reason", "invalid_query",
			"destination", destOrigin,
			"method", logMethod,
			"status", http.StatusBadRequest,
		)
		http.Error(w, "invalid query string", http.StatusBadRequest)
		return
	}

	r = r.WithContext(bearer.RequestContext(r))
	if !bearer.PeerIP(r.Context()).IsValid() {
		abandonUpload()
		h.logWarn("", "token_proxy_denied", "reason", "tls_peer_required", "method", logMethod, "status", http.StatusUnauthorized)
		http.Error(w, "TLS peer required", http.StatusUnauthorized)
		return
	}
	rawToken, err := bearer.ExtractForwardHeader(r, h.auth.InjectionHeaders())
	if err != nil {
		abandonUpload()
		reason := "token_misplaced"
		status := http.StatusForbidden
		switch {
		case errors.Is(err, bearer.ErrMissingToken):
			reason = "missing_token"
			status = http.StatusUnauthorized
		case errors.Is(err, bearer.ErrMultipleTokens):
			reason = "multiple_tokens"
		}
		h.logWarn("", "token_proxy_denied", "reason", reason, "destination", destOrigin, "method", logMethod, "status", status)
		http.Error(w, "token placement rejected", status)
		return
	}
	authRes, err := h.auth.AuthorizeToken(credservice.WithoutGrantActivity(r.Context()), rawToken, destOrigin, nil)
	if err != nil {
		abandonUpload()
		switch {
		case errors.Is(err, credservice.ErrLocked):
			writeLockedError(w)
		case errors.Is(err, credservice.ErrStoreFenced):
			writeStoreFencedError(w)
		case errors.Is(err, credservice.ErrClosed):
			writeShuttingDownError(w)
		case errors.Is(err, credservice.ErrDestinationMismatch):
			h.logAlert(authRes.Client, "token_destination_mismatch",
				"alert", true,
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"approved_destination", authRes.Destination,
				"method", logMethod,
				"status", http.StatusForbidden,
			)
			http.Error(w, "destination mismatch", http.StatusForbidden)
		case errors.Is(err, credservice.ErrInvalidToken):
			h.logWarn("", "token_proxy_denied",
				"reason", "invalid_token",
				"destination", destOrigin,
				"method", logMethod,
				"status", http.StatusUnauthorized,
			)
			http.Error(w, "invalid token", http.StatusUnauthorized)
		default:
			client := ""
			args := []any{
				"reason", "access_denied",
				"destination", destOrigin,
				"method", logMethod,
				"status", http.StatusForbidden,
			}
			if authRes != nil {
				client = authRes.Client
				args = append(args,
					"session", authRes.SessionID,
					"grant", authRes.GrantID,
					"secret_name", authRes.SecretName,
				)
			}
			h.logWarn(client, "token_proxy_denied", args...)
			http.Error(w, "access denied", http.StatusForbidden)
		}
		return
	}

	deny := func(reason string, status int, message string) {
		abandonUpload()
		h.logWarn(authRes.Client, "token_proxy_denied", "reason", reason, "session", authRes.SessionID, "grant", authRes.GrantID,
			"secret_name", authRes.SecretName, "destination", destOrigin, "method", logMethod, "status", status)
		http.Error(w, message, status)
	}

	// Verify the token is in the exact declared inject header.
	_, _, reason := substituteCredential(r, rawToken, authRes)
	if reason != "" {
		deny(reason, http.StatusForbidden, "token placement rejected")
		return
	}

	if !authRes.ExpiresAt.IsZero() {
		_ = rc.SetReadDeadline(authRes.ExpiresAt)
		_ = rc.SetWriteDeadline(authRes.ExpiresAt)
	}

	upstreamCtx, cancelUpstream := context.WithCancel(r.Context())
	defer cancelUpstream()

	var (
		grantRevoked atomic.Bool
		onRevokeMu   sync.Mutex
		onRevokeFn   func(string)
		revokeReason string
	)
	setOnRevoke := func(fn func(string)) {
		onRevokeMu.Lock()
		onRevokeFn = fn
		reason := revokeReason
		onRevokeMu.Unlock()
		if reason != "" && fn != nil {
			fn(reason)
		}
	}
	triggerGrantEnd := func(reason string) {
		onRevokeMu.Lock()
		revokeReason = reason
		grantRevoked.Store(true)
		fn := onRevokeFn
		onRevokeMu.Unlock()
		cancelUpstream()
		if fn != nil {
			fn(reason)
		}
	}
	stopWatch := func() {}
	startWatch := func(snapshot *credservice.TokenAuthResult, upgrade bool) {
		stopWatch()
		watchCtx, cancel := context.WithCancel(upstreamCtx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.watchGrant(watchCtx, nil, rawToken, destOrigin, snapshot, upgrade, triggerGrantEnd)
		}()
		stopWatch = func() {
			cancel()
			<-done
		}
	}
	startWatch(authRes, false)
	defer func() { stopWatch() }()

	if reqBody != nil {
		setOnRevoke(func(string) {
			_ = reqBody.Close()
		})
	}

	isUpgrade := hasConnectionUpgrade(r.Header) || len(r.Header.Values("Upgrade")) != 0
	if isUpgrade {
		if !authRes.Upgrade {
			deny("upgrade_not_allowed", http.StatusForbidden, "upgrade not permitted")
			return
		}
		if !isWebSocketUpgrade(r.Header) {
			deny("invalid_upgrade", http.StatusBadRequest, "only WebSocket upgrades are supported")
			return
		}
		if r.ProtoMajor != 1 {
			deny("upgrade_requires_http1", http.StatusHTTPVersionNotSupported, "upgrade requires HTTP/1.1")
			return
		}
	}

	// Re-verify authorization immediately before dialing upstream so a grant
	// revoked or expired before dispatch never initiates upstream work.
	recheckRes, recheckErr := h.auth.AuthorizeToken(credservice.WithoutGrantActivity(upstreamCtx), rawToken, destOrigin, authRes)
	if recheckErr != nil {
		switch {
		case errors.Is(recheckErr, credservice.ErrLocked):
			abandonUpload()
			writeLockedError(w)
		case errors.Is(recheckErr, credservice.ErrInvalidToken):
			deny("invalid_token", http.StatusUnauthorized, "invalid token")
		default:
			deny("grant_ended", http.StatusForbidden, "access denied")
		}
		return
	}
	if grantRevoked.Load() || !sameBacking(authRes, recheckRes) {
		deny("grant_ended", http.StatusForbidden, "access denied")
		return
	}
	if isUpgrade && !recheckRes.Upgrade {
		abandonUpload()
		h.logWarn(authRes.Client, "token_proxy_denied",
			"reason", "upgrade_not_allowed",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", logMethod,
			"protocol", webSocketProtocol,
			"status", http.StatusForbidden,
		)
		http.Error(w, "upgrade not permitted", http.StatusForbidden)
		return
	}
	// Everything sent upstream comes from this final snapshot.
	authRes = recheckRes
	injectedHeaderKey, injectedHeaderVal, reason := substituteCredential(r, rawToken, authRes)
	if reason != "" {
		deny(reason, http.StatusForbidden, "token placement rejected")
		return
	}

	outURL := &url.URL{
		Scheme:   "https",
		Host:     destHost,
		Path:     upstreamPath,
		RawQuery: r.URL.RawQuery,
	}
	if rawUpstreamPath != upstreamPath {
		outURL.RawPath = rawUpstreamPath
	}

	outReq, err := http.NewRequestWithContext(upstreamCtx, r.Method, outURL.String(), outBody)
	if err != nil {
		deny("invalid_request", http.StatusBadRequest, "invalid upstream request")
		return
	}
	outReq.URL = outURL
	outReq.Host = destHost
	if hasBody {
		outReq.ContentLength = r.ContentLength
	} else {
		outReq.ContentLength = 0
	}
	outReq.GetBody = nil

	copySanitizedRequestHeaders(outReq.Header, r.Header)
	if isUpgrade {
		outReq.Header.Set("Connection", "Upgrade")
		outReq.Header.Set("Upgrade", webSocketProtocol)
	}

	tr, err := h.transportForCA(authRes.UpstreamCA, isUpgrade)
	if err != nil {
		deny("invalid_upstream_ca", http.StatusInternalServerError, "upstream configuration error")
		return
	}

	if grantRevoked.Load() || h.useEnded(authRes) {
		deny("grant_ended", http.StatusForbidden, "access denied")
		return
	}
	if authRes.LoadSecret != nil {
		value, onStatus, err := authRes.LoadSecret(upstreamCtx)
		if err != nil {
			if grantRevoked.Load() || h.useEnded(authRes) {
				deny("grant_ended", http.StatusForbidden, "access denied")
			} else if errors.Is(err, credservice.ErrBearerUpstream) {
				deny("credential_unavailable", http.StatusBadGateway, "upstream credential unavailable")
			} else {
				deny("credential_denied", http.StatusForbidden, "access denied")
			}
			return
		}
		final := *authRes
		final.SecretValue, final.OnUpstreamStatus = secret.New(value), onStatus
		authRes = &final
		injectedHeaderKey, injectedHeaderVal, reason = substituteCredential(r, rawToken, authRes)
		if reason != "" {
			deny(reason, http.StatusForbidden, "token placement rejected")
			return
		}
	}
	outReq.Header.Set(injectedHeaderKey, injectedHeaderVal)
	if authRes.ConfirmUse != nil {
		end, err := authRes.ConfirmUse(upstreamCtx)
		if err != nil {
			deny("confirm_use_denied", http.StatusForbidden, "access denied")
			return
		}
		final := *authRes
		if !end.IsZero() && (final.ExpiresAt.IsZero() || end.Before(final.ExpiresAt)) {
			final.ExpiresAt = end
		}
		authRes = &final
		// Revocation can shorten these deadlines concurrently. Do not
		// reinstall a future deadline once the end hook has fired.
		onRevokeMu.Lock()
		if !grantRevoked.Load() && !final.ExpiresAt.IsZero() {
			_ = rc.SetReadDeadline(final.ExpiresAt)
			_ = rc.SetWriteDeadline(final.ExpiresAt)
		}
		onRevokeMu.Unlock()
	}
	startWatch(authRes, isUpgrade)
	if grantRevoked.Load() || h.useEnded(authRes) {
		deny("grant_ended", http.StatusForbidden, "access denied")
		return
	}
	if hasBody && !isUpgrade {
		// Allow writing an early upstream response (such as 4xx) on HTTP/1.1
		// while the transport is still blocked reading a stalled client upload.
		_ = rc.EnableFullDuplex()
	}
	// RoundTrip never follows redirects; 3xx responses are returned as-is.
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		if errors.Is(err, errPrivateAddress) {
			deny("private_address", http.StatusForbidden, "destination address is not public")
			return
		}
		if grantRevoked.Load() || h.useEnded(authRes) {
			deny("grant_ended", http.StatusForbidden, "access denied")
			return
		}
		// Never log raw err.Error() since *url.Error includes outReq.URL, which
		// may carry sensitive request query values.
		deny("upstream_error", http.StatusBadGateway, "upstream request failed")
		return
	}
	defer resp.Body.Close()

	if authRes.OnUpstreamStatus != nil {
		authRes.OnUpstreamStatus(resp.StatusCode)
	}

	if grantRevoked.Load() || h.useEnded(authRes) {
		deny("grant_ended", http.StatusForbidden, "access denied")
		return
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		if !isUpgrade {
			deny("unexpected_upgrade", http.StatusBadGateway, "unexpected protocol upgrade from upstream")
			return
		}
		h.handleUpgradeResponse(w, r, resp, destOrigin, authRes, grantRevoked.Load, setOnRevoke)
		return
	}

	h.logInfo(authRes.Client, "token_proxy_request",
		"session", authRes.SessionID,
		"grant", authRes.GrantID,
		"secret_name", authRes.SecretName,
		"destination", destOrigin,
		"method", logMethod,
		"status", resp.StatusCode,
	)

	copySanitizedResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("Cache-Control", "no-store")
	if grantRevoked.Load() || h.useEnded(authRes) {
		abandonUpload()
		clear(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	// The transport may still be reading the client's upload, holding the
	// request body's lock while it waits for more bytes. Interrupt that read
	// too, or the abort would wait for the client in the deferred body Close.
	setOnRevoke(func(string) {
		_ = rc.SetWriteDeadline(time.Now())
		_ = resp.Body.Close()
		if reqBody != nil {
			_ = reqBody.Close()
		}
	})
	defer setOnRevoke(nil)
	if grantRevoked.Load() || h.useEnded(authRes) {
		abandonUpload()
		clear(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	if authRes.RecordUse != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := authRes.RecordUse(upstreamCtx); err != nil || grantRevoked.Load() || h.useEnded(authRes) {
			clear(w.Header())
			w.Header().Set("Cache-Control", "no-store")
			deny("grant_ended", http.StatusForbidden, "access denied")
			return
		}
	}
	if reqBody != nil && expectsContinue(r) && !reqBody.done.Load() {
		// Go's HTTP/1.1 server checks the request body under its read mutex
		// when flushing response headers for Expect: 100-continue even in
		// full-duplex mode. Release that read lock before flushing headers
		// while parking the transport's upload goroutine until Close.
		reqBody.detach()
	}
	w.WriteHeader(resp.StatusCode)
	flush := func() bool {
		if grantRevoked.Load() || h.useEnded(authRes) {
			abortResponse()
		}
		return rc.Flush() == nil
	}
	if !flush() {
		return
	}

	buf := make([]byte, 32<<10)
	for {
		if grantRevoked.Load() || h.useEnded(authRes) {
			h.logWarn(authRes.Client, "token_proxy_stream_aborted",
				"reason", "grant_ended",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", logMethod,
			)
			abortResponse()
		}
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if grantRevoked.Load() || h.useEnded(authRes) {
				h.logWarn(authRes.Client, "token_proxy_stream_aborted",
					"reason", "grant_ended",
					"session", authRes.SessionID,
					"grant", authRes.GrantID,
					"secret_name", authRes.SecretName,
					"destination", destOrigin,
					"method", logMethod,
				)
				abortResponse()
			}
			if _, writeErr := w.Write(buf[:n]); writeErr != nil || !flush() {
				return
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			if grantRevoked.Load() || h.useEnded(authRes) {
				h.logWarn(authRes.Client, "token_proxy_stream_aborted",
					"reason", "grant_ended",
					"session", authRes.SessionID,
					"grant", authRes.GrantID,
					"secret_name", authRes.SecretName,
					"destination", destOrigin,
					"method", logMethod,
				)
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

func parseForwardPath(u *url.URL) (destOrigin, destHost, upstreamPath, rawUpstreamPath string, err error) {
	escaped := u.EscapedPath()
	rest, ok := strings.CutPrefix(escaped, forwardPrefix)
	if !ok || rest == "" {
		return "", "", "", "", errors.New("path must start with /fwd/https/<host[:port]>")
	}
	rawHost, tail, hasSlash := strings.Cut(rest, "/")
	if rawHost == "" || strings.ContainsAny(rawHost, "%\\@#? \t\r\n") {
		return "", "", "", "", errors.New("invalid destination host")
	}
	destOrigin, err = secretpolicy.CanonicalHTTPSOrigin("https://" + rawHost)
	if err != nil {
		return "", "", "", "", err
	}
	destHost = strings.TrimPrefix(destOrigin, "https://")
	if !hasSlash || tail == "" {
		return destOrigin, destHost, "/", "/", nil
	}
	rawUpstreamPath = "/" + tail
	upstreamPath, err = url.PathUnescape(rawUpstreamPath)
	if err != nil {
		return "", "", "", "", err
	}
	return destOrigin, destHost, upstreamPath, rawUpstreamPath, nil
}

func substituteCredential(r *http.Request, rawToken string, auth *credservice.TokenAuthResult) (headerKey, headerVal, denyReason string) {
	canonKey, format, err := secretpolicy.ParseInjectHeader(auth.Inject.Header)
	if err != nil {
		return "", "", "invalid_inject_format"
	}
	prefix, suffix, ok := strings.Cut(format, "{}")
	if !ok {
		return "", "", "invalid_inject_format"
	}
	expectedVal := prefix + rawToken + suffix
	realVal := prefix + auth.SecretValue.Reveal() + suffix

	if !bearer.CheckPlacement(r, canonKey, expectedVal) {
		return "", "", "token_misplaced"
	}
	return canonKey, realVal, ""
}

func (h *Handler) transportForCA(caPEM string, forceHTTP1 bool) (*http.Transport, error) {
	trimmed := strings.TrimSpace(caPEM)
	key := transportKey{http1: forceHTTP1}
	if trimmed != "" {
		key.hasCA = true
		key.caHash = sha256.Sum256([]byte(trimmed))
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if tr, ok := h.transports[key]; ok {
		return tr, nil
	}

	tlsCfg := tlsutil.OutboundClientConfig()
	if key.hasCA {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(trimmed)) {
			return nil, errors.New("invalid upstream CA PEM")
		}
		tlsCfg.RootCAs = pool
	}

	dialer := &net.Dialer{
		Timeout:   15 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	tr := &http.Transport{
		DialContext:       safeDialContext(dialer, h.resolver, key.hasCA),
		TLSClientConfig:   tlsCfg,
		ForceAttemptHTTP2: !forceHTTP1,
		// Disable Go's transparent gzip injection and auto-decompression so
		// Accept-Encoding, Content-Encoding, and wire bytes pass through unchanged.
		DisableCompression:    true,
		MaxIdleConns:          64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if forceHTTP1 {
		tlsCfg.NextProtos = []string{"http/1.1"}
		tr.TLSNextProto = make(map[string]func(string, *tls.Conn) http.RoundTripper)
		tr.DisableKeepAlives = true
	}
	h.transports[key] = tr
	return tr, nil
}

var hopByHopHeaders = map[string]struct{}{
	"Connection":          {},
	"Keep-Alive":          {},
	"Proxy-Authenticate":  {},
	"Proxy-Authorization": {},
	"Proxy-Connection":    {},
	"Te":                  {},
	"Trailer":             {},
	"Transfer-Encoding":   {},
	"Upgrade":             {},
}

var strippedForwardHeaders = map[string]struct{}{
	"Expect":            {},
	"Forwarded":         {},
	"X-Forwarded-For":   {},
	"X-Forwarded-Host":  {},
	"X-Forwarded-Proto": {},
}

func collectConnectionTokens(h http.Header) map[string]struct{} {
	var extra map[string]struct{}
	for _, val := range h.Values("Connection") {
		for tok := range strings.SplitSeq(val, ",") {
			if tok = strings.TrimSpace(tok); tok != "" {
				if extra == nil {
					extra = make(map[string]struct{})
				}
				extra[textproto.CanonicalMIMEHeaderKey(tok)] = struct{}{}
			}
		}
	}
	return extra
}

func isCredentialHeader(canonName string) bool {
	lower := strings.ToLower(canonName)
	switch lower {
	case "authorization",
		"proxy-authorization",
		"cookie",
		"x-api-key",
		"api-key",
		"x-auth-token",
		"x-access-token",
		"x-secret-key",
		"x-token",
		"x-session-token",
		"x-session-key",
		"x-csrf-token",
		"x-xsrf-token",
		"x-goog-api-key",
		"x-functions-key",
		"ocp-apim-subscription-key",
		"private-token",
		"api-token",
		"auth-token":
		return true
	}
	for _, substr := range []string{
		"authorization",
		"cookie",
		"api-key",
		"apikey",
		"auth-token",
		"access-token",
		"session-token",
		"session-key",
		"private-token",
		"api-token",
		"secret",
		"password",
		"passwd",
		"credential",
	} {
		if strings.Contains(lower, substr) {
			return true
		}
	}
	return false
}

func copySanitizedRequestHeaders(dst, src http.Header) {
	connTokens := collectConnectionTokens(src)
	for k, vals := range src {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if _, hop := hopByHopHeaders[canon]; hop {
			continue
		}
		if _, listed := connTokens[canon]; listed {
			continue
		}
		if _, strip := strippedForwardHeaders[canon]; strip {
			continue
		}
		if isCredentialHeader(canon) {
			continue
		}
		for _, v := range vals {
			dst.Add(canon, v)
		}
	}
}

func copySanitizedResponseHeaders(dst, src http.Header) {
	connTokens := collectConnectionTokens(src)
	for k, vals := range src {
		canon := textproto.CanonicalMIMEHeaderKey(k)
		if _, hop := hopByHopHeaders[canon]; hop {
			continue
		}
		if _, listed := connTokens[canon]; listed {
			continue
		}
		for _, v := range vals {
			dst.Add(canon, v)
		}
	}
}

func appendClientAttr(client string, args []any) []any {
	if client == "" {
		return args
	}
	out := make([]any, 0, len(args)+2)
	out = append(out, args...)
	return append(out, "client", client)
}

func (h *Handler) logInfo(client, msg string, args ...any) {
	if h.log != nil {
		h.log.Info(msg, appendClientAttr(client, args)...)
	}
}

func (h *Handler) logWarn(client, msg string, args ...any) {
	if h.log != nil {
		h.log.Warn(msg, appendClientAttr(client, args)...)
	}
}

func (h *Handler) logAlert(client, msg string, args ...any) {
	if h.log != nil {
		h.log.Error(msg, appendClientAttr(client, args)...)
	}
}
