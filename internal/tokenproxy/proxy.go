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
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	forwardPrefix = "/fwd/https/"

	preScanLimit           = 32 << 10
	defaultRecheckInterval = 60 * time.Second
)

// TokenAuthorizer is the credential-service subset needed by the token proxy.
type TokenAuthorizer interface {
	IsLocked() bool
	AuthorizeToken(ctx context.Context, rawToken, requestedDest string) (*credservice.TokenAuthResult, error)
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
	tokenFormat     TokenFormat
	auth            TokenAuthorizer
	log             *auditlog.Logger
	resolver        IPResolver
	now             func() time.Time
	recheckInterval time.Duration

	mu         sync.Mutex
	transports map[transportKey]*http.Transport
}

// NewHandler constructs a tokenized-secret forwarding handler backed by auth.
func NewHandler(auth TokenAuthorizer, format TokenFormat, log *auditlog.Logger, opts ...Option) *Handler {
	h := &Handler{
		auth:            auth,
		tokenFormat:     format,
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

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	defer func() {
		if rec := recover(); rec != nil {
			if rec == http.ErrAbortHandler {
				panic(rec)
			}
			h.logWarn("token_proxy_panic", "method", r.Method)
			http.Error(w, "internal server error", http.StatusInternalServerError)
		}
	}()

	if h.auth.IsLocked() {
		http.Error(w, "locked", http.StatusServiceUnavailable)
		return
	}

	if strings.EqualFold(r.Method, http.MethodTrace) || strings.EqualFold(r.Method, http.MethodConnect) {
		h.logWarn("token_proxy_denied",
			"reason", "method_not_allowed",
			"method", r.Method,
			"status", http.StatusMethodNotAllowed,
		)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	destOrigin, destHost, upstreamPath, rawUpstreamPath, err := parseForwardPath(r.URL)
	if err != nil {
		h.logWarn("token_proxy_denied",
			"reason", "invalid_path",
			"method", r.Method,
			"status", http.StatusBadRequest,
		)
		http.Error(w, "invalid forward path", http.StatusBadRequest)
		return
	}

	if strings.ContainsRune(r.URL.RawQuery, ';') {
		h.logWarn("token_proxy_denied",
			"reason", "invalid_query",
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusBadRequest,
		)
		http.Error(w, "invalid query string", http.StatusBadRequest)
		return
	}
	parsedQuery, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		h.logWarn("token_proxy_denied",
			"reason", "invalid_query",
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusBadRequest,
		)
		http.Error(w, "invalid query string", http.StatusBadRequest)
		return
	}

	rawToken, tokCount := h.tokenFormat.Extract(r.Header, parsedQuery, r.URL.RawQuery)
	if tokCount == 0 {
		h.logWarn("token_proxy_denied",
			"reason", "missing_token",
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusUnauthorized,
		)
		http.Error(w, "missing token", http.StatusUnauthorized)
		return
	}
	if tokCount > 1 {
		h.logWarn("token_proxy_denied",
			"reason", "multiple_tokens",
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusForbidden,
		)
		http.Error(w, "multiple tokens in request", http.StatusForbidden)
		return
	}

	authRes, err := h.auth.AuthorizeToken(credservice.WithoutGrantActivity(r.Context()), rawToken, destOrigin)
	if err != nil {
		switch {
		case errors.Is(err, credservice.ErrLocked):
			http.Error(w, "locked", http.StatusServiceUnavailable)
		case errors.Is(err, credservice.ErrDestinationMismatch):
			h.logAlert("token_destination_mismatch",
				"alert", true,
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"approved_destination", authRes.Destination,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusForbidden,
			)
			http.Error(w, "destination mismatch", http.StatusForbidden)
		case errors.Is(err, credservice.ErrInvalidToken):
			h.logWarn("token_proxy_denied",
				"reason", "invalid_token",
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusUnauthorized,
			)
			http.Error(w, "invalid token", http.StatusUnauthorized)
		default:
			args := []any{
				"reason", "access_denied",
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusForbidden,
			}
			if authRes != nil {
				args = append(args,
					"session", authRes.SessionID,
					"grant", authRes.GrantID,
					"secret_name", authRes.SecretName,
				)
			}
			h.logWarn("token_proxy_denied", args...)
			http.Error(w, "access denied", http.StatusForbidden)
		}
		return
	}

	// Verify the token is in the exact declared inject header and appears
	// nowhere else in headers, path, or query string.
	_, _, reason := substituteAndCheckNoLeak(r, parsedQuery, rawToken, authRes)
	if reason != "" {
		h.logWarn("token_proxy_denied",
			"reason", reason,
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusForbidden,
		)
		http.Error(w, "token placement rejected", http.StatusForbidden)
		return
	}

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
	triggerGrantEnd := func(_ string) {
		grantRevoked.Store(true)
		cancelUpstream()
		onRevokeMu.Lock()
		fn := onRevokeFn
		onRevokeMu.Unlock()
		if fn != nil {
			fn()
		}
	}
	watchWG.Add(1)
	go func(initial *credservice.TokenAuthResult) {
		defer watchWG.Done()
		h.watchGrant(upstreamCtx, watchStopCh, rawToken, destOrigin, initial, false, triggerGrantEnd)
	}(authRes)
	defer stopGrantWatch()

	rc := http.NewResponseController(w)

	var (
		outBody io.Reader = http.NoBody
		scanner *tokenScanReader
	)
	hasBody := r.Body != nil && r.Body != http.NoBody && (r.ContentLength != 0 || len(r.TransferEncoding) > 0)
	if hasBody {
		scanner = newTokenScanReader(r.Body, []byte(rawToken), cancelUpstream)
		defer scanner.Close()
		// The hook stays armed past PreScan: the transport keeps reading
		// the body through the scanner while it streams it upstream. A
		// blocked net/http body Read holds the body's lock, so closing
		// the scanner (and writing the response) would otherwise wait
		// for the client to send more bytes; the deadline breaks that.
		setOnRevoke(func() {
			_ = rc.SetReadDeadline(time.Now())
			_ = scanner.Close()
		})
		preScanErr := scanner.PreScan(preScanLimit)
		if preScanErr != nil {
			if errors.Is(preScanErr, errTokenInBody) {
				h.logWarn("token_proxy_denied",
					"reason", "token_in_body",
					"session", authRes.SessionID,
					"grant", authRes.GrantID,
					"secret_name", authRes.SecretName,
					"destination", destOrigin,
					"method", r.Method,
					"path", upstreamPath,
					"status", http.StatusForbidden,
				)
				http.Error(w, "token not allowed in request body", http.StatusForbidden)
				return
			}
			if grantRevoked.Load() || isGrantEnded(authRes) {
				h.logWarn("token_proxy_denied",
					"reason", "grant_ended",
					"session", authRes.SessionID,
					"grant", authRes.GrantID,
					"secret_name", authRes.SecretName,
					"destination", destOrigin,
					"method", r.Method,
					"path", upstreamPath,
					"status", http.StatusForbidden,
				)
				http.Error(w, "access denied", http.StatusForbidden)
				return
			}
			h.logWarn("token_proxy_denied",
				"reason", "body_read_error",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusBadRequest,
			)
			http.Error(w, "failed to read request body", http.StatusBadRequest)
			return
		}
		outBody = scanner
	}

	isUpgrade := hasConnectionUpgrade(r.Header) || len(r.Header.Values("Upgrade")) != 0
	if isUpgrade {
		if !authRes.Upgrade {
			h.logWarn("token_proxy_denied",
				"reason", "upgrade_not_allowed",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusForbidden,
			)
			http.Error(w, "upgrade not permitted", http.StatusForbidden)
			return
		}
		if !isWebSocketUpgrade(r.Header) {
			h.logWarn("token_proxy_denied",
				"reason", "invalid_upgrade",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusBadRequest,
			)
			http.Error(w, "only WebSocket upgrades are supported", http.StatusBadRequest)
			return
		}
		if r.ProtoMajor != 1 {
			h.logWarn("token_proxy_denied",
				"reason", "upgrade_requires_http1",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusHTTPVersionNotSupported,
			)
			http.Error(w, "upgrade requires HTTP/1.1", http.StatusHTTPVersionNotSupported)
			return
		}
	}

	// Re-verify authorization immediately before dialing upstream so a grant
	// revoked or expired during body pre-scan never initiates upstream work.
	recheckRes, recheckErr := h.auth.AuthorizeToken(upstreamCtx, rawToken, destOrigin)
	if recheckErr != nil {
		switch {
		case errors.Is(recheckErr, credservice.ErrLocked):
			http.Error(w, "locked", http.StatusServiceUnavailable)
		case errors.Is(recheckErr, credservice.ErrInvalidToken):
			h.logWarn("token_proxy_denied",
				"reason", "invalid_token",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusUnauthorized,
			)
			http.Error(w, "invalid token", http.StatusUnauthorized)
		default:
			h.logWarn("token_proxy_denied",
				"reason", "grant_ended",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusForbidden,
			)
			http.Error(w, "access denied", http.StatusForbidden)
		}
		return
	}
	if grantRevoked.Load() || isGrantEnded(recheckRes) {
		h.logWarn("token_proxy_denied",
			"reason", "grant_ended",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusForbidden,
		)
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	if isUpgrade && !recheckRes.Upgrade {
		h.logWarn("token_proxy_denied",
			"reason", "upgrade_not_allowed",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"protocol", webSocketProtocol,
			"status", http.StatusForbidden,
		)
		http.Error(w, "upgrade not permitted", http.StatusForbidden)
		return
	}
	// Everything sent upstream and scrubbed from the response comes from this
	// final snapshot. The first snapshot's secret is scrubbed too: a credential
	// that is minted per grant (Cloudflare) can be replaced in between.
	firstSecret := authRes.SecretValue
	authRes = recheckRes
	injectedHeaderKey, injectedHeaderVal, reason := substituteAndCheckNoLeak(r, parsedQuery, rawToken, authRes)
	if reason != "" {
		h.logWarn("token_proxy_denied",
			"reason", reason,
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusForbidden,
		)
		http.Error(w, "token placement rejected", http.StatusForbidden)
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
		h.logWarn("token_proxy_denied",
			"reason", "invalid_request",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusBadRequest,
		)
		http.Error(w, "invalid upstream request", http.StatusBadRequest)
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

	// The agent's Accept-Encoding is dropped by copySanitizedRequestHeaders.
	// The proxy asks for gzip itself and decodes it before scrubbing; any
	// other content coding is refused below, before a byte reaches the agent.
	copySanitizedRequestHeaders(outReq.Header, r.Header)
	if isUpgrade {
		outReq.Header.Set("Accept-Encoding", "identity")
	} else {
		outReq.Header.Set("Accept-Encoding", "gzip")
	}
	if injectedHeaderKey != "" {
		outReq.Header.Set(injectedHeaderKey, injectedHeaderVal)
	}
	if isUpgrade {
		// Do not negotiate WebSocket extensions that can hide payload bytes
		// from the upgrade scrubber, including permessage-deflate.
		outReq.Header.Del(webSocketExtensions)
		outReq.Header.Set("Connection", "Upgrade")
		outReq.Header.Set("Upgrade", webSocketProtocol)
	}

	tr, err := h.transportForCA(authRes.UpstreamCA, isUpgrade)
	if err != nil {
		h.logWarn("token_proxy_denied",
			"reason", "invalid_upstream_ca",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusInternalServerError,
		)
		http.Error(w, "upstream configuration error", http.StatusInternalServerError)
		return
	}

	// RoundTrip never follows redirects; 3xx responses are returned as-is.
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		if (scanner != nil && scanner.Found()) || errors.Is(err, errTokenInBody) {
			h.logWarn("token_proxy_denied",
				"reason", "token_in_body",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusForbidden,
			)
			http.Error(w, "token not allowed in request body", http.StatusForbidden)
			return
		}
		if errors.Is(err, errPrivateAddress) {
			h.logWarn("token_proxy_denied",
				"reason", "private_address",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusForbidden,
			)
			http.Error(w, "destination address is not public", http.StatusForbidden)
			return
		}
		if grantRevoked.Load() || isGrantEnded(authRes) {
			h.logWarn("token_proxy_denied",
				"reason", "grant_ended",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusForbidden,
			)
			http.Error(w, "access denied", http.StatusForbidden)
			return
		}
		// Never log raw err.Error() since *url.Error includes outReq.URL, which
		// may carry sensitive request query values.
		h.logWarn("token_proxy_denied",
			"reason", "upstream_error",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusBadGateway,
		)
		http.Error(w, "upstream request failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	if scanner != nil {
		// Once the response is over the rest of the upload is moot, but the
		// transport may still be waiting for it while holding the request
		// body's lock; unblock that read before the deferred scanner.Close,
		// or the client would not see the end of the response until it
		// sent more bytes.
		defer func() {
			if !scanner.SrcDone() {
				_ = rc.SetReadDeadline(time.Now())
			}
		}()
	}

	if scanner != nil && scanner.Found() {
		h.logWarn("token_proxy_denied",
			"reason", "token_in_body",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusForbidden,
		)
		http.Error(w, "token not allowed in request body", http.StatusForbidden)
		return
	}

	if IsPartialResponse(resp) {
		h.logWarn("token_proxy_denied",
			"reason", "partial_response",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusBadGateway,
		)
		http.Error(w, "upstream partial response not allowed", http.StatusBadGateway)
		return
	}

	// The scrubber only understands plain bytes. Decide on the content coding
	// from every Content-Encoding field before anything is written: none or
	// identity passes, a single gzip is decoded here, anything else fails
	// closed. The raw value is not logged: it is upstream-controlled.
	body, decoded, err := DecodeResponseBody(r.Method, resp)
	if err != nil {
		h.logWarn("token_proxy_denied",
			"reason", "unsupported_content_encoding",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusBadGateway,
		)
		http.Error(w, "unsupported upstream content encoding", http.StatusBadGateway)
		return
	}

	defer body.Close()

	redactor := newSecretRedactor(authRes.SecretValue, firstSecret)
	if authRes.OnUpstreamStatus != nil {
		authRes.OnUpstreamStatus(resp.StatusCode)
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		if !isUpgrade {
			h.logWarn("token_proxy_denied",
				"reason", "unexpected_upgrade",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"status", http.StatusBadGateway,
			)
			http.Error(w, "unexpected protocol upgrade from upstream", http.StatusBadGateway)
			return
		}
		stopGrantWatch()
		h.handleUpgradeResponse(w, r, resp, rawToken, destOrigin, upstreamPath, authRes, redactor)
		return
	}

	if grantRevoked.Load() || isGrantEnded(authRes) {
		h.logWarn("token_proxy_denied",
			"reason", "grant_ended",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusForbidden,
		)
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}

	h.logInfo("token_proxy_request",
		"session", authRes.SessionID,
		"grant", authRes.GrantID,
		"secret_name", authRes.SecretName,
		"destination", destOrigin,
		"method", r.Method,
		"path", upstreamPath,
		"status", resp.StatusCode,
	)

	copySanitizedResponseHeaders(w.Header(), resp.Header)
	if decoded {
		// The agent gets the decoded body.
		w.Header().Del("Content-Encoding")
		w.Header().Del("Content-Length")
	}
	if redactor.RedactHeader(w.Header()) {
		h.logAlert("token_response_secret_redacted",
			"alert", true,
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"location", "headers",
		)
	}
	if r.Method != http.MethodHead &&
		resp.StatusCode != http.StatusNoContent &&
		resp.StatusCode != http.StatusNotModified &&
		(resp.StatusCode < 100 || resp.StatusCode >= 200) {
		// Streaming redaction may alter body length; let net/http frame via chunking.
		w.Header().Del("Content-Length")
	}
	w.WriteHeader(resp.StatusCode)
	_ = rc.Flush()

	// The transport may still be reading the client's upload, holding the
	// request body's lock while it waits for more bytes. Interrupt that read
	// too, or the abort would wait for the client in the deferred
	// scanner.Close.
	setOnRevoke(func() {
		_ = resp.Body.Close()
		if scanner != nil {
			_ = rc.SetReadDeadline(time.Now())
			_ = scanner.Close()
		}
	})
	defer setOnRevoke(nil)

	stream := newStreamRedactor(redactor)
	defer stream.Clear()

	buf := make([]byte, 32<<10)
	bodyAlerted := false
	cleanEOF := false
	for {
		if grantRevoked.Load() || isGrantEnded(authRes) {
			h.logWarn("token_proxy_stream_aborted",
				"reason", "grant_ended",
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
			)
			abortResponse()
		}
		n, readErr := body.Read(buf)
		if n > 0 {
			if grantRevoked.Load() || isGrantEnded(authRes) {
				h.logWarn("token_proxy_stream_aborted",
					"reason", "grant_ended",
					"session", authRes.SessionID,
					"grant", authRes.GrantID,
					"secret_name", authRes.SecretName,
					"destination", destOrigin,
					"method", r.Method,
					"path", upstreamPath,
				)
				abortResponse()
			}
			out, hit := stream.Process(buf[:n])
			if hit && !bodyAlerted {
				bodyAlerted = true
				h.logAlert("token_response_secret_redacted",
					"alert", true,
					"session", authRes.SessionID,
					"grant", authRes.GrantID,
					"secret_name", authRes.SecretName,
					"destination", destOrigin,
					"method", r.Method,
					"path", upstreamPath,
					"location", "body",
				)
			}
			if len(out) > 0 {
				if _, writeErr := w.Write(out); writeErr != nil {
					return
				}
				_ = rc.Flush()
			}
		}
		if readErr == io.EOF {
			cleanEOF = true
			break
		}
		if readErr != nil {
			if grantRevoked.Load() || isGrantEnded(authRes) {
				h.logWarn("token_proxy_stream_aborted",
					"reason", "grant_ended",
					"session", authRes.SessionID,
					"grant", authRes.GrantID,
					"secret_name", authRes.SecretName,
					"destination", destOrigin,
					"method", r.Method,
					"path", upstreamPath,
				)
			}
			abortResponse()
		}
	}

	if cleanEOF {
		if grantRevoked.Load() || isGrantEnded(authRes) {
			abortResponse()
		}
		tail, hit := stream.Flush()
		if hit && !bodyAlerted {
			bodyAlerted = true
			h.logAlert("token_response_secret_redacted",
				"alert", true,
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"location", "body",
			)
		}
		if len(tail) > 0 {
			if _, writeErr := w.Write(tail); writeErr != nil {
				return
			}
			_ = rc.Flush()
		}
	}

	// Upstream trailers are never forwarded: nothing may declare metadata,
	// such as a content coding, after the body has been sent.
}

// abortResponse aborts a response whose headers have already been sent.
// The body is re-framed with chunked encoding, so simply returning would
// end it with a clean terminating chunk and make a truncated stream look
// complete; aborting makes net/http reset the stream or close the
// connection instead, so the client sees an error.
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

// TokenFormat describes the opaque credential matched by a proxy adapter.
type TokenFormat struct {
	Prefix string
	Length int
}

// Extract scans headers and query parameters. It returns the sole distinct
// credential and its count, capped at two.
func (format TokenFormat) Extract(hdr http.Header, parsedQuery url.Values, rawQuery string) (token string, distinctCount int) {
	if format.Prefix == "" || format.Length <= len(format.Prefix) {
		return "", 0
	}
	seen := make(map[string]struct{}, 2)
	scan := func(s string) {
		for offset := 0; offset < len(s); {
			idx := strings.Index(s[offset:], format.Prefix)
			if idx < 0 {
				return
			}
			start := offset + idx
			if start+format.Length <= len(s) {
				cand := s[start : start+format.Length]
				if isBase64URL(cand[len(format.Prefix):]) {
					seen[cand] = struct{}{}
					if len(seen) > 1 {
						return
					}
				}
			}
			offset = start + len(format.Prefix)
		}
	}
	for k, vals := range hdr {
		scan(k)
		for _, v := range vals {
			scan(v)
		}
		if len(seen) > 1 {
			return "", 2
		}
	}
	scan(rawQuery)
	for k, vals := range parsedQuery {
		scan(k)
		for _, v := range vals {
			scan(v)
		}
		if len(seen) > 1 {
			return "", 2
		}
	}
	for tok := range seen {
		return tok, 1
	}
	return "", 0
}

func isBase64URL(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func substituteAndCheckNoLeak(r *http.Request, parsedQuery url.Values, rawToken string, auth *credservice.TokenAuthResult) (headerKey, headerVal, denyReason string) {
	// Token must never appear in the URL path.
	if strings.Contains(r.URL.Path, rawToken) || strings.Contains(r.URL.RawPath, rawToken) {
		return "", "", "token_leakage"
	}

	canonKey, format, err := secretpolicy.ParseInjectHeader(auth.Inject.Header)
	if err != nil {
		return "", "", "invalid_inject_format"
	}
	prefix, suffix, ok := strings.Cut(format, "{}")
	if !ok {
		return "", "", "invalid_inject_format"
	}
	expectedVal := prefix + rawToken + suffix
	realVal := prefix + auth.SecretValue + suffix

	vals := r.Header[canonKey]
	if len(vals) != 1 || vals[0] != expectedVal {
		return "", "", "token_misplaced"
	}
	// Ensure token appears in no other header name or value.
	for k, hvals := range r.Header {
		if strings.Contains(k, rawToken) {
			return "", "", "token_leakage"
		}
		for i, v := range hvals {
			if k == canonKey && i == 0 {
				continue
			}
			if strings.Contains(v, rawToken) {
				return "", "", "token_leakage"
			}
		}
	}
	// Ensure token appears nowhere in the query string.
	if strings.Contains(r.URL.RawQuery, rawToken) {
		return "", "", "token_leakage"
	}
	for k, qvals := range parsedQuery {
		if strings.Contains(k, rawToken) {
			return "", "", "token_leakage"
		}
		for _, v := range qvals {
			if strings.Contains(v, rawToken) {
				return "", "", "token_leakage"
			}
		}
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
		// The proxy negotiates and decodes gzip itself, so that it sees every
		// Content-Encoding field before deciding.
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
	"Accept-Encoding":   {},
	"Expect":            {},
	"Forwarded":         {},
	"If-Range":          {},
	"Range":             {},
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

// responseCoding reads every Content-Encoding field, trimmed and
// case-folded. It accepts no coding or identity (""), or exactly one gzip;
// anything else (stacked, gzip plus another, unknown, empty items) is refused.
func responseCoding(h http.Header) (string, bool) {
	var codings []string
	for _, v := range h.Values("Content-Encoding") {
		for e := range strings.SplitSeq(v, ",") {
			e = strings.ToLower(strings.TrimSpace(e))
			switch e {
			case "identity":
			case "":
				return "", false
			default:
				codings = append(codings, e)
			}
		}
	}
	switch {
	case len(codings) == 0:
		return "", true
	case len(codings) == 1 && codings[0] == "gzip":
		return "gzip", true
	}
	return "", false
}

// responseHasBody reports whether a response to method with status carries
// a message body.
func responseHasBody(method string, status int) bool {
	return method != http.MethodHead && status != http.StatusNoContent &&
		status != http.StatusNotModified && status >= 200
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

func (h *Handler) logInfo(msg string, args ...any) {
	if h.log != nil {
		h.log.Info(msg, args...)
	}
}

func (h *Handler) logWarn(msg string, args ...any) {
	if h.log != nil {
		h.log.Warn(msg, args...)
	}
}

func (h *Handler) logAlert(msg string, args ...any) {
	if h.log != nil {
		h.log.Error(msg, args...)
	}
}
