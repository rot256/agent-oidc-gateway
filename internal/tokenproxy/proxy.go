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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const (
	forwardPrefix = "/fwd/https/"

	defaultRecheckInterval = 60 * time.Second
)

// aLongTimeAgo is a non-zero time in the past used to immediately expire
// connection or stream deadlines (matching net/http's own idiom).
var aLongTimeAgo = time.Unix(1, 0)

// TokenAuthorizer is the credential-service subset needed by the token proxy.
type TokenAuthorizer interface {
	IsLocked() bool
	// InjectionHeaders returns the injection header templates configured for
	// forwarding secrets.
	InjectionHeaders() []bearer.HeaderTemplate
	// AuthorizeToken inspects authority without recording activity. A non-nil
	// selection pins rechecks to the same backing.
	AuthorizeToken(ctx context.Context, rawToken, requestedDest string, selected *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error)
	// CloudflareOrigin returns the origin of the configured Cloudflare API,
	// or "" when Cloudflare is not configured.
	CloudflareOrigin() string
}

// Option customizes a Handler (primarily for tests).
type Option func(*Handler)

// WithNativeCloudflare resolves the requested scope under the mTLS identity
// after the forwarding destination has been validated.
func WithNativeCloudflare(resolve func(context.Context, string) (string, int, error)) Option {
	return func(h *Handler) { h.nativeCloudflare = resolve }
}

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
	nativeCloudflare func(context.Context, string) (string, int, error)
	auth             TokenAuthorizer
	log              *auditlog.Logger
	resolver         IPResolver
	now              func() time.Time
	recheckInterval  time.Duration

	mu           sync.Mutex
	transportGen uint64
	transports   map[transportKey]*http.Transport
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

// ResetTransports drops all cached upstream transports and closes their idle
// connections so removed or rotated upstream CAs do not accumulate across
// config reloads. In-flight requests using previous transports continue.
func (h *Handler) ResetTransports() {
	h.mu.Lock()
	old := h.transports
	h.transports = make(map[transportKey]*http.Transport)
	h.transportGen++
	h.mu.Unlock()
	for _, tr := range old {
		tr.CloseIdleConnections()
	}
}

func (h *Handler) currentTransportGen() uint64 {
	h.mu.Lock()
	gen := h.transportGen
	h.mu.Unlock()
	return gen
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

// Cloudflare clients display messages in the Cloudflare API error envelope.
const cloudflareNoGrantBody = `{"success":false,"errors":[{"code":10000,"message":` +
	`"No Cloudflare grant for this request. Run \"bx caps --full\" and set BX_CLOUDFLARE_GRANT=<scope>@<zone> or <scope>@account. ` +
	`Use a matching bx intent or request human approval with bx add cloudflare:<scope>=<target>."}],` +
	`"messages":[],"result":null}` + "\n"

func writeCloudflareNoGrant(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusForbidden)
	_, _ = io.WriteString(w, cloudflareNoGrantBody)
}

func writeServiceUnavailableJSON(w http.ResponseWriter, payload string) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusServiceUnavailable)
	_, _ = io.WriteString(w, payload+"\n")
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	tw := auditlog.NewResponseTracker(w)
	w = tw
	logMethod := auditlog.HTTPMethod(r.Method)
	defer func() {
		auditlog.FinishHTTPPanic(tw, recover(), func(stack []string) {
			h.logWarn("", "token_proxy_panic", "method", logMethod, "stack", stack)
		})
	}()

	r = r.WithContext(bearer.RequestContext(r))
	rc := http.NewResponseController(w)

	var (
		outBody  io.Reader = http.NoBody
		upload   *uploadPipe
		hijacked bool
	)
	hasBody := r.Body != nil && r.Body != http.NoBody && (r.ContentLength != 0 || len(r.TransferEncoding) > 0)
	expectFront := hasBody && r.ProtoMajor == 1 && expectsContinue(r.Header)
	upstreamParent := r.Context()
	if expectFront {
		upstreamParent = context.WithoutCancel(upstreamParent)
	}
	upstreamCtx, cancelUpstream := context.WithCancel(upstreamParent)
	defer cancelUpstream()
	var stopClientWatch func() bool
	if expectFront {
		stopClientWatch = context.AfterFunc(r.Context(), cancelUpstream)
		defer stopClientWatch()
	}
	if hasBody {
		upload = newUploadPipe(r.Body, rc.SetReadDeadline, cancelUpstream)
		outBody = upload
		defer func() {
			if !hijacked {
				upload.finish()
			}
		}()
	}

	prepareEarlyError := func() {
		if hasBody && r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
			if expectFront {
				upload.finish()
			}
		}
	}

	if h.auth.IsLocked() {
		prepareEarlyError()
		writeLockedError(w)
		return
	}

	if strings.EqualFold(r.Method, http.MethodTrace) || strings.EqualFold(r.Method, http.MethodConnect) {
		prepareEarlyError()
		h.logUnauthenticatedDenial(
			"reason", auditlog.DenialMethodNotAllowed,
			"method", logMethod,
			"status", http.StatusMethodNotAllowed,
		)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	destOrigin, destHost, upstreamPath, rawUpstreamPath, err := parseForwardPath(r.URL)
	if err != nil {
		prepareEarlyError()
		h.logUnauthenticatedDenial(
			"reason", auditlog.DenialInvalidPath,
			"method", logMethod,
			"status", http.StatusBadRequest,
		)
		http.Error(w, "invalid forward path", http.StatusBadRequest)
		return
	}

	if strings.ContainsRune(r.URL.RawQuery, ';') {
		prepareEarlyError()
		h.logUnauthenticatedDenial(
			"reason", auditlog.DenialInvalidQuery,
			"method", logMethod,
			"status", http.StatusBadRequest,
		)
		http.Error(w, "invalid query string", http.StatusBadRequest)
		return
	}
	if _, err := url.ParseQuery(r.URL.RawQuery); err != nil {
		prepareEarlyError()
		h.logUnauthenticatedDenial(
			"reason", auditlog.DenialInvalidQuery,
			"method", logMethod,
			"status", http.StatusBadRequest,
		)
		http.Error(w, "invalid query string", http.StatusBadRequest)
		return
	}

	if !bearer.PeerIP(r.Context()).IsValid() {
		prepareEarlyError()
		h.logUnauthenticatedDenial("reason", auditlog.DenialTLSPeerRequired, "method", logMethod, "status", http.StatusUnauthorized)
		http.Error(w, "TLS peer required", http.StatusUnauthorized)
		return
	}
	cloudflareRoute := destOrigin == h.auth.CloudflareOrigin()
	rawToken, err := bearer.ExtractForwardHeader(r, h.auth.InjectionHeaders())
	if selectors := r.Header.Values(cloudflare.SelectorHeader); len(selectors) != 0 {
		if !cloudflareRoute || h.nativeCloudflare == nil || len(selectors) != 1 ||
			!errors.Is(err, bearer.ErrMissingToken) || len(r.Header.Values("Authorization")) != 0 {
			prepareEarlyError()
			http.Error(w, "invalid Cloudflare selector", http.StatusBadRequest)
			return
		}
		// Keep the internal lease out of the caller's request and middleware.
		r = r.Clone(r.Context())
		r.Header.Del(cloudflare.SelectorHeader)
		var retry int
		rawToken, retry, err = h.nativeCloudflare(r.Context(), selectors[0])
		if err != nil || retry > 0 {
			prepareEarlyError()
			switch {
			case retry > 0:
				w.Header().Set("Retry-After", strconv.Itoa(retry))
				http.Error(w, "Cloudflare forwarding limit reached", http.StatusTooManyRequests)
			case errors.Is(err, credservice.ErrAccessDenied), errors.Is(err, credservice.ErrInvalidToken):
				writeCloudflareNoGrant(w)
			case errors.Is(err, cloudflare.ErrScope):
				http.Error(w, "Cloudflare scope or target is unavailable", http.StatusBadRequest)
			default:
				http.Error(w, "Cloudflare access unavailable", http.StatusBadGateway)
			}
			return
		}
		r.Header.Set("Authorization", "Bearer "+rawToken)
	}
	if err != nil {
		prepareEarlyError()
		reason := auditlog.DenialTokenMisplaced
		status := http.StatusForbidden
		switch {
		case errors.Is(err, bearer.ErrMissingToken) && cloudflareRoute:
			h.logWarn("", "token_proxy_denied", "reason", auditlog.DenialMissingToken, "method", logMethod, "status", http.StatusForbidden)
			writeCloudflareNoGrant(w)
			return
		case errors.Is(err, bearer.ErrMissingToken):
			reason = auditlog.DenialMissingToken
			status = http.StatusUnauthorized
		case errors.Is(err, bearer.ErrMultipleTokens):
			reason = auditlog.DenialMultipleTokens
		}
		h.logUnauthenticatedDenial("reason", reason, "method", logMethod, "status", status)
		http.Error(w, "token placement rejected", status)
		return
	}
	authRes, err := h.auth.AuthorizeToken(credservice.WithoutGrantActivity(r.Context()), rawToken, destOrigin, nil)
	if err != nil {
		prepareEarlyError()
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
				"reason", auditlog.DenialDestinationMismatch,
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"approved_destination", authRes.Destination,
				"method", logMethod,
				"status", http.StatusForbidden,
			)
			http.Error(w, "destination mismatch", http.StatusForbidden)
		case errors.Is(err, credservice.ErrInvalidToken) && cloudflareRoute:
			h.logWarn("", "token_proxy_denied",
				"reason", auditlog.DenialInvalidToken,
				"method", logMethod,
				"status", http.StatusForbidden,
			)
			writeCloudflareNoGrant(w)
		case errors.Is(err, credservice.ErrInvalidToken):
			h.logUnauthenticatedDenial(
				"reason", auditlog.DenialInvalidToken,
				"method", logMethod,
				"status", http.StatusUnauthorized,
			)
			http.Error(w, "invalid token", http.StatusUnauthorized)
		default:
			client := ""
			args := []any{
				"reason", auditlog.DenialAccessDenied,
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

	deny := func(reason auditlog.DenialCode, status int, message string) {
		prepareEarlyError()
		h.logWarn(authRes.Client, "token_proxy_denied", "reason", reason, "session", authRes.SessionID, "grant", authRes.GrantID,
			"secret_name", authRes.SecretName, "destination", authRes.Destination, "method", logMethod, "status", status)
		http.Error(w, message, status)
	}

	// Verify the token is in the exact declared inject header.
	_, _, reason := substituteCredential(r, rawToken, authRes)
	if !reason.IsZero() {
		deny(reason, http.StatusForbidden, "token placement rejected")
		return
	}

	// The watcher owns the authority deadline. An absolute socket deadline
	// can fire just as the watcher discovers a reuse and cannot reliably be
	// extended after that. Interrupt front I/O through the end hooks instead.
	if !authRes.ExpiresAt.IsZero() {
		_ = rc.SetReadDeadline(time.Time{})
		_ = rc.SetWriteDeadline(time.Time{})
	}

	isUpgrade := hasConnectionUpgrade(r.Header) || len(r.Header.Values("Upgrade")) != 0
	var (
		liveAuth     atomic.Pointer[credservice.TokenAuthResult]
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
		liveAuth.Store(snapshot)
		watchCtx, cancel := context.WithCancel(upstreamCtx)
		done := make(chan struct{})
		go func() {
			defer close(done)
			h.watchGrant(watchCtx, nil, rawToken, destOrigin, snapshot, upgrade, liveAuth.Store, triggerGrantEnd)
		}()
		stopWatch = func() {
			cancel()
			<-done
		}
	}
	startWatch(authRes, false)
	defer func() { stopWatch() }()

	ended := func() bool {
		current := liveAuth.Load()
		if grantRevoked.Load() || isGrantEnded(current) {
			return true
		}
		if !h.useEnded(current) {
			return false
		}
		// If a response races the watcher's expiry check, recheck the same
		// backing before deciding whether the old deadline still applies.
		next, err := h.auth.AuthorizeToken(credservice.WithoutGrantActivity(upstreamCtx), rawToken, destOrigin, current)
		if grantRevoked.Load() || err != nil || !sameBacking(current, next) ||
			(isUpgrade && !next.Upgrade) || h.useEnded(next) {
			return true
		}
		liveAuth.CompareAndSwap(current, next)
		return false
	}
	if isUpgrade {
		if !authRes.Upgrade {
			deny(auditlog.DenialUpgradeNotAllowed, http.StatusForbidden, "upgrade not permitted")
			return
		}
		if !isWebSocketUpgrade(r.Header) {
			deny(auditlog.DenialInvalidUpgrade, http.StatusBadRequest, "only WebSocket upgrades are supported")
			return
		}
		if r.ProtoMajor != 1 {
			deny(auditlog.DenialUpgradeRequiresHTTP1, http.StatusHTTPVersionNotSupported, "upgrade requires HTTP/1.1")
			return
		}
		// A WebSocket handshake has no body (RFC 6455 section 4.1). Refusing
		// one here means a 101 never hands the connection to the bridge while
		// the upload reader still reads it.
		if hasBody {
			deny(auditlog.DenialUpgradeWithBody, http.StatusBadRequest, "upgrade request must not have a body")
			return
		}
	}

	if upload != nil {
		if r.ProtoMajor == 1 && !isUpgrade {
			if err := rc.EnableFullDuplex(); err != nil {
				deny(auditlog.DenialFullDuplexUnavailable, http.StatusInternalServerError, "streaming unavailable")
				return
			}
		}
		setOnRevoke(func(string) { upload.stop() })
	}

	// Sample the transport generation before re-reading UpstreamCA so a config
	// reload that calls ResetTransports in the window before dialing cannot have
	// a retired CA transport reinserted into the new map.
	transportGen := h.currentTransportGen()
	// Re-verify authorization immediately before dialing upstream so a grant
	// revoked or expired before dispatch never initiates upstream work.
	recheckRes, recheckErr := h.auth.AuthorizeToken(credservice.WithoutGrantActivity(upstreamCtx), rawToken, destOrigin, authRes)
	if recheckErr != nil {
		switch {
		case errors.Is(recheckErr, credservice.ErrLocked):
			prepareEarlyError()
			writeLockedError(w)
		case errors.Is(recheckErr, credservice.ErrInvalidToken):
			deny(auditlog.DenialInvalidToken, http.StatusUnauthorized, "invalid token")
		default:
			deny(auditlog.DenialGrantEnded, http.StatusForbidden, "access denied")
		}
		return
	}
	if grantRevoked.Load() || !sameBacking(authRes, recheckRes) {
		deny(auditlog.DenialGrantEnded, http.StatusForbidden, "access denied")
		return
	}
	if isUpgrade && !recheckRes.Upgrade {
		prepareEarlyError()
		h.logWarn(authRes.Client, "token_proxy_denied",
			"reason", auditlog.DenialUpgradeNotAllowed,
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", authRes.Destination,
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
	if !reason.IsZero() {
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
		deny(auditlog.DenialInvalidRequest, http.StatusBadRequest, "invalid upstream request")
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

	tr, err := h.transportForCAWithGen(authRes.UpstreamCA, isUpgrade, transportGen)
	if err != nil {
		deny(auditlog.DenialInvalidUpstreamCA, http.StatusInternalServerError, "upstream configuration error")
		return
	}

	if ended() {
		deny(auditlog.DenialGrantEnded, http.StatusForbidden, "access denied")
		return
	}
	if authRes.LoadSecret != nil {
		value, onStatus, err := authRes.LoadSecret(upstreamCtx)
		if err != nil {
			if ended() {
				deny(auditlog.DenialGrantEnded, http.StatusForbidden, "access denied")
			} else if errors.Is(err, credservice.ErrBearerUpstream) {
				deny(auditlog.DenialCredentialUnavailable, http.StatusBadGateway, "upstream credential unavailable")
			} else {
				deny(auditlog.DenialCredentialDenied, http.StatusForbidden, "access denied")
			}
			return
		}
		final := *authRes
		final.SecretValue, final.OnUpstreamStatus = secret.New(value), onStatus
		authRes = &final
		injectedHeaderKey, injectedHeaderVal, reason = substituteCredential(r, rawToken, authRes)
		if !reason.IsZero() {
			deny(reason, http.StatusForbidden, "token placement rejected")
			return
		}
	}
	outReq.Header.Set(injectedHeaderKey, injectedHeaderVal)
	if authRes.ConfirmUse != nil {
		end, err := authRes.ConfirmUse(upstreamCtx)
		if err != nil {
			deny(auditlog.DenialConfirmUseDenied, http.StatusForbidden, "access denied")
			return
		}
		final := *authRes
		if !end.IsZero() {
			final.ExpiresAt = end
		}
		authRes = &final
	}
	startWatch(authRes, isUpgrade)
	if ended() {
		deny(auditlog.DenialGrantEnded, http.StatusForbidden, "access denied")
		return
	}
	// RoundTrip never follows redirects; 3xx responses are returned as-is.
	resp, err := tr.RoundTrip(outReq)
	if err != nil {
		cancelUpstream()
		if errors.Is(err, errPrivateAddress) {
			deny(auditlog.DenialPrivateAddress, http.StatusForbidden, "destination address is not public")
			return
		}
		if ended() {
			deny(auditlog.DenialGrantEnded, http.StatusForbidden, "access denied")
			return
		}
		if r.Context().Err() != nil {
			return
		}
		// Never log raw err.Error() since *url.Error includes outReq.URL, which
		// may carry sensitive request query values.
		deny(auditlog.DenialUpstreamError, http.StatusBadGateway, "upstream request failed")
		return
	}
	defer func() {
		cancelUpstream()
		_ = resp.Body.Close()
	}()

	if authRes.OnUpstreamStatus != nil {
		authRes.OnUpstreamStatus(resp.StatusCode)
	}

	if ended() {
		deny(auditlog.DenialGrantEnded, http.StatusForbidden, "access denied")
		return
	}

	if resp.StatusCode == http.StatusSwitchingProtocols {
		if !isUpgrade {
			deny(auditlog.DenialUnexpectedUpgrade, http.StatusBadGateway, "unexpected protocol upgrade from upstream")
			return
		}
		hijacked = h.handleUpgradeResponse(w, r, resp, authRes, liveAuth.Load, ended, setOnRevoke)
		return
	}

	h.logInfo(authRes.Client, "token_proxy_request",
		"session", authRes.SessionID,
		"grant", authRes.GrantID,
		"secret_name", authRes.SecretName,
		"destination", authRes.Destination,
		"method", logMethod,
		"status", resp.StatusCode,
	)

	copySanitizedResponseHeaders(w.Header(), resp.Header)
	w.Header().Set("Cache-Control", "no-store")
	if ended() {
		clear(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		prepareEarlyError()
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	setOnRevoke(func(string) {
		_ = rc.SetWriteDeadline(aLongTimeAgo)
		_ = resp.Body.Close()
		if upload != nil {
			upload.stop()
		}
	})
	defer setOnRevoke(nil)
	if ended() {
		clear(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		prepareEarlyError()
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}
	if authRes.RecordUse != nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if err := authRes.RecordUse(upstreamCtx); err != nil || ended() {
			clear(w.Header())
			w.Header().Set("Cache-Control", "no-store")
			deny(auditlog.DenialGrantEnded, http.StatusForbidden, "access denied")
			return
		}
	}
	flush := func() bool {
		if ended() {
			abortResponse()
		}
		return rc.Flush() == nil
	}
	logStreamAborted := func() {
		h.logWarn(authRes.Client, "token_proxy_stream_aborted",
			"reason", auditlog.DenialGrantEnded,
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", authRes.Destination,
			"method", logMethod,
		)
	}

	if r.ProtoMajor == 1 && upload != nil && !upload.done.Load() {
		// Once the headers are flushed we cannot add Connection: close.
		// Commit to closing if the body is still open, in case the response
		// finishes first and we must stop reading the upload.
		w.Header().Set("Connection", "close")
		if expectFront {
			// Go's HTTP/1 server cannot flush final Expect headers while a
			// body read is pending. The deadline used to join that read also
			// cancels the front context, which must not kill the response.
			if !stopClientWatch() || r.Context().Err() != nil {
				return
			}
			upload.pause()
		}
	}

	w.WriteHeader(resp.StatusCode)
	if !flush() {
		return
	}

	buf := make([]byte, 32<<10)
	for {
		if ended() {
			logStreamAborted()
			abortResponse()
		}
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if ended() {
				logStreamAborted()
				abortResponse()
			}
			if _, writeErr := w.Write(buf[:n]); writeErr != nil || !flush() {
				return
			}
		}
		if readErr == io.EOF {
			// Closing an HTTP/1.1 body on revocation can surface as a clean
			// EOF; once the grant has ended the stream was cut, not finished.
			if ended() {
				logStreamAborted()
				abortResponse()
			}
			if upload != nil {
				upload.finish()
			}
			return
		}
		if readErr != nil {
			if ended() {
				logStreamAborted()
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

func substituteCredential(r *http.Request, rawToken string, auth *credservice.TokenAuthResult) (headerKey, headerVal string, denyReason auditlog.DenialCode) {
	canonKey, format, err := secretpolicy.ParseInjectHeader(auth.Inject.Header)
	if err != nil {
		return "", "", auditlog.DenialInvalidInjectFormat
	}
	prefix, suffix, ok := strings.Cut(format, "{}")
	if !ok {
		return "", "", auditlog.DenialInvalidInjectFormat
	}
	expectedVal := prefix + rawToken + suffix
	realVal := prefix + auth.SecretValue.Reveal() + suffix

	if !bearer.CheckPlacement(r, canonKey, expectedVal) {
		return "", "", auditlog.DenialTokenMisplaced
	}
	return canonKey, realVal, auditlog.DenialCode{}
}

func (h *Handler) transportForCA(caPEM string, forceHTTP1 bool) (*http.Transport, error) {
	return h.transportForCAWithGen(caPEM, forceHTTP1, h.currentTransportGen())
}

func (h *Handler) transportForCAWithGen(caPEM string, forceHTTP1 bool, gen uint64) (*http.Transport, error) {
	trimmed := strings.TrimSpace(caPEM)
	key := transportKey{http1: forceHTTP1}
	if trimmed != "" {
		key.hasCA = true
		key.caHash = sha256.Sum256([]byte(trimmed))
	}

	h.mu.Lock()
	defer h.mu.Unlock()
	if h.transportGen == gen {
		if tr, ok := h.transports[key]; ok {
			return tr, nil
		}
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
	if h.transportGen == gen {
		h.transports[key] = tr
	} else {
		// Config reloaded after this request read UpstreamCA; do not populate the
		// post-reload map with a retired CA transport or leave idle sockets open.
		tr.DisableKeepAlives = true
	}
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

func expectsContinue(h http.Header) bool {
	for token := range strings.FieldsFuncSeq(h.Get("Expect"), func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	}) {
		if strings.EqualFold(token, "100-continue") {
			return true
		}
	}
	return false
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

// logUnauthenticatedDenial logs a request refused before it presented a valid
// bearer. Such lines stay out of Baxter log window
// (auditlog.Unauthenticated).
func (h *Handler) logUnauthenticatedDenial(args ...any) {
	h.logWarn("", "token_proxy_denied", append(args, auditlog.Unauthenticated())...)
}

func (h *Handler) logAlert(client, msg string, args ...any) {
	if h.log != nil {
		h.log.Error(msg, appendClientAttr(client, args)...)
	}
}
