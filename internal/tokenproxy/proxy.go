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
	maxEarlyResponseBytes  = 64 << 20
)

// aLongTimeAgo is a non-zero time in the past used to immediately expire
// connection or stream deadlines (matching net/http's own idiom).
var aLongTimeAgo = time.Unix(1, 0)

// uploadPipe streams an inbound HTTP request body into an io.Pipe for the
// outbound transport. The handler owns the copy goroutine and the inbound
// connection's read deadline; the transport closing the pipe reader stops the
// copy without touching inbound deadlines or r.Context().
type uploadPipe struct {
	src       io.ReadCloser
	pr        *io.PipeReader
	pw        *io.PipeWriter
	setReadDL func(time.Time) error

	done        atomic.Bool // true once src has reached io.EOF
	pipeClosed  atomic.Bool // true once pr has been closed
	stoppedCh   chan struct{}
	stoppedOnce sync.Once

	startOnce sync.Once
	mu        sync.Mutex
	copyDone  chan struct{}
	stopped   bool
}

func newUploadPipe(src io.ReadCloser, setReadDL func(time.Time) error) *uploadPipe {
	pr, pw := io.Pipe()
	return &uploadPipe{
		src:       src,
		pr:        pr,
		pw:        pw,
		setReadDL: setReadDL,
		stoppedCh: make(chan struct{}),
	}
}

func (u *uploadPipe) signalStopped() {
	u.stoppedOnce.Do(func() {
		close(u.stoppedCh)
	})
}

func (u *uploadPipe) Read(p []byte) (int, error) {
	u.startOnce.Do(u.startCopy)
	return u.pr.Read(p)
}

func (u *uploadPipe) Close() error {
	u.pipeClosed.Store(true)
	err := u.pr.Close()
	u.signalStopped()
	return err
}

func (u *uploadPipe) startCopy() {
	u.mu.Lock()
	if u.stopped {
		u.mu.Unlock()
		_ = u.pw.CloseWithError(http.ErrBodyReadAfterClose)
		u.signalStopped()
		return
	}
	ch := make(chan struct{})
	u.copyDone = ch
	u.mu.Unlock()

	go func() {
		defer u.signalStopped()
		defer close(ch)
		u.copyLoop()
	}()
}

func (u *uploadPipe) copyLoop() {
	buf := make([]byte, 32<<10)
	for {
		u.mu.Lock()
		stopped := u.stopped
		u.mu.Unlock()
		if stopped || u.pipeClosed.Load() {
			_ = u.pw.CloseWithError(http.ErrBodyReadAfterClose)
			return
		}

		n, err := u.src.Read(buf)
		if n > 0 {
			if _, werr := u.pw.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			if err == io.EOF {
				u.done.Store(true)
				_ = u.pw.Close()
				return
			}
			_ = u.pw.CloseWithError(err)
			return
		}
	}
}

// stop signals the copy goroutine to exit, closes the pipe reader, and expires
// the inbound read deadline once (never extended) if the upload has not reached
// EOF.
func (u *uploadPipe) stop() {
	u.mu.Lock()
	u.stopped = true
	u.mu.Unlock()
	u.pipeClosed.Store(true)
	u.signalStopped()
	_ = u.pr.Close()
	if !u.done.Load() {
		if u.setReadDL == nil || u.setReadDL(aLongTimeAgo) != nil {
			_ = u.src.Close()
		}
	}
}

// waitCopyDone joins the copy goroutine if it was started, without expiring the
// inbound read deadline.
func (u *uploadPipe) waitCopyDone() {
	u.mu.Lock()
	ch := u.copyDone
	u.mu.Unlock()
	if ch != nil {
		<-ch
	}
}

// finish stops any in-flight upload copy and waits for the copy goroutine to
// exit.
func (u *uploadPipe) finish() {
	u.stop()
	u.waitCopyDone()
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
	// InjectionHeaders returns the injection header templates configured for
	// forwarding secrets.
	InjectionHeaders() []bearer.HeaderTemplate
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
		outBody  io.Reader = http.NoBody
		upload   *uploadPipe
		hijacked bool
	)
	hasBody := r.Body != nil && r.Body != http.NoBody && (r.ContentLength != 0 || len(r.TransferEncoding) > 0)
	if hasBody {
		upload = newUploadPipe(r.Body, rc.SetReadDeadline)
		defer func() {
			if !hijacked {
				upload.finish()
			}
		}()
		outBody = upload
	}
	prepareEarlyError := func() {
		if hasBody && r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
	}

	if h.auth.IsLocked() {
		prepareEarlyError()
		writeLockedError(w)
		return
	}

	if strings.EqualFold(r.Method, http.MethodTrace) || strings.EqualFold(r.Method, http.MethodConnect) {
		prepareEarlyError()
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
		prepareEarlyError()
		h.logWarn("", "token_proxy_denied",
			"reason", "invalid_path",
			"method", logMethod,
			"status", http.StatusBadRequest,
		)
		http.Error(w, "invalid forward path", http.StatusBadRequest)
		return
	}

	if strings.ContainsRune(r.URL.RawQuery, ';') {
		prepareEarlyError()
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
		prepareEarlyError()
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
		prepareEarlyError()
		h.logWarn("", "token_proxy_denied", "reason", "tls_peer_required", "method", logMethod, "status", http.StatusUnauthorized)
		http.Error(w, "TLS peer required", http.StatusUnauthorized)
		return
	}
	rawToken, err := bearer.ExtractForwardHeader(r, h.auth.InjectionHeaders())
	if err != nil {
		prepareEarlyError()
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
		prepareEarlyError()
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

	// Outbound context lifetime always follows client disconnects and grant
	// revocation without ever stopping propagation.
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

	if upload != nil {
		setOnRevoke(func(string) {
			upload.stop()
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
			prepareEarlyError()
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
		prepareEarlyError()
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
	if hasBody && !isUpgrade && r.ProtoMajor >= 2 {
		// HTTP/2 fronts support full-duplex streaming via ResponseController.
		// HTTP/1.x fronts stay half-duplex and write the response once upstream
		// has stopped reading the request body.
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
		hijacked = h.handleUpgradeResponse(w, r, resp, destOrigin, authRes, grantRevoked.Load, setOnRevoke)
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
	if grantRevoked.Load() || h.useEnded(authRes) {
		clear(w.Header())
		w.Header().Set("Cache-Control", "no-store")
		prepareEarlyError()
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
	flush := func() bool {
		if grantRevoked.Load() || h.useEnded(authRes) {
			abortResponse()
		}
		return rc.Flush() == nil
	}
	logStreamAborted := func() {
		h.logWarn(authRes.Client, "token_proxy_stream_aborted",
			"reason", "grant_ended",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", logMethod,
		)
	}

	// HTTP/1.x fronts do not attempt full-duplex streaming: write the response
	// once upstream has stopped reading the request body (finished it or closed
	// it). If upstream closes the body early, respond with Connection: close
	// and expire the inbound read deadline once (never extended).
	if upload != nil && r.ProtoMajor == 1 {
		if upload.done.Load() {
			upload.waitCopyDone()
		} else if upload.pipeClosed.Load() && !expectsContinue(r) {
			w.Header().Set("Connection", "close")
		} else {
			type respChunk struct {
				data []byte
				err  error
			}
			chunkCh := make(chan respChunk, 1)
			stopReader := make(chan struct{})
			readerDone := make(chan struct{})
			go func() {
				defer close(readerDone)
				buf := make([]byte, 32<<10)
				for {
					n, rerr := resp.Body.Read(buf)
					var data []byte
					if n > 0 {
						data = make([]byte, n)
						copy(data, buf[:n])
					}
					select {
					case chunkCh <- respChunk{data: data, err: rerr}:
					case <-stopReader:
						return
					}
					if rerr != nil {
						return
					}
				}
			}()
			defer func() {
				close(stopReader)
				_ = resp.Body.Close()
				cancelUpstream()
				<-readerDone
			}()

			var earlyBuf []byte
			expectCont := expectsContinue(r)
			stoppedCh := upload.stoppedCh
			respEOF := false

		waitUpload:
			for {
				select {
				case <-stoppedCh:
					if upload.done.Load() {
						upload.waitCopyDone()
						break waitUpload
					}
					if upload.pipeClosed.Load() && !expectCont {
						w.Header().Set("Connection", "close")
						break waitUpload
					}
					// Upstream closed the body on an Expect: 100-continue
					// request while an inbound read may still be active. Finish
					// reading the bounded response before expiring the inbound
					// read deadline so net/http's header flush cannot deadlock
					// and the full error body is delivered.
					stoppedCh = nil
				case ch := <-chunkCh:
					if len(ch.data) > 0 {
						if len(earlyBuf)+len(ch.data) > maxEarlyResponseBytes {
							clear(w.Header())
							w.Header().Set("Cache-Control", "no-store")
							upload.finish()
							deny("upstream_error", http.StatusBadGateway, "upstream response too large")
							return
						}
						earlyBuf = append(earlyBuf, ch.data...)
					}
					if ch.err == io.EOF {
						respEOF = true
						break waitUpload
					}
					if ch.err != nil {
						clear(w.Header())
						w.Header().Set("Cache-Control", "no-store")
						upload.finish()
						if grantRevoked.Load() || h.useEnded(authRes) {
							prepareEarlyError()
							http.Error(w, "access denied", http.StatusForbidden)
						} else {
							deny("upstream_error", http.StatusBadGateway, "upstream request failed")
						}
						return
					}
				case <-upstreamCtx.Done():
					_ = resp.Body.Close()
					upload.finish()
					if grantRevoked.Load() || h.useEnded(authRes) {
						clear(w.Header())
						w.Header().Set("Cache-Control", "no-store")
						prepareEarlyError()
						http.Error(w, "access denied", http.StatusForbidden)
					}
					return
				}
			}

			if grantRevoked.Load() || h.useEnded(authRes) {
				clear(w.Header())
				w.Header().Set("Cache-Control", "no-store")
				prepareEarlyError()
				http.Error(w, "access denied", http.StatusForbidden)
				return
			}

			if respEOF {
				// Upstream finished sending the complete response. Release any
				// stalled inbound read once before flushing headers so
				// Expect: 100-continue never blocks, and close the HTTP/1.x
				// connection if the upload did not finish.
				upload.finish()
				if !upload.done.Load() {
					w.Header().Set("Connection", "close")
				}
				w.WriteHeader(resp.StatusCode)
				if len(earlyBuf) > 0 {
					if _, writeErr := w.Write(earlyBuf); writeErr != nil {
						return
					}
				}
				_ = flush()
				return
			}

			w.WriteHeader(resp.StatusCode)
			if len(earlyBuf) > 0 {
				if _, writeErr := w.Write(earlyBuf); writeErr != nil {
					return
				}
			}
			if !flush() {
				return
			}
			for {
				if grantRevoked.Load() || h.useEnded(authRes) {
					logStreamAborted()
					abortResponse()
				}
				ch := <-chunkCh
				if len(ch.data) > 0 {
					if grantRevoked.Load() || h.useEnded(authRes) {
						logStreamAborted()
						abortResponse()
					}
					if _, writeErr := w.Write(ch.data); writeErr != nil || !flush() {
						return
					}
				}
				if ch.err == io.EOF {
					return
				}
				if ch.err != nil {
					if grantRevoked.Load() || h.useEnded(authRes) {
						logStreamAborted()
					}
					abortResponse()
				}
			}
		}
	}

	w.WriteHeader(resp.StatusCode)
	if !flush() {
		return
	}

	buf := make([]byte, 32<<10)
	for {
		if grantRevoked.Load() || h.useEnded(authRes) {
			logStreamAborted()
			abortResponse()
		}
		n, readErr := resp.Body.Read(buf)
		if n > 0 {
			if grantRevoked.Load() || h.useEnded(authRes) {
				logStreamAborted()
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
