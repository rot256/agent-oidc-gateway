package tokenproxy

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

const (
	webSocketProtocol   = "websocket"
	webSocketExtensions = "Sec-WebSocket-Extensions"
)

func hasConnectionUpgrade(h http.Header) bool {
	_, ok := collectConnectionTokens(h)["Upgrade"]
	return ok
}

// A single WebSocket token is the only supported upgrade offer or selection.
func isWebSocketUpgrade(h http.Header) bool {
	protos := h.Values("Upgrade")
	if !hasConnectionUpgrade(h) || len(protos) != 1 {
		return false
	}
	proto := strings.Trim(protos[0], " \t")
	if len(proto) != len(webSocketProtocol) {
		return false
	}
	for i := range len(proto) {
		c := proto[i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != webSocketProtocol[i] {
			return false
		}
	}
	return true
}

func isClosed(ch <-chan struct{}) bool {
	if ch == nil {
		return false
	}
	select {
	case <-ch:
		return true
	default:
		return false
	}
}

func grantDoneChans(authRes *credservice.TokenAuthResult) (ctxDone, grantDone <-chan struct{}) {
	if authRes == nil {
		return nil, nil
	}
	if authRes.Ctx != nil {
		ctxDone = authRes.Ctx.Done()
	}
	return ctxDone, authRes.Done
}

func isGrantEnded(authRes *credservice.TokenAuthResult) bool {
	ctxDone, grantDone := grantDoneChans(authRes)
	return authRes == nil || isClosed(ctxDone) || isClosed(grantDone)
}

func (h *Handler) useEnded(auth *credservice.TokenAuthResult) bool {
	return isGrantEnded(auth) || (!auth.ExpiresAt.IsZero() && !h.now().Before(auth.ExpiresAt))
}

type upgradeWriter struct {
	io.Writer
	ended func() bool
}

func (w upgradeWriter) Write(p []byte) (int, error) {
	if w.ended() {
		return 0, context.Canceled
	}
	return w.Writer.Write(p)
}

// A running operation must keep its selected backing and token lifetime.
func sameBacking(initial, next *credservice.TokenAuthResult) bool {
	if isGrantEnded(initial) || isGrantEnded(next) || initial.SessionID != next.SessionID || initial.GrantID != next.GrantID {
		return false
	}
	initialToken, initialGrant := grantDoneChans(initial)
	nextToken, nextGrant := grantDoneChans(next)
	return initialToken == nextToken && initialGrant == nextGrant
}

func (h *Handler) handleUpgradeResponse(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	destOrigin string,
	authRes *credservice.TokenAuthResult,
	redactor *secretRedactor,
	revoked func() bool,
	setOnRevoke func(func(string)),
) {
	if !isWebSocketUpgrade(resp.Header) || len(resp.Header.Values(webSocketExtensions)) != 0 {
		h.logWarn(authRes.Client, "token_proxy_denied",
			"reason", "invalid_upstream_upgrade",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"status", http.StatusBadGateway,
		)
		http.Error(w, "invalid upstream upgrade response", http.StatusBadGateway)
		return
	}

	backConn, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		h.logWarn(authRes.Client, "token_proxy_denied",
			"reason", "invalid_upstream_upgrade",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"protocol", webSocketProtocol,
			"status", http.StatusBadGateway,
		)
		http.Error(w, "upstream connection does not support upgrade", http.StatusBadGateway)
		return
	}

	ended := func() bool { return revoked() || h.useEnded(authRes) }
	if ended() {
		h.logWarn(authRes.Client, "token_proxy_denied",
			"reason", "grant_ended",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"protocol", webSocketProtocol,
			"status", http.StatusForbidden,
		)
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}

	rc := http.NewResponseController(w)
	clientConn, brw, err := rc.Hijack()
	if err != nil {
		h.logWarn(authRes.Client, "token_proxy_denied",
			"reason", "hijack_failed",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"protocol", webSocketProtocol,
			"status", http.StatusBadGateway,
		)
		http.Error(w, "upgrade not supported", http.StatusBadGateway)
		return
	}

	var (
		closeOnce   sync.Once
		reasonMu    sync.Mutex
		closeReason = "closed"
	)
	setReason := func(reason string) {
		if reason == "" {
			return
		}
		reasonMu.Lock()
		if closeReason == "closed" {
			closeReason = reason
		}
		reasonMu.Unlock()
	}
	closeBoth := func(reason string) {
		setReason(reason)
		closeOnce.Do(func() {
			_ = clientConn.Close()
			_ = backConn.Close()
		})
	}

	setOnRevoke(closeBoth)
	defer setOnRevoke(nil)
	defer closeBoth("")

	_ = clientConn.SetDeadline(authRes.ExpiresAt)

	var clientReader io.Reader = clientConn
	if bufferedLen := brw.Reader.Buffered(); bufferedLen > 0 {
		buffered := make([]byte, bufferedLen)
		if _, err := io.ReadFull(brw.Reader, buffered); err != nil {
			_ = clientConn.Close()
			_ = backConn.Close()
			return
		}
		clientReader = io.MultiReader(bytes.NewReader(buffered), clientConn)
	}

	outHdr := make(http.Header, len(resp.Header)+2)
	copySanitizedResponseHeaders(outHdr, resp.Header)
	if redactor != nil && redactor.RedactHeader(outHdr) {
		h.logAlert(authRes.Client, "token_response_secret_redacted",
			"alert", true,
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"location", "headers",
		)
	}
	outHdr.Set("Cache-Control", "no-store")
	outHdr.Set("Connection", "Upgrade")
	outHdr.Set("Upgrade", webSocketProtocol)

	clientResp := &http.Response{
		StatusCode: http.StatusSwitchingProtocols,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     outHdr,
	}
	if authRes.RecordUse != nil && authRes.RecordUse(r.Context()) != nil {
		h.logWarn(authRes.Client, "token_proxy_denied", "reason", "grant_ended", "session", authRes.SessionID, "grant", authRes.GrantID,
			"secret_name", authRes.SecretName, "destination", destOrigin, "method", r.Method, "protocol", webSocketProtocol)
		return
	}
	if ended() {
		return
	}
	if err := clientResp.Write(upgradeWriter{brw, ended}); err != nil {
		return
	}
	if ended() {
		return
	}
	if err := brw.Flush(); err != nil {
		return
	}

	start := h.now()
	h.logInfo(authRes.Client, "token_proxy_upgrade",
		"session", authRes.SessionID,
		"grant", authRes.GrantID,
		"secret_name", authRes.SecretName,
		"destination", destOrigin,
		"method", r.Method,
		"protocol", webSocketProtocol,
		"status", http.StatusSwitchingProtocols,
	)

	type copyResult struct {
		n   int64
		err error
	}
	toUpstreamCh := make(chan copyResult, 1)
	toClientCh := make(chan copyResult, 1)

	go func() {
		n, err := io.Copy(backConn, clientReader)
		if err == nil {
			if cw, ok := backConn.(interface{ CloseWrite() error }); ok {
				err = cw.CloseWrite()
			} else {
				closeBoth("client_eof")
			}
		}
		if err != nil {
			closeBoth("client_closed")
		}
		toUpstreamCh <- copyResult{n: n, err: err}
	}()

	go func() {
		alertOnce := sync.OnceFunc(func() {
			h.logAlert(authRes.Client, "token_response_secret_redacted",
				"alert", true,
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"location", "upgrade_stream",
			)
		})
		n, err := copyWebSocketUpgrade(upgradeWriter{clientConn, ended}, backConn, redactor, alertOnce)
		if err == nil {
			if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
				err = cw.CloseWrite()
			} else {
				closeBoth("upstream_eof")
			}
		}
		if err != nil {
			closeBoth("upstream_closed")
		}
		toClientCh <- copyResult{n: n, err: err}
	}()

	var bytesIn, bytesOut int64
	select {
	case res := <-toUpstreamCh:
		bytesIn = res.n
		res2 := <-toClientCh
		bytesOut = res2.n
	case res := <-toClientCh:
		bytesOut = res.n
		res2 := <-toUpstreamCh
		bytesIn = res2.n
	}

	closeBoth("closed")

	reasonMu.Lock()
	finalReason := closeReason
	reasonMu.Unlock()
	if finalReason != "grant_ended" && !authRes.ExpiresAt.IsZero() && !h.now().Before(authRes.ExpiresAt) {
		finalReason = "grant_expired"
	}

	dur := max(0, h.now().Sub(start))
	h.logInfo(authRes.Client, "token_proxy_upgrade_closed",
		"session", authRes.SessionID,
		"grant", authRes.GrantID,
		"secret_name", authRes.SecretName,
		"destination", destOrigin,
		"method", r.Method,
		"protocol", webSocketProtocol,
		"duration_ms", dur.Milliseconds(),
		"bytes_in", bytesIn,
		"bytes_out", bytesOut,
		"bytes", bytesIn+bytesOut,
		"close_reason", finalReason,
	)
}

func (h *Handler) watchGrant(
	ctx context.Context,
	stopCh <-chan struct{},
	rawToken, destOrigin string,
	initial *credservice.TokenAuthResult,
	requireUpgrade bool,
	onEnd func(string),
) {
	current := initial
	recheckTicker := time.NewTicker(h.recheckInterval)
	defer recheckTicker.Stop()

	for {
		var (
			expTimer *time.Timer
			expC     <-chan time.Time
		)
		if !current.ExpiresAt.IsZero() {
			delay := current.ExpiresAt.Sub(h.now())
			if delay < 0 {
				delay = 0
			}
			expTimer = time.NewTimer(delay)
			expC = expTimer.C
		}

		stopExp := func() {
			if expTimer != nil {
				expTimer.Stop()
			}
		}

		ctxDone, grantDone := grantDoneChans(current)

		endReason := func() string {
			if !current.ExpiresAt.IsZero() && !h.now().Before(current.ExpiresAt) {
				return "grant_expired"
			}
			return "grant_ended"
		}

		select {
		case <-ctx.Done():
			stopExp()
			return
		case <-stopCh:
			stopExp()
			return
		case <-ctxDone:
			stopExp()
			onEnd(endReason())
			return
		case <-grantDone:
			stopExp()
			onEnd(endReason())
			return
		case <-expC:
		case <-recheckTicker.C:
		}
		stopExp()
		next, err := h.auth.AuthorizeToken(credservice.WithoutGrantActivity(ctx), rawToken, destOrigin, initial)
		if ctx.Err() != nil {
			return
		}
		if err != nil || next == nil || (requireUpgrade && !next.Upgrade) {
			onEnd("grant_expired")
			return
		}
		if !sameBacking(current, next) {
			onEnd("grant_ended")
			return
		}
		if !next.ExpiresAt.IsZero() && !h.now().Before(next.ExpiresAt) {
			onEnd("grant_expired")
			return
		}
		current = next
	}
}
