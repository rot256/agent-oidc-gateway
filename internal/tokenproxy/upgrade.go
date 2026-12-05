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
	maxUpgradeProtocolLen = 128
	webSocketExtensions   = "Sec-WebSocket-Extensions"
)

func hasConnectionUpgrade(h http.Header) bool {
	_, ok := collectConnectionTokens(h)["Upgrade"]
	return ok
}

func isHTTPTokenByte(c byte) bool {
	if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') {
		return true
	}
	switch c {
	case '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~':
		return true
	}
	return false
}

func isHTTPToken(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isHTTPTokenByte(s[i]) {
			return false
		}
	}
	return true
}

// isValidUpgradeProtocol validates RFC 9110 §7.8 protocol syntax:
// protocol = protocol-name [ "/" protocol-version ], where both parts are HTTP tokens.
func isValidUpgradeProtocol(proto string) bool {
	if proto == "" || len(proto) > maxUpgradeProtocolLen {
		return false
	}
	name, version, hasSlash := strings.Cut(proto, "/")
	if !isHTTPToken(name) {
		return false
	}
	if hasSlash {
		return isHTTPToken(version)
	}
	return true
}

// parseUpgradeHeader parses all Upgrade header values into validated protocol tokens.
// Returns valid=false if any non-empty entry violates RFC 9110 protocol syntax.
func parseUpgradeHeader(h http.Header) (protos []string, valid bool) {
	for _, val := range h.Values("Upgrade") {
		for raw := range strings.SplitSeq(val, ",") {
			p := strings.TrimSpace(raw)
			if p == "" {
				continue
			}
			if !isValidUpgradeProtocol(p) {
				return nil, false
			}
			protos = append(protos, p)
		}
	}
	return protos, len(protos) > 0
}

// matchResponseUpgradeProtocol verifies that an upstream 101 Switching Protocols
// response names a single valid protocol matching one of the client's requested protocols.
func matchResponseUpgradeProtocol(h http.Header, requested []string) (string, bool) {
	if !hasConnectionUpgrade(h) {
		return "", false
	}
	protos, valid := parseUpgradeHeader(h)
	if !valid || len(protos) != 1 {
		return "", false
	}
	chosen := protos[0]
	for _, req := range requested {
		if strings.EqualFold(chosen, req) {
			return chosen, true
		}
	}
	return "", false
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
	return isClosed(ctxDone) || isClosed(grantDone)
}

func (h *Handler) handleUpgradeResponse(
	w http.ResponseWriter,
	r *http.Request,
	resp *http.Response,
	rawToken, destOrigin, upstreamPath string,
	authRes *credservice.TokenAuthResult,
	reqProtos []string,
	redactor *secretRedactor,
) {
	respProto, ok := matchResponseUpgradeProtocol(resp.Header, reqProtos)
	websocket := strings.EqualFold(respProto, "websocket")
	if !ok || (websocket && len(resp.Header.Values(webSocketExtensions)) != 0) {
		h.logWarn("token_proxy_denied",
			"reason", "invalid_upstream_upgrade",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"status", http.StatusBadGateway,
		)
		http.Error(w, "invalid upstream upgrade response", http.StatusBadGateway)
		return
	}

	backConn, ok := resp.Body.(io.ReadWriteCloser)
	if !ok {
		h.logWarn("token_proxy_denied",
			"reason", "invalid_upstream_upgrade",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"protocol", respProto,
			"status", http.StatusBadGateway,
		)
		http.Error(w, "upstream connection does not support upgrade", http.StatusBadGateway)
		return
	}

	if isGrantEnded(authRes) {
		h.logWarn("token_proxy_denied",
			"reason", "grant_ended",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"protocol", respProto,
			"status", http.StatusForbidden,
		)
		http.Error(w, "access denied", http.StatusForbidden)
		return
	}

	rc := http.NewResponseController(w)
	clientConn, brw, err := rc.Hijack()
	if err != nil {
		h.logWarn("token_proxy_denied",
			"reason", "hijack_failed",
			"session", authRes.SessionID,
			"grant", authRes.GrantID,
			"secret_name", authRes.SecretName,
			"destination", destOrigin,
			"method", r.Method,
			"path", upstreamPath,
			"protocol", respProto,
			"status", http.StatusBadGateway,
		)
		http.Error(w, "upgrade not supported", http.StatusBadGateway)
		return
	}

	// Clear any server ReadTimeout/WriteTimeout deadlines inherited from http.Server.
	_ = clientConn.SetDeadline(time.Time{})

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
	outHdr.Set("Connection", "Upgrade")
	outHdr.Set("Upgrade", respProto)

	clientResp := &http.Response{
		StatusCode: http.StatusSwitchingProtocols,
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     outHdr,
	}
	if err := clientResp.Write(brw); err != nil {
		_ = clientConn.Close()
		_ = backConn.Close()
		return
	}
	if err := brw.Flush(); err != nil {
		_ = clientConn.Close()
		_ = backConn.Close()
		return
	}

	start := h.now()
	h.logInfo("token_proxy_upgrade",
		"session", authRes.SessionID,
		"grant", authRes.GrantID,
		"secret_name", authRes.SecretName,
		"destination", destOrigin,
		"method", r.Method,
		"path", upstreamPath,
		"protocol", respProto,
		"status", http.StatusSwitchingProtocols,
	)

	spliceCtx, cancelSplice := context.WithCancel(context.Background())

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

	var watchWG sync.WaitGroup
	watchWG.Add(1)
	go func() {
		defer watchWG.Done()
		h.watchGrant(spliceCtx, nil, rawToken, destOrigin, authRes, true, closeBoth)
	}()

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
			h.logAlert("token_response_secret_redacted",
				"alert", true,
				"session", authRes.SessionID,
				"grant", authRes.GrantID,
				"secret_name", authRes.SecretName,
				"destination", destOrigin,
				"method", r.Method,
				"path", upstreamPath,
				"location", "upgrade_stream",
			)
		})
		copyStream := copyOpaqueUpgrade
		if websocket {
			copyStream = copyWebSocketUpgrade
		}
		n, err := copyStream(clientConn, backConn, redactor, alertOnce)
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
	cancelSplice()
	watchWG.Wait()

	reasonMu.Lock()
	finalReason := closeReason
	reasonMu.Unlock()

	dur := max(0, h.now().Sub(start))
	h.logInfo("token_proxy_upgrade_closed",
		"session", authRes.SessionID,
		"grant", authRes.GrantID,
		"secret_name", authRes.SecretName,
		"destination", destOrigin,
		"method", r.Method,
		"path", upstreamPath,
		"protocol", respProto,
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
			next, err := h.auth.AuthorizeToken(ctx, rawToken, destOrigin)
			if err != nil || (requireUpgrade && !next.Upgrade) {
				onEnd("grant_expired")
				return
			}
			if !next.ExpiresAt.IsZero() && !next.ExpiresAt.After(current.ExpiresAt) {
				select {
				case <-ctx.Done():
					return
				case <-stopCh:
					return
				case <-ctxDone:
					onEnd("grant_ended")
					return
				case <-grantDone:
					onEnd("grant_ended")
					return
				case <-time.After(10 * time.Millisecond):
				}
			}
			current = next
		case <-recheckTicker.C:
			stopExp()
			next, err := h.auth.AuthorizeToken(ctx, rawToken, destOrigin)
			if err != nil || (requireUpgrade && !next.Upgrade) {
				onEnd("grant_expired")
				return
			}
			current = next
		}
	}
}
