package tokenproxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

type forwardingAuth func(context.Context, string, string, *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error)

func (f forwardingAuth) IsLocked() bool { return false }

func (f forwardingAuth) AuthorizeToken(ctx context.Context, raw, dest string, selected *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
	return f(ctx, raw, dest, selected)
}

func bearerRequest(origin string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "https://gateway.example/fwd/https/"+strings.TrimPrefix(origin, "https://")+"/echo", nil)
	r.RemoteAddr = "[::ffff:192.0.2.6]:123"
	r.Header.Set("X-Forwarded-For", "192.0.2.99")
	r.Header.Set("Authorization", "Bearer "+concToken(1))
	return r
}

func TestForwardingRejectsLeaksBeforeAuthorization(t *testing.T) {
	var authorizations int
	auth := forwardingAuth(func(context.Context, string, string, *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
		authorizations++
		return nil, credservice.ErrAccessDenied
	})
	proxy := NewHandler(auth, nil)
	other := "gwh_" + strings.Repeat("b", 60)
	for _, test := range []struct {
		name string
		edit func(*http.Request)
		want int
	}{
		{"no TLS", func(r *http.Request) { r.TLS = nil }, http.StatusUnauthorized},
		{"query only", func(r *http.Request) { r.Header.Del("Authorization"); r.URL.RawQuery = "v=" + concToken(1) }, http.StatusForbidden},
		{"path copy", func(r *http.Request) { r.URL.Path += "/" + concToken(1) }, http.StatusForbidden},
		{"path other family", func(r *http.Request) { r.URL.Path += "/" + other }, http.StatusForbidden},
		{"header other family", func(r *http.Request) { r.Header.Set("X-Extra", other) }, http.StatusForbidden},
		{"query bootstrap credential", func(r *http.Request) { r.URL.RawQuery = "v=" + enrolled.Token }, http.StatusForbidden},
		{"query other family", func(r *http.Request) { r.URL.RawQuery = "v=" + other }, http.StatusForbidden},
		{"credential header name", func(r *http.Request) { r.Header.Set(concToken(2), "value") }, http.StatusForbidden},
	} {
		t.Run(test.name, func(t *testing.T) {
			r := bearerRequest("https://example.com")
			test.edit(r)
			w := httptest.NewRecorder()
			proxy.ServeHTTP(w, r)
			if w.Code != test.want || authorizations != 0 {
				t.Fatalf("status %d, authorizations %d", w.Code, authorizations)
			}
		})
	}
}

func TestForwardingPreDialBackingMismatch(t *testing.T) {
	for _, change := range []string{"grant", "lifetime"} {
		t.Run(change, func(t *testing.T) {
			var upstreamCalls atomic.Int32
			_, origin, ca := startTLSServerWithCA(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				upstreamCalls.Add(1)
			}))
			var confirmations int
			auth := forwardingAuth(func(ctx context.Context, _, _ string, prior *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
				if got := bearer.PeerIP(ctx).String(); got != "192.0.2.6" {
					t.Errorf("peer = %s", got)
				}
				res := forwardingResult(origin, ca)
				if prior != nil {
					switch change {
					case "grant":
						res.GrantID = "replacement"
					case "lifetime":
						res.Done = make(chan struct{})
					}
				}
				res.ConfirmUse = func(context.Context) (time.Time, error) {
					confirmations++
					return time.Time{}, nil
				}
				return res, nil
			})
			h := NewHandler(auth, nil)
			defer h.CloseIdleConnections()
			w := httptest.NewRecorder()
			h.ServeHTTP(w, bearerRequest(origin))
			if w.Code != http.StatusForbidden || confirmations != 0 || upstreamCalls.Load() != 0 {
				t.Fatalf("status %d, confirmations %d, upstream calls %d", w.Code, confirmations, upstreamCalls.Load())
			}
		})
	}
}

func forwardingResult(origin, ca string) *credservice.TokenAuthResult {
	return &credservice.TokenAuthResult{
		SessionID: "identity-generation", GrantID: "selected-grant", Destination: origin,
		Inject: secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"}, SecretValue: secret.New("upstream-secret"),
		Upgrade: true, UpstreamCA: ca,
	}
}

type connectionWriteProbe struct {
	net.Conn
	once    sync.Once
	writing chan struct{}
}

func (c *connectionWriteProbe) Write(p []byte) (int, error) {
	c.once.Do(func() { close(c.writing) })
	return c.Conn.Write(p)
}

type testHijacker struct {
	*httptest.ResponseRecorder
	conn     net.Conn
	hijacked bool
}

func (h *testHijacker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	h.hijacked = true
	if h.conn == nil {
		return nil, nil, errors.New("unexpected hijack")
	}
	return h.conn, bufio.NewReadWriter(bufio.NewReader(h.conn), bufio.NewWriter(h.conn)), nil
}

func websocketRequest(origin string) *http.Request {
	r := bearerRequest(origin)
	r.Header.Set("Connection", "Upgrade")
	r.Header.Set("Upgrade", "websocket")
	return r
}

func fenceUpgradeUpstream(t *testing.T) (string, string, <-chan struct{}) {
	t.Helper()
	closed := make(chan struct{})
	_, origin, ca := startUpgradeUpstreamTLS(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		c, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer close(closed)
		defer c.Close()
		_, _ = io.WriteString(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		_ = brw.Flush()
		_, _ = io.Copy(io.Discard, c)
	}))
	return origin, ca, closed
}

func TestConcurrencyBlocked101WriteRevoked(t *testing.T) {
	origin, ca, upstreamClosed := fenceUpgradeUpstream(t)
	grantDone := make(chan struct{})
	didRecheck := make(chan struct{})
	var recheck sync.Once
	writing := make(chan struct{})
	auth := forwardingAuth(func(ctx context.Context, _, _ string, selected *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
		if got := bearer.PeerIP(ctx).String(); got != "192.0.2.6" {
			t.Errorf("peer = %s", got)
		}
		if selected != nil {
			select {
			case <-writing:
				recheck.Do(func() { close(didRecheck) })
			default:
			}
		}
		res := forwardingResult(origin, ca)
		res.Done = grantDone
		return res, nil
	})
	h := NewHandler(auth, nil, WithRecheckInterval(30*time.Millisecond))
	defer h.CloseIdleConnections()
	conn, reader := net.Pipe()
	defer reader.Close()
	defer conn.Close()
	probe := &connectionWriteProbe{Conn: conn, writing: writing}
	w := &testHijacker{ResponseRecorder: httptest.NewRecorder(), conn: probe}
	handlerDone := make(chan struct{})
	go func() {
		defer close(handlerDone)
		h.ServeHTTP(w, websocketRequest(origin))
	}()
	awaitFence(t, probe.writing, "downstream handshake write")
	awaitFence(t, didRecheck, "upgrade recheck")
	close(grantDone)
	awaitFence(t, handlerDone, "blocked handshake cancellation")
	awaitFence(t, upstreamClosed, "upstream socket close")
}

func TestConcurrencyRevocationBeforeHijack(t *testing.T) {
	origin, ca, upstreamClosed := fenceUpgradeUpstream(t)
	var deny atomic.Bool
	auth := forwardingAuth(func(ctx context.Context, _, _ string, _ *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
		if deny.Load() {
			return nil, credservice.ErrAccessDenied
		}
		res := forwardingResult(origin, ca)
		res.OnUpstreamStatus = func(code int) {
			if code != http.StatusSwitchingProtocols {
				t.Errorf("upstream status = %d", code)
			}
			deny.Store(true)
			awaitFence(t, ctx.Done(), "grant watcher")
		}
		return res, nil
	})
	h := NewHandler(auth, nil, WithRecheckInterval(30*time.Millisecond))
	defer h.CloseIdleConnections()
	w := &testHijacker{ResponseRecorder: httptest.NewRecorder()}
	h.ServeHTTP(w, websocketRequest(origin))
	if w.hijacked || w.Code != http.StatusForbidden {
		t.Fatalf("hijacked=%t, status=%d", w.hijacked, w.Code)
	}
	awaitFence(t, upstreamClosed, "upstream socket close")
}

func awaitFence(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(4 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func TestForwardingRejectsOtherBearerInBody(t *testing.T) {
	var dispatched atomic.Bool
	_, origin, ca := startTLSServerWithCA(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		dispatched.Store(true)
	}))
	auth := forwardingAuth(func(context.Context, string, string, *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
		return forwardingResult(origin, ca), nil
	})
	h := NewHandler(auth, nil)
	defer h.CloseIdleConnections()
	r := bearerRequest(origin)
	r.Method = http.MethodPost
	r.Body = io.NopCloser(strings.NewReader("gwh_" + strings.Repeat("z", 60)))
	r.ContentLength = 64
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusForbidden || dispatched.Load() {
		t.Fatalf("status=%d, dispatched=%t", w.Code, dispatched.Load())
	}
}

func TestConcurrencyForwardStreamUsesDispatchDeadline(t *testing.T) {
	started, upstreamClosed := make(chan struct{}), make(chan struct{})
	_, origin, ca := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(upstreamClosed)
		_, _ = io.WriteString(w, "response started")
		_ = http.NewResponseController(w).Flush()
		close(started)
		<-r.Context().Done()
	}))
	var end time.Time
	var once sync.Once
	auth := forwardingAuth(func(_ context.Context, _, _ string, selected *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
		res := forwardingResult(origin, ca)
		res.ExpiresAt = time.Now().Add(time.Hour)
		if selected != nil {
			once.Do(func() { end = time.Now().Add(400 * time.Millisecond) })
			res.ExpiresAt = end
		}
		return res, nil
	})
	h := NewHandler(auth, nil, WithRecheckInterval(time.Hour))
	defer h.CloseIdleConnections()
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer func() {
			if failure := recover(); failure != nil && failure != http.ErrAbortHandler {
				t.Errorf("unexpected panic: %v", failure)
			}
		}()
		h.ServeHTTP(httptest.NewRecorder(), bearerRequest(origin))
	}()
	awaitFence(t, started, "upstream response before tightened expiry")
	awaitFence(t, done, "stream cancellation at tightened expiry")
	awaitFence(t, upstreamClosed, "upstream request cancellation")
}
