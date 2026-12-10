package tokenproxy

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

// promptBound is how long a revoked stream or upgraded connection may take
// to be torn down. The proxy reacts to the grant's Done channel, so this is
// far below the 60s periodic re-check that would otherwise catch it.
const promptBound = 2 * time.Second

// concSize returns the workload size: full by default, reduced under -short.
func concSize(full, short int) int {
	if testing.Short() {
		return short
	}
	return full
}

// concToken builds a syntactically valid gwd_ token unique to i.
func concToken(i int) string {
	return fmt.Sprintf("%s%043d", tokenPrefix, i)
}

// revocableAuth is an in-process TokenAuthorizer whose grants carry a
// context that is cancelled on Revoke, mirroring credservice: once Revoke
// returns, the grant's Done channel is closed and every AuthorizeToken call
// for that token fails with ErrInvalidToken. Like credservice, a grant with
// an ExpiresAt is refused from that instant on.
type revocableAuth struct {
	mu     sync.Mutex
	grants map[string]*revocableGrant
}

type revocableGrant struct {
	res     credservice.TokenAuthResult
	ctx     context.Context
	cancel  context.CancelFunc
	revoked bool
}

func newRevocableAuth() *revocableAuth {
	return &revocableAuth{grants: make(map[string]*revocableGrant)}
}

func (a *revocableAuth) add(tok string, res credservice.TokenAuthResult) {
	ctx, cancel := context.WithCancel(context.Background())
	a.mu.Lock()
	defer a.mu.Unlock()
	a.grants[tok] = &revocableGrant{res: res, ctx: ctx, cancel: cancel}
}

func (a *revocableAuth) Revoke(tok string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if g, ok := a.grants[tok]; ok {
		g.revoked = true
		g.cancel()
	}
}

func (a *revocableAuth) IsLocked() bool { return false }

func (a *revocableAuth) InjectionHeaders() []bearer.HeaderTemplate {
	a.mu.Lock()
	defer a.mu.Unlock()
	seen := make(map[bearer.HeaderTemplate]struct{})
	for _, g := range a.grants {
		if tmpl, err := secretpolicy.ParseHeaderTemplate(g.res.Inject.Header); err == nil {
			seen[tmpl] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return []bearer.HeaderTemplate{{Header: "Authorization", Prefix: "Bearer "}}
	}
	out := make([]bearer.HeaderTemplate, 0, len(seen))
	for h := range seen {
		out = append(out, h)
	}
	secretpolicy.SortHeaderTemplates(out)
	return out
}

func (a *revocableAuth) AuthorizeToken(_ context.Context, rawToken, requestedDest string, _ *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	g, ok := a.grants[rawToken]
	if !ok || g.revoked || (!g.res.ExpiresAt.IsZero() && !time.Now().Before(g.res.ExpiresAt)) {
		return nil, credservice.ErrInvalidToken
	}
	if g.res.Destination != requestedDest {
		return &credservice.TokenAuthResult{
			SessionID:   g.res.SessionID,
			GrantID:     g.res.GrantID,
			SecretName:  g.res.SecretName,
			Destination: g.res.Destination,
		}, credservice.ErrDestinationMismatch
	}
	cp := g.res
	cp.Ctx = g.ctx
	cp.Done = g.ctx.Done()
	return &cp, nil
}

// concFixture wires a token proxy in front of a TLS upstream.
type concFixture struct {
	auth     *revocableAuth
	proxy    *Handler
	front    *httptest.Server
	upstream *httptest.Server
	origin   string
	hostPort string
	caPEM    string
}

// newConcFixture starts upstream (HTTP/2-capable when h2 is set, which is
// also what upgrade tests need, since the proxy then forces HTTP/1.1) and a
// plain-HTTP/1.1 front server for the proxy.
func newConcFixture(t *testing.T, h2 bool, upstream http.Handler) *concFixture {
	t.Helper()
	return newConcFixtureFront(t, h2, false, upstream)
}

// newConcFixtureFront is newConcFixture with a choice of front server:
// HTTP/1.1 over plain TCP, or (h2Front) HTTP/2 over TLS, where every
// request is its own stream and the handler runs in full-duplex mode.
// f.front.Client() speaks the matching protocol.
func newConcFixtureFront(t *testing.T, h2Upstream, h2Front bool, upstream http.Handler) *concFixture {
	t.Helper()
	f := &concFixture{auth: newRevocableAuth()}
	if h2Upstream {
		f.upstream, f.origin, f.caPEM = startUpgradeUpstreamTLS(t, upstream)
	} else {
		f.upstream, f.origin, f.caPEM = startTLSServerWithCA(t, upstream)
	}
	f.hostPort = strings.TrimPrefix(f.origin, "https://")
	f.proxy = NewHandler(f.auth, nil)
	if h2Front {
		f.front = httptest.NewUnstartedServer(f.proxy)
		f.front.EnableHTTP2 = true
		f.front.StartTLS()
	} else {
		f.front = httptest.NewUnstartedServer(enrolled.WithTLSPeer(f.proxy))
		f.front.Config.ConnContext = WithDownstreamConn
		f.front.Start()
	}
	t.Cleanup(func() {
		f.front.Close()
		f.proxy.CloseIdleConnections()
	})
	return f
}

// grant registers tok for this fixture's upstream with the given secret.
func (f *concFixture) grant(tok, secretVal string) {
	f.auth.add(tok, credservice.TokenAuthResult{
		SessionID:   "sess-alice",
		GrantID:     "grant-" + tok[len(tok)-4:],
		SecretName:  "test-api",
		Destination: f.origin,
		SecretValue: secret.New(secretVal),
		Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		UpstreamCA:  f.caPEM,
		Upgrade:     true,
	})
}

// newRequest builds a GET for pathQuery on tok. It is called from worker
// goroutines, so a malformed fixture URL panics instead of calling t.Fatal.
func (f *concFixture) newRequest(ctx context.Context, tok, pathQuery string) *http.Request {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.front.URL+"/fwd/https/"+f.hostPort+pathQuery, nil)
	if err != nil {
		panic(err)
	}
	req.Header.Set("Authorization", "Bearer "+tok)
	return req
}

// dialUpgrade opens a raw HTTP/1.1 Upgrade request through the front
// server and returns the hijacked client side after the 101 response.
func (f *concFixture) dialUpgrade(tok, pathQuery string) (net.Conn, *bufio.Reader, error) {
	c, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), 5*time.Second)
	if err != nil {
		return nil, nil, err
	}
	_, err = fmt.Fprintf(c, "GET /fwd/https/%s%s HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", f.hostPort, pathQuery, tok)
	if err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		_ = c.Close()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusSwitchingProtocols {
		_ = c.Close()
		return nil, nil, fmt.Errorf("upgrade status %d", resp.StatusCode)
	}
	return c, br, nil
}

// echoUpgradeHandler answers any request with 101 and echoes WebSocket messages back
// until either side closes; closed receives one value per finished echo.
func echoUpgradeHandler(closed chan<- string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		defer func() {
			_ = conn.Close()
			closed <- r.URL.Query().Get("n")
		}()
		_, _ = io.WriteString(brw, "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		if brw.Flush() != nil {
			return
		}
		for {
			payload, err := readTestMaskedFrame(brw.Reader)
			if err != nil {
				return
			}
			if _, err := writeTestWebSocketFrame(conn, 2, true, payload); err != nil {
				return
			}
		}
	}
}

// waitN receives n values from ch before deadline, returning how many arrived.
func waitN[T any](ch <-chan T, n int, deadline time.Duration) int {
	timer := time.NewTimer(deadline)
	defer timer.Stop()
	for got := 0; got < n; got++ {
		select {
		case <-ch:
		case <-timer.C:
			return got
		}
	}
	return n
}

// TestConcurrencyRevokeClosesUpgradedConns holds many upgraded
// connections on two grants, revokes one grant, and checks that both
// the client and upstream side of every connection on that grant are closed
// promptly while the other grant's connections keep working.
func TestConcurrencyRevokeClosesUpgradedConns(t *testing.T) {
	tokRevoked, tokKept := concToken(1), concToken(2)
	n := concSize(16, 3)
	upstreamClosed := make(chan string, 4*n)
	f := newConcFixture(t, true, echoUpgradeHandler(upstreamClosed))
	f.grant(tokRevoked, "alice-upgrade-secret-1")
	f.grant(tokKept, "alice-upgrade-secret-2")

	type conn struct {
		nonce string
		c     net.Conn
		br    *bufio.Reader
	}
	open := func(tok, nonce string) (conn, error) {
		c, br, err := f.dialUpgrade(tok, "/ws?n="+nonce)
		if err != nil {
			return conn{}, err
		}
		msg := "hello-" + nonce + "|"
		if _, err := io.WriteString(c, testMaskedFrame(msg)); err != nil {
			_ = c.Close()
			return conn{}, err
		}
		if echo, err := readTestBinaryFrame(br); err != nil || string(echo) != msg {
			_ = c.Close()
			return conn{}, fmt.Errorf("echo %q err=%v", echo, err)
		}
		return conn{nonce: nonce, c: c, br: br}, nil
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		revoked []conn
		kept    []conn
	)
	for i := range 2 * n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tok, nonce := tokRevoked, fmt.Sprintf("r%d", i)
			if i%2 == 1 {
				tok, nonce = tokKept, fmt.Sprintf("k%d", i)
			}
			c, err := open(tok, nonce)
			if err != nil {
				t.Errorf("open %s: %v", nonce, err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if tok == tokRevoked {
				revoked = append(revoked, c)
			} else {
				kept = append(kept, c)
			}
		}()
	}
	wg.Wait()
	defer func() {
		for _, c := range append(revoked, kept...) {
			_ = c.c.Close()
		}
	}()
	if t.Failed() {
		t.FailNow()
	}

	start := time.Now()
	f.auth.Revoke(tokRevoked)

	// Client side: every revoked connection reads EOF (not a timeout).
	errs := make(chan error, len(revoked))
	for _, c := range revoked {
		go func() {
			_ = c.c.SetReadDeadline(time.Now().Add(promptBound + time.Second))
			var b [64]byte
			nr, err := c.br.Read(b[:])
			switch {
			case err == nil:
				err = fmt.Errorf("%s: read %q after revoke", c.nonce, b[:nr])
			case errors.Is(err, io.EOF) || errors.Is(err, syscall.ECONNRESET):
				err = nil
			default:
				err = fmt.Errorf("%s: %w", c.nonce, err)
			}
			errs <- err
		}()
	}
	for range revoked {
		if err := <-errs; err != nil {
			t.Errorf("revoked client side: %v", err)
		}
	}
	if el := time.Since(start); el > promptBound {
		t.Errorf("client sides took %v to close after revoke", el)
	}

	// Upstream side: every revoked connection's echo loop ends, and only
	// those.
	collect := func(want int) []string {
		var got []string
		timer := time.NewTimer(promptBound)
		defer timer.Stop()
		for len(got) < want {
			select {
			case nonce := <-upstreamClosed:
				got = append(got, nonce)
			case <-timer.C:
				return got
			}
		}
		return got
	}
	closedAfterRevoke := collect(len(revoked))
	if len(closedAfterRevoke) != len(revoked) {
		t.Fatalf("upstream saw %d/%d connections closed after revoke", len(closedAfterRevoke), len(revoked))
	}
	for _, nonce := range closedAfterRevoke {
		if !strings.HasPrefix(nonce, "r") {
			t.Errorf("unrevoked connection %s was closed upstream by the revoke", nonce)
		}
	}

	// A new upgrade on the revoked grant is refused.
	if c, _, err := f.dialUpgrade(tokRevoked, "/ws?n=after"); err == nil {
		_ = c.Close()
		t.Errorf("upgrade after revoke succeeded")
	}

	// The other grant's connections are untouched.
	for _, c := range kept {
		msg := "still-" + c.nonce + "|"
		if _, err := io.WriteString(c.c, testMaskedFrame(msg)); err != nil {
			t.Errorf("kept %s write: %v", c.nonce, err)
			continue
		}
		if echo, err := readTestBinaryFrame(c.br); err != nil || string(echo) != msg {
			t.Errorf("kept %s echo %q err=%v", c.nonce, echo, err)
		}
	}
	// Closing the kept connections now ends exactly their echo loops:
	// none of them had ended earlier.
	for _, c := range kept {
		_ = c.c.Close()
	}
	closedAtEnd := collect(len(kept))
	if len(closedAtEnd) != len(kept) {
		t.Errorf("upstream saw %d/%d kept connections closed", len(closedAtEnd), len(kept))
	}
	for _, nonce := range closedAtEnd {
		if !strings.HasPrefix(nonce, "k") {
			t.Errorf("connection %s reported closed twice", nonce)
		}
	}
}

// settledGoroutines waits (up to 2s) for the goroutine count to stop
// changing, so goroutines still winding down from earlier tests do not
// inflate a baseline, and returns it.
func settledGoroutines() int {
	n, stable := runtime.NumGoroutine(), 0
	for deadline := time.Now().Add(2 * time.Second); stable < 5 && time.Now().Before(deadline); {
		time.Sleep(10 * time.Millisecond)
		if m := runtime.NumGoroutine(); m == n {
			stable++
		} else {
			n, stable = m, 0
		}
	}
	return n
}

// proxyGoroutines returns the stacks of goroutines currently running code
// from this package's non-test files (handlers, upgrade pumps, watchers).
func proxyGoroutines() []string {
	buf := make([]byte, 4<<20)
	buf = buf[:runtime.Stack(buf, true)]
	var out []string
	for _, g := range strings.Split(string(buf), "\n\n") {
		for _, line := range strings.Split(g, "\n") {
			if i := strings.Index(line, "/internal/tokenproxy/"); i >= 0 && !strings.Contains(line[i:], "_test.go:") {
				out = append(out, g)
				break
			}
		}
	}
	return out
}

// TestConcurrencyNoGoroutineLeakAfterShutdown drives completed requests,
// revoked streams, client-closed and revoked upgrades through a proxy, shuts
// everything down, and checks that no goroutine running proxy code remains
// and the goroutine count returns to its (settled) baseline. Upgraded
// connections outlive the front server's Close; like cmd/gateway, which
// cancels every grant on shutdown, the test ends the last ones by revoking
// their grant after Close.
func TestConcurrencyNoGoroutineLeakAfterShutdown(t *testing.T) {
	base := settledGoroutines()
	proxyBase := len(proxyGoroutines())
	var openConns []net.Conn
	defer func() {
		for _, c := range openConns {
			_ = c.Close()
		}
	}()
	func() {
		upstreamClosed := make(chan string, 64)
		release := make(chan struct{})
		defer close(release)
		mux := http.NewServeMux()
		mux.HandleFunc("/ws", echoUpgradeHandler(upstreamClosed))
		mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "pre\n")
			_ = http.NewResponseController(w).Flush()
			select {
			case <-r.Context().Done():
			case <-release:
			}
		})
		mux.HandleFunc("/ok", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "ok")
		})
		f := newConcFixture(t, true, mux)
		tokKeep, tokRevoke := concToken(1), concToken(2)
		f.grant(tokKeep, "alice-leak-secret-1")
		f.grant(tokRevoke, "alice-leak-secret-2")
		n := concSize(6, 2)

		var wg sync.WaitGroup
		// Completed plain requests.
		for i := range n {
			wg.Go(func() {
				resp, err := f.front.Client().Do(f.newRequest(context.Background(), tokKeep, fmt.Sprintf("/ok?i=%d", i)))
				if err != nil {
					t.Errorf("ok %d: %v", i, err)
					return
				}
				_, _ = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
			})
		}
		// Client-closed upgrades.
		for i := range n {
			wg.Go(func() {
				c, br, err := f.dialUpgrade(tokKeep, fmt.Sprintf("/ws?n=k%d", i))
				if err != nil {
					t.Errorf("upgrade %d: %v", i, err)
					return
				}
				_, _ = io.WriteString(c, testMaskedFrame("ack|"))
				_, _ = readTestBinaryFrame(br)
				_ = c.Close()
			})
		}
		wg.Wait()

		// Revoked streams and upgrades.
		established := make(chan struct{}, 2*n)
		for i := range n {
			wg.Go(func() {
				resp, err := f.front.Client().Do(f.newRequest(context.Background(), tokRevoke, "/stream"))
				if err != nil {
					t.Errorf("stream %d: %v", i, err)
					established <- struct{}{}
					return
				}
				defer resp.Body.Close()
				br := bufio.NewReader(resp.Body)
				_, _ = br.ReadString('\n')
				established <- struct{}{}
				_, _ = io.Copy(io.Discard, br)
			})
			wg.Go(func() {
				c, br, err := f.dialUpgrade(tokRevoke, fmt.Sprintf("/ws?n=r%d", i))
				established <- struct{}{}
				if err != nil {
					t.Errorf("revoked upgrade %d: %v", i, err)
					return
				}
				defer c.Close()
				_, _ = io.Copy(io.Discard, br)
			})
		}
		for range 2 * n {
			<-established
		}
		f.auth.Revoke(tokRevoke)
		wg.Wait()
		if got := waitN(upstreamClosed, 2*n, promptBound); got != 2*n {
			t.Errorf("upstream closed %d/%d upgraded connections", got, 2*n)
		}

		// Upgrades still open at shutdown, ended by the grant afterwards.
		tokShutdown := concToken(3)
		f.grant(tokShutdown, "alice-leak-secret-3")
		for i := range n {
			c, br, err := f.dialUpgrade(tokShutdown, fmt.Sprintf("/ws?n=s%d", i))
			if err != nil {
				t.Errorf("shutdown upgrade %d: %v", i, err)
				continue
			}
			openConns = append(openConns, c)
			_, _ = io.WriteString(c, testMaskedFrame("ack|"))
			if _, err := readTestBinaryFrame(br); err != nil {
				t.Errorf("shutdown upgrade %d echo: %v", i, err)
			}
		}

		f.front.Close()
		f.proxy.CloseIdleConnections()
		f.auth.Revoke(tokShutdown)
		if got := waitN(upstreamClosed, len(openConns), promptBound); got != len(openConns) {
			t.Errorf("upstream closed %d/%d upgrades open at shutdown", got, len(openConns))
		}
		f.upstream.Close()
	}()

	deadline := time.Now().Add(5 * time.Second)
	for {
		leaked := proxyGoroutines()
		if len(leaked) <= proxyBase && runtime.NumGoroutine() <= base {
			break
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("after shutdown: %d goroutines (baseline %d), %d in proxy code (baseline %d)\n%s",
				runtime.NumGoroutine(), base, len(leaked), proxyBase, buf)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// scriptedAuth answers AuthorizeToken from a function of the (bubble) clock
// so testing/synctest can drive watchGrant through expiry, refresh and
// revocation at exact instants.
type scriptedAuth struct {
	calls  atomic.Int32
	answer func(now time.Time) (*credservice.TokenAuthResult, error)
}

func (a *scriptedAuth) IsLocked() bool { return false }

func (a *scriptedAuth) InjectionHeaders() []bearer.HeaderTemplate {
	return []bearer.HeaderTemplate{{Header: "Authorization", Prefix: "Bearer "}}
}

func (a *scriptedAuth) AuthorizeToken(context.Context, string, string, *credservice.TokenAuthResult) (*credservice.TokenAuthResult, error) {
	a.calls.Add(1)
	return a.answer(time.Now())
}

type watchEnd struct {
	reason string
	at     time.Duration
}

// startWatch runs h.watchGrant in the bubble and reports onEnd calls and
// the watcher's exit on the returned channels.
func startWatch(h *Handler, ctx context.Context, stop <-chan struct{}, initial *credservice.TokenAuthResult, upgrade bool) (ended <-chan watchEnd, exited <-chan struct{}) {
	start := time.Now()
	endCh := make(chan watchEnd, 4)
	exitCh := make(chan struct{})
	go func() {
		defer close(exitCh)
		h.watchGrant(ctx, stop, concToken(1), "https://api.example.com", initial, upgrade, func(reason string) {
			endCh <- watchEnd{reason: reason, at: time.Since(start)}
		})
	}()
	return endCh, exitCh
}

// expectNoEnd asserts the watcher is still running at this instant.
func expectNoEnd(t *testing.T, ended <-chan watchEnd, when string) {
	t.Helper()
	synctest.Wait()
	select {
	case e := <-ended:
		t.Fatalf("%s: watcher ended early: %+v", when, e)
	default:
	}
}

// expectEnd asserts the watcher ended exactly now with reason, and exited.
func expectEnd(t *testing.T, ended <-chan watchEnd, exited <-chan struct{}, reason string, at time.Duration) {
	t.Helper()
	synctest.Wait()
	select {
	case e := <-ended:
		if e.reason != reason || e.at != at {
			t.Fatalf("watcher ended with %+v, want {%s %v}", e, reason, at)
		}
	default:
		t.Fatalf("watcher did not end at %v", at)
	}
	select {
	case <-exited:
	default:
		t.Fatalf("watcher goroutine still running after onEnd")
	}
	select {
	case e := <-ended:
		t.Fatalf("onEnd called twice: %+v", e)
	default:
	}
}

func timingGrant(expiresAt time.Time, done <-chan struct{}) *credservice.TokenAuthResult {
	return &credservice.TokenAuthResult{
		SessionID: "sess-alice", GrantID: "grant-1", SecretName: "test-api",
		Destination: "https://api.example.com", Upgrade: true,
		ExpiresAt: expiresAt, Done: done,
	}
}

// TestTimingWatchGrantEndsAtExpiry: a non-refreshable grant ends exactly at
// ExpiresAt, not a tick earlier, even with periodic re-checks in between.
func TestTimingWatchGrantEndsAtExpiry(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		exp := time.Now().Add(10 * time.Minute)
		auth := &scriptedAuth{answer: func(now time.Time) (*credservice.TokenAuthResult, error) {
			if !now.Before(exp) {
				return nil, credservice.ErrAccessDenied
			}
			return timingGrant(exp, nil), nil
		}}
		h := NewHandler(auth, nil)
		ended, exited := startWatch(h, context.Background(), nil, timingGrant(exp, nil), false)

		time.Sleep(10*time.Minute - time.Nanosecond)
		expectNoEnd(t, ended, "just before expiry")
		if c := auth.calls.Load(); c != 9 {
			t.Fatalf("re-checks before expiry = %d, want 9 (one per default interval)", c)
		}
		time.Sleep(time.Nanosecond)
		expectEnd(t, ended, exited, "grant_expired", 10*time.Minute)
	})
}

// TestTimingWatchGrantFollowsRefresh: while the grant is refreshed the
// watcher keeps the connection alive, and it ends exactly when the lease
// can no longer be extended.
func TestTimingWatchGrantFollowsRefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		leaseEnd := start.Add(12 * time.Minute)
		var mu sync.Mutex
		exp := start.Add(5 * time.Minute)
		auth := &scriptedAuth{answer: func(now time.Time) (*credservice.TokenAuthResult, error) {
			mu.Lock()
			defer mu.Unlock()
			if !now.Before(leaseEnd) {
				return nil, credservice.ErrAccessDenied
			}
			if !now.Before(exp) {
				exp = now.Add(5 * time.Minute)
				if exp.After(leaseEnd) {
					exp = leaseEnd
				}
			}
			return timingGrant(exp, nil), nil
		}}
		h := NewHandler(auth, nil, WithRecheckInterval(time.Hour))
		ended, exited := startWatch(h, context.Background(), nil, timingGrant(exp, nil), true)

		time.Sleep(12*time.Minute - time.Nanosecond)
		expectNoEnd(t, ended, "before lease end")
		// Refreshes at 5m and 10m (the latter capped at the lease end).
		if c := auth.calls.Load(); c != 2 {
			t.Fatalf("authorize calls = %d, want 2 refreshes", c)
		}
		time.Sleep(time.Nanosecond)
		expectEnd(t, ended, exited, "grant_expired", 12*time.Minute)
	})
}

func TestTimingWatchGrantRejectsBackingReplacement(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		initial := timingGrant(time.Now().Add(time.Hour), make(chan struct{}))
		next := *initial
		next.GrantID = "replacement"
		auth := &scriptedAuth{answer: func(time.Time) (*credservice.TokenAuthResult, error) {
			return &next, nil
		}}
		h := NewHandler(auth, nil, WithRecheckInterval(time.Minute))
		ended, exited := startWatch(h, context.Background(), nil, initial, true)

		time.Sleep(time.Minute - time.Nanosecond)
		expectNoEnd(t, ended, "before recheck")
		time.Sleep(time.Nanosecond)
		expectEnd(t, ended, exited, "grant_ended", time.Minute)
	})
}

// TestTimingWatchGrantRevokeIsImmediate: closing the grant's Done channel
// ends the watch at that instant, without waiting for a re-check.
func TestTimingWatchGrantRevokeIsImmediate(t *testing.T) {
	for _, viaCtx := range []bool{false, true} {
		t.Run(fmt.Sprintf("ctx=%v", viaCtx), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				exp := time.Now().Add(time.Hour)
				grantCtx, revoke := context.WithCancel(context.Background())
				defer revoke()
				initial := timingGrant(exp, grantCtx.Done())
				if viaCtx {
					initial.Done, initial.Ctx = nil, grantCtx
				}
				auth := &scriptedAuth{answer: func(time.Time) (*credservice.TokenAuthResult, error) {
					cp := *initial
					return &cp, nil
				}}
				h := NewHandler(auth, nil)
				ended, exited := startWatch(h, context.Background(), nil, initial, false)

				time.Sleep(90 * time.Second)
				expectNoEnd(t, ended, "before revoke")
				revoke()
				expectEnd(t, ended, exited, "grant_ended", 90*time.Second)
				if c := auth.calls.Load(); c != 1 {
					t.Fatalf("authorize calls = %d, want only the 60s re-check", c)
				}
			})
		})
	}
}

// TestTimingWatchGrantUpgradeDropped: an upgraded connection is ended at the
// first re-check after its grant stops permitting upgrades.
func TestTimingWatchGrantUpgradeDropped(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		exp := time.Now().Add(time.Hour)
		dropAt := time.Now().Add(90 * time.Second)
		auth := &scriptedAuth{answer: func(now time.Time) (*credservice.TokenAuthResult, error) {
			res := timingGrant(exp, nil)
			res.Upgrade = now.Before(dropAt)
			return res, nil
		}}
		h := NewHandler(auth, nil, WithRecheckInterval(time.Minute))
		ended, exited := startWatch(h, context.Background(), nil, timingGrant(exp, nil), true)

		time.Sleep(2*time.Minute - time.Nanosecond)
		expectNoEnd(t, ended, "before second re-check")
		time.Sleep(time.Nanosecond)
		expectEnd(t, ended, exited, "grant_expired", 2*time.Minute)
	})
}

// TestTimingWatchGrantStopIsSilent: stopping the watcher (request finished
// or context cancelled) exits without reporting a grant end, even when the
// grant is revoked afterwards.
func TestTimingWatchGrantStopIsSilent(t *testing.T) {
	for _, viaCtx := range []bool{false, true} {
		t.Run(fmt.Sprintf("ctx=%v", viaCtx), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				grantCtx, revoke := context.WithCancel(context.Background())
				defer revoke()
				initial := timingGrant(time.Now().Add(time.Hour), grantCtx.Done())
				auth := &scriptedAuth{answer: func(time.Time) (*credservice.TokenAuthResult, error) {
					cp := *initial
					return &cp, nil
				}}
				h := NewHandler(auth, nil)
				ctx, cancel := context.WithCancel(context.Background())
				defer cancel()
				stop := make(chan struct{})
				ended, exited := startWatch(h, ctx, stop, initial, false)

				time.Sleep(30 * time.Second)
				if viaCtx {
					cancel()
				} else {
					close(stop)
				}
				synctest.Wait()
				select {
				case <-exited:
				default:
					t.Fatalf("watcher still running after stop")
				}
				revoke()
				synctest.Wait()
				select {
				case e := <-ended:
					t.Fatalf("stopped watcher reported %+v", e)
				default:
				}
			})
		})
	}
}

// TestConcurrencyRevokeClosesInFlightStreams opens many concurrent streaming
// responses (chunked, SSE, and a slow fixed-length body) on one grant while
// upstream keeps emitting events, revokes the grant, and checks that every
// stream ends promptly; that no event produced after Revoke returned (events
// are tagged as they are produced) and no other stream's event reaches a
// client; that the truncation is surfaced to the client as an error rather
// than a clean end of body; and that every upstream request is cancelled.
func TestConcurrencyRevokeClosesInFlightStreams(t *testing.T) {
	for _, h2Front := range []bool{false, true} {
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("h2front=%v/h2=%v", h2Front, h2), func(t *testing.T) {
				testRevokeClosesInFlightStreams(t, h2, h2Front)
			})
		}
	}
}

func testRevokeClosesInFlightStreams(t *testing.T, h2, h2Front bool) {
	const secret = "alice-stream-secret"
	tok := concToken(1)
	n := concSize(16, 3)
	stop := make(chan struct{})
	defer close(stop)
	var (
		revoked           atomic.Bool // set once Revoke has returned
		upstreamHits      atomic.Int32
		upstreamCancelled = make(chan string, 2*n)
	)

	mux := http.NewServeMux()
	mux.HandleFunc("/stream/{kind}", func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		nonce := r.URL.Query().Get("n")
		switch r.PathValue("kind") {
		case "sse":
			w.Header().Set("Content-Type", "text/event-stream")
		case "slow":
			w.Header().Set("Content-Length", "1073741824")
		}
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_, _ = io.WriteString(w, "first:"+nonce+"\n")
		_ = rc.Flush()
		// Keep producing events, each tagged with whether it was produced
		// after Revoke returned. Pacing only bounds CPU; nothing waits on it.
		tick := time.NewTicker(2 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-r.Context().Done():
				upstreamCancelled <- nonce
				return
			case <-stop:
				return
			case <-tick.C:
			}
			tag := "pre"
			if revoked.Load() {
				tag = "POST-REVOKE"
			}
			_, _ = io.WriteString(w, "event:"+tag+":"+nonce+"\n")
			_ = rc.Flush()
		}
	})
	f := newConcFixtureFront(t, h2, h2Front, mux)
	f.grant(tok, secret)

	type result struct {
		nonce    string
		setupErr error
		rest     string
		err      error
		elapsed  time.Duration
	}
	var (
		established sync.WaitGroup
		revokeStart time.Time
		revoking    = make(chan struct{})
		results     = make(chan result, n)
	)
	kinds := []string{"chunked", "sse", "slow"}
	for i := range n {
		established.Add(1)
		go func() {
			nonce := fmt.Sprintf("s%d.", i)
			res := result{nonce: nonce}
			defer func() { results <- res }()
			var once sync.Once
			ready := func() { once.Do(established.Done) }
			defer ready()

			resp, err := f.front.Client().Do(f.newRequest(context.Background(), tok, "/stream/"+kinds[i%len(kinds)]+"?n="+nonce))
			if err != nil {
				res.setupErr = err
				return
			}
			defer resp.Body.Close()
			br := bufio.NewReader(resp.Body)
			line, err := br.ReadString('\n')
			if resp.StatusCode != http.StatusOK || err != nil || line != "first:"+nonce+"\n" || (resp.ProtoMajor == 2) != h2Front {
				res.setupErr = fmt.Errorf("proto=%s status=%d line=%q err=%v", resp.Proto, resp.StatusCode, line, err)
				return
			}
			ready()
			<-revoking
			rest, err := io.ReadAll(br)
			res.rest, res.err, res.elapsed = string(rest), err, time.Since(revokeStart)
		}()
	}
	established.Wait()
	revokeStart = time.Now()
	close(revoking)
	f.auth.Revoke(tok)
	revoked.Store(true)

	// A request issued after Revoke returned never reaches upstream.
	hitsBefore := upstreamHits.Load()
	resp, err := f.front.Client().Do(f.newRequest(context.Background(), tok, "/stream/chunked?n=after"))
	if err != nil {
		t.Fatalf("post-revoke request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("post-revoke request status = %d, want 401", resp.StatusCode)
	}

	timer := time.NewTimer(promptBound + time.Second)
	defer timer.Stop()
	for range n {
		select {
		case res := <-results:
			if res.setupErr != nil {
				t.Errorf("stream %s setup: %v", res.nonce, res.setupErr)
				continue
			}
			if res.err == nil {
				t.Errorf("stream %s: revoked stream ended with a clean EOF; truncation must be visible to the client", res.nonce)
			}
			// Every event belongs to this stream; the last one may be cut.
			lines := strings.Split(res.rest, "\n")
			for j, line := range lines {
				want := "event:pre:" + res.nonce
				if line != want && (j != len(lines)-1 || !strings.HasPrefix(want, line)) {
					t.Errorf("stream %s: unexpected event %q", res.nonce, line)
					break
				}
			}
			if res.elapsed > promptBound {
				t.Errorf("stream %s: took %v to close after revoke", res.nonce, res.elapsed)
			}
		case <-timer.C:
			t.Fatalf("revoked streams did not all close within %v", promptBound)
		}
	}
	if got := waitN(upstreamCancelled, n, promptBound); got != n {
		t.Errorf("upstream saw %d/%d cancelled requests after revoke", got, n)
	}
	if got := upstreamHits.Load(); got != hitsBefore {
		t.Errorf("upstream received %d requests after revoke", got-hitsBefore)
	}
}

// TestConcurrencySameTokenNoCrossTalk sends many concurrent requests on one
// token, interleaved with requests on a token revoked up front and on a
// token revoked mid-run. Every response on the live token must carry
// exactly its own per-request nonce; the revoked-up-front token must never
// reach upstream; and no request issued after the mid-run Revoke returned
// may succeed or reach upstream.
func TestConcurrencySameTokenNoCrossTalk(t *testing.T) {
	const (
		secretLive    = "alice-live-secret"
		secretRevoked = "alice-revoked-secret"
		secretMidRun  = "alice-midrun-secret"
	)
	tokLive, tokRevoked, tokMidRun := concToken(1), concToken(2), concToken(3)
	workers := concSize(16, 4)
	perWorker := concSize(64, 12)

	var (
		revokedHits atomic.Int32
		midRunSeen  sync.Map // nonce -> struct{}
	)
	expectedBody := func(grant, nonce string) string {
		return strings.Repeat(grant+":"+nonce+";", 40)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("n")
		var grant string
		switch r.Header.Get("Authorization") {
		case "Bearer " + secretLive:
			grant = "live"
		case "Bearer " + secretRevoked:
			revokedHits.Add(1)
			grant = "revoked"
		case "Bearer " + secretMidRun:
			midRunSeen.Store(nonce, struct{}{})
			grant = "midrun"
		default:
			http.Error(w, "bad credential", http.StatusUnauthorized)
			return
		}
		w.Header().Set("X-Nonce", nonce)
		w.WriteHeader(http.StatusOK)
		// Emit the body in uneven flushed pieces so responses interleave on
		// the wire with other in-flight requests.
		body := expectedBody(grant, nonce)
		rc := http.NewResponseController(w)
		for len(body) > 0 {
			k := min(len(body), 13+len(nonce)*7)
			_, _ = io.WriteString(w, body[:k])
			_ = rc.Flush()
			body = body[k:]
		}
	})
	f := newConcFixture(t, true, mux)
	f.grant(tokLive, secretLive)
	f.grant(tokRevoked, secretRevoked)
	f.grant(tokMidRun, secretMidRun)
	f.auth.Revoke(tokRevoked)

	var (
		completed      atomic.Int32
		revokeTrigger  = make(chan struct{})
		triggerOnce    sync.Once
		midRunRevoked  = make(chan struct{})
		midRunRevokedB atomic.Bool
		postRevoke     sync.Map // nonce -> struct{}, mid-run requests issued after Revoke returned
		liveOK         atomic.Int32
		wg             sync.WaitGroup
	)
	total := workers * perWorker
	for w := range workers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range perWorker {
				// The last third of each worker's requests waits for the
				// mid-run revocation, so post-revoke requests always exist.
				if i == 2*perWorker/3 {
					<-midRunRevoked
				}
				nonce := fmt.Sprintf("w%d-r%d", w, i)
				var tok string
				switch i % 4 {
				case 0, 1:
					tok = tokLive
				case 2:
					tok = tokRevoked
				case 3:
					tok = tokMidRun
				}
				after := midRunRevokedB.Load()
				if tok == tokMidRun && after {
					postRevoke.Store(nonce, struct{}{})
				}
				resp, err := f.front.Client().Do(f.newRequest(context.Background(), tok, "/echo?n="+nonce))
				if err != nil {
					t.Errorf("%s: %v", nonce, err)
					continue
				}
				body, readErr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()

				switch {
				case tok == tokLive:
					if resp.StatusCode != http.StatusOK || readErr != nil ||
						resp.Header.Get("X-Nonce") != nonce || string(body) != expectedBody("live", nonce) {
						t.Errorf("%s: live token got status=%d nonce=%q err=%v body=%.60q",
							nonce, resp.StatusCode, resp.Header.Get("X-Nonce"), readErr, body)
					} else {
						liveOK.Add(1)
					}
				case tok == tokRevoked || after:
					if resp.StatusCode != http.StatusUnauthorized {
						t.Errorf("%s: revoked token got status=%d", nonce, resp.StatusCode)
					}
				default:
					// Mid-run token racing the revocation: either it fully
					// succeeds with its own body, or it is refused, or the
					// body is cut short with an error and is a prefix of its
					// own body. A clean 200 with a wrong or short body, or
					// any other stream's bytes, is never acceptable.
					switch resp.StatusCode {
					case http.StatusOK:
						want := expectedBody("midrun", nonce)
						if readErr == nil && (resp.Header.Get("X-Nonce") != nonce || string(body) != want) {
							t.Errorf("%s: racing request got clean 200 with wrong body nonce=%q body=%.60q",
								nonce, resp.Header.Get("X-Nonce"), body)
						}
						if readErr != nil && (resp.Header.Get("X-Nonce") != nonce || !strings.HasPrefix(want, string(body))) {
							t.Errorf("%s: racing request got cut-short 200 with foreign content nonce=%q body=%.60q",
								nonce, resp.Header.Get("X-Nonce"), body)
						}
					case http.StatusUnauthorized, http.StatusForbidden:
					default:
						t.Errorf("%s: racing request got status=%d", nonce, resp.StatusCode)
					}
				}
				if int(completed.Add(1)) >= total/3 {
					triggerOnce.Do(func() { close(revokeTrigger) })
				}
			}
		}()
	}
	<-revokeTrigger
	f.auth.Revoke(tokMidRun)
	midRunRevokedB.Store(true)
	close(midRunRevoked)
	wg.Wait()

	if got, want := int(liveOK.Load()), workers*((perWorker+3)/4+(perWorker+2)/4); got != want {
		t.Errorf("live token: %d/%d requests succeeded", got, want)
	}
	if n := revokedHits.Load(); n != 0 {
		t.Errorf("revoked token reached upstream %d times", n)
	}
	var postCount int
	postRevoke.Range(func(k, _ any) bool {
		postCount++
		if _, hit := midRunSeen.Load(k); hit {
			t.Errorf("%s: request issued after Revoke returned reached upstream", k)
		}
		return true
	})
	if postCount == 0 {
		t.Errorf("no mid-run request was issued after revocation; test did not exercise the invariant")
	}
}

// TestStreamAbortsOnUpstreamTruncation checks that an upstream body cut
// short mid-stream is surfaced to the client as an error. The proxy
// re-frames bodies with chunked encoding, so ending the handler normally
// would hand the client a clean, complete-looking response.
func TestStreamAbortsOnUpstreamTruncation(t *testing.T) {
	for _, h2Front := range []bool{false, true} {
		for _, h2 := range []bool{false, true} {
			t.Run(fmt.Sprintf("h2front=%v/h2=%v", h2Front, h2), func(t *testing.T) {
				tok := concToken(1)
				f := newConcFixtureFront(t, h2, h2Front, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
					w.Header().Set("Content-Length", "1000")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, "partial")
				}))
				f.grant(tok, "alice-truncation-secret")
				resp, err := f.front.Client().Do(f.newRequest(context.Background(), tok, "/short"))
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				body, err := io.ReadAll(resp.Body)
				if resp.StatusCode != http.StatusOK || (resp.ProtoMajor == 2) != h2Front {
					t.Fatalf("got %s %d, want 200", resp.Proto, resp.StatusCode)
				}
				if err == nil {
					t.Fatalf("truncated upstream body %q ended cleanly at the client", body)
				}
				if !strings.HasPrefix("partial", string(body)) {
					t.Fatalf("truncated body %q is not a prefix of what upstream sent", body)
				}
			})
		}
	}
}

// Upload sizes for tests that stall a client's upload mid-stream.
const (
	stalledSent      = 40 << 10
	stalledForwarded = stalledSent
	// Far more than is ever sent, and more than net/http's HTTP/1 server
	// would try to drain before writing a response.
	stalledDeclared = 1 << 20
)

// TestConcurrencyRevokeDuringStalledUpload streams request bodies larger than
// the pre-scan window and then stalls them mid-upload, so the transport is
// blocked reading the client's body when the grant is revoked. Every client
// must get its answer promptly, and every upstream request must end, without
// the client sending another byte.
func TestConcurrencyRevokeDuringStalledUpload(t *testing.T) {
	t.Parallel()
	for _, h2Front := range []bool{false, true} {
		for _, h2Upstream := range []bool{false, true} {
			t.Run(fmt.Sprintf("h2front=%v/h2=%v", h2Front, h2Upstream), func(t *testing.T) {
				// A net/http HTTP/1 server (the front, or upstream) spends
				// ~0.5s in its RST-avoidance delay when it closes a
				// connection whose upload was cut short, and the fixture's
				// cleanup waits for it; run the cases side by side (and,
				// via the t.Parallel above, alongside the other
				// stalled-upload tests).
				t.Parallel()
				testRevokeDuringStalledUpload(t, h2Upstream, h2Front)
			})
		}
	}
}

func testRevokeDuringStalledUpload(t *testing.T, h2Upstream, h2Front bool) {
	tok := concToken(1)
	n := concSize(8, 2)
	var upstreamErrs atomic.Int32
	upstreamReceived := make(chan struct{}, n)
	upstreamEnded := make(chan struct{}, n)
	stop := make(chan struct{})
	defer close(stop) // unblocks upstream handlers if the test fails early
	f := newConcFixtureFront(t, h2Upstream, h2Front, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { upstreamEnded <- struct{}{} }()
		if _, err := io.ReadFull(r.Body, make([]byte, stalledForwarded)); err != nil {
			upstreamErrs.Add(1)
		}
		upstreamReceived <- struct{}{}
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	f.grant(tok, "alice-upload-secret")

	type outcome struct {
		status int
		err    error
	}
	var (
		revokeStart time.Time
		outcomes    = make(chan outcome, n)
		writers     []*io.PipeWriter
	)
	defer func() {
		for _, pw := range writers {
			_ = pw.Close()
		}
	}()
	for range n {
		pr, pw := io.Pipe()
		writers = append(writers, pw)
		go func() { _, _ = pw.Write(bytes.Repeat([]byte("u"), stalledSent)) }() // then stall
		req, err := http.NewRequest(http.MethodPost, f.front.URL+"/fwd/https/"+f.hostPort+"/upload", pr)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		go func() {
			resp, err := f.front.Client().Do(req)
			if err != nil {
				outcomes <- outcome{err: err}
				return
			}
			_ = resp.Body.Close()
			if (resp.ProtoMajor == 2) != h2Front {
				err = fmt.Errorf("front answered over %s", resp.Proto)
			}
			outcomes <- outcome{status: resp.StatusCode, err: err}
		}()
	}
	if got := waitN(upstreamReceived, n, 5*time.Second); got != n {
		t.Fatalf("only %d/%d uploads reached upstream", got, n)
	}
	if e := upstreamErrs.Load(); e != 0 {
		t.Fatalf("upstream failed to read the forwarded body %d times", e)
	}
	revokeStart = time.Now()
	f.auth.Revoke(tok)

	timer := time.NewTimer(promptBound)
	defer timer.Stop()
	for range n {
		select {
		case o := <-outcomes:
			// The client gets the refusal, or (HTTP/1 front) its upload
			// fails as the connection is closed under it.
			if o.err == nil && o.status != http.StatusForbidden {
				t.Errorf("stalled upload answered %d after revoke, want 403", o.status)
			}
			if o.err != nil && h2Front {
				t.Errorf("stalled upload over HTTP/2: %v, want 403", o.err)
			}
		case <-timer.C:
			t.Fatalf("stalled uploads not answered within %v of revoke", promptBound)
		}
	}
	if got := waitN(upstreamEnded, n, promptBound); got != n {
		t.Errorf("upstream saw %d/%d requests end after revoke", got, n)
	}
	if el := time.Since(revokeStart); el > promptBound {
		t.Errorf("teardown took %v", el)
	}
}

// stalledUploads starts POSTs through a fixture's front server that declare
// stalledDeclared bytes, send stalledSent, then trickle one byte every 2ms
// until the response headers arrive (an HTTP/1 front can only write them
// between two reads of the body) and then stop sending, leaving the upload
// open. Connections are closed at test cleanup.
type stalledUploads struct {
	f       *concFixture
	h2Front bool
	mu      sync.Mutex
	closers []io.Closer
}

func newStalledUploads(t *testing.T, f *concFixture, h2Front bool) *stalledUploads {
	u := &stalledUploads{f: f, h2Front: h2Front}
	t.Cleanup(func() {
		u.mu.Lock()
		defer u.mu.Unlock()
		for _, c := range u.closers {
			_ = c.Close()
		}
	})
	return u
}

func (u *stalledUploads) track(c io.Closer) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.closers = append(u.closers, c)
}

func trickleUpload(w io.Writer, headers <-chan struct{}) {
	if _, err := w.Write(bytes.Repeat([]byte("u"), stalledSent)); err != nil {
		return
	}
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-headers:
			return
		case <-tick.C:
		}
		if _, err := w.Write([]byte("u")); err != nil {
			return
		}
	}
}

// start begins one upload on tok and returns its response once the headers
// have arrived; from then on the client sends nothing more.
func (u *stalledUploads) start(tok, pathQuery string) (*http.Response, error) {
	f := u.f
	headers := make(chan struct{})
	defer close(headers)
	if u.h2Front {
		pr, pw := io.Pipe()
		u.track(pw)
		go trickleUpload(pw, headers)
		req, err := http.NewRequest(http.MethodPost, f.front.URL+"/fwd/https/"+f.hostPort+pathQuery, pr)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		req.ContentLength = stalledDeclared
		resp, err := f.front.Client().Do(req)
		if err == nil && resp.ProtoMajor != 2 {
			_ = resp.Body.Close()
			return nil, fmt.Errorf("front answered over %s, want HTTP/2", resp.Proto)
		}
		return resp, err
	}
	// net/http's client buffers a fixed-length body, so drive the HTTP/1
	// front by hand to get the trickle onto the wire.
	c, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), 5*time.Second)
	if err != nil {
		return nil, err
	}
	u.track(c)
	_, err = fmt.Fprintf(c, "POST /fwd/https/%s%s HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n",
		f.hostPort, pathQuery, tok, stalledDeclared)
	if err != nil {
		return nil, err
	}
	go trickleUpload(c, headers)
	return http.ReadResponse(bufio.NewReader(c), nil)
}

// TestConcurrencyRevokeMidResponseUpload revokes a grant while its responses
// are already streaming to HTTP/2 clients and the clients' uploads are still
// open but stalled (full-duplex streaming is supported on HTTP/2 fronts;
// HTTP/1.x fronts are half-duplex). Every response body must end with an error
// within promptBound of the revoke, and every upstream request must end,
// without the client sending another byte.
func TestConcurrencyRevokeMidResponseUpload(t *testing.T) {
	t.Parallel()
	for _, h2Upstream := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2front=true/h2=%v", h2Upstream), func(t *testing.T) {
			t.Parallel()
			testRevokeMidResponseUpload(t, h2Upstream, true)
		})
	}
}

func testRevokeMidResponseUpload(t *testing.T, h2Upstream, h2Front bool) {
	tok := concToken(1)
	n := concSize(8, 2)
	var upstreamErrs atomic.Int32
	upstreamEnded := make(chan struct{}, n)
	stop := make(chan struct{})
	defer close(stop) // unblocks upstream handlers if the test fails early
	f := newConcFixtureFront(t, h2Upstream, h2Front, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { upstreamEnded <- struct{}{} }()
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex()
		if _, err := io.ReadFull(r.Body, make([]byte, stalledForwarded)); err != nil {
			upstreamErrs.Add(1)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "pre\n")
		_ = rc.Flush()
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
		case <-stop:
		}
	}))
	f.grant(tok, "alice-duplex-secret")
	uploads := newStalledUploads(t, f, h2Front)

	type result struct {
		rest    []byte
		err     error
		elapsed time.Duration
	}
	var (
		revokeStart time.Time
		revoking    = make(chan struct{})
		ready       = make(chan error, n)
		results     = make(chan result, n)
	)
	for range n {
		go func() {
			resp, err := uploads.start(tok, "/upload")
			if err != nil {
				ready <- err
				return
			}
			defer resp.Body.Close()
			br := bufio.NewReader(resp.Body)
			line, err := br.ReadString('\n')
			if resp.StatusCode != http.StatusOK || line != "pre\n" || err != nil {
				ready <- fmt.Errorf("status=%d line=%q err=%v", resp.StatusCode, line, err)
				return
			}
			ready <- nil
			<-revoking
			var res result
			res.rest, res.err = io.ReadAll(br)
			res.elapsed = time.Since(revokeStart)
			results <- res
		}()
	}
	setup := time.NewTimer(5 * time.Second)
	defer setup.Stop()
	for range n {
		select {
		case err := <-ready:
			if err != nil {
				t.Fatalf("response did not start while uploading: %v", err)
			}
		case <-setup.C:
			t.Fatalf("responses did not start while uploading")
		}
	}
	revokeStart = time.Now()
	close(revoking)
	f.auth.Revoke(tok)

	timer := time.NewTimer(promptBound + time.Second)
	defer timer.Stop()
	for range n {
		select {
		case res := <-results:
			switch {
			case res.err == nil:
				t.Errorf("response stream ended cleanly after revoke (rest %q)", res.rest)
			case len(res.rest) != 0:
				t.Errorf("response carried %q after revoke", res.rest)
			case res.elapsed > promptBound:
				t.Errorf("response took %v to end after revoke", res.elapsed)
			}
		case <-timer.C:
			t.Fatalf("response streams not ended within %v of revoke (handler hung)", promptBound)
		}
	}
	if got := waitN(upstreamEnded, n, promptBound); got != n {
		t.Errorf("upstream saw %d/%d requests end after revoke", got, n)
	}
	if e := upstreamErrs.Load(); e != 0 {
		t.Errorf("upstream failed to read the forwarded body %d times", e)
	}
}

// TestConcurrencyResponseEndsWhileUploadStalled has upstream finish its
// response while the clients' uploads are still open and stalled. Upstream
// has said everything it will say, so each client must receive its own
// complete body and a clean end of response promptly, without sending
// another byte.
func TestConcurrencyResponseEndsWhileUploadStalled(t *testing.T) {
	t.Parallel()
	for _, h2Front := range []bool{false, true} {
		for _, h2Upstream := range []bool{false, true} {
			t.Run(fmt.Sprintf("h2front=%v/h2=%v", h2Front, h2Upstream), func(t *testing.T) {
				t.Parallel()
				testResponseEndsWhileUploadStalled(t, h2Upstream, h2Front)
			})
		}
	}
}

func testResponseEndsWhileUploadStalled(t *testing.T, h2Upstream, h2Front bool) {
	tok := concToken(1)
	n := concSize(8, 2)
	var upstreamErrs atomic.Int32
	f := newConcFixtureFront(t, h2Upstream, h2Front, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).EnableFullDuplex()
		if _, err := io.ReadFull(r.Body, make([]byte, stalledForwarded)); err != nil {
			upstreamErrs.Add(1)
			return
		}
		_, _ = io.WriteString(w, "done:"+r.URL.Query().Get("n")+"\n")
	}))
	f.grant(tok, "alice-early-secret")
	uploads := newStalledUploads(t, f, h2Front)

	errs := make(chan error, n)
	for i := range n {
		go func() {
			nonce := fmt.Sprintf("u%d", i)
			resp, err := uploads.start(tok, "/upload?n="+nonce)
			if err != nil {
				errs <- err
				return
			}
			defer resp.Body.Close()
			body, err := io.ReadAll(resp.Body)
			if want := "done:" + nonce + "\n"; resp.StatusCode != http.StatusOK || string(body) != want || err != nil {
				err = fmt.Errorf("%s: status=%d body=%q err=%v, want 200 %q", nonce, resp.StatusCode, body, err, want)
			}
			errs <- err
		}()
	}
	timer := time.NewTimer(promptBound + 2*time.Second)
	defer timer.Stop()
	for range n {
		select {
		case err := <-errs:
			if err != nil {
				t.Error(err)
			}
		case <-timer.C:
			t.Fatalf("responses never ended while the uploads were stalled (handler hung)")
		}
	}
	if e := upstreamErrs.Load(); e != 0 {
		t.Errorf("upstream failed to read the forwarded body %d times", e)
	}
}

// TestEarly4xxUpstreamWithStalledClientUpload verifies that a stalled request
// read cannot delay the error response when the origin closes the connection,
// its transport stops reading the body, or the front supports full duplex.
func TestEarly4xxUpstreamWithStalledClientUpload(t *testing.T) {
	t.Parallel()
	for _, h2Front := range []bool{false, true} {
		for _, h2Upstream := range []bool{false, true} {
			t.Run(fmt.Sprintf("h2front=%v/h2upstream=%v", h2Front, h2Upstream), func(t *testing.T) {
				t.Parallel()
				const firstBytes = 16
				tok := concToken(1)
				f := newConcFixtureFront(t, h2Upstream, h2Front, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_ = http.NewResponseController(w).EnableFullDuplex()
					var buf [firstBytes]byte
					if _, err := io.ReadFull(r.Body, buf[:]); err != nil {
						return
					}
					if r.ProtoMajor == 1 {
						w.Header().Set("Connection", "close")
					}
					w.Header().Set("Content-Type", "text/plain")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = io.WriteString(w, "rejected early\n")
				}))
				f.grant(tok, "early-4xx-secret")

				type result struct {
					status int
					body   string
					close  bool
					err    error
				}
				resCh := make(chan result, 1)

				if h2Front {
					pr, pw := io.Pipe()
					defer pw.Close()
					go func() {
						_, _ = pw.Write(bytes.Repeat([]byte("x"), firstBytes))
						// Stall completely without writing more or closing pw.
					}()
					go func() {
						req, err := http.NewRequest(http.MethodPost, f.front.URL+"/fwd/https/"+f.hostPort+"/upload", pr)
						if err != nil {
							resCh <- result{err: err}
							return
						}
						req.Header.Set("Authorization", "Bearer "+tok)
						req.ContentLength = stalledDeclared
						resp, err := f.front.Client().Do(req)
						if err != nil {
							resCh <- result{err: err}
							return
						}
						defer resp.Body.Close()
						body, err := io.ReadAll(resp.Body)
						resCh <- result{status: resp.StatusCode, body: string(body), close: resp.Close, err: err}
					}()
				} else {
					c, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), 5*time.Second)
					if err != nil {
						t.Fatalf("dial front: %v", err)
					}
					defer c.Close()
					_, err = fmt.Fprintf(c,
						"POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n%s",
						f.hostPort, tok, stalledDeclared, strings.Repeat("x", firstBytes))
					if err != nil {
						t.Fatalf("write partial request: %v", err)
					}
					go func() {
						resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodPost})
						if err != nil {
							resCh <- result{err: err}
							return
						}
						defer resp.Body.Close()
						body, err := io.ReadAll(resp.Body)
						resCh <- result{status: resp.StatusCode, body: string(body), close: resp.Close, err: err}
					}()
				}

				select {
				case res := <-resCh:
					if res.err != nil || res.status != http.StatusBadRequest || res.body != "rejected early\n" {
						t.Fatalf("got status=%d body=%q err=%v, want 400 %q", res.status, res.body, res.err, "rejected early\n")
					}
					if res.close == h2Front {
						t.Fatalf("response Close=%v, want %v", res.close, !h2Front)
					}
				case <-time.After(promptBound + 2*time.Second):
					t.Fatal("early 4xx response stalled while client upload was blocked")
				}
			})
		}
	}
}

type failingIPResolver struct{ err error }

func (r failingIPResolver) LookupIPAddr(context.Context, string) ([]net.IPAddr, error) {
	return nil, r.err
}

// readFinalHTTP1Response reads an HTTP/1.1 response, skipping any interim 100
// Continue status line sent before the final response.
func readFinalHTTP1Response(br *bufio.Reader, method string) (*http.Response, bool, error) {
	sawContinue := false
	for {
		resp, err := http.ReadResponse(br, &http.Request{Method: method})
		if err != nil {
			return nil, sawContinue, err
		}
		if resp.StatusCode == http.StatusContinue {
			sawContinue = true
			continue
		}
		return resp, sawContinue, nil
	}
}

// TestUpstreamDialFailureWithStalledClientUpload verifies that an upstream DNS
// or connect failure delivers HTTP 502 promptly even when an HTTP/1.1 client
// has an unfinished, stalled upload body.
func TestUpstreamDialFailureWithStalledClientUpload(t *testing.T) {
	t.Parallel()
	tok := concToken(1)

	// Grab an unreachable local port for connect-refused testing.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	closedAddr := ln.Addr().String()
	_ = ln.Close()

	// Create a valid self-signed CA so safeDialContext allows loopback for the
	// connect-refused case (DNS failure rejects before dialing an IP).
	_, _, caPEM := startTLSServerWithCA(t, http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))

	for _, tc := range []struct {
		name     string
		hostPort string
		resolver IPResolver
		ca       string
		headers  string
	}{
		{
			name:     "dns_failure/content_length",
			hostPort: "nonexistent.invalid",
			resolver: failingIPResolver{err: errors.New("dns lookup failed")},
			headers:  "Content-Length: 1024\r\n\r\n" + strings.Repeat("x", 16),
		},
		{
			name:     "dns_failure/chunked",
			hostPort: "nonexistent.invalid",
			resolver: failingIPResolver{err: errors.New("dns lookup failed")},
			headers:  "Transfer-Encoding: chunked\r\n\r\n4\r\npart\r\n",
		},
		{
			name:     "connect_failure/content_length",
			hostPort: closedAddr,
			ca:       caPEM,
			headers:  "Content-Length: 1024\r\n\r\n" + strings.Repeat("x", 16),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			auth := newRevocableAuth()
			auth.add(tok, credservice.TokenAuthResult{
				SessionID:   "sess-dial-fail",
				GrantID:     "grant-dial-fail",
				SecretName:  "test-api",
				Destination: "https://" + tc.hostPort,
				SecretValue: secret.New("secret"),
				Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
				UpstreamCA:  tc.ca,
			})
			var opts []Option
			if tc.resolver != nil {
				opts = append(opts, WithResolver(tc.resolver))
			}
			proxy := NewHandler(auth, nil, opts...)
			front := httptest.NewServer(enrolled.WithTLSPeer(proxy))
			defer func() {
				front.Close()
				proxy.CloseIdleConnections()
			}()

			c, err := net.DialTimeout("tcp", strings.TrimPrefix(front.URL, "http://"), 5*time.Second)
			if err != nil {
				t.Fatalf("dial front: %v", err)
			}
			defer c.Close()

			_, err = fmt.Fprintf(c,
				"POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\n%s",
				tc.hostPort, tok, tc.headers)
			if err != nil {
				t.Fatalf("write partial request: %v", err)
			}

			type result struct {
				status int
				eofErr error
				err    error
			}
			resCh := make(chan result, 1)
			go func() {
				br := bufio.NewReader(c)
				resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
				if err != nil {
					resCh <- result{err: err}
					return
				}
				_, rerr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if rerr != nil {
					resCh <- result{err: rerr}
					return
				}
				_, eofErr := br.ReadByte()
				resCh <- result{status: resp.StatusCode, eofErr: eofErr}
			}()

			select {
			case res := <-resCh:
				if res.err != nil {
					t.Fatalf("read response: %v", res.err)
				}
				if res.status != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502", res.status)
				}
				if !errors.Is(res.eofErr, io.EOF) {
					t.Fatalf("post-502 read err = %v, want io.EOF (connection closed promptly)", res.eofErr)
				}
			case <-time.After(promptBound + 2*time.Second):
				t.Fatal("502 response stalled while HTTP/1.1 client upload was unfinished")
			}
		})
	}
}

// TestUpstreamDialFailureWithExpectContinue verifies that an upstream DNS or
// connect failure on an HTTP/1.1 Expect: 100-continue request delivers 502 and
// closes the connection promptly without waiting for the unsent body.
func TestUpstreamDialFailureWithExpectContinue(t *testing.T) {
	t.Parallel()
	tok := concToken(2)

	for _, tc := range []struct {
		name    string
		headers string
	}{
		{name: "content_length", headers: "Expect: 100-continue\r\nContent-Length: 1024\r\n\r\n"},
		{name: "chunked", headers: "Expect: 100-continue\r\nTransfer-Encoding: chunked\r\n\r\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			auth := newRevocableAuth()
			auth.add(tok, credservice.TokenAuthResult{
				SessionID:   "sess-expect-dial",
				GrantID:     "grant-expect-dial",
				SecretName:  "test-api",
				Destination: "https://nonexistent.invalid",
				SecretValue: secret.New("secret"),
				Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			})
			proxy := NewHandler(auth, nil, WithResolver(failingIPResolver{err: errors.New("dns lookup failed")}))
			front := httptest.NewServer(enrolled.WithTLSPeer(proxy))
			defer func() {
				front.Close()
				proxy.CloseIdleConnections()
			}()

			c, err := net.DialTimeout("tcp", strings.TrimPrefix(front.URL, "http://"), 5*time.Second)
			if err != nil {
				t.Fatalf("dial front: %v", err)
			}
			defer c.Close()

			_, err = fmt.Fprintf(c,
				"POST /fwd/https/nonexistent.invalid/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\n%s",
				tok, tc.headers)
			if err != nil {
				t.Fatalf("write request headers: %v", err)
			}

			type result struct {
				status      int
				sawContinue bool
				eofErr      error
				err         error
			}
			resCh := make(chan result, 1)
			go func() {
				br := bufio.NewReader(c)
				resp, sawCont, err := readFinalHTTP1Response(br, http.MethodPost)
				if err != nil {
					resCh <- result{err: err}
					return
				}
				_, rerr := io.ReadAll(resp.Body)
				_ = resp.Body.Close()
				if rerr != nil {
					resCh <- result{err: rerr}
					return
				}
				// The server must finish the request and close the connection
				// without blocking in finishRequest draining the unsent body.
				_, eofErr := br.ReadByte()
				resCh <- result{status: resp.StatusCode, sawContinue: sawCont, eofErr: eofErr}
			}()

			select {
			case res := <-resCh:
				if res.err != nil {
					t.Fatalf("read response: %v", res.err)
				}
				if res.sawContinue {
					t.Fatal("received unexpected 100 Continue on upstream dial failure")
				}
				if res.status != http.StatusBadGateway {
					t.Fatalf("status = %d, want 502", res.status)
				}
				if !errors.Is(res.eofErr, io.EOF) {
					t.Fatalf("post-502 read err = %v, want io.EOF (finishRequest stalled draining body)", res.eofErr)
				}
			case <-time.After(promptBound + 2*time.Second):
				t.Fatal("502 response or connection close stalled on Expect: 100-continue dial failure")
			}
		})
	}
}

// TestEarly4xxUpstreamWithExpectContinue verifies that when an HTTP/1.1 client
// sends Expect: 100-continue, the final 4xx can flush once the outbound body
// ends. The HTTP/2 transport cuts the upload short, while the HTTP/1.1 client
// must finish sending when the upstream transport keeps reading.
func TestEarly4xxUpstreamWithExpectContinue(t *testing.T) {
	t.Parallel()
	for _, h2Upstream := range []bool{false, true} {
		for _, sendPartial := range []bool{false, true} {
			t.Run(fmt.Sprintf("h2upstream=%v/partial=%v", h2Upstream, sendPartial), func(t *testing.T) {
				t.Parallel()
				const firstBytes = 16
				tok := concToken(1)
				f := newConcFixtureFront(t, h2Upstream, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					_ = http.NewResponseController(w).EnableFullDuplex()
					if sendPartial {
						var buf [firstBytes]byte
						if _, err := io.ReadFull(r.Body, buf[:]); err != nil {
							return
						}
					}
					w.Header().Set("Content-Type", "text/plain")
					w.WriteHeader(http.StatusBadRequest)
					_, _ = io.WriteString(w, "rejected early\n")
				}))
				f.grant(tok, "early-4xx-expect-secret")

				c, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), 5*time.Second)
				if err != nil {
					t.Fatalf("dial front: %v", err)
				}
				defer c.Close()

				bodySize := stalledDeclared
				if !h2Upstream {
					bodySize = firstBytes
				}
				_, err = fmt.Fprintf(c,
					"POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nExpect: 100-continue\r\nContent-Length: %d\r\n\r\n",
					f.hostPort, tok, bodySize)
				if err != nil {
					t.Fatalf("write headers: %v", err)
				}

				type result struct {
					status int
					body   string
					err    error
				}
				resCh := make(chan result, 1)
				go func() {
					br := bufio.NewReader(c)
					for {
						resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
						if err != nil {
							resCh <- result{err: err}
							return
						}
						if resp.StatusCode == http.StatusContinue {
							if sendPartial || !h2Upstream {
								if _, werr := io.WriteString(c, strings.Repeat("x", firstBytes)); werr != nil {
									resCh <- result{err: werr}
									return
								}
							}
							continue
						}
						defer resp.Body.Close()
						body, rerr := io.ReadAll(resp.Body)
						resCh <- result{status: resp.StatusCode, body: string(body), err: rerr}
						return
					}
				}()

				select {
				case res := <-resCh:
					if res.err != nil || res.status != http.StatusBadRequest || res.body != "rejected early\n" {
						t.Fatalf("got status=%d body=%q err=%v, want 400 %q", res.status, res.body, res.err, "rejected early\n")
					}
				case <-time.After(promptBound + 2*time.Second):
					t.Fatal("early 4xx response with Expect: 100-continue deadlocked while client upload was stalled")
				}
			})
		}
	}
}

// grantUntil is grant with a fixed expiry: the watcher ends streams and
// upgrades at exp, and the authorizer refuses the token from then on.
func (f *concFixture) grantUntil(tok, secret string, exp time.Time) {
	f.grant(tok, secret)
	f.auth.mu.Lock()
	defer f.auth.mu.Unlock()
	f.auth.grants[tok].res.ExpiresAt = exp
}

// TestConcurrencyExpiryEndsStreamsAndUpgrades holds streaming responses and
// upgraded connections on a grant with a short lifetime and checks that the
// grant's expiry (with no revocation) ends every one of them through the
// real proxy: each stream ends with an error and each upgraded connection
// is closed on both sides, no earlier than the expiry and within
// promptBound of it, and the token is refused afterwards.
func TestConcurrencyExpiryEndsStreamsAndUpgrades(t *testing.T) {
	// The lifetime must outlast setup. If a slow machine lets the grant
	// expire first, retry with a longer one rather than assert on it.
	lifetime := time.Duration(concSize(300, 150)) * time.Millisecond
	for attempt := 1; ; attempt++ {
		if testExpiryEndsStreamsAndUpgrades(t, lifetime) {
			return
		}
		if attempt == 3 {
			t.Fatalf("setup did not finish within a %v grant lifetime", lifetime)
		}
		lifetime *= 2
	}
}

// testExpiryEndsStreamsAndUpgrades reports false, without failing, when
// setup did not finish before the grant expired.
func testExpiryEndsStreamsAndUpgrades(t *testing.T, lifetime time.Duration) bool {
	tok := concToken(1)
	n := concSize(8, 2)
	stop := make(chan struct{})
	defer close(stop)
	upstreamEnded := make(chan string, 2*n)
	mux := http.NewServeMux()
	mux.HandleFunc("/ws", echoUpgradeHandler(upstreamEnded))
	mux.HandleFunc("/stream", func(w http.ResponseWriter, r *http.Request) {
		nonce := r.URL.Query().Get("n")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		_, _ = io.WriteString(w, "first:"+nonce+"\n")
		_ = rc.Flush()
		tick := time.NewTicker(2 * time.Millisecond) // pacing only
		defer tick.Stop()
		for {
			select {
			case <-r.Context().Done():
				upstreamEnded <- nonce
				return
			case <-stop:
				return
			case <-tick.C:
			}
			_, _ = io.WriteString(w, "event:"+nonce+"\n")
			_ = rc.Flush()
		}
	})
	f := newConcFixture(t, true, mux)
	expiresAt := time.Now().Add(lifetime)
	f.grantUntil(tok, "alice-expiring-secret", expiresAt)

	type result struct {
		kind, nonce string
		setupErr    error
		rest        string
		err         error
		at          time.Time
	}
	var (
		setup   sync.WaitGroup
		results = make(chan result, 2*n)
		conns   = make(chan net.Conn, n)
	)
	defer func() {
		close(conns)
		for c := range conns {
			_ = c.Close()
		}
	}()
	for i := range n {
		setup.Add(2)
		go func() {
			res := result{kind: "stream", nonce: fmt.Sprintf("s%d.", i)}
			defer func() { results <- res }()
			var once sync.Once
			ready := func() { once.Do(setup.Done) }
			defer ready()
			resp, err := f.front.Client().Do(f.newRequest(context.Background(), tok, "/stream?n="+res.nonce))
			if err != nil {
				res.setupErr = err
				return
			}
			defer resp.Body.Close()
			br := bufio.NewReader(resp.Body)
			line, err := br.ReadString('\n')
			if resp.StatusCode != http.StatusOK || err != nil || line != "first:"+res.nonce+"\n" {
				res.setupErr = fmt.Errorf("status=%d line=%q err=%v", resp.StatusCode, line, err)
				return
			}
			ready()
			rest, err := io.ReadAll(br)
			res.rest, res.err, res.at = string(rest), err, time.Now()
		}()
		go func() {
			res := result{kind: "upgrade", nonce: fmt.Sprintf("u%d", i)}
			defer func() { results <- res }()
			var once sync.Once
			ready := func() { once.Do(setup.Done) }
			defer ready()
			c, br, err := f.dialUpgrade(tok, "/ws?n="+res.nonce)
			if err != nil {
				res.setupErr = err
				return
			}
			conns <- c
			msg := "hello-" + res.nonce + "|"
			if _, err := io.WriteString(c, testMaskedFrame(msg)); err != nil {
				res.setupErr = err
				return
			}
			if echo, err := readTestBinaryFrame(br); err != nil || string(echo) != msg {
				res.setupErr = fmt.Errorf("echo %q err=%v", echo, err)
				return
			}
			ready()
			_ = c.SetReadDeadline(expiresAt.Add(promptBound + time.Second))
			rest, err := io.ReadAll(br)
			// EOF (a nil error from ReadAll) or a reset: the proxy closed
			// it. A timeout means it was left open.
			if errors.Is(err, syscall.ECONNRESET) {
				err = nil
			}
			res.rest, res.err, res.at = string(rest), err, time.Now()
		}()
	}
	setup.Wait()
	setupLate := !time.Now().Before(expiresAt)

	var failures []string
	for range 2 * n {
		var res result
		select {
		case res = <-results:
		case <-time.After(time.Until(expiresAt) + promptBound + 2*time.Second):
			t.Fatalf("streams and upgrades not ended within %v of expiry", promptBound)
		}
		switch {
		case res.setupErr != nil:
			failures = append(failures, fmt.Sprintf("%s %s setup: %v", res.kind, res.nonce, res.setupErr))
		case res.kind == "stream" && res.err == nil:
			failures = append(failures, fmt.Sprintf("stream %s ended with a clean EOF at expiry", res.nonce))
		case res.kind == "upgrade" && res.err != nil:
			failures = append(failures, fmt.Sprintf("upgrade %s not closed at expiry: %v", res.nonce, res.err))
		case res.at.Before(expiresAt):
			failures = append(failures, fmt.Sprintf("%s %s ended %v before expiry", res.kind, res.nonce, expiresAt.Sub(res.at)))
		case res.at.Sub(expiresAt) > promptBound:
			failures = append(failures, fmt.Sprintf("%s %s ended %v after expiry", res.kind, res.nonce, res.at.Sub(expiresAt)))
		}
		if res.kind == "stream" && res.setupErr == nil {
			for _, line := range strings.Split(res.rest, "\n") {
				if want := "event:" + res.nonce; line != want && !strings.HasPrefix(want, line) {
					failures = append(failures, fmt.Sprintf("stream %s: foreign event %q", res.nonce, line))
					break
				}
			}
		}
		if res.kind == "upgrade" && res.setupErr == nil && res.rest != "" {
			failures = append(failures, fmt.Sprintf("upgrade %s: read %q after expiry", res.nonce, res.rest))
		}
	}
	if setupLate && len(failures) > 0 {
		t.Logf("grant expired during setup (lifetime %v); retrying", lifetime)
		return false
	}
	for _, msg := range failures {
		t.Error(msg)
	}
	if got := waitN(upstreamEnded, 2*n, promptBound); got != 2*n {
		t.Errorf("upstream saw %d/%d streams and upgrades end after expiry", got, 2*n)
	}
	resp, err := f.front.Client().Do(f.newRequest(context.Background(), tok, "/stream?n=after"))
	if err != nil {
		t.Fatalf("post-expiry request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Errorf("post-expiry request status = %d, want 401", resp.StatusCode)
	}
	return true
}

// Advance the disclosure clock without delivering watcher cancellation.
func TestBearerDeadlineStopsForwardingWithoutCancellation(t *testing.T) {
	for _, outcome := range []string{"response_headers", "stream_body", "upgrade"} {
		t.Run(outcome, func(t *testing.T) {
			start := time.Now()
			expires := start.Add(time.Hour)
			var expired atomic.Bool
			clock := func() time.Time {
				if expired.Load() {
					return expires
				}
				return start
			}
			gate := make(chan struct{})
			started := make(chan struct{})
			release := sync.OnceFunc(func() { close(gate) })
			upstream, origin, ca := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if outcome == "stream_body" {
					_, _ = io.WriteString(w, strings.Repeat("x", 256))
					_ = http.NewResponseController(w).Flush()
				}
				close(started)
				<-gate
				if outcome == "upgrade" {
					w.Header().Set("Connection", "Upgrade")
					w.Header().Set("Upgrade", "websocket")
					w.WriteHeader(http.StatusSwitchingProtocols)
					return
				}
				w.Header().Set("X-Too-Late", "late header")
				_, _ = io.WriteString(w, "late body")
			}))
			defer upstream.Close()

			token := concToken(90)
			grantDone := make(chan struct{})
			auth := &staticAuth{tokens: map[string]*credservice.TokenAuthResult{token: {
				SessionID: "session", GrantID: "grant", Destination: origin,
				SecretValue: secret.New("upstream-secret"), Inject: secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
				UpstreamCA: ca, Upgrade: true, ExpiresAt: expires, Done: grantDone,
			}}}
			h := NewHandler(auth, nil, WithClock(clock), WithRecheckInterval(time.Hour))
			defer h.CloseIdleConnections()
			gw := httptest.NewServer(enrolled.WithTLSPeer(h))
			defer gw.Close()
			defer release()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
				gw.URL+"/fwd/https/"+strings.TrimPrefix(origin, "https://")+"/echo", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+token)
			if outcome == "upgrade" {
				req.Header.Set("Connection", "Upgrade")
				req.Header.Set("Upgrade", "websocket")
			}
			client := gw.Client()
			client.Timeout = 5 * time.Second
			type result struct {
				resp *http.Response
				err  error
			}
			resultCh := make(chan result, 1)
			go func() {
				resp, err := client.Do(req)
				resultCh <- result{resp, err}
			}()
			var res result
			if outcome == "stream_body" {
				res = <-resultCh
				if res.err != nil || res.resp.StatusCode != http.StatusOK {
					t.Fatalf("start stream: %v", res.err)
				}
				var first [1]byte
				if _, err := io.ReadFull(res.resp.Body, first[:]); err != nil {
					t.Fatal(err)
				}
			} else {
				select {
				case <-started:
				case <-time.After(5 * time.Second):
					t.Fatal("forwarding did not reach upstream")
				}
			}
			expired.Store(true)
			release()
			if outcome != "stream_body" {
				res = <-resultCh
			}
			if res.err != nil {
				t.Fatal(res.err)
			}
			defer res.resp.Body.Close()
			body, err := io.ReadAll(res.resp.Body)
			if strings.Contains(string(body), "late body") || res.resp.Header.Get("X-Too-Late") != "" {
				t.Fatal("proxy disclosed bytes after the bearer deadline")
			}
			if outcome == "stream_body" && err == nil {
				t.Fatal("expired stream completed without interruption")
			}
			if outcome != "stream_body" && res.resp.StatusCode != http.StatusForbidden {
				t.Fatalf("late response status = %d, want 403", res.resp.StatusCode)
			}
		})
	}
}

func TestConfirmUseDenialIsAuditedBeforeDial(t *testing.T) {
	dialed := atomic.Bool{}
	upstream, origin, ca := startTLSServerWithCA(t, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		dialed.Store(true)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer upstream.Close()
	token := concToken(90)
	auth := &staticAuth{tokens: map[string]*credservice.TokenAuthResult{token: {
		SessionID: "session", GrantID: "grant", Destination: origin,
		SecretValue: secret.New("upstream-secret"), Inject: secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		UpstreamCA: ca, ConfirmUse: func(context.Context) (time.Time, error) {
			return time.Time{}, credservice.ErrInvalidToken
		},
	}}}
	var log syncBuffer
	h := NewHandler(auth, auditlog.New(&log, 32))
	defer h.CloseIdleConnections()
	req := httptest.NewRequest(http.MethodGet, "/fwd/https/"+strings.TrimPrefix(origin, "https://")+"/echo", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	w := httptest.NewRecorder()
	enrolled.WithTLSPeer(h).ServeHTTP(w, req)
	if w.Code != http.StatusForbidden || dialed.Load() {
		t.Fatal("confirmation denial did not stop dispatch")
	}
	if audit := log.String(); !strings.Contains(audit, "confirm_use_denied") || strings.Contains(audit, token) ||
		strings.Contains(audit, "upstream-secret") {
		t.Fatal("confirmation denial audit missing or contains a credential")
	}
}
