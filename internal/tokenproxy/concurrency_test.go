package tokenproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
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

// concToken builds a syntactically valid gwt_ token unique to i.
func concToken(i int) string {
	return fmt.Sprintf("%s%043d", tokenPrefix, i)
}

// revocableAuth is an in-process TokenAuthorizer whose grants carry a
// context that is cancelled on Revoke, mirroring credservice: once Revoke
// returns, the grant's Done channel is closed and every AuthorizeToken call
// for that token fails with ErrInvalidToken.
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

func (a *revocableAuth) AuthorizeToken(_ context.Context, rawToken, requestedDest string) (*credservice.TokenAuthResult, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	g, ok := a.grants[rawToken]
	if !ok || g.revoked {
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
		f.front = httptest.NewServer(f.proxy)
	}
	t.Cleanup(func() {
		f.front.Close()
		f.proxy.CloseIdleConnections()
	})
	return f
}

// grant registers tok for this fixture's upstream with the given secret.
func (f *concFixture) grant(tok, secret string) {
	f.auth.add(tok, credservice.TokenAuthResult{
		SessionID:   "sess-alice",
		GrantID:     "grant-" + tok[len(tok)-4:],
		SecretName:  "test-api",
		Destination: f.origin,
		SecretValue: secret,
		Inject:      config.InjectConfig{Header: "Authorization: Bearer {}"},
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

// echoUpgradeHandler answers any request with 101 and echoes bytes back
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
		_, _ = io.Copy(conn, brw.Reader)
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

// TestConcurrencyRevokeClosesUpgradedConns holds many upgraded (WebSocket
// style) connections on two grants, revokes one grant, and checks that both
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
		if _, err := io.WriteString(c, msg); err != nil {
			_ = c.Close()
			return conn{}, err
		}
		echo := make([]byte, len(msg))
		if _, err := io.ReadFull(br, echo); err != nil || string(echo) != msg {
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
		if _, err := io.WriteString(c.c, msg); err != nil {
			t.Errorf("kept %s write: %v", c.nonce, err)
			continue
		}
		echo := make([]byte, len(msg))
		if _, err := io.ReadFull(c.br, echo); err != nil || string(echo) != msg {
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

// Secrets for the redaction tests. Their length is a multiple of 3 so the
// base64 forms carry no padding and no needle is a proper prefix of
// another; streamed redaction must then match one-shot redaction exactly.
const (
	redactSecretA = "alice/S3cret+Value=with&chars-123456"
	redactSecretB = "bob?Other+secret/for=isolation~99xyz"
)

// leakyBody deterministically builds (from seed) a body that embeds secret
// forms between filler, plus the cut points at which upstream splits it.
// Every embedded own-secret form gets a cut strictly inside it. foreign is
// another grant's secret that must pass through untouched. It returns the
// body, the cut offsets (ascending), and the expected client-visible body.
func leakyBody(seed uint64, own, foreign string) (body []byte, cuts []int, want string) {
	rng := rand.New(rand.NewPCG(seed, 0x5eed))
	forms := []string{
		own,
		base64.StdEncoding.EncodeToString([]byte(own)),
		base64.URLEncoding.EncodeToString([]byte(own)),
	}
	const filler = "abcdefghijklmnopqrstuvwxyz .:,;\n"
	var b, w strings.Builder
	cutSet := make(map[int]struct{})
	segments := 4 + rng.IntN(5)
	for j := range segments {
		fill := fmt.Sprintf("event-%d data:", j)
		for range rng.IntN(48) {
			fill += string(filler[rng.IntN(len(filler))])
		}
		fill += ";"
		b.WriteString(fill)
		w.WriteString(fill)
		if rng.IntN(5) == 0 {
			b.WriteString("[" + foreign + "]")
			w.WriteString("[" + foreign + "]")
		}
		form := forms[rng.IntN(len(forms))]
		cutSet[b.Len()+1+rng.IntN(len(form)-1)] = struct{}{}
		b.WriteString(form)
		w.WriteString(redactedPlaceholder)
	}
	for range rng.IntN(6) {
		cutSet[1+rng.IntN(b.Len()-1)] = struct{}{}
	}
	for c := range cutSet {
		cuts = append(cuts, c)
	}
	slices.Sort(cuts)
	return []byte(b.String()), cuts, w.String()
}

// checkLeakyFixture verifies the fixture itself: one-shot redaction of body
// must equal want, so the streaming assertions are well-founded. It is
// called from worker goroutines, so it reports with Errorf and returns
// whether the fixture is usable.
func checkLeakyFixture(t *testing.T, own string, body []byte, want string) bool {
	t.Helper()
	if len(own)%3 != 0 {
		t.Errorf("fixture secret length %d is not a multiple of 3", len(own))
		return false
	}
	got, _ := newSecretRedactor(own).RedactString(string(body))
	if got != want {
		t.Errorf("fixture invalid: one-shot redaction differs from expectation\n got: %q\nwant: %q", got, want)
		return false
	}
	return true
}

// assertNoSecretForms fails if out contains any form of secret the redactor
// is responsible for.
func assertNoSecretForms(t *testing.T, label, secret, out string) {
	t.Helper()
	for _, needle := range newSecretRedactor(secret).needles {
		if strings.Contains(out, string(needle)) {
			t.Errorf("%s: output leaked secret form %q", label, needle)
		}
	}
}

// TestConcurrencyStreamRedactorSharedNeedles runs many stream redactors in
// parallel over one shared secretRedactor (as the proxy shares the needle
// set per grant). Each goroutine feeds its own bodies split at every byte
// offset and at random multi-cut points; output must equal one-shot
// redaction exactly, which also shows no stream observes another's state.
func TestConcurrencyStreamRedactorSharedNeedles(t *testing.T) {
	shared := newSecretRedactor(redactSecretA)
	goroutines := concSize(8, 4)
	bodiesPer := concSize(24, 4)

	feed := func(pieces [][]byte) string {
		s := newStreamRedactor(shared)
		var out bytes.Buffer
		for _, p := range pieces {
			o, _ := s.Process(p)
			out.Write(o)
		}
		out.Write(s.Flush())
		return out.String()
	}

	var wg sync.WaitGroup
	for g := range goroutines {
		wg.Go(func() {
			for i := range bodiesPer {
				seed := uint64(g*1000 + i)
				body, cuts, want := leakyBody(seed, redactSecretA, redactSecretB)
				if !checkLeakyFixture(t, redactSecretA, body, want) {
					return
				}

				// Random multi-cut split as the upstream would emit it.
				var pieces [][]byte
				prev := 0
				for _, c := range cuts {
					pieces = append(pieces, body[prev:c])
					prev = c
				}
				pieces = append(pieces, body[prev:])
				if got := feed(pieces); got != want {
					t.Errorf("seed %d multi-cut: got %q want %q", seed, got, want)
				}

				// Every single split point, strided across goroutines.
				for p := 1 + (i+g)%3; p < len(body); p += 3 {
					if got := feed([][]byte{body[:p], body[p:]}); got != want {
						t.Errorf("seed %d split@%d: got %q want %q", seed, p, got, want)
						break
					}
				}
			}
		})
	}
	wg.Wait()
}

// TestConcurrencyRedactionAcrossStreams runs many concurrent proxied streams
// on two grants with different secrets. Each upstream response embeds its
// own grant's secret (raw and base64) split across flushed chunk
// boundaries, plus the other grant's secret. Every client must see its own
// secret replaced and everything else, including the foreign secret,
// byte-for-byte intact.
func TestConcurrencyRedactionAcrossStreams(t *testing.T) {
	tokA, tokB := concToken(1), concToken(2)
	mux := http.NewServeMux()
	mux.HandleFunc("/leak", func(w http.ResponseWriter, r *http.Request) {
		var own, foreign string
		switch r.Header.Get("Authorization") {
		case "Bearer " + redactSecretA:
			own, foreign = redactSecretA, redactSecretB
		case "Bearer " + redactSecretB:
			own, foreign = redactSecretB, redactSecretA
		default:
			http.Error(w, "bad credential", http.StatusUnauthorized)
			return
		}
		var seed uint64
		_, _ = fmt.Sscan(r.URL.Query().Get("seed"), &seed)
		body, cuts, _ := leakyBody(seed, own, foreign)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		rc := http.NewResponseController(w)
		prev := 0
		for _, c := range append(cuts, len(body)) {
			_, _ = w.Write(body[prev:c])
			_ = rc.Flush()
			prev = c
		}
	})
	f := newConcFixture(t, true, mux)
	f.grant(tokA, redactSecretA)
	f.grant(tokB, redactSecretB)

	streams := concSize(48, 6)
	var wg sync.WaitGroup
	for i := range streams {
		wg.Go(func() {
			tok, own, foreign := tokA, redactSecretA, redactSecretB
			if i%2 == 1 {
				tok, own, foreign = tokB, redactSecretB, redactSecretA
			}
			seed := uint64(7000 + i)
			body, _, want := leakyBody(seed, own, foreign)
			if !checkLeakyFixture(t, own, body, want) {
				return
			}

			resp, err := f.front.Client().Do(f.newRequest(context.Background(), tok, fmt.Sprintf("/leak?seed=%d", seed)))
			if err != nil {
				t.Errorf("stream %d: %v", i, err)
				return
			}
			got, err := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK || err != nil {
				t.Errorf("stream %d: status=%d err=%v", i, resp.StatusCode, err)
				return
			}
			label := fmt.Sprintf("stream %d", i)
			assertNoSecretForms(t, label, own, string(got))
			if string(got) != want {
				t.Errorf("%s: body mismatch\n got: %q\nwant: %q", label, got, want)
			}
		})
	}
	wg.Wait()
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
				_, _ = io.WriteString(c, "ping")
				var b [4]byte
				_, _ = io.ReadFull(br, b[:])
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
			_, _ = io.WriteString(c, "ping")
			var b [4]byte
			if _, err := io.ReadFull(br, b[:]); err != nil {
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

func (a *scriptedAuth) AuthorizeToken(context.Context, string, string) (*credservice.TokenAuthResult, error) {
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
