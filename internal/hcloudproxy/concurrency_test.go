package hcloudproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// streamingUpstream is a Hetzner Cloud API stand-in whose GET endpoints write
// a first chunk and then let the test decide how the body ends.
type streamingUpstream struct {
	srv       *httptest.Server
	caPEM     string
	firstSent chan struct{}
	release   chan struct{}
	// truncate makes the upstream announce a Content-Length and then
	// abort the connection after the first chunk.
	truncate bool
}

const (
	streamFirstChunk  = `{"servers":[{"id":10,"name":"dev-srv"}`
	streamSecondChunk = `]}`
)

func startStreamingUpstream(t *testing.T, truncate bool) *streamingUpstream {
	t.Helper()
	u := &streamingUpstream{
		firstSent: make(chan struct{}),
		release:   make(chan struct{}),
		truncate:  truncate,
	}
	var closeFirst sync.Once
	u.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if u.truncate {
			w.Header().Set("Content-Length", "4096")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, streamFirstChunk)
		_ = http.NewResponseController(w).Flush()
		closeFirst.Do(func() { close(u.firstSent) })
		if u.truncate {
			panic(http.ErrAbortHandler)
		}
		select {
		case <-u.release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, streamSecondChunk)
	}))
	t.Cleanup(u.srv.Close)
	u.caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: u.srv.Certificate().Raw}))
	return u
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func (b *syncBuffer) Reset() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf.Reset()
}

type streamAbortAudit struct {
	syncBuffer
	aborted chan struct{}
	once    sync.Once
}

func (b *streamAbortAudit) Write(p []byte) (int, error) {
	n, err := b.syncBuffer.Write(p)
	if bytes.Contains(p, []byte(`"msg":"hcloud_proxy_stream_aborted"`)) {
		b.once.Do(func() { close(b.aborted) })
	}
	return n, err
}

// newStreamingFront serves the proxy over real HTTP/1.
func newStreamingFront(t *testing.T, h *testHarness, up *streamingUpstream) *httptest.Server {
	t.Helper()
	return newStreamingFrontWithLog(t, h, up, nil)
}

func newStreamingFrontWithLog(t *testing.T, h *testHarness, up *streamingUpstream, logOut io.Writer) *httptest.Server {
	t.Helper()
	if logOut == nil {
		logOut = io.Discard
	}
	proxy := NewHandler(h.auth, auditlog.New(logOut, 100),
		WithCloudBaseURL(up.srv.URL+"/v1"),
		WithUpstreamCA(up.caPEM),
	)
	t.Cleanup(proxy.CloseIdleConnections)
	front := httptest.NewServer(enrolled.WithTLSPeer(proxy))
	t.Cleanup(front.Close)
	return front
}

type streamResult struct {
	status int
	body   []byte
	err    error
}

func fetchResponse(front *httptest.Server, token string) streamResult {
	return fetchResponsePath(front, "/hcloud/staging/v1/servers", token)
}

func fetchResponsePath(front *httptest.Server, path, token string) streamResult {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+path, nil)
	if err != nil {
		return streamResult{err: err}
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := front.Client().Do(req)
	if err != nil {
		return streamResult{err: err}
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	return streamResult{status: resp.StatusCode, body: body, err: err}
}

// TestConcurrencyRevokeCutsOffStream verifies that ordinary routes stream
// chunks to the client before upstream EOF and abort the stream promptly when
// the grant or session is revoked.
func TestConcurrencyRevokeCutsOffStream(t *testing.T) {
	for _, revoke := range []string{"grant", "session"} {
		t.Run(revoke, func(t *testing.T) {
			h := newTestHarness(t)
			up := startStreamingUpstream(t, false)
			logBuf := &streamAbortAudit{aborted: make(chan struct{})}
			defer close(up.release)
			front := newStreamingFrontWithLog(t, h, up, logBuf)
			tok, sessID, grantID := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+"/hcloud/staging/v1/servers", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := front.Client().Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}

			// First chunk must arrive while upstream is still holding the stream open.
			first := make([]byte, len(streamFirstChunk))
			if _, err := io.ReadFull(resp.Body, first); err != nil {
				t.Fatalf("read first chunk before upstream EOF: %v", err)
			}
			if string(first) != streamFirstChunk {
				t.Fatalf("first chunk = %q, want %q", first, streamFirstChunk)
			}

			switch revoke {
			case "grant":
				err = h.svc.RevokeGrant(context.Background(), sessID, grantID, "approver", nil)
			case "session":
				err = h.svc.RevokeSession(context.Background(), sessID, "approver", nil)
			}
			if err != nil {
				t.Fatalf("revoke %s: %v", revoke, err)
			}
			revokedAt := time.Now()

			type tailResult struct {
				data []byte
				err  error
			}
			tailCh := make(chan tailResult, 1)
			go func() {
				b, rerr := io.ReadAll(resp.Body)
				tailCh <- tailResult{data: b, err: rerr}
			}()

			select {
			case tail := <-tailCh:
				if tail.err == nil {
					t.Fatalf("revoked stream ended cleanly (tail=%q); want aborted read error", tail.data)
				}
				if strings.Contains(string(tail.data), streamSecondChunk) {
					t.Fatalf("received post-revocation data: %q", tail.data)
				}
				if took := time.Since(revokedAt); took > 2*time.Second {
					t.Fatalf("stream ended %v after revoke; want < 2s", took)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("revoked stream still open after 5s")
			}
			// A client read can fail as the connection is being torn down.
			// Wait for the audit writer rather than sampling the log at that point.
			select {
			case <-logBuf.aborted:
			case <-ctx.Done():
				t.Fatalf("expected hcloud_proxy_stream_aborted log:\n%s", logBuf.String())
			}
		})
	}
}

type eofAfter func()

func (f eofAfter) Read([]byte) (int, error) {
	f()
	return 0, io.EOF
}

func TestStreamAuditsRevocationAtUpstreamEOF(t *testing.T) {
	logBuf := &streamAbortAudit{aborted: make(chan struct{})}
	h := &Handler{log: auditlog.New(logBuf, 10)}
	w := httptest.NewRecorder()
	revoked := false
	resp := &http.Response{
		StatusCode: http.StatusOK,
		Body:       io.NopCloser(eofAfter(func() { revoked = true })),
	}
	got := func() (aborted any) {
		defer func() { aborted = recover() }()
		h.streamResponse(w, http.NewResponseController(w), http.MethodGet, resp,
			&hetznerpolicy.HetznerAuthResult{Project: "staging"}, &MatchedRoute{},
			func() bool { return revoked })
		return nil
	}()
	if got != http.ErrAbortHandler {
		t.Fatalf("stream ended with %v, want %v", got, http.ErrAbortHandler)
	}
	select {
	case <-logBuf.aborted:
	default:
		t.Fatalf("stream aborted without its audit event:\n%s", logBuf.String())
	}
}

func startStreamingZoneUpstream(t *testing.T, truncate bool) *streamingUpstream {
	t.Helper()
	u := &streamingUpstream{
		firstSent: make(chan struct{}),
		release:   make(chan struct{}),
		truncate:  truncate,
	}
	var calls sync.Mutex
	seen := 0
	var closeFirst sync.Once
	u.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Lock()
		seen++
		callNum := seen
		calls.Unlock()
		w.Header().Set("Content-Type", "application/json")
		if callNum == 1 {
			// Policy preflight zone lookup.
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, `{"zone":{"id":200,"name":"example.com"}}`)
			return
		}
		if u.truncate {
			w.Header().Set("Content-Length", "4096")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, `{"zone":{"id":200,"name":"example.com"`)
		_ = http.NewResponseController(w).Flush()
		closeFirst.Do(func() { close(u.firstSent) })
		if u.truncate {
			panic(http.ErrAbortHandler)
		}
		select {
		case <-u.release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, `}}`)
	}))
	t.Cleanup(u.srv.Close)
	u.caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: u.srv.Certificate().Raw}))
	return u
}

// TestConcurrencyRevokeDeniesBufferedZoneResponse verifies that record-scoped
// DNS zone reads (which must buffer for projection) deny with 403 and disclose
// no upstream headers or bytes when revoked mid-body.
func TestConcurrencyRevokeDeniesBufferedZoneResponse(t *testing.T) {
	h := newTestHarness(t)
	up := startStreamingZoneUpstream(t, false)
	front := newStreamingFront(t, h, up)
	tok, sessID, grantID := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"})

	done := make(chan streamResult, 1)
	go func() { done <- fetchResponsePath(front, "/hcloud/staging/v1/zones/example.com", tok) }()
	select {
	case <-up.firstSent:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream did not produce first chunk")
	}

	if err := h.svc.RevokeGrant(context.Background(), sessID, grantID, "approver", nil); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	revokedAt := time.Now()

	select {
	case res := <-done:
		if res.err != nil || res.status != http.StatusForbidden || !strings.Contains(string(res.body), `"code":"grant_missing"`) {
			t.Fatalf("revoked buffered zone response = %+v, want 403", res)
		}
		if took := time.Since(revokedAt); took > 2*time.Second {
			t.Fatalf("zone response ended %v after revoke; want < 2s", took)
		}
	case <-time.After(5 * time.Second):
		close(up.release)
		t.Fatal("revoked zone response still open after 5s")
	}
}

func TestConcurrencyTruncatedUpstreamBody(t *testing.T) {
	t.Run("ordinary_stream_aborts_client", func(t *testing.T) {
		h := newTestHarness(t)
		up := startStreamingUpstream(t, true)
		front := newStreamingFront(t, h, up)
		tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

		res := fetchResponsePath(front, "/hcloud/staging/v1/servers", tok)
		if res.status != http.StatusOK || res.err == nil {
			t.Fatalf("truncated streamed response = %+v, want 200 with read error", res)
		}
	})

	t.Run("zone_buffered_fails_closed_502", func(t *testing.T) {
		h := newTestHarness(t)
		up := startStreamingZoneUpstream(t, true)
		front := newStreamingFront(t, h, up)
		tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"})

		res := fetchResponsePath(front, "/hcloud/staging/v1/zones/example.com", tok)
		if res.err != nil || res.status != http.StatusBadGateway || string(res.body) != "upstream returned an invalid zone response\n" {
			t.Fatalf("truncated zone response = %+v, want 502", res)
		}
	})
}

// TestConcurrencyStreamsCompleteWhileOthersRevoked verifies that revoking one
// grant cuts off only its stream while unrelated grants finish cleanly.
func TestConcurrencyStreamsCompleteWhileOthersRevoked(t *testing.T) {
	n := 8
	if testing.Short() {
		n = 4
	}
	h := newTestHarness(t)

	type stream struct {
		up       *streamingUpstream
		front    *httptest.Server
		tok      string
		sessID   string
		grantID  string
		revoke   bool
		firstGot chan struct{}
		done     chan streamResult
	}
	streams := make([]*stream, n)
	for i := range streams {
		up := startStreamingUpstream(t, false)
		tok, sessID, grantID := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
		streams[i] = &stream{
			up: up, front: newStreamingFront(t, h, up),
			tok: tok, sessID: sessID, grantID: grantID,
			revoke:   i%2 == 0,
			firstGot: make(chan struct{}),
			done:     make(chan streamResult, 1),
		}
	}
	for _, s := range streams {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.front.URL+"/hcloud/staging/v1/servers", nil)
			if err != nil {
				s.done <- streamResult{err: err}
				return
			}
			req.Header.Set("Authorization", "Bearer "+s.tok)
			resp, err := s.front.Client().Do(req)
			if err != nil {
				s.done <- streamResult{err: err}
				return
			}
			defer resp.Body.Close()
			first := make([]byte, len(streamFirstChunk))
			if _, err := io.ReadFull(resp.Body, first); err != nil {
				s.done <- streamResult{status: resp.StatusCode, err: err}
				return
			}
			close(s.firstGot)
			rest, err := io.ReadAll(resp.Body)
			s.done <- streamResult{status: resp.StatusCode, body: append(first, rest...), err: err}
		}()
	}
	for i, s := range streams {
		select {
		case <-s.firstGot:
		case <-time.After(5 * time.Second):
			t.Fatalf("stream %d: client did not receive first chunk", i)
		}
	}
	for i, s := range streams {
		if s.revoke {
			if err := h.svc.RevokeGrant(context.Background(), s.sessID, s.grantID, "approver", nil); err != nil {
				t.Fatalf("stream %d: RevokeGrant: %v", i, err)
			}
		}
	}
	for _, s := range streams {
		if !s.revoke {
			close(s.up.release)
		}
	}
	want := streamFirstChunk + streamSecondChunk
	for i, s := range streams {
		select {
		case res := <-s.done:
			switch {
			case s.revoke && (res.err == nil || strings.Contains(string(res.body), streamSecondChunk)):
				t.Errorf("stream %d: revoked stream returned %+v, want read error without post-revoke bytes", i, res)
			case !s.revoke && (res.err != nil || res.status != http.StatusOK):
				t.Errorf("stream %d: live stream failed: %v (body %q)", i, res.err, res.body)
			case !s.revoke && string(res.body) != want:
				t.Errorf("stream %d: live stream body = %q, want %q", i, res.body, want)
			}
		case <-time.After(5 * time.Second):
			if s.revoke {
				close(s.up.release)
			}
			t.Fatalf("stream %d did not finish", i)
		}
	}
	for _, s := range streams {
		if s.revoke {
			close(s.up.release)
		}
	}
}

// TestConcurrencyRefreshedGrantExtendsUpstreamBody verifies that when FinishUse
// extends a refreshable grant upon receiving response headers, an in-flight
// slow upstream body continues past the initial deadline while still cutting
// off promptly on revocation or at the refreshed deadline.
func TestConcurrencyRefreshedGrantExtendsUpstreamBody(t *testing.T) {
	for _, mode := range []string{"complete", "revoke", "expire_refreshed"} {
		t.Run(mode, func(t *testing.T) {
			h := newTestHarness(t)
			up := startStreamingUpstream(t, false)
			var logBuf syncBuffer
			proxy := NewHandler(h.svc, auditlog.New(&logBuf, 100),
				WithCloudBaseURL(up.srv.URL+"/v1"),
				WithUpstreamCA(up.caPEM),
			)
			t.Cleanup(proxy.CloseIdleConnections)
			agentHandler := h.svc.AgentHandler()
			peer, _ := enrolled.Request(t, agentHandler, enrolled.Origin, enrolled.Token)
			front := httptest.NewServer(withForwardingPeer(h.svc, peer, proxy))
			t.Cleanup(front.Close)
			identity, err := h.svc.Admit(peer)
			if err != nil {
				t.Fatal(err)
			}
			refresh := true
			grantRes, err := approveAccess(h.svc, t.Context(), credservice.RequestAccessInput{Lifetime: "default",
				Identity: identity,
				Pairs: []credservice.PairInput{
					{Permission: "hcloud:read", Target: "staging", Lifetime: "2s", Refresh: &refresh},
				},
			})
			if err != nil || !grantRes.GrantedImmediately || grantRes.ExpiresAt.IsZero() {
				t.Fatalf("issue refreshable grant: %+v, %v", grantRes, err)
			}
			initialEnd := grantRes.ExpiresAt

			issue := httptest.NewRequest(http.MethodPost, enrolled.Origin+"/gw/v1/bearers", strings.NewReader(`{"audience":"hetzner/staging"}`))
			issue.TLS = peer.TLS
			issue.RemoteAddr = front.Listener.Addr().String()
			out := httptest.NewRecorder()
			agentHandler.ServeHTTP(out, issue)
			var issued struct {
				Token     string    `json:"token"`
				ExpiresAt time.Time `json:"expires_at"`
			}
			if err := json.Unmarshal(out.Body.Bytes(), &issued); err != nil || out.Code != http.StatusOK || issued.Token == "" {
				t.Fatalf("issue bearer: status=%d body=%q err=%v", out.Code, out.Body.String(), err)
			}
			// Project-wide bearers are capped at the live grant deadline.
			if issued.ExpiresAt.After(initialEnd) {
				t.Fatalf("bearer expiry %v after grant deadline %v", issued.ExpiresAt, initialEnd)
			}

			// Wait ~1.1s before dispatching so FinishUse refreshes the 2s grant
			// well past initialEnd (~+1.1s extension).
			time.Sleep(1100 * time.Millisecond)

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+"/hcloud/staging/v1/servers", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+issued.Token)
			resp, err := front.Client().Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}

			first := make([]byte, len(streamFirstChunk))
			if _, err := io.ReadFull(resp.Body, first); err != nil {
				t.Fatalf("read first chunk: %v", err)
			}
			if string(first) != streamFirstChunk {
				t.Fatalf("first chunk = %q, want %q", first, streamFirstChunk)
			}

			// Advance past the initial (pre-refresh) deadline while upstream holds the body open.
			if wait := time.Until(initialEnd) + 250*time.Millisecond; wait > 0 {
				time.Sleep(wait)
			}

			switch mode {
			case "complete":
				close(up.release)
				rest, err := io.ReadAll(resp.Body)
				if err != nil {
					t.Fatalf("slow body past initial deadline failed: %v (got %q)", err, rest)
				}
				if got, want := string(first)+string(rest), streamFirstChunk+streamSecondChunk; got != want {
					t.Fatalf("body = %q, want %q", got, want)
				}

			case "revoke":
				if err := h.svc.RevokeGrant(context.Background(), grantRes.SessionID, grantRes.GrantID, "approver", nil); err != nil {
					t.Fatalf("RevokeGrant: %v", err)
				}
				revokedAt := time.Now()
				rest, err := io.ReadAll(resp.Body)
				close(up.release)
				if err == nil {
					t.Fatalf("revoked stream past initial deadline ended cleanly (tail=%q); want read error", rest)
				}
				if strings.Contains(string(rest), streamSecondChunk) {
					t.Fatalf("received post-revocation bytes: %q", rest)
				}
				if took := time.Since(revokedAt); took > 2*time.Second {
					t.Fatalf("revoked stream took %v to close; want < 2s", took)
				}
				if !strings.Contains(logBuf.String(), `"msg":"hcloud_proxy_stream_aborted"`) {
					t.Fatalf("expected hcloud_proxy_stream_aborted log:\n%s", logBuf.String())
				}

			case "expire_refreshed":
				type tailResult struct {
					data []byte
					err  error
				}
				tailCh := make(chan tailResult, 1)
				go func() {
					b, rerr := io.ReadAll(resp.Body)
					tailCh <- tailResult{data: b, err: rerr}
				}()
				select {
				case tail := <-tailCh:
					close(up.release)
					if tail.err == nil {
						t.Fatalf("expired refreshed stream ended cleanly (tail=%q); want read error", tail.data)
					}
					if strings.Contains(string(tail.data), streamSecondChunk) {
						t.Fatalf("received post-expiry bytes: %q", tail.data)
					}
				case <-time.After(4 * time.Second):
					close(up.release)
					t.Fatal("refreshed grant expiry did not cut off slow upstream body")
				}
				if !strings.Contains(logBuf.String(), `"msg":"hcloud_proxy_stream_aborted"`) {
					t.Fatalf("expected hcloud_proxy_stream_aborted log:\n%s", logBuf.String())
				}
			}
		})
	}
}

// pausedAfterFirstBodyFlushWriter lets the first body chunk flush to the wire
// (committing the stream to the client), then holds the proxy before the next
// upstream read until resume is closed.
type pausedAfterFirstBodyFlushWriter struct {
	http.ResponseWriter
	wroteBody    bool
	pausedOnce   sync.Once
	firstFlushed chan struct{}
	resume       <-chan struct{}
}

func (w *pausedAfterFirstBodyFlushWriter) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *pausedAfterFirstBodyFlushWriter) Write(p []byte) (int, error) {
	if len(p) > 0 {
		w.wroteBody = true
	}
	return w.ResponseWriter.Write(p)
}

func (w *pausedAfterFirstBodyFlushWriter) FlushError() error {
	if err := http.NewResponseController(w.ResponseWriter).Flush(); err != nil {
		return err
	}
	if w.wroteBody {
		w.pausedOnce.Do(func() {
			close(w.firstFlushed)
			<-w.resume
		})
	}
	return nil
}

// TestConcurrencyRevokeCommittedStreamWithReadyTailReadsZeroTailBytes verifies
// that once a stream is committed and tail bytes are already written by
// upstream before revocation, revoking the authorizing grant causes the client
// to read zero tail bytes and observe a stream abort.
func TestConcurrencyRevokeCommittedStreamWithReadyTailReadsZeroTailBytes(t *testing.T) {
	for _, mode := range []string{"grant", "session", "selected_project_bearer"} {
		t.Run(mode, func(t *testing.T) {
			h := newTestHarness(t)

			sendTail := make(chan struct{})
			tailWritten := make(chan error, 1)
			upSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				if n, err := io.WriteString(w, streamFirstChunk); err != nil || n != len(streamFirstChunk) {
					t.Errorf("write first chunk: n=%d err=%v", n, err)
					return
				}
				if err := http.NewResponseController(w).Flush(); err != nil {
					t.Errorf("flush first chunk: %v", err)
					return
				}
				select {
				case <-sendTail:
				case <-r.Context().Done():
					return
				}
				if n, err := io.WriteString(w, streamSecondChunk); err != nil || n != len(streamSecondChunk) {
					tailWritten <- fmt.Errorf("write tail: n=%d err=%w", n, err)
					return
				}
				if err := http.NewResponseController(w).Flush(); err != nil {
					tailWritten <- fmt.Errorf("flush tail: %w", err)
					return
				}
				tailWritten <- nil
			}))
			t.Cleanup(upSrv.Close)
			caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: upSrv.Certificate().Raw}))

			var logBuf syncBuffer
			auth := HetznerAuthorizer(h.auth)
			if mode == "selected_project_bearer" {
				auth = h.svc
			}
			proxy := NewHandler(auth, auditlog.New(&logBuf, 100),
				WithCloudBaseURL(upSrv.URL+"/v1"),
				WithUpstreamCA(caPEM),
			)
			t.Cleanup(proxy.CloseIdleConnections)

			firstFlushed := make(chan struct{})
			resume := make(chan struct{})
			var resumeOnce sync.Once
			releaseResume := func() { resumeOnce.Do(func() { close(resume) }) }
			defer releaseResume()

			front := httptest.NewUnstartedServer(nil)
			t.Cleanup(front.Close)
			handler := enrolled.WithTLSPeer(proxy)
			var tok, sessID, grantID string
			if mode == "selected_project_bearer" {
				var gs []*credservice.RequestAccessResult
				var peer *http.Request
				tok, gs, peer = issueRealProjectBearerFrom(t, h.svc, "staging", front.Listener.Addr().String(),
					credservice.PairInput{Permission: "hcloud:read", Target: "staging"},
					credservice.PairInput{Permission: "hetzner:storage:read", Target: "staging"},
				)
				handler = withForwardingPeer(h.svc, peer, proxy)
				sessID, grantID = gs[0].SessionID, gs[0].GrantID
			} else {
				tok, sessID, grantID = h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
			}
			front.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				handler.ServeHTTP(&pausedAfterFirstBodyFlushWriter{
					ResponseWriter: w,
					firstFlushed:   firstFlushed,
					resume:         resume,
				}, r)
			})
			front.Start()

			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+"/hcloud/staging/v1/servers", nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := front.Client().Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}

			// Read the committed first chunk on the client while the proxy is
			// paused right after flushing it.
			first := make([]byte, len(streamFirstChunk))
			if _, err := io.ReadFull(resp.Body, first); err != nil {
				t.Fatalf("read committed first chunk: %v", err)
			}
			if string(first) != streamFirstChunk {
				t.Fatalf("first chunk = %q, want %q", first, streamFirstChunk)
			}
			awaitHetznerFence(t, firstFlushed, "first chunk flush pause")

			// Make tail bytes available from upstream BEFORE revoking.
			close(sendTail)
			select {
			case err := <-tailWritten:
				if err != nil {
					t.Fatalf("upstream tail write/flush failed: %v", err)
				}
			case <-time.After(4 * time.Second):
				t.Fatal("timed out waiting for upstream tail flush")
			}

			switch mode {
			case "session":
				err = h.svc.RevokeSession(context.Background(), sessID, "approver", nil)
			default:
				err = h.svc.RevokeGrant(context.Background(), sessID, grantID, "approver", nil)
			}
			if err != nil {
				t.Fatalf("revoke (%s): %v", mode, err)
			}

			releaseResume()

			tail, tailErr := io.ReadAll(resp.Body)
			if tailErr == nil {
				t.Fatalf("revoked stream ended cleanly with tail=%q; want read error", tail)
			}
			if len(tail) != 0 {
				t.Fatalf("client read %d tail bytes (%q) after revocation; want 0", len(tail), tail)
			}
			if !strings.Contains(logBuf.String(), `"msg":"hcloud_proxy_stream_aborted"`) {
				t.Fatalf("expected hcloud_proxy_stream_aborted log:\n%s", logBuf.String())
			}
		})
	}
}
