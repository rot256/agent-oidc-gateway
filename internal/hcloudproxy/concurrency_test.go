package hcloudproxy

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

// streamingUpstream is a Hetzner Cloud API stand-in whose GET /v1/servers
// writes a first chunk and then lets the test decide how the body ends.
type streamingUpstream struct {
	srv       *httptest.Server
	caPEM     string
	firstSent chan struct{}
	release   chan struct{}
	// truncate makes the upstream announce a Content-Length and then
	// abort the connection after the first chunk.
	truncate bool
}

const streamFirstChunk = `{"servers":[{"id":10,"name":"dev-srv"}`

func startStreamingUpstream(t *testing.T, truncate bool) *streamingUpstream {
	t.Helper()
	u := &streamingUpstream{
		firstSent: make(chan struct{}),
		release:   make(chan struct{}),
		truncate:  truncate,
	}
	u.srv = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if u.truncate {
			w.Header().Set("Content-Length", "4096")
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, streamFirstChunk)
		_ = http.NewResponseController(w).Flush()
		close(u.firstSent)
		if u.truncate {
			panic(http.ErrAbortHandler)
		}
		select {
		case <-u.release:
		case <-r.Context().Done():
			return
		}
		_, _ = io.WriteString(w, `]}`)
	}))
	t.Cleanup(u.srv.Close)
	u.caPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: u.srv.Certificate().Raw}))
	return u
}

// newStreamingFront serves a proxy pointed at up through a real HTTP/1
// server, so the test sees exactly what net/http puts on the wire,
// including whether a chunked body ends cleanly.
func newStreamingFront(t *testing.T, h *testHarness, up *streamingUpstream) *httptest.Server {
	t.Helper()
	proxy := NewHandler(h.svc, auditlog.New(io.Discard, 100),
		WithCloudBaseURL(up.srv.URL+"/v1"),
		WithUpstreamCA(up.caPEM),
	)
	t.Cleanup(proxy.CloseIdleConnections)
	front := httptest.NewServer(proxy)
	t.Cleanup(front.Close)
	return front
}

type streamResult struct {
	status int
	body   []byte
	err    error
}

func getStream(front *httptest.Server, token string) (*http.Response, error) {
	req, err := http.NewRequest(http.MethodGet, front.URL+"/hcloud/staging/v1/servers", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	return front.Client().Do(req)
}

func readStream(resp *http.Response, firstRead chan<- struct{}) streamResult {
	defer resp.Body.Close()
	var buf bytes.Buffer
	chunk := make([]byte, 1024)
	signalled := false
	for {
		n, err := resp.Body.Read(chunk)
		buf.Write(chunk[:n])
		if n > 0 && !signalled && firstRead != nil {
			signalled = true
			close(firstRead)
		}
		if errors.Is(err, io.EOF) {
			return streamResult{status: resp.StatusCode, body: buf.Bytes()}
		}
		if err != nil {
			return streamResult{status: resp.StatusCode, body: buf.Bytes(), err: err}
		}
	}
}

// TestConcurrencyRevokeAbortsStreamedResponse revokes the grant while a
// response body is streaming. The client must see the body end with an
// error, promptly, and never as a clean but truncated 200.
func TestConcurrencyRevokeAbortsStreamedResponse(t *testing.T) {
	for _, revoke := range []string{"grant", "session"} {
		t.Run(revoke, func(t *testing.T) {
			h := newTestHarness(t)
			up := startStreamingUpstream(t, false)
			front := newStreamingFront(t, h, up)
			tok, sessID, grantID := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

			resp, err := getStream(front, tok)
			if err != nil {
				t.Fatalf("GET: %v", err)
			}
			if resp.StatusCode != http.StatusOK {
				b, _ := io.ReadAll(resp.Body)
				resp.Body.Close()
				t.Fatalf("status = %d, want 200 (body %q)", resp.StatusCode, b)
			}
			firstRead := make(chan struct{})
			done := make(chan streamResult, 1)
			go func() { done <- readStream(resp, firstRead) }()

			select {
			case <-firstRead:
			case <-time.After(5 * time.Second):
				t.Fatal("first chunk never reached the client")
			}

			ctx := context.Background()
			switch revoke {
			case "grant":
				err = h.svc.RevokeGrant(ctx, sessID, grantID, "approver", nil)
			case "session":
				err = h.svc.RevokeSession(ctx, sessID, "approver", nil)
			}
			if err != nil {
				t.Fatalf("revoke %s: %v", revoke, err)
			}
			revokedAt := time.Now()

			select {
			case res := <-done:
				if res.err == nil {
					t.Fatalf("revoked stream ended cleanly with body %q; want an error", res.body)
				}
				if !strings.HasPrefix(streamFirstChunk, string(res.body)) {
					t.Fatalf("revoked stream body %q is not a prefix of what upstream sent", res.body)
				}
				if took := time.Since(revokedAt); took > 2*time.Second {
					t.Fatalf("stream ended %v after revoke; want < 2s", took)
				}
			case <-time.After(5 * time.Second):
				close(up.release)
				t.Fatal("revoked stream still open after 5s")
			}
		})
	}
}

// TestConcurrencyTruncatedUpstreamBodyAborts has upstream announce a
// Content-Length and then drop the connection mid-body. The proxy re-frames
// the body as chunked, so it must abort rather than end the client's
// response with a clean terminating chunk.
func TestConcurrencyTruncatedUpstreamBodyAborts(t *testing.T) {
	h := newTestHarness(t)
	up := startStreamingUpstream(t, true)
	front := newStreamingFront(t, h, up)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

	resp, err := getStream(front, tok)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		t.Fatalf("status = %d, want 200 (body %q)", resp.StatusCode, b)
	}
	res := readStream(resp, nil)
	if res.err == nil {
		t.Fatalf("truncated upstream body reached the client as a clean response: %q", res.body)
	}
	if !strings.HasPrefix(streamFirstChunk, string(res.body)) {
		t.Fatalf("body %q is not a prefix of what upstream sent", res.body)
	}
}

// TestConcurrencyStreamsCompleteWhileOthersRevoked runs many streams over
// separate grants and revokes half of them mid-body: the survivors must
// complete cleanly with their full body, the revoked ones must all end
// with an error.
func TestConcurrencyStreamsCompleteWhileOthersRevoked(t *testing.T) {
	n := 8
	if testing.Short() {
		n = 4
	}
	h := newTestHarness(t)

	type stream struct {
		up      *streamingUpstream
		front   *httptest.Server
		tok     string
		sessID  string
		grantID string
		revoke  bool
		done    chan streamResult
		first   chan struct{}
	}
	streams := make([]*stream, n)
	for i := range streams {
		up := startStreamingUpstream(t, false)
		tok, sessID, grantID := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})
		streams[i] = &stream{
			up: up, front: newStreamingFront(t, h, up),
			tok: tok, sessID: sessID, grantID: grantID,
			revoke: i%2 == 0,
			done:   make(chan streamResult, 1),
			first:  make(chan struct{}),
		}
	}
	for _, s := range streams {
		go func() {
			resp, err := getStream(s.front, s.tok)
			if err != nil {
				s.done <- streamResult{err: err}
				close(s.first)
				return
			}
			s.done <- readStream(resp, s.first)
		}()
	}
	for i, s := range streams {
		select {
		case <-s.first:
		case <-time.After(5 * time.Second):
			t.Fatalf("stream %d: first chunk never arrived", i)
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
	want := streamFirstChunk + `]}`
	for i, s := range streams {
		select {
		case res := <-s.done:
			switch {
			case s.revoke && res.err == nil:
				t.Errorf("stream %d: revoked stream ended cleanly with %q", i, res.body)
			case !s.revoke && res.err != nil:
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
}
