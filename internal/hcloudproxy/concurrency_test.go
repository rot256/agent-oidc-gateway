package hcloudproxy

import (
	"context"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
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

// newStreamingFront serves the proxy over real HTTP/1.
func newStreamingFront(t *testing.T, h *testHarness, up *streamingUpstream) *httptest.Server {
	t.Helper()
	proxy := NewHandler(h.auth, auditlog.New(io.Discard, 100),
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
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, front.URL+"/hcloud/staging/v1/servers", nil)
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

// TestConcurrencyRevokeDeniesBufferedResponse revokes the grant while the
// upstream body is incomplete. No upstream headers or body may reach the client.
func TestConcurrencyRevokeDeniesBufferedResponse(t *testing.T) {
	for _, revoke := range []string{"grant", "session"} {
		t.Run(revoke, func(t *testing.T) {
			h := newTestHarness(t)
			up := startStreamingUpstream(t, false)
			front := newStreamingFront(t, h, up)
			tok, sessID, grantID := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

			done := make(chan streamResult, 1)
			go func() { done <- fetchResponse(front, tok) }()
			select {
			case <-up.firstSent:
			case <-time.After(5 * time.Second):
				t.Fatal("upstream did not produce first chunk")
			}
			select {
			case res := <-done:
				t.Fatalf("response committed before validation: %+v", res)
			default:
			}

			ctx := context.Background()
			var err error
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
				if res.err != nil || res.status != http.StatusForbidden || string(res.body) != "access denied\n" {
					t.Fatalf("revoked buffered response = %+v, want 403", res)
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

func TestConcurrencyTruncatedUpstreamBodyDenied(t *testing.T) {
	h := newTestHarness(t)
	up := startStreamingUpstream(t, true)
	front := newStreamingFront(t, h, up)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

	res := fetchResponse(front, tok)
	if res.err != nil || res.status != http.StatusBadGateway || string(res.body) != "upstream returned an invalid response\n" {
		t.Fatalf("truncated response = %+v, want 502", res)
	}
}

// TestConcurrencyBufferedResponsesCompleteWhileOthersRevoked verifies that
// revocation during buffering does not affect unrelated grants.
func TestConcurrencyBufferedResponsesCompleteWhileOthersRevoked(t *testing.T) {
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
		}
	}
	for _, s := range streams {
		go func() { s.done <- fetchResponse(s.front, s.tok) }()
	}
	for i, s := range streams {
		select {
		case <-s.up.firstSent:
		case <-time.After(5 * time.Second):
			t.Fatalf("stream %d: upstream first chunk not sent", i)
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
			case s.revoke && (res.err != nil || res.status != http.StatusForbidden || string(res.body) != "access denied\n"):
				t.Errorf("stream %d: revoked stream returned %+v, want 403", i, res)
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
}
