package credservice

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog/logpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// logsServer serves the agent handler on a real TLS listener, so the logs
// route runs against net/http's own response writers rather than a recorder.
type logsServer struct {
	srv    *httptest.Server
	m      *Manager
	reader *http.Request
	// returned receives once for every request whose handler has returned.
	returned chan struct{}
	identity Identity
	auth     *AuthorizationResult
}

func newLogsServer(t *testing.T, windowBytes int, http2 bool) *logsServer {
	t.Helper()
	log := auditlog.New(io.Discard, 0, auditlog.WithWindowMaxBytes(windowBytes))
	m, err := newTestManager(t, logsConfig(t), log)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	reader, _ := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "reader")
	for i := range windowBytes / 150 {
		log.Info("agent_control", "method", "GET", "route", "/gw/v1/capabilities", "status", 200, "duration_ms", i)
	}
	ls := &logsServer{m: m, reader: reader, returned: make(chan struct{}, 1024)}
	ls.grant(t)
	h := m.AgentHandler()
	ls.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() { ls.returned <- struct{}{} }()
		// The listener is the test's own; present the reader's verified
		// client certificate as the gateway's TLS listener would.
		r.TLS = reader.TLS
		h.ServeHTTP(w, r)
	}))
	ls.srv.EnableHTTP2 = http2
	ls.srv.StartTLS()
	t.Cleanup(ls.srv.Close)
	return ls
}

// grant approves gateway:logs for the reader.
func (ls *logsServer) grant(t *testing.T) {
	t.Helper()
	grantLogs(t, ls.m, ls.reader)
	// A release ends the identity's session; admit the peer afresh.
	ls.identity = admitTestPeer(t, ls.m, ls.reader)
	auth, err := ls.m.Authorize(WithoutGrantActivity(t.Context()), ls.identity, logpolicy.Pair())
	if err != nil {
		t.Fatal(err)
	}
	ls.auth = auth
}

// revoke revokes the reader's gateway:logs grant as an approver.
func (ls *logsServer) revoke() error {
	return ls.m.RevokeGrant(context.Background(), ls.auth.SessionID, ls.auth.GrantID, concApprover, nil)
}

// release releases all of the reader's access, as gw rm --all does.
func (ls *logsServer) release() error {
	return ls.m.ReleaseAccess(context.Background(), ls.identity)
}

func (ls *logsServer) get(t *testing.T) *http.Response {
	t.Helper()
	resp, err := ls.srv.Client().Get(ls.srv.URL + routeLogs)
	if err != nil {
		t.Fatal(err)
	}
	return resp
}

// waitReturned waits for one handler to return.
func (ls *logsServer) waitReturned(t *testing.T, what string) {
	t.Helper()
	select {
	case <-ls.returned:
	case <-time.After(10 * time.Second):
		t.Fatalf("the logs handler did not return after %s", what)
	}
}

// An HTTP/2 client that closes the stream mid-transfer must not crash the
// gateway: the handler waits for its grant watcher before net/http releases
// the response writer.
func TestAgentLogsHTTP2ClientAbort(t *testing.T) {
	ls := newLogsServer(t, 8<<20, true)
	for range 300 {
		resp := ls.get(t)
		if resp.ProtoMajor != 2 {
			t.Fatalf("proto = %s, want HTTP/2", resp.Proto)
		}
		if _, err := io.ReadFull(resp.Body, make([]byte, 64<<10)); err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		ls.waitReturned(t, "the client closed the stream")
	}
	// Give a watcher that outlived its handler time to fire.
	time.Sleep(200 * time.Millisecond)
}

// Ending the grant while an HTTP/2 client reads gives the client a failed
// transfer, and the gateway survives the grant watcher firing at any point.
func TestAgentLogsHTTP2GrantEndsMidStream(t *testing.T) {
	for _, end := range []string{"revoke", "release"} {
		t.Run(end, func(t *testing.T) {
			ls := newLogsServer(t, 8<<20, true)
			endGrant := ls.revoke
			if end == "release" {
				endGrant = ls.release
			}
			for i := range 40 {
				if i > 0 {
					ls.grant(t)
				}
				resp := ls.get(t)
				type result struct {
					n   int64
					err error
				}
				done := make(chan result, 1)
				go func() { n, err := io.Copy(io.Discard, resp.Body); done <- result{n, err} }()
				time.Sleep(time.Duration(i%5) * time.Millisecond)
				if err := endGrant(); err != nil {
					t.Fatal(err)
				}
				res := <-done
				resp.Body.Close()
				if res.err == nil && res.n < resp.ContentLength {
					t.Fatalf("client saw a clean end after %d of %d bytes", res.n, resp.ContentLength)
				}
				ls.waitReturned(t, "the grant ended")
			}
			// Give a watcher that outlived its handler time to fire.
			time.Sleep(200 * time.Millisecond)
		})
	}
}

// A client that stops reading leaves the handler blocked in Write. Ending
// the grant must still end the transfer: the watcher moves the write
// deadline to now, which unblocks the write.
func TestAgentLogsGrantEndUnblocksStalledWriter(t *testing.T) {
	for _, tc := range []struct {
		name  string
		http2 bool
	}{{"http1", false}, {"http2", true}} {
		t.Run(tc.name, func(t *testing.T) {
			// Larger than loopback socket buffers and the HTTP/2 stream
			// window together, so the handler blocks.
			ls := newLogsServer(t, 24<<20, tc.http2)
			resp := ls.get(t)
			defer resp.Body.Close()
			if (resp.ProtoMajor == 2) != tc.http2 {
				t.Fatalf("proto = %s", resp.Proto)
			}
			select {
			case <-ls.returned:
				t.Fatal("the handler finished without the client reading; the test needs a stalled writer")
			case <-time.After(300 * time.Millisecond):
			}
			if err := ls.revoke(); err != nil {
				t.Fatal(err)
			}
			ls.waitReturned(t, "the grant was revoked while the client stalled")
		})
	}
}

// One identity holds at most one logs transfer at a time: a transfer may take
// up to enrollproto.LogsTransferTimeout, and each one holds a full window.
func TestAgentLogsOneTransferPerIdentity(t *testing.T) {
	ls := newLogsServer(t, 8<<20, true)
	other, _ := enrolled.Request(t, ls.m.AgentHandler(), enrolled.Origin, enrolled.Token, "other")
	grantLogs(t, ls.m, other)

	first := ls.get(t)
	defer first.Body.Close()
	if first.StatusCode != http.StatusOK {
		t.Fatalf("first logs read = %d", first.StatusCode)
	}

	second := ls.get(t)
	body, _ := io.ReadAll(second.Body)
	second.Body.Close()
	var problem struct {
		Error apiProblem `json:"error"`
	}
	if second.StatusCode != http.StatusTooManyRequests || json.Unmarshal(body, &problem) != nil || problem.Error.Code != errcode.LimitReached {
		t.Fatalf("second concurrent logs read = %d %.200s, want 429 %s", second.StatusCode, body, errcode.LimitReached)
	}
	ls.waitReturned(t, "the refused read")

	// The limit is per identity: another agent still reads.
	req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, enrolled.Origin+routeLogs, nil)
	req.TLS = other.TLS
	rec := httptest.NewRecorder()
	ls.m.AgentHandler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("another identity's logs read = %d: %s", rec.Code, rec.Body)
	}

	// Ending the first transfer frees the slot.
	first.Body.Close()
	ls.waitReturned(t, "the first client went away")
	third := ls.get(t)
	n, err := io.Copy(io.Discard, third.Body)
	third.Body.Close()
	if third.StatusCode != http.StatusOK || err != nil || n != third.ContentLength {
		t.Fatalf("logs read after the first ended = %d, %d of %d bytes, %v", third.StatusCode, n, third.ContentLength, err)
	}
}
