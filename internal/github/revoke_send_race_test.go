package github

import (
	"bytes"
	"errors"
	"net/http"
	"slices"
	"sync/atomic"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

// revokeInTransport is a RoundTripper that, for the first request matching
// target, revokes synchronously and only then hands the request to a real
// HTTP transport, the way a revoke that returns just before the send would.
type revokeInTransport struct {
	t      *testing.T
	base   http.RoundTripper
	target func(r *http.Request, n int) bool // n: 1-based request index
	revoke func() error

	n       atomic.Int32
	revoked atomic.Bool
	sent    atomic.Pointer[string] // "METHOD /path" of the revoking request
}

func (rt *revokeInTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	n := int(rt.n.Add(1))
	if !rt.revoked.Load() && rt.target(r, n) {
		if err := rt.revoke(); err != nil {
			rt.t.Errorf("revoke: %v", err)
		}
		call := r.Method + " " + r.URL.Path
		rt.sent.Store(&call)
		rt.revoked.Store(true)
	}
	return rt.base.RoundTrip(r)
}

// readOnlyTools make GET requests only; for them the second request is the
// one to stop. Every other multi-call tool is stopped at its first write.
var readOnlyTools = map[string]bool{"issue_view": true, "pr_view": true, "ci_log": true}

// Regression test: no upstream request may be sent once the revoke of its
// grant or session has returned, writes included. The request is already
// built and inside the HTTP client when the revoke happens. The request
// context must therefore be cancelled by the time RevokeGrant or
// RevokeSession returns, so the transport refuses to write it; a watcher
// goroutine that cancels some time later lets the POST, PATCH or PUT
// through in a fraction of runs, so each case repeats.
func TestConcurrencyRevokeBeforeSendStopsRequest(t *testing.T) {
	iters := concSize(8)
	for _, tool := range multiCallTools {
		for _, rk := range revokeKinds {
			t.Run(tool.name+"/"+rk.name, func(t *testing.T) {
				for range iters {
					revokeBeforeSend(t, tool, rk.revoke)
				}
			})
		}
	}
}

func revokeBeforeSend(t *testing.T, tool multiCallTool, revoke func(liveGrant) error) {
	t.Helper()
	mgr := newLiveManager(t)
	g := grantLive(t, mgr, credservice.Identity{}, concAllPairs...)
	fake, srv := newConcFakeGitHub(t)
	defer srv.Close()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	rt := &revokeInTransport{
		t: t, base: transport,
		target: func(*http.Request, int) bool { return false }, // armed after setup
		revoke: func() error { return revoke(g) },
	}
	svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50),
		WithBaseURL(srv.URL), WithAllowInsecureHTTP(),
		WithHTTPClient(&http.Client{Transport: rt}))
	n := 0
	if tool.setup != nil {
		n = tool.setup(t, svc, g)
	}
	base := fake.count()
	skip := int(rt.n.Load())
	// Tool calls run on this goroutine, so no request reads target here.
	rt.target = func(r *http.Request, i int) bool {
		if i <= skip {
			return false
		}
		if readOnlyTools[tool.name] {
			return i == skip+2
		}
		return r.Method != http.MethodGet
	}

	err := tool.call(svc, g, n)
	if !rt.revoked.Load() {
		t.Fatalf("%s: revoke never fired (err=%v)", tool.name, err)
	}
	if !errors.Is(err, credservice.ErrAccessDenied) {
		t.Fatalf("%s: err = %v, want ErrAccessDenied", tool.name, err)
	}
	srv.Close() // waits for in-flight handlers, so the call log is final
	stopped := *rt.sent.Load()
	if calls := fake.callsSince(base); slices.Contains(calls, stopped) {
		t.Fatalf("%s: %s reached GitHub after the revoke returned (upstream calls %v)", tool.name, stopped, calls)
	}
}
