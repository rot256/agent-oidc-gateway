package github

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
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
	stopped atomic.Int32 // index of the revoking request
}

func (rt *revokeInTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	n := int(rt.n.Add(1))
	if !rt.revoked.Load() && rt.target(r, n) {
		if err := rt.revoke(); err != nil {
			rt.t.Errorf("revoke: %v", err)
		}
		rt.stopped.Store(int32(n))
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
	fake, srv := newConcFakeGitHub(t, g.identity)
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
		return r.Method != http.MethodGet && r.URL.Path != "/graphql"
	}

	err := tool.call(svc, g, n)
	if !rt.revoked.Load() {
		t.Fatalf("%s: revoke never fired (err=%v)", tool.name, err)
	}
	if !errors.Is(err, credservice.ErrAccessDenied) {
		t.Fatalf("%s: err = %v, want ErrAccessDenied", tool.name, err)
	}
	srv.Close() // waits for in-flight handlers, so the call log is final
	if calls := fake.callsSince(base); len(calls) != int(rt.stopped.Load())-skip-1 {
		t.Fatalf("%s: upstream received a request after revoke (calls %v)", tool.name, calls)
	}
}

func TestMergeAtTransportRequiresBothGrants(t *testing.T) {
	for _, revokePR := range []bool{false, true} {
		name := "merge grant"
		if revokePR {
			name = "PR grant"
		}
		t.Run(name, func(t *testing.T) {
			mgr := newLiveManager(t)
			own := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pr", "acme/widgets"})
			merge := grantLive(t, mgr, own.identity, [2]string{"github:merge", "acme/widgets@main"})
			fake, srv := newConcFakeGitHub(t, own.identity)
			defer srv.Close()
			revoke := merge.revokeGrant
			if revokePR {
				revoke = own.revokeGrant
			}
			transport := http.DefaultTransport.(*http.Transport).Clone()
			defer transport.CloseIdleConnections()
			reached := false
			wrapped := roundTripFunc(func(r *http.Request) (*http.Response, error) {
				if r.Method == http.MethodPut {
					reached = true
					if err := revoke(); err != nil {
						t.Errorf("revoke: %v", err)
					}
					if r.Context().Err() == nil {
						t.Error("request cancellation must complete with grant revocation")
					}
				}
				return transport.RoundTrip(r)
			})
			s := NewService(mgr, nil, WithBaseURL(srv.URL), WithAllowInsecureHTTP(), WithHTTPClient(&http.Client{Transport: wrapped}))
			number := createOwnedPR(t, s, own)
			before := fake.count()
			_, err := s.PRMerge(t.Context(), PRMergeInput{Identity: own.identity, Repo: "acme/widgets", Number: number, Method: "squash", ExpectedHeadSHA: concHeadSHA})
			if !reached || !errors.Is(err, credservice.ErrAccessDenied) {
				t.Fatalf("merge reached transport=%t error=%v", reached, err)
			}
			for _, call := range fake.callsSince(before) {
				if strings.HasPrefix(call, "PUT ") {
					t.Fatalf("received %s after revocation", call)
				}
			}
		})
	}
}
