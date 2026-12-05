package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

const (
	liveClientName  = "agent-a"
	liveApprover    = "alice"
	liveGitHubToken = "ghp_live_test_token"
	// liveAPIBase is never dialled: requests go to an in-process transport.
	liveAPIBase  = "http://api.example.com"
	liveBlobBase = "http://blob.example.com"
)

// newLiveManager returns a real, unlocked credential service so grant and
// session revocation go through the production Done-channel plumbing rather
// than a stub.
func newLiveManager(t *testing.T, opts ...credservice.ManagerOption) *credservice.Manager {
	t.Helper()
	cfg := &config.Config{
		Instance: "gw1",
		CredentialGroups: map[string][]string{
			"all-github": {"github:* *"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
			"all-github":             {Principals: []string{"user:" + liveApprover}},
		},
		Lifetimes: config.LifetimesConfig{
			Access:        config.Duration(12 * time.Hour),
			RefreshWindow: config.Duration(24 * time.Hour),
			SessionIdle:   config.Duration(60 * time.Minute),
		},
		GitHub:   githubpolicy.GitHubConfig{Token: liveGitHubToken},
		LoadedAt: time.Now().UTC(),
	}
	mgr, err := credservice.NewUnlocked(cfg, auditlog.New(&bytes.Buffer{}, 50), append([]credservice.ManagerOption{credservice.WithGitHubRepoResolver(githubrepo.Resolve)}, opts...)...)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	return mgr
}

// liveGrant is one approved grant in a real credential service session.
type liveGrant struct {
	mgr        *credservice.Manager
	sessionKey string
	sessionID  string
	grantID    string
}

// grantLive requests and approves pairs for sessionKey (a new session when
// empty) and returns the resulting grant.
func grantLive(t *testing.T, mgr *credservice.Manager, sessionKey string, pairs ...[2]string) liveGrant {
	t.Helper()
	in := credservice.RequestAccessInput{Client: liveClientName, SessionKey: sessionKey}
	for _, p := range pairs {
		in.Pairs = append(in.Pairs, credservice.PairInput{Permission: p[0], Target: p[1]})
	}
	ctx := context.Background()
	req, err := mgr.RequestAccess(ctx, in)
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}
	if req.SessionKey != "" {
		sessionKey = req.SessionKey
	}
	ap, err := mgr.ApproveRequest(ctx, req.RequestID, liveApprover, nil)
	if err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}
	return liveGrant{mgr: mgr, sessionKey: sessionKey, sessionID: req.SessionID, grantID: ap.GrantID}
}

func (g liveGrant) revokeGrant() error {
	return g.mgr.RevokeGrant(context.Background(), g.sessionID, g.grantID, liveApprover, nil)
}

func (g liveGrant) revokeSession() error {
	return g.mgr.RevokeSession(context.Background(), g.sessionID, liveApprover, nil)
}

// revokeKinds covers both ways an owner can end a grant: revoking the grant
// itself (its own context) and revoking the session (the parent context).
var revokeKinds = []struct {
	name   string
	revoke func(liveGrant) error
}{
	{"grant", liveGrant.revokeGrant},
	{"session", liveGrant.revokeSession},
}

func liveCtx() context.Context {
	return WithClientName(context.Background(), liveClientName)
}

// roundTripFunc serves GitHub API requests in-process.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func jsonResponse(r *http.Request, status int, v any) *http.Response {
	b, _ := json.Marshal(v)
	return &http.Response{
		StatusCode:    status,
		Header:        http.Header{"Content-Type": {"application/json"}},
		Body:          io.NopCloser(bytes.NewReader(b)),
		ContentLength: int64(len(b)),
		Request:       r,
	}
}

// fakeGitHubReply returns a canned GitHub API answer for the read endpoints
// used by the revoke tests.
func fakeGitHubReply(r *http.Request) *http.Response {
	switch {
	case r.URL.Host == strings.TrimPrefix(liveBlobBase, "http://"):
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader("--- FAIL: TestWidget\n")),
			Request:    r,
		}
	case strings.HasSuffix(r.URL.Path, "/runs/100/logs"):
		return &http.Response{
			StatusCode: http.StatusFound,
			Header:     http.Header{"Location": {liveBlobBase + "/logs.txt"}},
			Body:       io.NopCloser(strings.NewReader("")),
			Request:    r,
		}
	case strings.HasSuffix(r.URL.Path, "/runs/200/logs"):
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{},
			Body:       io.NopCloser(strings.NewReader("--- FAIL: TestWidget\n")),
			Request:    r,
		}
	case strings.HasSuffix(r.URL.Path, "/actions/runs/55"):
		repoRef := map[string]any{"id": 1001, "full_name": "acme/widgets"}
		return jsonResponse(r, http.StatusOK, map[string]any{
			"id": 55, "event": "push", "head_branch": "main",
			"head_sha":        "0123456789012345678901234567890123456789",
			"head_repository": repoRef, "repository": repoRef,
		})
	case strings.HasSuffix(r.URL.Path, "/git/ref/tags/main"):
		return jsonResponse(r, http.StatusNotFound, map[string]any{"message": "Not Found"})
	case strings.HasSuffix(r.URL.Path, "/git/ref/heads/main"):
		return jsonResponse(r, http.StatusOK, map[string]any{"ref": "refs/heads/main"})
	case strings.HasSuffix(r.URL.Path, "/comments"):
		return jsonResponse(r, http.StatusOK, []map[string]any{{"id": 1, "body": "secret comment"}})
	case strings.HasSuffix(r.URL.Path, "/actions/runs"):
		return jsonResponse(r, http.StatusOK, map[string]any{"total_count": 1, "workflow_runs": []map[string]any{{"id": 9}}})
	case strings.Contains(r.URL.Path, "/pulls/"):
		return jsonResponse(r, http.StatusOK, map[string]any{"number": 42, "title": "secret pr"})
	default:
		return jsonResponse(r, http.StatusOK, map[string]any{"number": 7, "title": "secret issue"})
	}
}

// notFoundReply is an upstream error whose message must not reach the agent
// once the grant has ended.
func notFoundReply(r *http.Request) *http.Response {
	return jsonResponse(r, http.StatusNotFound, map[string]any{"message": "secret upstream message"})
}

// Regression test: a revoke that completes after the gateway's pre-send grant
// check but before the upstream response is read must not let the response
// through, neither its data nor its status or error message. The in-process
// transport revokes synchronously and then answers at once, so the context
// cancellation never gets a chance to abort the request; only a
// post-response grant check can catch it.
func TestConcurrencyRevokeBeforeResponseDeniesResult(t *testing.T) {
	cases := []struct {
		name     string
		revokeOn func(*http.Request) bool
		reply    func(*http.Request) *http.Response // nil: fakeGitHubReply
		call     func(*Service, string) (any, error)
	}{
		{
			name:     "issue_view",
			revokeOn: func(r *http.Request) bool { return r.URL.Path == "/repos/acme/widgets/issues/7" },
			call: func(s *Service, key string) (any, error) {
				return s.IssueView(liveCtx(), IssueViewInput{SessionKey: key, Repo: "acme/widgets", Number: 7})
			},
		},
		{
			name:     "pr_view comments (last of two calls)",
			revokeOn: func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/issues/42/comments") },
			call: func(s *Service, key string) (any, error) {
				return s.PRView(liveCtx(), PRViewInput{SessionKey: key, Repo: "acme/widgets", Number: 42, IncludeComments: true})
			},
		},
		{
			name:     "ci_runs",
			revokeOn: func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/actions/runs") },
			call: func(s *Service, key string) (any, error) {
				return s.CIRuns(liveCtx(), CIRunsInput{SessionKey: key, Repo: "acme/widgets"})
			},
		},
		{
			name:     "ci_log redirect download",
			revokeOn: func(r *http.Request) bool { return r.URL.Path == "/logs.txt" },
			call: func(s *Service, key string) (any, error) {
				return s.CILog(liveCtx(), CILogInput{SessionKey: key, Repo: "acme/widgets", RunID: 100})
			},
		},
		{
			name:     "ci_log direct body",
			revokeOn: func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/runs/200/logs") },
			call: func(s *Service, key string) (any, error) {
				return s.CILog(liveCtx(), CILogInput{SessionKey: key, Repo: "acme/widgets", RunID: 200})
			},
		},
		{
			name:     "issue_view 404",
			revokeOn: func(r *http.Request) bool { return r.URL.Path == "/repos/acme/widgets/issues/7" },
			reply:    notFoundReply,
			call: func(s *Service, key string) (any, error) {
				return s.IssueView(liveCtx(), IssueViewInput{SessionKey: key, Repo: "acme/widgets", Number: 7})
			},
		},
		{
			name:     "ci_log direct 404",
			revokeOn: func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/runs/200/logs") },
			reply:    notFoundReply,
			call: func(s *Service, key string) (any, error) {
				return s.CILog(liveCtx(), CILogInput{SessionKey: key, Repo: "acme/widgets", RunID: 200})
			},
		},
		{
			name:     "ci_log redirect 404",
			revokeOn: func(r *http.Request) bool { return r.URL.Path == "/logs.txt" },
			reply:    notFoundReply,
			call: func(s *Service, key string) (any, error) {
				return s.CILog(liveCtx(), CILogInput{SessionKey: key, Repo: "acme/widgets", RunID: 100})
			},
		},
		{
			// A 404 on the tag lookup means "not a tag, go on"; read after
			// a revoke it must not be acted on.
			name:     "ci_rerun tag lookup 404",
			revokeOn: func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/git/ref/tags/main") },
			reply:    notFoundReply,
			call: func(s *Service, key string) (any, error) {
				return s.CIRerun(liveCtx(), CIRerunInput{SessionKey: key, Repo: "acme/widgets", RunID: 55})
			},
		},
		{
			// A 404 on the branch lookup means "branch not found", a policy
			// denial; read after a revoke it is an authorization failure.
			name:     "ci_rerun branch lookup 404",
			revokeOn: func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/git/ref/heads/main") },
			reply:    notFoundReply,
			call: func(s *Service, key string) (any, error) {
				return s.CIRerun(liveCtx(), CIRerunInput{SessionKey: key, Repo: "acme/widgets", RunID: 55})
			},
		},
	}
	for _, tc := range cases {
		for _, rk := range revokeKinds {
			t.Run(tc.name+"/"+rk.name, func(t *testing.T) {
				mgr := newLiveManager(t)
				g := grantLive(t, mgr, "",
					[2]string{"github:read", "acme/widgets"},
					[2]string{"github:ci-rerun", "acme/widgets"},
				)
				var revoked, after atomic.Bool
				rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
					if revoked.Load() {
						after.Store(true)
					}
					if tc.revokeOn(r) && !revoked.Swap(true) {
						if err := rk.revoke(g); err != nil {
							t.Errorf("revoke: %v", err)
						}
						if tc.reply != nil {
							return tc.reply(r), nil
						}
					}
					return fakeGitHubReply(r), nil
				})
				svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50),
					WithBaseURL(liveAPIBase),
					WithAllowInsecureHTTP(),
					WithHTTPClient(&http.Client{Transport: rt}),
				)
				res, err := tc.call(svc, g.sessionKey)
				if !revoked.Load() {
					t.Fatalf("revoke hook never fired (err=%v)", err)
				}
				if !errors.Is(err, credservice.ErrAccessDenied) {
					t.Fatalf("err = %v (result %+v), want ErrAccessDenied for a response read after revoke returned", err, res)
				}
				if after.Load() {
					t.Fatalf("a request was sent after the revoke")
				}
			})
		}
	}
}

// A revoke that lands while the first upstream call of a multi-call tool is
// being served stops the tool there: the fake GitHub signals once call 1
// arrived, the test revokes, then the fake answers normally. The tool must
// report access denied and never issue call 2.
func TestConcurrencyRevokeDuringFirstCallStopsTool(t *testing.T) {
	cases := []struct {
		name  string
		first string // "METHOD /path" of call 1
		call  func(*Service, string) error
	}{
		{
			name:  "issue_view comments",
			first: "GET /repos/acme/widgets/issues/7",
			call: func(s *Service, key string) error {
				_, err := s.IssueView(liveCtx(), IssueViewInput{SessionKey: key, Repo: "acme/widgets", Number: 7, IncludeComments: true})
				return err
			},
		},
		{
			name:  "issue_comment",
			first: "GET /repos/acme/widgets/issues/7",
			call: func(s *Service, key string) error {
				_, err := s.IssueComment(liveCtx(), IssueCommentInput{SessionKey: key, Repo: "acme/widgets", Number: 7, Body: "hi"})
				return err
			},
		},
		{
			name:  "issue_set_state",
			first: "GET /repos/acme/widgets/issues/7",
			call: func(s *Service, key string) error {
				_, err := s.IssueSetState(liveCtx(), IssueSetStateInput{SessionKey: key, Repo: "acme/widgets", Number: 7, State: "closed"})
				return err
			},
		},
	}
	for _, tc := range cases {
		for _, rk := range revokeKinds {
			t.Run(tc.name+"/"+rk.name, func(t *testing.T) {
				mgr := newLiveManager(t)
				g := grantLive(t, mgr, "",
					[2]string{"github:read", "acme/widgets"},
					[2]string{"github:comment", "acme/widgets"},
					[2]string{"github:issue", "acme/widgets"},
				)
				var (
					calls    atomic.Int32
					arrived  = make(chan struct{})
					released = make(chan struct{})
				)
				release := sync.OnceFunc(func() { close(released) })
				srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					n := calls.Add(1)
					got := r.Method + " " + r.URL.Path
					if n > 1 {
						t.Errorf("upstream call %d (%s) made after revoke", n, got)
					} else if got != tc.first {
						t.Errorf("first call = %q, want %q", got, tc.first)
					}
					if n == 1 {
						close(arrived)
						<-released
					}
					w.Header().Set("Content-Type", "application/json")
					_ = json.NewEncoder(w).Encode(map[string]any{"number": 7, "title": "t", "state": "open"})
				}))
				defer srv.Close()
				// Runs before srv.Close even on t.Fatal, so the held handler
				// never blocks the shutdown.
				defer release()
				svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv.URL), WithAllowInsecureHTTP())

				errc := make(chan error, 1)
				go func() { errc <- tc.call(svc, g.sessionKey) }()
				select {
				case <-arrived:
				case err := <-errc:
					t.Fatalf("tool returned before its first upstream call: %v", err)
				}
				if err := rk.revoke(g); err != nil {
					t.Fatalf("revoke: %v", err)
				}
				release()
				if err := <-errc; !errors.Is(err, credservice.ErrAccessDenied) {
					t.Fatalf("err = %v, want ErrAccessDenied", err)
				}
				if n := calls.Load(); n != 1 {
					t.Fatalf("upstream calls = %d, want 1", n)
				}
			})
		}
	}
}
