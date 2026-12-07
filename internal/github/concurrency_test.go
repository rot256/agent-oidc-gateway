package github

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

const concHeadSHA = "0123456789012345678901234567890123456789"

// concSize returns full under a normal run and a reduced workload under
// -short so the race-enabled CI loop stays fast.
func concSize(full int) int {
	if testing.Short() {
		return max(1, full/4)
	}
	return full
}

// isAuthzErr reports whether err is an authorization failure: a revoked or
// expired grant yields ErrAccessDenied, a revoked session ErrInvalidSession.
func isAuthzErr(err error) bool {
	return errors.Is(err, credservice.ErrAccessDenied) || errors.Is(err, credservice.ErrInvalidSession) || errors.Is(err, credservice.ErrConfigChanged)
}

// waitForGoroutines polls until the goroutine count drops back to baseline.
func waitForGoroutines(t *testing.T, baseline int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		n := runtime.NumGoroutine()
		if n <= baseline {
			return
		}
		if time.Now().After(deadline) {
			buf := make([]byte, 1<<20)
			buf = buf[:runtime.Stack(buf, true)]
			t.Fatalf("goroutines = %d, want <= %d\n%s", n, baseline, buf)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// hookAuthorizer wraps the real credential service and runs before() ahead
// of every Authorize so a test can revoke exactly between two upstream calls.
type hookAuthorizer struct {
	*credservice.Manager
	before atomic.Pointer[func()]
}

func (h *hookAuthorizer) Authorize(ctx context.Context, identity credservice.Identity, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	if f := h.before.Load(); f != nil {
		(*f)()
	}
	return h.Manager.Authorize(ctx, identity, pair)
}

func (h *hookAuthorizer) CapturePROwnership(ctx context.Context, identity credservice.Identity, owner, repo string, number int) (*credservice.PROwnershipCandidate, error) {
	if f := h.before.Load(); f != nil {
		(*f)()
	}
	return h.Manager.CapturePROwnership(ctx, identity, owner, repo, number)
}

func (h *hookAuthorizer) VerifyOwnedPR(ctx context.Context, identity credservice.Identity, cand *credservice.PROwnershipCandidate, meta credservice.OwnedPRMetadata) (*credservice.AuthorizationResult, error) {
	if f := h.before.Load(); f != nil {
		(*f)()
	}
	return h.Manager.VerifyOwnedPR(ctx, identity, cand, meta)
}

func (h *hookAuthorizer) VerifyCIRerun(ctx context.Context, identity credservice.Identity, cand *credservice.GitHubGrantCandidate, number int, meta credservice.OwnedPRMetadata) (*credservice.AuthorizationResult, error) {
	if f := h.before.Load(); f != nil {
		(*f)()
	}
	return h.Manager.VerifyCIRerun(ctx, identity, cand, number, meta)
}

// concFakeGitHub is a stateful fake GitHub REST API for acme/widgets that
// records every request and lets a test intercept them.
type concFakeGitHub struct {
	t         *testing.T
	srvURL    string
	rerunHead string

	mu       sync.Mutex
	calls    []string    // "METHOD /path" in arrival order
	perNum   map[int]int // requests per issue/PR number
	prHeads  map[int]string
	nextPR   int
	late     []string // requests marked with afterRevokeHeader
	intercep func(w http.ResponseWriter, r *http.Request) bool
}

// afterRevokeHeader marks a request whose RoundTrip began after the revoke
// had returned; such a request must never reach the fake.
const afterRevokeHeader = "X-Test-After-Revoke"

func newConcFakeGitHub(t *testing.T, identity credservice.Identity) (*concFakeGitHub, *httptest.Server) {
	f := &concFakeGitHub{t: t, rerunHead: identity.BranchPrefix().String() + "fix", perNum: map[int]int{}, prHeads: map[int]string{}, nextPR: 100}
	srv := httptest.NewServer(f)
	f.srvURL = srv.URL
	return f, srv
}

func (f *concFakeGitHub) setIntercept(fn func(w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	f.intercep = fn
	f.mu.Unlock()
}

func (f *concFakeGitHub) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *concFakeGitHub) callsSince(n int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.calls[n:]...)
}

func (f *concFakeGitHub) lateCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.late...)
}

func (f *concFakeGitHub) numCount(n int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.perNum[n]
}

var concRepoPath = "/repositories/" + strconv.FormatInt(githubrepo.ID("acme/widgets"), 10)

func (f *concFakeGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	segs := strings.Split(strings.TrimPrefix(strings.TrimPrefix(r.URL.Path, "/repos/acme/widgets"), concRepoPath), "/")
	num := 0
	var request graphTestRequest
	if r.URL.Path == "/graphql" {
		_ = json.Unmarshal(body, &request)
		num = request.Variables.Number
	} else if len(segs) >= 3 && (segs[1] == "issues" || segs[1] == "pulls") {
		num, _ = strconv.Atoi(segs[2])
	}

	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if r.Header.Get(afterRevokeHeader) != "" {
		f.late = append(f.late, r.Method+" "+r.URL.Path)
	}
	if num > 0 {
		f.perNum[num]++
	}
	intercept := f.intercep
	f.mu.Unlock()

	if intercept != nil && intercept(w, r) {
		return
	}
	if r.URL.Path != "/blob/logs.txt" && r.Header.Get("Authorization") != "Bearer "+liveGitHubToken {
		f.t.Errorf("%s %s: missing GitHub token", r.Method, r.URL.Path)
	}

	w.Header().Set("Content-Type", "application/json")
	writeJSON := func(status int, v any) {
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}
	repoRef := map[string]any{"id": githubrepo.ID("acme/widgets"), "full_name": "acme/widgets"}
	path := r.URL.Path
	switch {
	case path == "/graphql" && strings.Contains(request.Query, "GatewayMergeGuard"):
		f.mu.Lock()
		head := f.prHeads[num]
		f.mu.Unlock()
		writeJSON(http.StatusOK, graphMergeResponse(num, githubrepo.ID("acme/widgets"), head, "main", concHeadSHA, false))
	case path == "/graphql":
		writeJSON(http.StatusOK, graphViewResponse(request, githubrepo.ID("acme/widgets")))
	case path == "/blob/logs.txt":
		_, _ = w.Write([]byte("--- FAIL: TestWidget\n"))
	case r.Method == http.MethodGet && path == "/repos/acme/widgets":
		writeJSON(http.StatusOK, map[string]any{"id": githubrepo.ID("acme/widgets"), "full_name": "acme/widgets", "default_branch": "main"})
	case path == concRepoPath+"/actions/jobs/101/logs":
		http.Redirect(w, r, f.srvURL+"/blob/logs.txt", http.StatusFound)
	case path == concRepoPath+"/actions/runs/100/jobs":
		writeJSON(http.StatusOK, map[string]any{"jobs": []workflowJob{{ID: 101, RunID: 100, Name: "tests", Conclusion: "failure"}}})
	case r.Method == http.MethodGet && strings.HasPrefix(path, concRepoPath+"/git/ref/tags/"):
		w.WriteHeader(http.StatusNotFound)
	case r.Method == http.MethodGet && path == concRepoPath+"/actions/runs/55":
		writeJSON(http.StatusOK, map[string]any{
			"id": 55, "event": "push", "head_branch": f.rerunHead, "head_sha": concHeadSHA,
			"head_repository": repoRef, "repository": repoRef,
		})
	case r.Method == http.MethodPost && path == concRepoPath+"/actions/runs/55/rerun":
		writeJSON(http.StatusCreated, map[string]any{})
	case r.Method == http.MethodPost && path == "/repos/acme/widgets/pulls":
		var in struct {
			Head string `json:"head"`
		}
		_ = json.Unmarshal(body, &in)
		f.mu.Lock()
		f.nextPR++
		n := f.nextPR
		f.prHeads[n] = in.Head
		f.mu.Unlock()
		writeJSON(http.StatusCreated, map[string]any{"number": n, "state": "open", "head": map[string]any{"ref": in.Head}})
	case num > 0 && segs[1] == "pulls" && len(segs) == 4 && segs[3] == "merge":
		writeJSON(http.StatusOK, map[string]any{"merged": true, "sha": concHeadSHA})
	case num > 0 && segs[1] == "pulls" && len(segs) == 3:
		f.mu.Lock()
		head, ok := f.prHeads[num]
		f.mu.Unlock()
		if !ok {
			head = "feature/other"
		}
		writeJSON(http.StatusOK, map[string]any{
			"number": num, "state": "open",
			"head": map[string]any{"ref": head, "sha": concHeadSHA, "repo": repoRef},
			"base": map[string]any{"ref": "main", "sha": concHeadSHA, "repo": repoRef},
		})
	case num > 0 && len(segs) == 4 && segs[3] == "comments" && r.Method == http.MethodPost:
		writeJSON(http.StatusCreated, map[string]any{"id": num, "body": "ok"})
	case num > 0 && len(segs) == 4 && segs[3] == "comments":
		writeJSON(http.StatusOK, []map[string]any{{"id": num, "node_id": "RC1", "body": "c", "created_at": fixtureDate, "updated_at": fixtureDate, "html_url": "https://github.com/acme/widgets/pull/1#discussion_r1"}})
	case num > 0 && segs[1] == "issues":
		writeJSON(http.StatusOK, map[string]any{"number": num, "title": "t", "state": "open"})
	default:
		writeJSON(http.StatusNotFound, map[string]any{"message": "Not Found"})
	}
}

// concAllPairs is the grant used by the multi-call tests: every GitHub
// permission repo-wide, except merge which is narrowed to the main branch
// so pr_merge takes its multi-call (fetch, re-fetch, merge) path.
var concAllPairs = [][2]string{
	{"github:read", "acme/widgets"},
	{"github:comment", "acme/widgets"},
	{"github:issue", "acme/widgets"},
	{"github:pr", "acme/widgets"},
	{"github:ci-rerun", "acme/widgets"},
	{"github:merge", "acme/widgets@main"},
}

type multiCallTool struct {
	name string
	// setup runs before the revoke is armed and returns the target number
	// (only pr_edit and pr_comment need one: a PR created by the session).
	setup      func(t *testing.T, s *Service, g liveGrant) int
	call       func(s *Service, g liveGrant, n int) error
	first      func(n int) string   // "METHOD /path" of the first upstream call
	preReauth  func(n int) []string // upstream read calls before s.auth re-authorizes, if > 1
	pinnedRead bool                 // paging stays under one exact grant instead of re-authorizing
}

func createOwnedPR(t *testing.T, s *Service, g liveGrant) int {
	t.Helper()
	res, err := s.PRCreate(liveCtx(), PRCreateInput{
		Identity: g.identity, Repo: "acme/widgets", Title: "Fix",
		Head: g.identity.BranchPrefix().String() + "fix",
	})
	if err != nil {
		t.Fatalf("setup PRCreate: %v", err)
	}
	return res.Number
}

var multiCallTools = []multiCallTool{
	{
		name:       "issue_view",
		pinnedRead: true,
		call: func(s *Service, g liveGrant, _ int) error {
			_, err := s.IssueView(liveCtx(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 7, IncludeComments: true})
			return err
		},
		first: func(int) string { return "POST /graphql" },
	},
	{
		name:       "pr_view",
		pinnedRead: true,
		call: func(s *Service, g liveGrant, _ int) error {
			_, err := s.PRView(liveCtx(), PRViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 42, IncludeComments: true})
			return err
		},
		first: func(int) string { return "POST /graphql" },
	},
	{
		name: "issue_comment",
		call: func(s *Service, g liveGrant, _ int) error {
			_, err := s.IssueComment(liveCtx(), IssueCommentInput{Identity: g.identity, Repo: "acme/widgets", Number: 7, Body: "hi"})
			return err
		},
		first: func(int) string { return "GET /repos/acme/widgets/issues/7" },
	},
	{
		name: "issue_set_state",
		call: func(s *Service, g liveGrant, _ int) error {
			_, err := s.IssueSetState(liveCtx(), IssueSetStateInput{Identity: g.identity, Repo: "acme/widgets", Number: 7, State: "closed"})
			return err
		},
		first: func(int) string { return "GET /repos/acme/widgets/issues/7" },
	},
	{
		name: "pr_create",
		call: func(s *Service, g liveGrant, _ int) error {
			_, err := s.PRCreate(liveCtx(), PRCreateInput{Identity: g.identity, Repo: "acme/widgets", Title: "Fix", Head: g.identity.BranchPrefix().String() + "fix"})
			return err
		},
		first: func(int) string { return "GET /repos/acme/widgets" },
	},
	{
		name:  "pr_edit",
		setup: createOwnedPR,
		call: func(s *Service, g liveGrant, n int) error {
			title := "Updated"
			_, err := s.PREdit(liveCtx(), PREditInput{Identity: g.identity, Repo: "acme/widgets", Number: n, Title: &title})
			return err
		},
		first: func(int) string { return "GET /repos/acme/widgets" },
		preReauth: func(n int) []string {
			return []string{"GET /repos/acme/widgets", "GET /repos/acme/widgets/pulls/" + strconv.Itoa(n)}
		},
	},
	{
		name:  "pr_comment",
		setup: createOwnedPR,
		call: func(s *Service, g liveGrant, n int) error {
			_, err := s.PRComment(liveCtx(), PRCommentInput{Identity: g.identity, Repo: "acme/widgets", Number: n, Body: "hi"})
			return err
		},
		first: func(int) string { return "GET /repos/acme/widgets" },
		preReauth: func(n int) []string {
			return []string{"GET /repos/acme/widgets", "GET /repos/acme/widgets/pulls/" + strconv.Itoa(n)}
		},
	},
	{
		name:  "pr_merge",
		setup: createOwnedPR,
		call: func(s *Service, g liveGrant, n int) error {
			_, err := s.PRMerge(liveCtx(), PRMergeInput{Identity: g.identity, Repo: "acme/widgets", Number: n, Method: "squash", ExpectedHeadSHA: concHeadSHA})
			return err
		},
		first: func(int) string { return "GET /repos/acme/widgets" },
		preReauth: func(n int) []string {
			return []string{"GET /repos/acme/widgets", "GET /repos/acme/widgets/pulls/" + strconv.Itoa(n)}
		},
	},
	{
		name: "ci_rerun",
		call: func(s *Service, g liveGrant, _ int) error {
			_, err := s.CIRerun(liveCtx(), CIRerunInput{Identity: g.identity, Repo: "acme/widgets", RunID: 55})
			return err
		},
		first: func(int) string { return "GET " + concRepoPath + "/actions/runs/55" },
	},
	{
		name: "ci_log",
		call: func(s *Service, g liveGrant, _ int) error {
			_, err := s.CILog(liveCtx(), CILogInput{Identity: g.identity, Repo: "acme/widgets", RunID: 100})
			return err
		},
		first: func(int) string { return "GET " + concRepoPath + "/actions/runs/100/jobs" },
		preReauth: func(int) []string {
			return []string{"GET " + concRepoPath + "/actions/runs/100/jobs", "GET " + concRepoPath + "/actions/jobs/101/logs"}
		},
	},
}

// Every multi-call tool runs to completion against the fake when nothing is
// revoked, so the revoke tests below stop them for the right reason.
func TestConcurrencyMultiCallToolsBaseline(t *testing.T) {
	for _, tool := range multiCallTools {
		t.Run(tool.name, func(t *testing.T) {
			mgr := newLiveManager(t)
			g := grantLive(t, mgr, credservice.Identity{}, concAllPairs...)
			fake, srv := newConcFakeGitHub(t, g.identity)
			defer srv.Close()
			svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv.URL), WithAllowInsecureHTTP())
			n := 0
			if tool.setup != nil {
				n = tool.setup(t, svc, g)
			}
			base := fake.count()
			if err := tool.call(svc, g, n); err != nil {
				t.Fatalf("%s without revoke: %v", tool.name, err)
			}
			calls := fake.callsSince(base)
			if len(calls) < 2 || calls[0] != tool.first(n) {
				t.Fatalf("%s upstream calls = %v, want >= 2 starting with %q", tool.name, calls, tool.first(n))
			}
		})
	}
}

// A revoke between the upstream calls of a multi-call tool stops it after
// call 1, for both mechanisms the service uses: re-authorizing before every
// call (revoke lands between calls) and cancelling the in-flight request
// when the grant's Done channel closes (revoke lands during call 1).
func TestConcurrencyRevokeStopsMultiCallTools(t *testing.T) {
	for _, tool := range multiCallTools {
		for _, rk := range revokeKinds {
			if !tool.pinnedRead {
				t.Run(tool.name+"/"+rk.name+"/between-calls", func(t *testing.T) {
					mgr := newLiveManager(t)
					hook := &hookAuthorizer{Manager: mgr}
					g := grantLive(t, mgr, credservice.Identity{}, concAllPairs...)
					fake, srv := newConcFakeGitHub(t, g.identity)
					defer srv.Close()
					svc := NewService(hook, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv.URL), WithAllowInsecureHTTP())
					n := 0
					if tool.setup != nil {
						n = tool.setup(t, svc, g)
					}
					base := fake.count()
					var revoked atomic.Bool
					before := func() {
						// The first Authorize after call 1 was answered: calls are
						// sequential, so call 1 completed before this point.
						if fake.count() > base && !revoked.Swap(true) {
							if err := rk.revoke(g); err != nil {
								t.Errorf("revoke: %v", err)
							}
						}
					}
					hook.before.Store(&before)

					err := tool.call(svc, g, n)
					if !revoked.Load() {
						t.Fatalf("tool never re-authorized after call 1 (err=%v)", err)
					}
					if !isAuthzErr(err) {
						t.Fatalf("err = %v, want an authorization error", err)
					}
					wantCalls := []string{tool.first(n)}
					if tool.preReauth != nil {
						wantCalls = tool.preReauth(n)
					}
					if calls := fake.callsSince(base); fmt.Sprint(calls) != fmt.Sprint(wantCalls) {
						t.Fatalf("upstream calls = %v, want %v", calls, wantCalls)
					}
				})
			}

			t.Run(tool.name+"/"+rk.name+"/in-flight", func(t *testing.T) {
				mgr := newLiveManager(t)
				g := grantLive(t, mgr, credservice.Identity{}, concAllPairs...)
				fake, srv := newConcFakeGitHub(t, g.identity)
				defer srv.Close()
				svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv.URL), WithAllowInsecureHTTP())
				n := 0
				if tool.setup != nil {
					n = tool.setup(t, svc, g)
				}
				base := fake.count()
				arrived := make(chan struct{})
				var cancelled atomic.Bool
				var once sync.Once
				fake.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
					first := false
					once.Do(func() { first = true })
					if !first {
						t.Errorf("upstream call %s %s made after revoke", r.Method, r.URL.Path)
						w.WriteHeader(http.StatusTeapot)
						return true
					}
					close(arrived)
					select {
					case <-r.Context().Done():
						cancelled.Store(true)
					case <-time.After(5 * time.Second):
						t.Errorf("in-flight call was not cancelled by revoke")
					}
					return true
				})

				errc := make(chan error, 1)
				go func() { errc <- tool.call(svc, g, n) }()
				select {
				case <-arrived:
				case err := <-errc:
					t.Fatalf("tool returned before its first upstream call: %v", err)
				}
				if err := rk.revoke(g); err != nil {
					t.Fatalf("revoke: %v", err)
				}
				// Done-channel cancellation reports ErrAccessDenied for both
				// grant and session revocation (the grant context is a child
				// of the session context).
				if err := <-errc; !errors.Is(err, credservice.ErrAccessDenied) {
					t.Fatalf("err = %v, want ErrAccessDenied", err)
				}
				srv.Close() // waits for the handler, so cancelled is final
				if !cancelled.Load() {
					t.Fatalf("upstream request context was not cancelled")
				}
				if calls := fake.callsSince(base); len(calls) != 1 || calls[0] != tool.first(n) {
					t.Fatalf("upstream calls = %v, want only %q", calls, tool.first(n))
				}
			})
		}
	}
}

// roundTripLog records, for every outbound request, the issue number it
// targets and whether it began after the revoke had returned.
type roundTripLog struct {
	base         http.RoundTripper
	revokeDone   *atomic.Bool
	mu           sync.Mutex
	afterRevoke  map[int]int
	beforeRevoke map[int]int
}

func (l *roundTripLog) RoundTrip(r *http.Request) (*http.Response, error) {
	after := l.revokeDone.Load()
	segs := strings.Split(r.URL.Path, "/")
	n := 0
	if r.URL.Path == "/graphql" {
		n = testGraphRequest(r).Variables.Number
	} else if len(segs) >= 6 {
		n, _ = strconv.Atoi(segs[5])
	}
	l.mu.Lock()
	if after {
		l.afterRevoke[n]++
	} else {
		l.beforeRevoke[n]++
	}
	l.mu.Unlock()
	if after {
		r = r.Clone(r.Context())
		r.Header.Set(afterRevokeHeader, "1")
	}
	return l.base.RoundTrip(r)
}

// Many concurrent tool invocations on one session race a grant revoke.
// Invocation i only touches issue i, so every upstream request can be
// attributed. Invariants:
//   - no request whose RoundTrip began after the revoke returned reaches
//     GitHub (requests already handed to the transport before may);
//   - an invocation that starts after the revoke returned makes no upstream
//     call and fails with an authorization error;
//   - an invocation any of whose requests began after the revoke returned
//     never reports success (the result would come from a revoked grant);
//   - a successful invocation made exactly its two upstream calls;
//   - the only failure mode is an authorization error;
//   - once everything returned, the service leaks no goroutines.
func TestConcurrencyToolsRacingRevoke(t *testing.T) {
	rounds := concSize(4)
	wave1, wave2 := concSize(32), concSize(16)
	for round := range rounds {
		t.Run(fmt.Sprintf("round%d", round), func(t *testing.T) {
			baseline := runtime.NumGoroutine()
			mgr := newLiveManager(t)
			g := grantLive(t, mgr, credservice.Identity{},
				[2]string{"github:read", "acme/widgets"},
				[2]string{"github:comment", "acme/widgets"},
				[2]string{"github:issue", "acme/widgets"},
			)
			fake, srv := newConcFakeGitHub(t, g.identity)

			var revokeDone atomic.Bool
			transport := http.DefaultTransport.(*http.Transport).Clone()
			rtLog := &roundTripLog{base: transport, revokeDone: &revokeDone, afterRevoke: map[int]int{}, beforeRevoke: map[int]int{}}
			svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50),
				WithBaseURL(srv.URL), WithAllowInsecureHTTP(),
				WithHTTPClient(&http.Client{Transport: rtLog}))

			// Revoke once wave 1 is about three quarters done upstream.
			trigger := make(chan struct{})
			var trig sync.Once
			threshold := max(1, 3*wave1/2) // wave 1 makes 2*wave1 calls in total
			fake.setIntercept(func(http.ResponseWriter, *http.Request) bool {
				if fake.count() >= threshold {
					trig.Do(func() { close(trigger) })
				}
				return false
			})

			total := wave1 + wave2
			errs := make([]error, total)
			startedAfter := make([]bool, total)
			call := func(i int) {
				num := i + 1
				startedAfter[i] = revokeDone.Load()
				switch i % 3 {
				case 0:
					_, errs[i] = svc.IssueView(liveCtx(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: num, IncludeComments: true})
				case 1:
					_, errs[i] = svc.IssueComment(liveCtx(), IssueCommentInput{Identity: g.identity, Repo: "acme/widgets", Number: num, Body: "hi"})
				default:
					_, errs[i] = svc.IssueSetState(liveCtx(), IssueSetStateInput{Identity: g.identity, Repo: "acme/widgets", Number: num, State: "closed"})
				}
			}

			var wg, wg1 sync.WaitGroup
			defer wg.Wait() // no invocation outlives the test, even on t.Fatal
			start := make(chan struct{})
			for i := range wave1 {
				wg1.Add(1)
				wg.Go(func() {
					defer wg1.Done()
					<-start
					call(i)
				})
			}
			wave1Done := make(chan struct{})
			go func() { wg1.Wait(); close(wave1Done) }()
			close(start)
			select {
			case <-trigger:
			case <-wave1Done:
				// trigger closes before the request that crosses the
				// threshold is answered, so it is closed by now unless
				// wave 1 failed early.
				select {
				case <-trigger:
				default:
					t.Fatalf("wave 1 finished after %d upstream calls without reaching %d", fake.count(), threshold)
				}
			}
			if err := g.revokeGrant(); err != nil {
				t.Fatalf("RevokeGrant: %v", err)
			}
			revokeDone.Store(true)
			for i := wave1; i < total; i++ {
				wg.Go(func() { call(i) })
			}
			wg.Wait()

			var ok, denied int
			for i, err := range errs {
				num := i + 1
				rtLog.mu.Lock()
				after := rtLog.afterRevoke[num]
				rtLog.mu.Unlock()
				switch {
				case err == nil:
					ok++
					if c := fake.numCount(num); c != 2 {
						t.Errorf("invocation %d succeeded with %d upstream calls, want 2", i, c)
					}
					if after > 0 {
						t.Errorf("invocation %d succeeded although %d of its requests began after revoke returned", i, after)
					}
				case isAuthzErr(err):
					denied++
				default:
					t.Errorf("invocation %d: unexpected error %v", i, err)
				}
				if startedAfter[i] {
					if err == nil || !isAuthzErr(err) {
						t.Errorf("invocation %d started after revoke: err = %v, want authorization error", i, err)
					}
					if c := fake.numCount(num); c != 0 {
						t.Errorf("invocation %d started after revoke made %d upstream calls", i, c)
					}
				}
			}
			t.Logf("ok=%d denied=%d", ok, denied)
			if ok+denied != total {
				t.Errorf("ok %d + denied %d != %d invocations", ok, denied, total)
			}
			for i := wave1; i < total; i++ {
				if !startedAfter[i] {
					t.Fatalf("wave-2 invocation %d did not observe the revoke", i)
				}
			}

			// Post-condition: the grant stays revoked and a fresh call never
			// reaches upstream. It uses its own issue number: a request that
			// a cancelled invocation had already written can still arrive at
			// the fake after that invocation returned, so the total count is
			// not stable here.
			fresh := total + 1
			if _, err := svc.IssueView(liveCtx(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: fresh}); !isAuthzErr(err) {
				t.Fatalf("IssueView after revoke: err = %v, want authorization error", err)
			}

			srv.Close() // waits for in-flight handlers, so counts are final
			if c := fake.numCount(fresh); c != 0 {
				t.Fatalf("fresh call after revoke made %d upstream calls", c)
			}
			if late := fake.lateCalls(); len(late) > 0 {
				t.Fatalf("requests begun after the revoke returned reached GitHub: %v", late)
			}
			transport.CloseIdleConnections()
			_ = mgr.Close()
			waitForGoroutines(t, baseline)
		})
	}
}

// Per-call plumbing that watches the grant must be torn down when the call
// returns, not when the grant ends: a grant lives for hours. Concurrent
// multi-call invocations run to completion on a live grant, and the
// goroutine count must return to its pre-call baseline while the grant is
// still live (no revoke, no credential service shutdown).
func TestConcurrencyNoGoroutinesHeldByLiveGrant(t *testing.T) {
	t.Run("grant-ctx", func(t *testing.T) {
		mgr := newLiveManager(t)
		noGoroutinesHeldByLiveGrant(t, mgr, mgr)
	})
	// An Authorizer that only provides Done takes the watcher-goroutine path.
	t.Run("done-only", func(t *testing.T) {
		mgr := newLiveManager(t)
		noGoroutinesHeldByLiveGrant(t, mgr, doneOnlyAuthorizer{mgr})
	})
}

// doneOnlyAuthorizer hides the grant context, like an Authorizer outside
// the credential service would.
type doneOnlyAuthorizer struct{ *credservice.Manager }

func (d doneOnlyAuthorizer) Authorize(ctx context.Context, identity credservice.Identity, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	res, err := d.Manager.Authorize(ctx, identity, pair)
	if res != nil {
		cp := *res
		cp.Ctx = nil
		res = &cp
	}
	return res, err
}

func noGoroutinesHeldByLiveGrant(t *testing.T, mgr *credservice.Manager, authz Authorizer) {
	g := grantLive(t, mgr, credservice.Identity{}, concAllPairs...)
	_, srv := newConcFakeGitHub(t, g.identity)
	defer srv.Close()
	transport := http.DefaultTransport.(*http.Transport).Clone()
	defer transport.CloseIdleConnections()
	svc := NewService(authz, auditlog.New(&bytes.Buffer{}, 50),
		WithBaseURL(srv.URL), WithAllowInsecureHTTP(),
		WithHTTPClient(&http.Client{Transport: transport}))

	baseline := runtime.NumGoroutine()
	var wg sync.WaitGroup
	for i := range concSize(32) {
		wg.Go(func() {
			num := i + 1
			var err error
			switch i % 4 {
			case 0:
				_, err = svc.IssueView(liveCtx(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: num, IncludeComments: true})
			case 1:
				_, err = svc.IssueComment(liveCtx(), IssueCommentInput{Identity: g.identity, Repo: "acme/widgets", Number: num, Body: "hi"})
			case 2:
				_, err = svc.IssueSetState(liveCtx(), IssueSetStateInput{Identity: g.identity, Repo: "acme/widgets", Number: num, State: "closed"})
			default:
				_, err = svc.CILog(liveCtx(), CILogInput{Identity: g.identity, Repo: "acme/widgets", RunID: 100})
			}
			if err != nil {
				t.Errorf("invocation %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	// Keep-alive connections hold goroutines on both ends; drop them so
	// only per-call leftovers could keep the count above the baseline.
	transport.CloseIdleConnections()
	srv.CloseClientConnections()
	waitForGoroutines(t, baseline)

	// The grant was live for the whole check.
	if _, err := svc.IssueView(liveCtx(), IssueViewInput{Identity: g.identity, Repo: "acme/widgets", Number: 1}); err != nil {
		t.Fatalf("IssueView on the live grant: %v", err)
	}
}

// Two sessions create and comment on PRs concurrently. The owned-PR map is
// shared by the service, so it must be race-free and never let one session
// act on another session's PR.
func TestConcurrencyOwnedPRsAcrossSessions(t *testing.T) {
	perSession := concSize(16)
	mgr := newLiveManager(t)
	a := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pr", "acme/widgets"})
	b := grantLive(t, mgr, credservice.Identity{}, [2]string{"github:pr", "acme/widgets"})
	fake, srv := newConcFakeGitHub(t, a.identity)
	defer srv.Close()
	svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50), WithBaseURL(srv.URL), WithAllowInsecureHTTP())

	type created struct {
		owner liveGrant
		num   int
	}
	var (
		mu      sync.Mutex
		prs     []created
		wg      sync.WaitGroup
		failure atomic.Int32
	)
	for _, g := range []liveGrant{a, b} {
		for i := range perSession {
			wg.Go(func() {
				res, err := svc.PRCreate(liveCtx(), PRCreateInput{
					Identity: g.identity, Repo: "acme/widgets", Title: "Fix",
					Head: fmt.Sprintf("%sfix-%d", g.identity.BranchPrefix().String(), i),
				})
				if err != nil {
					failure.Add(1)
					t.Errorf("PRCreate: %v", err)
					return
				}
				if _, err := svc.PRComment(liveCtx(), PRCommentInput{Identity: g.identity, Repo: "acme/widgets", Number: res.Number, Body: "own"}); err != nil {
					t.Errorf("PRComment on own PR #%d: %v", res.Number, err)
				}
				mu.Lock()
				prs = append(prs, created{owner: g, num: res.Number})
				mu.Unlock()
			})
		}
	}
	wg.Wait()
	if failure.Load() > 0 {
		t.FailNow()
	}

	seen := map[int]bool{}
	for _, pr := range prs {
		if seen[pr.num] {
			t.Fatalf("PR number %d returned twice", pr.num)
		}
		seen[pr.num] = true
	}

	// Cross-session comments race each other; all must be refused.
	for _, pr := range prs {
		other := a
		if pr.owner.sessionID == a.sessionID {
			other = b
		}
		wg.Go(func() {
			if _, err := svc.PRComment(liveCtx(), PRCommentInput{Identity: other.identity, Repo: "acme/widgets", Number: pr.num, Body: "cross"}); !errors.Is(err, ErrPolicyDenied) {
				t.Errorf("cross-session comment on #%d: err = %v, want ErrPolicyDenied", pr.num, err)
			}
		})
	}
	wg.Wait()

	posts := 0
	for _, c := range fake.callsSince(0) {
		if strings.HasPrefix(c, "POST ") && strings.HasSuffix(c, "/comments") {
			posts++
		}
	}
	if posts != len(prs) {
		t.Fatalf("comment POSTs = %d, want exactly one per PR (%d)", posts, len(prs))
	}
}

// Grant expiry while an upstream call is in flight cancels it at exactly the
// grant's expiry time: still blocked one nanosecond before, returned at it. Runs in a synctest bubble, so the 12h lifetime elapses
// instantly and deterministically.
func TestTimingGrantExpiryCancelsInFlightCall(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		mgr := newLiveManager(t)
		defer mgr.Close() // stop the sweeper inside the bubble
		noRefresh := false
		ctx := context.Background()
		identity := enrollGitHub(t, mgr)
		req, err := mgr.RequestAccess(ctx, credservice.RequestAccessInput{
			Identity: identity,
			Pairs:    []credservice.PairInput{{Permission: "github:read", Target: "acme/widgets"}},
			Refresh:  &noRefresh,
		})
		if err != nil {
			t.Fatalf("RequestAccess: %v", err)
		}
		view, err := mgr.ApprovePageView(ctx, req.RequestID)
		if err != nil {
			t.Fatalf("ApprovePageView: %v", err)
		}
		if _, err := mgr.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), req.RequestID, liveApprover, nil); err != nil {
			t.Fatalf("ApproveRequest: %v", err)
		}

		var calls atomic.Int32
		rt := roundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			<-r.Context().Done()
			return nil, r.Context().Err()
		})
		svc := NewService(mgr, auditlog.New(&bytes.Buffer{}, 50),
			WithBaseURL(liveAPIBase), WithAllowInsecureHTTP(),
			// Longer than the grant so expiry, not the client timeout, ends the call.
			WithHTTPClient(&http.Client{Transport: rt, Timeout: 48 * time.Hour}))

		// The grant was approved at the bubble's current instant and time
		// has not moved since, so it expires at exactly start+12h.
		start := time.Now()
		var (
			done     atomic.Bool
			result   error
			finished time.Time
		)
		go func() {
			_, result = svc.IssueView(liveCtx(), IssueViewInput{Identity: identity, Repo: "acme/widgets", Number: 7, IncludeComments: true})
			finished = time.Now()
			done.Store(true)
		}()

		time.Sleep(12*time.Hour - time.Nanosecond)
		synctest.Wait()
		if done.Load() {
			t.Fatalf("call returned at %v, before the grant expired: %v", finished.Sub(start), result)
		}
		time.Sleep(time.Nanosecond)
		synctest.Wait()
		if !done.Load() {
			t.Fatalf("call still running once the grant expired")
		}
		if !errors.Is(result, credservice.ErrAccessDenied) {
			t.Fatalf("err = %v, want ErrAccessDenied", result)
		}
		if got := finished.Sub(start); got != 12*time.Hour {
			t.Fatalf("call returned after %v, want exactly the 12h grant lifetime", got)
		}
		if n := calls.Load(); n != 1 {
			t.Fatalf("upstream calls = %d, want 1 (the comments call must not start)", n)
		}
		if _, err := svc.IssueView(liveCtx(), IssueViewInput{Identity: identity, Repo: "acme/widgets", Number: 7}); !isAuthzErr(err) {
			t.Fatalf("IssueView after expiry: err = %v, want authorization error", err)
		}
		if n := calls.Load(); n != 1 {
			t.Fatalf("upstream calls after expiry = %d, want 1", n)
		}
	})
}
