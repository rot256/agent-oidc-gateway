package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

const concGitHubToken = "ghp_concurrency_test_token"

// concSize returns full under a normal run and a reduced workload under -short.
func concSize(full int) int {
	if testing.Short() {
		return max(1, full/4)
	}
	return full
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

// concGitHub is a fake GitHub API serving any issue number of acme/widgets,
// counting requests per number so each can be attributed to one tool call.
type concGitHub struct {
	t *testing.T

	mu        sync.Mutex
	perNum    map[int]int
	calls     []string
	late      []string // requests marked with afterRevokeHeader
	intercept func(w http.ResponseWriter, r *http.Request) bool
}

// afterRevokeHeader marks a GitHub request whose RoundTrip began after the
// test's revoke had returned; such a request must never reach the fake.
const afterRevokeHeader = "X-Test-After-Revoke"

// markingTransport tags requests that enter the gateway's HTTP client
// after *revoked was set.
type markingTransport struct {
	base    http.RoundTripper
	revoked *atomic.Bool
}

func (m markingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if m.revoked.Load() {
		r = r.Clone(r.Context())
		r.Header.Set(afterRevokeHeader, "1")
	}
	return m.base.RoundTrip(r)
}

func newConcGitHub(t *testing.T) (*concGitHub, *httptest.Server) {
	f := &concGitHub{t: t, perNum: map[int]int{}}
	return f, httptest.NewServer(f)
}

func (f *concGitHub) setIntercept(fn func(w http.ResponseWriter, r *http.Request) bool) {
	f.mu.Lock()
	f.intercept = fn
	f.mu.Unlock()
}

func (f *concGitHub) numCount(n int) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.perNum[n]
}

func (f *concGitHub) lateCalls() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.late...)
}

func (f *concGitHub) total() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

func (f *concGitHub) callsFor(n int) []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	prefix := "/repos/acme/widgets/issues/" + strconv.Itoa(n)
	for _, c := range f.calls {
		if _, p, _ := strings.Cut(c, " "); p == prefix || strings.HasPrefix(p, prefix+"/") {
			out = append(out, c)
		}
	}
	return out
}

func (f *concGitHub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if got := r.Header.Get("Authorization"); got != "Bearer "+concGitHubToken {
		f.t.Errorf("%s %s: Authorization = %q", r.Method, r.URL.Path, got)
	}
	segs := strings.Split(strings.TrimPrefix(r.URL.Path, "/repos/acme/widgets/"), "/")
	num := 0
	if len(segs) >= 2 && segs[0] == "issues" {
		num, _ = strconv.Atoi(segs[1])
	}
	f.mu.Lock()
	f.calls = append(f.calls, r.Method+" "+r.URL.Path)
	if r.Header.Get(afterRevokeHeader) != "" {
		f.late = append(f.late, r.Method+" "+r.URL.Path)
	}
	if num > 0 {
		f.perNum[num]++
	}
	intercept := f.intercept
	f.mu.Unlock()
	if intercept != nil && intercept(w, r) {
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch {
	case num > 0 && len(segs) == 2:
		_ = json.NewEncoder(w).Encode(map[string]any{
			"number": num, "title": fmt.Sprintf("Issue %d", num), "state": "open",
			"user": map[string]any{"login": "alice"}, "author_association": "MEMBER",
		})
	case num > 0 && len(segs) == 3 && segs[2] == "comments" && r.Method == http.MethodPost:
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(map[string]any{"id": num, "user": map[string]any{"login": "alice"}, "body": "ok"})
	case num > 0 && len(segs) == 3 && segs[2] == "comments":
		_ = json.NewEncoder(w).Encode([]map[string]any{{"id": num, "user": map[string]any{"login": "bob"}, "body": "c"}})
	default:
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"message": "Not Found"})
	}
}

// hookAuthorizer wraps the real credential service and runs before() ahead
// of every GitHub-tool Authorize, so a test can revoke between two calls.
type hookAuthorizer struct {
	*credservice.Manager
	before atomic.Pointer[func()]
}

func (h *hookAuthorizer) Authorize(ctx context.Context, client, key string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	if f := h.before.Load(); f != nil {
		(*f)()
	}
	return h.Manager.Authorize(ctx, client, key, pair)
}

// concGateway is a running MCP gateway backed by a real credential service
// and a fake GitHub API.
type concGateway struct {
	svc  *credservice.Manager
	hook *hookAuthorizer
	gh   *concGitHub
	ghTS *httptest.Server
	ts   *httptest.Server
	// ghTransport carries the gateway's GitHub requests; requests entering
	// it once revoked is set are marked for the fake.
	ghTransport *http.Transport
	revoked     atomic.Bool
}

func startConcGateway(t *testing.T) *concGateway {
	t.Helper()
	cfg := sampleConfig()
	cfg.GitHub.Token = concGitHubToken
	log := auditlog.New(&bytes.Buffer{}, 50)
	svc, err := credservice.NewUnlocked(cfg, log, credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	gh, ghTS := newConcGitHub(t)
	g := &concGateway{
		svc: svc, hook: &hookAuthorizer{Manager: svc}, gh: gh, ghTS: ghTS,
		ghTransport: http.DefaultTransport.(*http.Transport).Clone(),
	}
	ghSvc := github.NewService(g.hook, log,
		github.WithBaseURL(ghTS.URL), github.WithAllowInsecureHTTP(),
		github.WithHTTPClient(&http.Client{Transport: markingTransport{base: g.ghTransport, revoked: &g.revoked}}))
	mux := http.NewServeMux()
	mux.Handle("/mcp", NewHTTPHandler(svc, log, WithGitHubService(ghSvc)))
	g.ts = httptest.NewServer(mux)
	t.Cleanup(g.close)
	return g
}

func (g *concGateway) close() {
	g.ts.Close()
	g.ghTS.Close()
	g.ghTransport.CloseIdleConnections()
	_ = g.svc.Close()
}

// dropConnections closes every keep-alive connection on both ends, so the
// goroutines serving them exit.
func (g *concGateway) dropConnections(clients ...*http.Client) {
	for _, c := range clients {
		c.CloseIdleConnections()
	}
	g.ghTransport.CloseIdleConnections()
	g.ts.CloseClientConnections()
	g.ghTS.CloseClientConnections()
}

func (g *concGateway) connect(t *testing.T, ctx context.Context, token string) *mcp.ClientSession {
	t.Helper()
	client := mcp.NewClient(&mcp.Implementation{Name: "test-agent", Version: "1.0.0"}, nil)
	session, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint:             g.ts.URL + "/mcp",
		HTTPClient:           clientWithToken(g.ts.Client(), token),
		DisableStandaloneSSE: true,
	}, nil)
	if err != nil {
		t.Fatalf("MCP Connect: %v", err)
	}
	return session
}

type concGrant struct {
	sessionKey, sessionID, grantID string
	grantIDs                       []string
}

// grant approves pairs for a new session of client (claude or codex).
func (g *concGateway) grant(t *testing.T, client string, pairs ...credservice.PairInput) concGrant {
	t.Helper()
	ctx := context.Background()
	req, err := g.svc.RequestAccess(ctx, credservice.RequestAccessInput{Client: client, Pairs: pairs})
	if err != nil {
		t.Fatalf("RequestAccess: %v", err)
	}
	view, err := g.svc.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatalf("ApprovePageView: %v", err)
	}
	ap, err := g.svc.ApproveRequest(credservice.WithApprovalTerms(ctx, view.Terms), req.RequestID, "approver-1", nil)
	if err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}
	return concGrant{sessionKey: req.SessionKey, sessionID: req.SessionID, grantID: ap.GrantID, grantIDs: ap.GrantIDs}
}

var concRevokeKinds = []struct {
	name   string
	revoke func(*credservice.Manager, concGrant) error
}{
	{"grant", func(m *credservice.Manager, g concGrant) error {
		for _, id := range g.grantIDs {
			if err := m.RevokeGrant(context.Background(), g.sessionID, id, "approver-1", nil); err != nil {
				return err
			}
		}
		return nil
	}},
	{"session", func(m *credservice.Manager, g concGrant) error {
		return m.RevokeSession(context.Background(), g.sessionID, "approver-1", nil)
	}},
}

// toolResultErr returns the tool error text, or "" on success.
func toolResultErr(res *mcp.CallToolResult, err error) string {
	if err != nil {
		return "transport: " + err.Error()
	}
	if !res.IsError {
		return ""
	}
	if len(res.Content) > 0 {
		if tc, ok := res.Content[0].(*mcp.TextContent); ok {
			return tc.Text
		}
	}
	return "tool error without text"
}

// isAuthzText reports whether msg is the mapped authorization failure for a
// revoked grant ("access denied") or a revoked session.
func isAuthzText(msg string) bool {
	return msg == "access denied" || msg == "invalid or expired session key"
}

// A revoke while a multi-call tool runs over MCP stops it after its first
// upstream call and surfaces an authorization error to the agent. Covers the
// revoke landing between calls (per-call re-authorization) and during
// call 1 (the fake signals, the test revokes, then the fake answers).
func TestConcurrencyMCPRevokeStopsMultiCallTool(t *testing.T) {
	tools := []struct {
		name   string
		args   map[string]any
		second string
	}{
		{"issue_view", map[string]any{"repo": "acme/widgets", "number": 7, "include_comments": true}, "GET /repos/acme/widgets/issues/7/comments"},
		{"issue_comment", map[string]any{"repo": "acme/widgets", "number": 7, "body": "hi"}, "POST /repos/acme/widgets/issues/7/comments"},
	}
	for ti, tool := range tools {
		for ki, rk := range concRevokeKinds {
			// Each case starts a gateway and an MCP session; under -short
			// run a diagonal that still covers every tool, revoke kind and
			// mechanism.
			if testing.Short() && (ti+ki)%2 == 1 {
				continue
			}
			for _, mech := range []string{"between-calls", "during-call"} {
				t.Run(tool.name+"/"+rk.name+"/"+mech, func(t *testing.T) {
					gw := startConcGateway(t)
					ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
					defer cancel()
					session := gw.connect(t, ctx, testClientAToken)
					defer session.Close()
					g := gw.grant(t, "claude",
						credservice.PairInput{Permission: "github:read", Target: "acme/widgets"},
						credservice.PairInput{Permission: "github:comment", Target: "acme/widgets"},
					)

					arrived := make(chan struct{})
					release := make(chan struct{})
					releaseOnce := sync.OnceFunc(func() { close(release) })
					// Runs before the cleanup closes the fake, even on
					// t.Fatal, so a held handler never blocks shutdown.
					defer releaseOnce()
					var revoked atomic.Bool
					switch mech {
					case "between-calls":
						before := func() {
							if gw.gh.total() > 0 && !revoked.Swap(true) {
								if err := rk.revoke(gw.svc, g); err != nil {
									t.Errorf("revoke: %v", err)
								}
							}
						}
						gw.hook.before.Store(&before)
						releaseOnce()
					case "during-call":
						var once sync.Once
						gw.gh.setIntercept(func(http.ResponseWriter, *http.Request) bool {
							once.Do(func() {
								close(arrived)
								<-release
							})
							return false
						})
					}

					args := map[string]any{"session_key": g.sessionKey}
					for k, v := range tool.args {
						args[k] = v
					}
					type result struct {
						res *mcp.CallToolResult
						err error
					}
					done := make(chan result, 1)
					go func() {
						res, err := session.CallTool(ctx, &mcp.CallToolParams{Name: tool.name, Arguments: args})
						done <- result{res, err}
					}()
					var r result
					if mech == "during-call" {
						select {
						case <-arrived:
						case r = <-done:
							t.Fatalf("tool returned before its first upstream call: %+v %v", r.res, r.err)
						}
						if err := rk.revoke(gw.svc, g); err != nil {
							t.Fatalf("revoke: %v", err)
						}
						revoked.Store(true)
						releaseOnce()
					}
					r = <-done
					if !revoked.Load() {
						t.Fatalf("revoke never happened (res=%+v err=%v)", r.res, r.err)
					}
					if msg := toolResultErr(r.res, r.err); !isAuthzText(msg) {
						t.Fatalf("tool result = %q, want an authorization error", msg)
					}
					gw.ghTS.Close() // waits for handlers, so the call log is final
					calls := gw.gh.callsFor(7)
					if len(calls) != 1 || calls[0] != "GET /repos/acme/widgets/issues/7" {
						t.Fatalf("upstream calls = %v, want only the first GET (never %q)", calls, tool.second)
					}
				})
			}
		}
	}
}

// Several MCP connections share one gateway session key and call
// issue_view concurrently while its grant is revoked; a second gateway
// session (another client) runs alongside. Invariants:
//   - no GitHub request that entered the gateway's HTTP client after the
//     revoke returned reaches GitHub;
//   - calls that start after the revoke returned fail with "access denied"
//     and never reach GitHub;
//   - every other call either succeeds with its own issue's data after
//     exactly two upstream calls, or fails with "access denied";
//   - the unrelated session is unaffected by the revoke.
func TestConcurrencyMCPSessionsRacingRevoke(t *testing.T) {
	conns := 3
	wave1, wave2 := concSize(16), concSize(8)
	gw := startConcGateway(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	victim := gw.grant(t, "claude", credservice.PairInput{Permission: "github:read", Target: "acme/widgets"})
	bystander := gw.grant(t, "codex", credservice.PairInput{Permission: "github:read", Target: "acme/widgets"})

	sessions := make([]*mcp.ClientSession, conns)
	for i := range sessions {
		sessions[i] = gw.connect(t, ctx, testClientAToken)
		defer sessions[i].Close()
	}
	other := gw.connect(t, ctx, testClientBToken)
	defer other.Close()

	trigger := make(chan struct{})
	var trig sync.Once
	threshold := max(1, 3*wave1/2) // wave 1 makes 2*wave1 upstream calls
	gw.gh.setIntercept(func(http.ResponseWriter, *http.Request) bool {
		if gw.gh.total() >= threshold {
			trig.Do(func() { close(trigger) })
		}
		return false
	})

	var revokeDone atomic.Bool
	total := wave1 + wave2
	msgs := make([]string, total)
	titles := make([]string, total)
	startedAfter := make([]bool, total)
	call := func(i int) {
		startedAfter[i] = revokeDone.Load()
		res, err := sessions[i%conns].CallTool(ctx, &mcp.CallToolParams{
			Name: "issue_view",
			Arguments: map[string]any{
				"session_key": victim.sessionKey, "repo": "acme/widgets",
				"number": i + 1, "include_comments": true,
			},
		})
		msgs[i] = toolResultErr(res, err)
		if msgs[i] == "" {
			raw, _ := json.Marshal(res.StructuredContent)
			var out github.IssueViewResult
			_ = json.Unmarshal(raw, &out)
			titles[i] = out.Title
		}
	}

	var wg, wg1 sync.WaitGroup
	defer wg.Wait() // no call outlives the test, even on t.Fatal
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
	// The bystander session keeps calling while the victim is revoked.
	bystanderN := concSize(8)
	bystanderErrs := make([]string, bystanderN)
	for j := range bystanderN {
		wg.Go(func() {
			<-start
			res, err := other.CallTool(ctx, &mcp.CallToolParams{
				Name: "issue_view",
				Arguments: map[string]any{
					"session_key": bystander.sessionKey, "repo": "acme/widgets", "number": 1000 + j,
				},
			})
			bystanderErrs[j] = toolResultErr(res, err)
		})
	}
	close(start)
	select {
	case <-trigger:
	case <-wave1Done:
		// trigger closes before the request crossing the threshold is
		// answered, so it is closed by now unless wave 1 failed early.
		select {
		case <-trigger:
		default:
			t.Fatalf("wave 1 finished after %d upstream calls without reaching %d", gw.gh.total(), threshold)
		}
	}
	if err := gw.svc.RevokeGrant(context.Background(), victim.sessionID, victim.grantID, "approver-1", nil); err != nil {
		t.Fatalf("RevokeGrant: %v", err)
	}
	revokeDone.Store(true)
	gw.revoked.Store(true)
	for i := wave1; i < total; i++ {
		wg.Go(func() { call(i) })
	}
	wg.Wait()
	gw.ghTS.Close() // waits for in-flight handlers, so counts are final

	var ok int
	for i, msg := range msgs {
		num := i + 1
		switch {
		case msg == "":
			ok++
			if want := fmt.Sprintf("Issue %d", num); titles[i] != want {
				t.Errorf("call %d got title %q, want %q (cross-talk between calls)", i, titles[i], want)
			}
			if c := gw.gh.numCount(num); c != 2 {
				t.Errorf("call %d succeeded with %d upstream calls, want 2", i, c)
			}
		case msg != "access denied":
			t.Errorf("call %d: unexpected result %q", i, msg)
		}
		if startedAfter[i] {
			if msg != "access denied" {
				t.Errorf("call %d started after revoke: result %q, want access denied", i, msg)
			}
			if c := gw.gh.numCount(num); c != 0 {
				t.Errorf("call %d started after revoke made %d upstream calls", i, c)
			}
		}
	}
	t.Logf("ok=%d denied=%d", ok, total-ok)
	for i := wave1; i < total; i++ {
		if !startedAfter[i] {
			t.Fatalf("wave-2 call %d did not observe the revoke", i)
		}
	}
	for j, msg := range bystanderErrs {
		if msg != "" {
			t.Errorf("bystander call %d failed: %q", j, msg)
		}
	}
	// Bystander requests are marked too once revoked is set, so only the
	// victim's count: a bystander request may legitimately go out.
	for _, c := range gw.gh.lateCalls() {
		if num, ok := issueNum(c); ok && num >= 1 && num <= total {
			t.Errorf("%s began after the revoke returned and still reached GitHub", c)
		}
	}
}

// issueNum extracts the issue number from "METHOD /repos/acme/widgets/issues/N[/...]".
func issueNum(call string) (int, bool) {
	_, p, _ := strings.Cut(call, " ")
	rest, ok := strings.CutPrefix(p, "/repos/acme/widgets/issues/")
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(strings.SplitN(rest, "/", 2)[0])
	return n, err == nil
}

// Concurrent MCP sessions exercise the gateway, one tool call is left in
// flight upstream and cancelled by its client, then everything shuts down.
// The cancellation must reach the upstream request, no goroutine may
// outlive the calls while the grant is still live, and none may outlive
// the shutdown.
func TestConcurrencyMCPShutdownNoGoroutineLeak(t *testing.T) {
	baseline := runtime.NumGoroutine()
	gw := startConcGateway(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	g := gw.grant(t, "claude", credservice.PairInput{Permission: "github:read", Target: "acme/widgets"})
	// Gateway up and grant live, no connection open yet.
	liveBaseline := runtime.NumGoroutine()

	const blockedIssue = 999
	arrived := make(chan struct{})
	upstreamCancelled := make(chan struct{})
	gw.gh.setIntercept(func(w http.ResponseWriter, r *http.Request) bool {
		if !strings.HasSuffix(r.URL.Path, "/issues/"+strconv.Itoa(blockedIssue)) {
			return false
		}
		close(arrived)
		select {
		case <-r.Context().Done():
			close(upstreamCancelled)
		case <-time.After(5 * time.Second):
			t.Errorf("upstream request was not cancelled after the MCP client gave up")
		}
		return true
	})

	conns, callsPer := concSize(8), concSize(4)
	var (
		wg       sync.WaitGroup
		failures atomic.Int32
	)
	for c := range conns {
		wg.Go(func() {
			session := gw.connect(t, ctx, testClientAToken)
			defer session.Close()
			for k := range callsPer {
				var (
					res *mcp.CallToolResult
					err error
				)
				switch k % 3 {
				case 0:
					res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "docs", Arguments: map[string]any{"topic": "tools"}})
				case 1:
					res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "capabilities", Arguments: map[string]any{"session_key": g.sessionKey}})
				default:
					res, err = session.CallTool(ctx, &mcp.CallToolParams{Name: "issue_view", Arguments: map[string]any{
						"session_key": g.sessionKey, "repo": "acme/widgets", "number": c*callsPer + k + 1,
					}})
				}
				if msg := toolResultErr(res, err); msg != "" {
					failures.Add(1)
					t.Errorf("conn %d call %d: %s", c, k, msg)
				}
			}
		})
	}

	// One call stays in flight upstream until its client cancels it.
	blocked := gw.connect(t, ctx, testClientAToken)
	callCtx, cancelCall := context.WithCancel(ctx)
	callDone := make(chan error, 1)
	go func() {
		_, err := blocked.CallTool(callCtx, &mcp.CallToolParams{Name: "issue_view", Arguments: map[string]any{
			"session_key": g.sessionKey, "repo": "acme/widgets", "number": blockedIssue,
		}})
		callDone <- err
	}()
	select {
	case <-arrived:
	case err := <-callDone:
		t.Fatalf("blocked call returned before reaching GitHub: %v", err)
	}
	cancelCall()
	if err := <-callDone; err == nil {
		t.Fatalf("cancelled call returned no error")
	}
	select {
	case <-upstreamCancelled:
	case <-time.After(5 * time.Second):
		t.Fatalf("client cancellation did not reach the upstream GitHub request")
	}
	wg.Wait()
	_ = blocked.Close()
	if failures.Load() > 0 {
		t.FailNow()
	}

	// With every call returned and every connection dropped, nothing may
	// still hang off the live grant (a grant lives for hours).
	gw.dropConnections(gw.ts.Client())
	waitForGoroutines(t, liveBaseline)
	target, err := githubpolicy.ParseRepoTarget("acme/widgets")
	if err != nil {
		t.Fatalf("ParseRepoTarget: %v", err)
	}
	if _, err := gw.svc.Authorize(ctx, "claude", g.sessionKey, grants.Pair{Permission: "github:read", Target: target}); err != nil {
		t.Fatalf("grant not live during the check: %v", err)
	}

	gw.close()
	cancel()
	waitForGoroutines(t, baseline)
}
