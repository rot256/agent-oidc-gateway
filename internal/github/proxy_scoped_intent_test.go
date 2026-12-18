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
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubapi"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

// decisionsApprove and decisionsDeny are answers of the fake Decisions API.
// Their confidence, the probability of the choice minus that of the other
// one, is 0.9: above the auto-min-confidence of the rules in these tests.
const (
	decisionsApprove = `{"model":"gpt-6-luna","answers":[{"type":"choice","name":"decision","choice":"approve","confidence":0.9,"probabilities":[{"value":"approve","probability":0.95},{"value":"deny","probability":0.05}]},{"type":"predicate","name":"injection","probability":0.01}]}`
	decisionsDeny    = `{"model":"gpt-6-luna","answers":[{"type":"choice","name":"decision","choice":"deny","confidence":0.9,"probabilities":[{"value":"approve","probability":0.05},{"value":"deny","probability":0.95}]},{"type":"predicate","name":"injection","probability":0.01}]}`
)

// decisionRequest is a request to the fake Decisions API, taken apart: the
// step, the named fields and the effect of the request text Baxter wrote.
type decisionRequest struct {
	Operation string
	Authority string
	Details   struct {
		Permission string `json:"permission"`
		Repository string `json:"repository"`
		Head       string `json:"head"`
		Base       string `json:"base"`
		Workflow   *struct {
			ID     string            `json:"id"`
			Ref    string            `json:"ref"`
			Inputs map[string]string `json:"inputs"`
		} `json:"workflow"`
	}
}

// parseDecisionRequest reads the request text from the body of a Decisions
// API call. The text has the lines "Approved task", "Step", "Details" and
// "Effect", and sometimes a "Baxter check" line after them.
func parseDecisionRequest(body []byte) (decisionRequest, error) {
	var req decisionRequest
	var call struct {
		Input     string            `json:"input"`
		Questions []json.RawMessage `json:"questions"`
	}
	if err := json.Unmarshal(body, &call); err != nil {
		return req, err
	}
	lines := strings.Split(call.Input, "\n")
	if len(call.Questions) != 2 || len(lines) < 4 || len(lines) > 5 || !strings.HasPrefix(lines[0], "Approved task: ") {
		return req, fmt.Errorf("unexpected decision request: %s", body)
	}
	step, okStep := strings.CutPrefix(lines[1], "Step: ")
	details, okDetails := strings.CutPrefix(lines[2], "Details: ")
	effect, okEffect := strings.CutPrefix(lines[3], "Effect: ")
	if !okStep || !okDetails || !okEffect {
		return req, fmt.Errorf("unexpected decision request text: %q", call.Input)
	}
	var err error
	if req.Operation, err = strconv.Unquote(step); err != nil {
		return req, err
	}
	if req.Authority, err = strconv.Unquote(effect); err != nil {
		return req, err
	}
	return req, json.Unmarshal([]byte(details), &req.Details)
}

func newScopedIntentProxy(t *testing.T, slug string) (*Service, *credservice.Manager, credservice.Identity, *atomic.Int32) {
	t.Helper()
	const otherSlug = "acme/other"
	id := githubrepo.ID(slug)
	binding := func(repo string) map[string]any {
		return map[string]any{"gwProxyRepositoryID": githubrepo.ID(repo), "gwProxyRepositoryName": repo}
	}

	var deciderCalls atomic.Int32
	decSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		req, err := parseDecisionRequest(body)
		if err != nil || !bytes.Contains(body, []byte("narrowest permission")) {
			t.Errorf("missing decision instructions: %v", err)
		}
		if req.Operation == "" || req.Authority == "" {
			t.Errorf("unexpected scope: %+v", req)
		}
		if req.Details.Permission == githubpolicy.PermFull {
			if req.Operation != "GET api.github.com/user" || req.Authority != githubpolicy.TokenWarning ||
				bytes.Contains(body, []byte("private-query")) {
				t.Errorf("unexpected full-access decision: %+v", req)
			}
		}
		workflow := req.Details.Workflow
		if req.Operation == "workflow.dispatch" {
			if workflow == nil || workflow.ID != "45" || workflow.Ref != "dev" {
				t.Errorf("unexpected workflow: %+v", workflow)
			}
		} else if workflow != nil {
			t.Error("workflow leaked into unrelated decision")
		}
		deciderCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		if req.Operation == "pr.create" && (req.Details.Head != "feat/hmac" || req.Details.Base != "dev") {
			_, _ = io.WriteString(w, decisionsDeny)
			return
		}
		_, _ = io.WriteString(w, decisionsApprove)
	}))
	t.Cleanup(decSrv.Close)

	minConf := 0.85
	cfg := &config.Config{
		Instance: "gw1",
		Deciders: map[string]config.DeciderConfig{
			"luna-main": {
				Kind:     config.DeciderKindOpenAI,
				Endpoint: decSrv.URL + "/v1/decisions",
				Model:    "gpt-6-luna",
				APIKey:   secret.New("luna-key"),
			},
		},
		CredentialGroups: map[string][]string{
			"auto-issues":   {"github:issues:read acme/widgets", "github:actions:write acme/widgets", "github:pull-requests:write acme/widgets"},
			"manual-issues": {"github:issues:read acme/other"},
			"auto-token":    {githubpolicy.PermFull},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
			"auto-issues": {
				Principals:        []string{"user:" + liveApprover},
				Auto:              true,
				Decider:           "luna-main",
				AutoMinConfidence: &minConf,
			},
			"manual-issues": {
				Principals: []string{"user:" + liveApprover},
			},
			// Include github:full in the auto ceiling too, so we verify passive
			// WithoutGrantActivity checks never invoke the decider or mint a grant.
			"auto-token": {
				Principals:        []string{"user:" + liveApprover},
				Auto:              true,
				Decider:           "luna-main",
				AutoMinConfidence: &minConf,
			},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		GitHub:   githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken), Repos: map[string]githubpolicy.RepoPolicy{slug: {Dispatches: []githubpolicy.DispatchRule{{WorkflowID: 45, Ref: "dev"}, {WorkflowID: 45, Ref: "dev", Inputs: map[string]string{"suite": "unit"}}}}}},
		LoadedAt: time.Now().UTC(),
	}

	mgr, err := credservice.NewUnlocked(
		enrolled.Config(t, cfg, time.Now()),
		auditlog.New(&bytes.Buffer{}, 50),
		credservice.WithGitHubRepoResolver(githubrepo.Resolve),
		credservice.WithDeciderHTTPClient(decSrv.Client()),
	)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	identity := enrollGitHub(t, mgr)
	created, err := mgr.CreateIntent(t.Context(), identity, credservice.CreateIntentInput{
		Text:     "Read issues in acme/widgets, rerun failed tests and open a PR from feat/hmac to dev.",
		Lifetime: "1h",
	})
	if err != nil {
		t.Fatalf("CreateIntent: %v", err)
	}
	view, err := mgr.ReviewRequest(t.Context(), created.RequestID, liveApprover, nil)
	if err != nil {
		t.Fatalf("ReviewRequest: %v", err)
	}
	approveCtx := credservice.WithActorIdentity(
		credservice.WithApprovalTerms(credservice.WithRequestNonce(context.Background(), view.RequestNonce), view.Terms),
		"https://idp.example.com", liveApprover,
	)
	if _, err := mgr.ApproveRequest(approveCtx, created.RequestID, liveApprover, nil); err != nil {
		t.Fatalf("ApproveRequest: %v", err)
	}

	svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.URL.Path == "/user" && r.URL.RawQuery == "test=private-query" && r.Method == http.MethodGet {
			return jsonResponse(r, http.StatusOK, map[string]any{"login": "octocat"}), nil
		}
		if r.URL.Path == fmt.Sprintf("/repositories/%d/actions/runs/43/rerun", id) && r.Method == http.MethodPost {
			return jsonResponse(r, http.StatusCreated, map[string]any{}), nil
		}
		if strings.HasSuffix(r.URL.Path, "/dispatches") {
			return jsonResponse(r, http.StatusNoContent, nil), nil
		}
		if r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/repositories/%d", id) {
			return jsonResponse(r, http.StatusOK, map[string]any{"id": id, "full_name": slug, "node_id": "R_widgets"}), nil
		}
		if r.Method == http.MethodPost && (r.URL.Path == fmt.Sprintf("/repositories/%d/actions/runs/44/rerun", id) ||
			r.URL.Path == fmt.Sprintf("/repositories/%d/actions/runs/44/rerun-failed-jobs", id)) {
			return jsonResponse(r, http.StatusCreated, map[string]any{}), nil
		}
		if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/graphql") {
			body, _ := io.ReadAll(r.Body)
			if bytes.Contains(body, []byte("createPullRequest")) {
				return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"createPullRequest": map[string]any{"pullRequest": map[string]string{"id": "PR_1", "url": "https://github.com/acme/widgets/pull/1"}}}}), nil
			}
		}
		repo := binding(slug)
		repo["issue"] = map[string]any{
			"gwProxyItemRepository": binding(slug),
			"blockedBy": map[string]any{
				"nodes":      []any{map[string]any{"title": "out of scope", "gwProxyItemRepository": binding(otherSlug)}},
				"totalCount": 1,
			},
			"blocking": map[string]any{
				"nodes":      []any{map[string]any{"title": "in scope", "gwProxyItemRepository": binding(slug)}},
				"totalCount": 1,
			},
		}
		return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": repo}}), nil
	})}))
	t.Cleanup(svc.CloseIdleConnections)

	return svc, mgr, identity, &deciderCalls
}

func scopedAction(t *testing.T, svc *Service, identity credservice.Identity, slug string) func(path, body string) int {
	return func(path, body string) int {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(body))
		req.Header.Set(wire.HostHeader, wire.APIHost)
		req.Header.Set(wire.MethodHeader, http.MethodPost)
		req.Header.Set(wire.TargetHeader, "/repos/"+slug+"/actions/"+path)
		req.Header.Set(wire.ModeHeader, wire.ScopedReads)
		reply := httptest.NewRecorder()
		svc.serveProxy(reply, req, identity)
		return reply.Code
	}
}

func TestScopedProxyAutoWrites(t *testing.T) {
	const slug = "acme/widgets"
	svc, mgr, identity, deciderCalls := newScopedIntentProxy(t, slug)
	action := scopedAction(t, svc, identity, slug)
	if got := action("runs/43/rerun", ""); got != http.StatusCreated || deciderCalls.Load() != 1 {
		t.Fatalf("first run: %d / %d", got, deciderCalls.Load())
	}
	if got := action("runs/44/rerun", ""); got != http.StatusCreated || deciderCalls.Load() != 2 {
		t.Fatalf("other run: %d / %d", got, deciderCalls.Load())
	}
	if got := action("runs/44/rerun-failed-jobs", ""); got != http.StatusCreated || deciderCalls.Load() != 3 {
		t.Fatalf("failed jobs only: %d / %d", got, deciderCalls.Load())
	}

	createPR := func(head, base string) int {
		const mutation = `{"query":"mutation($input: CreatePullRequestInput!) { createPullRequest(input:$input) { pullRequest { id url } } }","variables":{"input":{"repositoryId":"R_widgets","title":"HMAC","headRefName":%q,"baseRefName":%q}}}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(fmt.Sprintf(mutation, head, base)))
		req.Header.Set(wire.HostHeader, wire.APIHost)
		req.Header.Set(wire.MethodHeader, http.MethodPost)
		req.Header.Set(wire.TargetHeader, "/graphql")
		req.Header.Set(wire.ModeHeader, wire.ScopedReads)
		req.Header.Set(wire.GraphTargetHeader, slug+":pr.list:")
		reply := httptest.NewRecorder()
		svc.serveProxy(reply, req, identity)
		return reply.Code
	}
	before := deciderCalls.Load()
	for _, step := range []struct {
		head, base string
		status     int
		calls      int32
	}{
		{"feat/hmac", "dev", 200, 1},
		{"feat/hmac", "main", 403, 2},
		{"other", "dev", 403, 3},
		{"feat/hmac", "dev", 200, 3},
	} {
		got := createPR(step.head, step.base)
		if got != step.status || deciderCalls.Load()-before != step.calls {
			t.Fatalf("PR %s to %s: HTTP %d, decisions %d", step.head, step.base, got, deciderCalls.Load()-before)
		}
	}
	var missing *credservice.MissingGrantError
	pair, err := grants.ParsePair(githubpolicy.PermPullRequestsWrite, slug, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Authorize(credservice.WithoutGrantActivity(t.Context()), identity, pair); !errors.As(err, &missing) {
		t.Fatal("automatic PR creation also granted unrelated PR writes")
	}
}

func TestScopedProxyAutoIntentAuthorization(t *testing.T) {
	const slug = "acme/widgets"
	svc, mgr, identity, deciderCalls := newScopedIntentProxy(t, slug)
	// 1. Passive WithoutGrantActivity probe must never invoke the decider or
	// mint a blanket github:full grant even when github:full is in the auto ceiling.
	var missing *credservice.MissingGrantError
	if _, err := mgr.Authorize(credservice.WithoutGrantActivity(t.Context()), identity, grants.Pair{Permission: githubpolicy.PermFull}); !errors.As(err, &missing) {
		t.Fatalf("WithoutGrantActivity Authorize(github:full) err = %v, want *MissingGrantError", err)
	}
	if got := deciderCalls.Load(); got != 0 {
		t.Fatalf("WithoutGrantActivity Authorize invoked decider %d times, want 0", got)
	}

	// 2. Scoped GraphQL read for acme/widgets auto-decides github:issues:read
	// via s.auth.Authorize, serves the in-ceiling node, and hides the unauthorized companion.
	const query = `{"query":"{repository(owner:\"acme\",name:\"widgets\"){issue(number:1){blockedBy(first:100){totalCount nodes{title}} blocking(first:100){totalCount nodes{title}}}}}"}`
	const want = `{"data":{"repository":{"issue":{"blockedBy":{"nodes":[],"totalCount":0},"blocking":{"nodes":[{"title":"in scope"}],"totalCount":1}}}}}`
	runScoped := func(q string) *httptest.ResponseRecorder {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(q))
		req.Header.Set(wire.HostHeader, wire.APIHost)
		req.Header.Set(wire.MethodHeader, http.MethodPost)
		req.Header.Set(wire.TargetHeader, "/graphql")
		req.Header.Set(wire.ModeHeader, wire.ScopedReads)
		reply := httptest.NewRecorder()
		svc.serveProxy(reply, req, identity)
		return reply
	}
	reply := runScoped(query)
	if reply.Code != http.StatusOK || strings.TrimSpace(reply.Body.String()) != want {
		t.Fatalf("scoped read under intent = HTTP %d %s, want 200 %s", reply.Code, reply.Body.String(), want)
	}
	if got := deciderCalls.Load(); got != 1 {
		t.Fatalf("deciderCalls after first scoped read = %d, want 1", got)
	}

	// 3. Second read reuses the newly issued auto grant (no extra decider call).
	reply2 := runScoped(query)
	if reply2.Code != http.StatusOK || strings.TrimSpace(reply2.Body.String()) != want {
		t.Fatalf("second scoped read = HTTP %d %s, want 200", reply2.Code, reply2.Body.String())
	}
	if got := deciderCalls.Load(); got != 1 {
		t.Fatalf("deciderCalls after cached/granted scoped read = %d, want 1", got)
	}

	// 4. Repository outside the auto ceiling is refused with X-Gateway-Error: grant_missing
	// without calling the decider.
	const otherQuery = `{"query":"{repository(owner:\"acme\",name:\"other\"){issue(number:1){title}}}"}`
	replyOther := runScoped(otherQuery)
	if replyOther.Code != http.StatusForbidden {
		t.Fatalf("out-of-scope scoped read = HTTP %d %s, want 403", replyOther.Code, replyOther.Body.String())
	}
	if got := replyOther.Header().Get(wire.ErrorHeader); got != errcode.GrantMissing.String() {
		t.Fatalf("out-of-scope %s = %q, want %q", wire.ErrorHeader, got, errcode.GrantMissing.String())
	}
	if got := deciderCalls.Load(); got != 1 {
		t.Fatalf("deciderCalls after out-of-scope read = %d, want 1", got)
	}
	action := scopedAction(t, svc, identity, slug)
	dispatch := func() int { return action("workflows/45/dispatches", `{"ref":"dev","inputs":{}}`) }
	if dispatch() != http.StatusNoContent || deciderCalls.Load() != 2 {
		t.Fatal("dispatch did not receive a separate decision")
	}
	if got := action("runs/43/rerun", ""); got != http.StatusCreated || deciderCalls.Load() != 3 {
		t.Fatalf("automatic rerun status %d, decisions %d", got, deciderCalls.Load())
	}
	if dispatch() != http.StatusNoContent || deciderCalls.Load() != 3 {
		t.Fatal("dispatch failed to reuse exact decision")
	}
	if got := action("workflows/45/dispatches", `{"ref":"dev","inputs":{"suite":"unit"}}`); got != http.StatusNoContent || deciderCalls.Load() != 4 {
		t.Fatalf("new input tuple: %d / %d", got, deciderCalls.Load())
	}
	if got := action("workflows/45/dispatches", `{"ref":"dev","inputs":{"suite":"other"}}`); got < 400 || deciderCalls.Load() != 4 {
		t.Fatalf("outside operator ceiling: %d / %d", got, deciderCalls.Load())
	}
	if bad := runScoped("{"); bad.Code != http.StatusBadRequest || deciderCalls.Load() != 4 {
		t.Fatal("invalid GraphQL triggered a full access decision")
	}
	// /user has no scoped permission. Only the operator's auto-token rule
	// makes it eligible for a full-access decision under this intent.
	for _, scoped := range []bool{true, false} {
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, nil)
		req.Header.Set(wire.HostHeader, wire.APIHost)
		req.Header.Set(wire.MethodHeader, http.MethodGet)
		req.Header.Set(wire.TargetHeader, "/user?test=private-query")
		if scoped {
			req.Header.Set(wire.ModeHeader, wire.ScopedReads)
		}
		reply := httptest.NewRecorder()
		svc.serveProxy(reply, req, identity)
		if reply.Code != http.StatusOK || !strings.Contains(reply.Body.String(), "octocat") || deciderCalls.Load() != 5 {
			t.Fatalf("scoped=%t: full access response %d %s, decisions %d", scoped, reply.Code, reply.Body, deciderCalls.Load())
		}
	}
}

// Ported from reviews/intents-r4-verify_companion_test.go.txt plus the 25-sibling
// always-approve variant and shaped-view/project redaction filters:
// passive companion/redaction checks (authorizeRelated, keepReadableLinks,
// projectReader.mayRead, keepReadableProjects) must never invoke the decider or
// mint unrequested grants, while companion checks on already-held grants still
// reveal those nodes and count as grant activity.
func TestScopedProxyCompanionRedactionNeverCallsDecider(t *testing.T) {
	const slug = "acme/widgets"
	binding := func(repo string) map[string]any {
		return map[string]any{"gwProxyRepositoryID": githubrepo.ID(repo), "gwProxyRepositoryName": repo}
	}

	setup := func(t *testing.T, approveAll bool, maxCalls int, preGrantRepos ...string) (
		*credservice.Manager,
		credservice.Identity,
		[]string,
		func(time.Duration),
		*atomic.Int32,
		func() map[string]int,
	) {
		t.Helper()
		var mu sync.Mutex
		asked := map[string]int{}
		var calls atomic.Int32
		decSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			req, err := parseDecisionRequest(body)
			if err != nil {
				t.Error(err)
			}
			calls.Add(1)
			mu.Lock()
			asked[req.Details.Repository]++
			mu.Unlock()
			answer := decisionsDeny
			if approveAll || req.Details.Repository == slug {
				answer = decisionsApprove
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, answer)
		}))
		t.Cleanup(decSrv.Close)

		var clockMu sync.Mutex
		now := time.Now().UTC().Truncate(time.Second)
		clock := func() time.Time { clockMu.Lock(); defer clockMu.Unlock(); return now }
		advance := func(d time.Duration) { clockMu.Lock(); now = now.Add(d); clockMu.Unlock() }

		minConf := 0.85
		cfg := &config.Config{
			Instance: "gw1",
			Deciders: map[string]config.DeciderConfig{
				"luna-main": {
					Kind:              config.DeciderKindOpenAI,
					Endpoint:          decSrv.URL + "/v1/decisions",
					Model:             "gpt-6-luna",
					APIKey:            secret.New("luna-key"),
					MaxCallsPerMinute: &maxCalls,
				},
			},
			CredentialGroups: map[string][]string{
				"auto-issues":   {"github:issues:read acme/*"},
				"auto-projects": {"github:projects:read acme/*"},
			},
			Access: map[string]*config.AccessEntry{
				config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
				"auto-issues":            {Principals: []string{"user:" + liveApprover}, Auto: true, Decider: "luna-main", AutoMinConfidence: &minConf},
				"auto-projects":          {Principals: []string{"user:" + liveApprover}, Auto: true, Decider: "luna-main", AutoMinConfidence: &minConf},
			},
			Lifetimes: config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(10 * time.Minute))}},
			GitHub:    githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
			LoadedAt:  now,
		}
		mgr, err := credservice.NewUnlocked(
			enrolled.Config(t, cfg, now),
			auditlog.New(&bytes.Buffer{}, 50),
			credservice.WithGitHubRepoResolver(githubrepo.Resolve),
			credservice.WithDeciderHTTPClient(decSrv.Client()),
			credservice.WithClock(clock),
		)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mgr.Close() })
		identity := enrollGitHub(t, mgr)
		var preGrantIDs []string
		for _, repo := range preGrantRepos {
			lg := grantLive(t, mgr, identity, [2]string{githubpolicy.PermIssuesRead, repo})
			preGrantIDs = append(preGrantIDs, lg.grantIDs...)
		}
		created, err := mgr.CreateIntent(t.Context(), identity, credservice.CreateIntentInput{
			Text:     "Fix the crash in acme/widgets issue 1.",
			Lifetime: "1h",
		})
		if err != nil {
			t.Fatal(err)
		}
		view, err := mgr.ReviewRequest(t.Context(), created.RequestID, liveApprover, nil)
		if err != nil {
			t.Fatal(err)
		}
		actx := credservice.WithActorIdentity(
			credservice.WithApprovalTerms(credservice.WithRequestNonce(context.Background(), view.RequestNonce), view.Terms),
			"https://idp.example.com", liveApprover,
		)
		if _, err := mgr.ApproveRequest(actx, created.RequestID, liveApprover, nil); err != nil {
			t.Fatal(err)
		}
		snapshotAsked := func() map[string]int {
			mu.Lock()
			defer mu.Unlock()
			out := make(map[string]int, len(asked))
			for k, v := range asked {
				out[k] = v
			}
			return out
		}
		return mgr, identity, preGrantIDs, advance, &calls, snapshotAsked
	}

	t.Run("deny_siblings_repeated_reads_31s_apart", func(t *testing.T) {
		mgr, identity, _, advance, calls, snapshotAsked := setup(t, false, 20)
		related := []string{"acme/r0", "acme/r1", "acme/r2"}
		id := githubrepo.ID(slug)
		svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/repositories/%d", id) {
				return jsonResponse(r, http.StatusOK, map[string]any{"id": id, "full_name": slug, "node_id": "R_widgets"}), nil
			}
			var nodes []any
			for _, rr := range related {
				nodes = append(nodes, map[string]any{"title": rr, "gwProxyItemRepository": binding(rr)})
			}
			repo := binding(slug)
			repo["issue"] = map[string]any{"gwProxyItemRepository": binding(slug), "blockedBy": map[string]any{"nodes": nodes, "totalCount": len(nodes)}}
			return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": repo}}), nil
		})}))
		t.Cleanup(svc.CloseIdleConnections)

		const q = `{"query":"{repository(owner:\"acme\",name:\"widgets\"){issue(number:1){blockedBy(first:100){totalCount nodes{title}}}}}"}`
		const want = `{"data":{"repository":{"issue":{"blockedBy":{"nodes":[],"totalCount":0}}}}}`
		for i := range 4 {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(q))
			req.Header.Set(wire.HostHeader, wire.APIHost)
			req.Header.Set(wire.MethodHeader, http.MethodPost)
			req.Header.Set(wire.TargetHeader, "/graphql")
			req.Header.Set(wire.ModeHeader, wire.ScopedReads)
			rec := httptest.NewRecorder()
			svc.serveProxy(rec, req, identity)
			if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != want {
				t.Fatalf("read %d: HTTP %d %s, want 200 %s", i, rec.Code, rec.Body.String(), want)
			}
			advance(31 * time.Second)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("total decider calls = %d, want 1 (asked=%v)", got, snapshotAsked())
		}
		asked := snapshotAsked()
		for _, rr := range related {
			if asked[rr] != 0 {
				t.Errorf("decider asked about related repo %s %d times, want 0", rr, asked[rr])
			}
		}
		snap, err := mgr.StatusSnapshot(t.Context())
		if err != nil || len(snap.Sessions) != 1 || len(snap.Sessions[0].Grants) != 1 {
			t.Fatalf("expected exactly 1 grant (for acme/widgets), got %+v err=%v", snap, err)
		}
	})

	t.Run("always_approve_25_siblings_no_budget_burn_and_held_companion_still_counts_use", func(t *testing.T) {
		mgr, identity, preGrantIDs, advance, calls, snapshotAsked := setup(t, true, 20, "acme/r0")
		var related []string
		for i := range 25 {
			related = append(related, fmt.Sprintf("acme/r%d", i))
		}
		heldGrantID := preGrantIDs[0]
		var initialExpiry time.Time
		snap0, err := mgr.StatusSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		for _, s := range snap0.Sessions {
			for _, g := range s.Grants {
				if g.ID == heldGrantID {
					initialExpiry = g.ExpiresAt
				}
			}
		}
		if initialExpiry.IsZero() {
			t.Fatalf("missing initial expiry for held grant %s", heldGrantID)
		}
		advance(5 * time.Minute)

		svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/repositories/%d", githubrepo.ID(slug)) {
				return jsonResponse(r, http.StatusOK, map[string]any{"id": githubrepo.ID(slug), "full_name": slug, "node_id": "R_widgets"}), nil
			}
			if r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/repositories/%d", githubrepo.ID("acme/fresh")) {
				return jsonResponse(r, http.StatusOK, map[string]any{"id": githubrepo.ID("acme/fresh"), "full_name": "acme/fresh", "node_id": "R_fresh"}), nil
			}
			bodyBytes, _ := io.ReadAll(r.Body)
			if strings.Contains(string(bodyBytes), "R_fresh") {
				repo := binding("acme/fresh")
				repo["issue"] = map[string]any{"gwProxyItemRepository": binding("acme/fresh"), "title": "fresh issue"}
				return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": repo}}), nil
			}
			var nodes []any
			for _, rr := range related {
				nodes = append(nodes, map[string]any{"title": rr, "gwProxyItemRepository": binding(rr)})
			}
			repo := binding(slug)
			repo["issue"] = map[string]any{"gwProxyItemRepository": binding(slug), "blockedBy": map[string]any{"nodes": nodes, "totalCount": len(nodes)}}
			return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": repo}}), nil
		})}))
		t.Cleanup(svc.CloseIdleConnections)

		const q = `{"query":"{repository(owner:\"acme\",name:\"widgets\"){issue(number:1){blockedBy(first:100){totalCount nodes{title}}}}}"}`
		const want = `{"data":{"repository":{"issue":{"blockedBy":{"nodes":[{"title":"acme/r0"}],"totalCount":1}}}}}`
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(q))
		req.Header.Set(wire.HostHeader, wire.APIHost)
		req.Header.Set(wire.MethodHeader, http.MethodPost)
		req.Header.Set(wire.TargetHeader, "/graphql")
		req.Header.Set(wire.ModeHeader, wire.ScopedReads)
		rec := httptest.NewRecorder()
		svc.serveProxy(rec, req, identity)
		if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != want {
			t.Fatalf("scoped read with 25 siblings: HTTP %d %s, want 200 %s", rec.Code, rec.Body.String(), want)
		}
		if got := calls.Load(); got != 1 {
			t.Fatalf("decider calls after 25-sibling read = %d, want 1 (asked=%v)", got, snapshotAsked())
		}
		// Verify acme/r0's held grant was extended by the companion check, and no
		// grants were minted for acme/r1..acme/r24.
		snap1, err := mgr.StatusSnapshot(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		var extendedExpiry time.Time
		totalGrants := 0
		for _, s := range snap1.Sessions {
			for _, g := range s.Grants {
				totalGrants++
				if g.ID == heldGrantID {
					extendedExpiry = g.ExpiresAt
				}
			}
		}
		if totalGrants != 2 {
			t.Fatalf("total grants = %d, want 2 (pre-held acme/r0 + requested acme/widgets)", totalGrants)
		}
		if !extendedExpiry.After(initialExpiry) {
			t.Fatalf("held companion grant expiry was not extended: initial=%v after=%v", initialExpiry, extendedExpiry)
		}

		// Follow-up real read for acme/fresh succeeds because the 20/min budget was not burned.
		const qFresh = `{"query":"{repository(owner:\"acme\",name:\"fresh\"){issue(number:1){title}}}"}`
		req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(qFresh))
		req2.Header.Set(wire.HostHeader, wire.APIHost)
		req2.Header.Set(wire.MethodHeader, http.MethodPost)
		req2.Header.Set(wire.TargetHeader, "/graphql")
		req2.Header.Set(wire.ModeHeader, wire.ScopedReads)
		rec2 := httptest.NewRecorder()
		svc.serveProxy(rec2, req2, identity)
		if rec2.Code != http.StatusOK {
			t.Fatalf("follow-up read acme/fresh = HTTP %d %s, want 200", rec2.Code, rec2.Body.String())
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("decider calls after acme/fresh = %d, want 2", got)
		}

		// Also verify shaped-view keepReadableLinks, projectReader.mayRead, and
		// keepReadableProjects never trigger the decider on passive redaction.
		parent := &githubapi.LinkedIssue{Number: 9}
		parent.Repository.NameWithOwner = "acme/r9"
		out := &viewQuery{Parent: parent}
		if err := svc.keepReadableLinks(t.Context(), identity, "acme", "widgets", out); err != nil {
			t.Fatalf("keepReadableLinks: %v", err)
		}
		if out.Parent != nil {
			t.Fatalf("keepReadableLinks kept ungranted sibling acme/r9")
		}
		pr := svc.newProjectReader(t.Context(), identity)
		if ok, err := pr.mayRead(githubpolicy.PermIssuesRead, "acme/r10"); err != nil || ok {
			t.Fatalf("projectReader.mayRead(acme/r10) = (%v, %v), want (false, nil)", ok, err)
		}
		var projItem githubapi.ProjectItem
		projItem.Project.Owner.Login = "acme"
		projItem.Project.Number = 7
		kept, err := pr.keepReadableProjects([]githubapi.ProjectItem{projItem})
		if err != nil || len(kept) != 0 {
			t.Fatalf("keepReadableProjects = (%+v, %v), want empty", kept, err)
		}
		if got := calls.Load(); got != 2 {
			t.Fatalf("passive view/project filters triggered decider: calls=%d, want 2 (asked=%v)", got, snapshotAsked())
		}
	})

	t.Run("rate_limited_implicit_auto_decide_reports_429_retry_after", func(t *testing.T) {
		mgr, identity, _, _, calls, _ := setup(t, true, 1)
		svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/repositories/%d", githubrepo.ID(slug)) {
				return jsonResponse(r, http.StatusOK, map[string]any{"id": githubrepo.ID(slug), "full_name": slug, "node_id": "R_widgets"}), nil
			}
			repo := binding(slug)
			repo["issue"] = map[string]any{"gwProxyItemRepository": binding(slug), "title": "first"}
			return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": repo}}), nil
		})}))
		t.Cleanup(svc.CloseIdleConnections)

		const q1 = `{"query":"{repository(owner:\"acme\",name:\"widgets\"){issue(number:1){title}}}"}`
		req1 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(q1))
		req1.Header.Set(wire.HostHeader, wire.APIHost)
		req1.Header.Set(wire.MethodHeader, http.MethodPost)
		req1.Header.Set(wire.TargetHeader, "/graphql")
		req1.Header.Set(wire.ModeHeader, wire.ScopedReads)
		rec1 := httptest.NewRecorder()
		svc.serveProxy(rec1, req1, identity)
		if rec1.Code != http.StatusOK || calls.Load() != 1 {
			t.Fatalf("first read = %d calls=%d, want 200 calls=1", rec1.Code, calls.Load())
		}

		// Second distinct repo hits the 1/min per-intent rate limit and must report
		// 429 limit_reached with Retry-After, NOT 403 grant_missing ("Run bx add").
		const q2 = `{"query":"{repository(owner:\"acme\",name:\"second\"){issue(number:1){title}}}"}`
		req2 := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(q2))
		req2.Header.Set(wire.HostHeader, wire.APIHost)
		req2.Header.Set(wire.MethodHeader, http.MethodPost)
		req2.Header.Set(wire.TargetHeader, "/graphql")
		req2.Header.Set(wire.ModeHeader, wire.ScopedReads)
		rec2 := httptest.NewRecorder()
		svc.serveProxy(rec2, req2, identity)
		if rec2.Code != http.StatusTooManyRequests {
			t.Fatalf("rate-limited scoped read = HTTP %d %s, want 429", rec2.Code, rec2.Body.String())
		}
		if got := rec2.Header().Get(wire.ErrorHeader); got != errcode.LimitReached.String() {
			t.Fatalf("rate-limited %s = %q, want %q", wire.ErrorHeader, got, errcode.LimitReached.String())
		}
		if ra, err := strconv.Atoi(rec2.Header().Get("Retry-After")); err != nil || ra < 1 {
			t.Fatalf("rate-limited Retry-After = %q, want positive integer", rec2.Header().Get("Retry-After"))
		}
		body := rec2.Body.String()
		if !strings.Contains(body, "Automatic decider is rate limited, retry after") || strings.Contains(body, "Run bx add") {
			t.Fatalf("unexpected rate-limited response body: %s", body)
		}
	})
}

func TestScopedStandingBeforeFull(t *testing.T) {
	const slug = "acme/widgets"
	cfg := &config.Config{
		Instance:         "gw1",
		CredentialGroups: map[string][]string{"both": {githubpolicy.PermFull, "github:actions:write " + slug}},
		Access:           map[string]*config.AccessEntry{"both": {None: true}},
		GitHub:           githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
		Lifetimes:        config.LifetimesConfig{LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))}},
	}
	mgr, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 10), credservice.WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = mgr.Close() })
	id := enrollGitHub(t, mgr)
	calls := 0
	svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		calls++
		if want := fmt.Sprintf("/repositories/%d/actions/runs/43/rerun", githubrepo.ID(slug)); r.URL.Path != want {
			t.Errorf("path %q, want scoped path %q", r.URL.Path, want)
		}
		return jsonResponse(r, http.StatusCreated, map[string]any{}), nil
	})}))
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, nil)
	req.Header.Set(wire.HostHeader, wire.APIHost)
	req.Header.Set(wire.MethodHeader, http.MethodPost)
	req.Header.Set(wire.TargetHeader, "/repos/"+slug+"/actions/runs/43/rerun")
	req.Header.Set(wire.ModeHeader, wire.ScopedReads)
	reply := httptest.NewRecorder()
	svc.serveProxy(reply, req, id)
	if reply.Code != http.StatusCreated || calls != 1 {
		t.Fatalf("status %d calls %d: %s", reply.Code, calls, reply.Body.String())
	}
}
