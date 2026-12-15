package github

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestScopedProxyAutoIntentAuthorization(t *testing.T) {
	const slug = "acme/widgets"
	const otherSlug = "acme/other"
	id := githubrepo.ID(slug)
	binding := func(repo string) map[string]any {
		return map[string]any{"gwProxyRepositoryID": githubrepo.ID(repo), "gwProxyRepositoryName": repo}
	}

	var deciderCalls atomic.Int32
	jevSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		deciderCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"answers":{"decision":{"choice":"approve","probabilities":{"approve":0.95,"deny":0.05},"confidence":0.95}},"model":"jev-1.14.0"}`)
	}))
	defer jevSrv.Close()

	minConf := 0.85
	cfg := &config.Config{
		Instance: "gw1",
		Deciders: map[string]config.DeciderConfig{
			"jev-main": {
				Kind:     config.DeciderKindJev,
				Endpoint: jevSrv.URL + "/v1/systemone",
				Model:    "jev-latest",
				APIKey:   secret.New("jev-key"),
			},
		},
		CredentialGroups: map[string][]string{
			"auto-issues": {"github:issues:read acme/*"},
			"auto-token":  {githubpolicy.PermToken},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermRevoke: {Principals: []string{"user:" + liveApprover}},
			"auto-issues": {
				Principals:        []string{"user:" + liveApprover},
				Auto:              true,
				Decider:           "jev-main",
				AutoMinConfidence: &minConf,
			},
			// Include github:token in the auto ceiling too, so we verify passive
			// WithoutGrantActivity checks never invoke the decider or mint a grant.
			"auto-token": {
				Principals:        []string{"user:" + liveApprover},
				Auto:              true,
				Decider:           "jev-main",
				AutoMinConfidence: &minConf,
			},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(12 * time.Hour))},
		},
		GitHub:   githubpolicy.GitHubConfig{Token: secret.New(liveGitHubToken)},
		LoadedAt: time.Now().UTC(),
	}

	mgr, err := credservice.NewUnlocked(
		enrolled.Config(t, cfg, time.Now()),
		auditlog.New(&bytes.Buffer{}, 50),
		credservice.WithGitHubRepoResolver(githubrepo.Resolve),
		credservice.WithDeciderHTTPClient(jevSrv.Client()),
	)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	t.Cleanup(func() { _ = mgr.Close() })

	identity := enrollGitHub(t, mgr)
	created, err := mgr.CreateIntent(t.Context(), identity, credservice.CreateIntentInput{
		Text:     "Read issues in acme/widgets to triage bugs.",
		Scope:    []string{slug},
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
		if r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/repositories/%d", id) {
			return jsonResponse(r, http.StatusOK, map[string]any{"id": id, "full_name": slug, "node_id": "R_widgets"}), nil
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

	// 1. Passive WithoutGrantActivity probe must never invoke the decider or
	// mint a blanket github:token grant even when github:token is in the auto ceiling.
	var missing *credservice.MissingGrantError
	if _, err := mgr.Authorize(credservice.WithoutGrantActivity(t.Context()), identity, grants.Pair{Permission: githubpolicy.PermToken}); !errors.As(err, &missing) {
		t.Fatalf("WithoutGrantActivity Authorize(github:token) err = %v, want *MissingGrantError", err)
	}
	if got := deciderCalls.Load(); got != 0 {
		t.Fatalf("WithoutGrantActivity Authorize invoked decider %d times, want 0", got)
	}

	// 2. Scoped GraphQL read for in-scope acme/widgets auto-decides github:issues:read
	// via s.auth.Authorize, serves the in-scope node, and hides the out-of-scope companion.
	// (Note: github:token is out of scope because the intent is scoped to acme/widgets,
	// so serveProxy falls through cleanly to serveScopedProxy.)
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

	// 4. Out-of-scope repository read is refused with X-Gateway-Error: grant_missing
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
}
