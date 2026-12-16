package github

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/policy"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
)

func TestScopedRESTRejectsMismatchedResponseIdentity(t *testing.T) {
	const root = "/repos/acme/widgets"
	for _, tt := range []struct {
		path, body string
		want       error
	}{
		{"/actions/runs/43", `{"id":43,"repository":{"id":12,"full_name":"acme/widgets"}}`, policy.ErrRepositoryChanged},
		{"/actions/runs/43", `{"id":44,"repository":{"id":11,"full_name":"acme/widgets"}}`, policy.ErrUpstreamResponse},
		{"/actions/runs/43/jobs", `{"total_count":1,"jobs":[{"id":17,"run_id":44}]}`, policy.ErrUpstreamResponse},
		{"/actions/runs/43/jobs", `{"total_count":1,"jobs":[{"id":17,"run_id":43,"run_url":"https://api.github.com/repos/acme/other/actions/runs/43"}]}`, policy.ErrRepositoryChanged},
		{"/actions/runs/43/artifacts", `{"total_count":1,"artifacts":[{"id":17,"url":"https://api.github.com/repos/acme/widgets/actions/artifacts/17","workflow_run":{"id":43,"repository_id":12}}]}`, policy.ErrRepositoryChanged},
		{"/actions/runs/43/artifacts", `{"total_count":1,"artifacts":[{"id":17,"url":"https://api.github.com/repositories/12/actions/artifacts/17","workflow_run":{"id":43,"repository_id":11}}]}`, policy.ErrRepositoryChanged},
		{"/actions/runs/43/artifacts", `{"total_count":1,"artifacts":[{"id":17,"archive_download_url":"https://api.github.com/repos/acme/other/actions/artifacts/17/zip"}]}`, policy.ErrRepositoryChanged},
		{"/actions/workflows/45", `{"id":45,"name":"fixture","url":"https://api.github.com/repositories/12/actions/workflows/45"}`, policy.ErrRepositoryChanged},
		{"/actions/workflows", `{"total_count":1,"workflows":[{"id":45,"name":"fixture","url":"https://api.github.com/repos/acme/other/actions/workflows/45"}]}`, policy.ErrRepositoryChanged},
		{"/releases/17", `{"id":18,"tag_name":"v1","created_at":"2026-01-02T03:04:05Z","draft":true}`, policy.ErrUpstreamResponse},
		{"/releases/17", `{"id":17,"tag_name":"v1","created_at":"2026-01-02T03:04:05Z","draft":true,"url":"https://api.github.com/repos/acme/other/releases/17"}`, policy.ErrRepositoryChanged},
		{"/releases/17", `{"id":17,"tag_name":"v1","created_at":"2026-01-02T03:04:05Z","draft":true,"url":"https://api.github.com/repos/acme/widgets/releases/17?ref=main"}`, policy.ErrRepositoryChanged},
		{"/releases/tags/v1", `{"id":17,"tag_name":"v2","created_at":"2026-01-02T03:04:05Z","draft":true}`, policy.ErrUpstreamResponse},
		{"/releases/tags/sdk%2Fv1.2.3", `{"id":17,"tag_name":"sdk%2Fv1.2.3","created_at":"2026-01-02T03:04:05Z","draft":true}`, policy.ErrUpstreamResponse},
		{"/releases/latest", `{"id":17,"tag_name":"v1","created_at":"2026-01-02T03:04:05Z"}`, policy.ErrUpstreamResponse},
		{"/readme", `{"name":"README.md","path":"README.md","encoding":"base64","content":"aGk=","url":"https://api.github.com/repos/acme/other/contents/README.md?ref=main"}`, policy.ErrRepositoryChanged},
		{"/readme", `{"name":"README.md","path":"README.md","encoding":"base64","content":"aGk=","url":"https://api.github.com/repos/acme/widgets/contents/README.md?ref=main","html_url":"https://github.com/acme/other/blob/main/README.md"}`, policy.ErrRepositoryChanged},
		{"/readme", `{"name":"README.md","path":"../README.md","encoding":"base64","content":"aGk=","url":"https://api.github.com/repos/acme/widgets/contents/../README.md"}`, policy.ErrUpstreamResponse},
	} {
		plan, err := policy.PlanREST(http.MethodGet, root+tt.path, "")
		if err != nil {
			t.Fatal(err)
		}
		if data, err := projectScopedREST([]byte(tt.body), plan, 11, wire.NewRedactor(""), nil); !errors.Is(err, tt.want) || data != nil {
			t.Errorf("%s resulted in %s, %v, want %v", tt.path, data, err, tt.want)
		}
	}
}

func TestScopedRESTProjectsMatchingRepositoryEvidence(t *testing.T) {
	const root = "/repos/acme/widgets"
	for _, tt := range []struct{ path, body string }{
		{"/actions/runs/43/jobs", `{"total_count":1,"jobs":[{"id":17,"name":"fixture","run_id":43,"run_url":"https://api.github.com/repositories/11/actions/runs/43"}]}`},
		{"/actions/runs/43/artifacts", `{"total_count":1,"artifacts":[{"id":17,"name":"fixture","workflow_run":{"id":43,"repository_id":11}}]}`},
		{"/actions/runs/43/artifacts", `{"total_count":1,"artifacts":[{"id":17,"name":"fixture","url":"https://api.github.com/repos/Acme/Widgets/actions/artifacts/17"}]}`},
		{"/actions/workflows/45", `{"id":45,"name":"fixture","url":"https://api.github.com/repos/Acme/Widgets/actions/workflows/45"}`},
		{"/releases/17", `{"id":17,"tag_name":"v1","name":"fixture","created_at":"2026-01-02T03:04:05Z","draft":true,"url":"https://api.github.com/repositories/11/releases/17"}`},
		{"/readme", `{"name":"fixture","path":"docs/README.md","encoding":"base64","content":"aGk=","url":"https://api.github.com/repositories/11/contents/docs/README.md?ref=refs%2Fheads%2Fmain","html_url":"https://github.com/Acme/Widgets/blob/main/docs/README.md"}`},
		{"/readme", `{"name":"fixture","path":"README.md","encoding":"base64","content":"aGk=","url":"https://api.github.com/repos/acme/widgets/contents/README.md"}`},
	} {
		plan, err := policy.PlanREST(http.MethodGet, root+tt.path, "")
		if err != nil {
			t.Fatal(err)
		}
		data, err := projectScopedREST([]byte(tt.body), plan, 11, wire.NewRedactor(""), nil)
		if err != nil || !strings.Contains(string(data), `"name":"fixture"`) {
			t.Errorf("%s returned %s, %v", tt.path, data, err)
		}
		for _, evidence := range []string{`"url":`, `"run_url":`, `"workflow_run":`, `"repository_id":`} {
			if strings.Contains(string(data), evidence) {
				t.Errorf("%s returned provider evidence %s", tt.path, data)
			}
		}
		if strings.HasSuffix(tt.path, "/artifacts") && strings.Contains(string(data), `"id":`) {
			t.Errorf("%s returned an artifact ID outside the metadata projection", tt.path)
		}
	}
}

func TestScopedREADMERefDoesNotBypassIdentityChecks(t *testing.T) {
	plan, err := policy.PlanREST(http.MethodGet, "/repos/acme/widgets/readme", "")
	if err != nil {
		t.Fatal(err)
	}
	const identity = "https://api.github.com/repos/acme/widgets/contents/README.md"
	for _, candidate := range []string{
		identity + "?", identity + "?format=raw", identity + "?ref=main&format=raw",
		identity + "?ref=main&ref=other", identity + "?ref=main;format=raw", identity + "?ref=%ZZ",
		identity + "?ref=main#fragment", "http://api.github.com/repos/acme/widgets/contents/README.md?ref=main",
		"https://example.com/repos/acme/widgets/contents/README.md?ref=main",
		"https://api.github.com/repos/acme/widgets/contents/OTHER.md?ref=main",
	} {
		body := fmt.Appendf(nil, `{"name":"README.md","path":"README.md","encoding":"base64","content":"aGk=","url":%q}`, candidate)
		if data, err := projectScopedREST(body, plan, 11, wire.NewRedactor(""), nil); !errors.Is(err, policy.ErrRepositoryChanged) || data != nil {
			t.Errorf("README URL %q returned %s, %v", candidate, data, err)
		}
	}
}

func TestScopedProxyHidesRelatedRepositoryCap(t *testing.T) {
	const slug = "acme/widgets"
	id := githubrepo.ID(slug)
	binding := func(repo string) map[string]any {
		return map[string]any{"gwProxyRepositoryID": githubrepo.ID(repo), "gwProxyRepositoryName": repo}
	}
	mgr := newLiveManager(t)
	root := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermIssuesRead, slug})
	var hidden int
	svc := NewService(mgr, auditlog.New(io.Discard, 10), WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/repositories/%d", id) {
			return jsonResponse(r, http.StatusOK, map[string]any{"id": id, "full_name": slug, "node_id": "R_widgets"}), nil
		}
		blockedBy, blocking := []any{}, []any{}
		for i := range hidden {
			item := map[string]any{"title": "hidden fixture", "gwProxyItemRepository": binding(fmt.Sprintf("hidden/r%d", i))}
			if i < 100 {
				blockedBy = append(blockedBy, item)
			} else {
				blocking = append(blocking, item)
			}
		}
		blocking = append(blocking, map[string]any{"title": "visible fixture", "gwProxyItemRepository": binding(slug)})
		repo := binding(slug)
		repo["issue"] = map[string]any{
			"gwProxyItemRepository": binding(slug),
			"blockedBy":             map[string]any{"nodes": blockedBy, "totalCount": len(blockedBy)},
			"blocking":              map[string]any{"nodes": blocking, "totalCount": len(blocking)},
		}
		return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": repo}}), nil
	})}))
	t.Cleanup(svc.CloseIdleConnections)
	const query = `{"query":"{repository(owner:\"acme\",name:\"widgets\"){issue(number:1){blockedBy(first:100){totalCount nodes{title}} blocking(first:100){totalCount nodes{title}}}}}"}`
	const want = `{"data":{"repository":{"issue":{"blockedBy":{"nodes":[],"totalCount":0},"blocking":{"nodes":[{"title":"visible fixture"}],"totalCount":1}}}}}`
	for _, n := range []int{maxRelatedRepositories, maxRelatedRepositories + 1} {
		hidden = n
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(query))
		req.Header.Set(wire.HostHeader, wire.APIHost)
		req.Header.Set(wire.MethodHeader, http.MethodPost)
		req.Header.Set(wire.TargetHeader, "/graphql")
		req.Header.Set(wire.ModeHeader, wire.ScopedReads)
		reply := httptest.NewRecorder()
		svc.serveProxy(reply, req, root.identity)
		if reply.Code != http.StatusOK || strings.TrimSpace(reply.Body.String()) != want {
			t.Errorf("with %d hidden repositories: HTTP %d %s", n, reply.Code, reply.Body.String())
		}
	}
}

func TestScopedProxyRelatedGrantRevokesWhileWriting(t *testing.T) {
	const slug, parent = "acme/widgets", "other/upstream"
	mgr := newLiveManager(t)
	root := grantLive(t, mgr, enrollGitHub(t, mgr), [2]string{githubpolicy.PermContentsRead, slug})
	companion := grantLive(t, mgr, root.identity, [2]string{githubpolicy.PermContentsRead, parent})
	logger := auditlog.New(io.Discard, 10)
	svc := NewService(mgr, logger, WithBaseURL(liveAPIBase), WithHTTPClient(&http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if r.Method == http.MethodGet && r.URL.Path == fmt.Sprintf("/repositories/%d", githubrepo.ID(slug)) {
			return jsonResponse(r, http.StatusOK, map[string]any{"id": githubrepo.ID(slug), "full_name": slug, "node_id": "R_widgets"}), nil
		}
		return jsonResponse(r, http.StatusOK, map[string]any{"data": map[string]any{"repository": map[string]any{
			"gwProxyRepositoryID": githubrepo.ID(slug), "gwProxyRepositoryName": slug,
			"parent": map[string]any{"gwProxyRepositoryID": githubrepo.ID(parent), "gwProxyRepositoryName": parent, "name": "upstream"},
		}}}), nil
	})}))
	t.Cleanup(svc.CloseIdleConnections)
	query, err := json.Marshal(map[string]string{"query": `{repository(owner:"acme",name:"widgets"){parent{name}}}`})
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, wire.Route, strings.NewReader(string(query)))
	req.Header.Set(wire.HostHeader, wire.APIHost)
	req.Header.Set(wire.MethodHeader, http.MethodPost)
	req.Header.Set(wire.TargetHeader, "/graphql")
	req.Header.Set(wire.ModeHeader, wire.ScopedReads)
	reply := &blockedScopedWrite{ResponseRecorder: httptest.NewRecorder(), started: make(chan struct{}), closed: make(chan struct{})}
	t.Cleanup(func() { reply.stop.Do(func() { close(reply.closed) }) })
	ended := make(chan any, 1)
	go func() {
		defer func() { ended <- recover() }()
		svc.serveProxy(reply, req, root.identity)
	}()
	select {
	case <-reply.started:
	case result := <-ended:
		t.Fatalf("scoped response never reached delivery: %v, %s", result, reply.Body.String())
	case <-time.After(5 * time.Second):
		t.Fatal("scoped response never reached delivery")
	}
	if err := companion.revokeGrant(); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-ended:
		if result != http.ErrAbortHandler || reply.Body.Len() != 0 {
			t.Fatalf("scoped delivery survived revocation: %v, %s", result, reply.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("revoking a related grant did not interrupt the response write")
	}
	pair, err := grants.ParsePair(githubpolicy.PermContentsRead, slug, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.Authorize(t.Context(), root.identity, pair); err != nil {
		t.Fatalf("the root grant should still be usable: %v", err)
	}
	var events int
	for _, entry := range logger.Tail() {
		if entry.Message == "github_proxy_request" {
			events++
			var status, result, operation, repoID, related any
			for _, attr := range entry.Attrs {
				switch attr.Key {
				case "status":
					status = attr.Value
				case "result":
					result = attr.Value
				case "operation":
					operation = attr.Value
				case "repo_id":
					repoID = attr.Value
				case "related":
					related = attr.Value
				}
			}
			if fmt.Sprint(status) != "200" || fmt.Sprint(result) != "revoked" || fmt.Sprint(operation) != "repo.view" || fmt.Sprint(repoID) != fmt.Sprint(githubrepo.ID(slug)) {
				t.Fatalf("unexpected audit outcome: status=%v result=%v operation=%v repository=%v", status, result, operation, repoID)
			}
			if details := fmt.Sprint(related); !strings.Contains(details, companion.grantIDs[0]) || !strings.Contains(details, fmt.Sprint(githubrepo.ID(parent))) {
				t.Fatalf("missing related authority in audit: %v", related)
			}
		}
	}
	if events != 1 {
		t.Fatalf("got %d terminal audit events, want 1", events)
	}
}

type blockedScopedWrite struct {
	*httptest.ResponseRecorder
	started, closed chan struct{}
	stop            sync.Once
}

func (w *blockedScopedWrite) SetWriteDeadline(deadline time.Time) error {
	if !deadline.IsZero() && !deadline.After(time.Now()) {
		w.stop.Do(func() { close(w.closed) })
	}
	return nil
}

func (w *blockedScopedWrite) Write([]byte) (int, error) {
	close(w.started)
	<-w.closed
	return 0, io.ErrClosedPipe
}

func TestScopedGrantRefusal(t *testing.T) {
	pair, err := grants.ParsePair(githubpolicy.PermContentsRead, "acme/widgets", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name               string
		err                error
		wantStatus         int
		wantCode           errcode.Code
		wantGrantMissingHd bool
		wantBodyContains   string
		forbidBodyContains string
	}{
		{
			name:               "repository_error_first",
			err:                &credservice.RepositoryError{Repository: "acme/widgets", Cause: credservice.RepositoryMoved, Err: credservice.ErrLocked},
			wantStatus:         http.StatusForbidden,
			wantCode:           errcode.RepositoryIdentityChanged,
			wantBodyContains:   "could not be verified",
			forbidBodyContains: "Run bx add",
		},
		{
			name: "missing_grant_refused_by_policy",
			err: &credservice.MissingGrantError{
				Pair:   pair,
				Pairs:  []grants.Pair{pair},
				Advice: []credservice.PairAdvice{{Refused: true}},
			},
			wantStatus:         http.StatusForbidden,
			wantCode:           errcode.PermissionDenied,
			wantBodyContains:   credservice.MissingGrantMessage(pair, credservice.PairAdvice{Refused: true}),
			forbidBodyContains: "Run bx add",
		},
		{
			name: "missing_grant_requestable",
			err: &credservice.MissingGrantError{
				Pair:   pair,
				Pairs:  []grants.Pair{pair},
				Advice: []credservice.PairAdvice{{Refused: false}},
			},
			wantStatus:       http.StatusForbidden,
			wantCode:         errcode.GrantMissing,
			wantBodyContains: "Run bx add github:contents:read=acme/widgets",
		},
		{
			name:               "locked",
			err:                credservice.ErrLocked,
			wantStatus:         http.StatusServiceUnavailable,
			wantCode:           errcode.Locked,
			wantBodyContains:   "locked",
			forbidBodyContains: "Run bx add",
		},
		{
			name:               "closed",
			err:                credservice.ErrClosed,
			wantStatus:         http.StatusServiceUnavailable,
			wantCode:           errcode.ShuttingDown,
			wantBodyContains:   "shutting down",
			forbidBodyContains: "Run bx add",
		},
		{
			name:               "store_fenced",
			err:                credservice.ErrStoreFenced,
			wantStatus:         http.StatusServiceUnavailable,
			wantCode:           errcode.StoreFenced,
			wantBodyContains:   "fenced",
			forbidBodyContains: "Run bx add",
		},
		{
			name:               "certificate_expired",
			err:                credservice.ErrCertificateExpired,
			wantStatus:         http.StatusUnauthorized,
			wantCode:           errcode.CertificateExpired,
			wantBodyContains:   "validity period",
			forbidBodyContains: "Run bx add",
		},
		{
			name:               "invalid_session",
			err:                credservice.ErrInvalidSession,
			wantStatus:         http.StatusForbidden,
			wantCode:           errcode.IdentityInactive,
			wantBodyContains:   "no longer has access",
			forbidBodyContains: "Run bx add",
		},
		{
			name:               "standing_limit",
			err:                credservice.ErrStandingLimit,
			wantStatus:         http.StatusTooManyRequests,
			wantCode:           errcode.LimitReached,
			wantBodyContains:   "Standing access limit",
			forbidBodyContains: "Run bx add",
		},
		{
			name:               "active_identity_limit",
			err:                credservice.ErrActiveIdentityLimit,
			wantStatus:         http.StatusTooManyRequests,
			wantCode:           errcode.LimitReached,
			wantBodyContains:   "active identities",
			forbidBodyContains: "Run bx add",
		},
		{
			name:               "config_changed",
			err:                credservice.ErrConfigChanged,
			wantStatus:         http.StatusConflict,
			wantCode:           errcode.AccessChanged,
			wantBodyContains:   "Access changed",
			forbidBodyContains: "Run bx add",
		},
		{
			name:               "unexpected_error",
			err:                errors.New("boom"),
			wantStatus:         http.StatusInternalServerError,
			wantCode:           errcode.InternalError,
			wantBodyContains:   "could not authorize",
			forbidBodyContains: "Run bx add",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			status := scopedGrantRefusal(w, tc.err, pair)
			if status != tc.wantStatus || w.Code != tc.wantStatus {
				t.Fatalf("status = (%d, %d), want %d (body=%s)", status, w.Code, tc.wantStatus, w.Body.String())
			}
			if got := w.Header().Get(wire.ErrorHeader); got != tc.wantCode.String() {
				t.Fatalf("%s = %q, want %q", wire.ErrorHeader, got, tc.wantCode.String())
			}
			gotMissingHdr := w.Header().Get(wire.TokenGrantMissingHeader) == "1"
			if gotMissingHdr != tc.wantGrantMissingHd {
				t.Fatalf("%s present = %v, want %v", wire.TokenGrantMissingHeader, gotMissingHdr, tc.wantGrantMissingHd)
			}
			var decoded struct {
				Error struct {
					Code    string `json:"code"`
					Message string `json:"message"`
				} `json:"error"`
			}
			if err := json.Unmarshal(w.Body.Bytes(), &decoded); err != nil {
				t.Fatalf("decode body %q: %v", w.Body.String(), err)
			}
			if decoded.Error.Code != tc.wantCode.String() {
				t.Fatalf("error.code = %q, want %q", decoded.Error.Code, tc.wantCode.String())
			}
			if tc.wantBodyContains != "" && !strings.Contains(decoded.Error.Message, tc.wantBodyContains) {
				t.Fatalf("message %q does not contain %q", decoded.Error.Message, tc.wantBodyContains)
			}
			if tc.forbidBodyContains != "" && strings.Contains(decoded.Error.Message, tc.forbidBodyContains) {
				t.Fatalf("message %q must not contain %q", decoded.Error.Message, tc.forbidBodyContains)
			}
		})
	}
}

func TestScopedRunListSourceFilters(t *testing.T) {
	const page = `{"total_count":1,"workflow_runs":[{"id":43,"workflow_id":45,"run_number":2,
		"created_at":"2026-01-02T03:04:05Z","updated_at":"2026-01-02T03:04:05Z",
		"repository":{"id":11,"full_name":"acme/widgets"},"head_repository":%s,
		"head_branch":"main","head_sha":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}]}`
	for _, query := range []string{"branch=dev", "head_sha=" + strings.Repeat("a", 40)} {
		plan, err := policy.PlanREST(http.MethodGet, "/repos/acme/widgets/actions/runs", query)
		if err != nil {
			t.Fatal(err)
		}
		local := fmt.Sprintf(page, `{"id":11,"full_name":"acme/widgets"}`)
		if _, err := projectScopedActions([]byte(local), plan, 11, nil); !errors.Is(err, policy.ErrUpstreamResponse) {
			t.Errorf("%s mismatched run returned %v", query, err)
		}
		fork := fmt.Sprintf(page, `{"id":12,"full_name":"other/widgets"}`)
		got, err := projectScopedActions([]byte(fork), plan, 11, nil)
		var result struct {
			Total int         `json:"total_count"`
			Runs  []scopedRun `json:"workflow_runs"`
		}
		if err != nil || json.Unmarshal(got, &result) != nil || result.Total != 0 || result.Runs == nil || len(result.Runs) != 0 {
			t.Errorf("%s expected empty page for hidden source, got %s, %v", query, got, err)
		}
	}
}
