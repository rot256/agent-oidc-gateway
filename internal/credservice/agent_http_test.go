package credservice

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func control(m *Manager, ctx context.Context, peer *http.Request, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequestWithContext(ctx, method, enrolled.Origin+path, strings.NewReader(body))
	if peer != nil {
		r.TLS = peer.TLS
	} else {
		r.Header.Set("Authorization", "Bearer "+enrolled.Token)
	}
	out := httptest.NewRecorder()
	m.AgentHandler().ServeHTTP(out, r)
	return out
}

func controlResult[T any](t *testing.T, r *httptest.ResponseRecorder, status int) T {
	t.Helper()
	if r.Code != status || r.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("HTTP %d, want %d and no-store: %s", r.Code, status, r.Body)
	}
	var out T
	if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode response: %v: %s", err, r.Body)
	}
	return out
}

func controlProblem(t *testing.T, r *httptest.ResponseRecorder, status int) apiProblem {
	t.Helper()
	return controlResult[struct {
		Error apiProblem `json:"error"`
	}](t, r, status).Error
}

func TestAgentCapabilitiesAndDocs(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, enrollment := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token, "wire")
	ctx := t.Context()
	for _, path := range []string{routeCapabilities, routeRequests, routeDocs + "overview", routeRequests + "/" + strings.Repeat("a", 64)} {
		p := controlProblem(t, control(m, ctx, nil, http.MethodGet, path, ""), http.StatusUnauthorized)
		if p.Code != "unauthorized" {
			t.Fatalf("bootstrap-only %s: %+v", path, p)
		}
	}
	caps := controlResult[CapabilitiesResult](t, control(m, ctx, peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if caps.PrincipalID != enrollment.PrincipalID || caps.Client != enrollment.Client || caps.Name != enrollment.Name ||
		caps.EnrollmentExpiresAt.Format(time.RFC3339Nano) != enrollment.EnrollmentExpiresAt ||
		!caps.NotAfter.Equal(peer.TLS.PeerCertificates[0].NotAfter) || !caps.NotBefore.Equal(peer.TLS.PeerCertificates[0].NotBefore) ||
		caps.BranchPrefix != "agent/"+enrollment.Name+"/" {
		t.Fatalf("capabilities identity: %+v, enrollment: %+v", caps, enrollment)
	}
	if caps.CommitIdentity == nil || caps.CommitIdentity.Name != "Example Owner" || caps.CommitIdentity.Email != "owner@example.com" ||
		caps.SigningPublicKey == "" || caps.SSHCertificateLifetime == "" || len(caps.LiveGrantTerms) != 0 {
		t.Fatalf("capabilities signing and SSH terms: %+v", caps)
	}
	for _, topic := range []string{"overview", "enrollment", "requests", "aws", "raw"} {
		doc := control(m, ctx, peer, http.MethodGet, routeDocs+topic, "")
		if doc.Code != http.StatusOK || doc.Header().Get("Cache-Control") != "no-store" ||
			doc.Header().Get("Content-Type") != "text/markdown; charset=utf-8" || !bytes.HasPrefix(doc.Body.Bytes(), []byte("# ")) {
			t.Fatalf("docs %s: %d %v %s", topic, doc.Code, doc.Header(), doc.Body)
		}
	}
	rawDoc := control(m, ctx, peer, http.MethodGet, routeDocs+"raw", "").Body.String()
	if strings.Contains(rawDoc, "```yaml") || strings.Contains(rawDoc, "credential_groups:") ||
		!strings.Contains(rawDoc, "/gw/v1/capabilities") || !strings.Contains(rawDoc, "/gw/v1/raw/redeem") {
		t.Fatal("raw topic did not describe the agent-side flow")
	}
	controlProblem(t, control(m, ctx, peer, http.MethodGet, routeDocs+"../enroll", ""), http.StatusNotFound)
}

func TestAgentRequestAtomicValidationAndManualApproval(t *testing.T) {
	lookups := 0
	cfg := concConfig(t)
	cfg.CredentialGroups["all-github"] = []string{"github:* example/*"}
	m := newConcManager(t, cfg, WithGitHubRepoResolver(func(_ context.Context, slug string) (int64, error) {
		lookups++
		switch slug {
		case concAutoRepo:
			return 19, nil
		case concRepo:
			return 23, nil
		case "example/missing":
			return 0, githubpolicy.ErrRepoNotFound
		default:
			return 0, errors.New("upstream sent gwc_never_print_this")
		}
	}))
	peer, _ := enrollTestPeer(t, m)
	send := func(body string) *httptest.ResponseRecorder {
		return control(m, t.Context(), peer, http.MethodPost, routeRequests, body)
	}
	for _, bad := range []string{
		`{"pairs":[],"check":true}`,
		`{"pairs":[{"permission":"sign:commit","permission":"github:read"}]}`,
		`{"Pairs":[]}`,
		`{"pairs":[]} {}`,
		`{"pairs":[],"reason":"\ud800"}`,
		`null`,
	} {
		if p := controlProblem(t, send(bad), http.StatusBadRequest); p.Code != "invalid_json" {
			t.Fatalf("strict JSON returned %+v", p)
		}
	}
	controlProblem(t, send(strings.Repeat(" ", maxControlBody+1)), http.StatusRequestEntityTooLarge)
	controlProblem(t, send(`{"reason":"contains\u202edirection","pairs":[{"permission":"github:read","target":"example/auto-repo"}]}`), http.StatusBadRequest)

	body := `{"pairs":[{"permission":"github:read","target":"example/auto-repo"},
		{"permission":"gwc_never_print_this","target":"foo"},
		{"permission":"github:read","target":"example/auto-repo","lifetime":"0s"},
		{"permission":"github:read","target":"example/auto-repo","max_redemptions":3}]}`
	r := send(body)
	p := controlProblem(t, r, http.StatusBadRequest)
	if len(p.Pairs) != 3 || lookups != 0 || strings.Contains(r.Body.String(), "gwc_never_print_this") {
		t.Fatalf("bad or echoed errors or lookup before local validation: %+v, lookups %d", p, lookups)
	}
	for i, issue := range p.Pairs {
		if issue.Index != i+1 || issue.Usage == "" || issue.Suggestion == "" {
			t.Fatalf("missing validation detail: %+v", issue)
		}
	}
	conflict := send(`{"pairs":[{"permission":"github:read","target":"example/auto-repo","lifetime":"1h"},
		{"permission":"github:read","target":"example/auto-repo","lifetime":"2h"}]}`)
	if p := controlProblem(t, conflict, http.StatusBadRequest); len(p.Pairs) != 2 || p.Pairs[0].Code != "conflicting_pair" {
		t.Fatalf("conflicting duplicate: %+v", p)
	}
	manual := send(`{"pairs":[{"permission":"github:read","target":"example/auto-repo"},
		{"permission":"github:read","target":"private/repo"}]}`)
	p = controlProblem(t, manual, http.StatusForbidden)
	if len(p.Pairs) != 1 || p.Pairs[0].Code != "permission_denied" || lookups != 0 ||
		strings.Contains(manual.Body.String(), "approval_url") {
		t.Fatalf("policy denial looked up a repository or produced a URL: %+v", p)
	}
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	page := controlResult[requestPage](t, control(m, t.Context(), peer, http.MethodGet, routeRequests, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 0 || len(page.Requests) != 0 {
		t.Fatalf("rejected batch committed grants or requests: %+v, %+v", caps.LiveGrantTerms, page)
	}

	// Give policy authority to both names but keep the fixture's distinct
	// permanent and transient lookup failures.
	next := *m.Config()
	// Reload via a distinct valid config.
	next.CredentialGroups = map[string][]string{"auto-read": {"github:read example/*"}, "all-github": {"github:* example/*"}}
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		status int
		code   string
	}{
		{"example/missing", http.StatusBadRequest, "invalid_repository"},
		{"example/unavailable", http.StatusBadGateway, "upstream_unavailable"},
	} {
		r := send(fmt.Sprintf(`{"pairs":[{"permission":"github:read","target":"example/auto-repo"},
			{"permission":"github:read","target":%q}]}`, tc.target))
		p := controlProblem(t, r, tc.status)
		if len(p.Pairs) != 1 || p.Pairs[0].Code != tc.code || strings.Contains(r.Body.String(), "gwc_never_print_this") {
			t.Fatalf("lookup failure: %+v", p)
		}
	}
	caps = controlResult[CapabilitiesResult](t, control(m, t.Context(), peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 0 {
		t.Fatalf("upstream failure committed grants: %+v", caps.LiveGrantTerms)
	}

	valid := controlResult[submission](t, send(`{"reason":"review the change","pairs":[
		{"permission":"github:read","target":"example/auto-repo"},
		{"permission":"github:write","target":"example/test-repo@feature"}]}`), http.StatusOK)
	if valid.Status != RequestPending || valid.RequestID == "" || valid.ApprovalURL != cfg.StatusPage.EffectiveBaseURL()+"/approve/"+valid.RequestID ||
		len(valid.Pairs) != 2 || valid.Pairs[0].GrantID == "" || valid.Pairs[1].GrantID != "" {
		t.Fatalf("mixed submission = %+v", valid)
	}
	view, err := m.ApprovePageView(t.Context(), valid.RequestID)
	if err != nil || len(view.PairViews) != 1 || view.PairViews[0].RepoID != 23 ||
		view.Reason != "review the change" || view.ActiveGrants != 1 || view.Identity.Client != "test-agent" {
		t.Fatalf("mixed review = %+v, %v", view, err)
	}

}

func TestAgentCumulativeTermsAndRelease(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	firstPeer, first := enrollTestPeer(t, m)
	secondPeer, _ := enrollTestPeer(t, m)
	ctx := t.Context()
	request := func(target, options string) RequestPairResult {
		t.Helper()
		res := controlResult[submission](t, control(m, ctx, firstPeer, http.MethodPost, routeRequests,
			fmt.Sprintf(`{"pairs":[{"permission":"github:read","target":%q}],"defaults":%s}`, target, options)), http.StatusOK)
		if res.RequestID != "" || res.ApprovalURL != "" || res.Status != RequestApproved || len(res.Pairs) != 1 {
			t.Fatalf("unexpected submission: %+v", res)
		}
		return res.Pairs[0]
	}
	r := request(concAutoRepo, `{"lifetime":"1h","refresh":false}`)
	held := request(concAutoRepo+"@topic", `{"lifetime":"30m","refresh":false}`)
	if r.Outcome != "new" || held.Outcome != "held" || held.GrantID != r.GrantID || !held.ExpiresAt.Equal(*r.ExpiresAt) {
		t.Fatalf("held request changed grant: new=%+v held=%+v", r, held)
	}
	extended := request(concAutoRepo+"@topic", `{"lifetime":"2h","refresh":false}`)
	if extended.Outcome != "extension" || extended.GrantID == r.GrantID || !extended.ExpiresAt.After(*r.ExpiresAt) {
		t.Fatalf("longer terms not shown as extension: %+v", extended)
	}
	narrow := concPair(t, "github:read", concAutoRepo+"@topic")
	use, err := m.Authorize(WithoutGrantActivity(ctx), first, narrow)
	if err != nil || use.GrantID != extended.GrantID {
		t.Fatalf("authorize narrow grant: %+v, %v", use, err)
	}
	controlProblem(t, control(m, ctx, secondPeer, http.MethodPost, routeRelease,
		fmt.Sprintf(`{"grant_ids":[%q]}`, extended.GrantID)), http.StatusNotFound)
	released := controlResult[releaseResult](t, control(m, ctx, firstPeer, http.MethodPost, routeRelease,
		fmt.Sprintf(`{"pairs":[{"permission":"github:read","target":%q}]}`, concAutoRepo+"@topic")), http.StatusOK)
	if len(released.ReleasedGrantIDs) != 1 || released.ReleasedGrantIDs[0] != extended.GrantID ||
		len(released.Remaining) != 1 || released.Remaining[0].GrantID != r.GrantID || !isClosed(use.Done) {
		t.Fatalf("exact release did not fence the narrow grant and preserve broader coverage: %+v", released)
	}
	if after := request(concAutoRepo+"@topic", `{"lifetime":"30m","refresh":false}`); after.GrantID != r.GrantID || after.Outcome != "held" {
		t.Fatalf("broader grant no longer held: %+v", after)
	}
	released = controlResult[releaseResult](t, control(m, ctx, firstPeer, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)
	if len(released.ReleasedGrantIDs) != 1 || len(released.Remaining) != 0 {
		t.Fatalf("release all: %+v", released)
	}
	if after := request(concAutoRepo, `{"lifetime":"1h"}`); after.Outcome != "new" || after.GrantID == r.GrantID {
		t.Fatalf("released certificate identity could not request again: %+v", after)
	}
}

func TestAgentReleaseAWSIPAndID(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups["aws-auto"] = []string{"aws:assume test-role"}
	cfg.Access["aws-auto"] = &config.AccessEntry{None: true}
	cfg.AWS.Templates = map[string]aws.Template{"test-role": {SourceIPFromAgent: true, SourceIPs: []string{"93.184.216.0/24"}}}
	m := newConcManager(t, cfg)
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()
	issue := func(ip string) RequestPairResult {
		return controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			fmt.Sprintf(`{"pairs":[{"permission":"aws:assume","target":"test-role","source_ip":%q}]}`, ip)), http.StatusOK).Pairs[0]
	}
	a, b, c := issue("93.184.216.34"), issue("93.184.216.35"), issue("93.184.216.36")
	if a.Outcome != "new" || b.Outcome != "new" || c.Outcome != "new" {
		t.Fatalf("different IP is not new authority: %+v %+v %+v", a, b, c)
	}
	release := func(body string) releaseResult {
		return controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease, body), http.StatusOK)
	}
	out := release(fmt.Sprintf(`{"grant_ids":[%q]}`, c.GrantID))
	if len(out.Remaining) != 2 || len(out.ReleasedGrantIDs) != 1 || out.ReleasedGrantIDs[0] != c.GrantID {
		t.Fatalf("release ID = %+v", out)
	}
	out = release(`{"pairs":[{"permission":"aws:assume","target":"test-role","source_ip":"93.184.216.34"}]}`)
	if len(out.ReleasedGrantIDs) != 1 || out.ReleasedGrantIDs[0] != a.GrantID || len(out.Remaining) != 0 {
		t.Fatalf("release IP = %+v", out)
	}
	out = release(`{"pairs":[{"permission":"aws:assume","target":"test-role"}]}`)
	if len(out.ReleasedGrantIDs) != 1 || out.ReleasedGrantIDs[0] != b.GrantID {
		t.Fatalf("release pair = %+v", out)
	}
}

func TestAgentReleaseFencesPreparingBatch(t *testing.T) {
	started, unblock := make(chan struct{}), make(chan struct{})
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		close(started)
		<-unblock
		return 123, nil
	}))
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()
	finished := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		finished <- control(m, ctx, peer, http.MethodPost, routeRequests, `{"pairs":[{"permission":"github:read","target":"example/auto-repo"}]}`)
	}()
	<-started
	r := control(m, ctx, peer, http.MethodPost, routeRelease, `{"pairs":[{"permission":"github:read","target":"example/auto-repo"}]}`)
	close(unblock)
	controlResult[releaseResult](t, r, http.StatusOK)
	controlProblem(t, <-finished, http.StatusConflict)
	caps := controlResult[CapabilitiesResult](t, control(m, ctx, peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 0 {
		t.Fatalf("request prepared before release installed a grant: %+v", caps.LiveGrantTerms)
	}
}

func TestAgentRequestStatusOwnerCursorPollAndCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, owner := enrollTestPeer(t, m)
		other, _ := enrollTestPeer(t, m)
		ctx := t.Context()
		makePending := func(target string) *RequestAccessResult {
			t.Helper()
			res, err := m.RequestAccess(ctx, RequestAccessInput{Identity: owner, Reason: "Read a deployment log", Pairs: []PairInput{
				{Permission: "github:read", Target: target}, {Permission: "sign:commit"},
			}})
			if err != nil || res.Status != RequestPending {
				t.Fatalf("seed request: %+v, %v", res, err)
			}
			return res
		}
		first, second := makePending("example/first"), makePending("example/second")
		controlProblem(t, control(m, ctx, other, http.MethodGet, routeRequests+"/"+first.RequestID, ""), http.StatusNotFound)
		otherPage := controlResult[requestPage](t, control(m, ctx, other, http.MethodGet, routeRequests, ""), http.StatusOK)
		if len(otherPage.Requests) != 0 {
			t.Fatalf("another identity's requests listed: %+v", otherPage)
		}
		page := func(cursor string) requestPage {
			return controlResult[requestPage](t, control(m, ctx, peer, http.MethodGet, routeRequests+"?limit=1"+cursor, ""), http.StatusOK)
		}
		p1 := page("")
		p2 := page("&cursor=" + p1.NextCursor)
		if len(p1.Requests) != 1 || len(p2.Requests) != 1 || p1.NextCursor == "" || p2.NextCursor != "" ||
			p1.Requests[0].RequestID <= p2.Requests[0].RequestID ||
			p1.Requests[0].ApprovalURL != m.Config().StatusPage.EffectiveBaseURL()+"/approve/"+p1.Requests[0].RequestID {
			t.Fatalf("time/ID pagination not stable for same-time submissions: %+v, %+v", p1, p2)
		}
		get := func(id string) *httptest.ResponseRecorder {
			return control(m, ctx, peer, http.MethodGet, routeRequests+"/"+id+"?wait=60", "")
		}
		waiters := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() { waiters <- get(first.RequestID) }()
		}
		synctest.Wait()
		controlProblem(t, get(second.RequestID), http.StatusTooManyRequests)

		r := controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease,
			`{"pairs":[{"permission":"github:read","target":"example/first"}]}`), http.StatusOK)
		if len(r.CanceledRequestIDs) != 1 || r.CanceledRequestIDs[0] != first.RequestID {
			t.Fatalf("pair release did not cancel its whole pending batch: %+v", r)
		}
		for range 2 {
			v := controlResult[requestView](t, <-waiters, http.StatusOK)
			if v.Status != RequestCanceled || v.Reason != "Read a deployment log" || len(v.Pairs) != 2 || v.TerminalAt == nil ||
				v.TerminalReason != "released_by_identity" || v.ApprovalURL != "" {
				t.Fatalf("poll did not return the full terminal batch: %+v", v)
			}
		}
		view, err := m.ApprovePageView(ctx, first.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.ApproveRequest(WithApprovalTerms(ctx, view.Terms), first.RequestID, concApprover, nil); !errors.Is(err, ErrRequestNotPending) {
			t.Fatalf("canceled request remained approvable: %v", err)
		}

		go func() { waiters <- get(second.RequestID) }()
		synctest.Wait()
		next := *m.Config()
		next.Lifetimes.Access = config.Duration(time.Hour)
		if err := m.applyConfig(m.core, &next, nil); err != nil {
			t.Fatal(err)
		}
		controlProblem(t, <-waiters, http.StatusConflict)
		time.Sleep(defaultTerminalRequestGrace)
		controlProblem(t, get(first.RequestID), http.StatusNotFound)
	})
}

func TestAgentRepoReplacementIsNewAuthority(t *testing.T) {
	id := int64(11)
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(context.Context, string) (int64, error) { return id, nil }))
	peer, _ := enrollTestPeer(t, m)
	send := func() RequestPairResult {
		t.Helper()
		return controlResult[submission](t, control(m, t.Context(), peer, http.MethodPost, routeRequests,
			`{"pairs":[{"permission":"github:read","target":"example/auto-repo"}]}`), http.StatusOK).Pairs[0]
	}
	a := send()
	id = 22
	b := send()
	if a.Outcome != "new" || b.Outcome != "new" || a.GrantID == b.GrantID || a.RepoID != 11 || b.RepoID != 22 {
		t.Fatalf("replaced repo inherited old grant: %+v %+v", a, b)
	}
}

func TestAgentApprovalCannotCommitAfterPairRelease(t *testing.T) {
	entered, unblock := make(chan struct{}), make(chan struct{})
	calls := 0
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		calls++
		if calls == 2 {
			close(entered)
			<-unblock
		}
		return 11, nil
	}))
	peer, owner := enrollTestPeer(t, m)
	ctx := t.Context()
	req, err := m.RequestAccess(ctx, RequestAccessInput{Identity: owner, Pairs: []PairInput{
		{Permission: "github:read", Target: concRepo},
		{Permission: "sign:commit"},
	}})
	if err != nil {
		t.Fatal(err)
	}
	view, err := m.ApprovePageView(ctx, req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() {
		_, err := m.ApproveRequest(WithApprovalTerms(ctx, view.Terms), req.RequestID, concApprover, nil)
		finished <- err
	}()
	<-entered
	out := control(m, ctx, peer, http.MethodPost, routeRelease, `{"pairs":[{"permission":"sign:commit"}]}`)
	close(unblock)
	r := controlResult[releaseResult](t, out, http.StatusOK)
	if len(r.CanceledRequestIDs) != 1 || r.CanceledRequestIDs[0] != req.RequestID {
		t.Fatalf("release: %+v", r)
	}
	if err := <-finished; !errors.Is(err, ErrRequestNotPending) {
		t.Fatalf("released batch was not fenced: %v", err)
	}
	caps := controlResult[CapabilitiesResult](t, control(m, ctx, peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 0 {
		t.Fatalf("release did not fence approval: %+v", caps.LiveGrantTerms)
	}
}

func TestAgentCloudflareMissingZoneRejectsBatchWithoutMinting(t *testing.T) {
	fake := cffake.New(t, false)
	cfg := concConfig(t)
	cfg.CredentialGroups["dns-auto"] = []string{"cloudflare:dns *"}
	cfg.Access["dns-auto"] = &config.AccessEntry{None: true}
	cfg.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: cffake.AdminToken, EgressIPs: []string{"127.0.0.1"},
		Scopes: map[string]cloudflare.Scope{"dns": {PermissionGroups: []string{cffake.DNSWriteID}}},
	}
	m := newConcManager(t, cfg, WithCloudflareOptions(cloudflare.WithBaseURL(fake.BaseURL()), cloudflare.WithUpstreamCA(fake.CAPEM)))
	peer, _ := enrollTestPeer(t, m)
	send := func(zone string) *httptest.ResponseRecorder {
		return control(m, t.Context(), peer, http.MethodPost, routeRequests,
			fmt.Sprintf(`{"pairs":[{"permission":"cloudflare:dns","target":"example.com"},{"permission":"cloudflare:dns","target":%q}]}`, zone))
	}
	p := controlProblem(t, send("missing.example"), http.StatusBadRequest)
	if len(p.Pairs) != 1 || p.Pairs[0].Index != 1 {
		t.Fatalf("missing zone did not reject batch: %+v", p)
	}
	caps := controlResult[CapabilitiesResult](t, control(m, t.Context(), peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 0 {
		t.Fatalf("missing zone left live grants: %+v", caps.LiveGrantTerms)
	}
	granted := controlResult[submission](t, send("example.org"), http.StatusOK)
	if len(granted.Pairs) != 2 || len(fake.Snapshot()) != 0 {
		t.Fatalf("request should grant but not mint: %+v", granted)
	}
}

func TestAgentHetznerScopeUsesFullBatch(t *testing.T) {
	cfg := concConfig(t)
	cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{"staging": {Token: "test-key", ScopeLabelKeys: []string{"env"}}}
	cfg.CredentialGroups["hetzner-auto"] = []string{"hcloud:write staging*", "hcloud:dangerous staging*"}
	cfg.Access["hetzner-auto"] = &config.AccessEntry{None: true}
	m := newConcManager(t, cfg)
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()
	pair := `{"permission":"hcloud:dangerous","target":"staging"}`
	batch := `{"pairs":[` + pair + `,{"permission":"hcloud:write","target":"staging[env=dev]"}]}`
	send := func(body string) submission {
		t.Helper()
		return controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, body), http.StatusOK)
	}
	before := send(batch).Pairs[0]
	repeat := send(strings.TrimSuffix(batch, "}") + `,"defaults":{"lifetime":"1h"}}`).Pairs[0]
	if before.Scope == nil || len(*before.Scope) != 1 || (*before.Scope)[0] != "staging[env=dev]" ||
		repeat.Outcome != "held" || repeat.GrantID != before.GrantID {
		t.Fatalf("scoped batch did not remain held: %+v, %+v", before, repeat)
	}
	broad := send(`{"pairs":[` + pair + `]}`).Pairs[0]
	if broad.Outcome != "new" || broad.GrantID == before.GrantID || broad.Scope != nil {
		t.Fatalf("scoped batch was mistaken for wide authority: %+v", broad)
	}
}
