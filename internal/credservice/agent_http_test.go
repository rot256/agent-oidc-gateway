package credservice

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/buildinfo"
	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/enroll"
	"github.com/rot256/agent-oidc-gateway/internal/enrollproto"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/namestore"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/githubrepo"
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

func TestAgentGWVersion(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	handler := m.AgentHandler()
	peer, _ := enrolled.Request(t, handler, enrolled.Origin, enrolled.Token)
	for _, tc := range []struct {
		ua       string
		rejected bool
	}{
		{"bx/v0.1.0", true},
		{"bx/v0.2.3", true},
		{"bx/" + gwcompat.Minimum, false},
		{"bx/1.0.0+build", false},
		{"gw/v0.1.0", true},
		{"gw/v0.2.3", true},
		{"gw/v0.2.4", true},
		{"gw/0.3.0-rc.1", true},
		{"gw/" + gwcompat.Minimum, false},
		{"gw/1.0.0+build", false},
		{"", false},
		{"other/v0.1.0", false},
		{"gw/(devel)", false},
		{"gw/v0.1", false},
	} {
		t.Run(tc.ua, func(t *testing.T) {
			req := httptest.NewRequestWithContext(t.Context(), http.MethodGet, enrolled.Origin+routeCapabilities, nil)
			req.TLS = peer.TLS
			req.Header.Set("User-Agent", tc.ua)
			out := httptest.NewRecorder()
			handler.ServeHTTP(out, req)
			if tc.rejected {
				want := "Upgrade bx to " + gwcompat.Minimum + " or later.\n"
				if out.Code != http.StatusUpgradeRequired || out.Body.String() != want ||
					out.Header().Get("X-Min-Gw-Version") != gwcompat.Minimum ||
					out.Header().Get("X-Gateway-Error") != errcode.UpgradeRequired.String() ||
					!strings.HasPrefix(out.Header().Get("Content-Type"), "text/plain") {
					t.Fatalf("got HTTP %d %v %q, want 426 with X-Gateway-Error=%s and %q", out.Code, out.Header(), out.Body.String(), errcode.UpgradeRequired, want)
				}
				return
			}
			caps := controlResult[CapabilitiesResult](t, out, http.StatusOK)
			if caps.GatewayVersion != buildinfo.Version || caps.MinGWVersion != gwcompat.Minimum {
				t.Fatalf("unexpected capabilities versions: %q, %q", caps.GatewayVersion, caps.MinGWVersion)
			}
		})
	}
}

func TestAgentGWVersionPreservesDenials(t *testing.T) {
	cfg := concConfig(t)
	m := newConcManager(t, cfg)
	h := m.AgentHandler()
	peer, _ := enrolled.Request(t, h, enrolled.Origin, enrolled.Token)

	send := func(method, path, body, token string, authenticated bool, version string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, enrolled.Origin+path, strings.NewReader(body))
		req.Header.Set("User-Agent", version)
		if authenticated {
			req.TLS = peer.TLS
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		out := httptest.NewRecorder()
		h.ServeHTTP(out, req)
		return out
	}
	denial := func(method, path, body, token string, authenticated bool, want int) {
		t.Helper()
		baseline := send(method, path, body, token, authenticated, "")
		out := send(method, path, body, token, authenticated, "gw/v0.1.0")
		if out.Code != want || out.Code != baseline.Code || out.Body.String() != baseline.Body.String() ||
			out.Header().Get(gwcompat.MinimumHeader) != "" || strings.Contains(out.Body.String(), gwcompat.Minimum) {
			t.Fatalf("%s %s: got HTTP %d %v %q, want normal denial HTTP %d %q", method, path, out.Code, out.Header(), out.Body.String(), want, baseline.Body.String())
		}
	}

	denial(http.MethodGet, routeCapabilities, "", "", false, http.StatusUnauthorized)
	denial(http.MethodPost, enroll.RouteEnroll, "", "wrong", false, http.StatusUnauthorized)
	denial(http.MethodPost, enroll.RouteEnrollCheck, "", "wrong", false, http.StatusUnauthorized)
	denial(http.MethodPost, enroll.RouteRenew, "{}", "", false, http.StatusUnauthorized)
	denial(http.MethodPost, routeRawRedeem, `{"items":[{"secret":"absent","max_value_bytes":128}],"available_value_bytes":128}`, "", true, http.StatusForbidden)

	_, csr := enrolled.CSR(t)
	enrollment, err := json.Marshal(enrollproto.EnrollRequest{Origin: enrolled.Origin, CSR: csr})
	if err != nil {
		t.Fatal(err)
	}
	// Rejected enrollments must not consume the bootstrap rate budget or reserve a name.
	allocated := func() uint64 {
		t.Helper()
		raw, err := os.ReadFile(filepath.Join(cfg.AgentIdentity.NameStateDir, namestore.SnapshotFilename))
		if err != nil {
			t.Fatal(err)
		}
		var snap namestore.Snapshot
		if err := json.Unmarshal(raw, &snap); err != nil {
			t.Fatal(err)
		}
		var n uint64
		for _, next := range snap.Slugs {
			n += uint64(next)
		}
		return n
	}
	before := allocated()
	for range cfg.AgentIdentity.EffectiveEnrollRateLimit() + 1 {
		out := send(http.MethodPost, enroll.RouteEnroll, string(enrollment), enrolled.Token, false, "gw/v0.2.3")
		if out.Code != http.StatusUpgradeRequired {
			t.Fatalf("authorized old enrollment: HTTP %d %q", out.Code, out.Body.String())
		}
	}
	if got := allocated(); got != before {
		t.Fatalf("rejected enrollments reserved %d names", got-before)
	}
	okEnroll := send(http.MethodPost, enroll.RouteEnroll, string(enrollment), enrolled.Token, false, "gw/"+gwcompat.Minimum)
	if okEnroll.Code != http.StatusOK {
		t.Fatalf("current enrollment after old rejection: HTTP %d %q", okEnroll.Code, okEnroll.Body.String())
	}
	var enrolledResp enrollproto.EnrollResponse
	if err := json.Unmarshal(okEnroll.Body.Bytes(), &enrolledResp); err != nil || enrolledResp.Name == "" {
		t.Fatalf("current enrollment name = (%q, %v), want a name", enrolledResp.Name, err)
	}
	if got := allocated(); got != before+1 {
		t.Fatalf("names allocated after one accepted enrollment = %d, want %d", got, before+1)
	}
	out := send(http.MethodPost, enroll.RouteRenew, "{}", "", true, "gw/v0.1.0")
	if out.Code != http.StatusUpgradeRequired {
		t.Fatalf("authorized old renewal: HTTP %d %q", out.Code, out.Body.String())
	}

	next := *cfg
	next.Clients = map[string]config.ClientConfig{}
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	denial(http.MethodGet, routeCapabilities, "", "", true, http.StatusForbidden)
	denial(http.MethodPost, enroll.RouteRenew, "{}", "", true, http.StatusForbidden)
}

func TestAgentCapabilitiesAndDocs(t *testing.T) {
	m := newConcManager(t, concConfig(t))
	peer, enrollment := enrolled.Request(t, m.AgentHandler(), enrolled.Origin, enrolled.Token)
	ctx := t.Context()
	for _, path := range []string{routeCapabilities, routeRequests, routeDocs + "overview", routeRequests + "/aaaaaaaa"} {
		rec := control(m, ctx, nil, http.MethodGet, path, "")
		p := controlProblem(t, rec, http.StatusUnauthorized)
		if p.Code != errcode.Unauthorized || rec.Header().Get(enrollproto.EnrollmentExpiresHeader) != "" {
			t.Fatalf("bootstrap-only %s: %+v header=%q", path, p, rec.Header().Get(enrollproto.EnrollmentExpiresHeader))
		}
	}
	capsRec := control(m, ctx, peer, http.MethodGet, routeCapabilities, "")
	if got := capsRec.Header().Get(enrollproto.EnrollmentExpiresHeader); got != enrollment.EnrollmentExpiresAt {
		t.Fatalf("capabilities %s = %q, want %q", enrollproto.EnrollmentExpiresHeader, got, enrollment.EnrollmentExpiresAt)
	}
	caps := controlResult[CapabilitiesResult](t, capsRec, http.StatusOK)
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
	for _, topic := range []string{"overview", "enrollment", "requests", "github", "aws", "raw"} {
		doc := control(m, ctx, peer, http.MethodGet, routeDocs+topic, "")
		if doc.Code != http.StatusOK || doc.Header().Get("Cache-Control") != "no-store" ||
			doc.Header().Get(enrollproto.EnrollmentExpiresHeader) != enrollment.EnrollmentExpiresAt ||
			doc.Header().Get("Content-Type") != "text/markdown; charset=utf-8" || !bytes.HasPrefix(doc.Body.Bytes(), []byte("# ")) {
			t.Fatalf("docs %s: %d %v %s", topic, doc.Code, doc.Header(), doc.Body)
		}
	}
	reqRec := control(m, ctx, peer, http.MethodPost, routeRequests, `{"pairs":[{"permission":"sign:commit","target":""}]}`)
	sub := controlResult[submission](t, reqRec, http.StatusOK)
	if got := reqRec.Header().Get(enrollproto.EnrollmentExpiresHeader); got != enrollment.EnrollmentExpiresAt {
		t.Fatalf("requests POST %s = %q, want %q", enrollproto.EnrollmentExpiresHeader, got, enrollment.EnrollmentExpiresAt)
	}
	stRec := control(m, ctx, peer, http.MethodGet, routeRequests+"/"+sub.RequestID, "")
	if stRec.Code != http.StatusOK || stRec.Header().Get(enrollproto.EnrollmentExpiresHeader) != enrollment.EnrollmentExpiresAt {
		t.Fatalf("request status %s: code=%d got=%q want=%q", enrollproto.EnrollmentExpiresHeader, stRec.Code, stRec.Header().Get(enrollproto.EnrollmentExpiresHeader), enrollment.EnrollmentExpiresAt)
	}
	relRec := control(m, ctx, peer, http.MethodPost, routeRelease, `{"all":true}`)
	if relRec.Code != http.StatusOK || relRec.Header().Get(enrollproto.EnrollmentExpiresHeader) != enrollment.EnrollmentExpiresAt {
		t.Fatalf("release %s: code=%d got=%q want=%q", enrollproto.EnrollmentExpiresHeader, relRec.Code, relRec.Header().Get(enrollproto.EnrollmentExpiresHeader), enrollment.EnrollmentExpiresAt)
	}
	rawDoc := control(m, ctx, peer, http.MethodGet, routeDocs+"raw", "").Body.String()
	if strings.Contains(rawDoc, "```yaml") || strings.Contains(rawDoc, "credential-groups:") ||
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
		`{"defaults":{"lifetime":"default"},"pairs":[],"check":true}`,
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"sign:commit","permission":"github:contents:read"}]}`,
		`{"Pairs":[]}`,
		`{"defaults":{"lifetime":"default"},"pairs":[]} {}`,
		`{"defaults":{"lifetime":"default"},"pairs":[],"reason":"not allowed"}`,
		`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}],"reason":"review the change"}`,
		`null`,
	} {
		if p := controlProblem(t, send(bad), http.StatusBadRequest); p.Code != errcode.InvalidJSON {
			t.Fatalf("strict JSON returned %+v", p)
		}
	}
	controlProblem(t, send(strings.Repeat(" ", maxControlBody+1)), http.StatusRequestEntityTooLarge)

	body := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"},
		{"permission":"gwc_never_print_this","target":"foo"},
		{"permission":"github:contents:read","target":"example/auto-repo","lifetime":"0s"},
		{"permission":"github:contents:read","target":"example/auto-repo","max_redemptions":3}]}`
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
	conflict := send(`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"example/auto-repo","lifetime":"1h"},
		{"permission":"github:contents:read","target":"example/auto-repo","lifetime":"2h"}]}`)
	if p := controlProblem(t, conflict, http.StatusBadRequest); len(p.Pairs) != 2 || p.Pairs[0].Code != errcode.ConflictingPair {
		t.Fatalf("conflicting duplicate: %+v", p)
	}
	manual := send(`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"},
		{"permission":"github:contents:read","target":"private/repo"}]}`)
	p = controlProblem(t, manual, http.StatusForbidden)
	if len(p.Pairs) != 1 || p.Pairs[0].Code != errcode.PermissionDenied || lookups != 0 ||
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
	next.CredentialGroups = map[string][]string{"auto-read": {"github:contents:read example/*"}, "all-github": {"github:* example/*", "github:contents:write example/*@*"}}
	if err := m.applyConfig(m.core, &next, nil); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		target string
		status int
		code   string
	}{
		{"example/missing", http.StatusBadRequest, "repo_not_found"},
		{"example/unavailable", http.StatusBadGateway, "upstream_unavailable"},
	} {
		r := send(fmt.Sprintf(`{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"},
			{"permission":"github:contents:read","target":%q}]}`, tc.target))
		p := controlProblem(t, r, tc.status)
		if len(p.Pairs) != 1 || p.Pairs[0].Code.String() != tc.code || strings.Contains(r.Body.String(), "gwc_never_print_this") {
			t.Fatalf("lookup failure: %+v", p)
		}
	}
	caps = controlResult[CapabilitiesResult](t, control(m, t.Context(), peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 0 {
		t.Fatalf("upstream failure committed grants: %+v", caps.LiveGrantTerms)
	}

	valid := controlResult[submission](t, send(`{"defaults":{"lifetime":"default"},"pairs":[
		{"permission":"github:contents:read","target":"example/auto-repo"},
		{"permission":"github:contents:write","target":"example/test-repo@feature"}]}`), http.StatusOK)
	if valid.Status != RequestPending || valid.RequestID == "" || valid.ApprovalURL != cfg.StatusPage.EffectiveBaseURL()+"/approve/"+valid.RequestID ||
		len(valid.Pairs) != 2 || valid.Pairs[0].GrantID == "" || valid.Pairs[1].GrantID != "" {
		t.Fatalf("mixed submission = %+v", valid)
	}
	view, err := m.ApprovePageView(t.Context(), valid.RequestID)
	if err != nil || len(view.PairViews) != 1 || view.PairViews[0].RepoID != 23 ||
		view.Identity.Client != "test-agent" {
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
			fmt.Sprintf(`{"pairs":[{"permission":"github:contents:write","target":%q}],"defaults":%s}`, target, options)), http.StatusOK)
		if res.RequestID == "" || res.ApprovalURL != "" || res.Status != RequestApproved || len(res.Pairs) != 1 {
			t.Fatalf("unexpected submission: %+v", res)
		}
		return res.Pairs[0]
	}
	r := request(concAutoRepo+"@*", `{"lifetime":"1h","refresh":false}`)
	held := request(concAutoRepo+"@topic", `{"lifetime":"30m","refresh":false}`)
	if r.Outcome != "new" || held.Outcome != "held" || held.GrantID != r.GrantID || !held.ExpiresAt.Equal(*r.ExpiresAt) {
		t.Fatalf("held request changed grant: new=%+v held=%+v", r, held)
	}
	extended := request(concAutoRepo+"@topic", `{"lifetime":"2h","refresh":false}`)
	if extended.Outcome != "extension" || extended.GrantID == r.GrantID || !extended.ExpiresAt.After(*r.ExpiresAt) {
		t.Fatalf("longer terms not shown as extension: %+v", extended)
	}
	narrow := concPair(t, "github:contents:write", concAutoRepo+"@topic")
	use, err := m.Authorize(WithoutGrantActivity(ctx), first, narrow)
	if err != nil || use.GrantID != extended.GrantID {
		t.Fatalf("authorize narrow grant: %+v, %v", use, err)
	}
	controlProblem(t, control(m, ctx, secondPeer, http.MethodPost, routeRelease,
		fmt.Sprintf(`{"grant_ids":[%q]}`, extended.GrantID)), http.StatusNotFound)
	released := controlResult[releaseResult](t, control(m, ctx, firstPeer, http.MethodPost, routeRelease,
		fmt.Sprintf(`{"pairs":[{"permission":"github:contents:write","target":%q}]}`, concAutoRepo+"@topic")), http.StatusOK)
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
	if after := request(concAutoRepo+"@*", `{"lifetime":"1h"}`); after.Outcome != "new" || after.GrantID == r.GrantID {
		t.Fatalf("released certificate identity could not request again: %+v", after)
	}
}

func TestAgentReleaseAWSIPAndID(t *testing.T) {
	cfg := concConfig(t)
	cfg.CredentialGroups["aws-auto"] = []string{"aws:assume test-role"}
	cfg.Access["aws-auto"] = &config.AccessEntry{None: true}
	cfg.AWS.Templates = map[string]aws.Template{"test-role": {SourceIPs: []string{"93.184.216.0/24"}}}
	m := newConcManager(t, cfg)
	peer, _ := enrollTestPeer(t, m)
	ctx := t.Context()
	issue := func(ip string) RequestPairResult {
		return controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests,
			fmt.Sprintf(`{"pairs":[{"permission":"aws:assume","target":"test-role","source_ip":%q,"lifetime":"1h"}]}`, ip)), http.StatusOK).Pairs[0]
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

func TestAgentRevokeFencesPreparingBatch(t *testing.T) {
	started, unblock := make(chan struct{}), make(chan struct{})
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(context.Context, string) (int64, error) {
		close(started)
		<-unblock
		return 123, nil
	}))
	peer, owner := enrollTestPeer(t, m)
	ctx := t.Context()
	finished := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		finished <- control(m, ctx, peer, http.MethodPost, routeRequests, `{"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}]}`)
	}()
	<-started
	if err := m.RevokeIdentity(ctx, owner.ID(), concApprover, nil); err != nil {
		t.Fatalf("RevokeIdentity: %v", err)
	}
	close(unblock)
	controlProblem(t, <-finished, http.StatusConflict)
	caps := controlResult[CapabilitiesResult](t, control(m, ctx, peer, http.MethodGet, routeCapabilities, ""), http.StatusOK)
	if len(caps.LiveGrantTerms) != 0 {
		t.Fatalf("request prepared before revoke installed a grant: %+v", caps.LiveGrantTerms)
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
			res, err := m.RequestAccess(ctx, RequestAccessInput{Identity: owner, Pairs: []PairInput{
				{Permission: "github:contents:read", Target: target}, {Permission: "sign:commit"},
			}})
			if err != nil || res.Status != RequestPending {
				t.Fatalf("seed request: %+v, %v", res, err)
			}
			return res
		}
		earlier := makePending("example/earlier")
		if err := m.DeclineRequest(requestNonceCtx(ctx, m, earlier.RequestID), earlier.RequestID, concApprover, nil); err != nil {
			t.Fatalf("decline earlier request: %v", err)
		}
		time.Sleep(time.Millisecond)
		first := makePending("example/first")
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
			p1.Requests[0].RequestID != first.RequestID || p2.Requests[0].RequestID != earlier.RequestID ||
			p1.Requests[0].ApprovalURL != m.Config().StatusPage.EffectiveBaseURL()+"/approve/"+p1.Requests[0].RequestID {
			t.Fatalf("pagination not stable across pending and terminal requests: %+v, %+v", p1, p2)
		}
		get := func(id string) *httptest.ResponseRecorder {
			return control(m, ctx, peer, http.MethodGet, routeRequests+"/"+id+"?wait=60", "")
		}
		waiters := make(chan *httptest.ResponseRecorder, 2)
		for range 2 {
			go func() { waiters <- get(first.RequestID) }()
		}
		synctest.Wait()
		controlProblem(t, get(first.RequestID), http.StatusTooManyRequests)

		r := controlResult[clearPendingResult](t, control(m, ctx, peer, http.MethodDelete, routeRequests, ""), http.StatusOK)
		if len(r.CanceledRequestIDs) != 1 || r.CanceledRequestIDs[0] != first.RequestID {
			t.Fatalf("clear pending did not cancel pending batch: %+v", r)
		}
		for range 2 {
			v := controlResult[requestView](t, <-waiters, http.StatusOK)
			if v.Status != RequestCanceled || len(v.Pairs) != 2 || v.TerminalAt == nil ||
				v.TerminalReason != "cleared_by_identity" || v.ApprovalURL != "" {
				t.Fatalf("poll did not return the full terminal batch: %+v", v)
			}
		}
		view, err := m.ApprovePageView(ctx, first.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := m.ApproveRequest(viewApproveCtx(ctx, view), first.RequestID, concApprover, nil); !errors.Is(err, ErrRequestNotPending) {
			t.Fatalf("canceled request remained approvable: %v", err)
		}

		second := makePending("example/second")
		go func() { waiters <- get(second.RequestID) }()
		synctest.Wait()
		next := *m.Config()
		next.Lifetimes.Idle = new(config.Lifetime(time.Hour))
		if err := m.applyConfig(m.core, &next, nil); err != nil {
			t.Fatal(err)
		}
		controlProblem(t, <-waiters, http.StatusConflict)
		time.Sleep(defaultTerminalRequestGrace)
		controlProblem(t, get(first.RequestID), http.StatusNotFound)
	})
}

func TestAgentRepoReplacementRefusedUntilReleased(t *testing.T) {
	id := int64(11)
	m := newConcManager(t, concConfig(t), WithGitHubRepoResolver(func(context.Context, string) (int64, error) { return id, nil }))
	peer, _ := enrollTestPeer(t, m)
	body := `{"defaults":{"lifetime":"default"},"pairs":[{"permission":"github:contents:read","target":"example/auto-repo"}]}`
	a := controlResult[submission](t, control(m, t.Context(), peer, http.MethodPost, routeRequests, body), http.StatusOK).Pairs[0]
	id = 22
	p := controlProblem(t, control(m, t.Context(), peer, http.MethodPost, routeRequests, body), http.StatusConflict)
	if p.Code != errcode.RepositoryIdentityChanged {
		t.Fatalf("replaced repo code = %q, want repository_identity_changed", p.Code)
	}
	controlResult[releaseResult](t, control(m, t.Context(), peer, http.MethodPost, routeRelease,
		fmt.Sprintf(`{"grant_ids":[%q]}`, a.GrantID)), http.StatusOK)
	b := controlResult[submission](t, control(m, t.Context(), peer, http.MethodPost, routeRequests, body), http.StatusOK).Pairs[0]
	if a.Outcome != "new" || b.Outcome != "new" || a.GrantID == b.GrantID || a.RepoID != 11 || b.RepoID != 22 {
		t.Fatalf("replaced repo after release did not grant fresh authority: %+v %+v", a, b)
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
		{Permission: "github:contents:read", Target: concRepo},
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
		_, err := m.ApproveRequest(viewApproveCtx(ctx, view), req.RequestID, concApprover, nil)
		finished <- err
	}()
	<-entered
	out := control(m, ctx, peer, http.MethodDelete, routeRequests, "")
	close(unblock)
	r := controlResult[clearPendingResult](t, out, http.StatusOK)
	if len(r.CanceledRequestIDs) != 1 || r.CanceledRequestIDs[0] != req.RequestID {
		t.Fatalf("clear: %+v", r)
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
		AccountID: cffake.AccountID, APIToken: secret.New(cffake.AdminToken), EgressIPs: []string{"127.0.0.1"},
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
	cfg.Hetzner.Projects = map[string]hetznerpolicy.HetznerProjectConfig{"staging": {Token: secret.New("test-key"), ScopeLabelKeys: []string{"env"}}}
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
	before := send(strings.TrimSuffix(batch, "}") + `,"defaults":{"lifetime":"default"}}`).Pairs[0]
	repeat := send(strings.TrimSuffix(batch, "}") + `,"defaults":{"lifetime":"1h"}}`).Pairs[0]
	if before.Scope == nil || len(*before.Scope) != 1 || (*before.Scope)[0] != "staging[env=dev]" ||
		repeat.Outcome != "held" || repeat.GrantID != before.GrantID {
		t.Fatalf("scoped batch did not remain held: %+v, %+v", before, repeat)
	}
	// While the label-scoped write grant is live, dangerous stays restricted to that label.
	stillScoped := send(`{"pairs":[` + pair + `],"defaults":{"lifetime":"1h"}}`).Pairs[0]
	if stillScoped.Outcome != "held" || stillScoped.GrantID != before.GrantID ||
		stillScoped.Scope == nil || !slices.Equal(*stillScoped.Scope, []string{"staging[env=dev]"}) {
		t.Fatalf("live scoped write did not scope split dangerous request: %+v", stillScoped)
	}
	// Once the label-scoped write is released, dangerous requests wide authority and is not held by the scoped grant.
	controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease,
		`{"pairs":[{"permission":"hcloud:write","target":"staging[env=dev]"}]}`), http.StatusOK)
	broad := send(`{"defaults":{"lifetime":"default"},"pairs":[` + pair + `]}`).Pairs[0]
	if broad.Outcome != "new" || broad.GrantID == before.GrantID || broad.Scope != nil {
		t.Fatalf("scoped batch was mistaken for wide authority: %+v", broad)
	}
}

func TestAgentSSHCertificateAndGenerationFence(t *testing.T) {
	ctx := t.Context()

	// Without SSH CA configured, POST /gw/v1/ssh/cert returns 404.
	noSSHCfg := concConfig(t)
	noSSHCfg.SSH = sshpolicy.SSHConfig{}
	noSSHMgr := newConcManager(t, noSSHCfg)
	noSSHPeer, _ := enrollTestPeer(t, noSSHMgr)
	pubKey := concUserPubKey(t)
	p := controlProblem(t, control(noSSHMgr, ctx, noSSHPeer, http.MethodPost, routeSSHCert, fmt.Sprintf(`{"public_key":%q}`, pubKey)), http.StatusNotFound)
	if p.Code != errcode.SSHNotConfigured {
		t.Fatalf("without ssh: code = %q, want ssh_not_configured", p.Code)
	}

	m := newConcManager(t, concConfig(t))
	peer, owner := enrollTestPeer(t, m)

	// Method check and SSH docs topic.
	if out := control(m, ctx, peer, http.MethodGet, routeSSHCert, ""); out.Code != http.StatusMethodNotAllowed || out.Header().Get("Allow") != http.MethodPost {
		t.Fatalf("GET %s: status=%d allow=%q", routeSSHCert, out.Code, out.Header().Get("Allow"))
	}
	if out := control(m, ctx, peer, http.MethodGet, routeDocs+"ssh", ""); out.Code != http.StatusOK || !strings.Contains(out.Body.String(), "baxter-ssh/1") {
		t.Fatalf("GET %sssh: status=%d", routeDocs, out.Code)
	}

	// Bad public keys and unknown fields return 400.
	for _, body := range []string{`{}`, `{"public_key":"not-a-key"}`, `{"public_key":"ssh-ed25519 AAAA","extra":true}`} {
		if out := control(m, ctx, peer, http.MethodPost, routeSSHCert, body); out.Code != http.StatusBadRequest {
			t.Fatalf("POST %s with %s: status=%d want 400", routeSSHCert, body, out.Code)
		}
	}

	// Valid identity with zero grants can mint a 15-minute SSH certificate.
	first := controlResult[sshCertResponse](t, control(m, ctx, peer, http.MethodPost, routeSSHCert, fmt.Sprintf(`{"public_key":%q}`, pubKey)), http.StatusOK)
	pub1, _, _, _, err := ssh.ParseAuthorizedKey([]byte(first.Certificate))
	if err != nil {
		t.Fatalf("parse issued cert: %v", err)
	}
	cert1, ok := pub1.(*ssh.Certificate)
	if !ok || len(cert1.ValidPrincipals) != 1 || cert1.KeyId != cert1.ValidPrincipals[0] {
		t.Fatalf("unexpected SSH certificate: %T", pub1)
	}
	if dur := first.ValidBefore.Sub(first.ValidAfter); dur != 15*time.Minute {
		t.Fatalf("cert lifetime = %v, want 15m", dur)
	}
	if _, live := m.SessionLive(cert1.KeyId); !live {
		t.Fatal("issued zero-grant SSH certificate generation is not live")
	}
	// Passing a certificate back to POST /gw/v1/ssh/cert is rejected.
	if out := control(m, ctx, peer, http.MethodPost, routeSSHCert, fmt.Sprintf(`{"public_key":%q}`, first.Certificate)); out.Code != http.StatusBadRequest {
		t.Fatalf("re-signing certificate returned %d, want 400", out.Code)
	}

	// Releasing all grants removes live grants while keeping the SSH certificate valid.
	auto := controlResult[submission](t, control(m, ctx, peer, http.MethodPost, routeRequests, autoRequestBody), http.StatusOK)
	rel := controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)
	if !slices.Equal(rel.ReleasedGrantIDs, []string{auto.Pairs[0].GrantID}) {
		t.Fatalf("release all = %+v, want %s released", rel, auto.Pairs[0].GrantID)
	}
	if _, live := m.SessionLive(cert1.KeyId); !live {
		t.Fatal("SSH certificate invalidated by release all")
	}

	// Owner revocation resets authority and fences the old generation even after a new cert is minted.
	if err := m.RevokeIdentity(ctx, owner.ID(), concApprover, nil); err != nil {
		t.Fatalf("RevokeIdentity: %v", err)
	}
	if _, live := m.SessionLive(cert1.KeyId); live {
		t.Fatal("old SSH generation remained live after owner revoke")
	}
	second := controlResult[sshCertResponse](t, control(m, ctx, peer, http.MethodPost, routeSSHCert, fmt.Sprintf(`{"public_key":%q}`, pubKey)), http.StatusOK)
	pub2, _, _, _, err := ssh.ParseAuthorizedKey([]byte(second.Certificate))
	if err != nil {
		t.Fatalf("parse second cert: %v", err)
	}
	cert2 := pub2.(*ssh.Certificate)
	if cert2.KeyId == cert1.KeyId {
		t.Fatal("reset and recreate reused SSH generation")
	}
	if _, live := m.SessionLive(cert1.KeyId); live {
		t.Fatal("old SSH generation became live again after recreate")
	}
	if _, live := m.SessionLive(cert2.KeyId); !live {
		t.Fatal("new SSH generation is not live")
	}
}

type blockingBody struct {
	data    []byte
	started chan struct{}
	unblock chan struct{}
	once    sync.Once
}

func (b *blockingBody) Read(p []byte) (int, error) {
	b.once.Do(func() {
		close(b.started)
		<-b.unblock
	})
	if len(b.data) == 0 {
		return 0, io.EOF
	}
	n := copy(p, b.data)
	b.data = b.data[n:]
	return n, nil
}

func TestAgentSSHCertFirstMintNotFencedByReleaseAllAndFencedByRevoke(t *testing.T) {
	ctx := t.Context()
	pubKey := concUserPubKey(t)

	t.Run("release all does not fence unrelated SSH cert mint", func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, _ := enrollTestPeer(t, m)

		body := &blockingBody{
			data:    fmt.Appendf(nil, `{"public_key":%q}`, pubKey),
			started: make(chan struct{}),
			unblock: make(chan struct{}),
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, enrolled.Origin+routeSSHCert, body)
		req.TLS = peer.TLS
		rec := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			m.AgentHandler().ServeHTTP(rec, req)
		}()
		<-body.started
		controlResult[releaseResult](t, control(m, ctx, peer, http.MethodPost, routeRelease, `{"all":true}`), http.StatusOK)
		close(body.unblock)
		<-done

		certRes := controlResult[sshCertResponse](t, rec, http.StatusOK)
		if certRes.Certificate == "" {
			t.Fatal("SSH cert mint failed after unrelated release all")
		}
	})

	t.Run("owner revoke fences in-flight SSH cert mint", func(t *testing.T) {
		m := newConcManager(t, concConfig(t))
		peer, owner := enrollTestPeer(t, m)

		body := &blockingBody{
			data:    fmt.Appendf(nil, `{"public_key":%q}`, pubKey),
			started: make(chan struct{}),
			unblock: make(chan struct{}),
		}
		req := httptest.NewRequestWithContext(ctx, http.MethodPost, enrolled.Origin+routeSSHCert, body)
		req.TLS = peer.TLS
		rec := httptest.NewRecorder()
		done := make(chan struct{})
		go func() {
			defer close(done)
			m.AgentHandler().ServeHTTP(rec, req)
		}()
		<-body.started
		if err := m.RevokeIdentity(ctx, owner.ID(), concApprover, nil); err != nil {
			t.Fatalf("RevokeIdentity: %v", err)
		}
		close(body.unblock)
		<-done

		problem := controlProblem(t, rec, http.StatusConflict)
		if problem.Code != errcode.AccessChanged {
			t.Fatalf("fenced SSH cert mint error code = %q, want access_changed", problem.Code)
		}
		m.core.mu.Lock()
		activeCount := len(m.core.active)
		m.core.mu.Unlock()
		if activeCount != 0 {
			t.Fatalf("fenced SSH cert mint created %d active slot(s), want 0", activeCount)
		}
	})
}

func TestAgentStateRouteRemovedAndLockedStartupRequiresBootstrapCACert(t *testing.T) {
	fx := newLockedTestFixture(t)
	mgr, err := NewManager(fx.encYAML, fx.loadOptions(true), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve))
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	// Locked startup loads the cleartext client CA into the listener pool.
	emptyPool := x509.NewCertPool()
	if mgr.AgentTLSOptions().ClientCAs().Equal(emptyPool) {
		t.Fatal("locked manager exposed an empty client CA pool")
	}

	h := mgr.AgentHandler()
	send := func(method, target string) *httptest.ResponseRecorder {
		t.Helper()
		req := httptest.NewRequestWithContext(t.Context(), method, enrolled.Origin+target, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// /gw/v1/state was removed and returns 404 both locked and unlocked.
	if problem := controlProblem(t, send(http.MethodGet, "/gw/v1/state"), http.StatusNotFound); problem.Code != errcode.NotFound {
		t.Fatalf("GET locked /gw/v1/state: code=%q, want not_found", problem.Code)
	}

	if err := mgr.Unlock(t.Context(), config.UnlockInput{Passphrase: secret.New(fx.passphrase)}); err != nil {
		t.Fatalf("Unlock: %v", err)
	}
	if problem := controlProblem(t, send(http.MethodGet, "/gw/v1/state"), http.StatusNotFound); problem.Code != errcode.NotFound {
		t.Fatalf("GET unlocked /gw/v1/state: code=%q, want not_found", problem.Code)
	}

	// Locked startup MUST fail clearly when agent-identity.ca-cert is still encrypted.
	noComment := bytes.ReplaceAll(fx.plainYAML, []byte("  # baxter-bootstrap\n"), nil)
	encryptedCACertYAML := fx.encryptYAML(t, noComment)
	if _, err := NewManager(encryptedCACertYAML, fx.loadOptions(true), auditlog.New(&bytes.Buffer{}, 50), WithGitHubRepoResolver(githubrepo.Resolve)); !errors.Is(err, config.ErrBootstrapCACertEncrypted) {
		t.Fatalf("NewManager with encrypted ca_cert = %v, want ErrBootstrapCACertEncrypted", err)
	}
}
