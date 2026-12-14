package statuspage

import (
	"context"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/github/githubpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
)

type approvalTargetService struct {
	mockLockableService
	pair           grants.Pair
	approved       bool
	omitLifetime   bool
	rawLimit       int
	rawDeliverable bool
	// override replaces the view of pair when set.
	override *credservice.ApprovePairView
}

const approvalTargetNonce = "11223344"

func (s *approvalTargetService) ReviewRequest(ctx context.Context, _ string, _ string, _ []string) (*credservice.ApprovePageView, error) {
	if nonce, ok := credservice.RequestNonceFromContext(ctx); ok && nonce != approvalTargetNonce {
		return nil, credservice.ErrRequestReplaced
	}
	pairs := []grants.Pair{{Permission: "sign:commit"}, s.pair}
	view := &credservice.ApprovePageView{
		Identity:     testReviewIdentity(),
		Terms:        "ab12",
		RequestID:    "ab234567",
		RequestNonce: approvalTargetNonce,
		State:        credservice.RequestPending,
		Pairs:        pairs,
	}
	if !s.omitLifetime {
		for _, pair := range pairs {
			pv := credservice.ApprovePairView{Pair: pair, AccessDuration: time.Hour}
			if pair == s.pair {
				pv.RawDeliverable = s.rawDeliverable
				pv.MaxRedemptions = s.rawLimit
			}
			if pair.Target.Kind == grants.TargetCloudflare {
				pv.CloudflareResource = "cloudflare-zone-id"
			}
			if pair.Target.Kind == grants.TargetStoredSecret {
				pv.StoredBy, pv.StoredDescription = "storer", "<b>Staging</b> db"
			}
			if pair == s.pair && s.override != nil {
				pv = *s.override
			}
			if githubpolicy.IsPermission(pair.Permission) {
				pv.RepoFullName, pv.RepoID = pair.Target.Owner+"/"+pair.Target.Repo, 12
			}
			view.PairViews = append(view.PairViews, pv)
		}
	}
	return view, nil
}

func (s *approvalTargetService) CanApprovePair(string, []string, grants.Pair) bool {
	return true
}

func (s *approvalTargetService) ApproveRequest(ctx context.Context, _ string, _ string, _ []string) (*credservice.ApproveRequestResult, error) {
	if nonce, ok := credservice.RequestNonceFromContext(ctx); !ok || nonce != approvalTargetNonce {
		return nil, credservice.ErrRequestReplaced
	}
	s.approved = true
	return nil, nil
}

func TestApprovePageRendersEveryTargetKind(t *testing.T) {
	cases := map[grants.TargetKind][]struct {
		permission string
		target     grants.Target
		want       []string
	}{
		grants.TargetNone: {
			{"github:token", grants.Target{}, []string{"GitHub:Token", "Dangerous"}},
			{"sign:commit", grants.Target{}, []string{"Signing:Commit"}},
			{"sign:tag", grants.Target{}, []string{"Signing:Tag"}},
			{"gateway:logs", grants.Target{}, []string{"Gateway Logs:Read"}},
		},
		grants.TargetRepo:       {{"github:contents:read", grants.Target{Owner: "acme", Repo: "infra"}, []string{"acme/infra", "Contents:Read"}}},
		grants.TargetRepoBranch: {{"github:contents:write", grants.Target{Owner: "acme", Repo: "infra", Branch: "feature"}, []string{"acme/infra", "Write", "feature"}}},
		grants.TargetRepoTag:    {{"github:contents:write", grants.Target{Owner: "acme", Repo: "infra", Tag: "v*", AllowUpdate: true}, []string{"acme/infra", "Write", "tag:v* update"}}},
		grants.TargetBox:        {{"ssh:box:agent", grants.Target{Box: "box"}, []string{"box"}}},
		grants.TargetRawSecret:  {{"token:raw", grants.Target{Secret: "inference"}, []string{"inference"}}},
		grants.TargetStoredSecret: {
			{"token:redeem", grants.Target{Secret: "0123456789abcdef0123456789abcdef"}, []string{"Secret:Redeem", "gwref:stored/0123456789abcdef0123456789abcdef",
				"Stored by agent <code><bdi>storer</bdi></code>", "Description from <code><bdi>storer</bdi></code> (not checked): <q><bdi><b>Staging</b> db</bdi></q>",
				"The agent receives the secret value through gw run."}},
			{"token:delete", grants.Target{Secret: "0123456789abcdef0123456789abcdef"}, []string{"Secret:Delete", "gwref:stored/0123456789abcdef0123456789abcdef",
				"Stored by agent <code><bdi>storer</bdi></code>"}},
		},
		grants.TargetProject: {
			{"github:projects:read", grants.Target{Owner: "acme", ProjectNumber: 7}, []string{"acme/7", "GitHub Projects:Read"}},
			{"github:projects:write", grants.Target{Owner: "acme", ProjectNumber: 12}, []string{"acme/12", "GitHub Projects:Write"}},
		},
		grants.TargetDestination: {{"token:use", grants.Target{Secret: "inference", Destination: "https://api.example.com:8443"}, []string{"inference@https://api.example.com:8443"}}},
		grants.TargetAWS:         {{"aws:assume", grants.Target{AWS: aws.Target{Template: "read", Resource: "arn:aws:s3:::example"}}, []string{"read@arn:aws:s3:::example"}}},
		grants.TargetCloudflare:  {{"cloudflare:read", grants.Target{Cloudflare: "example.com"}, []string{"example.com"}}},
		grants.TargetHetznerProject: {
			{"hcloud:read", grants.Target{Project: "staging"}, []string{"staging"}},
			{"hcloud:write", grants.Target{Project: "production", HasLabel: true, LabelKey: "owner", LabelValue: "worker"}, []string{"production[owner=worker]"}},
		},
		grants.TargetHCloudDNS: {
			{"hcloud:dns", grants.Target{Project: "production", Zone: "example.com"}, []string{"production/example.com"}},
			{"hcloud:dns", grants.Target{Project: "production", Zone: "example.com", RecordName: "api"}, []string{"production/example.com/api"}},
		},
	}

	for kind := range grantval.TargetKindCount {
		if len(cases[kind]) == 0 {
			t.Errorf("target kind %d has no approval page fixture", kind)
		}
		for _, tc := range cases[kind] {
			t.Run(fmt.Sprintf("%d/%s", kind, strings.Join(tc.want, "/")), func(t *testing.T) {
				tc.target.Kind = kind
				svc := &approvalTargetService{pair: grants.Pair{Permission: tc.permission, Target: tc.target}}
				h, cookie := newApprovalTargetHandler(t, svc)
				got := getApprovalTargetPage(h, cookie)
				body := html.UnescapeString(got.Body.String())
				if got.Code != http.StatusOK || !strings.Contains(body, `type="submit">Approve</button>`) {
					t.Fatalf("approval page did not render approvable form: %d %s", got.Code, body)
				}
				for _, want := range tc.want {
					if !strings.Contains(body, want) {
						t.Fatalf("approval page does not display an approvable target %q: %d %s", want, got.Code, body)
					}
				}
			})
		}
	}
}

func TestApprovePageRejectsInvisibleTarget(t *testing.T) {
	for _, kind := range []grants.TargetKind{grantval.TargetKindCount, grants.TargetCloudflare} {
		t.Run(fmt.Sprint(kind), func(t *testing.T) {
			svc := &approvalTargetService{pair: grants.Pair{Permission: "cloudflare:read", Target: grants.Target{Kind: grants.TargetCloudflare, Cloudflare: "example.com"}}}
			h, cookie := newApprovalTargetHandler(t, svc)
			csrf := extractCSRF(t, getApprovalTargetPage(h, cookie).Body.String())

			svc.pair.Target = grants.Target{Kind: kind}
			got := getApprovalTargetPage(h, cookie)
			if got.Code != http.StatusServiceUnavailable || !strings.Contains(got.Body.String(), approvalTargetError) ||
				strings.Contains(got.Body.String(), "approval_terms") || strings.Contains(got.Body.String(), "/decline") {
				t.Fatalf("approval page did not fail closed: %d %s", got.Code, got.Body)
			}
			post := httptest.NewRequest(http.MethodPost, "https://ui.example.internal/approve/ab234567/continue",
				strings.NewReader(url.Values{"csrf_token": {csrf}, "request_nonce": {"11223344"}}.Encode()))
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			post.Header.Set("Origin", "https://ui.example.internal")
			post.AddCookie(cookie)
			resp := httptest.NewRecorder()
			h.ServeHTTP(resp, post)
			if resp.Code != http.StatusServiceUnavailable || svc.approved {
				t.Fatalf("approval POST did not fail closed: %d %s", resp.Code, resp.Body)
			}
		})
	}
}

func newApprovalTargetHandler(t *testing.T, svc *approvalTargetService) (*Handler, *http.Cookie) {
	t.Helper()
	h := NewHandler(svc, &stubUIAuth{}, nil, "test", WithBaseURL("https://ui.example.internal"))
	w := httptest.NewRecorder()
	if err := h.createSession(w, "https://idp.example.com", idp.User{Sub: "approver-1"}); err != nil {
		t.Fatal(err)
	}
	return h, w.Result().Cookies()[0]
}

func getApprovalTargetPage(h *Handler, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://ui.example.internal/approve/ab234567", nil)
	r.AddCookie(cookie)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestApprovePageDistinguishesUnicodeBranchSpellings(t *testing.T) {
	for _, tc := range []struct {
		branch  string
		escaped string
	}{
		{"caf\u00e9", `"acme/infra@caf\u00e9"`},
		{"cafe\u0301", `"acme/infra@cafe\u0301"`},
		{"cafe", ""},
	} {
		t.Run(tc.branch, func(t *testing.T) {
			svc := &approvalTargetService{pair: grants.Pair{
				Permission: "github:contents:write",
				Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "infra", Branch: tc.branch},
			}}
			h, cookie := newApprovalTargetHandler(t, svc)
			res := getApprovalTargetPage(h, cookie)
			body := html.UnescapeString(res.Body.String())
			if res.Code != http.StatusOK || !strings.Contains(body, "acme/infra") || !strings.Contains(body, "<bdi>"+tc.branch+"</bdi>") {
				t.Fatalf("approval page does not display raw branch %q: %d %s", tc.branch, res.Code, body)
			}
			const marker = `Escaped Target <code>`
			if tc.escaped == "" {
				if strings.Contains(body, marker) {
					t.Fatal("ASCII target has an escaped duplicate")
				}
			} else if !strings.Contains(body, marker+tc.escaped+"</code>") {
				t.Fatalf("approval page does not display %s", tc.escaped)
			}
		})
	}
}

func TestApprovePageRefusesMissingPairLifetime(t *testing.T) {
	svc := &approvalTargetService{omitLifetime: true, pair: grants.Pair{Permission: "github:contents:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "infra"}}}
	h, cookie := newApprovalTargetHandler(t, svc)
	resp := getApprovalTargetPage(h, cookie)
	if resp.Code != http.StatusServiceUnavailable || strings.Contains(resp.Body.String(), "approval_terms") || !strings.Contains(resp.Body.String(), approvalDetailsMissing) {
		t.Fatalf("missing pair metadata rendered approval controls: %d %s", resp.Code, resp.Body)
	}
}

type awsIPLockApprovalService struct {
	mockLockableService
	ipLocked   bool
	sourceIPs  []string
	sourceIP   string
	canApprove bool
	terms      string
}

func (s *awsIPLockApprovalService) ReviewRequest(ctx context.Context, _ string, _ string, _ []string) (*credservice.ApprovePageView, error) {
	if nonce, ok := credservice.RequestNonceFromContext(ctx); ok && nonce != approvalTargetNonce {
		return nil, credservice.ErrRequestReplaced
	}
	if !s.canApprove {
		return nil, credservice.ErrNotAuthorized
	}
	pair := grants.Pair{Permission: aws.Permission, Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "read"}}}
	terms := s.terms
	if terms == "" {
		terms = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	}
	return &credservice.ApprovePageView{
		Identity:     testReviewIdentity(),
		Terms:        terms,
		RequestID:    "ab234567",
		RequestNonce: approvalTargetNonce,
		State:        credservice.RequestPending,
		Pairs:        []grants.Pair{pair},
		PairViews: []credservice.ApprovePairView{{
			Pair:           pair,
			AccessDuration: time.Hour,
			AWSIPLocked:    s.ipLocked || len(s.sourceIPs) > 0 || s.sourceIP != "",
			AWSSourceIPs:   s.sourceIPs,
			AWSSourceIP:    s.sourceIP,
		}},
	}, nil
}

func (s *awsIPLockApprovalService) CanApprovePair(string, []string, grants.Pair) bool {
	return s.canApprove
}

func TestApprovePageRendersAWSIPRestrictions(t *testing.T) {
	const testDigest = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	cases := []struct {
		name        string
		ipLocked    bool
		sourceIPs   []string
		sourceIP    string
		canApprove  bool
		wantContain []string
		wantAbsent  []string
	}{
		{
			name:       "unlocked authorized",
			canApprove: true,
			wantContain: []string{
				`name="approval_terms" value="` + testDigest + `"`,
			},
			wantAbsent: []string{"Allowed IPs", "Agent-reported IP"},
		},
		{
			name:       "static source_ips short authorized",
			sourceIPs:  []string{"93.184.216.0/24"},
			canApprove: true,
			wantContain: []string{
				`Allowed IPs <code>93.184.216.0/24</code>`,
				`name="approval_terms" value="` + testDigest + `"`,
			},
			wantAbsent: []string{`class="pill ok"`, "Agent-reported IP"},
		},
		{
			name:       "static source_ips shown in full",
			sourceIPs:  []string{"1.1.1.0/24", "8.8.8.0/24", "93.184.216.0/24", "2606:2800:220::/48"},
			canApprove: true,
			wantContain: []string{
				`Allowed IPs <code>1.1.1.0/24, 8.8.8.0/24, 93.184.216.0/24, 2606:2800:220::/48</code>`,
			},
			wantAbsent: []string{`class="pill ok"`, "Agent-reported IP"},
		},
		{
			name:       "agent-reported only authorized",
			sourceIP:   "93.184.216.34",
			canApprove: true,
			wantContain: []string{
				`Agent-reported IP <code>93.184.216.34</code> (unverified)`,
			},
			wantAbsent: []string{"Allowed IPs"},
		},
		{
			name:       "ceiling plus agent-reported ipv6 authorized",
			sourceIPs:  []string{"93.184.216.0/24", "2606:2800:220::/48"},
			sourceIP:   "2606:2800:220::7",
			canApprove: true,
			wantContain: []string{
				`Configured IP Ceiling <code>93.184.216.0/24, 2606:2800:220::/48</code>`,
				`Agent-reported IP <code>2606:2800:220::7</code> (unverified). Credentials are restricted to this address.`,
			},
			wantAbsent: []string{"Allowed IPs"},
		},
		{
			name:       "unauthorized viewer hides static CIDRs and approval_terms",
			sourceIPs:  []string{"93.184.216.0/24", "2606:2800:220::/48"},
			canApprove: false,
			wantContain: []string{
				"Your account cannot review this request.",
			},
			wantAbsent: []string{
				"93.184.216.0/24",
				"2606:2800:220::/48",
				"approval_terms",
				testDigest,
			},
		},
		{
			name:       "unauthorized viewer hides agent-reported IP and approval_terms",
			sourceIP:   "93.184.216.34",
			canApprove: false,
			wantContain: []string{
				"Your account cannot review this request.",
			},
			wantAbsent: []string{
				"93.184.216.34",
				"Agent-reported IP",
				"approval_terms",
				testDigest,
			},
		},
		{
			name:       "unauthorized viewer hides ceiling CIDRs and agent IP",
			sourceIPs:  []string{"93.184.216.0/24"},
			sourceIP:   "93.184.216.34",
			canApprove: false,
			wantContain: []string{
				"Your account cannot review this request.",
			},
			wantAbsent: []string{
				"93.184.216.0/24",
				"93.184.216.34",
				"Agent-reported IP",
				"approval_terms",
				testDigest,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := &awsIPLockApprovalService{
				ipLocked:   tc.ipLocked,
				sourceIPs:  tc.sourceIPs,
				sourceIP:   tc.sourceIP,
				canApprove: tc.canApprove,
				terms:      testDigest,
			}
			h := NewHandler(svc, &stubUIAuth{}, nil, "test", WithBaseURL("https://ui.example.internal"))
			w := httptest.NewRecorder()
			if err := h.createSession(w, "https://idp.example.com", idp.User{Sub: "approver-1"}); err != nil {
				t.Fatal(err)
			}
			cookie := w.Result().Cookies()[0]
			got := getApprovalTargetPage(h, cookie)
			wantStatus := http.StatusForbidden
			if tc.canApprove {
				wantStatus = http.StatusOK
			}
			if got.Code != wantStatus {
				t.Fatalf("status %d, want %d: %s", got.Code, wantStatus, got.Body)
			}
			body := got.Body.String()
			for _, want := range tc.wantContain {
				if !strings.Contains(body, want) {
					t.Errorf("approval page missing %q\n%s", want, body)
				}
			}
			for _, absent := range tc.wantAbsent {
				if strings.Contains(body, absent) {
					t.Errorf("approval page unexpectedly contained %q\n%s", absent, body)
				}
			}
		})
	}
}

func TestApprovePageAWSAgentSourceIPDigestEnforcement(t *testing.T) {
	cfg := &config.Config{
		Instance: "test",
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(time.Hour))},
		},
		AWS: aws.Config{
			Region: "us-east-1",
			Templates: map[string]aws.Template{
				"role": {
					RoleARN:           "arn:aws:iam::123456789012:role/role",
					SessionPolicy:     "{}",
					SourceIPs:         []string{"93.184.216.0/24"},
					SourceIPFromAgent: new(true),
				},
			},
		},
		CredentialGroups: map[string][]string{
			"aws":   {"aws:assume role"},
			"other": {"sign:commit"},
		},
		Access: map[string]*config.AccessEntry{
			"aws":   {Principals: []string{"user:approver-1"}},
			"other": {Principals: []string{"user:viewer-only"}},
		},
	}
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), auditlog.New(io.Discard, 20))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	req, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{Identity: newUIIdentity(t, svc),
		Pairs: []credservice.PairInput{{Permission: aws.Permission, Target: "role", SourceIP: "93.184.216.34"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	h := NewHandler(svc, &stubUIAuth{}, nil, "test", WithBaseURL("https://ui.example.internal"))

	// Unauthorized signed-in viewer sees the general IP restriction, never the IP, ceiling CIDR, or approval_terms digest.
	wUnauth := httptest.NewRecorder()
	if err := h.createSession(wUnauth, "https://idp.example.com", idp.User{Sub: "viewer-only"}); err != nil {
		t.Fatal(err)
	}
	unauthReq := httptest.NewRequest(http.MethodGet, "https://ui.example.internal/approve/"+req.RequestID, nil)
	unauthReq.AddCookie(wUnauth.Result().Cookies()[0])
	unauthResp := httptest.NewRecorder()
	h.ServeHTTP(unauthResp, unauthReq)
	if unauthResp.Code != http.StatusForbidden {
		t.Fatalf("GET approve (unauthorized): %d %s", unauthResp.Code, unauthResp.Body)
	}
	unauthBody := unauthResp.Body.String()
	if !strings.Contains(unauthBody, "Your account cannot review this request.") {
		t.Fatalf("unauthorized viewer missing the access denial:\n%s", unauthBody)
	}
	for _, secret := range []string{"93.184.216", "Agent-reported IP", "approval_terms"} {
		if strings.Contains(unauthBody, secret) {
			t.Fatalf("unauthorized viewer leaked %q:\n%s", secret, unauthBody)
		}
	}

	w := httptest.NewRecorder()
	if err := h.createSession(w, "https://idp.example.com", idp.User{Sub: "approver-1"}); err != nil {
		t.Fatal(err)
	}
	cookie := w.Result().Cookies()[0]

	getReq := httptest.NewRequest(http.MethodGet, "https://ui.example.internal/approve/"+req.RequestID, nil)
	getReq.AddCookie(cookie)
	getResp := httptest.NewRecorder()
	h.ServeHTTP(getResp, getReq)
	if getResp.Code != http.StatusOK {
		t.Fatalf("GET approve: %d %s", getResp.Code, getResp.Body)
	}
	body := getResp.Body.String()
	for _, want := range []string{"Configured IP Ceiling <code>93.184.216.0/24</code>", "Agent-reported IP <code>93.184.216.34</code> (unverified). Credentials are restricted to this address."} {
		if !strings.Contains(body, want) {
			t.Errorf("GET approve missing %q\n%s", want, body)
		}
	}
	csrf := extractCSRF(t, body)

	view, err := svc.ApprovePageView(t.Context(), req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	// POST with a stale/mismatched approval_terms digest must fail with 409 Conflict.
	badPost := httptest.NewRequest(http.MethodPost, "https://ui.example.internal/approve/"+req.RequestID+"/continue",
		strings.NewReader(url.Values{"csrf_token": {csrf}, "approval_terms": {"stale-digest"}, "request_nonce": {view.RequestNonce}}.Encode()))
	badPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badPost.Header.Set("Origin", "https://ui.example.internal")
	badPost.AddCookie(cookie)
	badResp := httptest.NewRecorder()
	h.ServeHTTP(badResp, badPost)
	if badResp.Code != http.StatusConflict {
		t.Fatalf("mismatched approval_terms status = %d, want 409", badResp.Code)
	}

	// Re-fetch to get a fresh CSRF token and the bound terms digest, then approve.
	csrf2 := extractCSRF(t, badResp.Body.String())
	okPost := httptest.NewRequest(http.MethodPost, "https://ui.example.internal/approve/"+req.RequestID+"/continue",
		strings.NewReader(url.Values{"csrf_token": {csrf2}, "approval_terms": {view.Terms}, "request_nonce": {view.RequestNonce}}.Encode()))
	okPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okPost.Header.Set("Origin", "https://ui.example.internal")
	okPost.AddCookie(cookie)
	okResp := httptest.NewRecorder()
	h.ServeHTTP(okResp, okPost)
	if okResp.Code != http.StatusOK || !strings.Contains(okResp.Body.String(), "Access Approved") {
		t.Fatalf("valid approval POST failed: %d %s", okResp.Code, okResp.Body)
	}
}

func TestRawSecretApprovalShowsDeliveryAndBudget(t *testing.T) {
	for _, tc := range []struct {
		permission string
		target     grants.Target
		limit      int
		want       []string
		absent     []string
	}{
		{"token:raw", grants.Target{Kind: grants.TargetRawSecret, Secret: "deploy-key"}, 3,
			[]string{
				"Secret:Raw",
				`<span class="pill danger" tabindex="0" aria-describedby="unsafe-tip-1">Unsafe</span>`,
				`<span class="tip-body" role="tooltip" id="unsafe-tip-1">When the agent redeems this grant, its process receives the secret value.`,
				"Revoking access cannot recall copies.",
				"Redemption Limit 3",
			},
			[]string{`<span class="term danger-text">When the agent redeems this grant`},
		},
		{"token:raw", grants.Target{Kind: grants.TargetRawSecret, Secret: "deploy-key"}, 0,
			[]string{`Redemption Limit <strong class="warning-text">Unlimited</strong>`}, nil},
		{"token:use", grants.Target{Kind: grants.TargetDestination, Secret: "deploy-key", Destination: "https://api.example.com"}, 0,
			[]string{"This secret can also be shared through a separate raw grant. This permission only forwards requests."}, nil},
	} {
		svc := &approvalTargetService{
			pair: grants.Pair{Permission: tc.permission, Target: tc.target}, rawLimit: tc.limit, rawDeliverable: true,
		}
		h, cookie := newApprovalTargetHandler(t, svc)
		got := getApprovalTargetPage(h, cookie)
		body := html.UnescapeString(got.Body.String())
		for _, want := range tc.want {
			if got.Code != http.StatusOK || !strings.Contains(body, want) {
				t.Fatalf("raw terms missing %q in HTTP %d: %s", want, got.Code, body)
			}
		}
		for _, absent := range tc.absent {
			if strings.Contains(body, absent) {
				t.Fatalf("raw terms unexpectedly contained %q in HTTP %d: %s", absent, got.Code, body)
			}
		}
	}
}
