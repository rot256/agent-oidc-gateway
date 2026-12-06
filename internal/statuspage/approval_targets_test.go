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

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"github.com/rot256/agent-oidc-gateway/internal/idp"
)

type approvalTargetService struct {
	mockLockableService
	pair         grants.Pair
	approved     bool
	omitLifetime bool
}

func (s *approvalTargetService) ApprovePageView(context.Context, string) (*credservice.ApprovePageView, error) {
	pairs := []grants.Pair{{Permission: "sign:commit"}, s.pair}
	view := &credservice.ApprovePageView{
		RequestID: "req",
		State:     credservice.RequestPending,
		Pairs:     pairs,
	}
	if !s.omitLifetime {
		for _, pair := range pairs {
			view.PairViews = append(view.PairViews, credservice.ApprovePairView{Pair: pair, AccessDuration: time.Hour})
		}
	}
	return view, nil
}

func (s *approvalTargetService) CanApprovePair(string, []string, grants.Pair) bool {
	return true
}

func (s *approvalTargetService) ApproveRequest(context.Context, string, string, []string) (*credservice.ApproveRequestResult, error) {
	s.approved = true
	return nil, nil
}

func TestApprovePageRendersEveryTargetKind(t *testing.T) {
	cases := map[grants.TargetKind][]struct {
		permission string
		target     grants.Target
		want       string
	}{
		grants.TargetNone:        {{"sign:commit", grants.Target{}, "commit signing"}},
		grants.TargetRepo:        {{"github:read", grants.Target{Owner: "acme", Repo: "infra"}, "acme/infra"}},
		grants.TargetRepoBranch:  {{"github:write", grants.Target{Owner: "acme", Repo: "infra", Branch: "feature"}, "acme/infra@feature"}},
		grants.TargetRepoPR:      {{"github:merge", grants.Target{Owner: "acme", Repo: "infra", PR: 42}, "acme/infra#42"}},
		grants.TargetBox:         {{"ssh:box:agent", grants.Target{Box: "box"}, "box"}},
		grants.TargetDestination: {{"token:use", grants.Target{Secret: "inference", Destination: "https://api.example.com:8443"}, "inference@https://api.example.com:8443"}},
		grants.TargetAWS:         {{"aws:assume", grants.Target{AWS: aws.Target{Template: "read", Resource: "arn:aws:s3:::example"}}, "read@arn:aws:s3:::example"}},
		grants.TargetCloudflare:  {{"cloudflare:read", grants.Target{Cloudflare: "example.com"}, "example.com"}},
		grants.TargetHetznerProject: {
			{"hcloud:read", grants.Target{Project: "staging"}, "staging"},
			{"hcloud:write", grants.Target{Project: "production", HasLabel: true, LabelKey: "owner", LabelValue: "worker"}, "production[owner=worker]"},
		},
		grants.TargetHCloudDNS: {
			{"hcloud:dns", grants.Target{Project: "production", Zone: "example.com"}, "production/example.com"},
			{"hcloud:dns", grants.Target{Project: "production", Zone: "example.com", RecordName: "api"}, "production/example.com/api"},
		},
	}

	for kind := range grantval.TargetKindCount {
		if len(cases[kind]) == 0 {
			t.Errorf("target kind %d has no approval page fixture", kind)
		}
		for _, tc := range cases[kind] {
			t.Run(fmt.Sprintf("%d/%s", kind, tc.want), func(t *testing.T) {
				tc.target.Kind = kind
				svc := &approvalTargetService{pair: grants.Pair{Permission: tc.permission, Target: tc.target}}
				h, cookie := newApprovalTargetHandler(t, svc)
				got := getApprovalTargetPage(h, cookie)
				body := html.UnescapeString(got.Body.String())
				if got.Code != http.StatusOK || !strings.Contains(body, `class="ar-n">`+tc.want+"</span>") ||
					!strings.Contains(body, `class="btn primary" type="submit">Approve</button>`) {
					t.Fatalf("approval page does not display an approvable target %q: %d %s", tc.want, got.Code, body)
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
			if got.Code != http.StatusOK || !strings.Contains(got.Body.String(), approvalTargetError) ||
				strings.Contains(got.Body.String(), ">Approve</button>") {
				t.Fatalf("approval page did not fail closed: %d %s", got.Code, got.Body)
			}
			post := httptest.NewRequest(http.MethodPost, "https://ui.example.internal/approve/req/continue",
				strings.NewReader(url.Values{"csrf_token": {csrf}}.Encode()))
			post.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			post.Header.Set("Origin", "https://ui.example.internal")
			post.AddCookie(cookie)
			resp := httptest.NewRecorder()
			h.ServeHTTP(resp, post)
			if resp.Code != http.StatusBadRequest || svc.approved {
				t.Fatalf("approval POST did not fail closed: %d %s", resp.Code, resp.Body)
			}
		})
	}
}

func newApprovalTargetHandler(t *testing.T, svc *approvalTargetService) (*Handler, *http.Cookie) {
	t.Helper()
	h := NewHandler(svc, &stubUIAuth{}, nil, "test")
	w := httptest.NewRecorder()
	if err := h.createSession(w, "https://idp.example.com", idp.User{Sub: "approver-1"}); err != nil {
		t.Fatal(err)
	}
	return h, w.Result().Cookies()[0]
}

func getApprovalTargetPage(h *Handler, cookie *http.Cookie) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://ui.example.internal/approve/req", nil)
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
				Permission: "github:write",
				Target:     grants.Target{Kind: grants.TargetRepoBranch, Owner: "acme", Repo: "infra", Branch: tc.branch},
			}}
			h, cookie := newApprovalTargetHandler(t, svc)
			res := getApprovalTargetPage(h, cookie)
			body := html.UnescapeString(res.Body.String())
			if res.Code != http.StatusOK || !strings.Contains(body, "acme/infra@"+tc.branch) {
				t.Fatalf("approval page does not display raw branch %q: %d %s", tc.branch, res.Code, body)
			}
			const marker = `<code class="ar-escaped">`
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
	svc := &approvalTargetService{omitLifetime: true, pair: grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "infra"}}}
	h, cookie := newApprovalTargetHandler(t, svc)
	resp := getApprovalTargetPage(h, cookie)
	if resp.Code != http.StatusServiceUnavailable || strings.Contains(resp.Body.String(), ">Approve<") {
		t.Fatalf("missing pair metadata rendered approval controls: %d %s", resp.Code, resp.Body)
	}
}

type awsIPLockApprovalService struct {
	mockLockableService
	ipLocked bool
	sourceIP string
}

func (s *awsIPLockApprovalService) ApprovePageView(context.Context, string) (*credservice.ApprovePageView, error) {
	pair := grants.Pair{Permission: aws.Permission, Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "read"}}}
	return &credservice.ApprovePageView{
		RequestID: "req",
		State:     credservice.RequestPending,
		Pairs:     []grants.Pair{pair},
		PairViews: []credservice.ApprovePairView{{
			Pair:           pair,
			AccessDuration: time.Hour,
			AWSIPLocked:    s.ipLocked,
			AWSSourceIP:    s.sourceIP,
		}},
	}, nil
}

func (s *awsIPLockApprovalService) CanApprovePair(string, []string, grants.Pair) bool { return true }

func TestApprovePageRendersAWSIPLockPills(t *testing.T) {
	cases := []struct {
		name        string
		ipLocked    bool
		sourceIP    string
		wantContain []string
		wantAbsent  []string
	}{
		{
			name:       "unlocked",
			wantAbsent: []string{">ip-locked<", "(agent-reported)"},
		},
		{
			name:        "static source_ips",
			ipLocked:    true,
			wantContain: []string{`class="pill ok" title="Credentials restricted to configured source CIDRs">ip-locked</span>`},
			wantAbsent:  []string{"(agent-reported)"},
		},
		{
			name:        "agent-reported only",
			sourceIP:    "203.0.113.7",
			wantContain: []string{`class="pill ip" title="Credentials restricted to this agent-reported IP address">ip 203.0.113.7 (agent-reported)</span>`},
			wantAbsent:  []string{">ip-locked<"},
		},
		{
			name:     "ceiling plus agent-reported ipv6",
			ipLocked: true,
			sourceIP: "2001:db8::7",
			wantContain: []string{
				`class="pill ok" title="Credentials restricted to configured source CIDRs">ip-locked</span>`,
				`class="pill ip" title="Credentials restricted to this agent-reported IP address">ip 2001:db8::7 (agent-reported)</span>`,
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			svc := &awsIPLockApprovalService{ipLocked: tc.ipLocked, sourceIP: tc.sourceIP}
			h := NewHandler(svc, &stubUIAuth{}, nil, "test")
			w := httptest.NewRecorder()
			if err := h.createSession(w, "https://idp.example.com", idp.User{Sub: "approver-1"}); err != nil {
				t.Fatal(err)
			}
			cookie := w.Result().Cookies()[0]
			got := getApprovalTargetPage(h, cookie)
			if got.Code != http.StatusOK {
				t.Fatalf("status %d: %s", got.Code, got.Body)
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
			Access:      config.Duration(time.Hour),
			SessionIdle: config.Duration(time.Hour),
		},
		AWS: aws.Config{
			Region: "us-east-1",
			Templates: map[string]aws.Template{
				"role": {
					RoleARN:           "arn:aws:iam::123456789012:role/role",
					SessionPolicy:     "{}",
					SourceIPs:         []string{"203.0.113.0/24"},
					SourceIPFromAgent: true,
				},
			},
		},
		CredentialGroups: map[string][]string{"aws": {"aws:assume role"}},
		Access:           map[string]*config.AccessEntry{"aws": {Principals: []string{"user:approver-1"}}},
	}
	svc, err := credservice.NewUnlocked(cfg, auditlog.New(io.Discard, 20))
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	req, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Pairs: []credservice.PairInput{{Permission: aws.Permission, Target: "role", SourceIP: "203.0.113.7"}},
	})
	if err != nil {
		t.Fatal(err)
	}

	h := NewHandler(svc, &stubUIAuth{}, nil, "test")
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
	for _, want := range []string{">ip-locked</span>", ">ip 203.0.113.7 (agent-reported)</span>"} {
		if !strings.Contains(body, want) {
			t.Errorf("GET approve missing %q\n%s", want, body)
		}
	}
	csrf := extractCSRF(t, body)

	// POST with a stale/mismatched approval_terms digest must fail with 409 Conflict.
	badPost := httptest.NewRequest(http.MethodPost, "https://ui.example.internal/approve/"+req.RequestID+"/continue",
		strings.NewReader(url.Values{"csrf_token": {csrf}, "approval_terms": {"stale-digest"}}.Encode()))
	badPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	badPost.Header.Set("Origin", "https://ui.example.internal")
	badPost.AddCookie(cookie)
	badResp := httptest.NewRecorder()
	h.ServeHTTP(badResp, badPost)
	if badResp.Code != http.StatusConflict {
		t.Fatalf("mismatched approval_terms status = %d, want 409", badResp.Code)
	}

	// Re-fetch to get a fresh CSRF token and the bound terms digest, then approve.
	view, err := svc.ApprovePageView(t.Context(), req.RequestID)
	if err != nil {
		t.Fatal(err)
	}
	csrf2 := extractCSRF(t, badResp.Body.String())
	okPost := httptest.NewRequest(http.MethodPost, "https://ui.example.internal/approve/"+req.RequestID+"/continue",
		strings.NewReader(url.Values{"csrf_token": {csrf2}, "approval_terms": {view.Terms}}.Encode()))
	okPost.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	okPost.Header.Set("Origin", "https://ui.example.internal")
	okPost.AddCookie(cookie)
	okResp := httptest.NewRecorder()
	h.ServeHTTP(okResp, okPost)
	if okResp.Code != http.StatusOK || !strings.Contains(okResp.Body.String(), "approved") {
		t.Fatalf("valid approval POST failed: %d %s", okResp.Code, okResp.Body)
	}
}
