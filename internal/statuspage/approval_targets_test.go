package statuspage

import (
	"context"
	"fmt"
	"html"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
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
