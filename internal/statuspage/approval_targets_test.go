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
			{"github:full", grants.Target{}, []string{"GitHub:Full", "Dangerous"}},
			{aws.PermFull, grants.Target{}, []string{"AWS:Full", "Dangerous", aws.FullWarning}},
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
			{"token:redeem", grants.Target{Secret: "0123456789abcdef0123456789abcdef"}, []string{"Secret:Redeem", "bxref:stored/0123456789abcdef0123456789abcdef",
				"Stored by agent <code><bdi>storer</bdi></code>", "Description from <code><bdi>storer</bdi></code> (not checked): <q><bdi><b>Staging</b> db</bdi></q>",
				"The agent receives the secret value through bx run."}},
			{"token:delete", grants.Target{Secret: "0123456789abcdef0123456789abcdef"}, []string{"Secret:Delete", "bxref:stored/0123456789abcdef0123456789abcdef",
				"Stored by agent <code><bdi>storer</bdi></code>"}},
		},
		grants.TargetProject: {
			{"github:projects:read", grants.Target{Owner: "acme", ProjectNumber: 7}, []string{"acme/7", "GitHub Projects:Read"}},
			{"github:projects:write", grants.Target{Owner: "acme", ProjectNumber: 12}, []string{"acme/12", "GitHub Projects:Write"}},
		},
		grants.TargetDestination: {{"token:use", grants.Target{Secret: "inference", Destination: "https://api.example.com:8443"}, []string{"inference@https://api.example.com:8443"}}},
		grants.TargetAWS:         {{"aws:s3:GetObject", grants.Target{AWS: aws.Target{Region: "us-east-1", Resource: "arn:aws:s3:::example/build.zip"}}, []string{"AWS:s3:GetObject", "us-east-1@arn:aws:s3:::example/build.zip"}}},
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
