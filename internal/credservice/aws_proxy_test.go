package credservice

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

type awsRoundTrip func(*http.Request) (*http.Response, error)

func (f awsRoundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestAWSRevokeInFlight(t *testing.T) {
	for _, stage := range []string{"AssumeRole", "GetObject", "PassRole"} {
		t.Run(stage, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			started := make(chan struct{})
			canceled := make(chan struct{})
			block := func(r *http.Request) {
				close(started)
				select {
				case <-r.Context().Done():
					close(canceled)
				case <-ctx.Done():
				}
			}
			var roles, reads atomic.Int32
			issuer := stsfake.NewServer(t, time.Now, func(r *http.Request, _ stsfake.Call) bool {
				if roles.Add(1) != 1 {
					t.Error("unexpected second role request")
					return false
				}
				if stage == "AssumeRole" {
					block(r)
					return false
				}
				return true
			})
			provider := awsRoundTrip(func(r *http.Request) (*http.Response, error) {
				if reads.Add(1) == 1 && stage != "AssumeRole" {
					block(r)
				} else {
					t.Error("unexpected provider request")
				}
				return nil, context.Canceled
			})

			cfg := concConfig(t)
			cfg.AWS = aws.Config{RoleARN: "arn:aws:iam::123456789012:role/fixture", Region: "us-east-1",
				STSEndpointURL: issuer.URL, AccessKeyID: "test-issuer", SecretAccessKey: secret.New("test-issuer-key")}
			const role = "arn:aws:iam::123456789012:role/worker"
			cfg.CredentialGroups["reports"] = []string{
				"aws:s3:GetObject us-east-1@arn:aws:s3:::example-bucket/reports/*",
				"aws:lambda:UpdateFunctionConfiguration us-east-1@arn:aws:lambda:us-east-1:123456789012:function:worker",
				"aws:iam:PassRole us-east-1@" + role,
			}
			cfg.Access["reports"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
			m := newConcManager(t, cfg)
			peer, id := enrollTestPeer(t, m)
			other, _ := enrollTestPeer(t, m)
			granted := PairInput{Permission: "aws:s3:GetObject", Target: "us-east-1@arn:aws:s3:::example-bucket/reports/one"}
			h := m.AgentHandler(map[string]AgentOperation{aws.ProxyRoute: m.AWSOperation(provider)})
			request := func(agent *http.Request) int {
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, enrolled.Origin+aws.ProxyRoute+"s3/us-east-1/example-bucket/reports/one", nil)
				if stage == "PassRole" {
					r = httptest.NewRequestWithContext(ctx, http.MethodPut, enrolled.Origin+aws.ProxyRoute+"lambda/us-east-1/2015-03-31/functions/worker/configuration", strings.NewReader(`{"Role":"`+role+`"}`))
					r.Header.Set("Content-Type", "application/json")
				}
				r.TLS = agent.TLS
				out := httptest.NewRecorder()
				h.ServeHTTP(out, r)
				return out.Code
			}
			if stage == "PassRole" {
				// A live function grant alone cannot convey the execution role.
				input := PairInput{Permission: "aws:lambda:UpdateFunctionConfiguration", Target: "us-east-1@arn:aws:lambda:us-east-1:123456789012:function:worker"}
				pending, err := m.RequestAccess(ctx, RequestAccessInput{Identity: id, Pairs: []PairInput{input}})
				if err != nil {
					t.Fatal(err)
				}
				approveRequest(t, m, pending.RequestID)
				if code := request(peer); code != http.StatusForbidden || roles.Load() != 0 {
					t.Fatalf("missing PassRole: HTTP %d and %d role requests", code, roles.Load())
				}
				granted = PairInput{Permission: "aws:iam:PassRole", Target: "us-east-1@" + role}
			}
			pending, err := m.RequestAccess(ctx, RequestAccessInput{Identity: id, Pairs: []PairInput{granted}})
			if err != nil {
				t.Fatal(err)
			}
			grant := approveRequest(t, m, pending.RequestID)
			if code := request(other); code != http.StatusForbidden || roles.Load() != 0 {
				t.Fatalf("second agent got HTTP %d and made %d role requests", code, roles.Load())
			}
			done := make(chan int, 1)
			go func() { done <- request(peer) }()
			select {
			case <-started:
			case code := <-done:
				t.Fatalf("HTTP %d before reaching %s", code, stage)
			case <-ctx.Done():
				t.Fatal("request did not reach provider")
			}
			if err := m.RevokeGrant(ctx, pending.SessionID, grant.GrantID, concApprover, nil); err != nil {
				t.Fatal(err)
			}
			select {
			case <-canceled:
			case <-ctx.Done():
				t.Fatal("revocation did not cancel provider call")
			}
			select {
			case code := <-done:
				if code != http.StatusForbidden {
					t.Errorf("revoked request returned HTTP %d", code)
				}
			case <-ctx.Done():
				t.Fatal("agent request did not end")
			}
			if code := request(peer); code != http.StatusForbidden {
				t.Fatalf("another request after revocation returned HTTP %d", code)
			}
		})
	}
}
