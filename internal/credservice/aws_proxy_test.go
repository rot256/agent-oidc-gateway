package credservice

import (
	"context"
	"net/http"
	"net/http/httptest"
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
	for _, stage := range []string{"AssumeRole", "GetObject"} {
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
			s3 := awsRoundTrip(func(r *http.Request) (*http.Response, error) {
				if reads.Add(1) == 1 && stage == "GetObject" {
					block(r)
				} else {
					t.Error("unexpected S3 request")
				}
				return nil, context.Canceled
			})

			cfg := concConfig(t)
			cfg.AWS = aws.Config{RoleARN: "arn:aws:iam::123456789012:role/fixture", Region: "us-east-1",
				STSEndpointURL: issuer.URL, AccessKeyID: "test-issuer", SecretAccessKey: secret.New("test-issuer-key")}
			cfg.CredentialGroups["reports"] = []string{"aws:s3:GetObject us-east-1@arn:aws:s3:::example-bucket/reports/*"}
			cfg.Access["reports"] = &config.AccessEntry{Principals: []string{"user:" + concApprover}}
			m := newConcManager(t, cfg)
			peer, id := enrollTestPeer(t, m)
			other, _ := enrollTestPeer(t, m)
			pending, err := m.RequestAccess(ctx, RequestAccessInput{Identity: id, Pairs: []PairInput{
				{Permission: "aws:s3:GetObject", Target: "us-east-1@arn:aws:s3:::example-bucket/reports/one"},
			}})
			if err != nil {
				t.Fatal(err)
			}
			grant := approveRequest(t, m, pending.RequestID)
			h := m.AgentHandler(map[string]AgentOperation{aws.ProxyRoute: m.AWSOperation(s3)})
			read := func(agent *http.Request) int {
				r := httptest.NewRequestWithContext(ctx, http.MethodGet, enrolled.Origin+aws.ProxyRoute+"s3/us-east-1/example-bucket/reports/one", nil)
				r.TLS = agent.TLS
				out := httptest.NewRecorder()
				h.ServeHTTP(out, r)
				return out.Code
			}
			if code := read(other); code != http.StatusForbidden || roles.Load() != 0 {
				t.Fatalf("second agent got HTTP %d and made %d role requests", code, roles.Load())
			}
			done := make(chan int, 1)
			go func() { done <- read(peer) }()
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
			if code := read(peer); code != http.StatusForbidden {
				t.Fatalf("another read after revocation returned HTTP %d", code)
			}
		})
	}
}
