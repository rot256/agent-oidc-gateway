package aws

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

func TestAWSVendTimeoutBackoffAndCancellation(t *testing.T) {
	for _, upstreamTimeout := range []bool{true, false} {
		name := "upstream timeout"
		if !upstreamTimeout {
			name = "caller canceled"
		}
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			now := time.Now().UTC()
			clock := func() time.Time { return now }
			var calls atomic.Int64
			server := stsfake.NewServer(t, clock, func(r *http.Request, _ stsfake.Call) bool {
				calls.Add(1)
				if !upstreamTimeout {
					cancel()
				}
				<-r.Context().Done()
				return false
			})
			var audit bytes.Buffer
			v := NewVendor(Config{Region: "us-east-1", STSEndpointURL: server.URL, AccessKeyID: "test-issuer", SecretAccessKey: secret.New("test-secret"),
				Templates: map[string]Template{"test": {RoleARN: "arn:aws:iam::123456789012:role/test", SessionPolicy: "{}", SourceIPFromAgent: new(false)}},
			}, auditlog.New(&audit, 50), clock)
			v.attemptTimeout = time.Second
			lease := NewLease(Target{Template: "test"}, "")
			authorize := func(result *Credentials, _ time.Time) (time.Time, error) {
				if result != nil {
					t.Fatal("stalled STS produced credentials")
				}
				return now.Add(time.Hour), ctx.Err()
			}
			report, err := v.Vend(ctx, lease, "test-grant", authorize)
			if report != nil {
				report()
			}
			if !upstreamTimeout {
				if !errors.Is(err, context.Canceled) || report != nil || !lease.retryAfter.IsZero() {
					t.Fatalf("canceled caller engaged STS backoff or audit: %v", err)
				}
				return
			}
			var unavailable *Unavailable
			if !errors.As(err, &unavailable) || unavailable.RetryAfter != 5 || ctx.Err() != nil {
				t.Fatalf("upstream timeout did not enter backoff: %+v, %v", unavailable, err)
			}
			if !strings.Contains(audit.String(), AuditCredentialsUnavailable) {
				t.Fatal("upstream timeout did not produce an unavailable audit event")
			}
			report, err = v.Vend(ctx, lease, "test-grant", authorize)
			if !errors.As(err, &unavailable) || unavailable.RetryAfter != 5 || report != nil || calls.Load() != 1 {
				t.Fatalf("backoff retried or relogged the timeout: %+v, %v, %d calls", unavailable, err, calls.Load())
			}
		})
	}
}
