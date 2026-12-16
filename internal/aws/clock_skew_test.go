package aws_test

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

func TestAWSClockSkew(t *testing.T) {
	t.Run("Baxter behind AWS vends short grants and refreshes within a longer grant", func(t *testing.T) {
		for _, skew := range []time.Duration{7 * time.Second, 30 * time.Second, 2 * time.Minute} {
			t.Run(skew.String(), func(t *testing.T) {
				start := time.Now().UTC().Truncate(time.Second)
				var elapsed atomic.Int64
				gwClock := func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
				stsClock := func() time.Time { return gwClock().Add(skew) }

				srv := stsfake.NewServer(t, stsClock, func(_ *http.Request, _ stsfake.Call) bool { return true })
				var audit bytes.Buffer
				cfg := aws.Config{
					Region:          "us-east-1",
					STSEndpointURL:  srv.URL,
					AccessKeyID:     "gw-key",
					SecretAccessKey: secret.New("gw-secret"),
					Templates: map[string]aws.Template{
						"a": {RoleARN: testAWSRole, SessionPolicy: testAWSPolicy, SourceIPFromAgent: new(false)},
					},
				}
				vendor := aws.NewVendor(cfg, auditlog.New(&audit, 100), gwClock)

				// 1. Vend with the default scope window on a 10m grant.
				shortLease := aws.NewLease(aws.Target{Template: "a"}, "")
				shortDeadline := start.Add(10 * time.Minute)
				var got aws.Credentials
				auditFn, err := vendor.Vend(t.Context(), shortLease, "gr_"+strings.Repeat("1", 64), func(c *aws.Credentials, _ time.Time) (time.Time, error) {
					if c != nil {
						got = *c
					}
					return shortDeadline, nil
				})
				if auditFn != nil {
					auditFn()
				}
				if err != nil {
					t.Fatalf("10m grant with skew %v failed: %v", skew, err)
				}
				if got.Expiration.After(shortDeadline) || !stsClock().Before(got.Expiration) {
					t.Fatalf("10m grant expiration %s outside (%s, %s]", got.Expiration, stsClock(), shortDeadline)
				}

				// 2. 40m grant: initial vend plus refresh in its last 10 minutes.
				longLease := aws.NewLease(aws.Target{Template: "a"}, "")
				longDeadline := start.Add(40 * time.Minute)
				var first aws.Credentials
				if _, err := vendor.Vend(t.Context(), longLease, "gr_"+strings.Repeat("2", 64), func(c *aws.Credentials, _ time.Time) (time.Time, error) {
					if c != nil {
						first = *c
					}
					return longDeadline, nil
				}); err != nil {
					t.Fatalf("40m grant initial vend with skew %v failed: %v", skew, err)
				}
				if !stsClock().Before(first.Expiration) {
					t.Fatalf("initial 40m credential already expired in AWS time: %s <= %s", first.Expiration, stsClock())
				}

				// Advance into the last 10 minutes of the 40m grant.
				elapsed.Store(int64(30 * time.Minute))
				var last10 aws.Credentials
				if _, err := vendor.Vend(t.Context(), longLease, "gr_"+strings.Repeat("2", 64), func(c *aws.Credentials, _ time.Time) (time.Time, error) {
					if c != nil {
						last10 = *c
					}
					return longDeadline, nil
				}); err != nil {
					t.Fatalf("40m grant last-10m vend with skew %v failed: %v", skew, err)
				}
				if last10.Expiration.After(longDeadline) || !stsClock().Before(last10.Expiration) {
					t.Fatalf("last-10m expiration %s outside (%s, %s]", last10.Expiration, stsClock(), longDeadline)
				}
			})
		}
	})

	t.Run("cached credential is not served after AWS expiration", func(t *testing.T) {
		start := time.Now().UTC().Truncate(time.Second)
		skew := 45 * time.Second
		var elapsed atomic.Int64
		gwClock := func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
		stsClock := func() time.Time { return gwClock().Add(skew) }

		srv := stsfake.NewServer(t, stsClock, func(_ *http.Request, _ stsfake.Call) bool { return true })
		cfg := aws.Config{
			Region:          "us-east-1",
			STSEndpointURL:  srv.URL,
			AccessKeyID:     "gw-key",
			SecretAccessKey: secret.New("gw-secret"),
			Templates: map[string]aws.Template{
				"a": {RoleARN: testAWSRole, SessionPolicy: testAWSPolicy, SourceIPFromAgent: new(false)},
			},
		}
		vendor := aws.NewVendor(cfg, nil, gwClock)
		lease := aws.NewLease(aws.Target{Template: "a"}, "")
		deadline := start.Add(40 * time.Minute)

		var first aws.Credentials
		if _, err := vendor.Vend(t.Context(), lease, "gr_"+strings.Repeat("3", 64), func(c *aws.Credentials, _ time.Time) (time.Time, error) {
			if c != nil {
				first = *c
			}
			return deadline, nil
		}); err != nil {
			t.Fatal(err)
		}

		// Move local clock to 5 seconds past AWS expiry (still 40s before
		// Expiration in Baxter's slow local clock).
		elapsed.Store(int64(first.Expiration.Sub(start) - skew + 5*time.Second))
		var second aws.Credentials
		if _, err := vendor.Vend(t.Context(), lease, "gr_"+strings.Repeat("3", 64), func(c *aws.Credentials, _ time.Time) (time.Time, error) {
			if c != nil {
				second = *c
			}
			return deadline, nil
		}); err != nil {
			t.Fatalf("refresh after AWS-time expiry failed: %v", err)
		}
		if second.AccessKeyID == first.AccessKeyID || !stsClock().Before(second.Expiration) {
			t.Fatalf("served stale credential after AWS expiry: first=%s second=%s awsNow=%s", first.AccessKeyID, second.AccessKeyID, stsClock())
		}
	})

	t.Run("Baxter ahead of AWS vends safely", func(t *testing.T) {
		start := time.Now().UTC().Truncate(time.Second)
		skew := -15 * time.Second
		gwClock := func() time.Time { return start }
		stsClock := func() time.Time { return gwClock().Add(skew) }

		srv := stsfake.NewServer(t, stsClock, func(_ *http.Request, _ stsfake.Call) bool { return true })
		cfg := aws.Config{
			Region:          "us-east-1",
			STSEndpointURL:  srv.URL,
			AccessKeyID:     "gw-key",
			SecretAccessKey: secret.New("gw-secret"),
			Templates: map[string]aws.Template{
				"a": {RoleARN: testAWSRole, SessionPolicy: testAWSPolicy, SourceIPFromAgent: new(false)},
			},
		}
		vendor := aws.NewVendor(cfg, nil, gwClock)
		lease := aws.NewLease(aws.Target{Template: "a"}, "")
		deadline := start.Add(10 * time.Minute)
		var got aws.Credentials
		if _, err := vendor.Vend(t.Context(), lease, "gr_"+strings.Repeat("4", 64), func(c *aws.Credentials, _ time.Time) (time.Time, error) {
			if c != nil {
				got = *c
			}
			return deadline, nil
		}); err != nil {
			t.Fatalf("negative skew vend failed: %v", err)
		}
		if got.Expiration.After(deadline) || !gwClock().Before(got.Expiration) {
			t.Fatalf("negative skew expiration %s outside (%s, %s]", got.Expiration, gwClock(), deadline)
		}
		// AWS validity duration must never exceed the remaining Baxter grant.
		if awsValidity, grantRemaining := got.Expiration.Sub(stsClock()), deadline.Sub(gwClock()); awsValidity > grantRemaining {
			t.Fatalf("AWS validity %s exceeds remaining Baxter grant %s", awsValidity, grantRemaining)
		}
	})

	t.Run("fractional skew never serves expired cached credential", func(t *testing.T) {
		start := time.Now().UTC().Truncate(time.Second)
		skew := 7800 * time.Millisecond
		var elapsed atomic.Int64
		gwClock := func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
		stsClock := func() time.Time { return gwClock().Add(skew) }

		srv := stsfake.NewServer(t, stsClock, func(_ *http.Request, _ stsfake.Call) bool { return true })
		cfg := aws.Config{
			Region:          "us-east-1",
			STSEndpointURL:  srv.URL,
			AccessKeyID:     "gw-key",
			SecretAccessKey: secret.New("gw-secret"),
			Templates: map[string]aws.Template{
				"a": {RoleARN: testAWSRole, SessionPolicy: testAWSPolicy, SourceIPFromAgent: new(false)},
			},
		}
		vendor := aws.NewVendor(cfg, nil, gwClock)
		lease := aws.NewLease(aws.Target{Template: "a"}, "")
		deadline := start.Add(10 * time.Minute)
		vend := func() (aws.Credentials, error) {
			var got aws.Credentials
			_, err := vendor.Vend(t.Context(), lease, "gr_"+strings.Repeat("6", 64), func(c *aws.Credentials, _ time.Time) (time.Time, error) {
				if c != nil {
					got = *c
				}
				return deadline, nil
			})
			return got, err
		}
		first, err := vend()
		if err != nil {
			t.Fatalf("initial vend failed: %v", err)
		}
		// Advance to 200ms after STS expired the credential.
		elapsed.Store(int64(first.Expiration.Sub(start) - skew + 200*time.Millisecond))
		second, err := vend()
		if err == nil && !stsClock().Before(second.Expiration) {
			t.Fatalf("served credential %s past STS expiration with %s skew", stsClock().Sub(second.Expiration), skew)
		}
	})

	t.Run("AssumeRole latency is not mistaken for clock skew", func(t *testing.T) {
		start := time.Now().UTC().Truncate(time.Second)
		var elapsed atomic.Int64
		gwClock := func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
		stsClock := func() time.Time { return gwClock() }

		srv := stsfake.NewServer(t, stsClock, func(_ *http.Request, c stsfake.Call) bool {
			if c.Form.Get("Action") == "AssumeRole" {
				elapsed.Add(int64(4 * time.Second))
			}
			return true
		})
		cfg := aws.Config{
			Region:          "us-east-1",
			STSEndpointURL:  srv.URL,
			AccessKeyID:     "gw-key",
			SecretAccessKey: secret.New("gw-secret"),
			Templates: map[string]aws.Template{
				"a": {RoleARN: testAWSRole, SessionPolicy: testAWSPolicy, SourceIPFromAgent: new(false)},
			},
		}
		vendor := aws.NewVendor(cfg, nil, gwClock)
		lease := aws.NewLease(aws.Target{Template: "a"}, "")
		deadline := start.Add(12 * time.Second)
		var got aws.Credentials
		if _, err := vendor.Vend(t.Context(), lease, "gr_"+strings.Repeat("7", 64), func(c *aws.Credentials, _ time.Time) (time.Time, error) {
			if c != nil {
				got = *c
			}
			return deadline, nil
		}); err != nil {
			t.Fatalf("4s AssumeRole latency with 12s grant failed: %v", err)
		}
		if got.Expiration.After(deadline) || !stsClock().Before(got.Expiration) {
			t.Fatalf("unexpected expiration %s (now=%s deadline=%s)", got.Expiration, stsClock(), deadline)
		}
	})

	t.Run("unmeetable clock skew returns ErrClockSkew without 502 backoff", func(t *testing.T) {
		start := time.Now().UTC().Truncate(time.Second)
		skew := 2 * time.Minute
		gwClock := func() time.Time { return start }
		stsClock := func() time.Time { return gwClock().Add(skew) }

		srv := stsfake.NewServer(t, stsClock, func(_ *http.Request, _ stsfake.Call) bool { return true })
		var audit bytes.Buffer
		cfg := aws.Config{
			Region:          "us-east-1",
			STSEndpointURL:  srv.URL,
			AccessKeyID:     "gw-key",
			SecretAccessKey: secret.New("gw-secret"),
			Templates: map[string]aws.Template{
				"a": {RoleARN: testAWSRole, SessionPolicy: testAWSPolicy, SourceIPFromAgent: new(false)},
			},
		}
		vendor := aws.NewVendor(cfg, auditlog.New(&audit, 100), gwClock)
		lease := aws.NewLease(aws.Target{Template: "a"}, "")
		// Grant has 1m left in Baxter time, but AWS clock is 2m ahead, so
		// aws:CurrentTime is already past the grant deadline.
		deadline := start.Add(time.Minute)

		auditFn, err := vendor.Vend(t.Context(), lease, "gr_"+strings.Repeat("5", 64), func(_ *aws.Credentials, _ time.Time) (time.Time, error) {
			return deadline, nil
		})
		if auditFn != nil {
			auditFn()
		}
		if !errors.Is(err, aws.ErrClockSkew) || !errors.Is(err, aws.ErrGrantExpiring) {
			t.Fatalf("got err=%v, want ErrClockSkew/ErrGrantExpiring", err)
		}
		var unavailable *aws.Unavailable
		if errors.As(err, &unavailable) {
			t.Fatalf("unmeetable clock skew should not return Unavailable 502: %v", err)
		}
		if !strings.Contains(audit.String(), `"stage":"clock_skew"`) {
			t.Fatalf("audit log missing clock_skew stage:\n%s", audit.String())
		}
	})
}
