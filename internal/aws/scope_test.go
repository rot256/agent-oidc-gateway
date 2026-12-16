package aws_test

import (
	"fmt"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	stsfake "github.com/rot256/agent-oidc-gateway/internal/testfixture/sts"
)

func TestAWSTemplateDurationBounds(t *testing.T) {
	tests := []struct {
		name  string
		scope *int64
		max   int
		valid bool
	}{
		{name: "defaults", valid: true},
		{name: "negative scope", scope: new(int64(-1))},
		{name: "explicit zero scope", scope: new(int64(0))},
		{name: "short scope", scope: new(int64(59))},
		{name: "minimum scope", scope: new(int64(60)), max: 900, valid: true},
		{name: "no configured scope cap", scope: new(int64(math.MaxInt64)), max: 43200, valid: true},
		{name: "short AssumeRole maximum", max: 899},
		{name: "long AssumeRole maximum", max: 43201},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			templates := testTemplates()
			template := templates["a"]
			template.ScopeSeconds, template.MaxDurationSeconds = tt.scope, tt.max
			templates["a"] = template
			if err := (aws.Config{Templates: templates}).Validate(); (err == nil) != tt.valid {
				t.Fatalf("Validate() = %v, want valid=%v", err, tt.valid)
			}
		})
	}
}

func TestAWSPolicyCutoffAndCredentialExpiration(t *testing.T) {
	tests := []struct {
		name                      string
		scope                     *int64
		templateMax               int
		grant, cutoff, parentLife time.Duration
	}{
		{name: "default", grant: time.Hour, cutoff: 5 * time.Minute, parentLife: 15 * time.Minute},
		{name: "minimum", scope: new(int64(60)), grant: time.Hour, cutoff: time.Minute, parentLife: 15 * time.Minute},
		{name: "two hours", scope: new(int64(7200)), templateMax: 7200, grant: 3 * time.Hour, cutoff: 2 * time.Hour, parentLife: 2 * time.Hour},
		{name: "grant expires first", scope: new(int64(7200)), templateMax: 7200, grant: 2 * time.Minute, cutoff: 2 * time.Minute, parentLife: 15 * time.Minute},
		{name: "STS expires first", scope: new(int64(7200)), templateMax: 1800, grant: 3 * time.Hour, cutoff: 2 * time.Hour, parentLife: 30 * time.Minute},
		{name: "scope larger than time.Duration", scope: new(int64(math.MaxInt64)), templateMax: 7200, grant: 3 * time.Hour, cutoff: 3 * time.Hour, parentLife: 2 * time.Hour},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			start := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
			clock := func() time.Time { return start }
			calls := make(chan stsfake.Call, 3)
			vendor := scopeTestVendor(t, clock, tt.scope, tt.templateMax, calls)
			lease := aws.NewLease(aws.Target{Template: "a"}, "")
			out := vendScopeTest(t, vendor, lease, start.Add(tt.grant), start.Add(tt.cutoff))
			wantExpiry := start.Add(min(tt.cutoff, tt.parentLife) - 6*time.Second)
			if !out.Expiration.Equal(wantExpiry) {
				t.Fatalf("credential_process expiration = %s, want %s", out.Expiration, wantExpiry)
			}
			assertScopeCalls(t, calls, tt.parentLife, start.Add(tt.cutoff))
		})
	}
}

func TestAWSRefreshBeforeScopeCutoffReusesLease(t *testing.T) {
	for _, union := range []bool{false, true} {
		t.Run(fmt.Sprintf("union=%v", union), func(t *testing.T) {
			start := time.Date(2026, 12, 15, 0, 0, 0, 0, time.UTC)
			var elapsed atomic.Int64
			clock := func() time.Time { return start.Add(time.Duration(elapsed.Load())) }
			calls := make(chan stsfake.Call, 12)
			vendor := scopeTestVendor(t, clock, new(int64(120)), 0, calls)
			first := aws.NewLease(aws.Target{Template: "a", Resource: "arn:aws:s3:::fixture/one"}, "")
			lease := first
			if union {
				second := aws.NewLease(aws.Target{Template: "a", Resource: "arn:aws:s3:::fixture/two"}, "")
				var err error
				lease, err = vendor.NewUnionLease([]*aws.Lease{first, second}, []string{"gr_one", "gr_two"})
				if err != nil {
					t.Fatal(err)
				}
			}
			deadline := start.Add(time.Hour)
			cutoff := start.Add(2 * time.Minute)
			original := vendScopeTest(t, vendor, lease, deadline, cutoff)
			assertScopeCalls(t, calls, 15*time.Minute, cutoff)

			elapsed.Store(int64(original.Expiration.Add(-32 * time.Second).Sub(start)))
			cached := vendScopeTest(t, vendor, lease, deadline, cutoff)
			if cached.AccessKeyID != original.AccessKeyID || len(calls) != 0 {
				t.Fatal("lease reissued credentials before the refresh window")
			}

			elapsed.Store(int64(original.Expiration.Add(-29 * time.Second).Sub(start)))
			nextCutoff := clock().Add(2 * time.Minute)
			refreshed := vendScopeTest(t, vendor, lease, deadline, nextCutoff)
			if refreshed.AccessKeyID == original.AccessKeyID || !refreshed.Expiration.After(original.Expiration) {
				t.Fatal("lease did not refresh before expiration")
			}
			assertScopeCalls(t, calls, 15*time.Minute, nextCutoff)
			for range 5 {
				cached := vendScopeTest(t, vendor, lease, deadline, nextCutoff)
				if cached.AccessKeyID != refreshed.AccessKeyID || len(calls) != 0 {
					t.Fatal("refreshed lease issued credentials again in the same window")
				}
			}
		})
	}
}

func scopeTestVendor(t *testing.T, clock func() time.Time, scope *int64, duration int, calls chan<- stsfake.Call) *aws.Vendor {
	t.Helper()
	server := stsfake.NewServer(t, clock, func(_ *http.Request, call stsfake.Call) bool {
		select {
		case calls <- call:
		default:
			t.Error("unexpected extra STS call")
		}
		return true
	})
	templates := testTemplates()
	template := templates["a"]
	template.ScopeSeconds, template.MaxDurationSeconds = scope, duration
	templates["a"] = template
	cfg := aws.Config{
		Region: "us-east-1", AccessKeyID: "test-key",
		SecretAccessKey: secret.New("test-secret"), Templates: templates,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.STSEndpointURL = server.URL
	return aws.NewVendor(cfg, nil, clock)
}

func vendScopeTest(t *testing.T, vendor *aws.Vendor, lease *aws.Lease, deadline, cutoff time.Time) aws.Credentials {
	t.Helper()
	var got aws.Credentials
	_, err := vendor.Vend(t.Context(), lease, "gr_scope", func(result *aws.Credentials, policyEnd time.Time) (time.Time, error) {
		if result != nil {
			if !policyEnd.Equal(cutoff) {
				t.Fatalf("policy cutoff = %s, want %s", policyEnd, cutoff)
			}
			got = *result
		}
		return deadline, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func assertScopeCalls(t *testing.T, calls <-chan stsfake.Call, parentLife time.Duration, cutoff time.Time) {
	t.Helper()
	if len(calls) != 3 {
		t.Fatalf("STS calls = %d, want one AssumeRole and two scope-down calls", len(calls))
	}
	parent, base, grant := <-calls, <-calls, <-calls
	if parent.Form.Get("Action") != "AssumeRole" ||
		parent.Form.Get("DurationSeconds") != fmt.Sprint(int(parentLife/time.Second)) ||
		base.Form.Get("Action") != "GetScopedCredentials" || base.Form.Has("DurationSeconds") ||
		grant.Form.Get("Action") != "GetScopedCredentials" {
		t.Fatal("unexpected STS issuance chain")
	}
	want := `"DateGreaterThanEquals":{"aws:CurrentTime":["` + cutoff.Format(time.RFC3339) + `"]}`
	if !strings.Contains(grant.Form.Get("Policy"), want) {
		t.Fatalf("STS grant policy missing %s", want)
	}
}
