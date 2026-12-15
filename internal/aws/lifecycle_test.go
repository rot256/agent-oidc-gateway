package aws_test

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

type awsTestEnv struct {
	vendor       *aws.Vendor
	lease        *aws.Lease
	audit        *bytes.Buffer
	assume       atomic.Int64
	scope        atomic.Int64
	failAssume   atomic.Bool
	failScope    atomic.Bool
	seconds      atomic.Int64
	start        time.Time
	lastPolicy   atomic.Value
	assumePolicy atomic.Value
}

func newAWSTestEnv(t *testing.T, templates map[string]aws.Template, target string) *awsTestEnv {
	t.Helper()
	e := &awsTestEnv{audit: &bytes.Buffer{}, start: time.Now().UTC().Truncate(time.Second)}
	clock := func() time.Time { return e.start.Add(time.Duration(e.seconds.Load()) * time.Second) }
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		action := r.Form.Get("Action")
		d := 900
		scopingTemplate := r.Form.Get("DurationSeconds") == ""
		if !scopingTemplate {
			fmt.Sscan(r.Form.Get("DurationSeconds"), &d)
		}
		key := "parent"
		var fail bool
		if action == "AssumeRole" {
			e.assume.Add(1)
			e.assumePolicy.Store(r.Form.Get("Policy"))
			fail = e.failAssume.Load()
		} else {
			e.scope.Add(1)
			key = "scoped"
			if !scopingTemplate {
				e.lastPolicy.Store(r.Form.Get("Policy"))
				fail = e.failScope.Load()
			}
		}
		if fail {
			w.Header().Set("Content-Type", "text/xml")
			w.WriteHeader(http.StatusForbidden)
			fmt.Fprint(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>AccessDenied</Code><Message>no</Message></Error><RequestId>x</RequestId></ErrorResponse>`)
			return
		}
		w.Header().Set("Content-Type", "text/xml")
		fmt.Fprintf(w, `<%[1]sResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><%[1]sResult><Credentials><AccessKeyId>%[2]s-ak-%[4]d</AccessKeyId><SecretAccessKey>%[2]s-sk</SecretAccessKey><SessionToken>%[2]s-st</SessionToken><Expiration>%[3]s</Expiration></Credentials></%[1]sResult></%[1]sResponse>`,
			action, key, clock().Add(time.Duration(d)*time.Second).Format(time.RFC3339), e.scope.Load())
	}))
	t.Cleanup(fake.Close)
	cfg := aws.Config{Region: "us-east-1", STSEndpointURL: fake.URL, AccessKeyID: "gw-key", SecretAccessKey: secret.New("gw-secret"), Templates: templates}
	e.lease = aws.NewLease(aws.Target{Template: target}, "")
	e.vendor = aws.NewVendor(cfg, auditlog.New(e.audit, 100), clock)
	return e
}

func (e *awsTestEnv) vend(t *testing.T) (aws.Credentials, error) {
	var out aws.Credentials
	audit, err := e.vendor.Vend(t.Context(), e.lease, "test-grant", func(result *aws.Credentials, _ time.Time) (time.Time, error) {
		if result != nil {
			out = *result
		}
		return e.start.Add(40 * time.Minute), nil
	})
	if audit != nil {
		audit()
	}
	return out, err
}

const testAWSRole = "arn:aws:iam::123456789012:role/fixture"
const testAWSPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","sts:GetScopedCredentials"],"Resource":"*"}]}`

func testTemplates() map[string]aws.Template {
	role := "arn:aws:iam::123456789012:role/"
	return map[string]aws.Template{
		"a": {RoleARN: role + "a", SessionPolicy: testAWSPolicy, SourceIPFromAgent: new(false)},
		"b": {RoleARN: role + "b", SessionPolicy: testAWSPolicy, SourceIPFromAgent: new(false)},
	}
}

// IAM validates complete template documents, including ambiguous or misspelled keys.
func TestAWSTemplatePolicyReachesSTSUnchanged(t *testing.T) {
	for name, raw := range map[string]string{
		"lowercase key":   `{"statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
		"duplicate key":   `{"Statement":[{"Effect":"Deny","Action":"*","Resource":"*"}],"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
		"non-object stmt": `{"Statement":[1,"x"]}`,
		"unknown top key": `{"Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}],"Sttement":[{"Effect":"Deny","Action":"iam:*","Resource":"*"}]}`,
	} {
		t.Run(name, func(t *testing.T) {
			templates := testTemplates()
			templates["a"] = aws.Template{RoleARN: testAWSRole, SessionPolicy: raw, SourceIPFromAgent: new(false)}
			e := newAWSTestEnv(t, templates, "a")
			e.failAssume.Store(true)

			_, err := e.vend(t)
			var unavailable *aws.Unavailable
			if !errors.As(err, &unavailable) || e.assumePolicy.Load() != raw || e.scope.Load() != 0 {
				t.Fatal("Bxtion changed the template or vended credentials after STS rejected it")
			}
		})
	}
}

func TestAWSIssuanceFailureBackoff(t *testing.T) {
	for _, stage := range []string{"assume", "scope"} {
		t.Run(stage, func(t *testing.T) {
			e := newAWSTestEnv(t, testTemplates(), "a")

			failing := &e.failAssume
			if stage == "scope" {
				failing = &e.failScope
			}
			failing.Store(true)
			assertFailure := func(retry int) {
				t.Helper()
				_, err := e.vend(t)
				var unavailable *aws.Unavailable
				if !errors.As(err, &unavailable) || unavailable.RetryAfter != retry {
					t.Fatalf("want issuance failure with %ds retry, got %+v: %v", retry, unavailable, err)
				}
			}
			for range 50 {
				assertFailure(5)
			}
			if calls, warnings := e.assume.Load(), strings.Count(e.audit.String(), "aws_credentials_unavailable"); calls != 1 || warnings != 1 {
				t.Fatalf("got %d AssumeRole calls and %d warnings during the burst", calls, warnings)
			}
			e.seconds.Store(5)
			assertFailure(10)
			failing.Store(false)
			e.seconds.Store(15)
			cached, err := e.vend(t)
			if err != nil || e.assume.Load() != 3 {
				t.Fatal("issuance did not recover when the delay elapsed")
			}
			// A failure during refresh preserves unexpired credentials.
			e.seconds.Store(int64(cached.Expiration.Add(-20*time.Second).Sub(e.start) / time.Second))
			failing.Store(true)
			if got, err := e.vend(t); err != nil || got.AccessKeyID != cached.AccessKeyID || e.assume.Load() != 4 {
				t.Fatal("refresh failure discarded unexpired credentials")
			}
		})
	}
}

func TestAWSFixedSourceIPLockVending(t *testing.T) {
	templates := map[string]aws.Template{
		"locked": {
			RoleARN:           testAWSRole,
			SessionPolicy:     testAWSPolicy,
			SourceIPs:         []string{"93.184.216.0/24", "2606:2800:220::/48"},
			SourceIPFromAgent: new(false),
		},
	}
	e := newAWSTestEnv(t, templates, "locked")

	if _, err := e.vend(t); err != nil {
		t.Fatal(err)
	}
	policy := e.lastPolicy.Load().(string)
	for _, want := range []string{
		`"NotIpAddress":{"aws:SourceIp":["93.184.216.0/24","2606:2800:220::/48"]}`,
		`"Null":{"aws:SourceIp":"true"}`,
		`"BoolIfExists":{"aws:ViaAWSService":"false"}`,
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("vended policy missing %s:\n%s", want, policy)
		}
	}
}
