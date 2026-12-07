package aws_test

import (
	"bytes"
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/aws"
)

type awsTestEnv struct {
	handler      *aws.Handler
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
	t.Setenv("AWS_ENDPOINT_URL_STS", fake.URL)
	cfg := aws.Config{Region: "us-east-1", AccessKeyID: "gw-key", SecretAccessKey: "gw-secret", Templates: templates}
	lease := aws.NewLease(aws.Target{Template: target}, "")
	e.handler = aws.NewHandler(cfg, func(credential, template string) (aws.Authorization, bool) {
		if credential != "test-aws-credential" || template != target {
			return aws.Authorization{}, false
		}
		return aws.Authorization{SessionID: "test-enrollment", GrantID: "test-grant",
			ExpiresAt: e.start.Add(40 * time.Minute), Context: context.Background(), Lease: lease}, true
	}, auditlog.New(e.audit, 100), clock)
	return e
}

func (e *awsTestEnv) get(path string, hdr http.Header) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range hdr {
		req.Header[k] = v
	}
	out := httptest.NewRecorder()
	e.handler.ServeHTTP(out, req)
	return out
}

const testAWSRole = "arn:aws:iam::123456789012:role/fixture"
const testAWSPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`

func testTemplates() map[string]aws.Template {
	role := "arn:aws:iam::123456789012:role/"
	return map[string]aws.Template{
		"a": {RoleARN: role + "a", SessionPolicy: testAWSPolicy},
		"b": {RoleARN: role + "b", SessionPolicy: testAWSPolicy},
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
			templates["a"] = aws.Template{RoleARN: testAWSRole, SessionPolicy: raw}
			e := newAWSTestEnv(t, templates, "a")
			e.failAssume.Store(true)

			out := e.get(aws.Endpoint+"a", http.Header{"Authorization": {"test-aws-credential"}})
			if out.Code != http.StatusServiceUnavailable || e.assumePolicy.Load() != raw || e.scope.Load() != 0 {
				t.Fatal("gateway changed the template or vended credentials after STS rejected it")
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
			get := func() *httptest.ResponseRecorder {
				return e.get(aws.Endpoint+"a", http.Header{"Authorization": {"test-aws-credential"}})
			}
			for range 50 {
				out := get()
				if out.Code != http.StatusServiceUnavailable || out.Header().Get("Retry-After") != "5" {
					t.Fatalf("status %d, Retry-After %q", out.Code, out.Header().Get("Retry-After"))
				}
			}
			if calls, warnings := e.assume.Load(), strings.Count(e.audit.String(), "aws_credentials_unavailable"); calls != 1 || warnings != 1 {
				t.Fatalf("got %d AssumeRole calls and %d warnings during the burst", calls, warnings)
			}
			e.seconds.Store(5)
			if out := get(); out.Code != http.StatusServiceUnavailable || out.Header().Get("Retry-After") != "10" {
				t.Fatal("second consecutive failure did not double the delay")
			}
			failing.Store(false)
			e.seconds.Store(15)
			if out := get(); out.Code != http.StatusOK || e.assume.Load() != 3 {
				t.Fatal("issuance did not recover when the delay elapsed")
			}
			// A failure during refresh preserves unexpired credentials.
			e.seconds.Store(890)
			failing.Store(true)
			if out := get(); out.Code != http.StatusOK || e.assume.Load() != 4 {
				t.Fatal("refresh failure discarded unexpired credentials")
			}
		})
	}
}

func TestAWSSourceIPLockVendingAndForwardingHeadersIgnored(t *testing.T) {
	templates := map[string]aws.Template{
		"locked": {
			RoleARN:       testAWSRole,
			SessionPolicy: testAWSPolicy,
			SourceIPs:     []string{"93.184.216.0/24", "2606:2800:220::/48"},
		},
	}
	e := newAWSTestEnv(t, templates, "locked")

	// Forwarding headers must never alter or widen the enforced CIDRs.
	hdr := http.Header{
		"Authorization":   {"test-aws-credential"},
		"X-Forwarded-For": {"1.1.1.99"},
		"X-Real-IP":       {"1.1.1.99"},
		"Forwarded":       {"for=1.1.1.99"},
	}
	if out := e.get(aws.Endpoint+"locked", hdr); out.Code != http.StatusOK {
		t.Fatalf("vend locked template: %d %s", out.Code, out.Body)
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
	if strings.Contains(policy, "1.1.1.99") {
		t.Fatalf("forwarding header leaked into policy: %s", policy)
	}
}
