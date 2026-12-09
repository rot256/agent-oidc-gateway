package aws

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

const (
	unionReadResource  = "arn:aws:s3:::example-bucket/report.txt"
	unionWriteResource = "arn:aws:s3:::example-bucket/upload.txt"
	unionIP            = "93.184.216.34"
)

var unionTestIDs = []string{"gr_read", "gr_write"}

func unionFixture() (Config, []*Lease) {
	template := Template{
		RoleARN: "arn:aws:iam::123456789012:role/fixture", ExternalID: "fixture",
		SourceIPFromAgent: new(true), AllowedRegions: []string{"us-east-1"},
		SessionPolicy: `{"Version":"2012-10-17","Statement":[
			{"Effect":"Allow","Action":["s3:GetObject","s3:DeleteObject"],"Resource":"arn:aws:s3:::example-bucket/report.*"},
			{"Effect":"Allow","Action":"s3:PutObject","Resource":"arn:aws:s3:::example-bucket/upload.*"},
			{"Effect":"Deny","Action":"s3:DeleteObject","Resource":"*","Condition":{"Bool":{"aws:SecureTransport":"false"}}},
			{"Effect":"Allow","Action":"sts:GetScopedCredentials","Resource":"*","Condition":{"NumericLessThanEqualsIfExists":{"sts:DurationSeconds":"900"}}}]}`,
	}
	return Config{Templates: map[string]Template{"objects": template}}, []*Lease{
		NewLease(Target{Template: "objects", Resource: unionReadResource}, unionIP),
		NewLease(Target{Template: "objects", Resource: unionWriteResource}, unionIP),
	}
}

func TestUnionPolicyStructure(t *testing.T) {
	cfg, members := unionFixture()
	vendor := NewVendor(cfg, nil, time.Now)
	lease, err := vendor.NewUnionLease(members, unionTestIDs)
	if err != nil {
		t.Fatal(err)
	}
	end := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	if lease.union.template.SessionPolicy != cfg.Templates["objects"].SessionPolicy {
		t.Fatal("union changed the template policy, including STS issuance conditions")
	}
	policy := lease.union.policy(end)
	for _, want := range []string{
		`"Effect":"Deny","Action":"sts:*","Resource":"*"`,
		`"Effect":"Deny","Action":"*","NotResource":["` + unionReadResource + `","` + unionWriteResource + `"]`,
		`"DateGreaterThanEquals":{"aws:CurrentTime":["2030-01-02T03:04:05Z"]}`,
		`"StringNotEquals":{"aws:RequestedRegion":["us-east-1"]}`,
		`"NotIpAddress":{"aws:SourceIp":["93.184.216.34/32"]}`,
		`"Null":{"aws:SourceIp":"true"}`,
	} {
		if !strings.Contains(policy, want) {
			t.Errorf("missing %s in %s", want, policy)
		}
	}
	members[1] = NewLease(Target{Template: "objects"}, unionIP)
	whole, err := vendor.NewUnionLease(members, unionTestIDs)
	if err != nil {
		t.Fatal(err)
	}
	if got, want := whole.union.policy(end), grantPolicy(lease.union.template, members[1].Target, end, lease.union.sourceIPs); got != want {
		t.Fatalf("whole-template union = %s, want %s", got, want)
	}
}

func TestUnionReportsSTSPackedPolicyLimitAfterCachedExpiry(t *testing.T) {
	var calls atomic.Int32
	sts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`<ErrorResponse><Error><Code>PackedPolicyTooLarge</Code><Message>private STS error</Message></Error></ErrorResponse>`))
	}))
	defer sts.Close()
	cfg, members := unionFixture()
	cfg.Region, cfg.STSEndpointURL, cfg.AccessKeyID, cfg.SecretAccessKey = "us-east-1", sts.URL, "test-issuer", secret.New("test-secret")
	now := time.Now().UTC().Truncate(time.Second)
	vendor := NewVendor(cfg, nil, func() time.Time { return now })
	lease, err := vendor.NewUnionLease(members, unionTestIDs)
	if err != nil {
		t.Fatal(err)
	}
	lease.cached = Credentials{AccessKeyID: "cached-key", Expiration: now.Add(time.Second)}
	lease.policyEnd = now.Add(time.Minute)
	var published []string
	vend := func() error {
		_, err := vendor.Vend(t.Context(), lease, "gr_union-test", func(result *Credentials, _ time.Time) (time.Time, error) {
			if result != nil {
				published = append(published, result.AccessKeyID)
			}
			return now.Add(time.Minute), nil
		})
		return err
	}
	if err := vend(); err != nil || len(published) != 1 || published[0] != "cached-key" {
		t.Fatalf("failed refresh dropped usable cache: %v, %v", err, published)
	}
	now = now.Add(2 * time.Second)
	var unavailable *Unavailable
	if err := vend(); !errors.Is(err, ErrUnionPolicySize) || !errors.As(err, &unavailable) ||
		unavailable.RetryAfter != 3 || len(published) != 1 || calls.Load() != 1 {
		t.Fatalf("expired cache lost packed-size failure during backoff: err=%v published=%v calls=%d", err, published, calls.Load())
	}
}
