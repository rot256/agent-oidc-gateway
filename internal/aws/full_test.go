package aws

import (
	"io"
	"testing"
)

func TestFullRoleSelection(t *testing.T) {
	const full = "arn:aws:iam::123456789012:role/baxter-full"
	cfg := Config{RoleARN: executionRole, FullRoleARN: full}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []string{executionRole, "arn:aws:iam::999999999999:role/other", "invalid"} {
		if (Config{RoleARN: executionRole, FullRoleARN: invalid}).Validate() == nil {
			t.Errorf("accepted %q", invalid)
		}
	}
	const route = "ec2/us-east-1/"
	const body = "Action=DescribeImages&Version=2016-11-15"
	req := nativeRequest("POST", route, body)
	if _, err := (Config{RoleARN: executionRole}).ParseCall(req); err == nil {
		t.Fatal("unmodeled action without full role")
	}
	c, err := cfg.ParseCall(nativeRequest("POST", route, body))
	if err != nil || c.Permission != PermFull || c.Target != (Target{}) {
		t.Fatal("expected targetless full grant", err)
	}
	got, err := io.ReadAll(c.request.Body)
	if err != nil || string(got) != body {
		t.Error("original request lost during scope detection")
	}
	c, err = cfg.ParseCall(nativeRequest("POST", route, "Action=DescribeInstances&Version=2016-11-15"))
	if err != nil || c.Permission != "aws:ec2:DescribeInstances" {
		t.Fatal("did not prefer scoped role", err)
	}
	for _, path := range []string{"unknown/us-east-1/", "s3/other.example.com/", "iam/us-east-1/?X-Amz-Signature=x"} {
		if _, err := cfg.ParseCall(nativeRequest("GET", path, "")); err == nil {
			t.Errorf("accepted %s", path)
		}
	}
	if _, err := ProxyPath("sqs", "us-east-1", endpointPrefix+"bedrock-runtime/"); err == nil {
		t.Error("accepted a different signing service")
	}
}
