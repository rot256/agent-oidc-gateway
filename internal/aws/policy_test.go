package aws

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

// grant-controlled target strings cannot carry IAM wildcards, policy
// variables, or JSON metacharacters into the generated policy.
func TestTargetRejectsWildcardsAndInjection(t *testing.T) {
	for _, bad := range []string{
		"t@arn:aws:s3:::bucket/*", "t@arn:aws:s3:::bucket/?", "t@arn:aws:s3:::${aws:username}",
		"t@arn:aws:s3:::b\"],\"Effect\":\"Allow", "t@arn:aws:s3:::b\n", "t@*", "t@", "T", "t@arn:aws:s3:::b c",
		"t@arn:aws:s3:::b\\u002a", "*", "t@arn:aws:s3:*:123456789012:x", "t@arn:aws:*:::x",
	} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q) accepted", bad)
		}
	}
}

// the delivered (child) policy always carries explicit denies, even
// when the template allows everything through NotAction or "*".
func TestGrantPolicyDenies(t *testing.T) {
	tmpl := Template{
		SessionPolicy:  `{"Version":"2012-10-17","Statement":{"Effect":"Allow","NotAction":"s3:DeleteObject","Resource":"*"}}`,
		AllowedRegions: []string{"eu-west-1"},
	}
	target := Target{Template: "t", Resource: "arn:aws:s3:::bucket/key"}
	exp := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	child := grantPolicy(tmpl, target, exp)
	var doc struct{ Statement []map[string]any }
	if err := json.Unmarshal([]byte(child), &doc); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`{"Effect":"Deny","Action":"sts:*","Resource":"*"}`,
		`{"Effect":"Deny","Action":"*","NotResource":"arn:aws:s3:::bucket/key"}`,
		`"StringNotEquals":{"aws:RequestedRegion":["eu-west-1"]}`,
		`"DateGreaterThanEquals":{"aws:CurrentTime":["2030-01-02T03:04:05Z"]}`,
	} {
		if !strings.Contains(child, want) {
			t.Errorf("child policy lacks %s\n%s", want, child)
		}
	}
}
