package config

import (
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

func TestAWSNativePolicy(t *testing.T) {
	const (
		get   = "aws:s3:GetObject"
		obj   = "arn:aws:s3:::example-logs/reports/today"
		exact = "us-west-2@" + obj
	)
	pair, err := grants.ParsePair(get, exact, nil)
	if err != nil || pair.Target.String() != exact {
		t.Fatalf("parse native pair: %v %v", pair, err)
	}
	for rule, want := range map[string]bool{
		get + " *":         true,
		get + " us-west-2": true,
		get + " *@" + obj:  true,
		get + " " + exact:  true,
		get + " eu-west-1": false,
		get + " *@arn:aws:s3:::example-logs/reports/*":       true,
		get + " us-west-2@arn:aws:s3:::example-logs/other/*": false,
		get + " " + exact + "-other":                         false,
		"aws:s3:PutObject *":                                 false,
	} {
		r, err := ParseCredentialRule(rule)
		if err != nil {
			t.Errorf("%s: %v", rule, err)
			continue
		}
		if r.MatchesPair(pair) != want {
			t.Errorf("%s should match=%v", rule, want)
		}
	}
	for _, raw := range []string{"viewer", "viewer@" + obj, "us-west-2", "us-west-2@arn:aws:s3:::example-logs", exact + "*", exact + "/../file", "us-west-2@arn:aws:iam::111122223333:role/test"} {
		if _, err := grants.ParsePair(get, raw, nil); err == nil {
			t.Errorf("accepted native grant %q", raw)
		}
	}
	for _, perm := range []string{"aws:s3:*", "aws:sts:AssumeRole", "aws:ec2:DescribeInstances", "aws:s3:ListBucket"} {
		if _, err := grants.ParsePair(perm, exact, nil); err == nil {
			t.Errorf("accepted %s for %q", perm, exact)
		}
	}
}
