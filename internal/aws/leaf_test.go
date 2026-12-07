package aws_test

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
)

func TestParseGrantTargetCatalogTemplates(t *testing.T) {
	const target = "example-role@arn:aws:s3:::example-bucket"
	if _, err := aws.ParseGrantTarget(target, nil); err != nil {
		t.Fatalf("nil set (syntax only): %v", err)
	}
	if _, err := aws.ParseGrantTarget(target, map[string]struct{}{}); err == nil || err.Error() != `unknown AWS template "example-role"` {
		t.Fatalf("empty set: %v", err)
	}
	got, err := aws.ParseGrantTarget(target, aws.CatalogTemplates(aws.Config{Templates: map[string]aws.Template{"example-role": {}}}))
	if err != nil || got.String() != target || got.Endpoint() != "/aws/creds/example-role" {
		t.Fatalf("configured set: %+v %v", got, err)
	}
	if _, err := aws.ParseGrantTarget("Bad", nil); err == nil || strings.Contains(err.Error(), "unknown AWS template") {
		t.Fatalf("parse error: %v", err)
	}
	if set := aws.CatalogTemplates(aws.Config{}); set == nil || len(set) != 0 {
		t.Fatalf("CatalogTemplates of empty config = %#v, want empty non-nil", set)
	}
}

func TestMatchesTarget(t *testing.T) {
	scoped := aws.Target{Template: "example-role", Resource: "arn:aws:s3:::example-bucket"}
	if !aws.MatchesTarget("example-role", scoped) || !aws.MatchesTarget("example-role", aws.Target{Template: "example-role"}) {
		t.Fatal("unscoped rule should match its template")
	}
	if aws.MatchesTarget("example-role@arn:aws:s3:::other-bucket", scoped) || aws.MatchesTarget("", scoped) {
		t.Fatal("rule matched a different resource or an empty rule target")
	}
	if aws.ValidateRule("") == nil || aws.ValidateRule("example-role") != nil {
		t.Fatal("ValidateRule")
	}
}

func TestApproveRow(t *testing.T) {
	if target := aws.ApproveRow(aws.Target{Template: "a", Resource: "arn"}); target != "a@arn" {
		t.Fatalf("ApproveRow = %q", target)
	}
}
