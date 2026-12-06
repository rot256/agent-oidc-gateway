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

func TestRenderText(t *testing.T) {
	templates := []aws.TemplateDescription{{Name: "a", Description: "first"}, {Name: "b"}}
	var b strings.Builder
	aws.RenderIssuedToken(&b, "a", "/aws/creds/a", "", "gwt_x")
	aws.RenderIssuedToken(&b, "a", "/aws/creds/a", "93.184.216.34", "gwt_y")
	aws.RenderCapabilities(&b, templates, func(b *strings.Builder, desc, indent string) {
		if desc != "" {
			b.WriteString(indent + desc + "\n")
		}
	})
	aws.RenderDocsIndex(&b, templates)
	want := "token (aws:assume a, /aws/creds/a; shown once): gwt_x\n" +
		"token (aws:assume a, /aws/creds/a, source_ip 93.184.216.34; shown once): gwt_y\n" +
		"\nAWS role templates:\n  - aws:assume a (docs: aws:a)\n    first\n  - aws:assume b (docs: aws:b)\n" +
		"\n\n## AWS Templates\n\n- `aws:a`\n- `aws:b`"
	if b.String() != want {
		t.Fatalf("got %q\nwant %q", b.String(), want)
	}
	if aws.DocsTopicPrefix != "aws:" {
		t.Fatalf("DocsTopicPrefix = %q", aws.DocsTopicPrefix)
	}
	if got := strings.Join(aws.DocsTopics(templates), ","); got != "aws:a,aws:b" {
		t.Fatalf("DocsTopics = %q", got)
	}
	if _, ok := aws.LookupDocs("A", templates); ok {
		t.Fatal("LookupDocs must match the name exactly")
	}
	if doc, ok := aws.LookupDocs("b", templates); !ok || !strings.HasPrefix(doc, "# AWS template b") {
		t.Fatalf("LookupDocs(b) = %q, %v", doc, ok)
	}
	var empty strings.Builder
	aws.RenderCapabilities(&empty, nil, nil)
	aws.RenderDocsIndex(&empty, nil)
	if empty.Len() != 0 || aws.DocsTopics(nil) != nil {
		t.Fatal("empty templates must write nothing")
	}
	if target := aws.ApproveRow(aws.Target{Template: "a", Resource: "arn"}); target != "a@arn" {
		t.Fatalf("ApproveRow = %q", target)
	}
}

func TestRenderCapabilitiesAndDocsIPLock(t *testing.T) {
	templates := []aws.TemplateDescription{
		{Name: "unlocked"},
		{Name: "static", SourceIPs: []string{"93.184.216.0/24", "2606:2800:220::/48"}},
		{Name: "agent", SourceIPFromAgent: true},
		{Name: "ceiling", SourceIPs: []string{"93.184.216.0/24"}, SourceIPFromAgent: true},
	}
	var b strings.Builder
	aws.RenderCapabilities(&b, templates, func(*strings.Builder, string, string) {})
	want := "\nAWS role templates:\n" +
		"  - aws:assume unlocked (docs: aws:unlocked)\n" +
		"  - aws:assume static (ip-locked: 93.184.216.0/24, 2606:2800:220::/48; docs: aws:static)\n" +
		"  - aws:assume agent (ip-locked, requires source_ip; docs: aws:agent)\n" +
		"  - aws:assume ceiling (ip-locked, requires source_ip within 93.184.216.0/24; docs: aws:ceiling)\n"
	if b.String() != want {
		t.Fatalf("RenderCapabilities:\ngot:  %q\nwant: %q", b.String(), want)
	}

	if doc, ok := aws.LookupDocs("static", templates); !ok || !strings.Contains(doc, "93.184.216.0/24") || !strings.Contains(doc, "aws:ViaAWSService") {
		t.Fatalf("static docs missing IP-lock details: %q", doc)
	}
	if doc, ok := aws.LookupDocs("agent", templates); !ok || !strings.Contains(doc, "source_ip_from_agent") || !strings.Contains(doc, "checkip.amazonaws.com") {
		t.Fatalf("agent docs missing source_ip instructions: %q", doc)
	}
	if doc, ok := aws.LookupDocs("ceiling", templates); !ok || !strings.Contains(doc, "operator ceiling") || !strings.Contains(doc, "93.184.216.0/24") {
		t.Fatalf("ceiling docs missing ceiling details: %q", doc)
	}
}

func TestRenderDocsScopeRegionAndTrustGuidance(t *testing.T) {
	doc := aws.RenderDocs(aws.TemplateDescription{
		Name:           "example-role",
		Description:    "Read-only: s3:GetObject on arn:aws:s3:::example-bucket/*.",
		AllowedRegions: []string{"eu-west-1", "us-east-1"},
		CredentialsURI: "https://gateway.internal:8443/aws/creds/example-role",
	})
	for _, want := range []string{
		"s3:GetObject on arn:aws:s3:::example-bucket/*",
		"Allowed Regions: `eu-west-1`, `us-east-1`",
		"AWS_REGION=eu-west-1 AWS_DEFAULT_REGION=eu-west-1",
		"region = eu-west-1",
		"'https://gateway.internal:8443/aws/creds/example-role'",
		"**`AWS_CA_BUNDLE` does not apply to that fetch**",
		"credential_process = /work/.gw/aws-creds.sh",
		"AWS_SHARED_CREDENTIALS_FILE=/dev/null BOTO_CONFIG=/dev/null",
		"AWS_CREDENTIAL_FILE",
		"AWS_DEFAULT_PROFILE",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
		"assumed-role/<role>/grant-",
		"whose `aws_target` equals exactly the target you requested",
		"the gateway does not show the underlying policy",
	} {
		if !strings.Contains(doc, want) {
			t.Errorf("docs missing %q:\n%s", want, doc)
		}
	}
	for _, unwanted := range []string{"{{", "<region>", "AWS_CONTAINER_CREDENTIALS_FULL_URI=https", "SSL_CERT_FILE"} {
		if strings.Contains(doc, unwanted) {
			t.Errorf("docs contain %q:\n%s", unwanted, doc)
		}
	}

	bare := aws.RenderDocs(aws.TemplateDescription{Name: "bare"})
	for _, want := range []string{
		"https://<agent-origin>/aws/creds/bare",
		"adds no Region restriction of its own",
		"The operator has not described what this template may do",
		"AWS_REGION=<region> AWS_DEFAULT_REGION=<region>",
	} {
		if !strings.Contains(bare, want) {
			t.Errorf("bare template docs missing %q:\n%s", want, bare)
		}
	}
}

// A configured Region that is not a Region identifier must never reach shell source.
func TestRenderDocsIgnoresMalformedRegion(t *testing.T) {
	for _, region := range []string{"us east 1", "us-east-1'; id; '", "$(id)", "us-east-1\n", "US-EAST-1", "", "east"} {
		doc := aws.RenderDocs(aws.TemplateDescription{Name: "t", AllowedRegions: []string{region}})
		if !strings.Contains(doc, "AWS_REGION=<region> AWS_DEFAULT_REGION=<region>") || !strings.Contains(doc, "region = <region>") {
			t.Errorf("region %q was copied into shell commands:\n%s", region, doc)
		}
	}
	for _, region := range []string{"us-east-1", "eu-central-1", "ap-southeast-2", "us-gov-west-1", "cn-north-1", "us-iso-east-1"} {
		doc := aws.RenderDocs(aws.TemplateDescription{Name: "t", AllowedRegions: []string{region}})
		if !strings.Contains(doc, "AWS_REGION="+region+" AWS_DEFAULT_REGION="+region) {
			t.Errorf("valid region %q not substituted", region)
		}
	}
}
