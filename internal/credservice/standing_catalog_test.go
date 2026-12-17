package credservice

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
)

// Every permission in the catalog has an explicit standing decision, so a
// new permission cannot become standing access by default: adding one makes
// this test fail until it is classified in grants and listed here.
func TestStandingCatalogDecided(t *testing.T) {
	want := map[string]grants.StandingClass{
		"github:full":                       grants.StandingAllowed,
		"github:contents:read":              grants.StandingAllowed,
		"github:contents:write":             grants.StandingAllowed,
		"github:pull-requests:read":         grants.StandingAllowed,
		"github:pull-requests:write":        grants.StandingAllowed,
		"github:issues:read":                grants.StandingAllowed,
		"github:issues:write":               grants.StandingAllowed,
		"github:actions:read":               grants.StandingAllowed,
		"github:actions:write":              grants.StandingAllowed,
		"github:projects:read":              grants.StandingAllowed,
		"github:projects:write":             grants.StandingAllowed,
		"sign:commit":                       grants.StandingAllowed,
		"sign:tag":                          grants.StandingAllowed,
		"token:use":                         grants.StandingAllowed,
		"token:raw":                         grants.StandingAllowed,
		"ssh:<box>:<account>":               grants.StandingAllowed,
		"hcloud:read":                       grants.StandingAllowed,
		"hcloud:write":                      grants.StandingAllowed,
		"hcloud:dangerous":                  grants.StandingAllowed,
		"hcloud:dns":                        grants.StandingAllowed,
		"hetzner:storage:read":              grants.StandingAllowed,
		"hetzner:storage:write":             grants.StandingAllowed,
		"hetzner:storage:dangerous":         grants.StandingAllowed,
		"aws:ec2:DescribeAvailabilityZones": grants.StandingAllowed,
		"aws:ec2:DescribeInstances":         grants.StandingAllowed,
		"aws:ec2:DescribeRegions":           grants.StandingAllowed,
		"aws:ec2:DescribeSecurityGroups":    grants.StandingAllowed,
		"aws:ec2:DescribeSubnets":           grants.StandingAllowed,
		"aws:ec2:DescribeVolumes":           grants.StandingAllowed,
		"aws:ec2:DescribeVpcs":              grants.StandingAllowed,
		"aws:s3:AbortMultipartUpload":       grants.StandingAllowed,
		"aws:s3:DeleteObject":               grants.StandingAllowed,
		"aws:s3:GetBucketLocation":          grants.StandingAllowed,
		"aws:s3:GetObject":                  grants.StandingAllowed,
		"aws:s3:ListAllMyBuckets":           grants.StandingAllowed,
		"aws:s3:ListBucket":                 grants.StandingAllowed,
		"aws:s3:PutObject":                  grants.StandingAllowed,
		"aws:sts:GetCallerIdentity":         grants.StandingAllowed,

		"aws:full":                               grants.StandingAllowed,
		"aws:iam:PassRole":                       grants.StandingAllowed,
		"aws:lambda:CreateAlias":                 grants.StandingAllowed,
		"aws:lambda:CreateEventSourceMapping":    grants.StandingAllowed,
		"aws:lambda:CreateFunction":              grants.StandingAllowed,
		"aws:lambda:DeleteAlias":                 grants.StandingAllowed,
		"aws:lambda:DeleteEventSourceMapping":    grants.StandingAllowed,
		"aws:lambda:DeleteFunction":              grants.StandingAllowed,
		"aws:lambda:GetAlias":                    grants.StandingAllowed,
		"aws:lambda:GetEventSourceMapping":       grants.StandingAllowed,
		"aws:lambda:GetFunction":                 grants.StandingAllowed,
		"aws:lambda:GetFunctionConfiguration":    grants.StandingAllowed,
		"aws:lambda:InvokeFunction":              grants.StandingAllowed,
		"aws:lambda:ListAliases":                 grants.StandingAllowed,
		"aws:lambda:ListEventSourceMappings":     grants.StandingAllowed,
		"aws:lambda:ListFunctions":               grants.StandingAllowed,
		"aws:lambda:ListTags":                    grants.StandingAllowed,
		"aws:lambda:ListVersionsByFunction":      grants.StandingAllowed,
		"aws:lambda:PublishVersion":              grants.StandingAllowed,
		"aws:lambda:TagResource":                 grants.StandingAllowed,
		"aws:lambda:UntagResource":               grants.StandingAllowed,
		"aws:lambda:UpdateAlias":                 grants.StandingAllowed,
		"aws:lambda:UpdateEventSourceMapping":    grants.StandingAllowed,
		"aws:lambda:UpdateFunctionCode":          grants.StandingAllowed,
		"aws:lambda:UpdateFunctionConfiguration": grants.StandingAllowed,
		"aws:sqs:AddPermission":                  grants.StandingAllowed,
		"aws:sqs:ChangeMessageVisibility":        grants.StandingAllowed,
		"aws:sqs:CreateQueue":                    grants.StandingAllowed,
		"aws:sqs:DeleteMessage":                  grants.StandingAllowed,
		"aws:sqs:DeleteQueue":                    grants.StandingAllowed,
		"aws:sqs:GetQueueAttributes":             grants.StandingAllowed,
		"aws:sqs:GetQueueUrl":                    grants.StandingAllowed,
		"aws:sqs:ListDeadLetterSourceQueues":     grants.StandingAllowed,
		"aws:sqs:ListQueueTags":                  grants.StandingAllowed,
		"aws:sqs:ListQueues":                     grants.StandingAllowed,
		"aws:sqs:PurgeQueue":                     grants.StandingAllowed,
		"aws:sqs:ReceiveMessage":                 grants.StandingAllowed,
		"aws:sqs:RemovePermission":               grants.StandingAllowed,
		"aws:sqs:SendMessage":                    grants.StandingAllowed,
		"aws:sqs:SetQueueAttributes":             grants.StandingAllowed,
		"aws:sqs:TagQueue":                       grants.StandingAllowed,
		"aws:sqs:UntagQueue":                     grants.StandingAllowed,

		"gateway:logs":        grants.StandingInstantOnly,
		"token:redeem":        grants.StandingInstantOnly,
		"token:delete":        grants.StandingInstantOnly,
		"cloudflare:dns-edit": grants.StandingAllowed,
	}
	cf := &cloudflare.Capability{Scopes: []cloudflare.ScopeInfo{{Name: "dns-edit"}}}
	seen := map[string]bool{}
	for _, row := range PermissionCapabilities(true, cf) {
		seen[row.Permission] = true
		got := grants.ClassifyStanding(row.Permission)
		if got == grants.StandingUndecided {
			t.Errorf("%s has no standing decision: classify it in grants.ClassifyStanding", row.Permission)
			continue
		}
		w, ok := want[row.Permission]
		if !ok {
			t.Errorf("%s is classified %v but not listed in this test", row.Permission, got)
			continue
		}
		if got != w {
			t.Errorf("%s: standing class %v, want %v", row.Permission, got, w)
		}
	}
	for perm := range want {
		if !seen[perm] {
			t.Errorf("%s is listed here but not in the permission catalog", perm)
		}
	}
}

// Every permission in the catalog must populate structured TargetKind /
// TargetSyntax fields so clients render `bx caps` without parsing TargetFormat.
func TestPermissionCatalogStructuredTargets(t *testing.T) {
	cf := &cloudflare.Capability{Scopes: []cloudflare.ScopeInfo{{Name: "dns-edit"}}}
	for _, row := range PermissionCapabilities(true, cf) {
		switch row.TargetKind {
		case grantval.CapabilityTargetKindNone:
			if row.TargetSyntax != "" {
				t.Errorf("%s: TargetKind=none must have empty TargetSyntax, got %q", row.Permission, row.TargetSyntax)
			}
		case grantval.CapabilityTargetKindRequired:
			if row.TargetSyntax == "" {
				t.Errorf("%s: TargetKind=required must set TargetSyntax", row.Permission)
			}
			if strings.Contains(row.TargetNote, "e.g.") {
				t.Errorf("%s: TargetNote %q must not embed prose examples (use TargetExamples)", row.Permission, row.TargetNote)
			}
		default:
			t.Errorf("%s: unexpected TargetKind %q", row.Permission, row.TargetKind)
		}
	}
}
