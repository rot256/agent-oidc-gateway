package credservice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// TestAWSApprovalTermsVectors pins approvalTerms byte-for-byte for unlocked
// AWS pairs, fixed-CIDR IP-locked pairs, agent-reported IP-locked pairs (with
// and without an operator ceiling), and requests mixing locked and unlocked pairs.
func TestAWSApprovalTermsVectors(t *testing.T) {
	tests := []struct {
		name      string
		requestID string
		specs     []pairWithSpec
		preimage  string
		want      string
	}{
		{
			name:      "aws_fixed_cidrs/1h_refresh",
			requestID: "req-1",
			specs: []pairWithSpec{{
				pair:         grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy"}}},
				spec:         pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
				awsSourceIPs: []string{"93.184.216.0/24", "2606:2800:220::/48"},
			}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy\" 3600000000000 \"1h\" true fixed:\"93.184.216.0/24,2606:2800:220::/48\"\n",
			want:     "a092554a6d9be61a7d71a5d21cd200e0f346d58aaca53c9f1387fb9ec6ebd9f8",
		},
		{
			name:      "aws_agent_only_ipv4/1h_refresh",
			requestID: "req-1",
			specs: []pairWithSpec{{
				pair:        grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy"}}},
				spec:        pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
				awsSourceIP: "93.184.216.34",
			}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy\" 3600000000000 \"1h\" true \"93.184.216.34\"\n",
			want:     "6e32ad2027d2df55a9ba852a01bd4ced7712315f96a73c95d9d2cfcff4b78891",
		},
		{
			name:      "aws_agent_with_ceiling/1h_refresh",
			requestID: "req-1",
			specs: []pairWithSpec{{
				pair:         grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy"}}},
				spec:         pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
				awsSourceIP:  "93.184.216.34",
				awsSourceIPs: []string{"93.184.216.0/24", "2606:2800:220::/48"},
			}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy\" 3600000000000 \"1h\" true \"93.184.216.34\" ceiling:\"93.184.216.0/24,2606:2800:220::/48\"\n",
			want:     "08879c5bb4a7de49162efcd453347b40188753affa695d2de5f1cc17be52505c",
		},
		{
			name:      "aws_locked_ipv6_resource/1h_fixed",
			requestID: "req-1",
			specs: []pairWithSpec{{
				pair:        grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy", Resource: "arn:aws:s3:::bucket/key"}}},
				spec:        pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: false},
				awsSourceIP: "2606:2800:220::7",
			}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy@arn:aws:s3:::bucket/key\" 3600000000000 \"1h\" false \"2606:2800:220::7\"\n",
			want:     "47efcc88e4cf20f5e4cc338c10df7fd873ebe15bbe7c29d6987c4521c4cac208",
		},
		{
			name:      "aws_locked_ipv4/never",
			requestID: "req-1",
			specs: []pairWithSpec{{
				pair:        grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy"}}},
				spec:        pairGrantSpec{accessDur: 0, lifetimeLabel: "never", refresh: false},
				awsSourceIP: "93.184.216.34",
			}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy\" 0 \"never\" false \"93.184.216.34\"\n",
			want:     "1e90708f3cdf9f0798a45d2104ba774f3d5f174411cfb77f8ab48cb1d7ea1014",
		},
		{
			name:      "mixed_fixed_agent_and_unlocked",
			requestID: "req-mix",
			specs: []pairWithSpec{
				{
					pair:         grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy"}}},
					spec:         pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
					awsSourceIP:  "93.184.216.34",
					awsSourceIPs: []string{"93.184.216.0/24"},
				},
				{
					pair:        grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy", Resource: "arn:aws:s3:::bucket/key"}}},
					spec:        pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
					awsSourceIP: "2606:2800:220::7",
				},
				{
					pair:         grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "fixed-role"}}},
					spec:         pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
					awsSourceIPs: []string{"1.1.1.0/24", "93.184.216.0/24"},
				},
				{
					pair: grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "read"}}},
					spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
				},
				{
					pair: grants.Pair{Permission: "github:contents:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}},
					spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
				},
				{
					pair: grants.Pair{Permission: "sign:commit", Target: grants.Target{Kind: grants.TargetNone}},
					spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
				},
			},
			preimage: "\"req-mix\"\n" +
				"\"aws:assume\" \"deploy\" 3600000000000 \"1h\" true \"93.184.216.34\" ceiling:\"93.184.216.0/24\"\n" +
				"\"aws:assume\" \"deploy@arn:aws:s3:::bucket/key\" 3600000000000 \"1h\" true \"2606:2800:220::7\"\n" +
				"\"aws:assume\" \"fixed-role\" 3600000000000 \"1h\" true fixed:\"1.1.1.0/24,93.184.216.0/24\"\n" +
				"\"aws:assume\" \"read\" 3600000000000 \"1h\" true\n" +
				"\"github:contents:read\" \"acme/app\" 3600000000000 \"1h\" true\n" +
				"\"sign:commit\" \"\" 3600000000000 \"1h\" true\n",
			want: "eed5511f9ad7120c729e726c20d48122b514ca8b1a047e2370851dc55ac852c3",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sum := sha256.Sum256([]byte(tt.preimage))
			if got := hex.EncodeToString(sum[:]); got != tt.want {
				t.Fatalf("vector inconsistent: sha256(preimage) = %s, want %s", got, tt.want)
			}
			if got := approvalTerms(tt.requestID, tt.specs); got != tt.want {
				t.Fatalf("approvalTerms = %s, want %s", got, tt.want)
			}
		})
	}
}

func TestApprovalRequiresTermsInCore(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{
		"all": {"sign:commit", "aws:assume unlocked", "aws:assume static", "aws:assume agent"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		"all": {Principals: []string{"user:alice"}},
	}
	cfg.AWS.Templates = map[string]aws.Template{
		"unlocked": {RoleARN: "arn:aws:iam::123456789012:role/unlocked", SessionPolicy: "{}", SourceIPFromAgent: new(false)},
		"static":   {RoleARN: "arn:aws:iam::123456789012:role/static", SessionPolicy: "{}", SourceIPs: []string{"93.184.216.0/24"}, SourceIPFromAgent: new(false)},
		"agent":    {RoleARN: "arn:aws:iam::123456789012:role/agent", SessionPolicy: "{}"},
	}
	mgr, _ := reloadTestCore(t, cfg)
	ctx := context.Background()

	cases := []struct {
		name  string
		pairs []PairInput
	}{
		{"unlocked sign", []PairInput{{Permission: "sign:commit"}}},
		{"unlocked aws", []PairInput{{Permission: "aws:assume", Target: "unlocked"}}},
		{"static ip-locked aws", []PairInput{{Permission: "aws:assume", Target: "static"}}},
		{"agent ip-locked aws", []PairInput{{Permission: "aws:assume", Target: "agent", SourceIP: "93.184.216.34"}}},
		{"mixed locked and unlocked", []PairInput{
			{Permission: "sign:commit"},
			{Permission: "aws:assume", Target: "agent", SourceIP: "93.184.216.34"},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := mgr.RequestAccess(ctx, RequestAccessInput{Identity: newTestIdentity(t, mgr), Pairs: tc.pairs})
			if err != nil || req.Status != RequestPending {
				t.Fatalf("RequestAccess: %+v, %v", req, err)
			}
			view, err := mgr.ApprovePageView(ctx, req.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			nonceCtx := WithRequestNonce(ctx, view.RequestNonce)
			// Missing terms context must fail.
			if _, err := mgr.ApproveRequest(nonceCtx, req.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
				t.Fatalf("ApproveRequest without terms = %v, want ErrApprovalTermsChanged", err)
			}
			// Empty terms string must fail.
			if _, err := mgr.ApproveRequest(WithApprovalTerms(nonceCtx, ""), req.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
				t.Fatalf("ApproveRequest with empty terms = %v, want ErrApprovalTermsChanged", err)
			}
			// Matching reviewed terms must succeed.
			if _, err := mgr.ApproveRequest(viewApproveCtx(ctx, view), req.RequestID, "alice", nil); err != nil {
				t.Fatalf("ApproveRequest with reviewed terms = %v", err)
			}
		})
	}
}
