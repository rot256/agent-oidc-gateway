package credservice

import (
	"context"
	"errors"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
)

func TestApprovalRequiresTermsInCore(t *testing.T) {
	cfg := testConfig()
	cfg.CredentialGroups = map[string][]string{
		"all": {"sign:commit", "aws:ec2:DescribeInstances us-east-1"},
	}
	cfg.Access = map[string]*config.AccessEntry{
		"all": {Principals: []string{"user:alice"}},
	}
	cfg.AWS.RoleARN = "arn:aws:iam::123456789012:role/reader"
	mgr, _ := reloadTestCore(t, cfg)
	ctx := context.Background()

	cases := []struct {
		name  string
		pairs []PairInput
	}{
		{"sign", []PairInput{{Permission: "sign:commit"}}},
		{"regional AWS", []PairInput{{Permission: "aws:ec2:DescribeInstances", Target: "us-east-1"}}},
		{"signing and AWS", []PairInput{
			{Permission: "sign:commit"},
			{Permission: "aws:ec2:DescribeInstances", Target: "us-east-1"},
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
