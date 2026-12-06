package credservice

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/aws"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// TestAWSApprovalTermsVectors pins approvalTerms byte-for-byte for unlocked
// AWS pairs, agent-reported IP-locked pairs, and requests mixing locked and
// unlocked pairs.
func TestAWSApprovalTermsVectors(t *testing.T) {
	tests := []struct {
		name      string
		requestID string
		specs     []pairWithSpec
		preimage  string
		want      string
	}{
		{
			name:      "aws_unlocked/1h_refresh",
			requestID: "req-1",
			specs: []pairWithSpec{{
				pair: grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy"}}},
				spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
			}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy\" 3600000000000 \"1h\" true\n",
			want:     "f844b8d33301f7d8abff8126192f7aaf9c1b3c9f5dbd83c12849363e635c60d6",
		},
		{
			name:      "aws_locked_ipv4/1h_refresh",
			requestID: "req-1",
			specs: []pairWithSpec{{
				pair:        grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy"}}},
				spec:        pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
				awsSourceIP: "203.0.113.7",
			}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy\" 3600000000000 \"1h\" true \"203.0.113.7\"\n",
			want:     "7c36be1d20a27ed2994468d601bed774a97210431cc39ea286f585cc3b089d22",
		},
		{
			name:      "aws_locked_ipv6_resource/1h_fixed",
			requestID: "req-1",
			specs: []pairWithSpec{{
				pair:        grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy", Resource: "arn:aws:s3:::bucket/key"}}},
				spec:        pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: false},
				awsSourceIP: "2001:db8::7",
			}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy@arn:aws:s3:::bucket/key\" 3600000000000 \"1h\" false \"2001:db8::7\"\n",
			want:     "908f24347e0360c188b9d2cf79c64649a3de69658d5a8c20835b7e16c9e330ff",
		},
		{
			name:      "aws_locked_ipv4/never",
			requestID: "req-1",
			specs: []pairWithSpec{{
				pair:        grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy"}}},
				spec:        pairGrantSpec{accessDur: 0, lifetimeLabel: "never", refresh: false},
				awsSourceIP: "203.0.113.7",
			}},
			preimage: "\"req-1\"\n\"aws:assume\" \"deploy\" 0 \"never\" false \"203.0.113.7\"\n",
			want:     "03ba4ff6c7711d5123e0424ff70db420a9dcb5abc602d72396c0b8249689ee83",
		},
		{
			name:      "mixed_locked_and_unlocked",
			requestID: "req-mix",
			specs: []pairWithSpec{
				{
					pair:        grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy"}}},
					spec:        pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
					awsSourceIP: "203.0.113.7",
				},
				{
					pair:        grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "deploy", Resource: "arn:aws:s3:::bucket/key"}}},
					spec:        pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
					awsSourceIP: "2001:db8::7",
				},
				{
					pair: grants.Pair{Permission: "aws:assume", Target: grants.Target{Kind: grants.TargetAWS, AWS: aws.Target{Template: "read"}}},
					spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
				},
				{
					pair: grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}},
					spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
				},
				{
					pair: grants.Pair{Permission: "sign:commit", Target: grants.Target{Kind: grants.TargetNone}},
					spec: pairGrantSpec{accessDur: time.Hour, lifetimeLabel: "1h", refresh: true},
				},
			},
			preimage: "\"req-mix\"\n" +
				"\"aws:assume\" \"deploy\" 3600000000000 \"1h\" true \"203.0.113.7\"\n" +
				"\"aws:assume\" \"deploy@arn:aws:s3:::bucket/key\" 3600000000000 \"1h\" true \"2001:db8::7\"\n" +
				"\"aws:assume\" \"read\" 3600000000000 \"1h\" true\n" +
				"\"github:read\" \"acme/app\" 3600000000000 \"1h\" true\n" +
				"\"sign:commit\" \"\" 3600000000000 \"1h\" true\n",
			want: "0010682a1c39418b585fa043c20736612244b1126d554f035b38b5fc2f0e1083",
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
		"unlocked": {RoleARN: "arn:aws:iam::123456789012:role/unlocked", SessionPolicy: "{}"},
		"static":   {RoleARN: "arn:aws:iam::123456789012:role/static", SessionPolicy: "{}", SourceIPs: []string{"203.0.113.0/24"}},
		"agent":    {RoleARN: "arn:aws:iam::123456789012:role/agent", SessionPolicy: "{}", SourceIPFromAgent: true},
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
		{"agent ip-locked aws", []PairInput{{Permission: "aws:assume", Target: "agent", SourceIP: "203.0.113.7"}}},
		{"mixed locked and unlocked", []PairInput{
			{Permission: "sign:commit"},
			{Permission: "aws:assume", Target: "agent", SourceIP: "203.0.113.7"},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req, err := mgr.RequestAccess(ctx, RequestAccessInput{Client: "agent", Pairs: tc.pairs})
			if err != nil || req.Status != RequestPending {
				t.Fatalf("RequestAccess: %+v, %v", req, err)
			}
			// Missing terms context must fail.
			if _, err := mgr.ApproveRequest(ctx, req.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
				t.Fatalf("ApproveRequest without terms = %v, want ErrApprovalTermsChanged", err)
			}
			// Empty terms string must fail.
			if _, err := mgr.ApproveRequest(WithApprovalTerms(ctx, ""), req.RequestID, "alice", nil); !errors.Is(err, ErrApprovalTermsChanged) {
				t.Fatalf("ApproveRequest with empty terms = %v, want ErrApprovalTermsChanged", err)
			}
			// Matching reviewed terms must succeed.
			view, err := mgr.ApprovePageView(ctx, req.RequestID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := mgr.ApproveRequest(WithApprovalTerms(ctx, view.Terms), req.RequestID, "alice", nil); err != nil {
				t.Fatalf("ApproveRequest with reviewed terms = %v", err)
			}
		})
	}
}

func TestAWSAgentSourceIPNoCeilingPerPathACLReload(t *testing.T) {
	baseCfg := func() *config.Config {
		cfg := testConfig()
		cfg.CredentialGroups = map[string][]string{
			"auto-other": {"sign:commit"},
			"aws-auto":   {"aws:assume agent-role"},
			"aws-alice":  {"aws:assume agent-role"},
			"aws-bob":    {"aws:assume agent-role"},
		}
		cfg.Access = map[string]*config.AccessEntry{
			"auto-other": {None: true},
			"aws-auto":   {None: true},
			"aws-alice":  {Principals: []string{"user:alice"}},
			"aws-bob":    {Principals: []string{"user:bob"}},
		}
		cfg.AWS.Templates = map[string]aws.Template{
			"agent-role": {
				RoleARN:           "arn:aws:iam::123456789012:role/agent-role",
				SessionPolicy:     "{}",
				SourceIPFromAgent: true,
			},
		}
		return cfg
	}

	t.Run("outcome 1: ACL-only reload leaves only none", func(t *testing.T) {
		cfg := baseCfg()
		mgr, core := reloadTestCore(t, cfg)
		ctx := context.Background()

		// Despite aws-auto (access: none), the pair drops the automatic path and goes pending for human review.
		req1, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client: "agent",
			Pairs:  []PairInput{{Permission: "aws:assume", Target: "agent-role", SourceIP: "203.0.113.7"}},
		})
		if err != nil || req1.Status != RequestPending {
			t.Fatalf("expected pending human approval, got %+v, %v", req1, err)
		}
		// Unlisted signed-in user "charlie" cannot match the ceiling-less access: none rule.
		if mgr.CanApprovePair("charlie", nil, req1.Pairs[0]) {
			t.Fatal("charlie matched ceiling-less access: none rule")
		}
		view1, err := mgr.ApprovePageView(ctx, req1.RequestID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := mgr.ApproveRequest(WithApprovalTerms(ctx, view1.Terms), req1.RequestID, "alice", nil); err != nil {
			t.Fatalf("alice approve: %v", err)
		}
		st1, err := mgr.AccessStatus(ctx, AccessStatusInput{Client: "agent", SessionKey: req1.SessionKey, RequestID: req1.RequestID})
		if err != nil || len(st1.Tokens) != 1 || st1.Tokens[0].SourceIP != "203.0.113.7" {
			t.Fatalf("access_status 1: %+v, %v", st1, err)
		}

		// Already-covered pair in a mixed request succeeds untouched.
		covered, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: req1.SessionKey,
			Pairs: []PairInput{
				{Permission: "aws:assume", Target: "agent-role", SourceIP: "203.0.113.7"},
			},
		})
		if err != nil || !covered.AlreadyGranted {
			t.Fatalf("already-covered pair should succeed: %+v, %v", covered, err)
		}

		// Second pending request (different IP).
		req2, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: req1.SessionKey,
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "agent-role", SourceIP: "203.0.113.8"}},
		})
		if err != nil || req2.Status != RequestPending {
			t.Fatalf("second pending request: %+v, %v", req2, err)
		}

		// ACL-only reload: remove both human paths, leaving only aws-auto (access: none).
		next := *cfg
		next.Access = maps.Clone(cfg.Access)
		delete(next.Access, "aws-alice")
		delete(next.Access, "aws-bob")
		if err := mgr.applyConfig(core, &next, nil); err != nil {
			t.Fatal(err)
		}

		// Pending request becomes terminal, and alice's existing human-approved grant is revoked.
		st2, err := mgr.AccessStatus(ctx, AccessStatusInput{Client: "agent", SessionKey: req1.SessionKey, RequestID: req2.RequestID})
		if err != nil || st2.Status != RequestExpired {
			t.Fatalf("pending request not terminal after removing human paths: %+v, %v", st2, err)
		}
		if _, ok := core.authorizeAWSTokenFor(core.awsCredentials, st1.Tokens[0].Token, "agent-role"); ok {
			t.Fatal("existing human-approved grant survived when only ceiling-less none path remained")
		}

		// Mixed request with unrelated auto-approved pair: unrelated pair succeeds and only the affected pair fails.
		mixed, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client: "agent",
			Pairs: []PairInput{
				{Permission: "sign:commit"},
				{Permission: "aws:assume", Target: "agent-role", SourceIP: "203.0.113.9"},
			},
		})
		if err != nil || !mixed.GrantedImmediately || len(mixed.AutoGrantedPairs) != 1 || mixed.AutoGrantedPairs[0].Permission != "sign:commit" || len(mixed.Failures) != 1 {
			t.Fatalf("mixed request should grant unrelated pair and fail only affected pair: %+v, %v", mixed, err)
		}
	})

	t.Run("outcome 2: ACL-only reload keeps one human path alongside none", func(t *testing.T) {
		cfg := baseCfg()
		mgr, core := reloadTestCore(t, cfg)
		ctx := context.Background()

		// Alice and Bob each approve a grant; a third request stays pending.
		reqAlice, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client: "agent",
			Pairs:  []PairInput{{Permission: "aws:assume", Target: "agent-role", SourceIP: "203.0.113.7"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		viewAlice, _ := mgr.ApprovePageView(ctx, reqAlice.RequestID)
		if _, err := mgr.ApproveRequest(WithApprovalTerms(ctx, viewAlice.Terms), reqAlice.RequestID, "alice", nil); err != nil {
			t.Fatal(err)
		}
		stAlice, _ := mgr.AccessStatus(ctx, AccessStatusInput{Client: "agent", SessionKey: reqAlice.SessionKey, RequestID: reqAlice.RequestID})

		reqBob, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: reqAlice.SessionKey,
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "agent-role", SourceIP: "203.0.113.8"}},
		})
		if err != nil {
			t.Fatal(err)
		}
		viewBob, _ := mgr.ApprovePageView(ctx, reqBob.RequestID)
		if _, err := mgr.ApproveRequest(WithApprovalTerms(ctx, viewBob.Terms), reqBob.RequestID, "bob", nil); err != nil {
			t.Fatal(err)
		}
		stBob, _ := mgr.AccessStatus(ctx, AccessStatusInput{Client: "agent", SessionKey: reqAlice.SessionKey, RequestID: reqBob.RequestID})

		reqPending, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: reqAlice.SessionKey,
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "agent-role", SourceIP: "203.0.113.9"}},
		})
		if err != nil {
			t.Fatal(err)
		}

		// ACL-only reload: remove bob's path, leaving aws-auto (none) + aws-alice (user:alice).
		next := *cfg
		next.Access = maps.Clone(cfg.Access)
		delete(next.Access, "aws-bob")
		if err := mgr.applyConfig(core, &next, nil); err != nil {
			t.Fatal(err)
		}

		// Alice's grant survives; Bob's is revoked.
		if _, ok := core.authorizeAWSTokenFor(core.awsCredentials, stAlice.Tokens[0].Token, "agent-role"); !ok {
			t.Fatal("alice's grant was revoked despite remaining human path")
		}
		if _, ok := core.authorizeAWSTokenFor(core.awsCredentials, stBob.Tokens[0].Token, "agent-role"); ok {
			t.Fatal("bob's grant survived via ceiling-less none path")
		}

		// Pending request stays viable for alice ONLY (bob and charlie are rejected).
		viewPend, err := mgr.ApprovePageView(ctx, reqPending.RequestID)
		if err != nil || viewPend.State != RequestPending {
			t.Fatalf("pending request should remain pending: %+v, %v", viewPend, err)
		}
		if _, err := mgr.ApproveRequest(WithApprovalTerms(ctx, viewPend.Terms), reqPending.RequestID, "bob", nil); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("bob approved via ceiling-less none path: %v", err)
		}
		if _, err := mgr.ApproveRequest(WithApprovalTerms(ctx, viewPend.Terms), reqPending.RequestID, "charlie", nil); !errors.Is(err, ErrNotAuthorized) {
			t.Fatalf("charlie approved via ceiling-less none path: %v", err)
		}
		if _, err := mgr.ApproveRequest(WithApprovalTerms(ctx, viewPend.Terms), reqPending.RequestID, "alice", nil); err != nil {
			t.Fatalf("alice could not approve with remaining human path: %v", err)
		}
	})
}
