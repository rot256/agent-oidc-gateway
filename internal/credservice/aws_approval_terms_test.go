package credservice

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"maps"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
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
					pair: grants.Pair{Permission: "github:read", Target: grants.Target{Kind: grants.TargetRepo, Owner: "acme", Repo: "app"}},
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
				"\"github:read\" \"acme/app\" 3600000000000 \"1h\" true\n" +
				"\"sign:commit\" \"\" 3600000000000 \"1h\" true\n",
			want: "f9b2c3667e3040193c08246f3ccc902a904cb4617839ccd6ac623b290c93061d",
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
		"static":   {RoleARN: "arn:aws:iam::123456789012:role/static", SessionPolicy: "{}", SourceIPs: []string{"93.184.216.0/24"}},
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
		{"agent ip-locked aws", []PairInput{{Permission: "aws:assume", Target: "agent", SourceIP: "93.184.216.34"}}},
		{"mixed locked and unlocked", []PairInput{
			{Permission: "sign:commit"},
			{Permission: "aws:assume", Target: "agent", SourceIP: "93.184.216.34"},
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
			Pairs:  []PairInput{{Permission: "aws:assume", Target: "agent-role", SourceIP: "93.184.216.34"}},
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
		if err != nil || len(st1.Tokens) != 1 || st1.Tokens[0].SourceIP != "93.184.216.34" {
			t.Fatalf("access_status 1: %+v, %v", st1, err)
		}

		// Already-covered pair in a mixed request succeeds untouched.
		covered, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: req1.SessionKey,
			Pairs: []PairInput{
				{Permission: "aws:assume", Target: "agent-role", SourceIP: "93.184.216.34"},
			},
		})
		if err != nil || !covered.AlreadyGranted {
			t.Fatalf("already-covered pair should succeed: %+v, %v", covered, err)
		}

		// Second pending request (different IP).
		req2, err := mgr.RequestAccess(ctx, RequestAccessInput{
			Client:     "agent",
			SessionKey: req1.SessionKey,
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "agent-role", SourceIP: "93.184.216.35"}},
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
				{Permission: "aws:assume", Target: "agent-role", SourceIP: "93.184.216.36"},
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
			Pairs:  []PairInput{{Permission: "aws:assume", Target: "agent-role", SourceIP: "93.184.216.34"}},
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
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "agent-role", SourceIP: "93.184.216.35"}},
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
			Pairs:      []PairInput{{Permission: "aws:assume", Target: "agent-role", SourceIP: "93.184.216.36"}},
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

func TestAWSMixedAlreadyCoveredAndRejectedCeilinglessPair(t *testing.T) {
	newTestMgr := func(t *testing.T, extraAuto bool) (*Manager, *bytes.Buffer) {
		t.Helper()
		cfg := testConfig()
		cfg.CredentialGroups = map[string][]string{
			"aws-fixed":  {"aws:assume fixed"},
			"aws-fixed2": {"aws:assume fixed2"},
			"aws-agent":  {"aws:assume agent-only"},
			"aws-human":  {"aws:assume human-role"},
			"sign":       {"sign:commit"},
		}
		signAccess := &config.AccessEntry{Principals: []string{"user:alice"}}
		if extraAuto {
			signAccess = &config.AccessEntry{None: true}
		}
		cfg.Access = map[string]*config.AccessEntry{
			"aws-fixed":  {None: true},
			"aws-fixed2": {None: true},
			"aws-agent":  {None: true},
			"aws-human":  {Principals: []string{"user:alice"}},
			"sign":       signAccess,
		}
		cfg.AWS.Templates = map[string]aws.Template{
			"fixed":      {RoleARN: "arn:aws:iam::123456789012:role/fixed", SessionPolicy: "{}", SourceIPs: []string{"93.184.216.0/24"}},
			"fixed2":     {RoleARN: "arn:aws:iam::123456789012:role/fixed2", SessionPolicy: "{}", SourceIPs: []string{"1.1.1.0/24"}},
			"agent-only": {RoleARN: "arn:aws:iam::123456789012:role/agent-only", SessionPolicy: "{}", SourceIPFromAgent: true},
			"human-role": {RoleARN: "arn:aws:iam::123456789012:role/human-role", SessionPolicy: "{}", SourceIPs: []string{"8.8.8.0/24"}},
		}
		var auditBuf bytes.Buffer
		mgr, err := NewUnlocked(cfg, auditlog.New(&auditBuf, 50))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = mgr.Close() })
		return mgr, &auditBuf
	}

	t.Run("fully rejected new session logs no session_created", func(t *testing.T) {
		mgr, auditBuf := newTestMgr(t, true)
		if _, err := mgr.RequestAccess(context.Background(), RequestAccessInput{
			Client: "agent",
			Pairs:  []PairInput{{Permission: "aws:assume", Target: "agent-only", SourceIP: "93.184.216.34"}},
		}); err == nil {
			t.Fatal("expected ceiling-less auto-approved request to fail")
		}
		if strings.Contains(auditBuf.String(), "session_created") {
			t.Fatalf("fully rejected new-session request logged spurious session_created: %s", auditBuf.String())
		}
	})

	cases := []struct {
		name            string
		signAuto        bool
		extraPair       *PairInput
		wantAlready     bool
		wantImmediate   bool
		wantStatus      RequestState
		wantPairPerm    string
		wantPairTarget  string
		wantAutoCount   int
		wantTokenTarget string
	}{
		{
			name:           "2-pair covered + rejected",
			signAuto:       true,
			wantAlready:    true,
			wantStatus:     RequestApproved,
			wantPairPerm:   "aws:assume",
			wantPairTarget: "fixed",
		},
		{
			name:          "3-pair covered + rejected + auto sign",
			signAuto:      true,
			extraPair:     &PairInput{Permission: "sign:commit"},
			wantImmediate: true,
			wantStatus:    RequestApproved,
			wantPairPerm:  "sign:commit",
			wantAutoCount: 1,
		},
		{
			name:         "3-pair covered + rejected + pending human sign",
			signAuto:     false,
			extraPair:    &PairInput{Permission: "sign:commit"},
			wantStatus:   RequestPending,
			wantPairPerm: "sign:commit",
		},
		{
			name:            "3-pair covered + rejected + auto second aws token",
			signAuto:        true,
			extraPair:       &PairInput{Permission: "aws:assume", Target: "fixed2"},
			wantImmediate:   true,
			wantStatus:      RequestApproved,
			wantPairPerm:    "aws:assume",
			wantPairTarget:  "fixed2",
			wantAutoCount:   1,
			wantTokenTarget: "fixed2",
		},
		{
			name:           "3-pair covered + rejected + pending human aws",
			signAuto:       false,
			extraPair:      &PairInput{Permission: "aws:assume", Target: "human-role"},
			wantStatus:     RequestPending,
			wantPairPerm:   "aws:assume",
			wantPairTarget: "human-role",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			mgr, _ := newTestMgr(t, tc.signAuto)
			ctx := context.Background()

			// Acquire the fixed pair first so it is covered on the mixed request.
			first, err := mgr.RequestAccess(ctx, RequestAccessInput{
				Client: "agent",
				Pairs:  []PairInput{{Permission: "aws:assume", Target: "fixed"}},
			})
			if err != nil || !first.GrantedImmediately || len(first.Tokens) != 1 {
				t.Fatalf("initial fixed grant: %+v, %v", first, err)
			}

			pairs := []PairInput{
				{Permission: "aws:assume", Target: "fixed"},
				{Permission: "aws:assume", Target: "agent-only", SourceIP: "93.184.216.34"},
			}
			if tc.extraPair != nil {
				pairs = append(pairs, *tc.extraPair)
			}

			res, err := mgr.RequestAccess(ctx, RequestAccessInput{
				Client:     "agent",
				SessionKey: first.SessionKey,
				Pairs:      pairs,
			})
			if err != nil {
				t.Fatalf("mixed request returned error: %v", err)
			}
			if res.AlreadyGranted != tc.wantAlready || res.GrantedImmediately != tc.wantImmediate || res.Status != tc.wantStatus {
				t.Fatalf("flags/status mismatch: got already=%v immediate=%v status=%s, want already=%v immediate=%v status=%s (res=%+v)",
					res.AlreadyGranted, res.GrantedImmediately, res.Status, tc.wantAlready, tc.wantImmediate, tc.wantStatus, res)
			}
			if len(res.Pairs) != 1 || res.Pairs[0].Permission != tc.wantPairPerm || res.Pairs[0].Target.AWS.Template != tc.wantPairTarget {
				t.Fatalf("Pairs = %+v, want [%s %s]", res.Pairs, tc.wantPairPerm, tc.wantPairTarget)
			}
			if len(res.AutoGrantedPairs) != tc.wantAutoCount {
				t.Fatalf("AutoGrantedPairs = %+v, want %d", res.AutoGrantedPairs, tc.wantAutoCount)
			}
			if tc.wantTokenTarget != "" {
				if len(res.Tokens) != 1 || res.Tokens[0].AWSTarget != tc.wantTokenTarget {
					t.Fatalf("Tokens = %+v, want new token for %s", res.Tokens, tc.wantTokenTarget)
				}
			} else if len(res.Tokens) != 0 {
				t.Fatalf("unexpected new Tokens = %+v", res.Tokens)
			}
			if len(res.ReusedTokens) != 1 || res.ReusedTokens[0].AWSTarget != "fixed" {
				t.Fatalf("ReusedTokens = %+v, want covered fixed handle", res.ReusedTokens)
			}
			if len(res.Failures) != 1 || res.Failures[0].Pair.Target.AWS.Template != "agent-only" {
				t.Fatalf("Failures = %+v, want single agent-only failure", res.Failures)
			}
		})
	}
}
