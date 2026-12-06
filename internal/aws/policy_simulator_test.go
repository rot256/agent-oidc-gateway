//go:build awslive

package aws

import (
	"context"
	"os"
	"testing"
	"time"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/smithy-go/logging"
)

func liveAWSConfig(t *testing.T, ctx context.Context, flag string) sdk.Config {
	t.Helper()
	if os.Getenv(flag) != "1" {
		t.Skipf("set %s=1 to contact real AWS", flag)
	}
	// Do not accidentally report a pass against a developer's local emulator.
	t.Setenv("AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "true")
	cfg, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithLogger(logging.Nop{}), awsconfig.WithClientLogMode(0))
	if err != nil {
		t.Fatalf("load AWS SDK configuration: %s", awsLiveError(err))
	}
	if cfg.Region == "" {
		t.Fatal("set AWS_REGION to a region in the test account's partition")
	}
	return cfg
}

func TestAWSLivePolicySimulator(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 90*time.Second)
	defer cancel()
	client := iam.NewFromConfig(liveAWSConfig(t, ctx, "GATEWAY_AWS_LIVE_SIMULATOR"))
	for _, probe := range policyProbes(t) {
		// IAM documents missing simulator inputs as implicit denies; that
		// diagnostic is not evidence that a production Null/IfExists matched.
		// The offline matrix and live VPC endpoint probe test omission.
		if probe.NeedsNetworkContext && (probe.Context["aws:SourceIp"] == "" || probe.Context["aws:ViaAWSService"] == "") {
			continue
		}
		t.Run(probe.Name, func(t *testing.T) {
			ctxTypes := []struct {
				key  string
				kind types.ContextKeyTypeEnum
			}{
				{"aws:SourceIp", types.ContextKeyTypeEnumIp},
				{"aws:ViaAWSService", types.ContextKeyTypeEnumBoolean},
				{"aws:CurrentTime", types.ContextKeyTypeEnumDate},
				{"aws:RequestedRegion", types.ContextKeyTypeEnumString},
			}
			entries := make([]types.ContextEntry, 0, len(ctxTypes))
			for _, entry := range ctxTypes {
				if value, ok := probe.Context[entry.key]; ok {
					entries = append(entries, types.ContextEntry{
						ContextKeyName: sdk.String(entry.key), ContextKeyType: entry.kind,
						ContextKeyValues: []string{value},
					})
				}
			}
			// PolicyInputList alone unions identity allows. Model the grant as
			// one boundary so it can restrict, but cannot extend, the template.
			result, err := client.SimulateCustomPolicy(ctx, &iam.SimulateCustomPolicyInput{
				PolicyInputList: []string{probe.Base}, PermissionsBoundaryPolicyInputList: []string{probe.Grant},
				ActionNames: []string{probe.Action}, ResourceArns: []string{probe.Resource}, ContextEntries: entries,
			})
			if err != nil {
				t.Fatalf("SimulateCustomPolicy: %s", awsLiveError(err))
			}
			if len(result.EvaluationResults) != 1 || result.IsTruncated {
				t.Fatalf("expected one complete evaluation, got %d (truncated=%v)", len(result.EvaluationResults), result.IsTruncated)
			}
			got := result.EvaluationResults[0]
			decision := "unknown"
			switch got.EvalDecision {
			case types.PolicyEvaluationDecisionTypeAllowed, types.PolicyEvaluationDecisionTypeExplicitDeny, types.PolicyEvaluationDecisionTypeImplicitDeny:
				decision = string(got.EvalDecision)
			}
			if decision != probe.Want || len(got.MissingContextValues) != 0 {
				t.Fatalf("decision = %s, want %s (%d missing context keys)", decision, probe.Want, len(got.MissingContextValues))
			}
		})
	}
}
