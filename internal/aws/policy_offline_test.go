//go:build awsoffline

package aws

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"testing"
)

func TestAWSOfflinePolicyDecisions(t *testing.T) {
	probes := policyProbes(t)
	raw, err := json.Marshal(probes)
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.CommandContext(t.Context(), "node", "testdata/iam-offline/evaluate.mjs")
	cmd.Stdin = bytes.NewReader(raw)
	out, err := cmd.Output()
	if err != nil {
		if e, ok := err.(*exec.ExitError); ok {
			t.Logf("%s", e.Stderr)
		}
		t.Fatalf("run offline evaluator (install dependencies with npm ci --ignore-scripts --prefix internal/aws/testdata/iam-offline): %v", err)
	}
	var got []string
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatal(err)
	}
	if len(got) != len(probes) {
		t.Fatalf("evaluator returned %d results for %d probes", len(got), len(probes))
	}
	for i, probe := range probes {
		t.Run(probe.Name, func(t *testing.T) {
			if got[i] != probe.Want {
				t.Errorf("decision = %s, want %s", got[i], probe.Want)
			}
		})
	}
}
