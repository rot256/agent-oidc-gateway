//go:build awsoffline

package aws

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"testing"
	"time"
)

func TestAWSOfflinePolicyDecisions(t *testing.T) {
	probes := policyProbes(t)
	got := evaluateOffline(t, probes)
	for i, probe := range probes {
		t.Run(probe.Name, func(t *testing.T) {
			if got[i] != probe.Want {
				t.Errorf("decision = %s, want %s", got[i], probe.Want)
			}
		})
	}
}

type policyProbe struct {
	Name, Base, Grant, Action, Resource, Want string
	Context                                   map[string]string
}

// Exercise the generated session policy as a ceiling over a role that can
// read and write both objects. Change one dimension at a time.
func policyProbes(t *testing.T) []policyProbe {
	t.Helper()
	const (
		object = "arn:aws:s3:::example-bucket/report.txt"
		region = "us-west-2"
		action = "s3:GetObject"
		allow  = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":["s3:GetObject","s3:PutObject"],"Resource":"*"}]}`
	)
	until := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	before := until.Add(-time.Second)
	lease := NewSigningLease("gr_report", "aws:"+action, Target{Region: region, Resource: object})
	probe := func(name, operation, resource, area string, now time.Time, want string) policyProbe {
		return policyProbe{Name: name, Base: allow, Grant: lease.policy(until), Action: operation, Resource: resource, Want: want,
			Context: map[string]string{"aws:RequestedRegion": area, "aws:CurrentTime": now.Format(time.RFC3339)}}
	}
	return []policyProbe{
		probe("allowed", action, object, region, before, "allowed"),
		probe("different action", "s3:PutObject", object, region, before, "explicitDeny"),
		probe("different object", action, object+".bak", region, before, "explicitDeny"),
		probe("different region", action, object, "us-east-1", before, "explicitDeny"),
		probe("expiry boundary", action, object, region, until, "explicitDeny"),
	}
}

func evaluateOffline(t *testing.T, probes []policyProbe) []string {
	t.Helper()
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
	return got
}
