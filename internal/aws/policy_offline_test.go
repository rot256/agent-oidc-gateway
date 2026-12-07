//go:build awsoffline

package aws

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os/exec"
	"slices"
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

func TestAWSOfflineUnionMatchesMembers(t *testing.T) {
	cfg, members := unionFixture()
	lease, err := NewVendor(cfg, nil, time.Now).NewUnionLease(members, unionTestIDs)
	if err != nil {
		t.Fatal(err)
	}
	plan := lease.union
	end := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	memberEnds := []time.Time{end, end.Add(time.Minute)}
	objects := []string{unionReadResource, unionWriteResource, simSibling}
	actions := []struct {
		name      string
		resources []string
	}{
		{"s3:GetObject", objects},
		{"s3:PutObject", objects},
		{"s3:DeleteObject", objects},
		{"s3:ListBucket", []string{"arn:aws:s3:::example-bucket"}},
		{"sts:AssumeRole", []string{simRole}},
	}
	regions := []string{"us-east-1", "eu-west-1", "us-west-2", ""}
	var probes []policyProbe
	var allowedBeforeDeadline []bool
	for _, action := range actions {
		for _, resource := range action.resources {
			for _, region := range regions {
				for _, network := range []struct{ ip, via, tls string }{
					{unionIP, "", "true"},
					{unionIP, "false", "false"},
					{"93.184.216.35", "false", "true"},
					{"", "false", "true"},
					{"", "true", "true"},
				} {
					for _, now := range []time.Time{end.Add(-time.Second), end, end.Add(time.Second)} {
						ctx := map[string]string{"aws:CurrentTime": now.Format(time.RFC3339), "aws:SecureTransport": network.tls}
						for k, v := range map[string]string{
							"aws:RequestedRegion": region, "aws:SourceIp": network.ip, "aws:ViaAWSService": network.via,
						} {
							if v != "" {
								ctx[k] = v
							}
						}
						probe := policyProbe{
							Name:   fmt.Sprintf("%s %s region=%q network=%+v time=%s", action.name, resource, region, network, now),
							Action: action.name, Resource: resource, Context: ctx,
						}
						probe.Base, probe.Grant = plan.template.SessionPolicy, plan.policy(end)
						probes = append(probes, probe)
						for i, member := range members {
							template := cfg.Templates[member.Target.Template]
							cidrs, err := template.EffectiveSourceCIDRs(member.SourceIP)
							if err != nil {
								t.Fatal(err)
							}
							probe.Base, probe.Grant = template.SessionPolicy, grantPolicy(template, member.Target, memberEnds[i], cidrs)
							probes = append(probes, probe)
						}
						allowedBeforeDeadline = append(allowedBeforeDeadline, now.Before(end))
					}
				}
			}
		}
	}
	got := evaluateOffline(t, probes)
	allowed := make(map[string]bool)
	stride := len(members) + 1
	for i, before := range allowedBeforeDeadline {
		offset := i * stride
		memberAllowed := slices.Contains(got[offset+1:offset+stride], "allowed")
		unionAllowed := got[offset] == "allowed"
		if unionAllowed != (before && memberAllowed) {
			t.Errorf("%s: union = %s, members = %v", probes[offset].Name, got[offset], got[offset+1:offset+stride])
		}
		if unionAllowed {
			allowed[probes[offset].Action] = true
		}
	}
	for _, action := range actions[:3] {
		if !allowed[action.name] {
			t.Errorf("no allowed request exercised %s", action.name)
		}
	}
}

func TestAWSOfflineUnionCopyObject(t *testing.T) {
	cfg, members := unionFixture()
	lease, err := NewVendor(cfg, nil, time.Now).NewUnionLease(members, unionTestIDs)
	if err != nil {
		t.Fatal(err)
	}
	plan := lease.union
	end := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	base := policyProbe{
		Base: plan.template.SessionPolicy,
		Context: map[string]string{
			"aws:CurrentTime":     end.Add(-time.Second).Format(time.RFC3339),
			"aws:RequestedRegion": "us-east-1", "aws:SourceIp": unionIP,
		},
	}
	policies := []string{plan.policy(end)}
	for _, member := range members {
		policies = append(policies, grantPolicy(plan.template, member.Target, end, plan.sourceIPs))
	}
	objects := []string{unionReadResource, unionWriteResource, simSibling}
	var probes []policyProbe
	for _, source := range objects {
		for _, destination := range objects {
			for _, policy := range policies {
				get, put := base, base
				get.Grant, put.Grant = policy, policy
				get.Action, get.Resource = "s3:GetObject", source
				put.Action, put.Resource = "s3:PutObject", destination
				get.Name, put.Name = "copy source "+source, "copy destination "+destination
				probes = append(probes, get, put)
			}
		}
	}
	// CopyObject requires both the read of the source and the write to the
	// destination. The simulator evaluates those two IAM checks separately.
	got := evaluateOffline(t, probes)
	for i, source := range objects {
		for j, destination := range objects {
			offset := (i*len(objects) + j) * 2 * len(policies)
			for k, name := range []string{"union", "source grant", "destination grant"} {
				get, put := got[offset+k*2], got[offset+k*2+1]
				wantGet := source == unionReadResource && k != 2
				wantPut := destination == unionWriteResource && k != 1
				if (get == "allowed") != wantGet || (put == "allowed") != wantPut {
					t.Errorf("%s copying %s to %s: get=%s put=%s", name, source, destination, get, put)
				}
			}
		}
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
