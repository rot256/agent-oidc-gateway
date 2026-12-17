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
	probes := append(policyProbes(t), servicePolicyProbes()...)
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
	full := NewSigningLease("gr_full", PermFull, Target{}).policy(until)
	fullProbe := func(name, op, want string, now time.Time) policyProbe {
		p := probe(name, op, object, region, now, want)
		p.Grant = full
		return p
	}
	return []policyProbe{
		fullProbe("full role permits write", "s3:PutObject", "allowed", before),
		fullProbe("full role excludes delete", "s3:DeleteObject", "implicitDeny", before),
		fullProbe("full role expiry", action, "explicitDeny", until),
		probe("allowed", action, object, region, before, "allowed"),
		probe("different action", "s3:PutObject", object, region, before, "explicitDeny"),
		probe("different object", action, object+".bak", region, before, "explicitDeny"),
		probe("different region", action, object, "us-east-1", before, "explicitDeny"),
		probe("expiry boundary", action, object, region, until, "explicitDeny"),
	}
}

func servicePolicyProbes() []policyProbe {
	const (
		region   = "us-west-2"
		queue    = "arn:aws:sqs:us-west-2:123456789012:orders"
		function = "arn:aws:lambda:us-west-2:123456789012:function:process"
		role     = "arn:aws:iam::123456789012:role/processor"
		allow    = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`
	)
	until := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	create := NewSigningLease("new", "aws:lambda:CreateFunction", Target{Region: region, Resource: function},
		Scope{"aws:iam:PassRole", Target{Region: region, Resource: role}},
		Scope{"aws:lambda:TagResource", Target{Region: region, Resource: function}}).policy(until)
	send := NewSigningLease("one", "aws:sqs:SendMessage", Target{Region: region, Resource: queue}).policy(until)
	bind := NewSigningLease("events", "aws:lambda:CreateEventSourceMapping", Target{Region: region, Resource: queue, FunctionARN: function}).policy(until)
	probe := func(name, policy, action, resource, want, cond, key string) policyProbe {
		ctx := map[string]string{"aws:RequestedRegion": region, "aws:CurrentTime": until.Add(-time.Second).Format(time.RFC3339)}
		if cond != "" {
			ctx[cond] = key
		}
		return policyProbe{Name: name, Base: allow, Grant: policy, Action: action, Resource: resource, Context: ctx, Want: want}
	}
	return []policyProbe{
		probe("queue", send, "sqs:SendMessage", queue, "allowed", "", ""),
		probe("other queue", send, "sqs:SendMessage", queue+"-other", "explicitDeny", "", ""),
		probe("queue purge", send, "sqs:PurgeQueue", queue, "explicitDeny", "", ""),
		probe("create function", create, "lambda:CreateFunction", function, "allowed", "", ""),
		probe("different function", create, "lambda:CreateFunction", function+"x", "explicitDeny", "", ""),
		probe("tag created function", create, "lambda:TagResource", function, "allowed", "", ""),
		probe("pass role", create, "iam:PassRole", role, "allowed", "iam:PassedToService", "lambda.amazonaws.com"),
		probe("different role", create, "iam:PassRole", role+"-other", "explicitDeny", "iam:PassedToService", "lambda.amazonaws.com"),
		probe("different service", create, "iam:PassRole", role, "explicitDeny", "iam:PassedToService", "ec2.amazonaws.com"),
		probe("no service", create, "iam:PassRole", role, "explicitDeny", "", ""),
		probe("create role", create, "iam:CreateRole", role, "explicitDeny", "", ""),
		probe("unrelated credential issuance", create, "ecr:GetAuthorizationToken", "*", "explicitDeny", "", ""),
		probe("function mapping", bind, "lambda:CreateEventSourceMapping", "*", "allowed", "lambda:FunctionArn", function),
		probe("other mapping", bind, "lambda:CreateEventSourceMapping", "*", "explicitDeny", "lambda:FunctionArn", function+"x"),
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
