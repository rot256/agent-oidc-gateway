//go:build awsoffline || awslive

package aws

import (
	"testing"
	"time"
)

const (
	simObject  = "arn:aws:s3:::example-bucket/report.txt"
	simSibling = "arn:aws:s3:::example-bucket/sibling.txt"
	simRole    = "arn:aws:iam::123456789012:role/report"
)

type policyProbe struct {
	Name, Base, Grant, Action, Resource, Want string
	Context                                   map[string]string
	NeedsNetworkContext                       bool `json:"-"`
}

func policyProbes(t *testing.T) []policyProbe {
	t.Helper()
	deadline := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	before, at, after := deadline.Add(-time.Second), deadline, deadline.Add(time.Second)
	base := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::example-bucket/*"},{"Effect":"Allow","Action":"sts:AssumeRole","Resource":"arn:aws:iam::123456789012:role/report"}]}`
	const allow, deny, implicit = "allowed", "explicitDeny", "implicitDeny"
	var probes []policyProbe
	add := func(name string, lock lockCase, target, ip, via, region, action, resource string, now time.Time, want string) {
		tmpl := Template{AllowedRegions: []string{"us-east-1", "eu-west-1"}, SourceIPs: lock.fixed, SourceIPFromAgent: lock.agent != ""}
		cidrs, err := tmpl.EffectiveSourceCIDRs(lock.agent)
		if err != nil {
			t.Fatal(err)
		}
		ctx := map[string]string{"aws:CurrentTime": now.Format(time.RFC3339), "aws:RequestedRegion": region}
		if ip != "" {
			ctx["aws:SourceIp"] = ip
		}
		if via != "" {
			ctx["aws:ViaAWSService"] = via
		}
		probes = append(probes, policyProbe{
			Name: name, Base: base, Grant: grantPolicy(tmpl, Target{Resource: target}, deadline, cidrs),
			Action: action, Resource: resource, Want: want, Context: ctx, NeedsNetworkContext: len(cidrs) > 0,
		})
	}
	// Reuse the production generator and effective CIDR resolver. Vary one
	// constraint at a time so a different deny cannot mask a broken statement.
	for _, lock := range policyLockCases() {
		if lock.name == "unlocked" {
			continue
		}
		in, out := "93.184.216.34", "93.184.217.34"
		if lock.name == "agent-v6" || lock.name == "fixed-v6" || lock.name == "ceiling-v6" || lock.name == "ceiling-dual-v6" {
			in, out = "2606:2800:220::7", "2606:2800:221::7"
		}
		if lock.agent != "" {
			// Outside the grant's host CIDR, but inside the operator's ceiling.
			out = "93.184.216.35"
			if in == "2606:2800:220::7" {
				out = "2606:2800:220::8"
			}
		}
		for _, tc := range []struct{ name, ip, via, want string }{
			{"in-range", in, "false", allow},
			{"out-of-range", out, "false", deny},
			{"missing-ip", "", "false", deny},
			{"missing-via-in-range", in, "", allow},
			{"missing-via-out-of-range", out, "", deny},
			{"both-missing", "", "", deny},
			{"service-hop-missing-ip", "", "true", allow},
			{"service-hop-out-of-range", out, "true", allow},
		} {
			add(lock.name+"/"+tc.name, lock, simObject, tc.ip, tc.via, "us-east-1", "s3:GetObject", simObject, before, tc.want)
		}
	}
	dual := policyLockCases()[3]
	add("dual-stack/ipv6", dual, simObject, "2606:2800:220::ffff", "false", "us-east-1", "s3:GetObject", simObject, before, allow)

	ip := "93.184.216.34"
	add("before-deadline", dual, simObject, ip, "false", "eu-west-1", "s3:GetObject", simObject, before, allow)
	add("at-deadline-even-via-service", dual, simObject, ip, "true", "us-east-1", "s3:GetObject", simObject, at, deny)
	add("after-deadline", dual, simObject, ip, "false", "us-east-1", "s3:GetObject", simObject, after, deny)
	add("wrong-region", dual, simObject, ip, "false", "us-west-2", "s3:GetObject", simObject, before, deny)
	add("wrong-resource", dual, simObject, ip, "false", "us-east-1", "s3:GetObject", simSibling, before, deny)
	add("whole-template-sibling", dual, "", ip, "false", "us-east-1", "s3:GetObject", simSibling, before, allow)
	add("sts-explicit-deny", dual, "", ip, "false", "us-east-1", "sts:AssumeRole", simRole, before, deny)
	add("template-implicit-deny", dual, "", ip, "false", "us-east-1", "s3:DeleteObject", simObject, before, implicit)
	add("unlocked-without-network-context", lockCase{}, simObject, "", "", "us-east-1", "s3:GetObject", simObject, before, allow)
	return probes
}
