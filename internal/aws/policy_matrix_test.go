package aws

import (
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

type lockCase struct {
	name  string
	fixed []string
	agent string
	want  []string
}

func policyLockCases() []lockCase {
	v4 := "93.184.216.0/24"
	v6Raw, v6 := "2606:2800:0220:0000::/48", "2606:2800:220::/48"
	return []lockCase{
		{name: "unlocked"},
		{name: "fixed-v4", fixed: []string{v4}, want: []string{v4}},
		{name: "fixed-v6", fixed: []string{v6Raw}, want: []string{v6}},
		{name: "fixed-dual", fixed: []string{v6Raw, v4}, want: []string{v4, v6}},
		{name: "agent-v4", agent: "93.184.216.34", want: []string{"93.184.216.34/32"}},
		{name: "agent-v6", agent: "2606:2800:0220::7", want: []string{"2606:2800:220::7/128"}},
		{name: "ceiling-v4", fixed: []string{v4}, agent: "93.184.216.34", want: []string{"93.184.216.34/32"}},
		{name: "ceiling-v6", fixed: []string{v6Raw}, agent: "2606:2800:0220::7", want: []string{"2606:2800:220::7/128"}},
		{name: "ceiling-dual-v4", fixed: []string{v6Raw, v4}, agent: "93.184.216.34", want: []string{"93.184.216.34/32"}},
		{name: "ceiling-dual-v6", fixed: []string{v6Raw, v4}, agent: "2606:2800:0220::7", want: []string{"2606:2800:220::7/128"}},
	}
}

func TestGrantPolicyMatrix(t *testing.T) {
	const prefix = "arn:aws:s3:::example-bucket/"
	for _, lock := range policyLockCases() {
		for _, region := range []struct {
			name string
			list []string
		}{
			{name: "any-region"},
			{name: "one-region", list: []string{"us-east-1"}},
			{name: "two-regions", list: []string{"eu-west-1", "us-east-1"}},
		} {
			for _, target := range []struct{ name, raw string }{
				{"whole-template", "report"},
				{"exact-resource", "report@" + prefix + "file.txt"},
				{"max-length-resource", "report@" + prefix + strings.Repeat("x", 512-len("report@"+prefix))},
			} {
				for _, exp := range []struct {
					name string
					time time.Time
				}{
					{"utc", time.Date(2030, 1, 2, 0, 0, 0, 0, time.UTC)},
					{"offset-with-fraction", time.Date(2045, 6, 8, 2, 5, 0, 987654321, time.FixedZone("east", 9*3600))},
				} {
					t.Run(strings.Join([]string{lock.name, region.name, target.name, exp.name}, "/"), func(t *testing.T) {
						checkGrantPolicy(t, lock, region.list, target.raw, exp.time)
					})
				}
			}
		}
	}
}

// Generate valid, bounded inputs so the fuzzer spends time checking emitted
// policies, rather than exercising the already-tested configuration parser.
func FuzzGrantPolicy(f *testing.F) {
	for i := range policyLockCases() {
		f.Add(uint8(i), uint16(0), uint8(0), uint32(0))
		f.Add(uint8(i), uint16(65535), uint8(255), uint32(4294967295))
	}
	f.Fuzz(func(t *testing.T, mode uint8, length uint16, octet uint8, seconds uint32) {
		const prefix = "report@arn:aws:s3:::example-bucket/"
		lock := policyLockCases()[int(mode)%len(policyLockCases())]
		if lock.agent == "" && len(lock.fixed) > 0 {
			// Add a generated host prefix that sorts ahead of the fixtures.
			cidr := fmt.Sprintf("8.8.8.%d/32", octet)
			lock.fixed = append(lock.fixed, cidr)
			lock.want = append([]string{cidr}, lock.want...)
		}
		target := "report"
		if length != 0 {
			target = prefix + strings.Repeat("x", 1+(int(length)-1)%(512-len(prefix)))
		}
		regions := []string{"eu-west-1", "us-east-1"}[:octet%3]
		expiry := time.Unix(int64(seconds), int64(octet)).In(time.FixedZone("west", -8*3600))
		checkGrantPolicy(t, lock, regions, target, expiry)
	})
}

func checkGrantPolicy(t *testing.T, lock lockCase, regions []string, rawTarget string, expiry time.Time) {
	t.Helper()
	target, err := ParseTarget(rawTarget)
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Templates: map[string]Template{target.Template: {
		RoleARN:        "arn:aws:iam::123456789012:role/report",
		SessionPolicy:  `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}`,
		AllowedRegions: regions, SourceIPs: lock.fixed, SourceIPFromAgent: new(lock.agent != ""),
	}}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	tmpl := cfg.Templates[target.Template]
	ipLock, err := tmpl.EffectiveSourceCIDRs(lock.agent)
	if err != nil {
		t.Fatal(err)
	}
	raw := grantPolicy(tmpl, target, expiry, ipLock)
	// jsontext strict validation rejects duplicate keys in nested objects as
	// well as invalid syntax, which encoding/json.Unmarshal alone accepts.
	if !jsontext.Value(raw).IsValid() {
		t.Fatalf("invalid policy JSON or duplicate keys: %s", raw)
	}
	if n := utf8.RuneCountInString(raw); n > 2048 {
		t.Fatalf("policy exceeds 2048 characters: %d", n)
	}
	var got struct {
		Version   string
		Statement []map[string]any
	}
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatal(err)
	}
	if got.Version != "2012-10-17" {
		t.Fatalf("policy version = %q", got.Version)
	}
	anyDeny := func(cond map[string]any) map[string]any {
		return map[string]any{"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": cond}
	}
	want := []map[string]any{
		{"Effect": "Allow", "NotAction": "sts:*", "Resource": "*"},
		{"Effect": "Deny", "Action": "sts:*", "Resource": "*"},
		anyDeny(map[string]any{"DateGreaterThanEquals": map[string]any{
			"aws:CurrentTime": []any{expiry.UTC().Format(time.RFC3339)},
		}}),
	}
	if target.Resource != "" {
		want = append(want, map[string]any{"Effect": "Deny", "Action": "*", "NotResource": target.Resource})
	}
	if len(regions) > 0 {
		list := make([]any, 0, len(regions))
		for _, region := range regions {
			list = append(list, region)
		}
		want = append(want, anyDeny(map[string]any{"StringNotEquals": map[string]any{"aws:RequestedRegion": list}}))
	}
	if len(lock.want) > 0 {
		list := make([]any, 0, len(lock.want))
		for _, cidr := range lock.want {
			list = append(list, cidr)
		}
		via := map[string]any{"aws:ViaAWSService": "false"}
		want = append(want,
			anyDeny(map[string]any{"NotIpAddress": map[string]any{"aws:SourceIp": list}, "BoolIfExists": via}),
			anyDeny(map[string]any{"Null": map[string]any{"aws:SourceIp": "true"}, "BoolIfExists": via}),
		)
	}
	// IAM statement order is immaterial. Require each exact statement once,
	// including operator/key casing and canonical output CIDRs.
	for _, expected := range want {
		matches := 0
		for _, stmt := range got.Statement {
			if reflect.DeepEqual(stmt, expected) {
				matches++
			}
		}
		if matches != 1 {
			t.Errorf("statement %v occurs %d times in %s", expected, matches, raw)
		}
	}
	if len(got.Statement) != len(want) {
		t.Errorf("policy has %d statements, want %d", len(got.Statement), len(want))
	}
	for _, cidr := range ipLock {
		p, err := netip.ParsePrefix(cidr)
		if err != nil || p.Masked().String() != cidr || p.Addr().Is4In6() {
			t.Errorf("noncanonical source CIDR: %q", cidr)
		}
	}
}
