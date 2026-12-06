package aws

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"
)

// grant-controlled target strings cannot carry IAM wildcards, policy
// variables, or JSON metacharacters into the generated policy.
func TestTargetRejectsWildcardsAndInjection(t *testing.T) {
	for _, bad := range []string{
		"t@arn:aws:s3:::bucket/*", "t@arn:aws:s3:::bucket/?", "t@arn:aws:s3:::${aws:username}",
		"t@arn:aws:s3:::b\"],\"Effect\":\"Allow", "t@arn:aws:s3:::b\n", "t@*", "t@", "T", "t@arn:aws:s3:::b c",
		"t@arn:aws:s3:::b\\u002a", "*", "t@arn:aws:s3:*:123456789012:x", "t@arn:aws:*:::x",
	} {
		if _, err := ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q) accepted", bad)
		}
	}
}

// the delivered (child) policy always carries explicit denies, even
// when the template allows everything through NotAction or "*".
func TestGrantPolicyDenies(t *testing.T) {
	tmpl := Template{
		SessionPolicy:  `{"Version":"2012-10-17","Statement":{"Effect":"Allow","NotAction":"s3:DeleteObject","Resource":"*"}}`,
		AllowedRegions: []string{"eu-west-1"},
	}
	target := Target{Template: "t", Resource: "arn:aws:s3:::bucket/key"}
	exp := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	child := grantPolicy(tmpl, target, exp, nil)
	var doc struct{ Statement []map[string]any }
	if err := json.Unmarshal([]byte(child), &doc); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		`{"Effect":"Deny","Action":"sts:*","Resource":"*"}`,
		`{"Effect":"Deny","Action":"*","NotResource":"arn:aws:s3:::bucket/key"}`,
		`"StringNotEquals":{"aws:RequestedRegion":["eu-west-1"]}`,
		`"DateGreaterThanEquals":{"aws:CurrentTime":["2030-01-02T03:04:05Z"]}`,
	} {
		if !strings.Contains(child, want) {
			t.Errorf("child policy lacks %s\n%s", want, child)
		}
	}
}

func TestGrantPolicyGolden(t *testing.T) {
	exp := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	baseTmpl := Template{
		AllowedRegions: []string{"us-east-1"},
	}
	lockedTmpl := Template{
		AllowedRegions: []string{"us-east-1"},
		SourceIPs:      []string{"203.0.113.0/24", "2001:db8::/48"},
	}
	target := Target{Template: "example-role", Resource: "arn:aws:s3:::example-bucket/report.txt"}

	const unlockedWant = `{"Version":"2012-10-17","Statement":[` +
		`{"Effect":"Allow","NotAction":"sts:*","Resource":"*"},` +
		`{"Effect":"Deny","Action":"sts:*","Resource":"*"},` +
		`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateGreaterThanEquals":{"aws:CurrentTime":["2030-01-02T03:04:05Z"]}}},` +
		`{"Effect":"Deny","Action":"*","NotResource":"arn:aws:s3:::example-bucket/report.txt"},` +
		`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":["us-east-1"]}}}` +
		`]}`

	cases := []struct {
		name   string
		tmpl   Template
		ipLock []string
		want   string
	}{
		{
			name:   "unlocked",
			tmpl:   baseTmpl,
			ipLock: nil,
			want:   unlockedWant,
		},
		{
			// Even when the template configures SourceIPs, passing nil ipLock
			// omits the agent IP lock (for future gateway-side SigV4 signing).
			name:   "explicit nil ipLock omits lock even on locked template",
			tmpl:   lockedTmpl,
			ipLock: nil,
			want:   unlockedWant,
		},
		{
			name:   "locked ipv4 and ipv6",
			tmpl:   lockedTmpl,
			ipLock: []string{"203.0.113.0/24", "2001:db8::/48"},
			want: `{"Version":"2012-10-17","Statement":[` +
				`{"Effect":"Allow","NotAction":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateGreaterThanEquals":{"aws:CurrentTime":["2030-01-02T03:04:05Z"]}}},` +
				`{"Effect":"Deny","Action":"*","NotResource":"arn:aws:s3:::example-bucket/report.txt"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":["us-east-1"]}}},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"NotIpAddress":{"aws:SourceIp":["203.0.113.0/24","2001:db8::/48"]}}},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"Null":{"aws:SourceIp":"true"}}}` +
				`]}`,
		},
		{
			name:   "locked agent ipv4 host",
			tmpl:   baseTmpl,
			ipLock: []string{"203.0.113.7/32"},
			want: `{"Version":"2012-10-17","Statement":[` +
				`{"Effect":"Allow","NotAction":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateGreaterThanEquals":{"aws:CurrentTime":["2030-01-02T03:04:05Z"]}}},` +
				`{"Effect":"Deny","Action":"*","NotResource":"arn:aws:s3:::example-bucket/report.txt"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":["us-east-1"]}}},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"NotIpAddress":{"aws:SourceIp":["203.0.113.7/32"]}}},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"Null":{"aws:SourceIp":"true"}}}` +
				`]}`,
		},
		{
			name:   "locked agent ipv6 host",
			tmpl:   baseTmpl,
			ipLock: []string{"2001:db8::7/128"},
			want: `{"Version":"2012-10-17","Statement":[` +
				`{"Effect":"Allow","NotAction":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateGreaterThanEquals":{"aws:CurrentTime":["2030-01-02T03:04:05Z"]}}},` +
				`{"Effect":"Deny","Action":"*","NotResource":"arn:aws:s3:::example-bucket/report.txt"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":["us-east-1"]}}},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"NotIpAddress":{"aws:SourceIp":["2001:db8::7/128"]}}},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"Null":{"aws:SourceIp":"true"}}}` +
				`]}`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := grantPolicy(tc.tmpl, target, exp, tc.ipLock)
			if got != tc.want {
				t.Fatalf("grantPolicy mismatch:\ngot:  %s\nwant: %s", got, tc.want)
			}
			if !json.Valid([]byte(got)) {
				t.Fatalf("grantPolicy produced invalid JSON: %s", got)
			}
		})
	}
}

func TestConfigValidateSourceIPsAndSizeLimits(t *testing.T) {
	base := func(tmpl Template) Config {
		if tmpl.RoleARN == "" {
			tmpl.RoleARN = "arn:aws:iam::123456789012:role/example-role"
		}
		if tmpl.SessionPolicy == "" {
			tmpl.SessionPolicy = `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"*"}]}`
		}
		return Config{Templates: map[string]Template{"example-role": tmpl}}
	}

	// Valid canonicalization and empty-slice normalization.
	cfg := base(Template{SourceIPs: []string{"203.0.113.0/24", "2001:0DB8:0000::/48", "198.51.100.7/32"}})
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid source_ips rejected: %v", err)
	}
	got := cfg.Templates["example-role"].SourceIPs
	want := []string{"203.0.113.0/24", "2001:db8::/48", "198.51.100.7/32"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("canonicalized source_ips = %v, want %v", got, want)
	}

	emptyCfg := base(Template{SourceIPs: []string{}})
	if err := emptyCfg.Validate(); err != nil {
		t.Fatalf("empty source_ips slice rejected: %v", err)
	}
	if emptyCfg.Templates["example-role"].SourceIPs != nil {
		t.Fatalf("empty source_ips slice was not normalized to nil: %#v", emptyCfg.Templates["example-role"].SourceIPs)
	}

	agentOnly := base(Template{SourceIPFromAgent: true})
	if err := agentOnly.Validate(); err != nil {
		t.Fatalf("source_ip_from_agent alone rejected: %v", err)
	}

	agentCeiling := base(Template{SourceIPs: []string{"203.0.113.0/24"}, SourceIPFromAgent: true})
	if err := agentCeiling.Validate(); err != nil {
		t.Fatalf("source_ip_from_agent with ceiling rejected: %v", err)
	}

	// Invalid source_ips cases.
	for name, ips := range map[string][]string{
		"empty entry":         {""},
		"whitespace entry":    {"   "},
		"leading space":       {" 203.0.113.0/24"},
		"trailing space":      {"203.0.113.0/24 "},
		"bare ipv4":           {"203.0.113.7"},
		"bare ipv6":           {"2001:db8::7"},
		"ipv4 /0":             {"0.0.0.0/0"},
		"ipv6 /0":             {"::/0"},
		"ipv4 host bits":      {"203.0.113.5/24"},
		"ipv6 host bits":      {"2001:db8::1/48"},
		"ipv4-mapped ipv6":    {"::ffff:203.0.113.0/120"},
		"invalid mask":        {"203.0.113.0/33"},
		"hostname":            {"example.com/24"},
		"exact duplicate":     {"203.0.113.0/24", "203.0.113.0/24"},
		"canonical duplicate": {"2001:0DB8::/48", "2001:db8::/48"},
		"mixed valid + empty": {"203.0.113.0/24", ""},
	} {
		t.Run("reject "+name, func(t *testing.T) {
			c := base(Template{SourceIPs: ips})
			if err := c.Validate(); err == nil {
				t.Fatalf("Validate accepted %s: %v", name, ips)
			}
		})
	}

	// SessionPolicy exceeding AWS 2,048-character limit.
	bigSession := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/` + strings.Repeat("a", 2000) + `"}]}`
	if err := base(Template{SessionPolicy: bigSession}).Validate(); err == nil {
		t.Fatal("Validate accepted SessionPolicy > 2048 characters")
	}

	// Too many CIDRs pushing worst-case grantPolicy past 2,048 characters.
	manyCIDRs := make([]string, 0, 80)
	for i := range 80 {
		manyCIDRs = append(manyCIDRs, "198.51.100."+strconv.Itoa(i)+"/32")
	}
	if err := base(Template{SourceIPs: manyCIDRs}).Validate(); err == nil {
		t.Fatal("Validate accepted template whose source_ips pushes inline grant policy past 2048 characters")
	}
}

func TestAgentSourceIPValidation(t *testing.T) {
	t.Run("ParseAgentSourceIP", func(t *testing.T) {
		for _, good := range []struct {
			in, want string
		}{
			{"203.0.113.7", "203.0.113.7"},
			{"2001:0DB8::0007", "2001:db8::7"},
		} {
			addr, err := ParseAgentSourceIP(good.in)
			if err != nil || addr.String() != good.want {
				t.Fatalf("ParseAgentSourceIP(%q) = %v, %v; want %s", good.in, addr, err, good.want)
			}
		}
		for _, bad := range []string{
			"", " ", " 203.0.113.7", "203.0.113.7 ", "203.0.113.7/32", "203.0.113.0/24",
			"2001:db8::/48", "2001:db8::7/128", "0.0.0.0", "::", "::ffff:203.0.113.7",
			"fe80::1%eth0", "not-an-ip",
		} {
			if _, err := ParseAgentSourceIP(bad); err == nil {
				t.Errorf("ParseAgentSourceIP(%q) accepted", bad)
			}
		}
	})

	t.Run("ValidateAgentSourceIP and EffectiveSourceCIDRs", func(t *testing.T) {
		unlocked := Template{}
		if got, err := unlocked.ValidateAgentSourceIP(""); err != nil || got != "" {
			t.Fatalf("unlocked empty: %q, %v", got, err)
		}
		if _, err := unlocked.ValidateAgentSourceIP("203.0.113.7"); err == nil {
			t.Fatal("unlocked accepted agent source_ip")
		}

		staticOnly := Template{SourceIPs: []string{"203.0.113.0/24"}}
		if _, err := staticOnly.ValidateAgentSourceIP("203.0.113.7"); err == nil {
			t.Fatal("static-only template accepted agent source_ip")
		}
		cidrs, err := staticOnly.EffectiveSourceCIDRs("")
		if err != nil || strings.Join(cidrs, ",") != "203.0.113.0/24" {
			t.Fatalf("static EffectiveSourceCIDRs = %v, %v", cidrs, err)
		}

		agentWithCeiling := Template{
			SourceIPs:         []string{"203.0.113.0/24", "2001:db8::/48"},
			SourceIPFromAgent: true,
		}
		if _, err := agentWithCeiling.ValidateAgentSourceIP(""); err == nil {
			t.Fatal("agent-mode template accepted missing source_ip")
		}
		if _, err := agentWithCeiling.ValidateAgentSourceIP("198.51.100.7"); err == nil {
			t.Fatal("agent-mode template accepted IP outside ceiling")
		}
		if _, err := agentWithCeiling.ValidateAgentSourceIP("203.0.113.0/24"); err == nil {
			t.Fatal("agent-mode template accepted CIDR range")
		}
		if got, err := agentWithCeiling.ValidateAgentSourceIP("203.0.113.7"); err != nil || got != "203.0.113.7" {
			t.Fatalf("valid ipv4: %q, %v", got, err)
		}
		cidrs, err = agentWithCeiling.EffectiveSourceCIDRs("203.0.113.7")
		if err != nil || strings.Join(cidrs, ",") != "203.0.113.7/32" {
			t.Fatalf("agent ipv4 EffectiveSourceCIDRs = %v, %v", cidrs, err)
		}
		cidrs, err = agentWithCeiling.EffectiveSourceCIDRs("2001:0DB8::0007")
		if err != nil || strings.Join(cidrs, ",") != "2001:db8::7/128" {
			t.Fatalf("agent ipv6 EffectiveSourceCIDRs = %v, %v", cidrs, err)
		}
	})
}
