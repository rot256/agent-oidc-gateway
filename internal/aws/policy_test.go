package aws

import (
	"bytes"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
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
		SourceIPs:      []string{"93.184.216.0/24", "2606:2800:220::/48"},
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
			ipLock: []string{"93.184.216.0/24", "2606:2800:220::/48"},
			want: `{"Version":"2012-10-17","Statement":[` +
				`{"Effect":"Allow","NotAction":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateGreaterThanEquals":{"aws:CurrentTime":["2030-01-02T03:04:05Z"]}}},` +
				`{"Effect":"Deny","Action":"*","NotResource":"arn:aws:s3:::example-bucket/report.txt"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":["us-east-1"]}}},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"NotIpAddress":{"aws:SourceIp":["93.184.216.0/24","2606:2800:220::/48"]}}},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"Null":{"aws:SourceIp":"true"}}}` +
				`]}`,
		},
		{
			name:   "locked agent ipv4 host",
			tmpl:   baseTmpl,
			ipLock: []string{"93.184.216.34/32"},
			want: `{"Version":"2012-10-17","Statement":[` +
				`{"Effect":"Allow","NotAction":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateGreaterThanEquals":{"aws:CurrentTime":["2030-01-02T03:04:05Z"]}}},` +
				`{"Effect":"Deny","Action":"*","NotResource":"arn:aws:s3:::example-bucket/report.txt"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":["us-east-1"]}}},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"NotIpAddress":{"aws:SourceIp":["93.184.216.34/32"]}}},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"Null":{"aws:SourceIp":"true"}}}` +
				`]}`,
		},
		{
			name:   "locked agent ipv6 host",
			tmpl:   baseTmpl,
			ipLock: []string{"2606:2800:220::7/128"},
			want: `{"Version":"2012-10-17","Statement":[` +
				`{"Effect":"Allow","NotAction":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"sts:*","Resource":"*"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"DateGreaterThanEquals":{"aws:CurrentTime":["2030-01-02T03:04:05Z"]}}},` +
				`{"Effect":"Deny","Action":"*","NotResource":"arn:aws:s3:::example-bucket/report.txt"},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"StringNotEquals":{"aws:RequestedRegion":["us-east-1"]}}},` +
				`{"Effect":"Deny","Action":"*","Resource":"*","Condition":{"BoolIfExists":{"aws:ViaAWSService":"false"},"NotIpAddress":{"aws:SourceIp":["2606:2800:220::7/128"]}}},` +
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

	// Valid canonicalization, deterministic sorting, and empty-slice normalization.
	cfg := base(Template{SourceIPs: []string{"2606:2800:0220:0000::/48", "93.184.216.0/24", "1.1.1.7/32"}})
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid source_ips rejected: %v", err)
	}
	got := cfg.Templates["example-role"].SourceIPs
	want := []string{"1.1.1.7/32", "93.184.216.0/24", "2606:2800:220::/48"}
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

	agentOnly := base(Template{})
	if err := agentOnly.Validate(); err != nil {
		t.Fatalf("default source_ip_from_agent rejected: %v", err)
	}
	if !agentOnly.Templates["example-role"].EffectiveSourceIPFromAgent() || !agentOnly.Templates["example-role"].IsIPLocked() {
		t.Fatal("unset source_ip_from_agent must default to bound")
	}
	desc := agentOnly.DescribeTemplates()
	if len(desc) != 1 || !desc[0].SourceIPFromAgent {
		t.Fatalf("DescribeTemplates default = %+v, want SourceIPFromAgent=true", desc)
	}

	explicitFalse := base(Template{SourceIPFromAgent: new(false)})
	if err := explicitFalse.Validate(); err != nil {
		t.Fatalf("explicit source_ip_from_agent=false rejected: %v", err)
	}
	if explicitFalse.Templates["example-role"].EffectiveSourceIPFromAgent() || explicitFalse.Templates["example-role"].IsIPLocked() {
		t.Fatal("explicit source_ip_from_agent=false without source_ips must be unbound")
	}
	descFalse := explicitFalse.DescribeTemplates()
	if len(descFalse) != 1 || descFalse[0].SourceIPFromAgent {
		t.Fatalf("DescribeTemplates explicit false = %+v, want SourceIPFromAgent=false", descFalse)
	}

	agentCeiling := base(Template{SourceIPs: []string{"93.184.216.0/24"}, SourceIPFromAgent: new(true)})
	if err := agentCeiling.Validate(); err != nil {
		t.Fatalf("source_ip_from_agent with ceiling rejected: %v", err)
	}

	// Invalid and non-public source_ips cases.
	for name, ips := range map[string][]string{
		"empty entry":                {""},
		"whitespace entry":           {"   "},
		"leading space":              {" 93.184.216.0/24"},
		"trailing space":             {"93.184.216.0/24 "},
		"bare ipv4":                  {"93.184.216.34"},
		"bare ipv6":                  {"2606:2800:220::7"},
		"ipv4 /0":                    {"0.0.0.0/0"},
		"ipv6 /0":                    {"::/0"},
		"ipv4 host bits":             {"93.184.216.5/24"},
		"ipv6 host bits":             {"2606:2800:220::1/48"},
		"ipv4-mapped ipv6":           {"::ffff:93.184.216.0/120"},
		"invalid mask":               {"93.184.216.0/33"},
		"hostname":                   {"example.com/24"},
		"exact duplicate":            {"93.184.216.0/24", "93.184.216.0/24"},
		"canonical duplicate":        {"2606:2800:0220::/48", "2606:2800:220::/48"},
		"mixed valid + empty":        {"93.184.216.0/24", ""},
		"rfc1918 10/8":               {"10.0.0.0/8"},
		"rfc1918 172.16/12":          {"172.16.0.0/12"},
		"rfc1918 192.168/16":         {"192.168.1.0/24"},
		"loopback v4":                {"127.0.0.0/8"},
		"loopback v6":                {"::1/128"},
		"link-local v4":              {"169.254.0.0/16"},
		"link-local v6":              {"fe80::/10"},
		"ula v6":                     {"fd00::/48"},
		"multicast v4":               {"224.0.0.0/4"},
		"multicast v6":               {"ff00::/8"},
		"unspecified v4":             {"0.0.0.0/8"},
		"cgnat":                      {"100.64.0.0/10"},
		"documentation test1":        {"192.0.2.0/24"},
		"documentation test2":        {"198.51.100.0/24"},
		"documentation test3":        {"203.0.113.0/24"},
		"documentation v6":           {"2001:db8::/32"},
		"documentation v6 /48":       {"2001:db8::/48"},
		"documentation v6 /128":      {"2001:db8::1/128"},
		"documentation v6 3fff":      {"3fff::/20"},
		"documentation v6 3fff /128": {"3fff::1/128"},
		"supernet over 3fff":         {"3ffe::/15"},
		"benchmarking":               {"198.18.0.0/15"},
		"benchmarking v6":            {"2001:2::/48"},
		"benchmarking v6 /128":       {"2001:2::1/128"},
		"supernet over bench v6":     {"2001::/46"},
		"supernet over cgnat":        {"100.0.0.0/8"},
		"supernet over test1":        {"192.0.0.0/16"},
	} {
		t.Run("reject "+name, func(t *testing.T) {
			c := base(Template{SourceIPs: ips})
			if err := c.Validate(); err == nil {
				t.Fatalf("Validate accepted %s: %v", name, ips)
			}
		})
	}

	// Explicitly unlocked template exceeding 2,048 characters must NOT fail Validate(),
	// and must emit a warning when constructing the vendor.
	bigSession := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/` + strings.Repeat("a", 2000) + `"}]}`
	unlockedBig := base(Template{SessionPolicy: bigSession, SourceIPFromAgent: new(false)})
	if err := unlockedBig.Validate(); err != nil {
		t.Fatalf("explicitly unlocked template > 2048 chars should not fail Validate: %v", err)
	}
	var auditBuf bytes.Buffer
	NewVendor(unlockedBig, auditlog.New(&auditBuf, 10), nil)
	if !strings.Contains(auditBuf.String(), "aws_template_policy_size_warning") {
		t.Fatalf("unlocked oversized template did not log aws_template_policy_size_warning: %s", auditBuf.String())
	}

	// Default (bound) and IP-locked templates exceeding 2,048 characters MUST fail Validate()
	// with a typed error naming the template and the fix.
	for name, tmpl := range map[string]Template{
		"default bound":    {SessionPolicy: bigSession},
		"explicit true":    {SessionPolicy: bigSession, SourceIPFromAgent: new(true)},
		"fixed source_ips": {SessionPolicy: bigSession, SourceIPs: []string{"93.184.216.0/24"}, SourceIPFromAgent: new(false)},
	} {
		err := base(tmpl).Validate()
		if !errors.Is(err, ErrInlinePolicySize) {
			t.Fatalf("%s: err = %v, want ErrInlinePolicySize", name, err)
		}
		if !strings.Contains(err.Error(), "example-role") {
			t.Fatalf("%s: error %q missing template name", name, err.Error())
		}
		// The source-IP lock adds nothing to session_policy, so the hint must
		// not suggest disabling it.
		if strings.Contains(err.Error(), "source_ip_from_agent") {
			t.Fatalf("%s: session_policy error %q suggests disabling the source-IP lock", name, err.Error())
		}
	}

	// Default (bound) template whose grant policy + IP condition exceeds 2,048 characters
	// (for example due to many allowed_regions) MUST fail Validate() naming template and fix.
	manyRegions := make([]string, 0, 120)
	for i := range 120 {
		manyRegions = append(manyRegions, "region-long-"+strconv.Itoa(i))
	}
	if err := base(Template{AllowedRegions: manyRegions}).Validate(); !errors.Is(err, ErrInlinePolicySize) ||
		!strings.Contains(err.Error(), "example-role") || !strings.Contains(err.Error(), "source_ip_from_agent: false") {
		t.Fatalf("default bound oversized grant policy err = %v, want ErrInlinePolicySize naming template and fix", err)
	}

	// Character counting uses Unicode runes (AWS counts characters, not UTF-8 bytes):
	// a multi-byte UTF-8 policy > 2,048 bytes but <= 2,048 runes passes; 2,049 runes fails.
	prefix := `{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::b/`
	suffix := `"}]}`
	padLen := maxInlinePolicyLength - utf8.RuneCountInString(prefix) - utf8.RuneCountInString(suffix)
	utf8OK := prefix + strings.Repeat("é", padLen) + suffix
	if len(utf8OK) <= maxInlinePolicyLength || utf8.RuneCountInString(utf8OK) != maxInlinePolicyLength {
		t.Fatalf("test setup error: bytes=%d runes=%d", len(utf8OK), utf8.RuneCountInString(utf8OK))
	}
	if err := base(Template{SessionPolicy: utf8OK}).Validate(); err != nil {
		t.Fatalf("Validate rejected 2048-rune multi-byte UTF-8 policy: %v", err)
	}
	utf8TooLong := prefix + strings.Repeat("é", padLen+1) + suffix
	if err := base(Template{SessionPolicy: utf8TooLong}).Validate(); !errors.Is(err, ErrInlinePolicySize) {
		t.Fatalf("Validate accepted 2049-rune multi-byte UTF-8 policy: %v", err)
	}

	// Too many fixed CIDRs pushing worst-case grantPolicy past 2,048 characters.
	manyCIDRs := make([]string, 0, 80)
	for i := range 80 {
		manyCIDRs = append(manyCIDRs, "93.184.216."+strconv.Itoa(i)+"/32")
	}
	if err := base(Template{SourceIPs: manyCIDRs, SourceIPFromAgent: new(false)}).Validate(); !errors.Is(err, ErrInlinePolicySize) {
		t.Fatalf("Validate accepted template whose source_ips pushes inline grant policy past 2048 characters: %v", err)
	}
}

func TestAgentSourceIPValidation(t *testing.T) {
	t.Run("ParseAgentSourceIP", func(t *testing.T) {
		for _, good := range []struct {
			in, want string
		}{
			{"93.184.216.34", "93.184.216.34"},
			{"2606:2800:0220::0007", "2606:2800:220::7"},
		} {
			addr, err := ParseAgentSourceIP(good.in)
			if err != nil || addr.String() != good.want {
				t.Fatalf("ParseAgentSourceIP(%q) = %v, %v; want %s", good.in, addr, err, good.want)
			}
		}
		for _, bad := range []string{
			"", " ", " 93.184.216.34", "93.184.216.34 ", "93.184.216.34/32", "93.184.216.0/24",
			"2606:2800:220::/48", "2606:2800:220::7/128", "0.0.0.0", "::", "::ffff:93.184.216.34",
			"fe80::1%eth0", "not-an-ip",
			"10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "::1",
			"169.254.169.254", "fe80::1", "fd00::1", "224.0.0.1", "ff02::1",
			"100.64.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.7", "2001:db8::7", "3fff::1", "3fff:fff::1", "198.18.0.1", "2001:2::1",
		} {
			if _, err := ParseAgentSourceIP(bad); err == nil {
				t.Errorf("ParseAgentSourceIP(%q) accepted", bad)
			}
		}
	})

	t.Run("ValidateAgentSourceIP and EffectiveSourceCIDRs", func(t *testing.T) {
		defaultBound := Template{}
		if _, err := defaultBound.ValidateAgentSourceIP(""); !errors.Is(err, ErrSourceIPRequired) {
			t.Fatalf("default template empty source_ip err = %v, want ErrSourceIPRequired", err)
		}
		if got, err := defaultBound.ValidateAgentSourceIP("93.184.216.34"); err != nil || got != "93.184.216.34" {
			t.Fatalf("default template valid ip = %q, %v", got, err)
		}

		unlocked := Template{SourceIPFromAgent: new(false)}
		if got, err := unlocked.ValidateAgentSourceIP(""); err != nil || got != "" {
			t.Fatalf("unlocked empty: %q, %v", got, err)
		}
		if _, err := unlocked.ValidateAgentSourceIP("93.184.216.34"); !errors.Is(err, ErrSourceIPUnexpected) {
			t.Fatalf("unlocked accepted agent source_ip: err = %v, want ErrSourceIPUnexpected", err)
		}

		staticOnly := Template{SourceIPs: []string{"93.184.216.0/24"}, SourceIPFromAgent: new(false)}
		if _, err := staticOnly.ValidateAgentSourceIP("93.184.216.34"); !errors.Is(err, ErrSourceIPUnexpected) {
			t.Fatalf("static-only template accepted agent source_ip: err = %v, want ErrSourceIPUnexpected", err)
		}
		cidrs, err := staticOnly.EffectiveSourceCIDRs("")
		if err != nil || strings.Join(cidrs, ",") != "93.184.216.0/24" {
			t.Fatalf("static EffectiveSourceCIDRs = %v, %v", cidrs, err)
		}

		agentWithCeiling := Template{
			SourceIPs:         []string{"93.184.216.0/24", "2606:2800:220::/48"},
			SourceIPFromAgent: new(true),
		}
		if _, err := agentWithCeiling.ValidateAgentSourceIP(""); !errors.Is(err, ErrSourceIPRequired) {
			t.Fatalf("agent-mode template missing source_ip err = %v, want ErrSourceIPRequired", err)
		}
		if _, err := agentWithCeiling.ValidateAgentSourceIP("1.1.1.7"); err == nil {
			t.Fatal("agent-mode template accepted IP outside ceiling")
		}
		if _, err := agentWithCeiling.ValidateAgentSourceIP("93.184.216.0/24"); err == nil {
			t.Fatal("agent-mode template accepted CIDR range")
		}
		if got, err := agentWithCeiling.ValidateAgentSourceIP("93.184.216.34"); err != nil || got != "93.184.216.34" {
			t.Fatalf("valid ipv4: %q, %v", got, err)
		}
		cidrs, err = agentWithCeiling.EffectiveSourceCIDRs("93.184.216.34")
		if err != nil || strings.Join(cidrs, ",") != "93.184.216.34/32" {
			t.Fatalf("agent ipv4 EffectiveSourceCIDRs = %v, %v", cidrs, err)
		}
		cidrs, err = agentWithCeiling.EffectiveSourceCIDRs("2606:2800:0220::0007")
		if err != nil || strings.Join(cidrs, ",") != "2606:2800:220::7/128" {
			t.Fatalf("agent ipv6 EffectiveSourceCIDRs = %v, %v", cidrs, err)
		}
	})
}
