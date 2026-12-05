package cloudflare_test

import (
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
)

func TestParseTarget(t *testing.T) {
	ok := map[string]string{
		"example.com":      "example.com",
		"Example.COM":      "example.com",
		"example.com.":     "example.com",
		"sub.example.co.u": "sub.example.co.u",
		"xn--bcher-kva.de": "xn--bcher-kva.de",
		"account":          "account",
		"ACCOUNT":          "account",
	}
	for in, want := range ok {
		got, err := cloudflare.ParseTarget(in)
		if err != nil || got != want {
			t.Errorf("ParseTarget(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "*", "*.example.com", "com", "example..com", "-a.example.com", "a_b.example.com", "example.com/x", "https://example.com", strings.Repeat("a", 64) + ".com"} {
		if _, err := cloudflare.ParseTarget(bad); err == nil {
			t.Errorf("ParseTarget(%q) accepted", bad)
		}
	}
}

func TestParsePermission(t *testing.T) {
	scopes := map[string]struct{}{"dns-edit": {}}
	if s, err := cloudflare.ParsePermission("cloudflare:dns-edit", scopes); err != nil || s != "dns-edit" {
		t.Fatalf("got %q, %v", s, err)
	}
	for _, bad := range []string{"cloudflare:", "cloudflare:*", "cloudflare:DNS", "cloudflare:workers", "dns-edit"} {
		if _, err := cloudflare.ParsePermission(bad, scopes); err == nil {
			t.Errorf("ParsePermission(%q) accepted", bad)
		}
	}
	if _, err := cloudflare.ParsePermission("cloudflare:workers", nil); err != nil {
		t.Errorf("syntax-only parse failed: %v", err)
	}
}

func TestRuleMatching(t *testing.T) {
	cases := []struct {
		perm, target string
		reqPerm, req string
		want         bool
	}{
		{"cloudflare:dns-edit", "example.com", "cloudflare:dns-edit", "example.com", true},
		{"cloudflare:dns-edit", "Example.Com", "cloudflare:dns-edit", "example.com", true},
		{"cloudflare:dns-edit", "example.com", "cloudflare:dns-edit", "sub.example.com", false},
		{"cloudflare:dns-edit", "example.com", "cloudflare:dns-edit", "example.org", false},
		{"cloudflare:dns-edit", "example.com", "cloudflare:dns-edit", "account", false},
		{"cloudflare:dns-edit", "example.com", "cloudflare:cache-purge", "example.com", false},
		{"cloudflare:dns-edit", "*", "cloudflare:dns-edit", "example.org", true},
		{"cloudflare:dns-edit", "*", "cloudflare:dns-edit", "account", false},
		{"cloudflare:workers", "account", "cloudflare:workers", "account", true},
		{"cloudflare:*", "example.com", "cloudflare:cache-purge", "example.com", true},
		{"cloudflare:*", "account", "cloudflare:workers", "account", true},
		{"cloudflare:*", "account", "cloudflare:workers", "example.com", false},
		{"cloudflare:dns-edit", "example.com", "token:use", "example.com", false},
	}
	for _, c := range cases {
		r, err := cloudflare.ParseRule(c.perm, c.target)
		if err != nil {
			t.Fatalf("ParseRule(%q, %q): %v", c.perm, c.target, err)
		}
		if got := r.Matches(c.reqPerm, c.req); got != c.want {
			t.Errorf("rule %s %s vs %s %s = %v, want %v", c.perm, c.target, c.reqPerm, c.req, got, c.want)
		}
	}
	for _, bad := range [][2]string{{"cloudflare:dns-edit", ""}, {"cloudflare:dns-edit", "*.example.com"}, {"cloudflare:", "example.com"}, {"cloudflare:a*", "example.com"}} {
		if _, err := cloudflare.ParseRule(bad[0], bad[1]); err == nil {
			t.Errorf("ParseRule(%q, %q) accepted", bad[0], bad[1])
		}
	}
}

func TestConfigValidate(t *testing.T) {
	valid := func() *cloudflare.Config {
		return &cloudflare.Config{
			AccountID: testAccountID,
			APIToken:  "x",
			EgressIPs: []string{"192.0.2.10", "2001:db8::/48"},
			Scopes:    map[string]cloudflare.Scope{"dns-edit": {PermissionGroups: []string{"DNS Write"}}},
		}
	}
	c := valid()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(c.EgressIPs, ",") != "192.0.2.10/32,2001:db8::/48" {
		t.Fatalf("egress not normalized: %v", c.EgressIPs)
	}
	for name, mut := range map[string]func(*cloudflare.Config){
		"no account":   func(c *cloudflare.Config) { c.AccountID = "" },
		"no token":     func(c *cloudflare.Config) { c.APIToken = " " },
		"no egress":    func(c *cloudflare.Config) { c.EgressIPs = nil },
		"bad egress":   func(c *cloudflare.Config) { c.EgressIPs = []string{"gateway.example.com"} },
		"no scopes":    func(c *cloudflare.Config) { c.Scopes = nil },
		"bad scope":    func(c *cloudflare.Config) { c.Scopes["Bad Scope"] = cloudflare.Scope{PermissionGroups: []string{"x"}} },
		"empty groups": func(c *cloudflare.Config) { c.Scopes["dns-edit"] = cloudflare.Scope{} },
	} {
		c := valid()
		mut(c)
		if err := c.Validate(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCapabilityDocs(t *testing.T) {
	f := newFakeCloudflare(t)
	m := newTestManager(t, f, nil)
	c := m.Capability()
	if len(c.Scopes) != 2 || c.Scopes[0].Name != "dns-edit" || c.Scopes[0].Description != "Edit DNS records" {
		t.Fatalf("scopes = %+v", c.Scopes)
	}
	text := c.Render()
	if !strings.Contains(text, "cloudflare:dns-edit") || !strings.Contains(text, "Edit DNS records") {
		t.Fatalf("render:\n%s", text)
	}
	docs := c.Docs()
	for _, want := range []string{"# Cloudflare", "CLOUDFLARE_API_BASE_URL", "/fwd/https/127.0.0.1", "`cloudflare:workers`", "Authorization: Bearer gwt_"} {
		if !strings.Contains(docs, want) {
			t.Errorf("docs missing %q", want)
		}
	}
	if strings.Contains(docs, "{{") {
		t.Error("docs contain an unreplaced placeholder")
	}
}

func TestForbiddenGroups(t *testing.T) {
	forbidden := []string{
		// The explicit list.
		"API Tokens Read", "API Tokens Edit", "Account API Tokens Write", "API Token Provisioning",
		"Memberships Write", "Account Settings Read", "Account Settings Edit", "SCIM Provisioning",
		"User Details Write", "Billing Read",
		// Names only the pattern catches.
		"scim  provisioning write", "Account Members Write", "Roles Read", "Account Role Assignments Write",
		"Permissions Write", "Organization Admin", "Access: Organizations Edit", "Access: Users Write",
		"Access: Service Tokens Write", "IAM Read", "Zero Trust: Seats Write", "Billing Profiles Write",
	}
	for _, name := range forbidden {
		if !cloudflare.ForbiddenGroup(name) {
			t.Errorf("%q not refused", name)
		}
	}
	allowed := []string{
		"DNS Write", "Zone Read", "Zone Settings Write", "Cache Purge", "Page Rules Write",
		"Workers Scripts Write", "Workers Routes Write", "Workers KV Storage Write", "Workers R2 Storage Write",
		"D1 Write", "Pages Write", "Transform Rules Write", "Load Balancers Write", "SSL and Certificates Write",
		"Account Analytics Read", "Firewall Services Write",
	}
	for _, name := range allowed {
		if cloudflare.ForbiddenGroup(name) {
			t.Errorf("%q refused", name)
		}
	}
}
