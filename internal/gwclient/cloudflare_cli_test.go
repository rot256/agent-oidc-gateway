package gwclient

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

func TestCloudflareLocalCommand(t *testing.T) {
	for _, tc := range []struct {
		args  []string
		local bool
	}{
		{nil, true},
		{[]string{"--version"}, true},
		{[]string{"--help"}, true},
		{[]string{"cli", "search", "list dns records"}, true},
		{[]string{"docs", "search", "dns"}, true},
		{[]string{"complete", "bash"}, true},
		{[]string{"dns", "records", "list", "--help"}, true},
		{[]string{"dns", "records", "list", "-h"}, true},
		{[]string{"dns", "records", "list"}, false},
		{[]string{"zones", "list"}, false},
		{[]string{"whoami"}, false},
		{[]string{"deploy", "--helpful"}, false},
	} {
		if got := CloudflareLocalCommand(tc.args); got != tc.local {
			t.Errorf("CloudflareLocalCommand(%q) = %t, want %t", tc.args, got, tc.local)
		}
	}
}

func TestMatchCloudflareGrant(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Minute)
	caps := &CloudflareCapability{Scopes: []CloudflareScopeCapability{{Name: "workers"}, {Name: "dns"}}}
	dns := RequestPairResult{Permission: "cloudflare:dns", Target: "example.com"}
	workers := RequestPairResult{Permission: "cloudflare:workers", Target: "account"}
	expired := RequestPairResult{Permission: "cloudflare:dns", Target: "example.org", ExpiresAt: &past}
	other := RequestPairResult{Permission: "hcloud:read", Target: "fixture"}
	for _, tc := range []struct {
		name     string
		selected string
		live     []RequestPairResult
		caps     *CloudflareCapability
		want     string
		err      error
		text     string
	}{
		{name: "only live grant", live: []RequestPairResult{dns, expired, other}, caps: caps, want: "dns@example.com"},
		{name: "explicit", selected: "workers@account", live: []RequestPairResult{dns, workers}, caps: caps, want: "workers@account"},
		{name: "explicit canonical", selected: "dns@Example.COM", live: []RequestPairResult{dns, workers}, caps: caps, want: "dns@example.com"},
		{name: "several", live: []RequestPairResult{workers, dns}, caps: caps, err: ErrCloudflareUsage,
			text: "set GW_CLOUDFLARE_GRANT (dns@example.com, workers@account)"},
		{name: "none", live: []RequestPairResult{expired, other}, caps: caps, err: ErrCloudflareGrant,
			text: `use "gw add cloudflare:<scope>=<zone>" or "gw add cloudflare:<scope>=account" (scopes: dns, workers)`},
		{name: "none offered", err: ErrCloudflareGrant, text: "this gateway offers no Cloudflare scopes, ask the human to configure one"},
		{name: "selected missing", selected: "dns@example.org", live: []RequestPairResult{dns, expired}, caps: caps, err: ErrCloudflareGrant,
			text: `use "gw add cloudflare:dns=example.org"`},
		{name: "malformed", selected: "dns", live: []RequestPairResult{dns}, caps: caps, err: ErrCloudflareUsage,
			text: "set GW_CLOUDFLARE_GRANT to <scope>@<zone> or <scope>@account"},
		{name: "wildcard", selected: "dns@*.example.com", live: []RequestPairResult{dns}, caps: caps, err: ErrCloudflareUsage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := matchCloudflareGrant(tc.selected, tc.live, tc.caps, now)
			if tc.err == nil {
				if err != nil || got.String() != tc.want {
					t.Fatalf("got %q, %v; want %q", got, err, tc.want)
				}
				return
			}
			if !errors.Is(err, tc.err) || !strings.Contains(FormatClientError(err), tc.text) {
				t.Fatalf("got %v; want %v containing %q", err, tc.err, tc.text)
			}
		})
	}
}

func TestCloudflareWiringEnviron(t *testing.T) {
	parent := []string{
		"PATH=/bin", "HOME=/home/agent", "CLOUDFLARE_ACCOUNT_ID=acct",
		"CLOUDFLARE_API_TOKEN=ambient", "CLOUDFLARE_API_BASE_URL=https://elsewhere.example/client/v4",
		"NODE_EXTRA_CA_CERTS=/ambient.pem", "GW_CLIENT_TOKEN=bootstrap",
	}
	w := CloudflareWiring{baseURL: "https://gw.example/fwd/https/api.cloudflare.com/client/v4", token: secret.New("bearer"), caFile: "/gw/ca.pem"}
	want := []string{
		"PATH=/bin", "HOME=/home/agent", "CLOUDFLARE_ACCOUNT_ID=acct",
		"CLOUDFLARE_API_TOKEN=bearer", "CLOUDFLARE_API_BASE_URL=https://gw.example/fwd/https/api.cloudflare.com/client/v4",
		"NODE_EXTRA_CA_CERTS=/gw/ca.pem",
	}
	if got := w.Environ(parent); !slices.Equal(got, want) {
		t.Fatalf("Environ = %q, want %q", got, want)
	}
	// With GW_CA_FILE=system there is no CA file, so Node's own setting stays.
	w.caFile = ""
	want = []string{
		"PATH=/bin", "HOME=/home/agent", "CLOUDFLARE_ACCOUNT_ID=acct", "NODE_EXTRA_CA_CERTS=/ambient.pem",
		"CLOUDFLARE_API_TOKEN=bearer", "CLOUDFLARE_API_BASE_URL=https://gw.example/fwd/https/api.cloudflare.com/client/v4",
	}
	if got := w.Environ(parent); !slices.Equal(got, want) {
		t.Fatalf("Environ = %q, want %q", got, want)
	}
}
