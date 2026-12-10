package gwclient

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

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
		`CLOUDFLARE_API_HEADERS={"Authorization":"Bearer ambient"}`,
	}
	w := CloudflareWiring{baseURL: "https://gw.example/fwd/https/api.cloudflare.com/client/v4", token: secret.New("bearer"), caFile: "/gw/ca.pem"}
	want := []string{
		"PATH=/bin", "HOME=/home/agent", "CLOUDFLARE_ACCOUNT_ID=acct",
		"CLOUDFLARE_API_TOKEN=bearer", "CLOUDFLARE_API_BASE_URL=https://gw.example/fwd/https/api.cloudflare.com/client/v4",
		"CF_SEND_TELEMETRY=false", "NODE_EXTRA_CA_CERTS=/gw/ca.pem",
	}
	if got := w.Environ(parent); !slices.Equal(got, want) {
		t.Fatalf("Environ = %q, want %q", got, want)
	}
	// With GW_CA_FILE=system there is no CA file, so Node's own setting stays.
	w.caFile = ""
	want = []string{
		"PATH=/bin", "HOME=/home/agent", "CLOUDFLARE_ACCOUNT_ID=acct", "NODE_EXTRA_CA_CERTS=/ambient.pem",
		"CLOUDFLARE_API_TOKEN=bearer", "CLOUDFLARE_API_BASE_URL=https://gw.example/fwd/https/api.cloudflare.com/client/v4",
		"CF_SEND_TELEMETRY=false",
	}
	if got := w.Environ(parent); !slices.Equal(got, want) {
		t.Fatalf("Environ = %q, want %q", got, want)
	}
	// The agent's own telemetry setting stays.
	parent = []string{"PATH=/bin", "CF_SEND_TELEMETRY=true"}
	want = []string{
		"PATH=/bin", "CF_SEND_TELEMETRY=true",
		"CLOUDFLARE_API_TOKEN=bearer", "CLOUDFLARE_API_BASE_URL=https://gw.example/fwd/https/api.cloudflare.com/client/v4",
	}
	if got := w.Environ(parent); !slices.Equal(got, want) {
		t.Fatalf("Environ = %q, want %q", got, want)
	}
}

func TestNodeExtraCABundle(t *testing.T) {
	dir := t.TempDir()
	servicePath := writeTestServerCertPEM(t, dir, "service.pem", true)
	ambientPath := writeTestServerCertPEM(t, dir, "ambient.pem", true)
	service, err := os.ReadFile(servicePath)
	if err != nil {
		t.Fatal(err)
	}
	ambient, err := os.ReadFile(ambientPath)
	if err != nil {
		t.Fatal(err)
	}
	env := map[string]string{EnvServiceCAFile: servicePath, "NODE_EXTRA_CA_CERTS": ambientPath}
	getenv := makeMapGetenv(env)
	got, err := nodeExtraCABundle(getenv)
	if err != nil || !bytes.Equal(got, append(slices.Clone(ambient), service...)) {
		t.Fatalf("bundle = %q, %v", got, err)
	}
	delete(env, "NODE_EXTRA_CA_CERTS")
	if got, err := nodeExtraCABundle(getenv); err != nil || !bytes.Equal(got, service) {
		t.Fatalf("bundle without NODE_EXTRA_CA_CERTS = %q, %v", got, err)
	}
	env["NODE_EXTRA_CA_CERTS"] = filepath.Join(dir, "missing.pem")
	if _, err := nodeExtraCABundle(getenv); !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("missing NODE_EXTRA_CA_CERTS: %v", err)
	}
	env[EnvServiceCAFile] = "system"
	if got, err := nodeExtraCABundle(getenv); got != nil || err != nil {
		t.Fatalf("system: %q, %v", got, err)
	}
}
