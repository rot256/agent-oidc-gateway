package gwclient

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

func TestSelectCloudflareGrant(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Minute)
	dns := RequestPairResult{Permission: "cloudflare:dns", Target: "example.com"}
	workers := RequestPairResult{Permission: "cloudflare:workers", Target: "account"}
	expired := RequestPairResult{Permission: "cloudflare:dns", Target: "example.org", ExpiresAt: &past}
	other := RequestPairResult{Permission: "hcloud:read", Target: "fixture"}
	standingDNS := RuleSummary{Permission: "cloudflare:dns", Target: "example.net"}
	standingZones := RuleSummary{Permission: "cloudflare:dns", Target: "*"}
	standingAll := RuleSummary{Permission: "cloudflare:*", Target: "account"}
	notCF := RuleSummary{Permission: "github:contents:read", Target: "o/r"}
	for _, tc := range []struct {
		name     string
		selected string
		live     []RequestPairResult
		standing []RuleSummary
		want     string
		err      error
	}{
		{name: "only live grant", live: []RequestPairResult{dns, expired, other}, want: "dns@example.com"},
		{name: "explicit", selected: "workers@account", live: []RequestPairResult{dns, workers}, want: "workers@account"},
		{name: "explicit canonical", selected: "dns@Example.COM", live: []RequestPairResult{dns, workers}, want: "dns@example.com"},
		// Ambiguous or absent access does not imply a selector.
		{name: "several", live: []RequestPairResult{workers, dns}},
		{name: "none", live: []RequestPairResult{expired, other}},
		{name: "selected for intent", selected: "dns@example.org", live: []RequestPairResult{dns, expired}, want: "dns@example.org"},
		{name: "malformed", selected: "dns", live: []RequestPairResult{dns}, err: ErrCloudflareUsage},
		{name: "wildcard", selected: "dns@*.example.com", live: []RequestPairResult{dns}, err: ErrCloudflareUsage},
		// Standing access needs no grant: a rule naming one scope and one
		// target is a candidate like a live grant; one with a wildcard
		// covers an explicit selection.
		{name: "only standing", standing: []RuleSummary{notCF, standingDNS}, want: "dns@example.net"},
		{name: "standing and live", live: []RequestPairResult{dns}, standing: []RuleSummary{standingDNS}},
		{name: "standing selected", selected: "dns@example.net", live: []RequestPairResult{dns}, standing: []RuleSummary{standingDNS}, want: "dns@example.net"},
		{name: "standing zones unselected", standing: []RuleSummary{standingZones}},
		{name: "standing zones selected", selected: "dns@Example.ORG", standing: []RuleSummary{standingZones}, want: "dns@example.org"},
		{name: "Baxter checks the target", selected: "dns@account", standing: []RuleSummary{standingZones}, want: "dns@account"},
		{name: "standing scopes selected", selected: "workers@account", standing: []RuleSummary{standingAll}, want: "workers@account"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok, err := selectCloudflareGrant(tc.selected, tc.live, tc.standing, now)
			switch {
			case tc.err != nil:
				if !errors.Is(err, tc.err) {
					t.Fatalf("got %v; want %v", err, tc.err)
				}
			case err != nil || ok != (tc.want != "") || (ok && got.String() != tc.want):
				t.Fatalf("got %q, %t, %v; want %q", got, ok, err, tc.want)
			}
		})
	}
}

func TestCloudflareWiringEnviron(t *testing.T) {
	parent := []string{
		"PATH=/bin", "HOME=/home/agent", "CLOUDFLARE_ACCOUNT_ID=acct",
		"CLOUDFLARE_API_TOKEN=ambient", "CLOUDFLARE_API_BASE_URL=https://elsewhere.example/client/v4",
		"NODE_EXTRA_CA_CERTS=/ambient.pem", "BX_CLIENT_TOKEN=bootstrap",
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
	// With BX_CA_FILE=system there is no CA file, so Node's own setting stays.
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
	env["NODE_EXTRA_CA_CERTS"] = ambientPath
	if got, err := nodeExtraCABundle(getenv); !bytes.Equal(got, ambient) || err != nil {
		t.Fatalf("system: %q, %v", got, err)
	}
}

// TestCloudflareGatewayFailure checks that a failure to use Baxter is a
// CloudflareGatewayError, so bx cf still runs cf, unless the caller's context
// ended, which stops bx cf.
func TestCloudflareGatewayFailure(t *testing.T) {
	cause := ErrGatewayLocked
	var gatewayErr *CloudflareGatewayError
	if err := cloudflareGatewayFailure(t.Context(), cause); !errors.As(err, &gatewayErr) || !errors.Is(err, ErrGatewayLocked) {
		t.Fatalf("live context: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := cloudflareGatewayFailure(ctx, cause); errors.As(err, &gatewayErr) || err != cause {
		t.Fatalf("ended context: %v", err)
	}
}
