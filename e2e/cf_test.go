//go:build e2e

package e2e_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

// TestCFStandingWildcardSelection runs gw cf under an approval-free
// Cloudflare rule for every zone. A selection naming a zone the gateway can
// resolve gets a bearer; one naming a zone the gateway cannot use is a usage
// error with the gateway's reason (exit 2, cf not started), not an unusable
// gateway.
func TestCFStandingWildcardSelection(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	gw := buildRunGW(t, root)
	work, native, home := filepath.Join(root, "work"), filepath.Join(root, "native"), filepath.Join(root, "home")
	for _, dir := range []string{work, native, home} {
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	writeHCloudOracleFile(t, filepath.Join(native, "cf"),
		"#!/bin/sh\necho \"cf $CLOUDFLARE_API_TOKEN $CLOUDFLARE_API_BASE_URL\"\n", 0o700)
	f := newConfiguredBearerFixture(t, time.Hour, func(cfg *config.Config) {
		cfg.CredentialGroups["cloudflare-standing"] = []string{"cloudflare:dns *"}
		cfg.Access["cloudflare-standing"] = &config.AccessEntry{None: true}
	})
	env := append(runTestEnv(home, f.gateway), "PATH="+native+":/usr/bin:/bin")
	run := func(extra ...string) commandResult {
		t.Helper()
		return runCommand(t, work, append(slices.Clone(env), extra...), gw, "cf", "zones", "list")
	}
	if got := runCommand(t, work, append(slices.Clone(env), "GW_CLIENT_TOKEN="+enrolled.Token), gw, "init", "--name", "cf-wildcard"); got.code != 0 {
		t.Fatalf("init: %+v", got)
	}

	if got := run("GW_CLOUDFLARE_GRANT=dns@example.com"); got.code != 0 || !strings.HasPrefix(got.out, "cf "+bearer.ForwardPrefix) || got.err != "" {
		t.Fatalf("selection a wildcard standing rule covers: %+v", got)
	}

	got := run("GW_CLOUDFLARE_GRANT=dns@unknown.example")
	if got.code != 2 || got.out != "" {
		t.Fatalf("unresolvable selection: %+v, want exit 2 before cf starts", got)
	}
	for _, want := range []string{
		"gw cf: invalid Cloudflare selection: GW_CLOUDFLARE_GRANT=dns@unknown.example: ",
		"zone is not in the Cloudflare account",
	} {
		if !strings.Contains(got.err, want) {
			t.Errorf("stderr %q lacks %q", got.err, want)
		}
	}
	if strings.Contains(got.err, "will fail") {
		t.Errorf("stderr reports an unusable gateway: %q", got.err)
	}
}
