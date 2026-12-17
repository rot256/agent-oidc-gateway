//go:build e2e

package e2e_test

import (
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func (f *bearerFixture) checkCF(t *testing.T, client *http.Client, route string, values []string, auth string, status int) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, f.gateway.agentOrigin+route, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range values {
		req.Header.Add(cloudflare.SelectorHeader, v)
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != status {
		t.Errorf("selector %q got %d, want %d", values, resp.StatusCode, status)
	}
}

func TestCFStandingWildcardSelection(t *testing.T) {
	f := newConfiguredBearerFixture(t, time.Hour, func(cfg *config.Config) {
		cfg.CredentialGroups["cloudflare-standing"] = []string{"cloudflare:dns *"}
		cfg.Access["cloudflare-standing"] = &config.AccessEntry{None: true}
	})
	path := forwardRoute(f.cf.Server.URL) + "/client/v4/zones/" + f.cf.ZoneID("example.com") + "/dns_records"
	const selectDNS = "dns@example.com"
	f.checkCF(t, f.plain, path, []string{selectDNS}, "", http.StatusUnauthorized)
	f.checkCF(t, f.owner, path, []string{"dns@unknown.example"}, "", http.StatusBadRequest)
	f.checkCF(t, f.owner, path, []string{selectDNS, selectDNS}, "", http.StatusBadRequest)
	f.checkCF(t, f.owner, path, []string{selectDNS}, "Bearer local", http.StatusBadRequest)
	f.checkCF(t, f.owner, forwardRoute(f.upstream.URL)+"/ok", []string{selectDNS}, "", http.StatusBadRequest)
	f.checkCF(t, f.owner, path, []string{"dns@*"}, "", http.StatusForbidden)
	if len(f.cf.SeenProtectedAuth()) != 0 || len(f.cf.Snapshot()) != 0 {
		t.Fatal("invalid selector reached Cloudflare or minted access")
	}
	f.checkCF(t, f.owner, path, []string{selectDNS}, "", http.StatusOK)
	if len(f.cf.SeenProtectedAuth()) != 1 {
		t.Fatal("missing Cloudflare request")
	}
}

func TestCFSelectorRequiresOwnGrant(t *testing.T) {
	f := newBearerFixture(t, time.Hour)
	f.grant(t, "cloudflare:dns", "example.com")
	_, leaf := f.gateway.enroll(t, f.plain, enrolled.Token)
	other := f.gateway.agent(t, leaf)
	route := forwardRoute(f.cf.Server.URL) + "/client/v4/zones/" + f.cf.ZoneID("example.com") + "/dns_records"
	f.checkCF(t, f.owner, route, []string{"dns@example.com"}, "", http.StatusOK)
	f.checkCF(t, other, route, []string{"dns@example.com"}, "", http.StatusForbidden)
	if len(f.cf.SeenProtectedAuth()) != 1 {
		t.Fatal("the second agent reached Cloudflare with another agent's grant")
	}
}
