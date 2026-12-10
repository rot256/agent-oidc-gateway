package credservice

import (
	"net/http"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/cloudflare"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	cffake "github.com/rot256/agent-oidc-gateway/internal/testfixture/cloudflare"
)

// Standing access records nothing for a bearer the gateway cannot serve: an
// unconfigured Hetzner project under a wildcard-project rule, or a secret
// with no configured destination under a wildcard rule. The refusal leaves
// the identity without an authority slot or record.
func TestStandingBearerRecordsOnlyServable(t *testing.T) {
	for name, audience := range map[string]string{
		"unconfigured Hetzner project": "hetzner/unconfigured",
		"unconfigured secret":          "token/unconfigured@https://api.example.com",
	} {
		t.Run(name, func(t *testing.T) {
			cfg := standingConfig(t)
			cfg.CredentialGroups["standing"] = append(cfg.CredentialGroups["standing"], "hcloud:read *", "token:use *")
			mgr, _ := newStandingManager(t, cfg)
			peer, identity := enrollTestPeer(t, mgr)
			controlProblem(t, control(mgr, t.Context(), peer, http.MethodPost, routeBearers,
				`{"audience":"`+audience+`"}`), http.StatusForbidden)
			mgr.core.mu.Lock()
			s := mgr.core.active[identity.ID()]
			records := 0
			if s != nil {
				records = len(s.grants)
			}
			mgr.core.unlock()
			if s != nil {
				t.Fatalf("a refused bearer started an authority slot with %d standing records", records)
			}
		})
	}
}

// A failed Cloudflare lookup for standing access is reported as a lookup
// failure, not as a missing grant: no gw add would help.
func TestStandingCloudflareLookupFailure(t *testing.T) {
	fake := cffake.New(t, false)
	cfg := testConfig()
	cfg.CredentialGroups["dns"] = []string{"cloudflare:dns *"}
	cfg.Access["dns"] = &config.AccessEntry{None: true}
	cfg.Cloudflare = &cloudflare.Config{
		AccountID: cffake.AccountID, APIToken: secret.New(cffake.AdminToken), EgressIPs: []string{"127.0.0.1/32"},
		Scopes: map[string]cloudflare.Scope{"dns": {PermissionGroups: []string{cffake.DNSWriteID}}},
	}
	mgr, _ := newStandingManager(t, cfg, WithCloudflareOptions(cloudflare.WithBaseURL(fake.BaseURL()), cloudflare.WithUpstreamCA(fake.CAPEM)))
	peer, _ := enrollTestPeer(t, mgr)

	fake.SetZoneLookupUnavailable(true)
	p := controlProblem(t, control(mgr, t.Context(), peer, http.MethodPost, routeBearers,
		`{"audience":"cloudflare/dns@example.com"}`), http.StatusBadGateway)
	if p.Code != errcode.UpstreamUnavailable {
		t.Fatalf("unavailable Cloudflare lookup reported as %q", p.Code)
	}

	fake.SetZoneLookupUnavailable(false)
	p = controlProblem(t, control(mgr, t.Context(), peer, http.MethodPost, routeBearers,
		`{"audience":"cloudflare/dns@not-in-account.example"}`), http.StatusBadRequest)
	if p.Code != errcode.InvalidTarget {
		t.Fatalf("zone outside the account reported as %q", p.Code)
	}
}
