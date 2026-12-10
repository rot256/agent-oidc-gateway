package credservice

import (
	"net/http"
	"testing"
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
