package hcloudproxy

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func TestRecheckDNS(t *testing.T) {
	h := newTestHarness(t)
	h.api.seed("staging", "/zones", 201, "other.org", map[string]string{}, nil)
	zoneTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"})
	recTok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"})

	runProbes(t, h, zoneTok, []probe{
		{"F7 zone delete", "DELETE", cl + "/zones/example.com", ``, "deny"},
		{"F7 zone delete by id", "DELETE", cl + "/zones/200", ``, "deny"},
		{"F7 zone create", "POST", cl + "/zones", `{"name":"example.com","mode":"primary","zonefile":"x"}`, "deny"},
		{"F7 import", "POST", cl + "/zones/example.com/actions/import_zonefile", `{"zonefile":"x"}`, "deny"},
		{"other zone by id", "POST", cl + "/zones/201/actions/change_ttl", `{"ttl":60}`, "deny"},
		{"other zone rrset by id", "POST", cl + "/zones/201/rrsets", `{"name":"www","type":"A","records":[{"value":"1.2.3.4"}]}`, "deny"},
		{"N2 zone labels", "PUT", cl + "/zones/example.com", `{"labels":{"env":"dev"}}`, "deny"},
		{"zone NS allowed zone-wide", "POST", cl + "/zones/example.com/rrsets", `{"name":"sub","type":"NS","records":[{"value":"ns1.x."}]}`, "allow"},
	})
	runProbes(t, h, recTok, []probe{
		{"F11 NS create", "POST", cl + "/zones/example.com/rrsets", `{"name":"www","type":"NS","records":[{"value":"ns1.attacker."}]}`, "deny"},
		{"F11 ns lowercase", "POST", cl + "/zones/example.com/rrsets", `{"name":"www","type":"ns","records":[{"value":"ns1.attacker."}]}`, "deny"},
		{"F11 NS padded", "POST", cl + "/zones/example.com/rrsets", `{"name":"www","type":" NS","records":[{"value":"ns1.attacker."}]}`, "deny"},
		{"F11 DS", "POST", cl + "/zones/example.com/rrsets", `{"name":"www","type":"DS","records":[{"value":"1 2 3 ab"}]}`, "deny"},
		{"F11 type missing", "POST", cl + "/zones/example.com/rrsets", `{"name":"www","records":[{"value":"1.2.3.4"}]}`, "deny"},
		{"F11 NS via set_records", "POST", cl + "/zones/example.com/rrsets/www/NS/actions/set_records", `{"records":[{"value":"ns1.attacker."}]}`, "deny"},
		{"F11 NS via add_records lower", "POST", cl + "/zones/example.com/rrsets/www/ns/actions/add_records", `{"records":[{"value":"ns1.attacker."}]}`, "deny"},
		{"F11 NS via id path", "POST", cl + "/zones/200/rrsets/www/NS/actions/add_records", `{"records":[{"value":"ns1.attacker."}]}`, "deny"},
		{"F11 NS delete", "DELETE", cl + "/zones/example.com/rrsets/www/NS", ``, "deny"},
		{"other name", "POST", cl + "/zones/example.com/rrsets", `{"name":"mail","type":"A","records":[{"value":"1.2.3.4"}]}`, "deny"},
		{"subname", "POST", cl + "/zones/example.com/rrsets", `{"name":"a.www","type":"A","records":[{"value":"1.2.3.4"}]}`, "deny"},
		{"wildcard below", "POST", cl + "/zones/example.com/rrsets", `{"name":"*.www","type":"A","records":[{"value":"1.2.3.4"}]}`, "deny"},
		{"fqdn name", "POST", cl + "/zones/example.com/rrsets", `{"name":"www.example.com.","type":"A","records":[{"value":"1.2.3.4"}]}`, "deny"},
		{"zone put labels", "PUT", cl + "/zones/example.com", `{"labels":{"a":"b"}}`, "deny"},
		{"A record", "POST", cl + "/zones/example.com/rrsets", `{"name":"www","type":"A","records":[{"value":"1.2.3.4"}]}`, "allow"},
		{"CNAME record", "POST", cl + "/zones/example.com/rrsets", `{"name":"WWW","type":"CNAME","records":[{"value":"evil.example.net."}]}`, "allow"},
	})

	t.Run("F12_reads", func(t *testing.T) {
		for _, c := range []struct {
			tok, path string
			want      int
		}{
			{recTok, "/actions/123456", 403},
			{recTok, "/zones/actions/123456", 403},
			{recTok, "/zones", 403},
			{recTok, "/servers", 403},
			{recTok, "/zones/example.com/actions/1", 403},
			{recTok, "/zones/example.com/zonefile", 403},
			{recTok, "/zones/example.com/rrsets", 403},
			{recTok, "/zones/201", 403},
			{recTok, "/zones/other.org", 403},
			{recTok, "/zones/example.com/rrsets/mail/A", 403},
			{zoneTok, "/actions/123456", 403},
			{zoneTok, "/zones/201/rrsets", 403},
		} {
			rec := h.do("GET", cl+c.path, c.tok, "")
			if rec.Code != c.want {
				t.Errorf("GET %s: got %d want %d (%s)", c.path, rec.Code, c.want, rec.Body.String())
			}
		}
	})

	t.Run("F8_managed_cert_coverage", func(t *testing.T) {
		zw, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"})
		rw, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"})
		mc := func(d string) string {
			return fmt.Sprintf(`{"name":"c","type":"managed","domain_names":[%s]}`, d)
		}
		runProbes(t, h, zw, []probe{
			{"zone-wide other zone", "POST", cl + "/certificates", mc(`"login.other.org"`), "deny"},
			{"zone-wide suffix trick", "POST", cl + "/certificates", mc(`"evilexample.com"`), "deny"},
			{"zone-wide mixed", "POST", cl + "/certificates", mc(`"a.example.com","b.other.org"`), "deny"},
			{"zone-wide trailing dot", "POST", cl + "/certificates", mc(`"a.example.com."`), "deny"},
			{"zone-wide empty list", "POST", cl + "/certificates", mc(``), "deny"},
			{"zone-wide ok", "POST", cl + "/certificates", mc(`"a.example.com","*.example.com","EXAMPLE.com"`), "allow"},
		})
		runProbes(t, h, rw, []probe{
			{"record: other name", "POST", cl + "/certificates", mc(`"login.example.com"`), "deny"},
			{"record: apex", "POST", cl + "/certificates", mc(`"example.com"`), "deny"},
			{"record: wildcard", "POST", cl + "/certificates", mc(`"*.example.com"`), "deny"},
			{"record: wildcard below", "POST", cl + "/certificates", mc(`"*.www.example.com"`), "deny"},
			{"record: sub", "POST", cl + "/certificates", mc(`"a.www.example.com"`), "deny"},
			{"record: ok", "POST", cl + "/certificates", mc(`"www.example.com"`), "allow"},
		})
	})
}

// TestRecheckNewFindingsDNS covers the DNS findings of the second review
// round. Each subtest reproduced a weakness before the fix.
func TestRecheckNewFindingsDNS(t *testing.T) {
	// N2: the zone label that bounds label-scoped dangerous DNS operations
	// cannot be set through a DNS grant, and changing it needs hcloud:write
	// with the usual label rules.
	t.Run("N2_zone_labels_follow_write_rules", func(t *testing.T) {
		h := newTestHarness(t)
		h.api.seed("staging", "/zones", 201, "other.org", map[string]string{}, nil)
		tok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/other.org"},
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=dev]"},
		)
		mustDeny(t, h, "POST", cl+"/zones/other.org/actions/import_zonefile", tok, `{"zonefile":"x"}`)
		mustDeny(t, h, "DELETE", cl+"/zones/other.org", tok, ``)
		mustDeny(t, h, "PUT", cl+"/zones/other.org", tok, `{"labels":{"env":"dev","anything":"goes"}}`)
		mustDeny(t, h, "PUT", cl+"/zones/other.org", tok, `{"labels":{"env":"dev"}}`)
		mustDeny(t, h, "POST", cl+"/zones/other.org/actions/import_zonefile", tok, `{"zonefile":"x"}`)
		mustDeny(t, h, "DELETE", cl+"/zones/other.org", tok, ``)

		// A DNS-only grant cannot change labels even on its own zone.
		dnsOnly, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"})
		mustDeny(t, h, "PUT", cl+"/zones/example.com", dnsOnly, `{"labels":{"env":"dev"}}`)

		// Label-scoped write: same rules as other resources.
		w, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
		mustDeny(t, h, "PUT", cl+"/zones/other.org", w, `{"labels":{"env":"dev"}}`)           // zone not in scope
		mustDeny(t, h, "PUT", cl+"/zones/example.com", w, `{"labels":{"env":"prod"}}`)        // ownership label change
		mustDeny(t, h, "PUT", cl+"/zones/example.com", w, `{"labels":{"env":"dev","a":"b"}}`) // key not in agent_label_keys
		fw := mustForward(t, h, "PUT", cl+"/zones/example.com", w, `{"labels":{"env":"dev"}}`)
		if fw.Path != "/v1/zones/200" {
			t.Errorf("zone label update not forwarded by zone ID: %s", fw.Path)
		}
		wl := newTestHarnessWithAgentLabels(t, []string{"team"})
		wlTok, _, _ := wl.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})
		mustForward(t, wl, "PUT", cl+"/zones/example.com", wlTok, `{"labels":{"env":"dev","team":"a"}}`)

		// Unscoped write may set ordinary zone labels only. Zone creation with ordinary labels needs write too.
		all, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})
		mustDeny(t, h, "PUT", cl+"/zones/other.org", all, `{"labels":{"env":"dev"}}`)
		mustForward(t, h, "PUT", cl+"/zones/other.org", all, `{"labels":{"app":"dev"}}`)
		dangerDNS, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/new.org"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"})
		mustDeny(t, h, "POST", cl+"/zones", dangerDNS, `{"name":"new.org","mode":"primary","labels":{"env":"dev"}}`)
		mustForward(t, h, "POST", cl+"/zones", dangerDNS, `{"name":"new.org","mode":"primary"}`)

		// Label-scoped dangerous DNS operations use the zone's labels as they
		// were before the request.
		scoped, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging[env=dev]"})
		mustForward(t, h, "POST", cl+"/zones/example.com/actions/import_zonefile", scoped, `{"zonefile":"x"}`)
		h.api.seed("staging", "/zones", 200, "example.com", map[string]string{"env": "prod"}, nil)
		mustDeny(t, h, "POST", cl+"/zones/example.com/actions/import_zonefile", scoped, `{"zonefile":"x"}`)
	})

	// N3: TSIG keys are redacted from every zone response.
	t.Run("N3_tsig_key_redacted_on_mutations", func(t *testing.T) {
		h := newTestHarness(t)
		h.api.seed("staging", "/zones", 202, "sec.org", map[string]string{"k": "v"}, map[string]any{
			"mode":                "secondary",
			"primary_nameservers": []any{map[string]any{"address": "198.51.100.1", "port": 53, "tsig_algorithm": "hmac-sha256", "tsig_key": "c2VjcmV0LXRzaWcta2V5"}},
		})
		tok, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/sec.org"},
			credservice.PairInput{Permission: "hcloud:write", Target: "staging"},
			credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"})
		get := h.do("GET", cl+"/zones/sec.org", tok, "")
		if get.Code != http.StatusOK || strings.Contains(get.Body.String(), "c2VjcmV0LXRzaWcta2V5") {
			t.Fatalf("GET leaks TSIG key: %d %s", get.Code, get.Body.String())
		}
		put := h.do("PUT", cl+"/zones/sec.org", tok, `{"labels":{"k":"v"}}`)
		if put.Code != http.StatusOK || strings.Contains(put.Body.String(), "c2VjcmV0LXRzaWcta2V5") {
			t.Fatalf("PUT leaks TSIG key: %d %s", put.Code, put.Body.String())
		}
		if !strings.Contains(put.Body.String(), "[REDACTED]") {
			t.Fatalf("PUT response lost the redacted zone: %s", put.Body.String())
		}
	})

	// N6: certificate coverage follows zone cuts inside the project.
	t.Run("N6_managed_cert_child_zone", func(t *testing.T) {
		h := newTestHarness(t)
		h.api.seed("staging", "/zones", 203, "prod.example.com", map[string]string{}, nil)
		parent, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"})
		mc := func(d string) string {
			return fmt.Sprintf(`{"name":"c","type":"managed","domain_names":[%s]}`, d)
		}
		mustDeny(t, h, "POST", cl+"/zones/prod.example.com/rrsets", parent, `{"name":"login","type":"A","records":[{"value":"1.2.3.4"}]}`)
		mustDeny(t, h, "POST", cl+"/certificates", parent, mc(`"login.prod.example.com"`))
		mustDeny(t, h, "POST", cl+"/certificates", parent, mc(`"prod.example.com"`))
		mustDeny(t, h, "POST", cl+"/certificates", parent, mc(`"*.prod.example.com"`))
		mustDeny(t, h, "POST", cl+"/certificates", parent, mc(`"www.example.com","a.prod.example.com"`))
		mustForward(t, h, "POST", cl+"/certificates", parent, mc(`"www.example.com","deep.www.example.com"`))
		// *.example.com also matches the apex prod.example.com, a separate zone.
		mustDeny(t, h, "POST", cl+"/certificates", parent, mc(`"*.example.com"`))

		child, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/prod.example.com"})
		mustForward(t, h, "POST", cl+"/certificates", child, mc(`"login.prod.example.com","*.prod.example.com"`))
		both, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com"},
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/prod.example.com/@"})
		mustForward(t, h, "POST", cl+"/certificates", both, mc(`"*.example.com"`))
		mustDeny(t, h, "POST", cl+"/certificates", child, mc(`"www.example.com"`))

		// A name in no hosted zone cannot be validated and is refused.
		other, _, _ := h.grantToken(
			credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"},
			credservice.PairInput{Permission: "hcloud:dns", Target: "staging/not-hosted.org"})
		mustDeny(t, h, "POST", cl+"/certificates", other, mc(`"not-hosted.org"`))

		// Retry re-checks the existing certificate's names the same way.
		h.api.seed("staging", "/certificates", 112, "managed-cert", map[string]string{"env": "dev"}, map[string]any{
			"type": "managed", "domain_names": []any{"login.prod.example.com"},
		})
		mustDeny(t, h, "POST", cl+"/certificates/112/actions/retry", parent, ``)
		mustForward(t, h, "POST", cl+"/certificates/112/actions/retry", child, ``)
	})
}

// N3: every zone route, for every method, returns TSIG keys redacted, and a
// zone response that cannot be parsed is refused instead of passed through.
func TestZoneResponsesNeverCarryTSIGKeys(t *testing.T) {
	const secret = "dHNpZy1rZXktdGhhdC1tdXN0LW5vdC1sZWFr"
	h := newTestHarness(t)
	secZone := map[string]any{
		"mode":                "secondary",
		"primary_nameservers": []any{map[string]any{"address": "198.51.100.1", "port": 53, "tsig_algorithm": "hmac-sha256", "tsig_key": secret}},
	}
	tok, _, _ := h.grantToken(
		credservice.PairInput{Permission: "hcloud:read", Target: "staging"},
		credservice.PairInput{Permission: "hcloud:write", Target: "staging"},
		credservice.PairInput{Permission: "hcloud:dangerous", Target: "staging"},
		credservice.PairInput{Permission: "hcloud:dns", Target: "staging/sec.org"})

	bodies := map[string]string{
		"POST /zones":                                        `{"name":"sec.org","mode":"primary"}`,
		"PUT /zones/{id_or_name}":                            `{"labels":{"k":"v"}}`,
		"POST /zones/{id_or_name}/rrsets":                    `{"name":"www","type":"A","records":[{"value":"198.51.100.7"}]}`,
		"PUT /zones/{id_or_name}/rrsets/{rr_name}/{rr_type}": `{"labels":{"a":"b"}}`,
	}
	actionBodies := map[string]string{
		"change_primary_nameservers": `{"primary_nameservers":[{"address":"198.51.100.1"}]}`,
		"change_protection":          `{"delete":true}`,
		"change_ttl":                 `{"ttl":300}`,
		"import_zonefile":            `{"zonefile":"x"}`,
		"add_records":                `{"records":[{"value":"198.51.100.7"}]}`,
		"remove_records":             `{"records":[{"value":"198.51.100.7"}]}`,
		"set_records":                `{"records":[{"value":"198.51.100.7"}]}`,
		"update_records":             `{"records":[{"value":"198.51.100.7"}]}`,
	}
	rrBodies := map[string]string{
		"change_protection": `{"change":true}`,
		"change_ttl":        `{"ttl":60}`,
	}
	repl := strings.NewReplacer("{id_or_name}", "sec.org", "{id}", "1", "{action_id}", "1", "{rr_name}", "www", "{rr_type}", "A")

	for _, mode := range []struct {
		name    string
		secret  string
		garbage string // which upstream responses are not JSON
		reads   bool   // exercise GET routes (true) or mutations (false)
	}{
		{"tsig_in_read_response", secret, "", true},
		{"tsig_in_mutation_response", secret, "", false},
		{"unparseable_read_response", "", "all", true},
		{"unparseable_mutation_response", "", "mutations", false},
	} {
		t.Run(mode.name, func(t *testing.T) {
			h.api.setZoneResponseMode(mode.secret, mode.garbage)
			defer h.api.setZoneResponseMode("", "")
			n := 0
			for _, rt := range CloudRoutes {
				if !isZoneRoute(rt) || (rt.Method == http.MethodGet) != mode.reads {
					continue
				}
				n++
				// Earlier routes may delete or change the zone; start each from the seed.
				h.api.seed("staging", "/zones", 202, "sec.org", map[string]string{"k": "v"}, secZone)
				key := rt.Method + " " + rt.Template
				body, ok := bodies[key]
				if !ok && rt.Action != "" {
					if strings.Contains(rt.Template, "/rrsets/") {
						if b, ok := rrBodies[rt.Action]; ok {
							body = b
						} else {
							body = actionBodies[rt.Action]
						}
					} else {
						body = actionBodies[rt.Action]
					}
				}
				rec := h.do(rt.Method, cl+repl.Replace(rt.Template), tok, body)
				got := rec.Body.String()
				if strings.Contains(got, secret) {
					t.Errorf("%s leaks the TSIG key: %d %s", key, rec.Code, got)
				}
				if mode.garbage != "" {
					if rec.Code != http.StatusBadGateway || !strings.Contains(got, "invalid zone response") {
						t.Errorf("%s passed an unparseable zone response through: %d %s", key, rec.Code, got)
					}
					continue
				}
				if rec.Code == http.StatusForbidden || rec.Code >= 500 {
					t.Errorf("%s was not allowed for the test grant: %d %s", key, rec.Code, got)
				}
				if rec.Code < 300 && !strings.Contains(got, "[REDACTED]") {
					t.Errorf("%s response is missing the redacted zone: %d %s", key, rec.Code, got)
				}
			}
			if n < 8 {
				t.Fatalf("only %d zone routes exercised", n)
			}
		})
	}
}
