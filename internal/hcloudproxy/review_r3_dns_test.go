package hcloudproxy

import (
	"net/http"
	"strings"
	"testing"
)

func TestR3ZoneLabels(t *testing.T) {
	h := newTestHarnessWithAgentLabels(t, []string{"note"})
	h.api.seed("staging", "/zones", 201, "other.org", map[string]string{}, nil)
	h.api.seed("staging", "/zones", 202, "mine.org", map[string]string{"env": "dev", "owner": "ops"}, nil)
	full, _, _ := h.grantToken(pi("hcloud:dns", "staging/other.org"), pi("hcloud:dns", "staging/mine.org"),
		pi("hcloud:write", "staging[env=dev]"), pi("hcloud:dangerous", "staging[env=dev]"))
	dnsOnly, _, _ := h.grantToken(pi("hcloud:dns", "staging/mine.org"))
	dnsDanger, _, _ := h.grantToken(pi("hcloud:dns", "staging/other.org"), pi("hcloud:dns", "staging/mine.org"), pi("hcloud:dangerous", "staging[env=dev]"))
	dnsDangerAll, _, _ := h.grantToken(pi("hcloud:dns", "staging/new.org"), pi("hcloud:dangerous", "staging"))
	writeOnly, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"))

	runProbes(t, h, full, []probe{
		{"label unlabelled zone", "PUT", cl + "/zones/other.org", `{"labels":{"env":"dev"}}`, "deny"},
		{"label unlabelled zone by id", "PUT", cl + "/zones/201", `{"labels":{"env":"dev"}}`, "deny"},
		{"label unlabelled zone, case", "PUT", cl + "/zones/OTHER.org", `{"labels":{"env":"dev"}}`, "deny"},
		{"dangerous on unlabelled", "DELETE", cl + "/zones/other.org", "", "deny"},
		{"import on unlabelled", "POST", cl + "/zones/other.org/actions/import_zonefile", `{"zonefile":"x"}`, "deny"},
		{"own zone: drop foreign label", "PUT", cl + "/zones/mine.org", `{"labels":{"env":"dev"}}`, "deny"},
		{"own zone: drop ownership", "PUT", cl + "/zones/mine.org", `{"labels":{"owner":"ops"}}`, "deny"},
		{"own zone: change ownership", "PUT", cl + "/zones/mine.org", `{"labels":{"env":"prod","owner":"ops"}}`, "deny"},
		{"own zone: add non-allowlisted", "PUT", cl + "/zones/mine.org", `{"labels":{"env":"dev","owner":"ops","x":"y"}}`, "deny"},
		{"own zone: add allowlisted", "PUT", cl + "/zones/mine.org", `{"labels":{"env":"dev","owner":"ops","note":"y"}}`, "allow"},
		{"own zone: empty body", "PUT", cl + "/zones/mine.org", `{}`, "allow"},
		{"dangerous on own", "POST", cl + "/zones/mine.org/actions/import_zonefile", `{"zonefile":"x"}`, "allow"},
	})
	runProbes(t, h, dnsOnly, []probe{
		{"dns-only cannot PUT zone", "PUT", cl + "/zones/mine.org", `{"labels":{"env":"dev","owner":"ops"}}`, "deny"},
	})
	runProbes(t, h, dnsDanger, []probe{
		{"dns+danger cannot PUT zone", "PUT", cl + "/zones/other.org", `{"labels":{"env":"dev"}}`, "deny"},
		{"dns+danger: unlabelled delete", "DELETE", cl + "/zones/other.org", "", "deny"},
		{"dns+danger: labelled delete", "DELETE", cl + "/zones/mine.org", "", "allow"},
	})
	runProbes(t, h, dnsDangerAll, []probe{
		{"zone create with labels, no write", "POST", cl + "/zones", `{"name":"new.org","mode":"primary","labels":{"env":"dev"}}`, "deny"},
		{"zone create, no labels", "POST", cl + "/zones", `{"name":"new.org","mode":"primary"}`, "allow"},
	})
	runProbes(t, h, writeOnly, []probe{
		{"write-only, foreign zone", "PUT", cl + "/zones/other.org", `{"labels":{"env":"dev"}}`, "deny"},
		{"write-only, cannot touch records", "POST", cl + "/zones/mine.org/rrsets", `{"name":"a","type":"A","records":[{"value":"1.2.3.4"}]}`, "deny"},
		{"write-only, cannot delete", "DELETE", cl + "/zones/mine.org", "", "deny"},
	})
	h.api.seed("staging", "/zones", 202, "mine.org", map[string]string{"env": "dev", "owner": "ops"}, nil)
	w := mustForward(t, h, "POST", cl+"/zones/mine.org/rrsets", full, `{"name":"a","type":"A","records":[{"value":"1.2.3.4"}]}`)
	if w.Path != "/v1/zones/202/rrsets" {
		t.Errorf("zone path not pinned: %s", w.Path)
	}
	w = mustForward(t, h, "POST", cl+"/zones/mine.org/rrsets/www/A/actions/add_records", full, `{"records":[{"value":"1.2.3.4"}]}`)
	if w.Path != "/v1/zones/202/rrsets/www/A/actions/add_records" {
		t.Errorf("rrset path not pinned: %s", w.Path)
	}
}

// R1 for zones (was part of TestR3Hole_WriteAllRelabelsIntoScopedDangerous):
// project-wide write cannot label a zone into a dangerous grant's scope.
func TestR3WriteAllCannotRelabelZone(t *testing.T) {
	h := newTestHarness(t)
	h.api.seed("staging", "/zones", 201, "other.org", map[string]string{}, nil)
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dangerous", "staging[env=dev]"), pi("hcloud:dns", "staging/other.org"))
	mustDeny(t, h, "DELETE", cl+"/zones/other.org", tok, "")
	mustDeny(t, h, "PUT", cl+"/zones/other.org", tok, `{"labels":{"env":"dev"}}`)
	mustDeny(t, h, "PUT", cl+"/zones/201", tok, `{"labels":{"env":"dev"}}`)
	mustDeny(t, h, "DELETE", cl+"/zones/other.org", tok, "")
	mustForward(t, h, "PUT", cl+"/zones/other.org", tok, `{"labels":{"team":"a"}}`)
	all, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dangerous", "staging"), pi("hcloud:dangerous", "staging[env=dev]"), pi("hcloud:dns", "staging/new.org"))
	mustDeny(t, h, "POST", cl+"/zones", all, `{"name":"new.org","mode":"primary","labels":{"env":"dev"}}`)
	mustForward(t, h, "POST", cl+"/zones", all, `{"name":"new.org","mode":"primary","labels":{"team":"a"}}`)
}

func TestR3CertificateLongestZone(t *testing.T) {
	h := newTestHarness(t)
	h.api.seed("staging", "/zones", 203, "prod.example.com", map[string]string{}, nil)
	h.api.seed("staging", "/zones", 204, "www.example.com", map[string]string{}, nil)
	h.api.seed("staging", "/zones", 205, "deep.sub.example.com", map[string]string{}, nil)
	parent, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dns", "staging/example.com"))
	both, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dns", "staging/example.com"), pi("hcloud:dns", "staging/prod.example.com"))
	all3, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dns", "staging/example.com"), pi("hcloud:dns", "staging/prod.example.com"), pi("hcloud:dns", "staging/www.example.com/@"))
	rec, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dns", "staging/example.com/www"), pi("hcloud:dns", "staging/example.com/api"))
	absent, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dns", "staging/absent.net"))
	c := func(names string) string { return `{"name":"c","type":"managed","domain_names":[` + names + `]}` }
	runProbes(t, h, parent, []probe{
		{"in parent", "POST", cl + "/certificates", c(`"a.example.com","example.com"`), "allow"},
		{"near-miss label", "POST", cl + "/certificates", c(`"xprod.example.com"`), "allow"},
		{"child zone apex", "POST", cl + "/certificates", c(`"prod.example.com"`), "deny"},
		{"child zone name", "POST", cl + "/certificates", c(`"login.prod.example.com"`), "deny"},
		{"child zone wildcard", "POST", cl + "/certificates", c(`"*.prod.example.com"`), "deny"},
		{"child zone upper", "POST", cl + "/certificates", c(`"LOGIN.PROD.example.com"`), "deny"},
		{"mixed", "POST", cl + "/certificates", c(`"a.example.com","b.prod.example.com"`), "deny"},
		// Wildcards match the apex of every hosted zone directly below the base.
		{"parent wildcard over child apexes", "POST", cl + "/certificates", c(`"*.example.com"`), "deny"},
		{"wildcard below the deeper zone's parent", "POST", cl + "/certificates", c(`"*.sub.example.com"`), "deny"},
	})
	runProbes(t, h, both, []probe{
		{"both zones", "POST", cl + "/certificates", c(`"a.example.com","b.prod.example.com","*.prod.example.com"`), "allow"},
		{"wildcard, one child apex uncovered", "POST", cl + "/certificates", c(`"*.example.com"`), "deny"},
	})
	runProbes(t, h, all3, []probe{
		{"wildcard, every child apex covered", "POST", cl + "/certificates", c(`"*.example.com"`), "allow"},
	})
	runProbes(t, h, rec, []probe{
		{"record grant, own name", "POST", cl + "/certificates", c(`"api.example.com"`), "allow"},
		{"record grant, name is a child zone", "POST", cl + "/certificates", c(`"www.example.com"`), "deny"},
		{"record grant, wildcard", "POST", cl + "/certificates", c(`"*.api.example.com"`), "deny"},
		{"record grant, below", "POST", cl + "/certificates", c(`"x.api.example.com"`), "deny"},
	})
	runProbes(t, h, absent, []probe{
		{"granted zone not in project", "POST", cl + "/certificates", c(`"a.absent.net"`), "deny"},
	})
	h.api.setOmitPageMeta(true)
	mustDeny(t, h, "POST", cl+"/certificates", parent, c(`"a.example.com"`))
	h.api.setOmitPageMeta(false)
	h.api.seed("staging", "/certificates", 112, "m", map[string]string{}, map[string]any{"type": "managed", "domain_names": []any{"login.prod.example.com"}})
	mustDeny(t, h, "POST", cl+"/certificates/112/actions/retry", parent, "")
	mustForward(t, h, "POST", cl+"/certificates/112/actions/retry", both, "")
	h.api.seed("staging", "/certificates", 113, "w", map[string]string{}, map[string]any{"type": "managed", "domain_names": []any{"*.example.com"}})
	mustDeny(t, h, "POST", cl+"/certificates/113/actions/retry", both, "")
	mustForward(t, h, "POST", cl+"/certificates/113/actions/retry", all3, "")
}

func TestR3FilterZoneResponse(t *testing.T) {
	m := &MatchedRoute{Route: Route{Method: "PUT", Template: "/zones/{id_or_name}"}, Params: map[string]string{}}
	for _, in := range []string{
		`{"zone":{"primary_nameservers":[{"address":"1.2.3.4","tsig_key":"SECRET"}]}}`,
		`{"zones":[{"a":[{"b":{"tsig_key":"SECRET"}}]}],"zone":{"tsig_key":{"k":"SECRET"}}}`,
		`{"action":{"x":[[{"tsig_key":"SECRET"}]]}}`,
		`{"zone":{"tsig_key":"SECRET"},"zone":{"tsig_key":"SECRET"}}`,
	} {
		out, err := filterZoneResponse(m, grantCapabilities{}, 200, []byte(in))
		if err != nil || strings.Contains(string(out), "SECRET") {
			t.Errorf("%s -> %s, %v", in, out, err)
		}
	}
	for _, in := range []string{`[{"tsig_key":"SECRET"}]`, `{"a":1} {"tsig_key":"SECRET"}`, `<html>`, `"x"`, `{"a":`} {
		if out, err := filterZoneResponse(m, grantCapabilities{}, 200, []byte(in)); err == nil {
			t.Errorf("%s accepted -> %s", in, out)
		}
	}
}

// Record-scoped DNS reads get a fresh, minimal envelope (Astra round 3, 4).
func TestRecordScopedReadsAreProjected(t *testing.T) {
	caps := grantCapabilities{dnsGrants: []dnsGrant{{zone: "example.com", recordName: "www"}}}
	zoneRoute := &MatchedRoute{Route: Route{Method: http.MethodGet, Template: "/zones/{id_or_name}"}, Params: map[string]string{"id_or_name": "example.com", resolvedZoneParam: "example.com"}}
	rrRoute := &MatchedRoute{Route: Route{Method: http.MethodGet, Template: "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}"}, Params: map[string]string{"id_or_name": "200", "rr_name": "www", "rr_type": "A", resolvedZoneParam: "example.com"}}

	out, err := filterZoneResponse(zoneRoute, caps, 200, []byte(`{"zone":{"id":200,"name":"example.com","mode":"primary","status":"ok","ttl":3600,"labels":{"env":"dev"},"primary_nameservers":[]},"meta":{"x":1},"extra":"leak"}`))
	if err != nil || string(out) != `{"zone":{"id":200,"mode":"primary","name":"example.com","status":"ok","ttl":3600}}` {
		t.Errorf("zone projection: %s %v", out, err)
	}
	out, err = filterZoneResponse(rrRoute, caps, 200, []byte(`{"rrset":{"id":"www/A","name":"www","type":"A","ttl":60,"labels":{"owner":"x"},"protection":{"change":false},"zone":200,"records":[{"value":"1.2.3.4","comment":"c"}]},"other":1}`))
	if err != nil || string(out) != `{"rrset":{"id":"www/A","name":"www","records":[{"comment":"c","value":"1.2.3.4"}],"ttl":60,"type":"A"}}` {
		t.Errorf("rrset projection: %s %v", out, err)
	}
	out, err = filterZoneResponse(zoneRoute, caps, 404, []byte(`{"error":{"code":"not_found","message":"zone example.com and secret details"},"meta":{}}`))
	if err != nil || string(out) != `{"error":{"code":"not_found","message":"upstream request failed"}}` {
		t.Errorf("error projection: %s %v", out, err)
	}
	for name, tc := range map[string]struct {
		m    *MatchedRoute
		body string
	}{
		"zone missing":       {zoneRoute, `{"zones":[]}`},
		"zone is a string":   {zoneRoute, `{"zone":"example.com"}`},
		"other zone":         {zoneRoute, `{"zone":{"name":"other.org"}}`},
		"id is a string":     {zoneRoute, `{"zone":{"name":"example.com","id":"200"}}`},
		"mode is an object":  {zoneRoute, `{"zone":{"name":"example.com","mode":{"a":1}}}`},
		"other record":       {rrRoute, `{"rrset":{"name":"mail","type":"A","records":[]}}`},
		"other type":         {rrRoute, `{"rrset":{"name":"www","type":"NS","records":[]}}`},
		"records missing":    {rrRoute, `{"rrset":{"name":"www","type":"A"}}`},
		"record not object":  {rrRoute, `{"rrset":{"name":"www","type":"A","records":["1.2.3.4"]}}`},
		"record value array": {rrRoute, `{"rrset":{"name":"www","type":"A","records":[{"value":["x"]}]}}`},
	} {
		if out, err := filterZoneResponse(tc.m, caps, 200, []byte(tc.body)); err == nil {
			t.Errorf("%s accepted: %s", name, out)
		}
	}

	// Through the proxy.
	h := newTestHarness(t)
	tok, _, _ := h.grantToken(pi("hcloud:dns", "staging/example.com/www"))
	h.api.seed("staging", "/zones", 200, "example.com", map[string]string{"env": "dev"}, map[string]any{"primary_nameservers": []any{}})
	rec := h.do(http.MethodGet, cl+"/zones/example.com", tok, "")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "labels") || strings.Contains(rec.Body.String(), "primary_nameservers") {
		t.Errorf("zone read: %d %s", rec.Code, rec.Body.String())
	}
	rec = h.do(http.MethodGet, cl+"/zones/200/rrsets/www/A", tok, "")
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), "labels") || !strings.Contains(rec.Body.String(), `"value":"198.51.100.1"`) {
		t.Errorf("rrset read: %d %s", rec.Code, rec.Body.String())
	}
}

func TestR3PostCheckNoFalseAlertsDNS(t *testing.T) {
	h := newTestHarnessWithAgentLabels(t, []string{"note"})
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging[env=dev]"), pi("hcloud:dangerous", "staging[env=dev]"), pi("hcloud:dns", "staging/example.com"))
	for _, c := range []postCheckCase{
		{tok, "PUT", cl + "/zones/example.com", `{"labels":{"env":"dev","note":"n"}}`},
		{tok, "POST", cl + "/zones/example.com/actions/import_zonefile", `{"zonefile":"x"}`},
		{tok, "POST", cl + "/zones/example.com/rrsets", `{"name":"a","type":"A","records":[{"value":"1.2.3.4"}]}`},
		{tok, "DELETE", cl + "/zones/example.com", ``},
	} {
		h.logBuf.Reset()
		w, code, resp := h.forwarded(c.m, c.p, c.tok, c.b)
		if w == nil {
			t.Errorf("%s %s denied: %d %s", c.m, c.p, code, resp)
			continue
		}
		if l := h.logBuf.String(); strings.Contains(l, "hcloud_post_dispatch_scope_mismatch") {
			t.Errorf("%s %s: false alert: %s", c.m, c.p, l)
		}
	}
}
