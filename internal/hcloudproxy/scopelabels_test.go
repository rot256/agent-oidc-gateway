package hcloudproxy

import (
	"net/http"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/config"
)

func TestScopeLabelsIndependentOfGrants(t *testing.T) {
	for _, tc := range []struct {
		name         string
		otherSession bool
	}{
		{name: "before scoped grant"},
		{name: "scoped grant in another session", otherSession: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newTestHarness(t)
			writer, writerSession, _ := h.grantToken(pi("hcloud:write", "staging"))
			if tc.otherSession {
				_, scopedSession, _ := h.grantToken(pi("hcloud:dangerous", "staging[env=dev]"))
				if writerSession == scopedSession {
					t.Fatal("expected distinct sessions")
				}
			}
			mustDeny(t, h, http.MethodPut, cl+"/servers/11", writer, `{"labels":{"env":"dev"}}`)
		})
	}
}

func reserveTeamLabel(cfg *config.Config) {
	project := cfg.Hetzner.Projects["staging"]
	project.ScopeLabelKeys = append(project.ScopeLabelKeys, "team")
	cfg.Hetzner.Projects["staging"] = project
}

func TestReservedLabelWriteRoutes(t *testing.T) {
	h := newTestHarness(t)
	cloud, _, _ := h.grantToken(pi("hcloud:write", "staging"), pi("hcloud:dangerous", "staging"),
		pi("hcloud:dns", "staging/example.com"), pi("hcloud:dns", "staging/new.org"))
	storage, _, _ := h.grantToken(pi("hetzner:storage:write", "staging"), pi("hetzner:storage:dangerous", "staging"))

	const labels = `{"labels":{"env":"blocked"}}`
	covered := make(map[routeSchemaKey]bool)
	check := func(api APIGroup, method, resourcePath, body string) {
		t.Helper()
		prefix, tok := cl, cloud
		if api == APIHetzner {
			prefix, tok = hz, storage
		}
		t.Run(method+" "+resourcePath+" "+body, func(t *testing.T) {
			matched, ok := defaultRouteMatcher.Match(api, method, resourcePath)
			if !ok {
				t.Fatal("test path does not match a route")
			}
			covered[routeSchemaKey{api, method, matched.Route.Template}] = true
			w, code, response := h.forwarded(method, prefix+resourcePath, tok, body)
			if w != nil || code != http.StatusForbidden || !strings.Contains(response, "reserved label") {
				t.Fatalf("want reserved-label denial before dispatch, got %d %s (forwarded %t)", code, response, w != nil)
			}
		})
	}

	for _, resourcePath := range []string{
		"/certificates", "/firewalls", "/floating_ips", "/load_balancers", "/networks",
		"/placement_groups", "/primary_ips", "/servers", "/ssh_keys", "/volumes", "/servers/10/actions/create_image",
	} {
		check(APICloud, http.MethodPost, resourcePath, labels)
	}
	for _, resourcePath := range []string{
		"/certificates/110", "/firewalls/50", "/floating_ips/30", "/images/80", "/load_balancers/70",
		"/networks/60", "/placement_groups/100", "/primary_ips/40", "/servers/10", "/ssh_keys/90",
		"/volumes/20", "/zones/example.com", "/zones/example.com/rrsets/www/A",
	} {
		check(APICloud, http.MethodPut, resourcePath, labels)
	}
	check(APICloud, http.MethodPost, "/zones", `{"name":"new.org","labels":{"env":"blocked"}}`)
	check(APICloud, http.MethodPost, "/zones", `{"name":"new.org","rrsets":[{"name":"www","type":"A"},{"name":"api","type":"A","labels":{"env":"blocked"}}]}`)
	check(APICloud, http.MethodPost, "/zones/example.com/rrsets", `{"name":"www","type":"A","labels":{"env":"blocked"}}`)

	for _, resourcePath := range []string{"/storage_boxes", "/storage_boxes/300/subaccounts", "/storage_boxes/300/snapshots"} {
		check(APIHetzner, http.MethodPost, resourcePath, labels)
	}
	for _, resourcePath := range []string{"/storage_boxes/300", "/storage_boxes/300/subaccounts/1", "/storage_boxes/300/snapshots/5"} {
		check(APIHetzner, http.MethodPut, resourcePath, labels)
	}

	for _, routes := range [][]Route{CloudRoutes, HetznerRoutes} {
		for _, rt := range routes {
			schema, _ := bodySchemaForRoute(rt)
			if schema != nil && schemaHasLabels(schema) && rt.Class != ClassRefused &&
				!covered[routeSchemaKey{rt.API, rt.Method, rt.Template}] {
				t.Errorf("missing reserved-label write test for %s %s", rt.Method, rt.Template)
			}
		}
	}
}

func schemaHasLabels(schema *ObjectSchema) bool {
	for _, spec := range schema.Fields {
		if spec.Kind == FieldOwnershipLabels || spec.Kind == FieldLabelsMap ||
			(spec.Nested != nil && schemaHasLabels(spec.Nested)) {
			return true
		}
	}
	return false
}

func TestReservedLabelReplacement(t *testing.T) {
	h := newTestHarnessWithConfig(t, nil, func(cfg *config.Config) {
		project := cfg.Hetzner.Projects["staging"]
		project.ScopeLabelKeys = append(project.ScopeLabelKeys, "example.com/owner")
		cfg.Hetzner.Projects["staging"] = project
	})
	tok, _, _ := h.grantToken(pi("hcloud:write", "staging"))
	h.api.seed("staging", "/servers", 10, "dev", map[string]string{"env": "dev", "example.com/owner": "ops"}, nil)
	for _, body := range []string{
		`{"labels":{"env":"prod","example.com/owner":"ops"}}`,
		`{"labels":{"example.com/owner":"ops"}}`,
		`{"labels":{"env":"dev","owner":"ops"}}`,
		`{"labels":{}}`,
		`{"labels":null}`,
		`{"labels":{"env":"dev","ENV":"dev","example.com/owner":"ops"}}`,
		`{"labels":{"env":"dev","example.com/owner":"ops","example.com/OWNER":"ops"}}`,
		`{"labels":{"env":"dev","example.com/owner":"ops"," env":"dev"}}`,
		`{"Labels":{"env":"prod"}}`,
	} {
		t.Run(body, func(t *testing.T) {
			mustDeny(t, h, http.MethodPut, cl+"/servers/10", tok, body)
		})
	}
	mustForward(t, h, http.MethodPut, cl+"/servers/10", tok, `{"name":"rename"}`)
	mustForward(t, h, http.MethodPut, cl+"/servers/10", tok, `{"labels":{"env":"dev","example.com/owner":"ops","owner":"local"}}`)
	mustDeny(t, h, http.MethodPatch, cl+"/servers/10", tok, `{"labels":{}}`)
	mustDeny(t, h, http.MethodPost, cl+"/servers/10/actions/change_labels", tok, `{"labels":{}}`)

	prod, _, _ := h.grantToken(pi("hcloud:write", "prod"))
	mustForward(t, h, http.MethodPut, "/hcloud/prod/v1/servers/500", prod, `{"labels":{"env":"test"}}`)
}
