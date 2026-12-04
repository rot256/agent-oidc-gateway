package hcloudproxy

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type openAPISpec struct {
	Paths map[string]map[string]json.RawMessage `json:"paths"`
}

var httpMethods = map[string]bool{
	"get":     true,
	"post":    true,
	"put":     true,
	"delete":  true,
	"patch":   true,
	"head":    true,
	"options": true,
}

func TestCloudSpecAllOperationsClassified(t *testing.T) {
	checkSpecClassified(t, "cloud.spec.json", APICloud, CloudRoutes)
}

func TestHetznerSpecAllOperationsClassified(t *testing.T) {
	checkSpecClassified(t, "hetzner.spec.json", APIHetzner, HetznerRoutes)
}

func checkSpecClassified(t *testing.T, specFile string, api APIGroup, routes []Route) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("spec", specFile))
	if err != nil {
		t.Fatalf("read vendored %s: %v", specFile, err)
	}
	var spec openAPISpec
	if err := json.Unmarshal(raw, &spec); err != nil {
		t.Fatalf("parse %s: %v", specFile, err)
	}
	if len(spec.Paths) == 0 {
		t.Fatalf("vendored %s has no paths", specFile)
	}

	type opKey struct {
		method string
		path   string
	}
	table := make(map[opKey]Route, len(routes))
	for _, rt := range routes {
		if rt.API != api {
			t.Errorf("route %s %s has API %q, want %q", rt.Method, rt.Template, rt.API, api)
		}
		k := opKey{method: rt.Method, path: rt.Template}
		if _, dup := table[k]; dup {
			t.Errorf("duplicate route in %s table: %s %s", specFile, rt.Method, rt.Template)
		}
		if rt.Class == "" {
			t.Errorf("route %s %s has empty class", rt.Method, rt.Template)
		}
		if rt.Class == ClassAction && rt.Action == "" {
			t.Errorf("action route %s %s missing Action name", rt.Method, rt.Template)
		}
		if (rt.Class == ClassDangerous || rt.Class == ClassRefused) && strings.TrimSpace(rt.Reason) == "" {
			t.Errorf("%s route %s %s must document a Reason", rt.Class, rt.Method, rt.Template)
		}
		table[k] = rt
	}

	specOps := make(map[opKey]bool)
	for path, methods := range spec.Paths {
		for m := range methods {
			lower := strings.ToLower(m)
			if !httpMethods[lower] {
				continue
			}
			k := opKey{method: strings.ToUpper(lower), path: path}
			specOps[k] = true
			if _, ok := table[k]; !ok {
				t.Errorf("unclassified operation in vendored %s: %s %s", specFile, k.method, k.path)
			}
		}
	}

	for k := range table {
		if !specOps[k] {
			t.Errorf("route %s %s does not exist in vendored %s", k.method, k.path, specFile)
		}
	}

	// Verify the route matcher matches every single route cleanly.
	for _, rt := range routes {
		samplePath := materializeSamplePath(rt.Template)
		matched, ok := defaultRouteMatcher.Match(api, rt.Method, samplePath)
		if !ok {
			t.Errorf("matcher failed to match %s %s %s (sample %s)", api, rt.Method, rt.Template, samplePath)
			continue
		}
		if matched.Route.Template != rt.Template || matched.Route.Method != rt.Method {
			t.Errorf("matcher for %s %s matched wrong route %s %s", rt.Method, samplePath, matched.Route.Method, matched.Route.Template)
		}
	}
}

func materializeSamplePath(template string) string {
	repl := strings.NewReplacer(
		"{id}", "42",
		"{action_id}", "99",
		"{id_or_name}", "example.com",
		"{rr_name}", "www",
		"{rr_type}", "A",
		"{snapshot_id}", "77",
		"{subaccount_id}", "88",
	)
	return repl.Replace(template)
}

func TestRouteMatcherRejectsTraversalAndUnknown(t *testing.T) {
	badPaths := []string{
		"",
		"/",
		"/unknown",
		"/servers/",
		"/servers//42",
		"/servers/42/",
		"/servers/..",
		"/servers/../volumes",
		"/servers/42%2factions%2freset_password",
		"/servers/42%5cactions",
		"/servers/0",
		"/servers/-1",
		"/servers/abc",
		"/servers/42/actions/unknown_action",
		"/servers/42/actions/reset_password/extra",
	}
	for _, p := range badPaths {
		if m, ok := defaultRouteMatcher.Match(APICloud, http.MethodGet, p); ok {
			t.Errorf("GET %q unexpectedly matched %+v", p, m)
		}
		if m, ok := defaultRouteMatcher.Match(APICloud, http.MethodPost, p); ok {
			t.Errorf("POST %q unexpectedly matched %+v", p, m)
		}
	}
	for _, method := range []string{http.MethodPatch, http.MethodHead, http.MethodOptions, http.MethodTrace, http.MethodConnect} {
		if m, ok := defaultRouteMatcher.Match(APICloud, method, "/servers"); ok {
			t.Errorf("%s /servers unexpectedly matched %+v", method, m)
		}
	}
}

func TestAllCloudClassActionsExplicitlyReviewed(t *testing.T) {
	seen := make(map[string]bool)
	for _, list := range [][]Route{CloudRoutes, HetznerRoutes} {
		for _, rt := range list {
			if rt.Class != ClassAction || rt.DNSRoute {
				continue
			}
			key := rt.ResourceType + ":" + rt.Action
			seen[key] = true
			if !reviewedCloudActions[key] {
				t.Errorf("ClassAction route %s %s (%s) is missing from reviewedCloudActions allowlist", rt.Method, rt.Template, key)
			}
		}
	}
	for key := range reviewedCloudActions {
		if !seen[key] {
			t.Errorf("stale entry %q in reviewedCloudActions allowlist has no matching ClassAction route", key)
		}
	}
}
