package hcloudproxy

// Policy sweeps. These drive evaluatePolicy directly with a stub upstream so
// every route and every reference field in the body allowlist is exercised,
// not only the ones the fake API models.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

// stubUpstream: resource "10" of every type is env=dev, everything else is env=prod.
type stubUpstream struct {
	mode  string // "", "fail", "nolabels", "badlabels", "liarlist", "notfound"
	calls int
}

func (s *stubUpstream) obj(collection, id string) map[string]any {
	lbl := map[string]any{"env": "prod"}
	if id == "10" {
		lbl = map[string]any{"env": "dev"}
	}
	o := fakeRequiredFields(collection)
	o["id"] = json.Number(id)
	o["name"] = "n" + id
	o["labels"] = lbl
	switch s.mode {
	case "nolabels":
		delete(o, "labels")
	case "badlabels":
		o["labels"] = []any{"env=dev"}
	}
	if collection == "/images" {
		o["type"] = "snapshot"
	}
	if collection == "/zones" {
		o["name"] = "example.com"
	}
	return o
}

func (s *stubUpstream) GetResource(_ context.Context, collection, id, _ string) (map[string]any, error) {
	s.calls++
	switch s.mode {
	case "fail":
		return nil, errUpstreamFailed
	case "notfound":
		return nil, errUpstreamNotFound
	}
	return s.obj(collection, id), nil
}

func (s *stubUpstream) ListResources(_ context.Context, collection, _ string, _ url.Values) ([]map[string]any, error) {
	s.calls++
	switch s.mode {
	case "fail":
		return nil, errUpstreamFailed
	case "notfound":
		return nil, errUpstreamNotFound
	case "liarlist":
		// Upstream ignores label_selector / name and returns out-of-scope rows too.
		return []map[string]any{s.obj(collection, "10"), s.obj(collection, "999")}, nil
	}
	return []map[string]any{s.obj(collection, "10")}, nil
}

func lp(perm, k, v string) grants.Pair {
	return grants.Pair{Permission: perm, Target: grants.Target{Kind: grants.TargetHetznerProject, Project: "p", LabelKey: k, LabelValue: v, HasLabel: k != ""}}
}

func scopedPairs() []grants.Pair {
	return []grants.Pair{
		lp(hetznerpolicy.PermHCloudWrite, "env", "dev"), lp(hetznerpolicy.PermHCloudDangerous, "env", "dev"),
		lp(hetznerpolicy.PermHetznerStorageWrite, "env", "dev"), lp(hetznerpolicy.PermHetznerStorageDangerous, "env", "dev"),
	}
}

func sweepRoutes() [][]Route {
	return [][]Route{CloudRoutes, HetznerRoutes}
}

func pathFor(tmpl, primary string) string {
	repl := strings.NewReplacer(
		"{id}", primary, "{id_or_name}", primary, "{snapshot_id}", "7", "{subaccount_id}", "7",
		"{action_id}", "7", "{rr_name}", "www", "{rr_type}", "A")
	return repl.Replace(tmpl)
}

func evalStub(t *testing.T, rt Route, primary, body string, pairs []grants.Pair, up *stubUpstream) ([]byte, *policyError) {
	t.Helper()
	m := newRouteMatcher(sweepRoutes()...)
	matched, ok := m.Match(rt.API, rt.Method, pathFor(rt.Template, primary))
	if !ok {
		t.Fatalf("route %s %s did not match", rt.Method, rt.Template)
	}
	return evaluatePolicy(context.Background(), pairs, nil, "p", nil, matched, []byte(body), up)
}

func allWriteRoutes() []Route {
	var out []Route
	for _, routes := range sweepRoutes() {
		for _, rt := range routes {
			if rt.Method != http.MethodGet && rt.Class != ClassRefused {
				out = append(out, rt)
			}
		}
	}
	return out
}

// Every route that names a resource in the path must be denied for a
// label-scoped write+dangerous grant when that resource is out of scope, when
// it is missing, and when the pre-flight fails or returns unusable labels.
func TestSweepPrimaryResourceScope(t *testing.T) {
	bodies := []string{``, `{}`}
	n := 0
	for _, rt := range allWriteRoutes() {
		if !strings.Contains(rt.Template, "{") {
			continue
		}
		for _, mode := range []string{"", "fail", "notfound", "nolabels", "badlabels"} {
			for _, b := range bodies {
				if rt.Method == http.MethodDelete && b != "" {
					continue
				}
				primary := "999"
				if mode != "" {
					primary = "10"
				}
				out, pErr := evalStub(t, rt, primary, b, scopedPairs(), &stubUpstream{mode: mode})
				n++
				if pErr == nil {
					t.Errorf("ALLOWED %s %s primary=%s mode=%q body=%q -> %s", rt.Method, rt.Template, primary, mode, b, out)
				}
			}
		}
	}
	t.Logf("%d (route, failure mode, body) combinations all denied", n)
}

// Generate, for every reference leaf in every body schema, a body in which
// only that leaf points outside the grant, and require a denial.
func TestSweepEveryReferenceLeaf(t *testing.T) {
	type leaf struct {
		path []string // keys from root; "[]" marks an array level
		spec FieldSpec
	}
	var collect func(s *ObjectSchema, prefix []string, isArr bool, out *[]leaf)
	collect = func(s *ObjectSchema, prefix []string, _ bool, out *[]leaf) {
		if s == nil {
			return
		}
		keys := make([]string, 0, len(s.Fields))
		for k := range s.Fields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			f := s.Fields[k]
			p := append(append([]string{}, prefix...), k)
			if f.Nested != nil {
				if f.Array {
					p = append(p, "[]")
				}
				collect(f.Nested, p, f.Array, out)
				continue
			}
			if f.Kind == FieldRef {
				*out = append(*out, leaf{path: p, spec: f})
			}
		}
	}

	value := func(l leaf, inScope bool) (any, bool) {
		id := json.Number("999")
		if inScope {
			id = json.Number("10")
		}
		key := l.path[len(l.path)-1]
		switch l.spec.RefKind {
		case RefResourceID:
			return id, true
		case RefResourceIDList:
			return []any{json.Number("10"), id}, true
		case RefImage:
			return id, true
		case RefSSHKeyList:
			return []any{id}, true
		case RefLabelSelector:
			if inScope {
				return "env=dev", true
			}
			return "app=web", true
		case RefTypedAssignee:
			if key == "assignee_type" || key == "type" {
				return nil, false // covered through the id half of the pair
			}
			return id, true
		}
		return nil, false
	}

	// build nests v under path, adding the discriminators the walker requires.
	build := func(root *ObjectSchema, l leaf, v any) map[string]any {
		body := map[string]any{}
		cur := body
		sch := root
		for i := 0; i < len(l.path); i++ {
			k := l.path[i]
			if sch != nil && sch.TargetKind != RefNone {
				cur["type"] = k
			}
			if sch != nil && sch.TypedAssigneeTyp != "" {
				cur[sch.TypedAssigneeTyp] = "server"
			}
			if i == len(l.path)-1 {
				cur[k] = v
				break
			}
			f := sch.Fields[k]
			next := map[string]any{}
			if l.path[i+1] == "[]" {
				cur[k] = []any{next}
				i++
			} else {
				cur[k] = next
			}
			cur = next
			sch = f.Nested
		}
		return body
	}

	checked, controls := 0, 0
	for _, rt := range allWriteRoutes() {
		schema, _ := bodySchemaForRoute(rt)
		var leaves []leaf
		collect(schema, nil, false, &leaves)
		for _, l := range leaves {
			bad, ok := value(l, false)
			if !ok {
				if l.spec.RefKind == RefNone {
					t.Errorf("%s %s: FieldRef leaf %v has no RefKind", rt.Method, rt.Template, l.path)
				}
				continue
			}
			raw, _ := json.Marshal(build(schema, l, bad))
			out, pErr := evalStub(t, rt, "10", string(raw), scopedPairs(), &stubUpstream{})
			checked++
			if pErr == nil {
				t.Errorf("ALLOWED out-of-scope ref %s %s %s body=%s -> %s", rt.Method, rt.Template, strings.Join(l.path, "."), raw, out)
			}
			// Same body against an upstream whose list endpoints ignore the selector.
			if _, pErr := evalStub(t, rt, "10", string(raw), scopedPairs(), &stubUpstream{mode: "liarlist"}); pErr == nil {
				t.Errorf("ALLOWED via unfiltered list %s %s %s body=%s", rt.Method, rt.Template, strings.Join(l.path, "."), raw)
			}
			// Same body, pre-flight failing: must not be treated as allow.
			if _, pErr := evalStub(t, rt, "10", string(raw), scopedPairs(), &stubUpstream{mode: "fail"}); pErr == nil {
				t.Errorf("ALLOWED on pre-flight failure %s %s %s", rt.Method, rt.Template, strings.Join(l.path, "."))
			}
			good, _ := value(l, true)
			rawGood, _ := json.Marshal(build(schema, l, good))
			if _, pErr := evalStub(t, rt, "10", string(rawGood), scopedPairs(), &stubUpstream{}); pErr == nil {
				controls++
			} else {
				t.Errorf("control (in-scope ref) also denied: %s %s %s body=%s: %v", rt.Method, rt.Template, strings.Join(l.path, "."), rawGood, pErr)
			}
		}
	}
	t.Logf("%d reference leaves denied when out of scope; %d in-scope controls allowed", checked, controls)
}

// agent_label_keys behaviour, including several ownership labels in one grant.
func TestSweepAgentLabelKeysRule(t *testing.T) {
	g := []LabelRequirement{{Key: "env", Value: "dev"}}
	g2 := []LabelRequirement{{Key: "env", Value: "dev"}, {Key: "team", Value: "a"}}
	type c struct {
		name     string
		existing map[string]string // nil => create
		labels   string
		granted  []LabelRequirement
		keys     []string
		wantErr  bool
	}
	cases := []c{
		{"create: foreign key, empty allowlist", nil, `{"env":"dev","app":"web"}`, g, nil, true},
		{"create: allowed key", nil, `{"env":"dev","app":"web"}`, g, []string{"app"}, false},
		{"create: allowlist key differs by case", nil, `{"env":"dev","App":"web"}`, g, []string{"app"}, true},
		{"create: prefixed lookalike", nil, `{"env":"dev","x/app":"web"}`, g, []string{"app"}, true},
		{"create: ownership key in allowlist cannot change value", nil, `{"env":"prod"}`, g, []string{"env"}, true},
		{"create: other grant's value for a granted key", nil, `{"env":"dev","team":"b"}`, g2, []string{"team"}, true},
		{"create: second granted pair", nil, `{"env":"dev","team":"a"}`, g2, nil, false},
		{"create: only allowlisted key, label injected", nil, `{"app":"web"}`, g, []string{"app"}, false},
		{"modify: add foreign key", map[string]string{"env": "dev"}, `{"env":"dev","app":"web"}`, g, nil, true},
		{"modify: remove other principal's key", map[string]string{"env": "dev", "team": "b"}, `{"env":"dev"}`, g, nil, true},
		{"modify: change other principal's key", map[string]string{"env": "dev", "team": "b"}, `{"env":"dev","team":"c"}`, g, nil, true},
		{"modify: remove allowlisted key", map[string]string{"env": "dev", "app": "x"}, `{"env":"dev"}`, g, []string{"app"}, false},
		{"modify: ownership key in allowlist still immutable", map[string]string{"env": "dev"}, `{"env":"prod"}`, g, []string{"env"}, true},
		{"modify: drop ownership label", map[string]string{"env": "dev", "app": "x"}, `{"app":"x"}`, g, []string{"app"}, true},
		{"modify: drop one of two held ownership labels", map[string]string{"env": "dev", "team": "a"}, `{"env":"dev"}`, g2, nil, true},
		{"modify: add second granted pair", map[string]string{"env": "dev"}, `{"env":"dev","team":"a"}`, g2, nil, false},
		{"modify: set other value on second granted key", map[string]string{"env": "dev"}, `{"env":"dev","team":"b"}`, g2, []string{"team"}, true},
	}
	for _, tc := range cases {
		var lbl map[string]any
		_ = json.Unmarshal([]byte(tc.labels), &lbl)
		body := map[string]any{"labels": lbl}
		var err error
		if tc.existing == nil {
			err = applyCreateOwnershipLabel(body, tc.granted, tc.keys)
		} else {
			err = checkModifyOwnershipLabels(body, tc.existing, tc.granted, tc.keys)
		}
		if (err != nil) != tc.wantErr {
			t.Errorf("%s: err=%v wantErr=%v (labels now %v)", tc.name, err, tc.wantErr, body["labels"])
		}
	}
}

// The dangerous/write intersection, exhaustively over small scope sets.
func TestSweepDangerousIntersection(t *testing.T) {
	type scope struct {
		all    bool
		labels []string
	}
	scopes := []scope{{}, {all: true}, {labels: []string{"env=dev"}}, {labels: []string{"env=prod"}}, {labels: []string{"env=dev", "env=prod"}}, {all: true, labels: []string{"env=dev"}}}
	mk := func(s scope) (bool, []LabelRequirement) {
		var out []LabelRequirement
		for _, l := range s.labels {
			k, v, _ := strings.Cut(l, "=")
			out = append(out, LabelRequirement{Key: k, Value: v})
		}
		return s.all, out
	}
	for _, w := range scopes {
		for _, d := range scopes {
			var caps grantCapabilities
			caps.writeAll, caps.writeLabels = mk(w)
			caps.dangerousAll, caps.dangerousLabels = mk(d)
			all, labels, ok := effectiveDangerousScope(caps)
			desc := fmt.Sprintf("write=%+v dangerous=%+v -> all=%v labels=%v ok=%v", w, d, all, labels, ok)
			hasD := d.all || len(d.labels) > 0
			if ok != hasD && !(hasD && !ok) {
				t.Errorf("dangerous appeared from nothing: %s", desc)
			}
			scopedWrite := !w.all && len(w.labels) > 0
			if scopedWrite {
				if all {
					t.Errorf("unscoped dangerous next to label-scoped write: %s", desc)
				}
				for _, l := range labels {
					if !isExactGrantedPair(l.Key, l.Value, caps.writeLabels) {
						t.Errorf("dangerous label outside write scope: %s", desc)
					}
					if !d.all && !isExactGrantedPair(l.Key, l.Value, caps.dangerousLabels) {
						t.Errorf("dangerous label outside dangerous scope: %s", desc)
					}
				}
			}
			if !d.all && all {
				t.Errorf("label-scoped dangerous widened to all: %s", desc)
			}
			t.Log(desc)
		}
	}
}

func sweepBodySchemas() []map[routeSchemaKey]*ObjectSchema {
	return []map[routeSchemaKey]*ObjectSchema{cloudBodySchemas, hetznerBodySchemas}
}

// Every FieldRef leaf must have a RefKind (or a nested schema); otherwise it
// would be treated as a plain value.
func TestSweepFieldRefLeavesHaveRefKind(t *testing.T) {
	var walk func(where string, s *ObjectSchema)
	walk = func(where string, s *ObjectSchema) {
		if s == nil {
			return
		}
		for k, f := range s.Fields {
			if f.Kind == FieldRef && f.RefKind == RefNone && f.Nested == nil {
				t.Errorf("%s.%s tagged FieldRef but has no RefKind and no nested schema", where, k)
			}
			walk(where+"."+k, f.Nested)
		}
	}
	for _, schemas := range sweepBodySchemas() {
		for k, s := range schemas {
			walk(k.Method+" "+k.Template, s)
		}
	}
}
