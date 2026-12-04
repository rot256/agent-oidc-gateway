package hcloudproxy

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type specPropShape struct {
	children map[string]*specPropShape
	kinds    map[string]map[string]bool // property -> JSON kinds ("object", "array", "scalar", "array-of-object", "array-of-scalar")
}

func TestCloudSpecBodySchemasCompleteAndRefsTagged(t *testing.T) {
	checkSpecBodySchemas(t, "cloud.spec.json", APICloud, CloudRoutes)
}

func TestHetznerSpecBodySchemasCompleteAndRefsTagged(t *testing.T) {
	checkSpecBodySchemas(t, "hetzner.spec.json", APIHetzner, HetznerRoutes)
}

func checkSpecBodySchemas(t *testing.T, specFile string, api APIGroup, routes []Route) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("spec", specFile))
	if err != nil {
		t.Fatalf("read vendored %s: %v", specFile, err)
	}
	var root map[string]any
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("parse %s: %v", specFile, err)
	}
	paths, _ := root["paths"].(map[string]any)
	if len(paths) == 0 {
		t.Fatalf("vendored %s has no paths", specFile)
	}

	for _, rt := range routes {
		if rt.Method == http.MethodGet || rt.Class == ClassRefused {
			continue
		}
		pathItem, ok := paths[rt.Template].(map[string]any)
		if !ok {
			t.Errorf("%s %s missing in %s", rt.Method, rt.Template, specFile)
			continue
		}
		op, ok := pathItem[strings.ToLower(rt.Method)].(map[string]any)
		if !ok {
			t.Errorf("%s %s operation missing in %s", rt.Method, rt.Template, specFile)
			continue
		}

		schema, registered := bodySchemaForRoute(rt)
		if !registered {
			t.Errorf("route %s %s (%s) has no entry in body schema allowlist", rt.Method, rt.Template, api)
			continue
		}

		specShape := extractRequestBodyShape(t, root, op)
		if specShape == nil || len(specShape.children) == 0 {
			if schema != nil && len(schema.Fields) > 0 {
				t.Errorf("route %s %s has no request body in %s, but allowlist defines fields %v", rt.Method, rt.Template, specFile, schema.Fields)
			}
			continue
		}
		if schema == nil {
			t.Errorf("route %s %s has request body in %s, but allowlist schema is nil", rt.Method, rt.Template, specFile)
			continue
		}

		compareSchemaToSpec(t, rt, "", specShape, schema)
	}
}

func extractRequestBodyShape(t *testing.T, root, op map[string]any) *specPropShape {
	t.Helper()
	rb, ok := op["requestBody"]
	if !ok || rb == nil {
		return nil
	}
	rbMap := derefOpenAPIObject(t, root, rb)
	content, _ := rbMap["content"].(map[string]any)
	appJSON, _ := content["application/json"].(map[string]any)
	schema, ok := appJSON["schema"]
	if !ok || schema == nil {
		return nil
	}
	return flattenOpenAPISchema(t, root, schema, make(map[string]bool))
}

func derefOpenAPIObject(t *testing.T, root map[string]any, raw any) map[string]any {
	t.Helper()
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	if ref, ok := m["$ref"].(string); ok {
		return resolveJSONPointer(t, root, ref)
	}
	return m
}

func resolveJSONPointer(t *testing.T, root map[string]any, ref string) map[string]any {
	t.Helper()
	if !strings.HasPrefix(ref, "#/") {
		t.Fatalf("unsupported $ref %q", ref)
	}
	var cur any = root
	for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
		part = strings.ReplaceAll(strings.ReplaceAll(part, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			t.Fatalf("invalid $ref %q at %q", ref, part)
		}
		cur = m[part]
	}
	out, ok := cur.(map[string]any)
	if !ok {
		t.Fatalf("$ref %q did not resolve to an object", ref)
	}
	return out
}

func flattenOpenAPISchema(t *testing.T, root map[string]any, raw any, seen map[string]bool) *specPropShape {
	t.Helper()
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	if ref, ok := m["$ref"].(string); ok {
		if seen[ref] {
			return nil
		}
		nextSeen := make(map[string]bool, len(seen)+1)
		for k, v := range seen {
			nextSeen[k] = v
		}
		nextSeen[ref] = true
		return flattenOpenAPISchema(t, root, resolveJSONPointer(t, root, ref), nextSeen)
	}

	shape := &specPropShape{children: make(map[string]*specPropShape), kinds: make(map[string]map[string]bool)}
	for _, comb := range []string{"allOf", "oneOf", "anyOf"} {
		if arr, ok := m[comb].([]any); ok {
			for _, sub := range arr {
				subShape := flattenOpenAPISchema(t, root, sub, seen)
				if subShape != nil {
					mergePropShapes(shape, subShape)
				}
			}
		}
	}
	if props, ok := m["properties"].(map[string]any); ok {
		for k, pv := range props {
			if shape.kinds[k] == nil {
				shape.kinds[k] = make(map[string]bool)
			}
			collectSpecKinds(t, root, pv, shape.kinds[k], "", 0)
			child := flattenPropertyValue(t, root, pv, seen)
			if existing, dup := shape.children[k]; dup && existing != nil && child != nil {
				mergePropShapes(existing, child)
			} else {
				shape.children[k] = child
			}
		}
	}
	if len(shape.children) == 0 {
		return nil
	}
	return shape
}

func flattenPropertyValue(t *testing.T, root map[string]any, raw any, seen map[string]bool) *specPropShape {
	t.Helper()
	m, ok := raw.(map[string]any)
	if !ok {
		return nil
	}
	if _, hasRef := m["$ref"]; hasRef {
		return flattenOpenAPISchema(t, root, m, seen)
	}
	if typ, ok := m["type"].(string); ok && typ == "array" {
		if items, ok := m["items"]; ok {
			return flattenOpenAPISchema(t, root, items, seen)
		}
		return nil
	}
	return flattenOpenAPISchema(t, root, m, seen)
}

// collectSpecKinds records the JSON kinds a property schema admits.
func collectSpecKinds(t *testing.T, root map[string]any, raw any, out map[string]bool, prefix string, depth int) {
	t.Helper()
	m, ok := raw.(map[string]any)
	if !ok || depth > 16 {
		return
	}
	if ref, ok := m["$ref"].(string); ok {
		collectSpecKinds(t, root, resolveJSONPointer(t, root, ref), out, prefix, depth+1)
		return
	}
	found := false
	for _, comb := range []string{"allOf", "oneOf", "anyOf"} {
		if arr, ok := m[comb].([]any); ok {
			for _, sub := range arr {
				collectSpecKinds(t, root, sub, out, prefix, depth+1)
				found = true
			}
		}
	}
	var types []string
	switch tv := m["type"].(type) {
	case string:
		types = []string{tv}
	case []any:
		for _, x := range tv {
			if s, ok := x.(string); ok {
				types = append(types, s)
			}
		}
	}
	for _, typ := range types {
		switch typ {
		case "null":
		case "object":
			out[prefix+"object"] = true
		case "array":
			if prefix != "" {
				out[prefix+"array"] = true
				continue
			}
			items, ok := m["items"]
			if !ok {
				out["array-of-scalar"] = true
				continue
			}
			collectSpecKinds(t, root, items, out, "array-of-", depth+1)
		default:
			out[prefix+"scalar"] = true
		}
		found = true
	}
	if !found {
		if _, hasProps := m["properties"]; hasProps {
			out[prefix+"object"] = true
		}
	}
}

func mergePropShapes(dst, src *specPropShape) {
	for k, kinds := range src.kinds {
		if dst.kinds[k] == nil {
			dst.kinds[k] = make(map[string]bool)
		}
		for kind := range kinds {
			dst.kinds[k][kind] = true
		}
	}
	for k, v := range src.children {
		if existing, ok := dst.children[k]; ok && existing != nil && v != nil {
			mergePropShapes(existing, v)
		} else {
			dst.children[k] = v
		}
	}
}

// referenceShapedKeys lists property names that look like references to other
// resources or security-sensitive capabilities. Every occurrence in the vendored
// OpenAPI spec MUST be tagged as FieldRef (or nested containing FieldRef),
// unless explicitly listed in nonTenantCatalogFields below.
var referenceShapedKeys = map[string]bool{
	"id":                       true,
	"image":                    true,
	"ssh_keys":                 true,
	"volumes":                  true,
	"networks":                 true,
	"network":                  true,
	"firewalls":                true,
	"firewall":                 true,
	"server":                   true,
	"placement_group":          true,
	"certificates":             true,
	"ipv4":                     true,
	"ipv6":                     true,
	"assignee":                 true,
	"assignee_id":              true,
	"assignee_type":            true,
	"apply_to":                 true,
	"remove_from":              true,
	"targets":                  true,
	"label_selector":           true,
	"selector":                 true,
	"vswitch_id":               true,
	"expose_routes_to_vswitch": true,
	"public_net":               true,
	"domain_names":             true,
	"snapshot":                 true,
}

// nonTenantCatalogFields lists specific (route, fieldPath) pairs whose name
// looks reference-shaped but is a raw value or public catalog identifier in
// the vendored spec (e.g., raw OpenSSH public keys on POST /storage_boxes).
var nonTenantCatalogFields = map[string]bool{
	"hetzner POST /storage_boxes ssh_keys": true, // raw OpenSSH public key strings, not Cloud SSH key IDs
}

func isReferenceShapedName(k string) bool {
	if referenceShapedKeys[k] {
		return true
	}
	return strings.HasSuffix(k, "_id") || strings.HasSuffix(k, "_ids")
}

func compareSchemaToSpec(t *testing.T, rt Route, prefix string, specShape *specPropShape, schema *ObjectSchema) {
	t.Helper()

	// Every property in the vendored spec must exist in our allowlist.
	for k, childSpec := range specShape.children {
		fp := joinFieldPath(prefix, k)
		fs, ok := schema.Fields[k]
		if !ok {
			t.Errorf("%s %s: vendored spec field %q missing from body allowlist", rt.Method, rt.Template, fp)
			continue
		}
		if fs.Kind == "" {
			t.Errorf("%s %s: field %q has empty FieldKind", rt.Method, rt.Template, fp)
		}
		if k == "labels" && fs.Kind != FieldOwnershipLabels && fs.Kind != FieldLabelsMap {
			t.Errorf("%s %s: labels field %q must be tagged FieldOwnershipLabels or FieldLabelsMap, got %q", rt.Method, rt.Template, fp, fs.Kind)
		}
		if isReferenceShapedName(k) {
			exemptKey := string(rt.API) + " " + rt.Method + " " + rt.Template + " " + fp
			if !nonTenantCatalogFields[exemptKey] && fs.Kind != FieldRef {
				t.Errorf("%s %s: reference-shaped field %q must be tagged FieldRef, got %q", rt.Method, rt.Template, fp, fs.Kind)
			}
		}
		// Plain leaves without a nested allowlist are checked as scalars (or
		// arrays of scalars) at runtime; the spec must agree, so no request the
		// spec allows is refused and no object rides through unchecked.
		if fs.Kind == FieldPlain && fs.Nested == nil {
			for kind := range specShape.kinds[k] {
				switch {
				case kind == "object" || kind == "array-of-object" || kind == "array-of-array":
					t.Errorf("%s %s: plain field %q is %s in the spec but has no nested allowlist", rt.Method, rt.Template, fp, kind)
				case fs.Array && kind == "scalar":
					t.Errorf("%s %s: plain field %q is a scalar in the spec but tagged Array", rt.Method, rt.Template, fp)
				case !fs.Array && kind == "array-of-scalar":
					t.Errorf("%s %s: plain field %q is an array in the spec but not tagged Array", rt.Method, rt.Template, fp)
				}
			}
		}
		if childSpec != nil && len(childSpec.children) > 0 {
			if fs.Nested == nil {
				t.Errorf("%s %s: nested object field %q has properties in spec but Nested == nil in allowlist", rt.Method, rt.Template, fp)
			} else {
				compareSchemaToSpec(t, rt, fp, childSpec, fs.Nested)
			}
		}
	}

	// Every property in our allowlist must exist in the vendored spec (no typos / stale keys).
	for k := range schema.Fields {
		if _, ok := specShape.children[k]; !ok {
			fp := joinFieldPath(prefix, k)
			t.Errorf("%s %s: allowlist field %q does not exist in vendored spec", rt.Method, rt.Template, fp)
		}
	}
}
