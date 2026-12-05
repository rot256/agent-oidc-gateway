package hcloudproxy

import (
	"context"
	"fmt"
	"net/http"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// checkScopeLabelWrites protects the labels that scope grants (R1). A label
// key used as the scope of any label-scoped grant in the session (write or
// dangerous, Cloud or Storage Box) may be added to or changed on a resource
// only by a write grant scoped to exactly that key=value, or by the ownership
// label a scoped dangerous operation injects. Otherwise a project-wide write
// grant could relabel any resource into the scope of a label-scoped dangerous
// grant and make that grant project-wide. Removing such a label only narrows
// a scope and stays allowed.
func checkScopeLabelWrites(
	ctx context.Context,
	pairs, sessionPairs []grants.Pair,
	project string,
	matched *MatchedRoute,
	out []byte,
	resolver *scopeResolver,
) *policyError {
	rt := matched.Route
	if !routeSetsPolicyLabels(rt) {
		return nil
	}
	scopeKeys := make(map[string]bool)
	for _, list := range [][]grants.Pair{pairs, sessionPairs} {
		for _, p := range list {
			if p.Target.Project == project && p.Target.HasLabel {
				scopeKeys[p.Target.LabelKey] = true
			}
		}
	}
	if len(scopeKeys) == 0 {
		return nil
	}
	body, err := DecodeStrictJSONObject(out)
	if err != nil {
		return &policyError{status: http.StatusForbidden, reason: "forward_body_rejected", message: "rewritten request body is not a JSON object"}
	}
	raw, ok := body["labels"]
	if !ok || raw == nil {
		return nil
	}
	newLabels, err := extractLabelsMap(raw)
	if err != nil {
		return badCrossResourceBody(err)
	}
	existing := map[string]string{}
	if rt.Class == ClassModify {
		var pErr *policyError
		existing, pErr = currentResourceLabels(ctx, matched, resolver)
		if pErr != nil {
			return pErr
		}
	}
	caps := summarizeGrantCapabilities(pairs, project, rt.API)
	var injected []LabelRequirement
	if rt.Class == ClassDangerous {
		if all, labels, ok := effectiveDangerousScope(caps); ok && !all {
			injected = labels
		}
	}
	for k, v := range newLabels {
		if old, had := existing[k]; !scopeKeys[k] || (had && old == v) {
			continue
		}
		if isExactGrantedPair(k, v, caps.writeLabels) || isExactGrantedPair(k, v, injected) {
			continue
		}
		return &policyError{
			status:  http.StatusForbidden,
			reason:  "scope_label_denied",
			message: fmt.Sprintf("label %q scopes a label-scoped grant in this session; only a write grant scoped to %s=%s may set it", k, k, v),
		}
	}
	return nil
}

// routeSetsPolicyLabels reports whether a route's body carries labels that
// grants can be scoped by.
func routeSetsPolicyLabels(rt Route) bool {
	if rt.API == APICloud && (rt.Template == "/zones" || rt.Template == "/zones/{id_or_name}") {
		return true
	}
	schema, ok := bodySchemaForRoute(rt)
	if !ok || schema == nil {
		return false
	}
	return schema.Fields["labels"].Kind == FieldOwnershipLabels
}

// currentResourceLabels returns the labels a PUT replaces.
func currentResourceLabels(ctx context.Context, matched *MatchedRoute, resolver *scopeResolver) (map[string]string, *policyError) {
	rt := matched.Route
	if child, ok := storageBoxChild(matched); ok {
		return resolver.fetchStorageBoxChildLabels(ctx, child)
	}
	if rt.ResourcePath == "" || rt.WrapperKey == "" || matched.PrimaryID == "" {
		return nil, &policyError{status: http.StatusForbidden, reason: "label_scope_unsupported", message: "cannot determine the resource's current labels"}
	}
	obj, err := resolver.getSingle(ctx, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey)
	if err != nil {
		return nil, mapUpstreamFetchError(err, "resource_not_in_scope", "target resource not found")
	}
	labels, err := extractLabelsMap(obj["labels"])
	if err != nil {
		return nil, &policyError{status: http.StatusBadGateway, reason: "preflight_invalid_labels", message: "upstream resource returned invalid labels"}
	}
	if labels == nil {
		labels = map[string]string{}
	}
	return labels, nil
}
