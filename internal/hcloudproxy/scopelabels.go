package hcloudproxy

import (
	"context"
	"fmt"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

type bodyLabels struct {
	path   string
	values map[string]string
}

// checkScopeLabelWrites applies to every label map in the validated forward
// body. Only a scoped create can set a reserved label, and a replacement on
// an existing resource must preserve its reserved labels exactly.
func checkScopeLabelWrites(
	ctx context.Context,
	pairs []grants.Pair,
	project string,
	scopeKeys []string,
	matched *MatchedRoute,
	maps []bodyLabels,
	resolver *scopeResolver,
) *policyError {
	if len(scopeKeys) == 0 || len(maps) == 0 {
		return nil
	}
	rt := matched.Route
	reserved := func(key string) bool {
		return slices.ContainsFunc(scopeKeys, func(scopeKey string) bool {
			return strings.EqualFold(key, scopeKey)
		})
	}
	allowed := createLabelScope(summarizeGrantCapabilities(pairs, project, rt.API), rt)
	for _, field := range maps {
		if field.path == "labels" && (rt.Method == http.MethodPut || rt.Method == http.MethodPatch || rt.Class == ClassModify) {
			existing, pErr := currentResourceLabels(ctx, matched, resolver)
			if pErr != nil {
				return pErr
			}
			for key, old := range existing {
				if value, ok := field.values[key]; reserved(key) && (!ok || value != old) {
					return scopeLabelDenied(field.path, key)
				}
			}
			for key, value := range field.values {
				if old, ok := existing[key]; reserved(key) && (!ok || old != value) {
					return scopeLabelDenied(field.path, key)
				}
			}
			continue
		}
		for key, value := range field.values {
			if reserved(key) && (field.path != "labels" || !isExactGrantedPair(key, value, allowed)) {
				return scopeLabelDenied(field.path, key)
			}
		}
	}
	return nil
}

func scopeLabelDenied(field, key string) *policyError {
	return &policyError{
		status:  http.StatusForbidden,
		reason:  auditlog.DenialScopeLabelDenied,
		message: fmt.Sprintf("reserved label %q in %s may only be set by a matching scoped create", key, field),
	}
}

// createLabelScope mirrors the ownership-label injection paths. Nested maps
// and RRSets do not receive ownership labels.
func createLabelScope(caps grantCapabilities, rt Route) []LabelRequirement {
	if rt.Class == ClassCreate && rt.HasLabels && !caps.writeAll {
		return caps.writeLabels
	}
	if rt.Class == ClassDangerous {
		switch rt.Template {
		case "/zones", "/servers/{id}/actions/create_image", "/storage_boxes", "/storage_boxes/{id}/subaccounts":
			if all, labels, ok := effectiveDangerousScope(caps); ok && !all {
				return labels
			}
		}
	}
	return nil
}

// currentResourceLabels returns the labels replaced by the mutation.
func currentResourceLabels(ctx context.Context, matched *MatchedRoute, resolver *scopeResolver) (map[string]string, *policyError) {
	rt := matched.Route
	if child, ok := storageBoxChild(matched); ok {
		return resolver.fetchStorageBoxChildLabels(ctx, child)
	}
	if rt.ResourcePath == "" || rt.WrapperKey == "" || matched.PrimaryID == "" {
		return nil, &policyError{status: http.StatusForbidden, reason: auditlog.DenialLabelScopeUnsupported, message: "cannot determine the resource's current labels"}
	}

	var obj map[string]any
	var err error
	if rt.ResourceType == "zone_rrset" {
		// The DNS policy already pinned the zone to its numeric ID.
		collection := path.Dir(matched.CanonicalPath)
		rrType := matched.Params["rr_type"]
		obj, err = resolver.client.GetResource(ctx, collection, rrType, rt.WrapperKey)
		if err == nil {
			zoneID, found, zoneErr := extractOptionalPositiveInt(obj, "zone")
			rrName, _, _ := extractOptionalString(obj, "name")
			if zoneErr != nil || !found || collection != "/zones/"+strconv.FormatInt(zoneID, 10)+"/rrsets/"+matched.Params["rr_name"] ||
				!strings.EqualFold(rrName, matched.Params["rr_name"]) || obj["type"] != rrType {
				err = errUpstreamFailed
			}
		}
	} else {
		obj, err = resolver.getSingle(ctx, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey)
	}
	if err != nil {
		return nil, mapUpstreamFetchError(err, auditlog.DenialResourceNotInScope, "target resource not found")
	}
	labels, err := extractLabelsMap(obj["labels"])
	if err != nil || labels == nil {
		return nil, &policyError{status: http.StatusBadGateway, reason: auditlog.DenialPreflightInvalidLabels, message: "upstream resource returned missing or invalid labels"}
	}
	return labels, nil
}
