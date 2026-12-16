package hcloudproxy

import (
	"context"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// postDispatchProblem records one post-dispatch scope check mismatch using only
// fixed enums and numeric resource IDs so upstream or agent-supplied text is
// never written to the audit log.
type postDispatchProblem struct {
	ResourceType string              `json:"resource_type"`
	ID           string              `json:"id,omitempty"`
	Reason       auditlog.DenialCode `json:"reason"`
}

func safePostcheckResourceType(resType string) string {
	switch resType {
	case "action",
		"body",
		"certificate",
		"certificate_action",
		"datacenter",
		"firewall",
		"firewall_action",
		"floating_ip",
		"floating_ip_action",
		"image",
		"image_action",
		"inference_model",
		"inference_token",
		"inference_token_type",
		"iso",
		"load_balancer",
		"load_balancer_action",
		"load_balancer_type",
		"location",
		"network",
		"network_action",
		"placement_group",
		"pricing",
		"primary_ip",
		"primary_ip_action",
		"server",
		"server_action",
		"server_type",
		"ssh_key",
		"storage_box",
		"storage_box_action",
		"storage_box_snapshot",
		"storage_box_subaccount",
		"storage_box_type",
		"volume",
		"volume_action",
		"zone",
		"zone_action",
		"zone_rrset":
		return resType
	default:
		return "other"
	}
}

func safePostcheckReason(reason auditlog.DenialCode) auditlog.DenialCode {
	switch reason {
	case auditlog.DenialAccessDenied,
		auditlog.DenialCrossResourceDenied,
		auditlog.DenialDangerousNotGranted,
		auditlog.DenialDNSNotGranted,
		auditlog.DenialDNSRecordDenied,
		auditlog.DenialDNSRRTypeDenied,
		auditlog.DenialDNSZoneDenied,
		auditlog.DenialForwardBodyRejected,
		auditlog.DenialGrantEnded,
		auditlog.DenialInvalidBody,
		auditlog.DenialInvalidDNSRecord,
		auditlog.DenialInvalidDNSZone,
		auditlog.DenialInvalidJSON,
		auditlog.DenialLabelConflict,
		auditlog.DenialLabelImmutable,
		auditlog.DenialLabelMismatch,
		auditlog.DenialLabelScopeUnsupported,
		auditlog.DenialLabelSelectorUnproven,
		auditlog.DenialMissingBody,
		auditlog.DenialPreflightFetchFailed,
		auditlog.DenialPreflightInvalidLabels,
		auditlog.DenialPreflightInvalidResource,
		auditlog.DenialReadNotGranted,
		auditlog.DenialRefusedOperation,
		DecisionReasonResponseTooLarge,
		auditlog.DenialScopeLabelDenied,
		auditlog.DenialUnclassifiedAction,
		auditlog.DenialUnclassifiedBodySchema,
		auditlog.DenialUnclassifiedRoute,
		auditlog.DenialUnexpectedBody,
		auditlog.DenialUnknownBodyField,
		auditlog.DenialVSwitchDangerous,
		auditlog.DenialWriteNotGranted:
		return reason
	default:
		return auditlog.DenialOther
	}
}

func safePostcheckID(id string) string {
	if isPositiveInt64(id) {
		return id
	}
	return ""
}

// verifyAfterDispatch re-reads what a successful scoped mutation touched and
// raises an audit alert when it no longer satisfies the scope the request was
// authorized under (Astra 8). An alert, or its absence, describes the state
// observed at the time of the re-read only. The provider offers no conditional writes, so a
// writer outside Baxter can still relabel or reattach a resource between
// the last pre-flight read and dispatch. This turns that race into an alert;
// it cannot undo the mutation.
func (h *Handler) verifyAfterDispatch(
	parent context.Context,
	client upstreamClient,
	pairs []grants.Pair,
	clientID, sessionID, grantID, project string,
	matched *MatchedRoute,
	forwardBody []byte,
) {
	ctx, cancel := h.preflightContext(context.WithoutCancel(parent))
	defer cancel()
	problems := postDispatchScopeCheck(ctx, pairs, project, matched, forwardBody, client)
	if len(problems) == 0 {
		return
	}
	h.logAlert(clientID, "hcloud_post_dispatch_scope_mismatch",
		"alert", true,
		"session", sessionID,
		"grant", grantID,
		"project", project,
		"method", matched.Route.Method,
		"route", matched.Route.Template,
		"resource_id", safePostcheckID(matched.PrimaryID),
		"problems", problems,
	)
}

// postDispatchScopeCheck returns one structured entry per resource that a
// label-scoped request touched and that is now outside the request's label
// scope. It uses a fresh resolver so nothing is served from the pre-flight
// cache. Requests under unscoped grants have nothing to re-check.
func postDispatchScopeCheck(
	ctx context.Context,
	pairs []grants.Pair,
	project string,
	matched *MatchedRoute,
	forwardBody []byte,
	client upstreamClient,
) []postDispatchProblem {
	rt := matched.Route
	granted := postDispatchScope(pairs, project, rt)
	if len(granted) == 0 {
		return nil
	}
	resolver := newScopeResolver(client)
	var problems []postDispatchProblem
	primaryID := matched.PrimaryID
	if rt.DNSRoute {
		// Zone requests are forwarded by zone ID; re-read that zone, not
		// whatever zone carries the name now.
		if segs := strings.Split(matched.CanonicalPath, "/"); len(segs) > 2 && segs[1] == "zones" && isPositiveInt64(segs[2]) {
			primaryID = segs[2]
		}
	}
	add := func(resType, id string, reason auditlog.DenialCode) {
		problems = append(problems, postDispatchProblem{
			ResourceType: safePostcheckResourceType(resType),
			ID:           safePostcheckID(id),
			Reason:       safePostcheckReason(reason),
		})
	}

	if primaryID != "" && rt.ResourcePath != "" && rt.WrapperKey != "" && rt.Method == http.MethodDelete {
		// A deleted resource is expected to be gone. One that still exists
		// (deletion is asynchronous) must still carry the scope it was
		// deleted under.
		if _, err := resolver.getSingle(ctx, rt.ResourcePath, primaryID, rt.WrapperKey); err == nil {
			if _, _, pErr := resolver.fetchAndVerifyLabels(ctx, rt.ResourcePath, primaryID, rt.WrapperKey, granted); pErr != nil {
				add(rt.ResourceType, primaryID, pErr.reason)
			}
		} else if errors.Is(err, ErrResponseBodyTooLarge) {
			add(rt.ResourceType, primaryID, DecisionReasonResponseTooLarge)
		}
	} else if primaryID != "" && rt.ResourcePath != "" && rt.WrapperKey != "" {
		obj, _, pErr := resolver.fetchAndVerifyLabels(ctx, rt.ResourcePath, primaryID, rt.WrapperKey, granted)
		if pErr != nil {
			add(rt.ResourceType, primaryID, pErr.reason)
		} else if pErr := checkExistingAttachments(ctx, rt.ResourceType, obj, granted, resolver, false); pErr != nil {
			add(rt.ResourceType, primaryID, pErr.reason)
		}
	}

	if len(forwardBody) == 0 {
		return problems
	}
	schema, _ := bodySchemaForRoute(rt)
	body, err := DecodeStrictJSONObject(forwardBody)
	if err != nil {
		add("body", "", auditlog.DenialInvalidJSON)
		return problems
	}
	col, pErr := validateAndCollectBody(schema, body)
	if pErr != nil {
		add("body", "", pErr.reason)
		return problems
	}
	resTypes := make([]string, 0, len(col.idsByResource))
	for resType := range col.idsByResource {
		resTypes = append(resTypes, resType)
	}
	sort.Strings(resTypes)
	for _, resType := range resTypes {
		if _, pErr := resolver.verifyIDsInScope(ctx, resType, col.idsFor(resType), granted); pErr != nil {
			add(resType, pErr.resourceID, pErr.reason)
		}
	}
	for _, ref := range col.images {
		imgID := ""
		if ref.isID && ref.id > 0 {
			imgID = strconv.FormatInt(ref.id, 10)
		}
		objs, pErr := resolver.resolveImageRef(ctx, ref)
		if pErr != nil {
			add("image", imgID, pErr.reason)
			continue
		}
		if imgID == "" && len(objs) > 0 {
			if id, ok, err := extractOptionalPositiveInt(objs[0], "id"); err == nil && ok {
				imgID = strconv.FormatInt(id, 10)
			}
		}
		private, pErr := imagesArePrivate(ref, objs)
		if pErr != nil {
			add("image", imgID, pErr.reason)
			continue
		}
		if private {
			if pErr := resolver.checkPrivateImageInScope(ctx, objs[0], granted); pErr != nil {
				add("image", imgID, pErr.reason)
			}
		}
	}
	if pErr := resolver.verifySSHKeysInScope(ctx, col.sshKeyIDs, col.sshKeyNames, granted); pErr != nil {
		add("ssh_key", pErr.resourceID, pErr.reason)
	}
	return problems
}

// postDispatchScope returns the label scope a request was authorized under,
// or nil when the grant is unscoped for this route.
func postDispatchScope(pairs []grants.Pair, project string, rt Route) []LabelRequirement {
	if rt.Class == ClassRead || rt.Class == ClassRefused {
		return nil
	}
	// DNS routes are scoped by zone name, except zone label updates (write
	// label scope) and dangerous zone operations (dangerous label scope).
	if rt.DNSRoute && rt.Class != ClassDangerous && !(rt.Template == "/zones/{id_or_name}" && rt.Method == http.MethodPut) {
		return nil
	}
	caps := summarizeGrantCapabilities(pairs, project, rt.API)
	if rt.Class == ClassDangerous {
		all, labels, ok := effectiveDangerousScope(caps)
		if !ok || all {
			return nil
		}
		return labels
	}
	if caps.writeAll {
		return nil
	}
	return caps.writeLabels
}
