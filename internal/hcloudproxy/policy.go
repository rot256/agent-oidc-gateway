package hcloudproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// policyError carries the HTTP status code and structured audit reason for a
// denied or failed policy decision.
type policyError struct {
	status  int
	reason  string
	message string
}

func (e *policyError) Error() string {
	return e.reason + ": " + e.message
}

// resourceFetcher retrieves a single upstream Hetzner resource as a decoded
// JSON object (the unwrapped object under wrapperKey) using the gateway token.
type resourceFetcher func(ctx context.Context, collectionPath, id, wrapperKey string) (map[string]any, error)

type grantCapabilities struct {
	canRead         bool
	writeAll        bool
	writeLabels     []LabelRequirement
	dangerousAll    bool
	dangerousLabels []LabelRequirement
}

func summarizeGrantCapabilities(pairs []grants.Pair, project string) grantCapabilities {
	var caps grantCapabilities
	for _, p := range pairs {
		if p.Target.Project != project {
			continue
		}
		switch p.Permission {
		case grants.PermHCloudRead:
			caps.canRead = true
		case grants.PermHCloudWrite:
			caps.canRead = true
			if p.Target.HasLabel {
				caps.writeLabels = append(caps.writeLabels, LabelRequirement{
					Key:   p.Target.LabelKey,
					Value: p.Target.LabelValue,
				})
			} else {
				caps.writeAll = true
			}
		case grants.PermHCloudDangerous:
			if p.Target.HasLabel {
				caps.dangerousLabels = append(caps.dangerousLabels, LabelRequirement{
					Key:   p.Target.LabelKey,
					Value: p.Target.LabelValue,
				})
			} else {
				caps.dangerousAll = true
			}
		}
	}
	return caps
}

// evaluatePolicy enforces all route, permission, label-ownership, and
// cross-resource rules for matched. On allow, it returns the canonical request
// body bytes to forward upstream (which may have the ownership label injected).
func evaluatePolicy(
	ctx context.Context,
	pairs []grants.Pair,
	project string,
	matched *MatchedRoute,
	rawBody []byte,
	fetch resourceFetcher,
) ([]byte, *policyError) {
	rt := matched.Route

	if rt.Class == ClassRefused {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "refused_operation",
			message: "operation is refused by gateway policy",
		}
	}

	if rt.DNSRoute {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "dns_not_enabled",
			message: "DNS write operations require DNS policy support",
		}
	}

	caps := summarizeGrantCapabilities(pairs, project)

	// GET and DELETE routes never accept a request body in the Hetzner Cloud API.
	if (rt.Method == http.MethodGet || rt.Method == http.MethodDelete) && !isJSONContentEmpty(rawBody) {
		return nil, &policyError{
			status:  http.StatusBadRequest,
			reason:  "unexpected_body",
			message: "request body is not allowed for this method",
		}
	}

	switch rt.Class {
	case ClassRead:
		if !caps.canRead {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "read_not_granted",
				message: "grant does not permit read operations",
			}
		}
		return nil, nil

	case ClassDangerous:
		return evaluateDangerous(ctx, caps, matched, rawBody, fetch)

	case ClassCreate, ClassModify, ClassDelete, ClassAction:
		return evaluateWrite(ctx, caps, matched, rawBody, fetch)

	default:
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "unclassified_route",
			message: "route class is not permitted",
		}
	}
}

func evaluateDangerous(
	ctx context.Context,
	caps grantCapabilities,
	matched *MatchedRoute,
	rawBody []byte,
	fetch resourceFetcher,
) ([]byte, *policyError) {
	if !caps.dangerousAll && len(caps.dangerousLabels) == 0 {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "dangerous_not_granted",
			message: "dangerous operation requires hcloud:dangerous grant",
		}
	}

	var outBody []byte
	if !isJSONContentEmpty(rawBody) {
		obj, err := DecodeStrictJSONObject(rawBody)
		if err != nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "invalid_json",
				message: "invalid JSON request body",
			}
		}
		canon, err := json.Marshal(obj)
		if err != nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "invalid_json",
				message: "failed to serialize request body",
			}
		}
		outBody = canon
	}

	if caps.dangerousAll {
		return outBody, nil
	}

	// Labeled dangerous grant: target resource must carry one of the granted labels.
	rt := matched.Route
	if rt.ResourcePath == "" || rt.WrapperKey == "" || matched.PrimaryID == "" {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "label_scope_unsupported",
			message: "operation cannot be scoped by label",
		}
	}
	if _, _, pErr := fetchAndVerifyLabels(ctx, fetch, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey, caps.dangerousLabels); pErr != nil {
		return nil, pErr
	}
	return outBody, nil
}

func evaluateWrite(
	ctx context.Context,
	caps grantCapabilities,
	matched *MatchedRoute,
	rawBody []byte,
	fetch resourceFetcher,
) ([]byte, *policyError) {
	if !caps.writeAll && len(caps.writeLabels) == 0 {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "write_not_granted",
			message: "write operation requires hcloud:write grant",
		}
	}

	rt := matched.Route

	// Decode body strictly if present.
	var bodyObj map[string]any
	hasBody := !isJSONContentEmpty(rawBody)
	if hasBody {
		var err error
		bodyObj, err = DecodeStrictJSONObject(rawBody)
		if err != nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "invalid_json",
				message: "invalid JSON request body",
			}
		}
	}

	if caps.writeAll {
		if !hasBody {
			return nil, nil
		}
		canon, err := json.Marshal(bodyObj)
		if err != nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "invalid_json",
				message: "failed to serialize request body",
			}
		}
		return canon, nil
	}

	// Labeled write grant: enforce ownership, label immutability, and cross-resource scope.
	granted := caps.writeLabels

	switch rt.Class {
	case ClassCreate:
		if !rt.HasLabels {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "label_scope_unsupported",
				message: "resource cannot be created under a label-scoped grant",
			}
		}
		if bodyObj == nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "missing_body",
				message: "create operation requires a JSON body",
			}
		}
		if err := applyCreateOwnershipLabel(bodyObj, granted); err != nil {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "label_conflict",
				message: "request labels violate grant ownership scope",
			}
		}
		if pErr := checkCreateCrossResources(ctx, rt.ResourceType, bodyObj, granted, fetch); pErr != nil {
			return nil, pErr
		}
		canon, err := json.Marshal(bodyObj)
		if err != nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "invalid_json",
				message: "failed to serialize request body",
			}
		}
		return canon, nil

	case ClassModify:
		if !rt.HasLabels || rt.ResourcePath == "" || rt.WrapperKey == "" || matched.PrimaryID == "" {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "label_scope_unsupported",
				message: "resource cannot be modified under a label-scoped grant",
			}
		}
		if bodyObj == nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "missing_body",
				message: "modify operation requires a JSON body",
			}
		}
		_, existingLabels, pErr := fetchAndVerifyLabels(ctx, fetch, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey, granted)
		if pErr != nil {
			return nil, pErr
		}
		if err := checkModifyOwnershipLabels(bodyObj, existingLabels, granted); err != nil {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "label_immutable",
				message: "grant ownership label cannot be removed or changed",
			}
		}
		canon, err := json.Marshal(bodyObj)
		if err != nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "invalid_json",
				message: "failed to serialize request body",
			}
		}
		return canon, nil

	case ClassDelete:
		if !rt.HasLabels || rt.ResourcePath == "" || rt.WrapperKey == "" || matched.PrimaryID == "" {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "label_scope_unsupported",
				message: "resource cannot be deleted under a label-scoped grant",
			}
		}
		obj, _, pErr := fetchAndVerifyLabels(ctx, fetch, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey, granted)
		if pErr != nil {
			return nil, pErr
		}
		if pErr := checkExistingAttachments(ctx, rt.ResourceType, obj, granted, fetch); pErr != nil {
			return nil, pErr
		}
		return nil, nil

	case ClassAction:
		if !rt.HasLabels || rt.ResourcePath == "" || rt.WrapperKey == "" || matched.PrimaryID == "" {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "label_scope_unsupported",
				message: "action cannot be run under a label-scoped grant",
			}
		}
		obj, _, pErr := fetchAndVerifyLabels(ctx, fetch, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey, granted)
		if pErr != nil {
			return nil, pErr
		}
		bodyModified, pErr := checkActionScope(ctx, rt.ResourceType, rt.Action, obj, &bodyObj, granted, fetch)
		if pErr != nil {
			return nil, pErr
		}
		if !hasBody && !bodyModified {
			return nil, nil
		}
		canon, err := json.Marshal(bodyObj)
		if err != nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "invalid_json",
				message: "failed to serialize request body",
			}
		}
		return canon, nil
	}

	return nil, &policyError{
		status:  http.StatusForbidden,
		reason:  "access_denied",
		message: "operation not permitted",
	}
}

var (
	errUpstreamNotFound = errors.New("upstream resource not found")
	errUpstreamFailed   = errors.New("upstream resource fetch failed")
)

func fetchAndVerifyLabels(
	ctx context.Context,
	fetch resourceFetcher,
	collectionPath, id, wrapperKey string,
	granted []LabelRequirement,
) (map[string]any, map[string]string, *policyError) {
	obj, err := fetch(ctx, collectionPath, id, wrapperKey)
	if err != nil {
		if errors.Is(err, errUpstreamNotFound) {
			return nil, nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "resource_not_in_scope",
				message: "target resource not found or outside grant scope",
			}
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "grant_ended",
				message: "access denied",
			}
		}
		return nil, nil, &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_fetch_failed",
			message: "failed to verify target resource scope",
		}
	}
	labels, err := extractLabelsMap(obj["labels"])
	if err != nil {
		return nil, nil, &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_invalid_labels",
			message: "upstream resource returned invalid labels",
		}
	}
	if !labelsMatchGranted(labels, granted) {
		return nil, nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "label_mismatch",
			message: "resource does not carry required grant label",
		}
	}
	return obj, labels, nil
}

func verifyCrossResourceID(
	ctx context.Context,
	fetch resourceFetcher,
	collectionPath string,
	id int64,
	wrapperKey string,
	granted []LabelRequirement,
) *policyError {
	_, _, pErr := fetchAndVerifyLabels(ctx, fetch, collectionPath, strconv.FormatInt(id, 10), wrapperKey, granted)
	if pErr != nil {
		if pErr.status == http.StatusForbidden {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "cross_resource_denied",
				message: fmt.Sprintf("referenced %s %d is outside grant scope", wrapperKey, id),
			}
		}
		return pErr
	}
	return nil
}

func checkCreateCrossResources(
	ctx context.Context,
	resourceType string,
	body map[string]any,
	granted []LabelRequirement,
	fetch resourceFetcher,
) *policyError {
	switch resourceType {
	case "server":
		volIDs, err := extractOptionalPositiveIntList(body, "volumes")
		if err != nil {
			return badCrossResourceBody(err)
		}
		for _, id := range volIDs {
			if pErr := verifyCrossResourceID(ctx, fetch, "/volumes", id, "volume", granted); pErr != nil {
				return pErr
			}
		}
		netIDs, err := extractOptionalPositiveIntList(body, "networks")
		if err != nil {
			return badCrossResourceBody(err)
		}
		for _, id := range netIDs {
			if pErr := verifyCrossResourceID(ctx, fetch, "/networks", id, "network", granted); pErr != nil {
				return pErr
			}
		}
		if pgID, ok, err := extractOptionalPositiveInt(body, "placement_group"); err != nil {
			return badCrossResourceBody(err)
		} else if ok {
			if pErr := verifyCrossResourceID(ctx, fetch, "/placement_groups", pgID, "placement_group", granted); pErr != nil {
				return pErr
			}
		}
		if rawFWs, ok := body["firewalls"]; ok && rawFWs != nil {
			arr, ok := rawFWs.([]any)
			if !ok {
				return badCrossResourceBody(errors.New("firewalls must be an array"))
			}
			for _, item := range arr {
				m, ok := item.(map[string]any)
				if !ok {
					return badCrossResourceBody(errors.New("firewall entry must be an object"))
				}
				fwID, hasID, err := extractOptionalPositiveInt(m, "firewall")
				if err != nil || !hasID {
					return badCrossResourceBody(errors.New("firewall entry requires positive integer firewall id"))
				}
				if pErr := verifyCrossResourceID(ctx, fetch, "/firewalls", fwID, "firewall", granted); pErr != nil {
					return pErr
				}
			}
		}
		if rawPub, ok := body["public_net"]; ok && rawPub != nil {
			pub, ok := rawPub.(map[string]any)
			if !ok {
				return badCrossResourceBody(errors.New("public_net must be an object"))
			}
			for _, ipField := range []string{"ipv4", "ipv6"} {
				if ipID, hasID, err := extractOptionalPositiveInt(pub, ipField); err != nil {
					return badCrossResourceBody(err)
				} else if hasID {
					if pErr := verifyCrossResourceID(ctx, fetch, "/primary_ips", ipID, "primary_ip", granted); pErr != nil {
						return pErr
					}
				}
			}
		}

	case "volume":
		if srvID, ok, err := extractOptionalPositiveInt(body, "server"); err != nil {
			return badCrossResourceBody(err)
		} else if ok {
			if pErr := verifyCrossResourceID(ctx, fetch, "/servers", srvID, "server", granted); pErr != nil {
				return pErr
			}
		}
		if pErr := checkOptionalVolumeAssignee(ctx, body, granted, fetch); pErr != nil {
			return pErr
		}

	case "floating_ip":
		if srvID, ok, err := extractOptionalPositiveInt(body, "server"); err != nil {
			return badCrossResourceBody(err)
		} else if ok {
			if pErr := verifyCrossResourceID(ctx, fetch, "/servers", srvID, "server", granted); pErr != nil {
				return pErr
			}
		}

	case "primary_ip":
		if aid, ok, err := extractOptionalPositiveInt(body, "assignee_id"); err != nil {
			return badCrossResourceBody(err)
		} else if ok {
			aType, _, err := extractOptionalString(body, "assignee_type")
			if err != nil || (aType != "" && aType != "server") {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  "cross_resource_denied",
					message: "unsupported primary_ip assignee_type",
				}
			}
			if pErr := verifyCrossResourceID(ctx, fetch, "/servers", aid, "server", granted); pErr != nil {
				return pErr
			}
		}

	case "firewall":
		if rawApply, ok := body["apply_to"]; ok && rawApply != nil {
			if pErr := checkFirewallResourceRefs(ctx, rawApply, granted, fetch); pErr != nil {
				return pErr
			}
		}

	case "load_balancer":
		if netID, ok, err := extractOptionalPositiveInt(body, "network"); err != nil {
			return badCrossResourceBody(err)
		} else if ok {
			if pErr := verifyCrossResourceID(ctx, fetch, "/networks", netID, "network", granted); pErr != nil {
				return pErr
			}
		}
		if rawTargets, ok := body["targets"]; ok && rawTargets != nil {
			arr, ok := rawTargets.([]any)
			if !ok {
				return badCrossResourceBody(errors.New("targets must be an array"))
			}
			for _, item := range arr {
				if pErr := checkLoadBalancerTarget(ctx, item, granted, fetch); pErr != nil {
					return pErr
				}
			}
		}
		if rawServices, ok := body["services"]; ok && rawServices != nil {
			arr, ok := rawServices.([]any)
			if !ok {
				return badCrossResourceBody(errors.New("services must be an array"))
			}
			for _, item := range arr {
				svcObj, ok := item.(map[string]any)
				if !ok {
					return badCrossResourceBody(errors.New("service must be an object"))
				}
				if pErr := checkLoadBalancerServiceCerts(ctx, svcObj, granted, fetch); pErr != nil {
					return pErr
				}
			}
		}
	}
	return nil
}

func checkExistingAttachments(
	ctx context.Context,
	resourceType string,
	fetched map[string]any,
	granted []LabelRequirement,
	fetch resourceFetcher,
) *policyError {
	switch resourceType {
	case "volume", "floating_ip":
		if srvID, ok, err := extractOptionalPositiveInt(fetched, "server"); err != nil {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream resource returned invalid server reference",
			}
		} else if ok {
			if pErr := verifyCrossResourceID(ctx, fetch, "/servers", srvID, "server", granted); pErr != nil {
				return pErr
			}
		}
	case "primary_ip":
		if aid, ok, err := extractOptionalPositiveInt(fetched, "assignee_id"); err != nil {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream primary_ip returned invalid assignee_id",
			}
		} else if ok {
			aType, _, err := extractOptionalString(fetched, "assignee_type")
			if err != nil || (aType != "" && aType != "server") {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  "cross_resource_denied",
					message: "primary_ip is assigned to unsupported resource type",
				}
			}
			if pErr := verifyCrossResourceID(ctx, fetch, "/servers", aid, "server", granted); pErr != nil {
				return pErr
			}
		}
	case "firewall":
		if rawApplied, ok := fetched["applied_to"]; ok && rawApplied != nil {
			if pErr := checkFirewallResourceRefs(ctx, rawApplied, granted, fetch); pErr != nil {
				return pErr
			}
		}
	}
	return nil
}

func checkActionScope(
	ctx context.Context,
	resourceType, action string,
	fetched map[string]any,
	bodyPtr *map[string]any,
	granted []LabelRequirement,
	fetch resourceFetcher,
) (bodyModified bool, pErr *policyError) {
	body := *bodyPtr
	requireBody := func() *policyError {
		if body == nil {
			return &policyError{
				status:  http.StatusBadRequest,
				reason:  "missing_body",
				message: "action requires a JSON body",
			}
		}
		return nil
	}

	switch resourceType {
	case "server":
		switch action {
		case "add_to_placement_group":
			if pErr := requireBody(); pErr != nil {
				return false, pErr
			}
			pgID, ok, err := extractOptionalPositiveInt(body, "placement_group")
			if err != nil || !ok {
				return false, badCrossResourceBody(errors.New("placement_group id is required"))
			}
			return false, verifyCrossResourceID(ctx, fetch, "/placement_groups", pgID, "placement_group", granted)

		case "attach_to_network", "detach_from_network", "change_alias_ips":
			if pErr := requireBody(); pErr != nil {
				return false, pErr
			}
			netID, ok, err := extractOptionalPositiveInt(body, "network")
			if err != nil || !ok {
				return false, badCrossResourceBody(errors.New("network id is required"))
			}
			return false, verifyCrossResourceID(ctx, fetch, "/networks", netID, "network", granted)

		case "create_image":
			if body == nil {
				body = make(map[string]any)
				*bodyPtr = body
			}
			if err := applyCreateOwnershipLabel(body, granted); err != nil {
				return false, &policyError{
					status:  http.StatusForbidden,
					reason:  "label_conflict",
					message: "create_image labels violate grant ownership scope",
				}
			}
			return true, nil
		}

	case "volume":
		switch action {
		case "attach":
			if pErr := requireBody(); pErr != nil {
				return false, pErr
			}
			srvID, hasServer, err := extractOptionalPositiveInt(body, "server")
			if err != nil {
				return false, badCrossResourceBody(err)
			}
			hasAssignee := false
			if rawAssig, ok := body["assignee"]; ok && rawAssig != nil {
				hasAssignee = true
				if pErr := checkOptionalVolumeAssignee(ctx, body, granted, fetch); pErr != nil {
					return false, pErr
				}
			}
			if !hasServer && !hasAssignee {
				return false, badCrossResourceBody(errors.New("volume attach requires server or assignee"))
			}
			if hasServer {
				if pErr := verifyCrossResourceID(ctx, fetch, "/servers", srvID, "server", granted); pErr != nil {
					return false, pErr
				}
			}
		case "detach":
			return false, checkExistingAttachments(ctx, "volume", fetched, granted, fetch)
		}

	case "floating_ip":
		switch action {
		case "assign":
			if pErr := requireBody(); pErr != nil {
				return false, pErr
			}
			if pErr := checkExistingAttachments(ctx, "floating_ip", fetched, granted, fetch); pErr != nil {
				return false, pErr
			}
			if srvID, ok, err := extractOptionalPositiveInt(body, "server"); err != nil {
				return false, badCrossResourceBody(err)
			} else if ok {
				if pErr := verifyCrossResourceID(ctx, fetch, "/servers", srvID, "server", granted); pErr != nil {
					return false, pErr
				}
			}
		case "unassign":
			return false, checkExistingAttachments(ctx, "floating_ip", fetched, granted, fetch)
		}

	case "primary_ip":
		switch action {
		case "assign":
			if pErr := requireBody(); pErr != nil {
				return false, pErr
			}
			if pErr := checkExistingAttachments(ctx, "primary_ip", fetched, granted, fetch); pErr != nil {
				return false, pErr
			}
			aType, hasType, err := extractOptionalString(body, "assignee_type")
			if err != nil || !hasType || aType != "server" {
				return false, &policyError{
					status:  http.StatusForbidden,
					reason:  "cross_resource_denied",
					message: "primary_ip assign requires assignee_type=server",
				}
			}
			aid, hasID, err := extractOptionalPositiveInt(body, "assignee_id")
			if err != nil || !hasID {
				return false, badCrossResourceBody(errors.New("primary_ip assign requires positive assignee_id"))
			}
			return false, verifyCrossResourceID(ctx, fetch, "/servers", aid, "server", granted)
		case "unassign":
			return false, checkExistingAttachments(ctx, "primary_ip", fetched, granted, fetch)
		}

	case "firewall":
		switch action {
		case "apply_to_resources":
			if pErr := requireBody(); pErr != nil {
				return false, pErr
			}
			rawList, ok := body["apply_to"]
			if !ok || rawList == nil {
				return false, badCrossResourceBody(errors.New("apply_to is required"))
			}
			return false, checkFirewallResourceRefs(ctx, rawList, granted, fetch)
		case "remove_from_resources":
			if pErr := requireBody(); pErr != nil {
				return false, pErr
			}
			rawList, ok := body["remove_from"]
			if !ok || rawList == nil {
				return false, badCrossResourceBody(errors.New("remove_from is required"))
			}
			return false, checkFirewallResourceRefs(ctx, rawList, granted, fetch)
		case "set_rules":
			return false, checkExistingAttachments(ctx, "firewall", fetched, granted, fetch)
		}

	case "load_balancer":
		switch action {
		case "attach_to_network", "detach_from_network":
			if pErr := requireBody(); pErr != nil {
				return false, pErr
			}
			netID, ok, err := extractOptionalPositiveInt(body, "network")
			if err != nil || !ok {
				return false, badCrossResourceBody(errors.New("network id is required"))
			}
			return false, verifyCrossResourceID(ctx, fetch, "/networks", netID, "network", granted)
		case "add_target", "remove_target":
			if pErr := requireBody(); pErr != nil {
				return false, pErr
			}
			return false, checkLoadBalancerTarget(ctx, body, granted, fetch)
		case "add_service", "update_service":
			if pErr := requireBody(); pErr != nil {
				return false, pErr
			}
			return false, checkLoadBalancerServiceCerts(ctx, body, granted, fetch)
		}
	}
	return false, nil
}

func checkOptionalVolumeAssignee(
	ctx context.Context,
	body map[string]any,
	granted []LabelRequirement,
	fetch resourceFetcher,
) *policyError {
	raw, ok := body["assignee"]
	if !ok || raw == nil {
		return nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return badCrossResourceBody(errors.New("assignee must be an object"))
	}
	aType, _, err := extractOptionalString(m, "type")
	if err != nil || (aType != "" && aType != "server") {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  "cross_resource_denied",
			message: "unsupported volume assignee type",
		}
	}
	aid, hasID, err := extractOptionalPositiveInt(m, "id")
	if err != nil || !hasID {
		return badCrossResourceBody(errors.New("assignee requires positive integer id"))
	}
	return verifyCrossResourceID(ctx, fetch, "/servers", aid, "server", granted)
}

func checkFirewallResourceRefs(
	ctx context.Context,
	rawList any,
	granted []LabelRequirement,
	fetch resourceFetcher,
) *policyError {
	arr, ok := rawList.([]any)
	if !ok {
		return badCrossResourceBody(errors.New("firewall resource list must be an array"))
	}
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return badCrossResourceBody(errors.New("firewall resource ref must be an object"))
		}
		refType, hasType, err := extractOptionalString(m, "type")
		if err != nil || !hasType {
			return badCrossResourceBody(errors.New("firewall resource ref requires type"))
		}
		switch refType {
		case "server":
			srvObj, ok := m["server"].(map[string]any)
			if !ok {
				return badCrossResourceBody(errors.New("server ref requires server object"))
			}
			srvID, hasID, err := extractOptionalPositiveInt(srvObj, "id")
			if err != nil || !hasID {
				return badCrossResourceBody(errors.New("server ref requires positive integer server.id"))
			}
			if pErr := verifyCrossResourceID(ctx, fetch, "/servers", srvID, "server", granted); pErr != nil {
				return pErr
			}
		case "label_selector":
			selObj, ok := m["label_selector"].(map[string]any)
			if !ok {
				return badCrossResourceBody(errors.New("label_selector ref requires label_selector object"))
			}
			selStr, hasSel, err := extractOptionalString(selObj, "selector")
			if err != nil || !hasSel {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  "label_selector_unproven",
					message: "label selector missing or invalid",
				}
			}
			if !ProveSelectorInScope(selStr, granted) {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  "label_selector_unproven",
					message: "label selector cannot be proven inside grant scope",
				}
			}
		default:
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "cross_resource_denied",
				message: "unsupported firewall resource ref type",
			}
		}
	}
	return nil
}

func checkLoadBalancerTarget(
	ctx context.Context,
	raw any,
	granted []LabelRequirement,
	fetch resourceFetcher,
) *policyError {
	m, ok := raw.(map[string]any)
	if !ok {
		return badCrossResourceBody(errors.New("load balancer target must be an object"))
	}
	tType, hasType, err := extractOptionalString(m, "type")
	if err != nil || !hasType {
		return badCrossResourceBody(errors.New("load balancer target requires type"))
	}
	switch tType {
	case "server":
		srvObj, ok := m["server"].(map[string]any)
		if !ok {
			return badCrossResourceBody(errors.New("server target requires server object"))
		}
		srvID, hasID, err := extractOptionalPositiveInt(srvObj, "id")
		if err != nil || !hasID {
			return badCrossResourceBody(errors.New("server target requires positive integer server.id"))
		}
		return verifyCrossResourceID(ctx, fetch, "/servers", srvID, "server", granted)
	case "label_selector":
		selObj, ok := m["label_selector"].(map[string]any)
		if !ok {
			return badCrossResourceBody(errors.New("label_selector target requires label_selector object"))
		}
		selStr, hasSel, err := extractOptionalString(selObj, "selector")
		if err != nil || !hasSel || !ProveSelectorInScope(selStr, granted) {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "label_selector_unproven",
				message: "load balancer label selector cannot be proven inside grant scope",
			}
		}
		return nil
	case "ip":
		// External IP target does not reference a Hetzner Cloud resource ID.
		return nil
	default:
		return &policyError{
			status:  http.StatusForbidden,
			reason:  "cross_resource_denied",
			message: "unsupported load balancer target type",
		}
	}
}

func checkLoadBalancerServiceCerts(
	ctx context.Context,
	svcObj map[string]any,
	granted []LabelRequirement,
	fetch resourceFetcher,
) *policyError {
	rawHTTP, ok := svcObj["http"]
	if !ok || rawHTTP == nil {
		return nil
	}
	httpObj, ok := rawHTTP.(map[string]any)
	if !ok {
		return badCrossResourceBody(errors.New("service.http must be an object"))
	}
	certIDs, err := extractOptionalPositiveIntList(httpObj, "certificates")
	if err != nil {
		return badCrossResourceBody(err)
	}
	for _, certID := range certIDs {
		if pErr := verifyCrossResourceID(ctx, fetch, "/certificates", certID, "certificate", granted); pErr != nil {
			return pErr
		}
	}
	return nil
}

func badCrossResourceBody(err error) *policyError {
	return &policyError{
		status:  http.StatusBadRequest,
		reason:  "invalid_body",
		message: err.Error(),
	}
}
