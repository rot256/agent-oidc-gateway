package hcloudproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sort"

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

var (
	errUpstreamNotFound = errors.New("upstream resource not found")
	errUpstreamFailed   = errors.New("upstream resource fetch failed")
)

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

// effectiveDangerousScope intersects hcloud:dangerous with the label scope of
// any accompanying hcloud:write grant so dangerous is never broader than the
// write scope it accompanies (F9).
func effectiveDangerousScope(caps grantCapabilities) (all bool, labels []LabelRequirement, ok bool) {
	if !caps.dangerousAll && len(caps.dangerousLabels) == 0 {
		return false, nil, false
	}
	if !caps.writeAll && len(caps.writeLabels) > 0 {
		if caps.dangerousAll {
			return false, caps.writeLabels, true
		}
		var inter []LabelRequirement
		for _, d := range caps.dangerousLabels {
			if isExactGrantedPair(d.Key, d.Value, caps.writeLabels) {
				inter = append(inter, d)
			}
		}
		if len(inter) == 0 {
			return false, nil, false
		}
		return false, inter, true
	}
	if caps.dangerousAll {
		return true, nil, true
	}
	return false, caps.dangerousLabels, true
}

// evaluatePolicy enforces all route, permission, body-schema allowlist,
// label-ownership, and cross-resource rules for matched. On allow, it returns
// the canonical request body bytes to forward upstream (which may have the
// ownership label injected or private image names resolved to immutable IDs).
func evaluatePolicy(
	ctx context.Context,
	pairs []grants.Pair,
	project string,
	agentLabelKeys []string,
	matched *MatchedRoute,
	rawBody []byte,
	client upstreamClient,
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

	resolver := newScopeResolver(client)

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
		return evaluateDangerous(ctx, caps, agentLabelKeys, matched, rawBody, resolver)

	case ClassCreate, ClassModify, ClassDelete, ClassAction:
		return evaluateWrite(ctx, caps, agentLabelKeys, matched, rawBody, resolver)

	default:
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "unclassified_route",
			message: "route class is not permitted",
		}
	}
}

func decodeAndValidateRouteBody(rt Route, rawBody []byte) (bodyObj map[string]any, hasBody bool, col *collectedRefs, pErr *policyError) {
	schema, registered := bodySchemaForRoute(rt)
	if !registered {
		return nil, false, nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "unclassified_body_schema",
			message: "route has no registered request body allowlist",
		}
	}
	hasBody = !isJSONContentEmpty(rawBody)
	if hasBody {
		var err error
		bodyObj, err = DecodeStrictJSONObject(rawBody)
		if err != nil {
			return nil, false, nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "invalid_json",
				message: "invalid JSON request body",
			}
		}
	}
	col, pErr = validateAndCollectBody(schema, bodyObj)
	if pErr != nil {
		return nil, false, nil, pErr
	}
	return bodyObj, hasBody, col, nil
}

func evaluateDangerous(
	ctx context.Context,
	caps grantCapabilities,
	agentLabelKeys []string,
	matched *MatchedRoute,
	rawBody []byte,
	resolver *scopeResolver,
) ([]byte, *policyError) {
	dangerAll, dangerLabels, hasDanger := effectiveDangerousScope(caps)
	if !hasDanger {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "dangerous_not_granted",
			message: "dangerous operation requires hcloud:dangerous grant matching write scope",
		}
	}

	rt := matched.Route
	bodyObj, hasBody, col, pErr := decodeAndValidateRouteBody(rt, rawBody)
	if pErr != nil {
		return nil, pErr
	}

	if dangerAll {
		if !hasBody {
			return nil, nil
		}
		return marshalCanonicalBody(bodyObj)
	}

	// Labeled dangerous grant: verify target resource (when primary ID present),
	// enforce generic cross-resource references (e.g. rebuild image, enable_rescue ssh_keys),
	// and apply ownership label injection on create_image.
	if rt.ResourcePath == "" || rt.WrapperKey == "" || matched.PrimaryID == "" {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "label_scope_unsupported",
			message: "operation cannot be scoped by label",
		}
	}
	if _, _, pErr := resolver.fetchAndVerifyLabels(ctx, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey, dangerLabels); pErr != nil {
		return nil, pErr
	}
	if pErr := verifyCollectedRefs(ctx, resolver, rt, bodyObj, col, dangerLabels); pErr != nil {
		return nil, pErr
	}

	bodyModified := false
	if rt.ResourceType == "server" && rt.Action == "create_image" {
		if bodyObj == nil {
			bodyObj = make(map[string]any)
		}
		if err := applyCreateOwnershipLabel(bodyObj, dangerLabels, agentLabelKeys); err != nil {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "label_conflict",
				message: err.Error(),
			}
		}
		bodyModified = true
	}

	if !hasBody && !bodyModified {
		return nil, nil
	}
	return marshalCanonicalBody(bodyObj)
}

func evaluateWrite(
	ctx context.Context,
	caps grantCapabilities,
	agentLabelKeys []string,
	matched *MatchedRoute,
	rawBody []byte,
	resolver *scopeResolver,
) ([]byte, *policyError) {
	if !caps.writeAll && len(caps.writeLabels) == 0 {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "write_not_granted",
			message: "write operation requires hcloud:write grant",
		}
	}

	rt := matched.Route
	bodyObj, hasBody, col, pErr := decodeAndValidateRouteBody(rt, rawBody)
	if pErr != nil {
		return nil, pErr
	}

	// Cross-cutting security rules that apply even under project-wide hcloud:write:
	// 1. Robot vSwitch coupling (vswitch_id, type=="vswitch", expose_routes_to_vswitch)
	//    is dangerous and requires an unscoped hcloud:dangerous grant (F3).
	dangerAll, _, _ := effectiveDangerousScope(caps)
	if col.hasVSwitch && !dangerAll {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "vswitch_dangerous",
			message: "vSwitch subnets and expose_routes_to_vswitch require unscoped hcloud:dangerous grant",
		}
	}

	// 2. Managed certificate creation requires hcloud:dns covering every domain (F8 / Astra 5).
	if rt.ResourceType == "certificate" && rt.Class == ClassCreate && col.isManagedCert {
		if pErr := checkManagedCertificateDNS(caps, col.managedCertDomains); pErr != nil {
			return nil, pErr
		}
	}

	// 3. Managed certificate retry also requires hcloud:dns covering every domain (Astra 5).
	if rt.ResourceType == "certificate" && rt.Action == "retry" {
		certObj, err := resolver.getSingle(ctx, "/certificates", matched.PrimaryID, "certificate")
		if err != nil {
			return nil, mapUpstreamFetchError(err, "resource_not_in_scope", "certificate not found or outside grant scope")
		}
		certType, _, _ := extractOptionalString(certObj, "type")
		if certType != "uploaded" {
			domains, err := extractOptionalStringList(certObj, "domain_names")
			if err != nil {
				return nil, &policyError{
					status:  http.StatusBadGateway,
					reason:  "preflight_invalid_resource",
					message: "upstream certificate returned invalid domain_names",
				}
			}
			if pErr := checkManagedCertificateDNS(caps, domains); pErr != nil {
				return nil, pErr
			}
		}
	}

	// 4. PUT /networks/{id} toggling expose_routes_to_vswitch on an existing vSwitch network
	//    also requires unscoped hcloud:dangerous.
	if rt.ResourceType == "network" && rt.Class == ClassModify && col.exposeRoutesSet && !dangerAll {
		netObj, err := resolver.getSingle(ctx, "/networks", matched.PrimaryID, "network")
		if err != nil {
			return nil, mapUpstreamFetchError(err, "resource_not_in_scope", "network not found or outside grant scope")
		}
		if networkHasVSwitch(netObj) {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "vswitch_dangerous",
				message: "changing expose_routes_to_vswitch on a vSwitch network requires unscoped hcloud:dangerous grant",
			}
		}
	}

	if caps.writeAll {
		if !hasBody {
			return nil, nil
		}
		return marshalCanonicalBody(bodyObj)
	}

	// Labeled write grant: enforce ownership, label allowlist/immutability,
	// generic cross-resource scope, and existing attachment/consumer checks.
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
		if err := applyCreateOwnershipLabel(bodyObj, granted, agentLabelKeys); err != nil {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "label_conflict",
				message: err.Error(),
			}
		}
		if pErr := verifyCollectedRefs(ctx, resolver, rt, bodyObj, col, granted); pErr != nil {
			return nil, pErr
		}
		return marshalCanonicalBody(bodyObj)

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
		_, existingLabels, pErr := resolver.fetchAndVerifyLabels(ctx, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey, granted)
		if pErr != nil {
			return nil, pErr
		}
		if err := checkModifyOwnershipLabels(bodyObj, existingLabels, granted, agentLabelKeys); err != nil {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "label_immutable",
				message: err.Error(),
			}
		}
		if pErr := verifyCollectedRefs(ctx, resolver, rt, bodyObj, col, granted); pErr != nil {
			return nil, pErr
		}
		return marshalCanonicalBody(bodyObj)

	case ClassDelete:
		if !rt.HasLabels || rt.ResourcePath == "" || rt.WrapperKey == "" || matched.PrimaryID == "" {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "label_scope_unsupported",
				message: "resource cannot be deleted under a label-scoped grant",
			}
		}
		obj, _, pErr := resolver.fetchAndVerifyLabels(ctx, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey, granted)
		if pErr != nil {
			return nil, pErr
		}
		if pErr := checkExistingAttachments(ctx, rt.ResourceType, obj, granted, resolver, true); pErr != nil {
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
		obj, _, pErr := resolver.fetchAndVerifyLabels(ctx, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey, granted)
		if pErr != nil {
			return nil, pErr
		}
		if pErr := checkActionScope(ctx, rt, obj, bodyObj, col, granted, resolver); pErr != nil {
			return nil, pErr
		}
		if !hasBody {
			return nil, nil
		}
		return marshalCanonicalBody(bodyObj)
	}

	return nil, &policyError{
		status:  http.StatusForbidden,
		reason:  "access_denied",
		message: "operation not permitted",
	}
}

func checkManagedCertificateDNS(_ grantCapabilities, domains []string) *policyError {
	if len(domains) == 0 {
		return &policyError{
			status:  http.StatusBadRequest,
			reason:  "invalid_body",
			message: "managed certificate requires non-empty domain_names",
		}
	}
	return &policyError{
		status:  http.StatusForbidden,
		reason:  "dns_not_granted",
		message: "managed certificate requires hcloud:dns grant covering every domain name",
	}
}

// verifyCollectedRefs enforces EVERY reference collected by validateAndCollectBody
// through one generic mechanism (Items 1, 2, 3, 10; F1, F2, F10; Astra 1, 3, 7).
func verifyCollectedRefs(
	ctx context.Context,
	resolver *scopeResolver,
	rt Route,
	body map[string]any,
	col *collectedRefs,
	granted []LabelRequirement,
) *policyError {
	// 1. Refuse direct IP load-balancer targets under label-scoped grants (Astra 3 / Item 3).
	if col.hasIPTarget {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  "cross_resource_denied",
			message: "load balancer IP targets are not permitted under a label-scoped grant",
		}
	}

	// 2. Prove every label selector stays strictly inside granted labels (Item 3).
	for _, sel := range col.selectors {
		if !ProveSelectorInScope(sel, granted) {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "label_selector_unproven",
				message: "label selector cannot be proven inside grant scope",
			}
		}
	}

	// 3. Verify image references (system/app or in-scope snapshot/backup; F1 / Astra 1 / Item 2).
	for _, img := range col.images {
		if pErr := resolver.verifyImageInScope(ctx, img, granted); pErr != nil {
			return pErr
		}
	}

	// 4. Verify SSH key references (IDs and names; Astra 1).
	if pErr := resolver.verifySSHKeysInScope(ctx, col.sshKeyIDs, col.sshKeyNames, granted); pErr != nil {
		return pErr
	}

	// 5. Consistency check when both legacy "server" and "assignee" are provided on volume body.
	if body != nil && (rt.ResourceType == "volume") {
		srvID, hasSrv, _ := extractOptionalPositiveInt(body, "server")
		if rawAssig, ok := body["assignee"]; ok && rawAssig != nil {
			if m, ok := rawAssig.(map[string]any); ok {
				aid, hasAid, _ := extractOptionalPositiveInt(m, "id")
				if hasSrv && hasAid && srvID != aid {
					return badCrossResourceBody(errors.New("volume server and assignee.id disagree"))
				}
			}
		}
	}

	// 6. Verify all referenced resource IDs in deterministic type order via batch/dedup resolver (F10).
	resTypes := make([]string, 0, len(col.idsByResource))
	for rtName := range col.idsByResource {
		resTypes = append(resTypes, rtName)
	}
	sort.Strings(resTypes)

	for _, resType := range resTypes {
		ids := col.idsFor(resType)
		verifiedObjs, pErr := resolver.verifyIDsInScope(ctx, resType, ids, granted)
		if pErr != nil {
			return pErr
		}
		// Defense-in-depth (F13): when attaching existing volumes or primary IPs during
		// server/LB create, also verify they are not currently attached to an out-of-scope server.
		if (rt.ResourceType == "server" || rt.ResourceType == "load_balancer") &&
			(resType == "volume" || resType == "primary_ip") {
			for _, obj := range verifiedObjs {
				if pErr := checkExistingAttachments(ctx, resType, obj, granted, resolver, false); pErr != nil {
					return pErr
				}
			}
		}
	}

	return nil
}

// reviewedCloudActions is the explicit allowlist of non-dangerous Cloud ClassAction
// routes handled by checkActionScope (Astra 2: no implicit default-allow).
var reviewedCloudActions = map[string]bool{
	"certificate:retry":                      true,
	"firewall:apply_to_resources":            true,
	"firewall:remove_from_resources":         true,
	"firewall:set_rules":                     true,
	"floating_ip:assign":                     true,
	"floating_ip:change_dns_ptr":             true,
	"floating_ip:unassign":                   true,
	"load_balancer:add_service":              true,
	"load_balancer:add_target":               true,
	"load_balancer:attach_to_network":        true,
	"load_balancer:change_algorithm":         true,
	"load_balancer:change_dns_ptr":           true,
	"load_balancer:change_type":              true,
	"load_balancer:delete_service":           true,
	"load_balancer:detach_from_network":      true,
	"load_balancer:disable_public_interface": true,
	"load_balancer:enable_public_interface":  true,
	"load_balancer:remove_target":            true,
	"load_balancer:update_service":           true,
	"network:add_route":                      true,
	"network:add_subnet":                     true,
	"network:change_ip_range":                true,
	"network:delete_route":                   true,
	"network:delete_subnet":                  true,
	"primary_ip:assign":                      true,
	"primary_ip:change_dns_ptr":              true,
	"primary_ip:unassign":                    true,
	"server:add_to_placement_group":          true,
	"server:attach_to_network":               true,
	"server:change_alias_ips":                true,
	"server:change_dns_ptr":                  true,
	"server:change_type":                     true,
	"server:detach_from_network":             true,
	"server:detach_iso":                      true,
	"server:disable_rescue":                  true,
	"server:enable_backup":                   true,
	"server:poweroff":                        true,
	"server:poweron":                         true,
	"server:reboot":                          true,
	"server:remove_from_placement_group":     true,
	"server:reset":                           true,
	"server:shutdown":                        true,
	"volume:attach":                          true,
	"volume:detach":                          true,
	"volume:resize":                          true,
}

func checkActionScope(
	ctx context.Context,
	rt Route,
	fetched map[string]any,
	body map[string]any,
	col *collectedRefs,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	if !reviewedCloudActions[rt.ResourceType+":"+rt.Action] {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  "unclassified_action",
			message: "action is not in the reviewed policy allowlist",
		}
	}

	// First run generic reference verification on all body fields.
	if pErr := verifyCollectedRefs(ctx, resolver, rt, body, col, granted); pErr != nil {
		return pErr
	}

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

	switch rt.ResourceType {
	case "server":
		switch rt.Action {
		case "add_to_placement_group":
			if pErr := requireBody(); pErr != nil {
				return pErr
			}
			if _, ok, err := extractOptionalPositiveInt(body, "placement_group"); err != nil || !ok {
				return badCrossResourceBody(errors.New("placement_group id is required"))
			}
		case "attach_to_network", "detach_from_network", "change_alias_ips":
			if pErr := requireBody(); pErr != nil {
				return pErr
			}
			if _, ok, err := extractOptionalPositiveInt(body, "network"); err != nil || !ok {
				return badCrossResourceBody(errors.New("network id is required"))
			}
		case "change_dns_ptr", "change_type", "detach_iso", "disable_rescue",
			"enable_backup", "poweroff", "poweron", "reboot",
			"remove_from_placement_group", "reset", "shutdown":
			// Primary server label already verified; no additional cross-resource targets.
		}

	case "volume":
		switch rt.Action {
		case "attach":
			if pErr := requireBody(); pErr != nil {
				return pErr
			}
			// Verify the volume is not currently attached to an out-of-scope server (F13 / Astra 7).
			if pErr := checkExistingAttachments(ctx, "volume", fetched, granted, resolver, false); pErr != nil {
				return pErr
			}
			_, hasServer, _ := extractOptionalPositiveInt(body, "server")
			rawAssig, hasAssignee := body["assignee"]
			if !hasServer && (!hasAssignee || rawAssig == nil) {
				return badCrossResourceBody(errors.New("volume attach requires server or assignee"))
			}
		case "detach":
			return checkExistingAttachments(ctx, "volume", fetched, granted, resolver, false)
		case "resize":
			// Primary volume label already verified.
		}

	case "floating_ip":
		switch rt.Action {
		case "assign":
			if pErr := requireBody(); pErr != nil {
				return pErr
			}
			return checkExistingAttachments(ctx, "floating_ip", fetched, granted, resolver, false)
		case "unassign":
			return checkExistingAttachments(ctx, "floating_ip", fetched, granted, resolver, false)
		case "change_dns_ptr":
			// Primary floating IP label already verified.
		}

	case "primary_ip":
		switch rt.Action {
		case "assign":
			if pErr := requireBody(); pErr != nil {
				return pErr
			}
			if pErr := checkExistingAttachments(ctx, "primary_ip", fetched, granted, resolver, false); pErr != nil {
				return pErr
			}
			aType, hasType, err := extractOptionalString(body, "assignee_type")
			if err != nil || !hasType || aType != "server" {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  "cross_resource_denied",
					message: "primary_ip assign requires assignee_type=server",
				}
			}
			if _, hasID, err := extractOptionalPositiveInt(body, "assignee_id"); err != nil || !hasID {
				return badCrossResourceBody(errors.New("primary_ip assign requires positive assignee_id"))
			}
		case "unassign":
			return checkExistingAttachments(ctx, "primary_ip", fetched, granted, resolver, false)
		case "change_dns_ptr":
			// Primary IP label already verified.
		}

	case "firewall":
		switch rt.Action {
		case "apply_to_resources":
			if pErr := requireBody(); pErr != nil {
				return pErr
			}
			if raw, ok := body["apply_to"]; !ok || raw == nil {
				return badCrossResourceBody(errors.New("apply_to is required"))
			}
		case "remove_from_resources":
			if pErr := requireBody(); pErr != nil {
				return pErr
			}
			if raw, ok := body["remove_from"]; !ok || raw == nil {
				return badCrossResourceBody(errors.New("remove_from is required"))
			}
		case "set_rules":
			return checkExistingAttachments(ctx, "firewall", fetched, granted, resolver, false)
		}

	case "network":
		switch rt.Action {
		case "add_route", "delete_route", "add_subnet", "delete_subnet", "change_ip_range":
			if pErr := requireBody(); pErr != nil {
				return pErr
			}
			// Every attached server and load balancer on the network must be in scope,
			// and the network must not be coupled to a Robot vSwitch (Item 4 / Astra 2).
			return checkExistingAttachments(ctx, "network", fetched, granted, resolver, false)
		}

	case "load_balancer":
		switch rt.Action {
		case "attach_to_network", "detach_from_network":
			if pErr := requireBody(); pErr != nil {
				return pErr
			}
			if _, ok, err := extractOptionalPositiveInt(body, "network"); err != nil || !ok {
				return badCrossResourceBody(errors.New("network id is required"))
			}
			return checkExistingAttachments(ctx, "load_balancer", fetched, granted, resolver, false)
		case "add_target", "remove_target":
			if pErr := requireBody(); pErr != nil {
				return pErr
			}
			// Target validated by generic verifyCollectedRefs above.
		case "add_service", "update_service", "delete_service",
			"change_algorithm", "change_type", "change_dns_ptr",
			"disable_public_interface", "enable_public_interface":
			// Existing targets on a shared balancer must all be in scope (Astra 3).
			return checkExistingAttachments(ctx, "load_balancer", fetched, granted, resolver, false)
		}

	case "certificate":
		switch rt.Action {
		case "retry":
			// Managed certificate DNS authorization already enforced in evaluateWrite.
		}
	}

	return nil
}

// checkExistingAttachments verifies that every resource currently attached to,
// targeted by, or consuming fetched is within granted's label scope.
func checkExistingAttachments(
	ctx context.Context,
	resourceType string,
	fetched map[string]any,
	granted []LabelRequirement,
	resolver *scopeResolver,
	isDelete bool,
) *policyError {
	switch resourceType {
	case "volume":
		return checkVolumeExistingAttachment(ctx, fetched, granted, resolver)

	case "floating_ip":
		if srvID, ok, err := extractOptionalPositiveInt(fetched, "server"); err != nil {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream floating_ip returned invalid server reference",
			}
		} else if ok {
			_, pErr := resolver.verifyIDsInScope(ctx, "server", []int64{srvID}, granted)
			return pErr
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
			_, pErr := resolver.verifyIDsInScope(ctx, "server", []int64{aid}, granted)
			return pErr
		}

	case "firewall":
		if rawApplied, ok := fetched["applied_to"]; ok && rawApplied != nil {
			return checkFetchedFirewallAppliedTo(ctx, rawApplied, granted, resolver)
		}

	case "network":
		if networkHasVSwitch(fetched) {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "cross_resource_denied",
				message: "network attached to a Robot vSwitch cannot be modified or deleted under a label-scoped grant",
			}
		}
		srvIDs, err := extractOptionalPositiveIntList(fetched, "servers")
		if err != nil {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream network returned invalid servers list",
			}
		}
		if _, pErr := resolver.verifyIDsInScope(ctx, "server", srvIDs, granted); pErr != nil {
			return pErr
		}
		lbIDs, err := extractOptionalPositiveIntList(fetched, "load_balancers")
		if err != nil {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream network returned invalid load_balancers list",
			}
		}
		if _, pErr := resolver.verifyIDsInScope(ctx, "load_balancer", lbIDs, granted); pErr != nil {
			return pErr
		}

	case "load_balancer":
		if rawTargets, ok := fetched["targets"]; ok && rawTargets != nil {
			if pErr := checkFetchedLoadBalancerTargets(ctx, rawTargets, granted, resolver); pErr != nil {
				return pErr
			}
		}
		if isDelete {
			if pErr := checkFetchedLoadBalancerDeleteDeps(ctx, fetched, granted, resolver); pErr != nil {
				return pErr
			}
		}

	case "placement_group":
		srvIDs, err := extractOptionalPositiveIntList(fetched, "servers")
		if err != nil {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream placement_group returned invalid servers list",
			}
		}
		if _, pErr := resolver.verifyIDsInScope(ctx, "server", srvIDs, granted); pErr != nil {
			return pErr
		}

	case "certificate":
		if rawUsed, ok := fetched["used_by"]; ok && rawUsed != nil {
			arr, ok := rawUsed.([]any)
			if !ok {
				return &policyError{
					status:  http.StatusBadGateway,
					reason:  "preflight_invalid_resource",
					message: "upstream certificate returned invalid used_by list",
				}
			}
			var lbIDs []int64
			for _, item := range arr {
				m, ok := item.(map[string]any)
				if !ok {
					return &policyError{
						status:  http.StatusBadGateway,
						reason:  "preflight_invalid_resource",
						message: "upstream certificate used_by entry is not an object",
					}
				}
				uType, hasType, err := extractOptionalString(m, "type")
				uID, hasID, idErr := extractOptionalPositiveInt(m, "id")
				if err != nil || !hasType || idErr != nil || !hasID {
					return &policyError{
						status:  http.StatusBadGateway,
						reason:  "preflight_invalid_resource",
						message: "upstream certificate used_by entry is malformed",
					}
				}
				if uType != "load_balancer" {
					return &policyError{
						status:  http.StatusForbidden,
						reason:  "cross_resource_denied",
						message: fmt.Sprintf("certificate is used by unsupported resource type %q", uType),
					}
				}
				lbIDs = append(lbIDs, uID)
			}
			if _, pErr := resolver.verifyIDsInScope(ctx, "load_balancer", lbIDs, granted); pErr != nil {
				return pErr
			}
		}
	}
	return nil
}

// checkVolumeExistingAttachment validates BOTH the current assignee ({id, type})
// and deprecated server fields on a fetched Volume, rejecting unsupported
// assignee types or any disagreement between the two representations (Astra 7).
func checkVolumeExistingAttachment(
	ctx context.Context,
	fetched map[string]any,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	srvID, hasServer, err := extractOptionalPositiveInt(fetched, "server")
	if err != nil {
		return &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_invalid_resource",
			message: "upstream volume returned invalid server reference",
		}
	}

	var assigneeID int64
	var hasAssignee bool
	if rawAssig, ok := fetched["assignee"]; ok && rawAssig != nil {
		m, ok := rawAssig.(map[string]any)
		if !ok {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream volume returned invalid assignee object",
			}
		}
		aType, hasType, err := extractOptionalString(m, "type")
		if err != nil || !hasType {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream volume assignee missing type",
			}
		}
		if aType != "server" {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "cross_resource_denied",
				message: fmt.Sprintf("volume is attached to unsupported assignee type %q", aType),
			}
		}
		aid, hasID, err := extractOptionalPositiveInt(m, "id")
		if err != nil || !hasID {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream volume assignee missing valid id",
			}
		}
		assigneeID = aid
		hasAssignee = true
	}

	if hasServer && hasAssignee && srvID != assigneeID {
		return &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_invalid_resource",
			message: "upstream volume server and assignee fields disagree",
		}
	}

	if hasAssignee {
		_, pErr := resolver.verifyIDsInScope(ctx, "server", []int64{assigneeID}, granted)
		return pErr
	}
	if hasServer {
		_, pErr := resolver.verifyIDsInScope(ctx, "server", []int64{srvID}, granted)
		return pErr
	}
	return nil
}

func checkFetchedFirewallAppliedTo(
	ctx context.Context,
	rawList any,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	arr, ok := rawList.([]any)
	if !ok {
		return &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_invalid_resource",
			message: "upstream firewall applied_to is not an array",
		}
	}
	var srvIDs []int64
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream firewall applied_to entry is not an object",
			}
		}
		refType, hasType, err := extractOptionalString(m, "type")
		if err != nil || !hasType {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream firewall applied_to entry missing type",
			}
		}
		switch refType {
		case "server":
			srvObj, ok := m["server"].(map[string]any)
			if !ok {
				return &policyError{
					status:  http.StatusBadGateway,
					reason:  "preflight_invalid_resource",
					message: "upstream firewall applied_to server entry malformed",
				}
			}
			srvID, hasID, err := extractOptionalPositiveInt(srvObj, "id")
			if err != nil || !hasID {
				return &policyError{
					status:  http.StatusBadGateway,
					reason:  "preflight_invalid_resource",
					message: "upstream firewall applied_to server missing id",
				}
			}
			srvIDs = append(srvIDs, srvID)
		case "label_selector":
			selObj, ok := m["label_selector"].(map[string]any)
			if !ok {
				return &policyError{
					status:  http.StatusBadGateway,
					reason:  "preflight_invalid_resource",
					message: "upstream firewall applied_to label_selector malformed",
				}
			}
			selStr, hasSel, err := extractOptionalString(selObj, "selector")
			if err != nil || !hasSel || !ProveSelectorInScope(selStr, granted) {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  "label_selector_unproven",
					message: "firewall applied_to selector cannot be proven inside grant scope",
				}
			}
		default:
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "cross_resource_denied",
				message: "firewall applied_to contains unsupported resource type",
			}
		}
	}
	_, pErr := resolver.verifyIDsInScope(ctx, "server", srvIDs, granted)
	return pErr
}

func checkFetchedLoadBalancerTargets(
	ctx context.Context,
	rawTargets any,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	arr, ok := rawTargets.([]any)
	if !ok {
		return &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_invalid_resource",
			message: "upstream load_balancer targets is not an array",
		}
	}
	var srvIDs []int64
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream load_balancer target is not an object",
			}
		}
		tType, hasType, err := extractOptionalString(m, "type")
		if err != nil || !hasType {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  "preflight_invalid_resource",
				message: "upstream load_balancer target missing type",
			}
		}
		switch tType {
		case "server":
			srvObj, ok := m["server"].(map[string]any)
			if !ok {
				return &policyError{
					status:  http.StatusBadGateway,
					reason:  "preflight_invalid_resource",
					message: "upstream load_balancer server target malformed",
				}
			}
			srvID, hasID, err := extractOptionalPositiveInt(srvObj, "id")
			if err != nil || !hasID {
				return &policyError{
					status:  http.StatusBadGateway,
					reason:  "preflight_invalid_resource",
					message: "upstream load_balancer server target missing id",
				}
			}
			srvIDs = append(srvIDs, srvID)
		case "label_selector":
			selObj, ok := m["label_selector"].(map[string]any)
			if !ok {
				return &policyError{
					status:  http.StatusBadGateway,
					reason:  "preflight_invalid_resource",
					message: "upstream load_balancer label_selector target malformed",
				}
			}
			selStr, hasSel, err := extractOptionalString(selObj, "selector")
			if err != nil || !hasSel || !ProveSelectorInScope(selStr, granted) {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  "label_selector_unproven",
					message: "load balancer existing label selector target cannot be proven inside grant scope",
				}
			}
		case "ip":
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "cross_resource_denied",
				message: "load balancer with IP targets cannot be changed under a label-scoped grant",
			}
		default:
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "cross_resource_denied",
				message: "load balancer contains unsupported target type",
			}
		}
	}
	_, pErr := resolver.verifyIDsInScope(ctx, "server", srvIDs, granted)
	return pErr
}

func checkFetchedLoadBalancerDeleteDeps(
	ctx context.Context,
	fetched map[string]any,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	var pipIDs []int64
	if rawPub, ok := fetched["public_net"]; ok && rawPub != nil {
		if pub, ok := rawPub.(map[string]any); ok {
			for _, field := range []string{"ipv4", "ipv6"} {
				if rawIP, ok := pub[field]; ok && rawIP != nil {
					if ipObj, ok := rawIP.(map[string]any); ok {
						if id, hasID, err := extractOptionalPositiveInt(ipObj, "id"); err == nil && hasID {
							pipIDs = append(pipIDs, id)
						}
					}
				}
			}
		}
	}
	if _, pErr := resolver.verifyIDsInScope(ctx, "primary_ip", pipIDs, granted); pErr != nil {
		return pErr
	}

	var netIDs []int64
	if rawPriv, ok := fetched["private_net"]; ok && rawPriv != nil {
		if arr, ok := rawPriv.([]any); ok {
			for _, item := range arr {
				if m, ok := item.(map[string]any); ok {
					if id, hasID, err := extractOptionalPositiveInt(m, "network"); err == nil && hasID {
						netIDs = append(netIDs, id)
					}
				}
			}
		}
	}
	if _, pErr := resolver.verifyIDsInScope(ctx, "network", netIDs, granted); pErr != nil {
		return pErr
	}
	return nil
}

func networkHasVSwitch(netObj map[string]any) bool {
	if rawExpose, ok := netObj["expose_routes_to_vswitch"]; ok {
		if b, ok := rawExpose.(bool); ok && b {
			return true
		}
	}
	if rawSubnets, ok := netObj["subnets"]; ok && rawSubnets != nil {
		if arr, ok := rawSubnets.([]any); ok {
			for _, item := range arr {
				m, ok := item.(map[string]any)
				if !ok {
					continue
				}
				if t, ok := m["type"].(string); ok && t == "vswitch" {
					return true
				}
				if vs, ok := m["vswitch_id"]; ok && vs != nil {
					return true
				}
			}
		}
	}
	return false
}

func extractOptionalStringList(m map[string]any, key string) ([]string, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("field %q must be an array", key)
	}
	out := make([]string, 0, len(arr))
	for i, item := range arr {
		s, ok := item.(string)
		if !ok {
			return nil, fmt.Errorf("field %q[%d] must be a string", key, i)
		}
		out = append(out, s)
	}
	return out, nil
}

func marshalCanonicalBody(bodyObj map[string]any) ([]byte, *policyError) {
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

func badCrossResourceBody(err error) *policyError {
	return &policyError{
		status:  http.StatusBadRequest,
		reason:  "invalid_body",
		message: err.Error(),
	}
}
