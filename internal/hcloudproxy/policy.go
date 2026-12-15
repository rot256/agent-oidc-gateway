package hcloudproxy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/rot256/agent-oidc-gateway/internal/grants/grantval"
	"net/http"
	"sort"
	"strconv"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

// policyError carries the HTTP status code and structured audit reason for a
// denied or failed policy decision.
type policyError struct {
	status     int
	reason     auditlog.DenialCode
	resourceID string
	message    string
	// grant is the permission the agent lacks for this route, if the
	// denial is a missing grant rather than a policy refusal.
	grant grantKind
	// refused is set when no grant can allow the request: the route,
	// action or body field is outside the reviewed allowlist, Bxtion
	// policy refuses the operation, or the request involves a resource
	// type Bxtion does not support. Other 403 denials are scope
	// denials that a broader grant would lift.
	refused bool
	// dnsZone is the canonical zone a grantDNS denial needs, when the
	// request names it; a request naming a zone by ID leaves it empty.
	dnsZone string
	// headers carries selected upstream response headers (such as RateLimit-*)
	// to forward to the caller when surfacing an upstream 429.
	headers http.Header
}

// grantKind is the kind of Hetzner permission a missing-grant denial needs.
// Its permission name depends on the route's API group.
type grantKind int

const (
	grantNone grantKind = iota
	grantRead
	grantWrite
	grantDangerous
	grantDNS
)

// permission returns the permission of kind k for api, or "" for grantNone.
func (k grantKind) permission(api APIGroup) string {
	cloud := api == APICloud
	switch {
	case k == grantRead && cloud:
		return hetznerpolicy.PermHCloudRead
	case k == grantRead:
		return hetznerpolicy.PermHetznerStorageRead
	case k == grantWrite && cloud:
		return hetznerpolicy.PermHCloudWrite
	case k == grantWrite:
		return hetznerpolicy.PermHetznerStorageWrite
	case k == grantDangerous && cloud:
		return hetznerpolicy.PermHCloudDangerous
	case k == grantDangerous:
		return hetznerpolicy.PermHetznerStorageDangerous
	case k == grantDNS && cloud:
		return hetznerpolicy.PermHCloudDNS
	default:
		return ""
	}
}

// missingPair returns the pair a missing-grant denial needs in project, or
// false when e is a policy refusal or names no exact target.
func (e *policyError) missingPair(api APIGroup, project string) (grantval.Pair, bool) {
	perm := e.grant.permission(api)
	target := project
	if e.grant == grantDNS {
		if e.dnsZone == "" {
			return grantval.Pair{}, false
		}
		target += "/" + e.dnsZone
	}
	if perm == "" {
		return grantval.Pair{}, false
	}
	pair, err := hetznerpolicy.ParsePair(perm, target, nil)
	return pair, err == nil
}

func (e *policyError) Error() string {
	return e.reason.String() + ": " + e.message
}

var (
	errUpstreamNotFound = errors.New("upstream resource not found")
	errUpstreamFailed   = errors.New("upstream resource fetch failed")
)

// upstreamRateLimitError carries an upstream HTTP 429 response from a
// pre-flight lookup along with Hetzner's RateLimit-* headers.
type upstreamRateLimitError struct {
	headers http.Header
}

func (*upstreamRateLimitError) Error() string { return "upstream rate limit exceeded" }

type grantCapabilities struct {
	canRead         bool
	writeAll        bool
	writeLabels     []LabelRequirement
	dangerousAll    bool
	dangerousLabels []LabelRequirement
	dnsGrants       []dnsGrant
}

func summarizeGrantCapabilities(pairs []grants.Pair, project string, api APIGroup) grantCapabilities {
	var caps grantCapabilities
	for _, p := range pairs {
		if p.Target.Project != project {
			continue
		}
		switch api {
		case APICloud:
			switch p.Permission {
			case hetznerpolicy.PermHCloudRead:
				caps.canRead = true
			case hetznerpolicy.PermHCloudWrite:
				caps.canRead = true
				if p.Target.HasLabel {
					caps.writeLabels = append(caps.writeLabels, LabelRequirement{
						Key:   p.Target.LabelKey,
						Value: p.Target.LabelValue,
					})
				} else {
					caps.writeAll = true
				}
			case hetznerpolicy.PermHCloudDangerous:
				if p.Target.HasLabel {
					caps.dangerousLabels = append(caps.dangerousLabels, LabelRequirement{
						Key:   p.Target.LabelKey,
						Value: p.Target.LabelValue,
					})
				} else {
					caps.dangerousAll = true
				}
			case hetznerpolicy.PermHCloudDNS:
				if p.Target.Kind == grants.TargetHCloudDNS && p.Target.Zone != "" {
					caps.dnsGrants = append(caps.dnsGrants, dnsGrant{
						zone:       p.Target.Zone,
						recordName: p.Target.RecordName,
					})
				}
			}
		case APIHetzner:
			switch p.Permission {
			case hetznerpolicy.PermHetznerStorageRead:
				caps.canRead = true
			case hetznerpolicy.PermHetznerStorageWrite:
				caps.canRead = true
				if p.Target.HasLabel {
					caps.writeLabels = append(caps.writeLabels, LabelRequirement{
						Key:   p.Target.LabelKey,
						Value: p.Target.LabelValue,
					})
				} else {
					caps.writeAll = true
				}
			case hetznerpolicy.PermHetznerStorageDangerous:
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
// ownership label injected or references pinned to immutable IDs). The final
// body is validated against the route allowlist again, so a policy rewrite
// can never forward a field the route does not accept.
func evaluatePolicy(
	ctx context.Context,
	pairs []grants.Pair,
	scopeLabelKeys []string,
	project string,
	agentLabelKeys []string,
	matched *MatchedRoute,
	rawBody []byte,
	client upstreamClient,
) ([]byte, *policyError) {
	return evaluatePolicyWithResolver(ctx, pairs, scopeLabelKeys, project, agentLabelKeys, matched, rawBody, newScopeResolver(client))
}

func evaluatePolicyWithResolver(
	ctx context.Context,
	pairs []grants.Pair,
	scopeLabelKeys []string,
	project string,
	agentLabelKeys []string,
	matched *MatchedRoute,
	rawBody []byte,
	resolver *scopeResolver,
) ([]byte, *policyError) {
	out, pErr := decidePolicy(ctx, pairs, project, agentLabelKeys, matched, rawBody, resolver)
	if pErr != nil || len(out) == 0 {
		return out, pErr
	}
	col, pErr := validateForwardBody(matched.Route, out)
	if pErr != nil {
		return nil, pErr
	}
	if pErr := checkScopeLabelWrites(ctx, pairs, project, scopeLabelKeys, matched, col.labels, resolver); pErr != nil {
		return nil, pErr
	}
	return out, nil
}

func validateForwardBody(rt Route, out []byte) (*collectedRefs, *policyError) {
	rejected := &policyError{
		status:  http.StatusForbidden,
		reason:  auditlog.DenialForwardBodyRejected,
		message: "rewritten request body does not match the route allowlist",
	}
	schema, registered := bodySchemaForRoute(rt)
	if !registered {
		return nil, rejected
	}
	obj, err := DecodeStrictJSONObject(out)
	if err != nil {
		return nil, rejected
	}
	col, pErr := validateAndCollectBody(schema, obj)
	if pErr != nil {
		return nil, rejected
	}
	return col, nil
}

func decidePolicy(
	ctx context.Context,
	pairs []grants.Pair,
	project string,
	agentLabelKeys []string,
	matched *MatchedRoute,
	rawBody []byte,
	resolver *scopeResolver,
) ([]byte, *policyError) {
	rt := matched.Route

	if rt.Class == ClassRefused {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialRefusedOperation,
			refused: true,
			message: "operation is refused by Bxtion policy",
		}
	}

	caps := summarizeGrantCapabilities(pairs, project, rt.API)

	// GET and DELETE routes never accept a request body in the Hetzner Cloud API.
	if (rt.Method == http.MethodGet || rt.Method == http.MethodDelete) && !isJSONContentEmpty(rawBody) {
		return nil, &policyError{
			status:  http.StatusBadRequest,
			reason:  auditlog.DenialUnexpectedBody,
			message: "request body is not allowed for this method",
		}
	}

	if rt.DNSRoute {
		return evaluateDNSWrite(ctx, caps, agentLabelKeys, matched, rawBody, resolver)
	}

	switch rt.Class {
	case ClassRead:
		if caps.canRead {
			return nil, nil
		}
		if pErr := evaluateDNSRead(ctx, caps, matched, resolver); pErr != nil {
			return nil, pErr
		}
		return nil, nil

	case ClassDangerous:
		return evaluateDangerous(ctx, caps, agentLabelKeys, matched, rawBody, resolver)

	case ClassCreate, ClassModify, ClassDelete, ClassAction:
		return evaluateWrite(ctx, caps, agentLabelKeys, matched, rawBody, resolver)

	default:
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialUnclassifiedRoute,
			refused: true,
			message: "route class is not permitted",
		}
	}
}

func decodeAndValidateRouteBody(rt Route, rawBody []byte) (bodyObj map[string]any, hasBody bool, col *collectedRefs, pErr *policyError) {
	schema, registered := bodySchemaForRoute(rt)
	if !registered {
		return nil, false, nil, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialUnclassifiedBodySchema,
			refused: true,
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
				reason:  auditlog.DenialInvalidJSON,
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
			reason:  auditlog.DenialDangerousNotGranted,
			grant:   grantDangerous,
			message: "dangerous operation requires " + grantDangerous.permission(matched.Route.API) + " grant matching write scope",
		}
	}

	rt := matched.Route
	bodyObj, hasBody, col, pErr := decodeAndValidateRouteBody(rt, rawBody)
	if pErr != nil {
		return nil, pErr
	}
	if pErr := checkStorageBoxChild(ctx, resolver, matched); pErr != nil {
		return nil, pErr
	}
	if rt.Action == "rollback_snapshot" && bodyObj != nil {
		if pErr := checkRollbackSnapshot(ctx, resolver, matched, bodyObj); pErr != nil {
			return nil, pErr
		}
	}

	if dangerAll {
		if !hasBody {
			return nil, nil
		}
		return pinAndMarshal(ctx, resolver, bodyObj, col)
	}

	// Labeled dangerous grant:
	// - For dangerous creates with no primary ID (e.g. POST /storage_boxes),
	//   enforce ownership label injection and agent_label_keys.
	// - For dangerous actions/creates targeting an existing resource (primary ID present),
	//   fetch and verify target/parent resource labels, verify generic refs (e.g. rebuild image),
	//   and apply ownership label injection when creating a labeled child/snapshot.
	bodyModified := false
	if matched.PrimaryID == "" {
		if rt.Method != http.MethodPost || !rt.HasLabels {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelScopeUnsupported,
				message: "operation cannot be scoped by label",
			}
		}
		if bodyObj == nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  auditlog.DenialMissingBody,
				message: "create operation requires a JSON body",
			}
		}
		if err := applyCreateOwnershipLabel(bodyObj, dangerLabels, agentLabelKeys); err != nil {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelConflict,
				message: err.Error(),
			}
		}
		if pErr := verifyCollectedRefs(ctx, resolver, rt, bodyObj, col, dangerLabels); pErr != nil {
			return nil, pErr
		}
		bodyModified = true
	} else {
		if rt.ResourcePath == "" || rt.WrapperKey == "" {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelScopeUnsupported,
				message: "operation cannot be scoped by label",
			}
		}
		if _, _, pErr := resolver.fetchAndVerifyLabels(ctx, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey, dangerLabels); pErr != nil {
			return nil, pErr
		}
		if pErr := verifyCollectedRefs(ctx, resolver, rt, bodyObj, col, dangerLabels); pErr != nil {
			return nil, pErr
		}
		if (rt.ResourceType == "server" && rt.Action == "create_image") ||
			(rt.ResourceType == "storage_box_subaccount" && rt.Method == http.MethodPost && rt.Action == "") {
			if bodyObj == nil {
				if rt.ResourceType == "server" {
					bodyObj = make(map[string]any)
				} else {
					return nil, &policyError{
						status:  http.StatusBadRequest,
						reason:  auditlog.DenialMissingBody,
						message: "create operation requires a JSON body",
					}
				}
			}
			if err := applyCreateOwnershipLabel(bodyObj, dangerLabels, agentLabelKeys); err != nil {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialLabelConflict,
					message: err.Error(),
				}
			}
			bodyModified = true
		}
	}

	if !hasBody && !bodyModified {
		return nil, nil
	}
	return pinAndMarshal(ctx, resolver, bodyObj, col)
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
			reason:  auditlog.DenialWriteNotGranted,
			grant:   grantWrite,
			message: "write operation requires " + grantWrite.permission(matched.Route.API) + " grant",
		}
	}

	rt := matched.Route
	bodyObj, hasBody, col, pErr := decodeAndValidateRouteBody(rt, rawBody)
	if pErr != nil {
		return nil, pErr
	}
	if pErr := checkStorageBoxChild(ctx, resolver, matched); pErr != nil {
		return nil, pErr
	}

	// Cross-cutting security rules that apply even under project-wide hcloud:write:
	// 1. Robot vSwitch coupling (vswitch_id, type=="vswitch", expose_routes_to_vswitch)
	//    is dangerous and requires an unscoped hcloud:dangerous grant (F3).
	dangerAll, _, _ := effectiveDangerousScope(caps)
	if col.hasVSwitch && !dangerAll {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialVSwitchDangerous,
			message: "vSwitch subnets and expose_routes_to_vswitch require unscoped hcloud:dangerous grant",
		}
	}

	// 2. Managed certificate creation requires hcloud:dns covering every domain (F8 / Astra 5).
	if rt.ResourceType == "certificate" && rt.Class == ClassCreate && col.isManagedCert {
		if pErr := checkManagedCertificateDNS(ctx, caps, resolver, col.managedCertDomains); pErr != nil {
			return nil, pErr
		}
	}

	// 3. Managed certificate retry also requires hcloud:dns covering every domain (Astra 5).
	if rt.ResourceType == "certificate" && rt.Action == "retry" {
		certObj, err := resolver.getSingle(ctx, "/certificates", matched.PrimaryID, "certificate")
		if err != nil {
			return nil, mapUpstreamFetchError(err, auditlog.DenialResourceNotInScope, "certificate not found or outside grant scope")
		}
		certType, _, _ := extractOptionalString(certObj, "type")
		if certType != "uploaded" {
			domains, err := extractOptionalStringList(certObj, "domain_names")
			if err != nil {
				return nil, &policyError{
					status:  http.StatusBadGateway,
					reason:  auditlog.DenialPreflightInvalidResource,
					message: "upstream certificate returned invalid domain_names",
				}
			}
			if pErr := checkManagedCertificateDNS(ctx, caps, resolver, domains); pErr != nil {
				return nil, pErr
			}
		}
	}

	// 4. PUT /networks/{id} toggling expose_routes_to_vswitch on an existing vSwitch network
	//    also requires unscoped hcloud:dangerous.
	if rt.ResourceType == "network" && rt.Class == ClassModify && col.exposeRoutesSet && !dangerAll {
		netObj, err := resolver.getSingle(ctx, "/networks", matched.PrimaryID, "network")
		if err != nil {
			return nil, mapUpstreamFetchError(err, auditlog.DenialResourceNotInScope, "network not found or outside grant scope")
		}
		hasVSwitch, pErr := networkHasVSwitch(netObj)
		if pErr != nil {
			return nil, pErr
		}
		if hasVSwitch {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialVSwitchDangerous,
				message: "changing expose_routes_to_vswitch on a vSwitch network requires unscoped hcloud:dangerous grant",
			}
		}
	}

	// 5. Deleting a server deletes its backups, and deleting a backup image
	//    destroys a recovery copy, so both need hcloud:dangerous like
	//    disable_backup (third review round).
	if rt.Class == ClassDelete {
		if pErr := checkBackupDestruction(ctx, caps, resolver, matched); pErr != nil {
			return nil, pErr
		}
	}

	// 6. Booting a server from a snapshot or backup reads disk contents and
	//    needs hcloud:dangerous on the image (N1).
	if pErr := checkImageDiskAccess(ctx, caps, resolver, col); pErr != nil {
		return nil, pErr
	}

	if caps.writeAll {
		if !hasBody {
			return nil, nil
		}
		return pinAndMarshal(ctx, resolver, bodyObj, col)
	}

	// Labeled write grant: enforce ownership, label allowlist/immutability,
	// generic cross-resource scope, and existing attachment/consumer checks.
	granted := caps.writeLabels

	switch rt.Class {
	case ClassCreate:
		if !rt.HasLabels {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelScopeUnsupported,
				message: "resource cannot be created under a label-scoped grant",
			}
		}
		// Child resource creates (e.g. POST /storage_boxes/{id}/snapshots)
		// must first verify the parent resource carries a granted ownership label.
		if matched.PrimaryID != "" && rt.ResourcePath != "" && rt.WrapperKey != "" {
			if _, _, pErr := resolver.fetchAndVerifyLabels(ctx, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey, granted); pErr != nil {
				return nil, pErr
			}
		}
		if bodyObj == nil {
			if rt.ResourceType == "storage_box_snapshot" {
				bodyObj = make(map[string]any)
			} else {
				return nil, &policyError{
					status:  http.StatusBadRequest,
					reason:  auditlog.DenialMissingBody,
					message: "create operation requires a JSON body",
				}
			}
		}
		if err := applyCreateOwnershipLabel(bodyObj, granted, agentLabelKeys); err != nil {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelConflict,
				message: err.Error(),
			}
		}
		if pErr := verifyCollectedRefs(ctx, resolver, rt, bodyObj, col, granted); pErr != nil {
			return nil, pErr
		}
		return pinAndMarshal(ctx, resolver, bodyObj, col)

	case ClassModify:
		if !rt.HasLabels || rt.ResourcePath == "" || rt.WrapperKey == "" || matched.PrimaryID == "" {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelScopeUnsupported,
				message: "resource cannot be modified under a label-scoped grant",
			}
		}
		if bodyObj == nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  auditlog.DenialMissingBody,
				message: "modify operation requires a JSON body",
			}
		}
		_, existingLabels, pErr := resolver.fetchAndVerifyLabels(ctx, rt.ResourcePath, matched.PrimaryID, rt.WrapperKey, granted)
		if pErr != nil {
			return nil, pErr
		}
		requireOwnership := true
		if child, ok := storageBoxChild(matched); ok {
			// The parent box carries the scope; the labels being replaced are
			// the child's own (N4).
			existingLabels, pErr = resolver.fetchStorageBoxChildLabels(ctx, child)
			if pErr != nil {
				return nil, pErr
			}
			requireOwnership = false
		}
		if err := checkLabelUpdate(bodyObj, existingLabels, granted, agentLabelKeys, requireOwnership); err != nil {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelImmutable,
				message: err.Error(),
			}
		}
		if pErr := verifyCollectedRefs(ctx, resolver, rt, bodyObj, col, granted); pErr != nil {
			return nil, pErr
		}
		return pinAndMarshal(ctx, resolver, bodyObj, col)

	case ClassDelete:
		if !rt.HasLabels || rt.ResourcePath == "" || rt.WrapperKey == "" || matched.PrimaryID == "" {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelScopeUnsupported,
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
				reason:  auditlog.DenialLabelScopeUnsupported,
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
		return pinAndMarshal(ctx, resolver, bodyObj, col)
	}

	return nil, &policyError{
		status:  http.StatusForbidden,
		reason:  auditlog.DenialAccessDenied,
		message: "operation not permitted",
	}
}

func checkManagedCertificateDNS(ctx context.Context, caps grantCapabilities, resolver *scopeResolver, domains []string) *policyError {
	if len(domains) == 0 {
		return &policyError{
			status:  http.StatusBadRequest,
			reason:  auditlog.DenialInvalidBody,
			message: "managed certificate requires non-empty domain_names",
		}
	}
	if !caps.hasAnyDNS() {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialDNSNotGranted,
			grant:   grantDNS,
			message: "managed certificate requires hcloud:dns grant covering every domain name",
		}
	}
	if resolver.onManagedCertDomains != nil {
		resolver.onManagedCertDomains(domains)
	}
	zones, pErr := resolver.projectZoneNames(ctx)
	if pErr != nil {
		return pErr
	}
	for _, d := range domains {
		if !caps.coversCertificateDomain(d, zones) {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialDNSZoneDenied,
				message: fmt.Sprintf("managed certificate domain %q is outside hcloud:dns grant scope", d),
			}
		}
	}
	return nil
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
			reason:  auditlog.DenialCrossResourceDenied,
			message: "load balancer IP targets are not permitted under a label-scoped grant",
		}
	}

	// 2. Prove every label selector stays strictly inside granted labels (Item 3).
	for _, sel := range col.selectors {
		if !ProveSelectorInScope(sel, granted) {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelSelectorUnproven,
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
	"server:poweroff":                        true,
	"server:poweron":                         true,
	"server:reboot":                          true,
	"server:remove_from_placement_group":     true,
	"server:reset":                           true,
	"server:shutdown":                        true,
	"volume:attach":                          true,
	"volume:detach":                          true,
	"volume:resize":                          true,
	"storage_box:change_type":                true,
	"storage_box:disable_snapshot_plan":      true,
	"storage_box:enable_snapshot_plan":       true,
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
			reason:  auditlog.DenialUnclassifiedAction,
			refused: true,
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
				reason:  auditlog.DenialMissingBody,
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
		case "remove_from_placement_group":
			// Leaving a placement group changes that group, so it must be in
			// scope too (R2).
			pgID, has, pErr := optionalUpstreamRefID(fetched, "placement_group", "server")
			if pErr != nil {
				return pErr
			}
			if has {
				if _, pErr := resolver.verifyIDsInScope(ctx, "placement_group", []int64{pgID}, granted); pErr != nil {
					return pErr
				}
			}
		case "change_dns_ptr", "change_type", "detach_iso", "disable_rescue",
			"poweroff", "poweron", "reboot", "reset", "shutdown":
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
					reason:  auditlog.DenialCrossResourceDenied,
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
// targeted by, or consuming fetched is within granted's label scope. Fields
// the vendored spec marks as required must be present; their absence is never
// read as "nothing attached" (Astra recheck 4).
func checkExistingAttachments(
	ctx context.Context,
	resourceType string,
	fetched map[string]any,
	granted []LabelRequirement,
	resolver *scopeResolver,
	isDelete bool,
) *policyError {
	switch resourceType {
	case "server":
		if isDelete {
			return checkServerDeleteDeps(ctx, fetched, granted, resolver)
		}

	case "volume":
		return checkVolumeExistingAttachment(ctx, fetched, granted, resolver)

	case "floating_ip":
		if pErr := requireUpstreamKey(fetched, "server", "floating_ip"); pErr != nil {
			return pErr
		}
		srvID, ok, err := extractOptionalPositiveInt(fetched, "server")
		if err != nil {
			return invalidUpstreamResource("floating_ip", "server")
		}
		if ok {
			_, pErr := resolver.verifyIDsInScope(ctx, "server", []int64{srvID}, granted)
			return pErr
		}

	case "primary_ip":
		if pErr := requireUpstreamKey(fetched, "assignee_id", "primary_ip"); pErr != nil {
			return pErr
		}
		aid, ok, err := extractOptionalPositiveInt(fetched, "assignee_id")
		if err != nil {
			return invalidUpstreamResource("primary_ip", "assignee_id")
		}
		if ok {
			aType, _, err := extractOptionalString(fetched, "assignee_type")
			if err != nil || (aType != "" && aType != "server") {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialCrossResourceDenied,
					refused: true,
					message: "primary_ip is assigned to unsupported resource type",
				}
			}
			_, pErr := resolver.verifyIDsInScope(ctx, "server", []int64{aid}, granted)
			return pErr
		}

	case "firewall":
		applied, pErr := requiredUpstreamArray(fetched, "applied_to", "firewall")
		if pErr != nil {
			return pErr
		}
		return checkFetchedFirewallAppliedTo(ctx, applied, granted, resolver)

	case "network":
		hasVSwitch, pErr := networkHasVSwitch(fetched)
		if pErr != nil {
			return pErr
		}
		if hasVSwitch {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				message: "network attached to a Robot vSwitch cannot be modified or deleted under a label-scoped grant",
			}
		}
		srvIDs, pErr := requiredUpstreamIDList(fetched, "servers", "network")
		if pErr != nil {
			return pErr
		}
		if _, pErr := resolver.verifyIDsInScope(ctx, "server", srvIDs, granted); pErr != nil {
			return pErr
		}
		lbIDs, pErr := requiredUpstreamIDList(fetched, "load_balancers", "network")
		if pErr != nil {
			return pErr
		}
		if _, pErr := resolver.verifyIDsInScope(ctx, "load_balancer", lbIDs, granted); pErr != nil {
			return pErr
		}

	case "load_balancer":
		targets, pErr := requiredUpstreamArray(fetched, "targets", "load_balancer")
		if pErr != nil {
			return pErr
		}
		if pErr := checkFetchedLoadBalancerTargets(ctx, targets, granted, resolver); pErr != nil {
			return pErr
		}
		if isDelete {
			if pErr := checkFetchedLoadBalancerDeleteDeps(ctx, fetched, granted, resolver); pErr != nil {
				return pErr
			}
		}

	case "placement_group":
		srvIDs, pErr := requiredUpstreamIDList(fetched, "servers", "placement_group")
		if pErr != nil {
			return pErr
		}
		if _, pErr := resolver.verifyIDsInScope(ctx, "server", srvIDs, granted); pErr != nil {
			return pErr
		}

	case "certificate":
		arr, pErr := requiredUpstreamArray(fetched, "used_by", "certificate")
		if pErr != nil {
			return pErr
		}
		var lbIDs []int64
		for _, item := range arr {
			m, ok := item.(map[string]any)
			if !ok {
				return invalidUpstreamResource("certificate", "used_by")
			}
			uType, hasType, err := extractOptionalString(m, "type")
			uID, hasID, idErr := extractOptionalPositiveInt(m, "id")
			if err != nil || !hasType || idErr != nil || !hasID {
				return invalidUpstreamResource("certificate", "used_by")
			}
			if uType != "load_balancer" {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialCrossResourceDenied,
					refused: true,
					message: fmt.Sprintf("certificate is used by unsupported resource type %q", uType),
				}
			}
			lbIDs = append(lbIDs, uID)
		}
		if _, pErr := resolver.verifyIDsInScope(ctx, "load_balancer", lbIDs, granted); pErr != nil {
			return pErr
		}
	}
	return nil
}

// checkVolumeExistingAttachment validates BOTH the current assignee ({id, type})
// and deprecated server fields on a fetched Volume, rejecting unsupported
// assignee types or any disagreement between the two representations (Astra 7).
//
// Compatibility rule: the vendored spec requires both fields (each may be
// null). The deprecated "server" field may disappear upstream, so at least one
// of the two keys must be present; a response with neither fails the request.
func checkVolumeExistingAttachment(
	ctx context.Context,
	fetched map[string]any,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	_, serverKey := fetched["server"]
	_, assigneeKey := fetched["assignee"]
	if !serverKey && !assigneeKey {
		return invalidUpstreamResource("volume", "assignee")
	}
	srvID, hasServer, err := extractOptionalPositiveInt(fetched, "server")
	if err != nil {
		return invalidUpstreamResource("volume", "server")
	}

	var assigneeID int64
	var hasAssignee bool
	if rawAssig, ok := fetched["assignee"]; ok && rawAssig != nil {
		m, ok := rawAssig.(map[string]any)
		if !ok {
			return invalidUpstreamResource("volume", "assignee")
		}
		aType, hasType, err := extractOptionalString(m, "type")
		if err != nil || !hasType {
			return invalidUpstreamResource("volume", "assignee.type")
		}
		if aType != "server" {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				refused: true,
				message: fmt.Sprintf("volume is attached to unsupported assignee type %q", aType),
			}
		}
		aid, hasID, err := extractOptionalPositiveInt(m, "id")
		if err != nil || !hasID {
			return invalidUpstreamResource("volume", "assignee.id")
		}
		assigneeID = aid
		hasAssignee = true
	}

	if hasServer && hasAssignee && srvID != assigneeID {
		return &policyError{
			status:  http.StatusBadGateway,
			reason:  auditlog.DenialPreflightInvalidResource,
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
	arr []any,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	var srvIDs []int64
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return invalidUpstreamResource("firewall", "applied_to")
		}
		refType, hasType, err := extractOptionalString(m, "type")
		if err != nil || !hasType {
			return invalidUpstreamResource("firewall", "applied_to.type")
		}
		switch refType {
		case "server":
			srvObj, ok := m["server"].(map[string]any)
			if !ok {
				return invalidUpstreamResource("firewall", "applied_to.server")
			}
			srvID, hasID, err := extractOptionalPositiveInt(srvObj, "id")
			if err != nil || !hasID {
				return invalidUpstreamResource("firewall", "applied_to.server.id")
			}
			srvIDs = append(srvIDs, srvID)
		case "label_selector":
			selObj, ok := m["label_selector"].(map[string]any)
			if !ok {
				return invalidUpstreamResource("firewall", "applied_to.label_selector")
			}
			selStr, hasSel, err := extractOptionalString(selObj, "selector")
			if err != nil || !hasSel || !ProveSelectorInScope(selStr, granted) {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialLabelSelectorUnproven,
					message: "firewall applied_to selector cannot be proven inside grant scope",
				}
			}
		default:
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				refused: true,
				message: "firewall applied_to contains unsupported resource type",
			}
		}
	}
	_, pErr := resolver.verifyIDsInScope(ctx, "server", srvIDs, granted)
	return pErr
}

func checkFetchedLoadBalancerTargets(
	ctx context.Context,
	arr []any,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	var srvIDs []int64
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			return invalidUpstreamResource("load_balancer", "targets")
		}
		tType, hasType, err := extractOptionalString(m, "type")
		if err != nil || !hasType {
			return invalidUpstreamResource("load_balancer", "targets.type")
		}
		switch tType {
		case "server":
			srvObj, ok := m["server"].(map[string]any)
			if !ok {
				return invalidUpstreamResource("load_balancer", "targets.server")
			}
			srvID, hasID, err := extractOptionalPositiveInt(srvObj, "id")
			if err != nil || !hasID {
				return invalidUpstreamResource("load_balancer", "targets.server.id")
			}
			srvIDs = append(srvIDs, srvID)
		case "label_selector":
			selObj, ok := m["label_selector"].(map[string]any)
			if !ok {
				return invalidUpstreamResource("load_balancer", "targets.label_selector")
			}
			selStr, hasSel, err := extractOptionalString(selObj, "selector")
			if err != nil || !hasSel || !ProveSelectorInScope(selStr, granted) {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialLabelSelectorUnproven,
					message: "load balancer existing label selector target cannot be proven inside grant scope",
				}
			}
		case "ip":
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				message: "load balancer with IP targets cannot be changed under a label-scoped grant",
			}
		default:
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialCrossResourceDenied,
				refused: true,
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
	pub, pErr := requiredUpstreamObject(fetched, "public_net", "load_balancer")
	if pErr != nil {
		return pErr
	}
	var pipIDs []int64
	for _, field := range []string{"ipv4", "ipv6"} {
		rawIP, ok := pub[field]
		if !ok || rawIP == nil {
			continue
		}
		ipObj, ok := rawIP.(map[string]any)
		if !ok {
			return invalidUpstreamResource("load_balancer", "public_net."+field)
		}
		// Load balancer addresses carry an id only when they are Primary IPs.
		id, hasID, err := extractOptionalPositiveInt(ipObj, "id")
		if err != nil {
			return invalidUpstreamResource("load_balancer", "public_net."+field+".id")
		}
		if hasID {
			pipIDs = append(pipIDs, id)
		}
	}
	if _, pErr := resolver.verifyIDsInScope(ctx, "primary_ip", pipIDs, granted); pErr != nil {
		return pErr
	}

	privateNet, pErr := requiredUpstreamArray(fetched, "private_net", "load_balancer")
	if pErr != nil {
		return pErr
	}
	var netIDs []int64
	for _, item := range privateNet {
		m, ok := item.(map[string]any)
		if !ok {
			return invalidUpstreamResource("load_balancer", "private_net")
		}
		id, hasID, err := extractOptionalPositiveInt(m, "network")
		if err != nil || !hasID {
			return invalidUpstreamResource("load_balancer", "private_net.network")
		}
		netIDs = append(netIDs, id)
	}
	if _, pErr := resolver.verifyIDsInScope(ctx, "network", netIDs, granted); pErr != nil {
		return pErr
	}
	return nil
}

// networkHasVSwitch reports whether a fetched network is coupled to a Robot
// vSwitch. Its subnets and expose_routes_to_vswitch are required fields.
func networkHasVSwitch(netObj map[string]any) (bool, *policyError) {
	expose, ok := netObj["expose_routes_to_vswitch"].(bool)
	if !ok {
		return false, invalidUpstreamResource("network", "expose_routes_to_vswitch")
	}
	subnets, pErr := requiredUpstreamArray(netObj, "subnets", "network")
	if pErr != nil {
		return false, pErr
	}
	hasVSwitch := expose
	for _, item := range subnets {
		m, ok := item.(map[string]any)
		if !ok {
			return false, invalidUpstreamResource("network", "subnets")
		}
		t, _, err := extractOptionalString(m, "type")
		if err != nil {
			return false, invalidUpstreamResource("network", "subnets.type")
		}
		if t == "vswitch" {
			hasVSwitch = true
		}
		if vs, ok := m["vswitch_id"]; ok && vs != nil {
			hasVSwitch = true
		}
	}
	return hasVSwitch, nil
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
			reason:  auditlog.DenialInvalidJSON,
			message: "failed to serialize request body",
		}
	}
	return canon, nil
}

func badCrossResourceBody(err error) *policyError {
	return &policyError{
		status:  http.StatusBadRequest,
		reason:  auditlog.DenialInvalidBody,
		message: err.Error(),
	}
}

// storageChildRef names a Storage Box snapshot or subaccount.
type storageChildRef struct {
	collection string // e.g. /storage_boxes/42/snapshots
	id         string
	wrapperKey string
}

func storageBoxChild(matched *MatchedRoute) (storageChildRef, bool) {
	box := matched.Params["id"]
	switch matched.Route.ResourceType {
	case "storage_box_snapshot":
		if id := matched.Params["snapshot_id"]; box != "" && id != "" {
			return storageChildRef{"/storage_boxes/" + box + "/snapshots", id, "snapshot"}, true
		}
	case "storage_box_subaccount":
		if id := matched.Params["subaccount_id"]; box != "" && id != "" {
			return storageChildRef{"/storage_boxes/" + box + "/subaccounts", id, "subaccount"}, true
		}
	}
	return storageChildRef{}, false
}

// fetchStorageBoxChildLabels reads a snapshot's or subaccount's own labels
// through its parent box, which also proves the child belongs to that box.
func (r *scopeResolver) fetchStorageBoxChildLabels(ctx context.Context, child storageChildRef) (map[string]string, *policyError) {
	obj, err := r.getSingle(ctx, child.collection, child.id, child.wrapperKey)
	if err != nil {
		return nil, mapUpstreamFetchError(err, auditlog.DenialResourceNotInScope, "storage box "+child.wrapperKey+" not found under the given storage box")
	}
	if _, ok := obj["labels"].(map[string]any); !ok {
		return nil, invalidUpstreamResource(child.wrapperKey, "labels")
	}
	labels, err := extractLabelsMap(obj["labels"])
	if err != nil {
		return nil, &policyError{
			status:  http.StatusBadGateway,
			reason:  auditlog.DenialPreflightInvalidLabels,
			message: "upstream " + child.wrapperKey + " returned invalid labels",
		}
	}
	return labels, nil
}

// verifyStorageBoxChild fetches a snapshot or subaccount through the box in
// the path and requires its storage_box field to name that box.
func (r *scopeResolver) verifyStorageBoxChild(ctx context.Context, child storageChildRef, boxID string) (map[string]any, *policyError) {
	obj, err := r.getSingle(ctx, child.collection, child.id, child.wrapperKey)
	if err != nil {
		return nil, mapUpstreamFetchError(err, auditlog.DenialResourceNotInScope, "storage box "+child.wrapperKey+" not found under the given storage box")
	}
	box, ok, err := extractOptionalPositiveInt(obj, "storage_box")
	if err != nil || !ok {
		return nil, invalidUpstreamResource(child.wrapperKey, "storage_box")
	}
	if strconv.FormatInt(box, 10) != boxID {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			message: "storage box " + child.wrapperKey + " belongs to another storage box",
		}
	}
	return obj, nil
}

// checkRollbackSnapshot requires the snapshot to restore to be a snapshot of
// the box being rolled back, referenced by its numeric ID so the provider
// cannot resolve it to anything else.
func checkRollbackSnapshot(ctx context.Context, resolver *scopeResolver, matched *MatchedRoute, body map[string]any) *policyError {
	sid, ok := body["snapshot"].(string)
	if !ok || !isPositiveInt64(sid) {
		return badCrossResourceBody(errors.New("snapshot must be the numeric ID of a snapshot of this storage box"))
	}
	box := matched.Params["id"]
	_, pErr := resolver.verifyStorageBoxChild(ctx, storageChildRef{"/storage_boxes/" + box + "/snapshots", sid, "snapshot"}, box)
	return pErr
}

// checkStorageBoxChild requires every Storage Box snapshot or subaccount
// mutation to name a child of the box in its path; the policy never relies
// on the provider for that (third review round, (c)).
func checkStorageBoxChild(ctx context.Context, resolver *scopeResolver, matched *MatchedRoute) *policyError {
	child, ok := storageBoxChild(matched)
	if !ok || matched.Route.Method == http.MethodGet {
		return nil
	}
	_, pErr := resolver.verifyStorageBoxChild(ctx, child, matched.Params["id"])
	return pErr
}
