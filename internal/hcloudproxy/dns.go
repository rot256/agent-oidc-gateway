package hcloudproxy

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

type dnsGrant struct {
	zone       string
	recordName string // empty means zone-wide
}

func (c grantCapabilities) hasAnyDNS() bool {
	return len(c.dnsGrants) > 0
}

func (c grantCapabilities) allowsDNSZoneWide(zone string) bool {
	for _, g := range c.dnsGrants {
		if g.zone == zone && g.recordName == "" {
			return true
		}
	}
	return false
}

func (c grantCapabilities) allowsDNSZoneRead(zone string) bool {
	for _, g := range c.dnsGrants {
		if g.zone == zone {
			return true
		}
	}
	return false
}

func (c grantCapabilities) allowsDNSRecord(zone, recordName string) bool {
	for _, g := range c.dnsGrants {
		if g.zone != zone {
			continue
		}
		if g.recordName == "" || g.recordName == recordName {
			return true
		}
	}
	return false
}

// isForbiddenRecordScopedRRType reports whether rrType is refused for
// record-scoped DNS grants to prevent subtree delegation (NS, DS) or zone
// authority tampering (SOA) (F11).
func isForbiddenRecordScopedRRType(rrType string) bool {
	switch strings.ToUpper(strings.TrimSpace(rrType)) {
	case "NS", "SOA", "DS":
		return true
	default:
		return false
	}
}

// coversCertificateDomain reports whether the grant's hcloud:dns capabilities
// cover the requested managed TLS certificate domain (F8 / Astra 5).
func (c grantCapabilities) coversCertificateDomain(rawDomain string) bool {
	if !c.hasAnyDNS() {
		return false
	}
	d := strings.ToLower(rawDomain)
	if d == "" || strings.HasSuffix(d, ".") || strings.HasPrefix(d, ".") || strings.Contains(d, "..") {
		return false
	}
	for i := 0; i < len(d); i++ {
		if d[i] <= 0x20 || d[i] >= 0x7f {
			return false
		}
	}

	isWildcard := false
	baseDomain := d
	if strings.HasPrefix(d, "*.") {
		isWildcard = true
		baseDomain = strings.TrimPrefix(d, "*.")
		if baseDomain == "" || strings.Contains(baseDomain, "*") {
			return false
		}
	} else if strings.Contains(d, "*") {
		return false
	}

	canonBase, err := grants.CanonicalDNSZoneName(baseDomain)
	if err != nil {
		return false
	}

	for _, g := range c.dnsGrants {
		if g.recordName == "" {
			// Zone-wide grant covers zone apex, any subdomain, and wildcards inside zone.
			if canonBase == g.zone || strings.HasSuffix(canonBase, "."+g.zone) {
				return true
			}
			continue
		}
		// Wildcards always require a zone-wide DNS grant.
		if isWildcard {
			continue
		}
		if g.recordName == "@" {
			if canonBase == g.zone {
				return true
			}
		} else {
			if canonBase == g.recordName+"."+g.zone {
				return true
			}
		}
	}
	return false
}

func evaluateDNSRead(
	ctx context.Context,
	caps grantCapabilities,
	matched *MatchedRoute,
	resolver *scopeResolver,
) *policyError {
	if !caps.hasAnyDNS() {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  "read_not_granted",
			message: "grant does not permit read operations",
		}
	}
	rt := matched.Route
	switch rt.Template {
	// Project-wide action endpoints (/actions/{id}, /zones/actions/{id}) require
	// hcloud:read and are NOT opened by DNS-only grants (F12 / Astra 6).
	case "/zones/{id_or_name}":
		zoneName, _, pErr := resolveCanonicalZone(ctx, caps, matched.Params["id_or_name"], resolver)
		if pErr != nil {
			return pErr
		}
		if !caps.allowsDNSZoneRead(zoneName) {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "dns_zone_denied",
				message: "DNS zone is outside grant scope",
			}
		}
		return nil
	case "/zones/{id_or_name}/actions", "/zones/{id_or_name}/actions/{action_id}",
		"/zones/{id_or_name}/rrsets", "/zones/{id_or_name}/zonefile":
		zoneName, _, pErr := resolveCanonicalZone(ctx, caps, matched.Params["id_or_name"], resolver)
		if pErr != nil {
			return pErr
		}
		if !caps.allowsDNSZoneWide(zoneName) {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "dns_zone_denied",
				message: "operation requires zone-wide hcloud:dns grant",
			}
		}
		return nil
	case "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}":
		zoneName, _, pErr := resolveCanonicalZone(ctx, caps, matched.Params["id_or_name"], resolver)
		if pErr != nil {
			return pErr
		}
		rrName := strings.ToLower(matched.Params["rr_name"])
		if !caps.allowsDNSRecord(zoneName, rrName) {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  "dns_record_denied",
				message: "DNS record name is outside grant scope",
			}
		}
		return nil
	default:
		return &policyError{
			status:  http.StatusForbidden,
			reason:  "read_not_granted",
			message: "grant does not permit read operations",
		}
	}
}

func evaluateDNSWrite(
	ctx context.Context,
	caps grantCapabilities,
	agentLabelKeys []string,
	matched *MatchedRoute,
	rawBody []byte,
	resolver *scopeResolver,
) ([]byte, *policyError) {
	rt := matched.Route

	// DNS writes (including dangerous DNS operations: POST /zones, DELETE /zones/{z},
	// import_zonefile, change_protection) ALWAYS require a covering hcloud:dns grant (F7, F9).
	if !caps.hasAnyDNS() {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "dns_not_granted",
			message: "DNS operation requires hcloud:dns grant",
		}
	}

	var (
		dangerAll    bool
		dangerLabels []LabelRequirement
	)
	if rt.Class == ClassDangerous {
		var hasDanger bool
		dangerAll, dangerLabels, hasDanger = effectiveDangerousScope(caps)
		if !hasDanger {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "dangerous_not_granted",
				message: "dangerous DNS operation requires hcloud:dangerous grant matching write and DNS scope",
			}
		}
	}

	bodyObj, hasBody, _, pErr := decodeAndValidateRouteBody(rt, rawBody)
	if pErr != nil {
		return nil, pErr
	}

	switch rt.Template {
	case "/zones":
		// POST /zones (ClassDangerous): zone name from body.name; requires zone-wide hcloud:dns + hcloud:dangerous.
		if bodyObj == nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "missing_body",
				message: "create zone requires a JSON body",
			}
		}
		rawName, ok, err := extractOptionalString(bodyObj, "name")
		if err != nil || !ok {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "invalid_dns_zone",
				message: "create zone requires string name",
			}
		}
		zoneName, err := grants.CanonicalDNSZoneName(rawName)
		if err != nil {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "invalid_dns_zone",
				message: "invalid DNS zone name in body",
			}
		}
		if !caps.allowsDNSZoneWide(zoneName) {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "dns_zone_denied",
				message: "DNS zone is outside grant scope",
			}
		}
		if rt.Class == ClassDangerous && !dangerAll {
			if err := applyCreateOwnershipLabel(bodyObj, dangerLabels, agentLabelKeys); err != nil {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  "label_conflict",
					message: err.Error(),
				}
			}
		}
		bodyObj["name"] = zoneName

	case "/zones/{id_or_name}",
		"/zones/{id_or_name}/actions/change_ttl",
		"/zones/{id_or_name}/actions/change_primary_nameservers",
		"/zones/{id_or_name}/actions/change_protection",
		"/zones/{id_or_name}/actions/import_zonefile":
		zoneName, zoneObj, pErr := resolveCanonicalZone(ctx, caps, matched.Params["id_or_name"], resolver)
		if pErr != nil {
			return nil, pErr
		}
		if !caps.allowsDNSZoneWide(zoneName) {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "dns_zone_denied",
				message: "zone-level DNS operation requires zone-wide hcloud:dns grant",
			}
		}
		if rt.Class == ClassDangerous && !dangerAll {
			if pErr := verifyZoneObjectLabels(zoneObj, dangerLabels); pErr != nil {
				return nil, pErr
			}
		}

	case "/zones/{id_or_name}/rrsets":
		// POST /zones/{id_or_name}/rrsets: zone from path (resolved), record name & type from body.
		if bodyObj == nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "missing_body",
				message: "create RRSet requires a JSON body",
			}
		}
		zoneName, _, pErr := resolveCanonicalZone(ctx, caps, matched.Params["id_or_name"], resolver)
		if pErr != nil {
			return nil, pErr
		}
		rawRRName, ok, err := extractOptionalString(bodyObj, "name")
		if err != nil || !ok {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "invalid_dns_record",
				message: "create RRSet requires string name",
			}
		}
		if !caps.allowsDNSZoneWide(zoneName) {
			recName, err := grants.CanonicalDNSRecordName(rawRRName)
			if err != nil {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  "dns_record_denied",
					message: "invalid DNS record name in body",
				}
			}
			if !caps.allowsDNSRecord(zoneName, recName) {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  "dns_record_denied",
					message: "DNS record name in body is outside grant scope",
				}
			}
			rawRRType, hasType, err := extractOptionalString(bodyObj, "type")
			if err != nil || !hasType || strings.TrimSpace(rawRRType) == "" {
				return nil, &policyError{
					status:  http.StatusBadRequest,
					reason:  "invalid_dns_record",
					message: "create RRSet requires string type",
				}
			}
			if isForbiddenRecordScopedRRType(rawRRType) {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  "dns_rrtype_denied",
					message: "record-scoped DNS grant may not create NS, SOA, or DS records",
				}
			}
			bodyObj["name"] = recName
		} else {
			if !isValidRRNameParam(rawRRName) {
				return nil, &policyError{
					status:  http.StatusBadRequest,
					reason:  "invalid_dns_record",
					message: "invalid DNS record name in body",
				}
			}
		}

	case "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}",
		"/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/add_records",
		"/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/remove_records",
		"/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/set_records",
		"/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/update_records",
		"/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/change_ttl",
		"/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/change_protection":
		zoneName, zoneObj, pErr := resolveCanonicalZone(ctx, caps, matched.Params["id_or_name"], resolver)
		if pErr != nil {
			return nil, pErr
		}
		pathRRName := matched.Params["rr_name"]
		pathRRType := matched.Params["rr_type"]
		if !caps.allowsDNSZoneWide(zoneName) {
			recName, err := grants.CanonicalDNSRecordName(pathRRName)
			if err != nil {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  "dns_record_denied",
					message: "invalid DNS record name in path",
				}
			}
			if !caps.allowsDNSRecord(zoneName, recName) {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  "dns_record_denied",
					message: "DNS record name is outside grant scope",
				}
			}
			if isForbiddenRecordScopedRRType(pathRRType) {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  "dns_rrtype_denied",
					message: "record-scoped DNS grant may not modify or delete NS, SOA, or DS records",
				}
			}
		}
		if rt.Class == ClassDangerous && !dangerAll {
			if pErr := verifyZoneObjectLabels(zoneObj, dangerLabels); pErr != nil {
				return nil, pErr
			}
		}

	default:
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "dns_not_granted",
			message: "DNS route not permitted",
		}
	}

	if !hasBody {
		return nil, nil
	}
	return marshalCanonicalBody(bodyObj)
}

func verifyZoneObjectLabels(zoneObj map[string]any, granted []LabelRequirement) *policyError {
	labels, err := extractLabelsMap(zoneObj["labels"])
	if err != nil {
		return &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_invalid_labels",
			message: "upstream zone returned invalid labels",
		}
	}
	if !labelsMatchGranted(labels, granted) {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  "label_mismatch",
			message: "zone does not carry required grant label",
		}
	}
	return nil
}

// resolveCanonicalZone resolves a path {id_or_name} (numeric zone ID or zone
// name) to its canonical lowercase DNS zone name and decoded zone object.
// Non-numeric zone names outside the grant are denied before any upstream call.
func resolveCanonicalZone(
	ctx context.Context,
	caps grantCapabilities,
	idOrName string,
	resolver *scopeResolver,
) (string, map[string]any, *policyError) {
	if idOrName == "" {
		return "", nil, &policyError{
			status:  http.StatusBadRequest,
			reason:  "invalid_dns_zone",
			message: "missing DNS zone identifier",
		}
	}

	if !isPositiveInt64(idOrName) {
		canonPathZone, err := grants.CanonicalDNSZoneName(idOrName)
		if err != nil || !caps.allowsDNSZoneRead(canonPathZone) {
			return "", nil, &policyError{
				status:  http.StatusForbidden,
				reason:  "dns_zone_denied",
				message: "DNS zone is outside grant scope",
			}
		}
	}

	zoneObj, err := resolver.getSingle(ctx, "/zones", idOrName, "zone")
	if err != nil {
		return "", nil, mapUpstreamFetchError(err, "dns_zone_denied", "DNS zone not found or outside grant scope")
	}
	rawName, ok, err := extractOptionalString(zoneObj, "name")
	if err != nil || !ok {
		return "", nil, &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_invalid_resource",
			message: "upstream zone response missing name",
		}
	}
	canonZone, err := grants.CanonicalDNSZoneName(rawName)
	if err != nil {
		return "", nil, &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_invalid_resource",
			message: "upstream zone returned invalid name",
		}
	}
	return canonZone, zoneObj, nil
}

// filterZoneGetResponse strips secondary-zone TSIG transfer keys from GET /zones
// and GET /zones/{id_or_name} responses (unless the caller holds unscoped
// hcloud:dangerous) and projects minimal zone metadata for record-scoped-only
// DNS grants (Astra 6).
func filterZoneGetResponse(matched *MatchedRoute, caps grantCapabilities, body []byte) ([]byte, bool) {
	if matched.Route.Method != http.MethodGet {
		return body, false
	}
	if matched.Route.Template != "/zones" && matched.Route.Template != "/zones/{id_or_name}" {
		return body, false
	}
	dangerAll, _, _ := effectiveDangerousScope(caps)

	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return body, false
	}

	modified := false
	if matched.Route.Template == "/zones/{id_or_name}" {
		if zone, ok := root["zone"].(map[string]any); ok {
			zoneName := ""
			if rawName, ok := zone["name"].(string); ok {
				zoneName, _ = grants.CanonicalDNSZoneName(rawName)
			}
			// Record-scoped DNS grant (no project read and no zone-wide grant):
			// return only minimal zone metadata so secondary nameservers/labels/etc. are never disclosed.
			if !caps.canRead && !caps.allowsDNSZoneWide(zoneName) {
				projected := make(map[string]any, 5)
				for _, k := range []string{"id", "name", "mode", "status", "ttl"} {
					if v, exists := zone[k]; exists {
						projected[k] = v
					}
				}
				root["zone"] = projected
				modified = true
			} else if !dangerAll {
				if scrubZoneTSIGKeys(zone) {
					modified = true
				}
			}
		}
	} else if !dangerAll {
		if arr, ok := root["zones"].([]any); ok {
			for _, item := range arr {
				if zone, ok := item.(map[string]any); ok {
					if scrubZoneTSIGKeys(zone) {
						modified = true
					}
				}
			}
		}
	}

	if !modified {
		return body, false
	}
	out, err := json.Marshal(root)
	if err != nil {
		return body, false
	}
	return out, true
}

func scrubZoneTSIGKeys(zone map[string]any) bool {
	rawNS, ok := zone["primary_nameservers"]
	if !ok || rawNS == nil {
		return false
	}
	arr, ok := rawNS.([]any)
	if !ok {
		return false
	}
	scrubbed := false
	for _, item := range arr {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if key, ok := m["tsig_key"].(string); ok && key != "" {
			m["tsig_key"] = "[REDACTED]"
			scrubbed = true
		}
	}
	return scrubbed
}

// Keep errors import used if needed.
var _ = errors.New
