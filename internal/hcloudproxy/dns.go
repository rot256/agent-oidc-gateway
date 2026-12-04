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
	case "/actions/{id}", "/zones/actions/{id}":
		return nil
	case "/zones/{id_or_name}", "/zones/{id_or_name}/actions", "/zones/{id_or_name}/actions/{action_id}":
		zoneName, pErr := resolveCanonicalZoneName(ctx, caps, matched.Params["id_or_name"], resolver)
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
	case "/zones/{id_or_name}/rrsets", "/zones/{id_or_name}/zonefile":
		zoneName, pErr := resolveCanonicalZoneName(ctx, caps, matched.Params["id_or_name"], resolver)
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
		zoneName, pErr := resolveCanonicalZoneName(ctx, caps, matched.Params["id_or_name"], resolver)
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

	// Dangerous DNS actions (change_protection, import_zonefile) always require hcloud:dangerous.
	if rt.Class == ClassDangerous {
		return evaluateDangerous(ctx, caps, agentLabelKeys, matched, rawBody, resolver)
	}

	if !caps.hasAnyDNS() {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  "dns_not_granted",
			message: "DNS operation requires hcloud:dns grant",
		}
	}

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

	switch rt.Template {
	case "/zones":
		// POST /zones: zone name comes from request body.name; requires zone-wide grant.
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
		// Normalize zone name in forwarded body.
		bodyObj["name"] = zoneName

	case "/zones/{id_or_name}",
		"/zones/{id_or_name}/actions/change_ttl",
		"/zones/{id_or_name}/actions/change_primary_nameservers":
		zoneName, pErr := resolveCanonicalZoneName(ctx, caps, matched.Params["id_or_name"], resolver)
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

	case "/zones/{id_or_name}/rrsets":
		// POST /zones/{id_or_name}/rrsets: zone from path (resolved), record name from body.name.
		if bodyObj == nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  "missing_body",
				message: "create RRSet requires a JSON body",
			}
		}
		zoneName, pErr := resolveCanonicalZoneName(ctx, caps, matched.Params["id_or_name"], resolver)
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
			bodyObj["name"] = recName
		} else {
			// Zone-wide grant still validates the record name is non-empty and well-formed.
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
		"/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}/actions/change_ttl":
		zoneName, pErr := resolveCanonicalZoneName(ctx, caps, matched.Params["id_or_name"], resolver)
		if pErr != nil {
			return nil, pErr
		}
		pathRRName := matched.Params["rr_name"]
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
			// Defense-in-depth: if body also carries a "name" field, verify it matches path.
			if bodyObj != nil {
				if bodyName, present, err := extractOptionalString(bodyObj, "name"); err != nil {
					return nil, &policyError{
						status:  http.StatusBadRequest,
						reason:  "invalid_dns_record",
						message: "body name field must be a string",
					}
				} else if present {
					canonBodyName, err := grants.CanonicalDNSRecordName(bodyName)
					if err != nil || canonBodyName != recName {
						return nil, &policyError{
							status:  http.StatusForbidden,
							reason:  "dns_record_denied",
							message: "body record name does not match path record name",
						}
					}
				}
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

// resolveCanonicalZoneName resolves a path {id_or_name} (which may be a numeric
// zone ID or a zone name) to its canonical lowercase DNS zone name by fetching
// GET /zones/{id_or_name} with the gateway token. Non-numeric zone names that
// cannot match any granted DNS zone are rejected before making any upstream call.
func resolveCanonicalZoneName(
	ctx context.Context,
	caps grantCapabilities,
	idOrName string,
	resolver *scopeResolver,
) (string, *policyError) {
	if idOrName == "" {
		return "", &policyError{
			status:  http.StatusBadRequest,
			reason:  "invalid_dns_zone",
			message: "missing DNS zone identifier",
		}
	}

	if !isPositiveInt64(idOrName) {
		canonPathZone, err := grants.CanonicalDNSZoneName(idOrName)
		if err != nil || !caps.allowsDNSZoneRead(canonPathZone) {
			return "", &policyError{
				status:  http.StatusForbidden,
				reason:  "dns_zone_denied",
				message: "DNS zone is outside grant scope",
			}
		}
	}

	zoneObj, err := resolver.getSingle(ctx, "/zones", idOrName, "zone")
	if err != nil {
		if errors.Is(err, errUpstreamNotFound) {
			return "", &policyError{
				status:  http.StatusForbidden,
				reason:  "dns_zone_denied",
				message: "DNS zone not found or outside grant scope",
			}
		}
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return "", &policyError{
				status:  http.StatusForbidden,
				reason:  "grant_ended",
				message: "access denied",
			}
		}
		return "", &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_fetch_failed",
			message: "failed to resolve DNS zone",
		}
	}
	rawName, ok, err := extractOptionalString(zoneObj, "name")
	if err != nil || !ok {
		return "", &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_invalid_resource",
			message: "upstream zone response missing name",
		}
	}
	canonZone, err := grants.CanonicalDNSZoneName(rawName)
	if err != nil {
		return "", &policyError{
			status:  http.StatusBadGateway,
			reason:  "preflight_invalid_resource",
			message: "upstream zone returned invalid name",
		}
	}
	return canonZone, nil
}
