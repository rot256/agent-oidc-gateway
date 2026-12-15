package hcloudproxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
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

func (c grantCapabilities) hasAnyDNSZoneWide() bool {
	for _, g := range c.dnsGrants {
		if g.recordName == "" {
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

func (c grantCapabilities) allowsAnyDNSRecord(recordName string) bool {
	for _, g := range c.dnsGrants {
		if g.recordName == "" || g.recordName == recordName {
			return true
		}
	}
	return false
}

// isZoneWideDNSWriteRoute reports whether a DNS write route requires a
// zone-wide hcloud:dns grant (as enforced by evaluateDNSWrite).
func isZoneWideDNSWriteRoute(template, method string) bool {
	switch template {
	case "/zones",
		"/zones/{id_or_name}/actions/change_ttl",
		"/zones/{id_or_name}/actions/change_primary_nameservers",
		"/zones/{id_or_name}/actions/change_protection",
		"/zones/{id_or_name}/actions/import_zonefile":
		return true
	case "/zones/{id_or_name}":
		return method != http.MethodPut
	default:
		return false
	}
}

// hasASCIIUpper reports whether s contains an uppercase ASCII letter.
// Hetzner Cloud's DNS API requires lowercase zone and RRSet names.
func hasASCIIUpper(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 'A' && s[i] <= 'Z' {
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

// projectZoneNames lists the canonical names of every DNS zone in the project.
func (r *scopeResolver) projectZoneNames(ctx context.Context) ([]string, *policyError) {
	if r.zoneNamesLoaded {
		return r.zoneNames, nil
	}
	items, err := r.client.ListResources(ctx, "/zones", "zones", nil)
	if err != nil {
		return nil, mapUpstreamFetchError(err, auditlog.DenialDNSZoneDenied, "failed to list DNS zones")
	}
	names := make([]string, 0, len(items))
	for _, item := range items {
		raw, ok, err := extractOptionalString(item, "name")
		if err != nil || !ok {
			return nil, invalidUpstreamResource("zone", "name")
		}
		name, err := hetznerpolicy.CanonicalDNSZoneName(raw)
		if err != nil {
			return nil, invalidUpstreamResource("zone", "name")
		}
		names = append(names, name)
	}
	r.zoneNames, r.zoneNamesLoaded = names, true
	if r.onProjectZones != nil {
		r.onProjectZones(names)
	}
	return names, nil
}

// coversZoneApex reports whether a grant covers the apex of zone.
func (c grantCapabilities) coversZoneApex(zone string) bool {
	for _, g := range c.dnsGrants {
		if g.zone == zone && (g.recordName == "" || g.recordName == "@") {
			return true
		}
	}
	return false
}

func parseCertificateDomain(rawDomain string) (canonBase string, isWildcard bool, ok bool) {
	d := strings.ToLower(rawDomain)
	if d == "" || strings.HasSuffix(d, ".") || strings.HasPrefix(d, ".") || strings.Contains(d, "..") {
		return "", false, false
	}
	for i := 0; i < len(d); i++ {
		if d[i] <= 0x20 || d[i] >= 0x7f {
			return "", false, false
		}
	}

	baseDomain := d
	if strings.HasPrefix(d, "*.") {
		isWildcard = true
		baseDomain = strings.TrimPrefix(d, "*.")
		if baseDomain == "" || strings.Contains(baseDomain, "*") {
			return "", false, false
		}
	} else if strings.Contains(d, "*") {
		return "", false, false
	}

	canonBase, err := hetznerpolicy.CanonicalDNSZoneName(baseDomain)
	if err != nil {
		return "", false, false
	}
	return canonBase, isWildcard, true
}

func (g dnsGrant) coversCertificateName(canonBase string, isWildcard bool) bool {
	if g.recordName == "" {
		// Zone-wide grant covers the apex, any name in the zone, and wildcards.
		return canonBase == g.zone || strings.HasSuffix(canonBase, "."+g.zone)
	}
	// Wildcards always require a zone-wide DNS grant.
	if isWildcard {
		return false
	}
	if g.recordName == "@" {
		return canonBase == g.zone
	}
	return canonBase == g.recordName+"."+g.zone
}

// authoritativeZone returns the longest zone in zones that equals or contains
// canonBase, or "" if no zone in zones hosts it.
func authoritativeZone(canonBase string, zones []string) string {
	zone := ""
	for _, z := range zones {
		if (canonBase == z || strings.HasSuffix(canonBase, "."+z)) && len(z) > len(zone) {
			zone = z
		}
	}
	return zone
}

// mayCoverCertificateDomain reports whether any DNS grant in c can still cover
// rawDomain given knownZones already discovered from the project's zone list
// (which may be empty or partial while paginated listing is in progress).
// Once a hosting zone z is known, no grant on a strict parent of z can cover
// rawDomain, and any known direct child zone of a wildcard base must already
// have apex coverage.
func (c grantCapabilities) mayCoverCertificateDomain(rawDomain string, knownZones []string) bool {
	if !c.hasAnyDNS() {
		return false
	}
	canonBase, isWildcard, ok := parseCertificateDomain(rawDomain)
	if !ok {
		return false
	}
	if isWildcard {
		for _, z := range knownZones {
			if label, ok := strings.CutSuffix(z, "."+canonBase); ok && !strings.Contains(label, ".") {
				if !c.coversZoneApex(z) {
					return false
				}
			}
		}
	}
	minZone := authoritativeZone(canonBase, knownZones)
	for _, g := range c.dnsGrants {
		if minZone != "" && g.zone != minZone && !strings.HasSuffix(g.zone, "."+minZone) {
			continue
		}
		if g.coversCertificateName(canonBase, isWildcard) {
			return true
		}
	}
	return false
}

// coversCertificateDomain reports whether the grant's hcloud:dns capabilities
// cover the requested managed TLS certificate domain (F8 / Astra 5). The
// provider validates a name through the most specific zone hosting it, so
// coverage is decided on that zone: the longest zone in zones that equals or
// contains the name (N6). A grant on example.com therefore does not cover a
// name in a separate child zone prod.example.com.
func (c grantCapabilities) coversCertificateDomain(rawDomain string, zones []string) bool {
	if !c.hasAnyDNS() {
		return false
	}
	canonBase, isWildcard, ok := parseCertificateDomain(rawDomain)
	if !ok {
		return false
	}

	zone := authoritativeZone(canonBase, zones)
	if zone == "" {
		return false
	}

	if isWildcard {
		// A wildcard also matches the apex of every separately hosted zone
		// directly below its base, so each such zone needs coverage of its
		// apex as well (Astra round 3, 2).
		for _, z := range zones {
			if label, ok := strings.CutSuffix(z, "."+canonBase); ok && !strings.Contains(label, ".") {
				if !c.coversZoneApex(z) {
					return false
				}
			}
		}
	}

	for _, g := range c.dnsGrants {
		if g.zone == zone && g.coversCertificateName(canonBase, isWildcard) {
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
			reason:  auditlog.DenialReadNotGranted,
			grant:   grantRead,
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
		matched.Params[resolvedZoneParam] = zoneName
		if !caps.allowsDNSZoneRead(zoneName) {
			return dnsZoneDenied(pathZoneName(matched), "DNS zone is outside grant scope")
		}
		return nil
	case "/zones/{id_or_name}/actions", "/zones/{id_or_name}/actions/{action_id}",
		"/zones/{id_or_name}/rrsets", "/zones/{id_or_name}/zonefile":
		zoneName, _, pErr := resolveCanonicalZone(ctx, caps, matched.Params["id_or_name"], resolver)
		if pErr != nil {
			return pErr
		}
		matched.Params[resolvedZoneParam] = zoneName
		if !caps.allowsDNSZoneWide(zoneName) {
			return dnsZoneDenied(pathZoneName(matched), "operation requires zone-wide hcloud:dns grant")
		}
		return nil
	case "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}":
		if hasASCIIUpper(matched.Params["rr_name"]) {
			return &policyError{
				status:  http.StatusBadRequest,
				reason:  auditlog.DenialInvalidDNSRecord,
				message: "DNS record name must be lowercase",
			}
		}
		zoneName, _, pErr := resolveCanonicalZone(ctx, caps, matched.Params["id_or_name"], resolver)
		if pErr != nil {
			return pErr
		}
		matched.Params[resolvedZoneParam] = zoneName
		rrName := matched.Params["rr_name"]
		if !caps.allowsDNSRecord(zoneName, rrName) {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialDNSRecordDenied,
				message: "DNS record name is outside grant scope",
			}
		}
		return nil
	default:
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialReadNotGranted,
			grant:   grantRead,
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

	// Zone labels are policy-bearing: label-scoped dangerous DNS operations
	// check them. DNS grants never change them; PUT /zones/{id_or_name} (whose
	// only field is labels) follows the ordinary label rules under hcloud:write
	// with label scope and agent_label_keys (N2).
	if rt.Template == "/zones/{id_or_name}" && rt.Method == http.MethodPut {
		return evaluateZoneLabelUpdate(ctx, caps, agentLabelKeys, matched, rawBody, resolver)
	}

	// DNS writes (including dangerous DNS operations: POST /zones, DELETE /zones/{z},
	// import_zonefile, change_protection) ALWAYS require a covering hcloud:dns grant (F7, F9).
	if !caps.hasAnyDNS() {
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialDNSNotGranted,
			grant:   grantDNS,
			dnsZone: pathZoneName(matched),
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
				reason:  auditlog.DenialDangerousNotGranted,
				grant:   grantDangerous,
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
				reason:  auditlog.DenialMissingBody,
				message: "create zone requires a JSON body",
			}
		}
		rawName, ok, err := extractOptionalString(bodyObj, "name")
		if err != nil || !ok {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  auditlog.DenialInvalidDNSZone,
				message: "create zone requires string name",
			}
		}
		if hasASCIIUpper(rawName) {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  auditlog.DenialInvalidDNSZone,
				message: "DNS zone name must be lowercase",
			}
		}
		zoneName, err := hetznerpolicy.CanonicalDNSZoneName(rawName)
		if err != nil {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialInvalidDNSZone,
				message: "invalid DNS zone name in body",
			}
		}
		if !caps.allowsDNSZoneWide(zoneName) {
			return nil, dnsZoneDenied(zoneName, "DNS zone is outside grant scope")
		}
		if rawRRSets, hasRRSets := bodyObj["rrsets"]; hasRRSets && rawRRSets != nil {
			rrList, ok := rawRRSets.([]any)
			if !ok {
				return nil, &policyError{
					status:  http.StatusBadRequest,
					reason:  auditlog.DenialInvalidDNSRecord,
					message: "zone rrsets must be an array",
				}
			}
			for _, elem := range rrList {
				rrObj, ok := elem.(map[string]any)
				if !ok {
					return nil, &policyError{
						status:  http.StatusBadRequest,
						reason:  auditlog.DenialInvalidDNSRecord,
						message: "zone rrset entry must be an object",
					}
				}
				rawRRName, ok, err := extractOptionalString(rrObj, "name")
				if err != nil || !ok {
					return nil, &policyError{
						status:  http.StatusBadRequest,
						reason:  auditlog.DenialInvalidDNSRecord,
						message: "zone rrset requires string name",
					}
				}
				if hasASCIIUpper(rawRRName) {
					return nil, &policyError{
						status:  http.StatusBadRequest,
						reason:  auditlog.DenialInvalidDNSRecord,
						message: "DNS record name must be lowercase",
					}
				}
				if !isValidRRNameParam(rawRRName) {
					return nil, &policyError{
						status:  http.StatusBadRequest,
						reason:  auditlog.DenialInvalidDNSRecord,
						message: "invalid DNS record name in body",
					}
				}
			}
		}
		if rt.Class == ClassDangerous && !dangerAll {
			if err := applyCreateOwnershipLabel(bodyObj, dangerLabels, agentLabelKeys); err != nil {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialLabelConflict,
					message: err.Error(),
				}
			}
		} else if labels, _ := extractLabelsMap(bodyObj["labels"]); len(labels) > 0 && !caps.writeAll {
			// Caller-chosen zone labels need the same authority as changing them.
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialWriteNotGranted,
				grant:   grantWrite,
				message: "setting zone labels requires hcloud:write",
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
			return nil, dnsZoneDenied(pathZoneName(matched), "zone-level DNS operation requires zone-wide hcloud:dns grant")
		}
		if rt.Class == ClassDangerous && !dangerAll {
			if pErr := verifyZoneObjectLabels(zoneObj, dangerLabels); pErr != nil {
				return nil, pErr
			}
		}
		if pErr := pinZonePath(matched, zoneObj); pErr != nil {
			return nil, pErr
		}

	case "/zones/{id_or_name}/rrsets":
		// POST /zones/{id_or_name}/rrsets: zone from path (resolved), record name & type from body.
		if bodyObj == nil {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  auditlog.DenialMissingBody,
				message: "create RRSet requires a JSON body",
			}
		}
		zoneName, zoneObj, pErr := resolveCanonicalZone(ctx, caps, matched.Params["id_or_name"], resolver)
		if pErr != nil {
			return nil, pErr
		}
		if pErr := pinZonePath(matched, zoneObj); pErr != nil {
			return nil, pErr
		}
		rawRRName, ok, err := extractOptionalString(bodyObj, "name")
		if err != nil || !ok {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  auditlog.DenialInvalidDNSRecord,
				message: "create RRSet requires string name",
			}
		}
		if hasASCIIUpper(rawRRName) {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  auditlog.DenialInvalidDNSRecord,
				message: "DNS record name must be lowercase",
			}
		}
		if !caps.allowsDNSZoneWide(zoneName) {
			recName, err := hetznerpolicy.CanonicalDNSRecordName(rawRRName)
			if err != nil {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialDNSRecordDenied,
					message: "invalid DNS record name in body",
				}
			}
			if !caps.allowsDNSRecord(zoneName, recName) {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialDNSRecordDenied,
					message: "DNS record name in body is outside grant scope",
				}
			}
			rawRRType, hasType, err := extractOptionalString(bodyObj, "type")
			if err != nil || !hasType || strings.TrimSpace(rawRRType) == "" {
				return nil, &policyError{
					status:  http.StatusBadRequest,
					reason:  auditlog.DenialInvalidDNSRecord,
					message: "create RRSet requires string type",
				}
			}
			if isForbiddenRecordScopedRRType(rawRRType) {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialDNSRRTypeDenied,
					message: "record-scoped DNS grant may not create NS, SOA, or DS records",
				}
			}
			bodyObj["name"] = recName
		} else {
			if !isValidRRNameParam(rawRRName) {
				return nil, &policyError{
					status:  http.StatusBadRequest,
					reason:  auditlog.DenialInvalidDNSRecord,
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
		pathRRName := matched.Params["rr_name"]
		if hasASCIIUpper(pathRRName) {
			return nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  auditlog.DenialInvalidDNSRecord,
				message: "DNS record name must be lowercase",
			}
		}
		zoneName, zoneObj, pErr := resolveCanonicalZone(ctx, caps, matched.Params["id_or_name"], resolver)
		if pErr != nil {
			return nil, pErr
		}
		pathRRType := matched.Params["rr_type"]
		if !caps.allowsDNSZoneWide(zoneName) {
			recName, err := hetznerpolicy.CanonicalDNSRecordName(pathRRName)
			if err != nil {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialDNSRecordDenied,
					message: "invalid DNS record name in path",
				}
			}
			if !caps.allowsDNSRecord(zoneName, recName) {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialDNSRecordDenied,
					message: "DNS record name is outside grant scope",
				}
			}
			if isForbiddenRecordScopedRRType(pathRRType) {
				return nil, &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialDNSRRTypeDenied,
					message: "record-scoped DNS grant may not modify or delete NS, SOA, or DS records",
				}
			}
		}
		if rt.Class == ClassDangerous && !dangerAll {
			if pErr := verifyZoneObjectLabels(zoneObj, dangerLabels); pErr != nil {
				return nil, pErr
			}
		}
		if pErr := pinZonePath(matched, zoneObj); pErr != nil {
			return nil, pErr
		}

	default:
		return nil, &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialDNSNotGranted,
			message: "DNS route not permitted",
		}
	}

	if !hasBody {
		return nil, nil
	}
	return marshalCanonicalBody(bodyObj)
}

// evaluateZoneLabelUpdate authorizes PUT /zones/{id_or_name} like a label
// update on any other resource (N2).
func evaluateZoneLabelUpdate(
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
			message: "changing zone labels requires hcloud:write",
		}
	}
	bodyObj, _, _, pErr := decodeAndValidateRouteBody(matched.Route, rawBody)
	if pErr != nil {
		return nil, pErr
	}
	if bodyObj == nil {
		return nil, &policyError{
			status:  http.StatusBadRequest,
			reason:  auditlog.DenialMissingBody,
			message: "modify operation requires a JSON body",
		}
	}
	idOrName := matched.Params["id_or_name"]
	if !isPositiveInt64(idOrName) && hasASCIIUpper(idOrName) {
		return nil, &policyError{
			status:  http.StatusBadRequest,
			reason:  auditlog.DenialInvalidDNSZone,
			message: "DNS zone name must be lowercase",
		}
	}
	zoneObj, err := resolver.getSingle(ctx, "/zones", idOrName, "zone")
	if err != nil {
		return nil, mapUpstreamFetchError(err, auditlog.DenialResourceNotInScope, "DNS zone not found or outside grant scope")
	}
	if !caps.writeAll {
		existing, err := extractLabelsMap(zoneObj["labels"])
		if err != nil {
			return nil, &policyError{
				status:  http.StatusBadGateway,
				reason:  auditlog.DenialPreflightInvalidLabels,
				message: "upstream zone returned invalid labels",
			}
		}
		if !labelsMatchGranted(existing, caps.writeLabels) {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelMismatch,
				message: "zone does not carry required grant label",
			}
		}
		if err := checkModifyOwnershipLabels(bodyObj, existing, caps.writeLabels, agentLabelKeys); err != nil {
			return nil, &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialLabelImmutable,
				message: err.Error(),
			}
		}
	}
	if pErr := pinZonePath(matched, zoneObj); pErr != nil {
		return nil, pErr
	}
	return marshalCanonicalBody(bodyObj)
}

// pinZonePath forwards a zone request to the zone's numeric ID, so the
// mutation reaches the zone whose name and labels were checked even if a zone
// with the same name is deleted and recreated in between (Astra 8).
func pinZonePath(matched *MatchedRoute, zoneObj map[string]any) *policyError {
	id, ok, err := extractOptionalPositiveInt(zoneObj, "id")
	if err != nil || !ok {
		return invalidUpstreamResource("zone", "id")
	}
	idStr := strconv.FormatInt(id, 10)
	for _, p := range []*string{&matched.CanonicalPath, &matched.EscapedPath} {
		segs := strings.Split(*p, "/")
		if len(segs) < 3 || segs[0] != "" || segs[1] != "zones" {
			return invalidUpstreamResource("zone", "path")
		}
		segs[2] = idStr
		*p = strings.Join(segs, "/")
	}
	return nil
}

func verifyZoneObjectLabels(zoneObj map[string]any, granted []LabelRequirement) *policyError {
	labels, err := extractLabelsMap(zoneObj["labels"])
	if err != nil {
		return &policyError{
			status:  http.StatusBadGateway,
			reason:  auditlog.DenialPreflightInvalidLabels,
			message: "upstream zone returned invalid labels",
		}
	}
	if !labelsMatchGranted(labels, granted) {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialLabelMismatch,
			message: "zone does not carry required grant label",
		}
	}
	return nil
}

// dnsZoneDenied denies a DNS operation on a zone outside the grant scope.
// zone is the canonical zone the agent named in the path or body: the
// denial then needs zone-wide hcloud:dns on it. An empty zone (named by ID,
// or invalid) leaves the denial without a pair, so a zone name the agent did
// not give is never sent back to it.
func dnsZoneDenied(zone, message string) *policyError {
	e := &policyError{status: http.StatusForbidden, reason: auditlog.DenialDNSZoneDenied, message: message}
	if zone != "" {
		e.grant, e.dnsZone = grantDNS, zone
	}
	return e
}

// pathZoneName returns the canonical zone the route path names, or "" when
// it names none or names the zone by ID.
func pathZoneName(matched *MatchedRoute) string {
	idOrName := matched.Params["id_or_name"]
	if idOrName == "" || isPositiveInt64(idOrName) {
		return ""
	}
	zone, err := hetznerpolicy.CanonicalDNSZoneName(idOrName)
	if err != nil {
		return ""
	}
	return zone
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
			reason:  auditlog.DenialInvalidDNSZone,
			message: "missing DNS zone identifier",
		}
	}

	if !isPositiveInt64(idOrName) {
		if hasASCIIUpper(idOrName) {
			return "", nil, &policyError{
				status:  http.StatusBadRequest,
				reason:  auditlog.DenialInvalidDNSZone,
				message: "DNS zone name must be lowercase",
			}
		}
		canonPathZone, err := hetznerpolicy.CanonicalDNSZoneName(idOrName)
		if err != nil {
			return "", nil, dnsZoneDenied("", "DNS zone is outside grant scope")
		}
		if !caps.allowsDNSZoneRead(canonPathZone) {
			return "", nil, dnsZoneDenied(canonPathZone, "DNS zone is outside grant scope")
		}
	}

	zoneObj, err := resolver.getSingle(ctx, "/zones", idOrName, "zone")
	if err != nil {
		return "", nil, mapUpstreamFetchError(err, auditlog.DenialDNSZoneDenied, "DNS zone not found or outside grant scope")
	}
	rawName, ok, err := extractOptionalString(zoneObj, "name")
	if err != nil || !ok {
		return "", nil, &policyError{
			status:  http.StatusBadGateway,
			reason:  auditlog.DenialPreflightInvalidResource,
			message: "upstream zone response missing name",
		}
	}
	canonZone, err := hetznerpolicy.CanonicalDNSZoneName(rawName)
	if err != nil {
		return "", nil, &policyError{
			status:  http.StatusBadGateway,
			reason:  auditlog.DenialPreflightInvalidResource,
			message: "upstream zone returned invalid name",
		}
	}
	// Bind the evidence to the request: a lookup by name must return that zone.
	if !isPositiveInt64(idOrName) {
		if want, err := hetznerpolicy.CanonicalDNSZoneName(idOrName); err != nil || want != canonZone {
			return "", nil, invalidUpstreamResource("zone", "name")
		}
	}
	if resolver.onZoneResolved != nil {
		resolver.onZoneResolved(canonZone)
	}
	return canonZone, zoneObj, nil
}

// zoneReadNeedsProjection reports whether a DNS zone read must be projected to
// record-scoped metadata instead of returning the full upstream response.
func zoneReadNeedsProjection(matched *MatchedRoute, caps grantCapabilities) bool {
	return matched.Route.Method == http.MethodGet &&
		isZoneRoute(matched.Route) &&
		!caps.canRead &&
		!caps.allowsDNSZoneWide(matched.Params[resolvedZoneParam])
}

// projectZoneResponse parses and projects a DNS zone or RRSet response for a
// caller whose only authority on the zone is a record-scoped grant. An empty
// body is passed through. A body that is not a JSON object is an error so the
// caller fails closed instead of forwarding unprojected bytes.
func projectZoneObject(matched *MatchedRoute, status int, root map[string]any) ([]byte, error) {
	projected, err := projectRecordScopedRead(matched, status, root)
	if err != nil {
		return nil, err
	}
	return json.Marshal(projected)
}

func projectZoneResponse(matched *MatchedRoute, status int, body []byte) ([]byte, error) {
	if isJSONContentEmpty(body) {
		return body, nil
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var root map[string]any
	if err := dec.Decode(&root); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after zone response")
	}
	if root == nil {
		return nil, errors.New("zone response must be a JSON object")
	}
	return projectZoneObject(matched, status, root)
}

// resolvedZoneParam is the MatchedRoute parameter in which DNS policy records
// the canonical zone name it resolved {id_or_name} to.
const resolvedZoneParam = "resolved_zone"

// projectRecordScopedRead builds a fresh response for a caller whose only
// authority on the zone is a record-scoped grant: minimal zone metadata on
// GET /zones/{id_or_name}, and the approved RRSet on GET .../rrsets/{name}/{type}.
// Nothing else from the upstream envelope is kept, and unexpected shapes are
// errors (Astra round 3, 4).
func projectRecordScopedRead(matched *MatchedRoute, status int, root map[string]any) (map[string]any, error) {
	if status < 200 || status >= 300 {
		out := map[string]any{"error": map[string]any{"code": errcode.UpstreamError.String(), "message": "upstream request failed"}}
		if e, ok := root["error"].(map[string]any); ok {
			if code, ok := e["code"].(string); ok {
				out["error"].(map[string]any)["code"] = code
			}
		}
		return out, nil
	}
	zoneName := matched.Params[resolvedZoneParam]
	switch matched.Route.Template {
	case "/zones/{id_or_name}":
		zone, ok := root["zone"].(map[string]any)
		if !ok {
			return nil, errors.New("zone response without a zone object")
		}
		rawName, ok := zone["name"].(string)
		if !ok {
			return nil, errors.New("zone response without a name")
		}
		if name, err := hetznerpolicy.CanonicalDNSZoneName(rawName); err != nil || name != zoneName {
			return nil, errors.New("zone response names another zone")
		}
		projected := map[string]any{"name": rawName}
		for _, k := range []string{"id", "ttl"} {
			if v, exists := zone[k]; exists {
				if _, err := parsePositiveJSONInt64(v); err != nil {
					return nil, fmt.Errorf("zone %s is not a positive integer", k)
				}
				projected[k] = v
			}
		}
		for _, k := range []string{"mode", "status"} {
			if v, exists := zone[k]; exists {
				if _, ok := v.(string); !ok {
					return nil, fmt.Errorf("zone %s is not a string", k)
				}
				projected[k] = v
			}
		}
		return map[string]any{"zone": projected}, nil

	case "/zones/{id_or_name}/rrsets/{rr_name}/{rr_type}":
		rrset, ok := root["rrset"].(map[string]any)
		if !ok {
			return nil, errors.New("rrset response without an rrset object")
		}
		name, okName := rrset["name"].(string)
		typ, okType := rrset["type"].(string)
		if !okName || !okType {
			return nil, errors.New("rrset response without name or type")
		}
		wantName, err := hetznerpolicy.CanonicalDNSRecordName(matched.Params["rr_name"])
		gotName, err2 := hetznerpolicy.CanonicalDNSRecordName(name)
		if err != nil || err2 != nil || gotName != wantName || !strings.EqualFold(typ, matched.Params["rr_type"]) {
			return nil, errors.New("rrset response names another record")
		}
		projected := map[string]any{"name": name, "type": typ}
		if v, exists := rrset["id"]; exists {
			if _, ok := v.(string); !ok {
				return nil, errors.New("rrset id is not a string")
			}
			projected["id"] = v
		}
		if v, exists := rrset["ttl"]; exists && v != nil {
			if _, err := parsePositiveJSONInt64(v); err != nil {
				return nil, errors.New("rrset ttl is not a positive integer")
			}
			projected["ttl"] = v
		}
		rawRecords, ok := rrset["records"].([]any)
		if !ok {
			return nil, errors.New("rrset response without records")
		}
		records := make([]any, 0, len(rawRecords))
		for _, item := range rawRecords {
			rec, ok := item.(map[string]any)
			if !ok {
				return nil, errors.New("rrset record is not an object")
			}
			value, ok := rec["value"].(string)
			if !ok {
				return nil, errors.New("rrset record without a value")
			}
			out := map[string]any{"value": value}
			if c, exists := rec["comment"]; exists && c != nil {
				cs, ok := c.(string)
				if !ok {
					return nil, errors.New("rrset record comment is not a string")
				}
				out["comment"] = cs
			}
			records = append(records, out)
		}
		projected["records"] = records
		return map[string]any{"rrset": projected}, nil
	}
	return nil, errors.New("route is not readable with a record-scoped grant")
}
