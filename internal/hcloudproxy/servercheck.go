package hcloudproxy

import (
	"context"
	"fmt"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"net/http"
	"strconv"
)

// checkServerDeleteDeps enforces that deleting a server never detaches or
// auto-deletes a resource outside the grant (Astra recheck 1). The provider
// detaches volumes, Primary IPs, Floating IPs, networks, firewalls and the
// placement group, deletes Primary IPs marked auto_delete, and drops the
// server from load balancer targets. Every one of these must be in scope; a
// response that does not list them fails the request.
//
// Firewalls and load balancers outside the scope are accepted only when they
// reach this server through a label selector that matches it, because
// deleting the server leaves their definition unchanged.
func checkServerDeleteDeps(
	ctx context.Context,
	fetched map[string]any,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	const what = "server"
	serverID, hasID, err := extractOptionalPositiveInt(fetched, "id")
	if err != nil || !hasID {
		return invalidUpstreamResource(what, "id")
	}
	pub, pErr := requiredUpstreamObject(fetched, "public_net", what)
	if pErr != nil {
		return pErr
	}
	var primaryIPs []int64
	for _, family := range []string{"ipv4", "ipv6"} {
		id, has, pErr := optionalUpstreamRefID(pub, family, "server public_net")
		if pErr != nil {
			return pErr
		}
		if has {
			primaryIPs = append(primaryIPs, id)
		}
	}
	floatingIPs, pErr := requiredUpstreamIDList(pub, "floating_ips", "server public_net")
	if pErr != nil {
		return pErr
	}
	firewallEntries, pErr := requiredUpstreamArray(pub, "firewalls", "server public_net")
	if pErr != nil {
		return pErr
	}
	var firewalls []int64
	for _, item := range firewallEntries {
		m, ok := item.(map[string]any)
		if !ok {
			return invalidUpstreamResource(what, "public_net.firewalls")
		}
		id, ok, err := extractOptionalPositiveInt(m, "id")
		if err != nil || !ok {
			return invalidUpstreamResource(what, "public_net.firewalls.id")
		}
		firewalls = append(firewalls, id)
	}
	privateNet, pErr := requiredUpstreamArray(fetched, "private_net", what)
	if pErr != nil {
		return pErr
	}
	var networks []int64
	for _, item := range privateNet {
		m, ok := item.(map[string]any)
		if !ok {
			return invalidUpstreamResource(what, "private_net")
		}
		id, ok, err := extractOptionalPositiveInt(m, "network")
		if err != nil || !ok {
			return invalidUpstreamResource(what, "private_net.network")
		}
		networks = append(networks, id)
	}
	volumes, pErr := requiredUpstreamIDList(fetched, "volumes", what)
	if pErr != nil {
		return pErr
	}
	loadBalancers, pErr := requiredUpstreamIDList(fetched, "load_balancers", what)
	if pErr != nil {
		return pErr
	}
	var placementGroups []int64
	if id, has, pErr := optionalUpstreamRefID(fetched, "placement_group", what); pErr != nil {
		return pErr
	} else if has {
		placementGroups = append(placementGroups, id)
	}

	for _, dep := range []struct {
		resType string
		ids     []int64
	}{
		{"volume", volumes},
		{"primary_ip", primaryIPs},
		{"floating_ip", floatingIPs},
		{"network", networks},
		{"placement_group", placementGroups},
	} {
		if _, pErr := resolver.verifyIDsInScope(ctx, dep.resType, dep.ids, granted); pErr != nil {
			return serverDeleteDenied(pErr, dep.resType)
		}
	}
	serverLabels, err := extractLabelsMap(fetched["labels"])
	if err != nil {
		return invalidUpstreamResource(what, "labels")
	}
	for _, id := range firewalls {
		if pErr := checkForeignServerHolder(ctx, "firewall", "applied_to", id, serverID, serverLabels, granted, resolver); pErr != nil {
			return pErr
		}
	}
	for _, id := range loadBalancers {
		if pErr := checkForeignServerHolder(ctx, "load_balancer", "targets", id, serverID, serverLabels, granted, resolver); pErr != nil {
			return pErr
		}
	}
	return nil
}

func serverDeleteDenied(pErr *policyError, resType string) *policyError {
	if pErr.status != http.StatusForbidden {
		return pErr
	}
	return &policyError{
		status:  http.StatusForbidden,
		reason:  auditlog.DenialCrossResourceDenied,
		refused: pErr.refused,
		message: fmt.Sprintf("server has an attached %s outside grant scope; deleting it would detach or delete that resource", resType),
	}
}

// checkForeignServerHolder allows a firewall or load balancer that lists the
// server when it is in scope, or when it is outside the scope and reaches the
// server only through a label selector that matches the server's labels. Any
// other evidence (a direct entry, no matching selector, an entry without a
// known type) refuses the delete.
func checkForeignServerHolder(
	ctx context.Context,
	resType, listKey string,
	holderID, serverID int64,
	serverLabels map[string]string,
	granted []LabelRequirement,
	resolver *scopeResolver,
) *policyError {
	meta := cloudResourceMeta[resType]
	obj, err := resolver.getSingle(ctx, meta.collectionPath, strconv.FormatInt(holderID, 10), meta.wrapperKey)
	if err != nil {
		return mapUpstreamFetchError(err, auditlog.DenialCrossResourceDenied, fmt.Sprintf("attached %s %d not found", resType, holderID))
	}
	labels, err := extractLabelsMap(obj["labels"])
	if err != nil {
		return &policyError{
			status:  http.StatusBadGateway,
			reason:  auditlog.DenialPreflightInvalidLabels,
			message: "upstream resource returned invalid labels",
		}
	}
	if labelsMatchGranted(labels, granted) {
		return nil
	}
	entries, pErr := requiredUpstreamArray(obj, listKey, resType)
	if pErr != nil {
		return pErr
	}
	selected := false
	for _, item := range entries {
		m, ok := item.(map[string]any)
		if !ok {
			return invalidUpstreamResource(resType, listKey)
		}
		typ, hasType, err := extractOptionalString(m, "type")
		if err != nil || !hasType {
			return invalidUpstreamResource(resType, listKey+".type")
		}
		switch typ {
		case "server":
			srv, ok := m["server"].(map[string]any)
			if !ok {
				return invalidUpstreamResource(resType, listKey+".server")
			}
			id, ok, err := extractOptionalPositiveInt(srv, "id")
			if err != nil || !ok {
				return invalidUpstreamResource(resType, listKey+".server.id")
			}
			if id == serverID {
				return &policyError{
					status:  http.StatusForbidden,
					reason:  auditlog.DenialCrossResourceDenied,
					message: fmt.Sprintf("server is a direct member of %s %d outside grant scope; deleting it would change that resource", resType, holderID),
				}
			}
		case "label_selector":
			sel, ok := m["label_selector"].(map[string]any)
			if !ok {
				return invalidUpstreamResource(resType, listKey+".label_selector")
			}
			selector, hasSel, err := extractOptionalString(sel, "selector")
			if err != nil || !hasSel {
				return invalidUpstreamResource(resType, listKey+".label_selector.selector")
			}
			match, err := selectorMatches(selector, serverLabels)
			if err != nil {
				return invalidUpstreamResource(resType, listKey+".label_selector.selector")
			}
			selected = selected || match
		case "ip":
			if resType != "load_balancer" {
				return invalidUpstreamResource(resType, listKey+".type")
			}
		default:
			return invalidUpstreamResource(resType, listKey+".type")
		}
	}
	if !selected {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialCrossResourceDenied,
			message: fmt.Sprintf("server lists %s %d outside grant scope, but none of its label selectors matches the server", resType, holderID),
		}
	}
	return nil
}

// checkBackupDestruction requires hcloud:dangerous for deletes that destroy
// backups: deleting a server deletes the backups bound to it, and deleting a
// backup image removes a recovery copy, the same effect as disable_backup.
// With a label-scoped dangerous grant the server (or the backup's source
// server) must be in that scope.
func checkBackupDestruction(
	ctx context.Context,
	caps grantCapabilities,
	resolver *scopeResolver,
	matched *MatchedRoute,
) *policyError {
	rt := matched.Route
	denied := func(what string) *policyError {
		return &policyError{
			status:  http.StatusForbidden,
			reason:  auditlog.DenialDangerousNotGranted,
			grant:   grantDangerous,
			message: what + " destroys backups and requires hcloud:dangerous",
		}
	}
	switch rt.ResourceType {
	case "server":
		srv, err := resolver.getSingle(ctx, "/servers", matched.PrimaryID, "server")
		if err != nil {
			return mapUpstreamFetchError(err, auditlog.DenialResourceNotInScope, "target resource not found or outside grant scope")
		}
		if pErr := requireUpstreamKey(srv, "backup_window", "server"); pErr != nil {
			return pErr
		}
		window, enabled, err := extractOptionalString(srv, "backup_window")
		if err != nil {
			return invalidUpstreamResource("server", "backup_window")
		}
		enabled = enabled && window != ""
		hasBackups, pErr := resolver.serverHasBoundBackups(ctx, matched.PrimaryID)
		if pErr != nil {
			return pErr
		}
		if !enabled && !hasBackups {
			return nil
		}
		all, labels, ok := effectiveDangerousScope(caps)
		if !ok {
			return denied("deleting a server with backups")
		}
		if all {
			return nil
		}
		srvLabels, err := extractLabelsMap(srv["labels"])
		if err != nil {
			return &policyError{
				status:  http.StatusBadGateway,
				reason:  auditlog.DenialPreflightInvalidLabels,
				message: "upstream resource returned invalid labels",
			}
		}
		if !labelsMatchGranted(srvLabels, labels) {
			return denied("deleting a server with backups outside the hcloud:dangerous scope")
		}
		return nil

	case "image":
		img, err := resolver.getSingle(ctx, "/images", matched.PrimaryID, "image")
		if err != nil {
			return mapUpstreamFetchError(err, auditlog.DenialResourceNotInScope, "target resource not found or outside grant scope")
		}
		imgType, _, err := extractOptionalString(img, "type")
		if err != nil {
			return invalidUpstreamResource("image", "type")
		}
		if imgType != "backup" {
			return nil
		}
		all, labels, ok := effectiveDangerousScope(caps)
		if !ok {
			return denied("deleting a backup image")
		}
		if all {
			return nil
		}
		return resolver.checkPrivateImageInScope(ctx, img, labels)
	}
	return nil
}

// checkImageDiskAccess enforces N1: a server booted from a snapshot or backup
// receives the disk contents captured in that image, so creating one needs
// hcloud:dangerous, intersected with the write scope like every other
// dangerous operation. Public system and app images stay plain write.
func checkImageDiskAccess(
	ctx context.Context,
	caps grantCapabilities,
	resolver *scopeResolver,
	col *collectedRefs,
) *policyError {
	for _, ref := range col.images {
		objs, pErr := resolver.resolveImageRef(ctx, ref)
		if pErr != nil {
			return pErr
		}
		private, pErr := imagesArePrivate(ref, objs)
		if pErr != nil {
			return pErr
		}
		if !private {
			continue
		}
		dangerAll, dangerLabels, ok := effectiveDangerousScope(caps)
		if !ok {
			return &policyError{
				status:  http.StatusForbidden,
				reason:  auditlog.DenialDangerousNotGranted,
				grant:   grantDangerous,
				message: "creating a server from a snapshot or backup image requires hcloud:dangerous",
			}
		}
		if dangerAll {
			continue
		}
		if pErr := resolver.checkPrivateImageInScope(ctx, objs[0], dangerLabels); pErr != nil {
			return pErr
		}
	}
	return nil
}

// pinAndMarshal rewrites image and SSH key references to the immutable IDs
// they were authorized as (Astra 8) and returns the canonical body.
func pinAndMarshal(ctx context.Context, resolver *scopeResolver, body map[string]any, col *collectedRefs) ([]byte, *policyError) {
	if col != nil {
		for _, ref := range col.images {
			objs, pErr := resolver.resolveImageRef(ctx, ref)
			if pErr != nil {
				return nil, pErr
			}
			if _, pErr := imagesArePrivate(ref, objs); pErr != nil {
				return nil, pErr
			}
			if pErr := pinImageRef(ref, objs); pErr != nil {
				return nil, pErr
			}
		}
		if pErr := resolver.pinSSHKeyRefs(ctx, col); pErr != nil {
			return nil, pErr
		}
	}
	return marshalCanonicalBody(body)
}
