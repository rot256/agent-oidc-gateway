package hcloudproxy

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

// verifyAfterDispatch re-reads what a successful scoped mutation touched and
// raises an audit alert when it no longer satisfies the scope the request was
// authorized under (Astra 8). An alert, or its absence, describes the state
// observed at the time of the re-read only. The provider offers no conditional writes, so a
// writer outside the gateway can still relabel or reattach a resource between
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
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), defaultPreflightWait)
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
		"resource_id", matched.PrimaryID,
		"problems", strings.Join(problems, "; "),
	)
}

// postDispatchScopeCheck returns one entry per resource that a label-scoped
// request touched and that is now outside the request's label scope. It uses
// a fresh resolver so nothing is served from the pre-flight cache. Requests
// under unscoped grants have nothing to re-check.
func postDispatchScopeCheck(
	ctx context.Context,
	pairs []grants.Pair,
	project string,
	matched *MatchedRoute,
	forwardBody []byte,
	client upstreamClient,
) []string {
	rt := matched.Route
	granted := postDispatchScope(pairs, project, rt)
	if len(granted) == 0 {
		return nil
	}
	resolver := newScopeResolver(client)
	var problems []string
	primaryID := matched.PrimaryID
	if rt.DNSRoute {
		// Zone requests are forwarded by zone ID; re-read that zone, not
		// whatever zone carries the name now.
		if segs := strings.Split(matched.CanonicalPath, "/"); len(segs) > 2 && segs[1] == "zones" && isPositiveInt64(segs[2]) {
			primaryID = segs[2]
		}
	}
	add := func(what string, pErr *policyError) {
		problems = append(problems, fmt.Sprintf("%s: %s (%s)", what, pErr.reason, pErr.message))
	}

	if primaryID != "" && rt.ResourcePath != "" && rt.WrapperKey != "" && rt.Method == http.MethodDelete {
		// A deleted resource is expected to be gone. One that still exists
		// (deletion is asynchronous) must still carry the scope it was
		// deleted under.
		if _, err := resolver.getSingle(ctx, rt.ResourcePath, primaryID, rt.WrapperKey); err == nil {
			if _, _, pErr := resolver.fetchAndVerifyLabels(ctx, rt.ResourcePath, primaryID, rt.WrapperKey, granted); pErr != nil {
				add(rt.ResourceType+" "+primaryID+" (deleted)", pErr)
			}
		}
	} else if primaryID != "" && rt.ResourcePath != "" && rt.WrapperKey != "" {
		obj, _, pErr := resolver.fetchAndVerifyLabels(ctx, rt.ResourcePath, primaryID, rt.WrapperKey, granted)
		if pErr != nil {
			add(rt.ResourceType+" "+primaryID, pErr)
		} else if pErr := checkExistingAttachments(ctx, rt.ResourceType, obj, granted, resolver, false); pErr != nil {
			add(rt.ResourceType+" "+primaryID+" attachments", pErr)
		}
	}

	if len(forwardBody) == 0 {
		return problems
	}
	schema, _ := bodySchemaForRoute(rt)
	body, err := DecodeStrictJSONObject(forwardBody)
	if err != nil {
		return append(problems, "forwarded body: undecodable")
	}
	col, pErr := validateAndCollectBody(schema, body)
	if pErr != nil {
		add("forwarded body", pErr)
		return problems
	}
	resTypes := make([]string, 0, len(col.idsByResource))
	for resType := range col.idsByResource {
		resTypes = append(resTypes, resType)
	}
	sort.Strings(resTypes)
	for _, resType := range resTypes {
		if _, pErr := resolver.verifyIDsInScope(ctx, resType, col.idsFor(resType), granted); pErr != nil {
			add("referenced "+resType, pErr)
		}
	}
	for _, ref := range col.images {
		objs, pErr := resolver.resolveImageRef(ctx, ref)
		if pErr != nil {
			add("image", pErr)
			continue
		}
		private, pErr := imagesArePrivate(ref, objs)
		if pErr != nil {
			add("image", pErr)
			continue
		}
		if private {
			if pErr := resolver.checkPrivateImageInScope(ctx, objs[0], granted); pErr != nil {
				add("image", pErr)
			}
		}
	}
	if pErr := resolver.verifySSHKeysInScope(ctx, col.sshKeyIDs, col.sshKeyNames, granted); pErr != nil {
		add("ssh_keys", pErr)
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
