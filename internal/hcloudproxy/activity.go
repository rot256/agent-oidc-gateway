package hcloudproxy

import (
	"bytes"
	"context"
	"maps"
	"net/url"
	"slices"

	"github.com/rot256/agent-oidc-gateway/internal/grants"
)

type policyRead[T any] struct {
	value T
	err   error
}

// policyEvidence records the pre-flight reads already needed for a request.
// Replaying the policy for activity accounting cannot make any API calls.
type policyEvidence struct {
	client upstreamClient
	single map[[3]string]policyRead[map[string]any]
	list   map[[3]string]policyRead[[]map[string]any]
}

func (e *policyEvidence) GetResource(ctx context.Context, collection, id, wrapper string) (map[string]any, error) {
	key := [3]string{collection, id, wrapper}
	if old, ok := e.single[key]; ok {
		return old.value, old.err
	}
	if e.client == nil {
		return nil, errUpstreamFailed
	}
	value, err := e.client.GetResource(ctx, collection, id, wrapper)
	e.single[key] = policyRead[map[string]any]{value, err}
	return value, err
}

func (e *policyEvidence) ListResources(ctx context.Context, collection, key string, query url.Values) ([]map[string]any, error) {
	k := [3]string{collection, key, query.Encode()}
	if old, ok := e.list[k]; ok {
		return old.value, old.err
	}
	if e.client == nil {
		return nil, errUpstreamFailed
	}
	value, err := e.client.ListResources(ctx, collection, key, query)
	e.list[k] = policyRead[[]map[string]any]{value, err}
	return value, err
}

// usedPairs removes permissions whose absence yields the same authorized
// request with the evidence available. Preserve any permissions needed for
// DNS response visibility, which is enforced after forwarding.
func usedPairs(pairs []grants.Pair, route Route, project string, permits func([]grants.Pair) bool) []grants.Pair {
	used := slices.Clone(pairs)
	original := summarizeGrantCapabilities(pairs, project, route.API)
	for i := len(used) - 1; i >= 0 && len(used) > 1; i-- {
		candidate := slices.Delete(slices.Clone(used), i, i+1)
		if route.Method == "GET" && isZoneRoute(route) {
			next := summarizeGrantCapabilities(candidate, project, route.API)
			if original.canRead != next.canRead || (!next.canRead && !slices.Equal(original.dnsGrants, next.dnsGrants)) {
				continue
			}
		}
		if permits(candidate) {
			used = candidate
		}
	}
	return used
}

func (e *policyEvidence) authorizedPairs(ctx context.Context, pairs []grants.Pair, scopeKeys []string, project string, agentKeys []string, matched *MatchedRoute, rawBody, forwardBody []byte) []grants.Pair {
	e.client = nil
	return usedPairs(pairs, matched.Route, project, func(candidate []grants.Pair) bool {
		replay := *matched
		replay.Params = maps.Clone(matched.Params)
		body, err := evaluatePolicy(ctx, candidate, scopeKeys, project, agentKeys, &replay, rawBody, e)
		return err == nil && bytes.Equal(body, forwardBody)
	})
}
