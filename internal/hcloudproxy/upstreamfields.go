package hcloudproxy

import (
	"fmt"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"net/http"
)

// Pre-flight responses are authorization evidence. A field the vendored spec
// marks as required is never read as "absent means empty": a missing or
// malformed field fails the request instead (Astra recheck 4).

func invalidUpstreamResource(what, field string) *policyError {
	return &policyError{
		status:  http.StatusBadGateway,
		reason:  auditlog.DenialPreflightInvalidResource,
		message: fmt.Sprintf("upstream %s returned missing or invalid %s", what, field),
	}
}

func requireUpstreamKey(obj map[string]any, key, what string) *policyError {
	if _, ok := obj[key]; !ok {
		return invalidUpstreamResource(what, key)
	}
	return nil
}

// requiredUpstreamArray returns obj[key], which must be a JSON array.
func requiredUpstreamArray(obj map[string]any, key, what string) ([]any, *policyError) {
	arr, ok := obj[key].([]any)
	if !ok {
		return nil, invalidUpstreamResource(what, key)
	}
	return arr, nil
}

// requiredUpstreamIDList returns obj[key], which must be an array of positive integers.
func requiredUpstreamIDList(obj map[string]any, key, what string) ([]int64, *policyError) {
	arr, pErr := requiredUpstreamArray(obj, key, what)
	if pErr != nil {
		return nil, pErr
	}
	out := make([]int64, 0, len(arr))
	for _, item := range arr {
		id, err := parsePositiveJSONInt64(item)
		if err != nil {
			return nil, invalidUpstreamResource(what, key)
		}
		out = append(out, id)
	}
	return out, nil
}

// requiredUpstreamObject returns obj[key], which must be a JSON object.
func requiredUpstreamObject(obj map[string]any, key, what string) (map[string]any, *policyError) {
	m, ok := obj[key].(map[string]any)
	if !ok {
		return nil, invalidUpstreamResource(what, key)
	}
	return m, nil
}

// optionalUpstreamRefID reads obj[key], which must be present and either null
// or an object carrying a positive integer "id".
func optionalUpstreamRefID(obj map[string]any, key, what string) (int64, bool, *policyError) {
	raw, ok := obj[key]
	if !ok {
		return 0, false, invalidUpstreamResource(what, key)
	}
	if raw == nil {
		return 0, false, nil
	}
	m, ok := raw.(map[string]any)
	if !ok {
		return 0, false, invalidUpstreamResource(what, key)
	}
	id, hasID, err := extractOptionalPositiveInt(m, "id")
	if err != nil || !hasID {
		return 0, false, invalidUpstreamResource(what, key+".id")
	}
	return id, true, nil
}
