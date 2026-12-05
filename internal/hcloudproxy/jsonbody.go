package hcloudproxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

const maxJSONNestingDepth = 64

// DecodeStrictJSONObject decodes raw as a single JSON object, rejecting
// duplicate object keys at any nesting level, trailing tokens, and excessive
// nesting depth. Numbers are preserved as json.Number.
func DecodeStrictJSONObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	val, err := decodeStrictValue(dec, 0)
	if err != nil {
		return nil, err
	}
	obj, ok := val.(map[string]any)
	if !ok {
		return nil, errors.New("JSON body must be an object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("trailing data after JSON object")
	}
	return obj, nil
}

func decodeStrictValue(dec *json.Decoder, depth int) (any, error) {
	if depth > maxJSONNestingDepth {
		return nil, errors.New("JSON nesting depth exceeded")
	}
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		return tok, nil
	}
	switch delim {
	case '{':
		obj := make(map[string]any)
		for dec.More() {
			kTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := kTok.(string)
			if !ok {
				return nil, errors.New("expected string key in JSON object")
			}
			if _, dup := obj[key]; dup {
				return nil, fmt.Errorf("duplicate JSON key %q", key)
			}
			v, err := decodeStrictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			obj[key] = v
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endTok != json.Delim('}') {
			return nil, errors.New("expected closing brace")
		}
		return obj, nil
	case '[':
		arr := make([]any, 0)
		for dec.More() {
			v, err := decodeStrictValue(dec, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
		endTok, err := dec.Token()
		if err != nil {
			return nil, err
		}
		if endTok != json.Delim(']') {
			return nil, errors.New("expected closing bracket")
		}
		return arr, nil
	default:
		return nil, fmt.Errorf("unexpected JSON delimiter %q", delim)
	}
}

func parsePositiveJSONInt64(v any) (int64, error) {
	num, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("expected integer")
	}
	s := num.String()
	if !isPositiveInt64(s) {
		return 0, fmt.Errorf("invalid positive integer %q", s)
	}
	return strconv.ParseInt(s, 10, 64)
}

func extractOptionalPositiveInt(m map[string]any, key string) (int64, bool, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return 0, false, nil
	}
	id, err := parsePositiveJSONInt64(v)
	if err != nil {
		return 0, false, fmt.Errorf("field %q: %w", key, err)
	}
	return id, true, nil
}

func extractOptionalPositiveIntList(m map[string]any, key string) ([]int64, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return nil, nil
	}
	arr, ok := v.([]any)
	if !ok {
		return nil, fmt.Errorf("field %q must be an array", key)
	}
	out := make([]int64, 0, len(arr))
	for i, item := range arr {
		id, err := parsePositiveJSONInt64(item)
		if err != nil {
			return nil, fmt.Errorf("field %q[%d]: %w", key, i, err)
		}
		out = append(out, id)
	}
	return out, nil
}

func extractOptionalString(m map[string]any, key string) (string, bool, error) {
	v, ok := m[key]
	if !ok || v == nil {
		return "", false, nil
	}
	s, ok := v.(string)
	if !ok {
		return "", false, fmt.Errorf("field %q must be a string", key)
	}
	return s, true, nil
}

func extractLabelsMap(v any) (map[string]string, error) {
	if v == nil {
		return nil, nil
	}
	raw, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("labels must be an object")
	}
	out := make(map[string]string, len(raw))
	for k, val := range raw {
		s, ok := val.(string)
		if !ok {
			return nil, fmt.Errorf("label %q value must be a string", k)
		}
		if !hetznerpolicy.ValidHetznerLabelKey(k) {
			return nil, fmt.Errorf("invalid label key %q", k)
		}
		if !hetznerpolicy.ValidHetznerLabelValue(s, true) {
			return nil, fmt.Errorf("invalid label value for %q", k)
		}
		out[k] = s
	}
	return out, nil
}

// applyCreateOwnershipLabel enforces that a created resource's labels object
// carries one of the granted ownership labels and ONLY sets keys permitted by
// the grant's ownership labels or the project's agent_label_keys allowlist.
// When the request specifies no matching granted label and the grant has a
// single ownership label, that label is injected (unless the same key is
// already set to a conflicting value).
func applyCreateOwnershipLabel(body map[string]any, granted []LabelRequirement, agentLabelKeys []string) error {
	rawLabels, exists := body["labels"]
	var labels map[string]string
	if exists && rawLabels != nil {
		var err error
		labels, err = extractLabelsMap(rawLabels)
		if err != nil {
			return err
		}
	} else {
		labels = make(map[string]string, 1)
	}

	allowedExtra := makeAllowedLabelKeySet(agentLabelKeys)

	// Check every caller-supplied label key: must be either an exact granted
	// ownership (key, value) pair, or a key explicitly allowed in agent_label_keys
	// (without conflicting with a granted ownership key).
	for k, v := range labels {
		if isExactGrantedPair(k, v, granted) {
			continue
		}
		if isGrantedKey(k, granted) {
			return fmt.Errorf("conflicting ownership label %q=%q", k, v)
		}
		if _, ok := allowedExtra[k]; !ok {
			return fmt.Errorf("label key %q is not allowed under a label-scoped grant", k)
		}
	}

	// If the request already carries a matching granted label, accept it.
	for _, req := range granted {
		if v, ok := labels[req.Key]; ok && v == req.Value {
			return nil
		}
	}

	if len(granted) != 1 {
		return errors.New("multiple label scopes granted; request must explicitly include a granted ownership label")
	}
	req := granted[0]
	if existing, ok := labels[req.Key]; ok && existing != req.Value {
		return fmt.Errorf("conflicting label %q=%q (grant requires %q)", req.Key, existing, req.Value)
	}
	labels[req.Key] = req.Value
	body["labels"] = labels
	return nil
}

// checkModifyOwnershipLabels verifies that a PUT update:
//   - does not strip, null, or alter any granted ownership label present on the target resource;
//   - does not add, modify, or remove any label key outside agent_label_keys
//     (pre-existing labels from other principals or operators remain immutable).
func checkModifyOwnershipLabels(body map[string]any, existingLabels map[string]string, granted []LabelRequirement, agentLabelKeys []string) error {
	return checkLabelUpdate(body, existingLabels, granted, agentLabelKeys, true)
}

// checkLabelUpdate applies the PUT label rules. With requireOwnership false
// (resources scoped through a parent, such as Storage Box snapshots and
// subaccounts) the target need not carry an ownership label itself; every
// other rule still applies to its own existing labels.
func checkLabelUpdate(body map[string]any, existingLabels map[string]string, granted []LabelRequirement, agentLabelKeys []string, requireOwnership bool) error {
	rawLabels, exists := body["labels"]
	if !exists {
		return nil
	}
	if rawLabels == nil {
		return errors.New("labels cannot be cleared under a label-scoped grant")
	}
	newLabels, err := extractLabelsMap(rawLabels)
	if err != nil {
		return err
	}

	allowedExtra := makeAllowedLabelKeySet(agentLabelKeys)

	// 1. Every granted ownership label already present on the resource is immutable.
	matchedAny := false
	for _, req := range granted {
		if existingLabels[req.Key] == req.Value {
			matchedAny = true
			if newVal, ok := newLabels[req.Key]; !ok || newVal != req.Value {
				return fmt.Errorf("ownership label %q=%q cannot be removed or changed", req.Key, req.Value)
			}
		}
	}
	if !matchedAny && requireOwnership {
		return errors.New("target resource lacks granted ownership label")
	}

	// 2. Pre-existing non-agent_label_keys labels (including other principals'
	//    policy-bearing labels) cannot be removed or altered.
	for k, oldVal := range existingLabels {
		if _, mutable := allowedExtra[k]; mutable && !isGrantedKey(k, granted) {
			continue
		}
		newVal, stillPresent := newLabels[k]
		if !stillPresent || newVal != oldVal {
			return fmt.Errorf("label %q cannot be removed or modified under a label-scoped grant", k)
		}
	}

	// 3. Any newly added or changed label key must be either in agent_label_keys
	//    (and not a granted ownership key) or an exact granted ownership pair.
	for k, newVal := range newLabels {
		if oldVal, existed := existingLabels[k]; existed && oldVal == newVal {
			continue
		}
		if isExactGrantedPair(k, newVal, granted) {
			continue
		}
		if isGrantedKey(k, granted) {
			return fmt.Errorf("ownership label %q=%q is not permitted by grant", k, newVal)
		}
		if _, mutable := allowedExtra[k]; !mutable {
			return fmt.Errorf("label key %q is not allowed under a label-scoped grant", k)
		}
	}

	return nil
}

func isExactGrantedPair(key, val string, granted []LabelRequirement) bool {
	for _, req := range granted {
		if req.Key == key && req.Value == val {
			return true
		}
	}
	return false
}

func isGrantedKey(key string, granted []LabelRequirement) bool {
	for _, req := range granted {
		if req.Key == key {
			return true
		}
	}
	return false
}

func labelsMatchGranted(labels map[string]string, granted []LabelRequirement) bool {
	if len(labels) == 0 || len(granted) == 0 {
		return false
	}
	for _, req := range granted {
		if v, ok := labels[req.Key]; ok && v == req.Value {
			return true
		}
	}
	return false
}

func isJSONContentEmpty(body []byte) bool {
	return len(strings.TrimSpace(string(body))) == 0
}
