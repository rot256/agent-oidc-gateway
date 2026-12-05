package hcloudproxy

import (
	"errors"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
)

// LabelRequirement represents an exact label ownership requirement (Key=Value).
type LabelRequirement struct {
	Key   string
	Value string
}

type selectorOp int

const (
	selOpEquals selectorOp = iota
	selOpNotEquals
	selOpExists
	selOpNotExists
	selOpIn
	selOpNotIn
)

type selectorClause struct {
	key    string
	op     selectorOp
	values []string
}

// ProveSelectorInScope reports whether Hetzner label selector s is strictly
// well-formed AND mathematically guaranteed to match only resources carrying at
// least one label in granted. Any unparseable, empty, or unproven selector
// returns false (fail closed).
func ProveSelectorInScope(selector string, granted []LabelRequirement) bool {
	if len(granted) == 0 {
		return false
	}
	clauses, err := parseLabelSelector(selector)
	if err != nil || len(clauses) == 0 {
		return false
	}
	for _, cl := range clauses {
		switch cl.op {
		case selOpEquals:
			if len(cl.values) == 1 && hasGrantedLabel(granted, cl.key, cl.values[0]) {
				return true
			}
		case selOpIn:
			if len(cl.values) == 0 {
				continue
			}
			allCovered := true
			for _, v := range cl.values {
				if !hasGrantedLabel(granted, cl.key, v) {
					allCovered = false
					break
				}
			}
			if allCovered {
				return true
			}
		}
	}
	return false
}

func hasGrantedLabel(granted []LabelRequirement, key, value string) bool {
	for _, req := range granted {
		if req.Key == key && req.Value == value {
			return true
		}
	}
	return false
}

// parseLabelSelector strictly parses Hetzner's comma-separated label selector
// language (k=v, k==v, k!=v, k, !k, k in (v1,v2), k notin (v1,v2)).
func parseLabelSelector(s string) ([]selectorClause, error) {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return nil, errors.New("control character in label selector")
		}
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("empty label selector")
	}

	rawClauses, err := splitSelectorClauses(s)
	if err != nil {
		return nil, err
	}
	clauses := make([]selectorClause, 0, len(rawClauses))
	for _, raw := range rawClauses {
		cl, err := parseSingleClause(raw)
		if err != nil {
			return nil, err
		}
		clauses = append(clauses, cl)
	}
	return clauses, nil
}

func splitSelectorClauses(s string) ([]string, error) {
	var parts []string
	depth := 0
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '(':
			depth++
			if depth > 1 {
				return nil, errors.New("nested parentheses in label selector")
			}
		case ')':
			depth--
			if depth < 0 {
				return nil, errors.New("unmatched closing parenthesis in label selector")
			}
		case ',':
			if depth == 0 {
				part := strings.TrimSpace(s[start:i])
				if part == "" {
					return nil, errors.New("empty clause in label selector")
				}
				parts = append(parts, part)
				start = i + 1
			}
		}
	}
	if depth != 0 {
		return nil, errors.New("unclosed parenthesis in label selector")
	}
	last := strings.TrimSpace(s[start:])
	if last == "" {
		return nil, errors.New("trailing comma in label selector")
	}
	parts = append(parts, last)
	return parts, nil
}

func parseSingleClause(raw string) (selectorClause, error) {
	if raw == "" {
		return selectorClause{}, errors.New("empty clause")
	}
	// Negated existence: !key
	if strings.HasPrefix(raw, "!") {
		key := strings.TrimSpace(raw[1:])
		if !hetznerpolicy.ValidHetznerLabelKey(key) {
			return selectorClause{}, errors.New("invalid label key in negated clause")
		}
		return selectorClause{key: key, op: selOpNotExists}, nil
	}

	// Set membership: key in (v1, v2) or key notin (v1, v2)
	if openIdx := strings.IndexByte(raw, '('); openIdx >= 0 {
		if !strings.HasSuffix(raw, ")") {
			return selectorClause{}, errors.New("invalid set clause syntax")
		}
		head := strings.TrimSpace(raw[:openIdx])
		fields := strings.Fields(head)
		if len(fields) != 2 {
			return selectorClause{}, errors.New("invalid set clause header")
		}
		key, opWord := fields[0], fields[1]
		if !hetznerpolicy.ValidHetznerLabelKey(key) {
			return selectorClause{}, errors.New("invalid label key in set clause")
		}
		var op selectorOp
		switch opWord {
		case "in":
			op = selOpIn
		case "notin":
			op = selOpNotIn
		default:
			return selectorClause{}, errors.New("unknown set operator in label selector")
		}
		inner := strings.TrimSpace(raw[openIdx+1 : len(raw)-1])
		if inner == "" {
			return selectorClause{}, errors.New("empty value set in label selector")
		}
		rawVals := strings.Split(inner, ",")
		vals := make([]string, 0, len(rawVals))
		for _, rv := range rawVals {
			v := strings.TrimSpace(rv)
			if !hetznerpolicy.ValidHetznerLabelValue(v, true) {
				return selectorClause{}, errors.New("invalid label value in set clause")
			}
			vals = append(vals, v)
		}
		return selectorClause{key: key, op: op, values: vals}, nil
	}

	// Inequality: k!=v
	if key, val, ok := strings.Cut(raw, "!="); ok {
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if !hetznerpolicy.ValidHetznerLabelKey(key) || !hetznerpolicy.ValidHetznerLabelValue(val, true) {
			return selectorClause{}, errors.New("invalid key or value in != clause")
		}
		return selectorClause{key: key, op: selOpNotEquals, values: []string{val}}, nil
	}

	// Equality: k==v or k=v
	if key, val, ok := strings.Cut(raw, "=="); ok {
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if !hetznerpolicy.ValidHetznerLabelKey(key) || !hetznerpolicy.ValidHetznerLabelValue(val, true) {
			return selectorClause{}, errors.New("invalid key or value in == clause")
		}
		return selectorClause{key: key, op: selOpEquals, values: []string{val}}, nil
	}
	if key, val, ok := strings.Cut(raw, "="); ok {
		key = strings.TrimSpace(key)
		val = strings.TrimSpace(val)
		if !hetznerpolicy.ValidHetznerLabelKey(key) || !hetznerpolicy.ValidHetznerLabelValue(val, true) {
			return selectorClause{}, errors.New("invalid key or value in = clause")
		}
		return selectorClause{key: key, op: selOpEquals, values: []string{val}}, nil
	}

	// Bare existence: k
	if !hetznerpolicy.ValidHetznerLabelKey(raw) {
		return selectorClause{}, errors.New("invalid label key in existence clause")
	}
	return selectorClause{key: raw, op: selOpExists}, nil
}

// selectorMatches reports whether a label set satisfies a selector (a
// conjunction of clauses). Negative clauses match resources without the key,
// as in Kubernetes-style selectors. An unparseable selector is an error.
func selectorMatches(selector string, labels map[string]string) (bool, error) {
	clauses, err := parseLabelSelector(selector)
	if err != nil {
		return false, err
	}
	for _, cl := range clauses {
		v, has := labels[cl.key]
		ok := false
		switch cl.op {
		case selOpEquals:
			ok = has && len(cl.values) == 1 && v == cl.values[0]
		case selOpNotEquals:
			ok = !has || len(cl.values) != 1 || v != cl.values[0]
		case selOpExists:
			ok = has
		case selOpNotExists:
			ok = !has
		case selOpIn:
			ok = has && containsString(cl.values, v)
		case selOpNotIn:
			ok = !has || !containsString(cl.values, v)
		}
		if !ok {
			return false, nil
		}
	}
	return true, nil
}

func containsString(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
