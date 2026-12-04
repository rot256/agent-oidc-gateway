package aws

import (
	"encoding/json"
	"errors"
	"strings"
	"time"
	"unicode/utf8"
)

const scopeAction = "sts:GetScopedCredentials"

// Preserve the template's IAM statements as written, including conditions and
// explicit denies. Grant restrictions are additional denies, which intersect
// with all allows, including those that use NotAction or NotResource.
type policy struct {
	Version   string            `json:"Version,omitempty"`
	ID        string            `json:"Id,omitempty"`
	Statement []json.RawMessage `json:"Statement"`
}

type statement struct {
	Effect      string                    `json:"Effect"`
	Action      string                    `json:"Action,omitempty"`
	NotAction   string                    `json:"NotAction,omitempty"`
	Resource    string                    `json:"Resource,omitempty"`
	NotResource string                    `json:"NotResource,omitempty"`
	Condition   map[string]map[string]any `json:"Condition,omitempty"`
}

func parsePolicy(raw string) (policy, error) {
	var doc struct {
		Version   string
		ID        string `json:"Id"`
		Statement json.RawMessage
	}
	if err := json.Unmarshal([]byte(raw), &doc); err != nil {
		return policy{}, errors.New("session_policy must be an IAM JSON policy")
	}
	var statements []json.RawMessage
	if strings.HasPrefix(string(doc.Statement), "{") {
		statements = []json.RawMessage{doc.Statement}
	} else if err := json.Unmarshal(doc.Statement, &statements); err != nil || len(statements) == 0 {
		return policy{}, errors.New("session_policy must contain at least one IAM statement")
	}
	return policy{Version: doc.Version, ID: doc.ID, Statement: statements}, nil
}

func (p *policy) add(s statement) {
	// All statement fields are JSON-compatible literals or string slices.
	raw, _ := json.Marshal(s)
	p.Statement = append(p.Statement, raw)
}

func sessionPolicy(template Template, target Target, expiry time.Time, parent bool) (string, error) {
	p, err := parsePolicy(template.SessionPolicy)
	if err != nil {
		return "", err
	}
	deny := statement{Effect: "Deny", Action: "*"}
	if parent {
		deny.Action = ""
		deny.NotAction = scopeAction
		p.add(statement{Effect: "Allow", Action: scopeAction, Resource: "*"})
	} else {
		p.add(statement{Effect: "Deny", Action: "sts:*", Resource: "*"})
	}
	if target.Resource != "" {
		resourceDeny := deny
		resourceDeny.NotResource = target.Resource
		p.add(resourceDeny)
	}
	if len(template.AllowedRegions) > 0 {
		regionDeny := deny
		regionDeny.Resource = "*"
		regionDeny.Condition = map[string]map[string]any{
			"StringNotEquals": {"aws:RequestedRegion": template.AllowedRegions},
		}
		p.add(regionDeny)
	}
	p.add(statement{Effect: "Deny", Action: "*", Resource: "*", Condition: map[string]map[string]any{
		"DateGreaterThanEquals": {"aws:CurrentTime": expiry.UTC().Format(time.RFC3339)},
	}})
	raw, err := json.Marshal(p)
	if err != nil || utf8.RuneCount(raw) > 2048 {
		return "", errors.New("generated AWS policy is invalid or exceeds 2048 characters")
	}
	return string(raw), nil
}
