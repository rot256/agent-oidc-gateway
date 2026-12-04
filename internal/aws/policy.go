package aws

import (
	"encoding/json"
	"time"
)

type policy struct {
	Version   string      `json:"Version"`
	Statement []statement `json:"Statement"`
}

type statement struct {
	Effect      string                         `json:"Effect"`
	Action      string                         `json:"Action,omitempty"`
	NotAction   string                         `json:"NotAction,omitempty"`
	Resource    string                         `json:"Resource,omitempty"`
	NotResource string                         `json:"NotResource,omitempty"`
	Condition   map[string]map[string][]string `json:"Condition,omitempty"`
}

// The template is applied separately. Explicit denies narrow even wildcard
// allows and apply to permissions from resource-based policies.
func grantPolicy(template Template, target Target, expiry time.Time) string {
	p := policy{Version: "2012-10-17", Statement: []statement{
		{Effect: "Allow", NotAction: "sts:*", Resource: "*"},
		{Effect: "Deny", Action: "sts:*", Resource: "*"},
		{Effect: "Deny", Action: "*", Resource: "*", Condition: map[string]map[string][]string{
			"DateGreaterThanEquals": {"aws:CurrentTime": {expiry.UTC().Format(time.RFC3339)}},
		}},
	}}
	if target.Resource != "" {
		p.Statement = append(p.Statement, statement{Effect: "Deny", Action: "*", NotResource: target.Resource})
	}
	if len(template.AllowedRegions) > 0 {
		p.Statement = append(p.Statement, statement{Effect: "Deny", Action: "*", Resource: "*",
			Condition: map[string]map[string][]string{
				"StringNotEquals": {"aws:RequestedRegion": template.AllowedRegions},
			},
		})
	}
	// The policy consists only of strings, slices and maps with string keys.
	raw, _ := json.Marshal(p)
	return string(raw)
}
