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
	Effect      string                    `json:"Effect"`
	Action      string                    `json:"Action,omitempty"`
	NotAction   string                    `json:"NotAction,omitempty"`
	Resource    string                    `json:"Resource,omitempty"`
	NotResource string                    `json:"NotResource,omitempty"`
	Condition   map[string]map[string]any `json:"Condition,omitempty"`
}

// grantPolicy builds the second scope-down policy layer. The template is
// applied separately; explicit denies narrow even wildcard allows and apply to
// permissions from resource-based policies.
//
// ipLock is an explicit list of canonical CIDRs enforced against aws:SourceIp.
// When empty, no source-IP restriction is added, allowing callers such as
// unlocked templates or gateway-side SigV4 signing to reuse this builder
// without baking an agent IP lock into the template policy.
//
// When ipLock is non-empty, two explicit Deny statements are appended:
//   - NotIpAddress on aws:SourceIp with BoolIfExists aws:ViaAWSService="false"
//     denies direct calls whose source IP is outside ipLock.
//   - Null on aws:SourceIp="true" with BoolIfExists aws:ViaAWSService="false"
//     denies direct calls where aws:SourceIp is absent (such as requests via
//     VPC endpoints), failing closed instead of relying on missing-key behavior.
//
// BoolIfExists treats an absent aws:ViaAWSService key as false (fail-closed)
// while exempting calls AWS services make on the caller's behalf
// (aws:ViaAWSService="true").
func grantPolicy(template Template, target Target, expiry time.Time, ipLock []string) string {
	p := policy{Version: "2012-10-17", Statement: []statement{
		{Effect: "Allow", NotAction: "sts:*", Resource: "*"},
		{Effect: "Deny", Action: "sts:*", Resource: "*"},
		{Effect: "Deny", Action: "*", Resource: "*", Condition: map[string]map[string]any{
			"DateGreaterThanEquals": {"aws:CurrentTime": []string{expiry.UTC().Format(time.RFC3339)}},
		}},
	}}
	if target.Resource != "" {
		p.Statement = append(p.Statement, statement{Effect: "Deny", Action: "*", NotResource: target.Resource})
	}
	if len(template.AllowedRegions) > 0 {
		p.Statement = append(p.Statement, statement{Effect: "Deny", Action: "*", Resource: "*",
			Condition: map[string]map[string]any{
				"StringNotEquals": {"aws:RequestedRegion": template.AllowedRegions},
			},
		})
	}
	if len(ipLock) > 0 {
		p.Statement = append(p.Statement,
			statement{Effect: "Deny", Action: "*", Resource: "*",
				Condition: map[string]map[string]any{
					"NotIpAddress": {"aws:SourceIp": ipLock},
					"BoolIfExists": {"aws:ViaAWSService": "false"},
				},
			},
			statement{Effect: "Deny", Action: "*", Resource: "*",
				Condition: map[string]map[string]any{
					"Null":         {"aws:SourceIp": "true"},
					"BoolIfExists": {"aws:ViaAWSService": "false"},
				},
			},
		)
	}
	// The policy consists only of strings, slices and maps with string keys.
	raw, _ := json.Marshal(p)
	return string(raw)
}
