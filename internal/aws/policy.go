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
	NotResource any                       `json:"NotResource,omitempty"`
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
	var resource any
	if target.Resource != "" {
		resource = target.Resource
	}
	return grantPolicyWithResources(template, resource, expiry, ipLock)
}

// resources is nil for a whole-template grant, a string for an exact grant,
// or the list of exact resources for a union.
func grantPolicyWithResources(template Template, resources any, expiry time.Time, ipLock []string) string {
	p := policy{Version: "2012-10-17", Statement: []statement{{Effect: "Allow", NotAction: "sts:*", Resource: "*"}}}
	p.Statement = append(p.Statement, deadlineAndSTSDenies(expiry)...)
	if resources != nil {
		p.Statement = append(p.Statement, statement{Effect: "Deny", Action: "*", NotResource: resources})
	}
	if len(template.AllowedRegions) > 0 {
		p.Statement = append(p.Statement, statement{Effect: "Deny", Action: "*", Resource: "*",
			Condition: map[string]map[string]any{
				"StringNotEquals": {"aws:RequestedRegion": template.AllowedRegions},
			},
		})
	}
	p.Statement = append(p.Statement, sourceIPDenies(ipLock)...)
	// The policy consists only of strings, slices and maps with string keys.
	raw, _ := json.Marshal(p)
	return string(raw)
}

func deadlineAndSTSDenies(expiry time.Time) []statement {
	return []statement{
		{Effect: "Deny", Action: "sts:*", Resource: "*"},
		{Effect: "Deny", Action: "*", Resource: "*", Condition: map[string]map[string]any{
			"DateGreaterThanEquals": {"aws:CurrentTime": []string{expiry.UTC().Format(time.RFC3339)}},
		}},
	}
}

func sourceIPDenies(ipLock []string) []statement {
	if len(ipLock) == 0 {
		return nil
	}
	return []statement{
		{Effect: "Deny", Action: "*", Resource: "*",
			Condition: map[string]map[string]any{
				"NotIpAddress": {"aws:SourceIp": ipLock},
				"BoolIfExists": {"aws:ViaAWSService": "false"},
			},
		},
		{Effect: "Deny", Action: "*", Resource: "*",
			Condition: map[string]map[string]any{
				"Null":         {"aws:SourceIp": "true"},
				"BoolIfExists": {"aws:ViaAWSService": "false"},
			},
		},
	}
}
