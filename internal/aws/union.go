package aws

import (
	"errors"
	"slices"
	"time"
	"unicode/utf8"
)

var (
	ErrUnionTemplate   = errors.New("AWS grants use different templates")
	ErrUnionSourceIP   = errors.New("AWS grants use different source IP restrictions")
	ErrUnionPolicySize = errors.New("combined AWS policy exceeds the STS policy size limit")
)

type unionPlan struct {
	template           Template
	resourceExceptions any
	sourceIPs          []string
	memberIDs          []string
}

// NewUnionLease builds a cache for grants of one template. The caller must
// fence publication on every member's authority and keep membership fixed.
func (v *Vendor) NewUnionLease(members []*Lease, memberIDs []string) (*Lease, error) {
	if len(members) < 2 || len(members) != len(memberIDs) {
		return nil, errors.New("invalid AWS union membership")
	}
	first := members[0]
	template := v.cfg.Templates[first.Target.Template]
	var resources []string
	whole := false
	for _, member := range members {
		if member.Target.Template != first.Target.Template {
			return nil, ErrUnionTemplate
		}
		if member.SourceIP != first.SourceIP {
			return nil, ErrUnionSourceIP
		}
		if member.Target.Resource == "" {
			whole = true
		} else {
			resources = append(resources, member.Target.Resource)
		}
	}
	ipLock, err := template.EffectiveSourceCIDRs(first.SourceIP)
	if err != nil {
		return nil, ErrUnionSourceIP
	}
	plan := &unionPlan{template: template, sourceIPs: ipLock, memberIDs: slices.Clone(memberIDs)}
	if !whole {
		slices.Sort(resources)
		plan.resourceExceptions = slices.Compact(resources)
	}
	// The deadline is encoded at second precision and always has this width.
	if !fitsInlinePolicy(template.SessionPolicy) || !fitsInlinePolicy(plan.policy(time.Unix(0, 0))) {
		return nil, ErrUnionPolicySize
	}
	return &Lease{union: plan, gate: make(chan struct{}, 1)}, nil
}

func (p *unionPlan) policy(end time.Time) string {
	return grantPolicyWithResources(p.template, p.resourceExceptions, end, p.sourceIPs)
}

func fitsInlinePolicy(value string) bool {
	return utf8.RuneCountInString(value) <= maxInlinePolicyLength
}
