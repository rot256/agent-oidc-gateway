package aws

import (
	"encoding/json"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

const (
	Permission         = "aws:assume"
	Endpoint           = "/aws/creds/"
	minDurationSeconds = 900
	// The default credential chain may use a role, which limits chaining to an hour.
	maxDurationSeconds = 3600
	// AWS STS AssumeRole and GetScopedCredentials limit each inline Policy string to 2,048 characters.
	maxInlinePolicyLength = 2048
	// Matches grantval.MaxTargetLength so Validate bounds worst-case grantPolicy size.
	maxTargetLength = 512
)

// IsPermission reports whether p is the AWS permission.
func IsPermission(p string) bool {
	return p == Permission
}

type Config struct {
	Region          string              `yaml:"region,omitempty"`
	AccessKeyID     string              `yaml:"access_key_id,omitempty"`
	SecretAccessKey string              `yaml:"secret_access_key,omitempty"`
	Templates       map[string]Template `yaml:"templates,omitempty"`
}

type Template struct {
	RoleARN            string   `yaml:"role_arn"`
	ExternalID         string   `yaml:"external_id,omitempty"`
	SessionPolicy      string   `yaml:"session_policy"`
	AllowedRegions     []string `yaml:"allowed_regions,omitempty"`
	SourceIPs          []string `yaml:"source_ips,omitempty"`
	SourceIPFromAgent  bool     `yaml:"source_ip_from_agent,omitempty"`
	MaxDurationSeconds int      `yaml:"max_duration_seconds,omitempty"`
	Description        string   `yaml:"description,omitempty"`
}

var roleARN = regexp.MustCompile(`^arn:[a-z0-9-]+:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$`)

func (c Config) Validate() error {
	if (c.AccessKeyID == "") != (c.SecretAccessKey == "") {
		return cfgval.Check("aws.access_key_id and aws.secret_access_key must be configured together", fmt.Errorf("aws: set both access_key_id and secret_access_key or leave both unset"))
	}
	sampleExpiry := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, template := range c.Templates {
		if !templateName.MatchString(name) {
			return cfgval.Check("aws.templates contains an invalid template name", fmt.Errorf("aws: invalid template name %q", name))
		}
		if !roleARN.MatchString(template.RoleARN) {
			return cfgval.Check("aws.templates.*.role_arn must be an IAM role ARN", fmt.Errorf("aws: template %q requires an IAM role ARN", name))
		}
		if template.MaxDurationSeconds != 0 &&
			(template.MaxDurationSeconds < minDurationSeconds || template.MaxDurationSeconds > maxDurationSeconds) {
			return cfgval.Check("aws.templates.*.max_duration_seconds must be between 900 and 3600", fmt.Errorf("aws: template %q max_duration_seconds must be between %d and %d", name, minDurationSeconds, maxDurationSeconds))
		}
		if !strings.HasPrefix(strings.TrimSpace(template.SessionPolicy), "{") || !json.Valid([]byte(template.SessionPolicy)) {
			return cfgval.Check("aws.templates.*.session_policy must be a JSON object", fmt.Errorf("aws: template %q session_policy must be a JSON object", name))
		}
		if len(template.SessionPolicy) > maxInlinePolicyLength {
			return cfgval.Check("aws.templates.*.session_policy exceeds AWS 2048-character inline policy limit", fmt.Errorf("aws: template %q session_policy length %d exceeds AWS limit of %d characters", name, len(template.SessionPolicy), maxInlinePolicyLength))
		}
		sourceIPs, err := canonicalizeSourceIPs(template.SourceIPs)
		if err != nil {
			return cfgval.Check("aws.templates.*.source_ips must contain valid non-duplicate CIDRs without /0 or host bits", fmt.Errorf("aws: template %q source_ips: %w", name, err))
		}
		template.SourceIPs = sourceIPs
		worstTarget := Target{Template: name, Resource: maxResourcePlaceholder(name)}
		if n := len(grantPolicy(template, worstTarget, sampleExpiry, worstCaseIPLock(template))); n > maxInlinePolicyLength {
			return cfgval.Check("aws.templates.* inline grant policy exceeds AWS 2048-character limit", fmt.Errorf("aws: template %q inline grant policy worst-case length %d exceeds AWS limit of %d characters", name, n, maxInlinePolicyLength))
		}
		c.Templates[name] = template
	}
	return nil
}

func parseStrictCIDR(raw string) (netip.Prefix, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", raw)
	}
	p, err := netip.ParsePrefix(raw)
	if err != nil || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return netip.Prefix{}, fmt.Errorf("invalid CIDR %q", raw)
	}
	if p.Bits() == 0 {
		return netip.Prefix{}, fmt.Errorf("CIDR %q must not be /0", raw)
	}
	if p != p.Masked() {
		return netip.Prefix{}, fmt.Errorf("CIDR %q has host bits set (expected %s)", raw, p.Masked())
	}
	return p, nil
}

func canonicalizeSourceIPs(rawList []string) ([]string, error) {
	if len(rawList) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(rawList))
	seen := make(map[string]struct{}, len(rawList))
	for _, raw := range rawList {
		p, err := parseStrictCIDR(raw)
		if err != nil {
			return nil, err
		}
		s := p.String()
		if _, dup := seen[s]; dup {
			return nil, fmt.Errorf("duplicate CIDR %q", s)
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	return out, nil
}

// ParseAgentSourceIP strictly parses a single IPv4 or IPv6 address reported by
// an agent (no CIDR ranges, whitespace, zones, IPv4-mapped IPv6, or unspecified
// addresses).
func ParseAgentSourceIP(raw string) (netip.Addr, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return netip.Addr{}, fmt.Errorf("aws: source_ip must be a single IPv4 or IPv6 address")
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Is4In6() || addr.Zone() != "" || addr.IsUnspecified() {
		return netip.Addr{}, fmt.Errorf("aws: source_ip %q must be a single IPv4 or IPv6 address", raw)
	}
	return addr, nil
}

// IsIPLocked reports whether vended credentials for this template are restricted
// by aws:SourceIp (via operator source_ips, source_ip_from_agent, or both).
func (t Template) IsIPLocked() bool {
	return len(t.SourceIPs) > 0 || t.SourceIPFromAgent
}

// ContainsSourceIP reports whether addr falls within any CIDR in t.SourceIPs.
func (t Template) ContainsSourceIP(addr netip.Addr) bool {
	if !addr.IsValid() || addr.Is4In6() || addr.Zone() != "" {
		return false
	}
	for _, raw := range t.SourceIPs {
		p, err := parseStrictCIDR(raw)
		if err == nil && p.Contains(addr) {
			return true
		}
	}
	return false
}

// ValidateAgentSourceIP validates an optional agent-reported source_ip against
// this template's configuration and returns its canonical IP string (or "" when
// source_ip_from_agent is disabled).
func (t Template) ValidateAgentSourceIP(raw string) (string, error) {
	if !t.SourceIPFromAgent {
		if raw != "" {
			return "", fmt.Errorf("aws: template does not accept agent-reported source_ip")
		}
		return "", nil
	}
	if raw == "" {
		return "", fmt.Errorf("aws: template requires source_ip")
	}
	addr, err := ParseAgentSourceIP(raw)
	if err != nil {
		return "", err
	}
	if len(t.SourceIPs) > 0 && !t.ContainsSourceIP(addr) {
		return "", fmt.Errorf("aws: source_ip %s is outside template allowed source_ips", addr)
	}
	return addr.String(), nil
}

// EffectiveSourceCIDRs resolves the canonical CIDRs to enforce for a vended
// credential under this template and optional grant-bound agent source IP.
func (t Template) EffectiveSourceCIDRs(agentSourceIP string) ([]string, error) {
	if t.SourceIPFromAgent {
		canon, err := t.ValidateAgentSourceIP(agentSourceIP)
		if err != nil {
			return nil, err
		}
		addr, _ := netip.ParseAddr(canon)
		return []string{netip.PrefixFrom(addr, addr.BitLen()).String()}, nil
	}
	if agentSourceIP != "" {
		return nil, fmt.Errorf("aws: unexpected agent source_ip")
	}
	return canonicalizeSourceIPs(t.SourceIPs)
}

func maxResourcePlaceholder(name string) string {
	const prefix = "arn:aws:s3:::"
	avail := maxTargetLength - len(name) - 1
	if avail <= len(prefix) {
		return ""
	}
	return prefix + strings.Repeat("a", avail-len(prefix))
}

func worstCaseIPLock(t Template) []string {
	if t.SourceIPFromAgent {
		if len(t.SourceIPs) == 0 {
			return []string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"}
		}
		for _, raw := range t.SourceIPs {
			if p, err := netip.ParsePrefix(raw); err == nil && p.Addr().Is6() {
				return []string{"ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128"}
			}
		}
		return []string{"255.255.255.255/32"}
	}
	return t.SourceIPs
}

// CatalogTemplates returns the configured template names. The set is never
// nil, so a grant catalog built from a config without templates rejects
// every template.
func CatalogTemplates(c Config) map[string]struct{} {
	set := make(map[string]struct{}, len(c.Templates))
	for name := range c.Templates {
		set[name] = struct{}{}
	}
	return set
}

func (t Template) durationLimit() int {
	if t.MaxDurationSeconds == 0 {
		return minDurationSeconds
	}
	return t.MaxDurationSeconds
}

// TemplateDescription is the public inventory of a role template.
type TemplateDescription struct {
	Name              string   `json:"name"`
	Description       string   `json:"description,omitempty"`
	SourceIPs         []string `json:"source_ips,omitempty"`
	SourceIPFromAgent bool     `json:"source_ip_from_agent,omitempty"`
}

func (c Config) DescribeTemplates() []TemplateDescription {
	names := make([]string, 0, len(c.Templates))
	for name := range c.Templates {
		names = append(names, name)
	}
	slices.Sort(names)
	out := make([]TemplateDescription, 0, len(names))
	for _, name := range names {
		tmpl := c.Templates[name]
		out = append(out, TemplateDescription{
			Name:              name,
			Description:       tmpl.Description,
			SourceIPs:         slices.Clone(tmpl.SourceIPs),
			SourceIPFromAgent: tmpl.SourceIPFromAgent,
		})
	}
	return out
}
