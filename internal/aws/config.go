package aws

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
)

var (
	// ErrSourceIPRequired reports that an AWS template requires an agent-reported source-ip.
	ErrSourceIPRequired = errors.New("aws: template requires source-ip")
	// ErrSourceIPUnexpected reports that an AWS template does not accept an agent-reported source-ip.
	ErrSourceIPUnexpected = errors.New("aws: template does not accept agent-reported source-ip")
	// ErrInlinePolicySize reports that a template's inline policy exceeds AWS STS limits.
	ErrInlinePolicySize = errors.New("aws: inline policy exceeds 2048-character STS limit")
)

const (
	Permission                   = "aws:assume"
	minDurationSeconds     int   = 900
	maxDurationSeconds     int   = 43200
	roleChainingMaxSeconds int   = 3600
	defaultScopeSeconds    int64 = 300
	minScopeSeconds        int64 = 60
	// AWS STS AssumeRole and GetScopedCredentials limit each inline Policy string to 2,048 characters.
	maxInlinePolicyLength = 2048
	// Matches grantval.MaxTargetLength so Validate bounds worst-case grantPolicy size.
	maxTargetLength = 512
)

// IsPermission reports whether p is the AWS permission.
func IsPermission(p string) bool {
	return p == Permission
}

// SourceIPPeer makes standing AWS access bind credentials to the address
// Bxtion sees for the agent's mTLS connection, instead of the public
// address gw detects (aws.source-ip: peer).
const SourceIPPeer = "peer"

type Config struct {
	// SourceIP selects where the source IP of standing AWS access comes
	// from: empty for the address gw reports, or SourceIPPeer.
	SourceIP        string              `yaml:"source-ip,omitempty"`
	Region          string              `yaml:"region,omitempty"`
	STSEndpointURL  string              `yaml:"sts-endpoint-url,omitempty"`
	AccessKeyID     string              `yaml:"access-key-id,omitempty"`
	SecretAccessKey secret.String       `yaml:"secret-access-key,omitempty"`
	Templates       map[string]Template `yaml:"templates,omitempty"`
}

type Template struct {
	RoleARN            string   `yaml:"role-arn"`
	ExternalID         string   `yaml:"external-id,omitempty"`
	SessionPolicy      string   `yaml:"session-policy"`
	AllowedRegions     []string `yaml:"allowed-regions,omitempty"`
	SourceIPs          []string `yaml:"source-ips,omitempty"`
	SourceIPFromAgent  *bool    `yaml:"source-ip-from-agent,omitempty"`
	MaxDurationSeconds int      `yaml:"max-duration-seconds,omitempty"`
	ScopeSeconds       *int64   `yaml:"scope-seconds,omitempty"`
	Description        string   `yaml:"description,omitempty"`
}

var roleARN = regexp.MustCompile(`^arn:[a-z0-9-]+:iam::[0-9]{12}:role/[A-Za-z0-9_+=,.@/-]+$`)

// Validate checks AWS configuration fields and canonicalises each template's
// source-ips slice in place (strict CIDR parsing, public-prefix enforcement,
// deduplication, and deterministic sorting).
//
// Inline policy size checks (2,048 Unicode characters per STS limits) hard-fail
// at load/reload for every IP-locked template (including the default
// source-ip-from-agent: true mode). Templates explicitly setting
// source-ip-from-agent: false without source-ips keep loading and log a warning
// in NewVendor if oversized.
func (c Config) Validate() error {
	if c.SourceIP != "" && c.SourceIP != SourceIPPeer {
		return cfgval.Check("aws.source-ip must be peer or unset", fmt.Errorf("aws: source-ip %q must be %q or unset", c.SourceIP, SourceIPPeer))
	}
	if strings.TrimSpace(c.STSEndpointURL) != "" {
		if err := cfgval.ValidateHTTPSOrigin("aws.sts-endpoint-url", c.STSEndpointURL); err != nil {
			return err
		}
	}
	if (c.AccessKeyID == "") != c.SecretAccessKey.IsEmpty() {
		return cfgval.Check("aws.access-key-id and aws.secret-access-key must be configured together", fmt.Errorf("aws: set both access-key-id and secret-access-key or leave both unset"))
	}
	sampleExpiry := time.Date(2030, 1, 2, 3, 4, 5, 0, time.UTC)
	for name, template := range c.Templates {
		if !templateName.MatchString(name) {
			return cfgval.Check("aws.templates contains an invalid template name", fmt.Errorf("aws: invalid template name %q", name))
		}
		if !roleARN.MatchString(template.RoleARN) {
			return cfgval.Check("aws.templates.*.role-arn must be an IAM role ARN", fmt.Errorf("aws: template %q requires an IAM role ARN", name))
		}
		if template.MaxDurationSeconds != 0 &&
			(template.MaxDurationSeconds < minDurationSeconds || template.MaxDurationSeconds > maxDurationSeconds) {
			requirement := fmt.Sprintf("max-duration-seconds must be between %d and %d", minDurationSeconds, maxDurationSeconds)
			return cfgval.Check("aws.templates.*."+requirement, fmt.Errorf("aws: template %q %s", name, requirement))
		}
		if template.ScopeSeconds != nil && *template.ScopeSeconds < minScopeSeconds {
			requirement := fmt.Sprintf("scope-seconds must be at least %d", minScopeSeconds)
			return cfgval.Check("aws.templates.*."+requirement, fmt.Errorf("aws: template %q %s", name, requirement))
		}
		if !strings.HasPrefix(strings.TrimSpace(template.SessionPolicy), "{") || !json.Valid([]byte(template.SessionPolicy)) {
			return cfgval.Check("aws.templates.*.session-policy must be a JSON object", fmt.Errorf("aws: template %q session-policy must be a JSON object", name))
		}
		sourceIPs, err := CanonicalizeSourceIPs(template.SourceIPs)
		if err != nil {
			return cfgval.Check("aws.templates.*.source-ips must contain valid non-duplicate public CIDRs without /0 or host bits", fmt.Errorf("aws: template %q source-ips: %w", name, err))
		}
		template.SourceIPs = sourceIPs
		if template.IsIPLocked() {
			fixHint := "shorten the policy or set source-ip-from-agent: false"
			if !template.EffectiveSourceIPFromAgent() {
				fixHint = "shorten the policy or reduce source-ips"
			}
			if n := utf8.RuneCountInString(template.SessionPolicy); n > maxInlinePolicyLength {
				// The source-IP lock adds nothing to session-policy itself, so
				// only shortening it helps.
				msg := fmt.Sprintf("aws.templates.%s.session-policy exceeds AWS %d-character inline policy limit; shorten the policy", name, maxInlinePolicyLength)
				return cfgval.Check(msg, fmt.Errorf("aws: template %q session-policy length %d exceeds AWS limit of %d characters (shorten the policy): %w", name, n, maxInlinePolicyLength, ErrInlinePolicySize))
			}
			worstTarget := Target{Template: name, Resource: maxResourcePlaceholder(name)}
			if n := utf8.RuneCountInString(grantPolicy(template, worstTarget, sampleExpiry, worstCaseIPLock(template))); n > maxInlinePolicyLength {
				msg := fmt.Sprintf("aws.templates.%s inline grant policy exceeds AWS %d-character limit; %s", name, maxInlinePolicyLength, fixHint)
				return cfgval.Check(msg, fmt.Errorf("aws: template %q inline grant policy worst-case length %d exceeds AWS limit of %d characters (%s): %w", name, n, maxInlinePolicyLength, fixHint, ErrInlinePolicySize))
			}
		}
		c.Templates[name] = template
	}
	return nil
}

// awsExtraNonPublicPrefixes lists additional IANA non-globally-reachable IPv6
// ranges rejected for AWS source-IP locks (RFC 5180 benchmarking, RFC 9637
// documentation) without changing tokenproxy/netguard behavior.
var awsExtraNonPublicPrefixes = []netip.Prefix{
	netip.MustParsePrefix("2001:2::/48"), // IPv6 Benchmarking (RFC 5180)
	netip.MustParsePrefix("3fff::/20"),   // IPv6 Documentation (RFC 9637)
}

func isAWSPublicIP(addr netip.Addr) bool {
	if !cfgval.IsPublicIP(addr) {
		return false
	}
	for _, bad := range awsExtraNonPublicPrefixes {
		if bad.Contains(addr) {
			return false
		}
	}
	return true
}

func isAWSPublicPrefix(p netip.Prefix) bool {
	if !cfgval.IsPublicPrefix(p) {
		return false
	}
	m := p.Masked()
	for _, bad := range awsExtraNonPublicPrefixes {
		if m.Overlaps(bad) {
			return false
		}
	}
	return true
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
	if !isAWSPublicPrefix(p) {
		return netip.Prefix{}, fmt.Errorf("CIDR %q must contain only public unicast addresses", raw)
	}
	return p, nil
}

// CanonicalizeSourceIPs strictly parses, validates, deduplicates, and sorts a
// slice of public CIDR strings (IPv4 before IPv6, ascending address then prefix
// length). An empty slice normalizes to nil.
func CanonicalizeSourceIPs(rawList []string) ([]string, error) {
	if len(rawList) == 0 {
		return nil, nil
	}
	prefixes := make([]netip.Prefix, 0, len(rawList))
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
		prefixes = append(prefixes, p)
	}
	slices.SortFunc(prefixes, comparePrefix)
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		out[i] = p.String()
	}
	return out, nil
}

func comparePrefix(a, b netip.Prefix) int {
	if a.Addr().Is6() != b.Addr().Is6() {
		if a.Addr().Is6() {
			return 1
		}
		return -1
	}
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return cmp.Compare(a.Bits(), b.Bits())
}

// ParseAgentSourceIP strictly parses a single globally routable public unicast
// IPv4 or IPv6 address reported by an agent (rejecting CIDR ranges, whitespace,
// zones, IPv4-mapped IPv6, and private/loopback/link-local/multicast/unspecified/
// CGNAT/documentation/benchmarking ranges).
func ParseAgentSourceIP(raw string) (netip.Addr, error) {
	if raw == "" || strings.TrimSpace(raw) != raw {
		return netip.Addr{}, fmt.Errorf("aws: source-ip must be a single public IPv4 or IPv6 address")
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil || addr.Is4In6() || addr.Zone() != "" || !isAWSPublicIP(addr) {
		return netip.Addr{}, fmt.Errorf("aws: source-ip %q must be a single public unicast IPv4 or IPv6 address", raw)
	}
	return addr, nil
}

// EffectiveSourceIPFromAgent reports whether requests for this template must
// supply an agent-reported source IP. It defaults to true unless explicitly
// set to false.
func (t Template) EffectiveSourceIPFromAgent() bool {
	return t.SourceIPFromAgent == nil || *t.SourceIPFromAgent
}

// IsIPLocked reports whether vended credentials for this template are restricted
// by aws:SourceIp (via operator source-ips, source-ip-from-agent, or both).
func (t Template) IsIPLocked() bool {
	return len(t.SourceIPs) > 0 || t.EffectiveSourceIPFromAgent()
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

// ValidateAgentSourceIP validates an optional agent-reported source-ip against
// this template's configuration and returns its canonical IP string (or "" when
// source-ip-from-agent is disabled).
func (t Template) ValidateAgentSourceIP(raw string) (string, error) {
	if !t.EffectiveSourceIPFromAgent() {
		if raw != "" {
			return "", ErrSourceIPUnexpected
		}
		return "", nil
	}
	if raw == "" {
		return "", ErrSourceIPRequired
	}
	addr, err := ParseAgentSourceIP(raw)
	if err != nil {
		return "", err
	}
	if len(t.SourceIPs) > 0 && !t.ContainsSourceIP(addr) {
		return "", fmt.Errorf("aws: source-ip %s is outside template allowed source-ips", addr)
	}
	return addr.String(), nil
}

// EffectiveSourceCIDRs resolves the canonical CIDRs to enforce for a vended
// credential under this template and optional grant-bound agent source IP.
func (t Template) EffectiveSourceCIDRs(agentSourceIP string) ([]string, error) {
	if t.EffectiveSourceIPFromAgent() {
		canon, err := t.ValidateAgentSourceIP(agentSourceIP)
		if err != nil {
			return nil, err
		}
		addr, _ := netip.ParseAddr(canon)
		return []string{netip.PrefixFrom(addr, addr.BitLen()).String()}, nil
	}
	if agentSourceIP != "" {
		return nil, ErrSourceIPUnexpected
	}
	return CanonicalizeSourceIPs(t.SourceIPs)
}

// CanonicalSourceIPs returns t.SourceIPs canonicalised and sorted, or a clone
// of t.SourceIPs if parsing fails (for non-validated test structs).
func (t Template) CanonicalSourceIPs() []string {
	if len(t.SourceIPs) == 0 {
		return nil
	}
	if canon, err := CanonicalizeSourceIPs(t.SourceIPs); err == nil {
		return canon
	}
	out := slices.Clone(t.SourceIPs)
	slices.Sort(out)
	return out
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
	if t.EffectiveSourceIPFromAgent() {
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

// scopeDeadline clamps the policy window to the grant deadline before doing
// time arithmetic, so large configured windows do not overflow time.Duration.
func (t Template) scopeDeadline(now, grantDeadline time.Time) time.Time {
	seconds := defaultScopeSeconds
	if t.ScopeSeconds != nil {
		seconds = *t.ScopeSeconds
	}
	if seconds >= grantDeadline.Unix()-now.Unix() {
		return grantDeadline
	}
	return time.Unix(now.Unix()+seconds, 0).UTC()
}

// TemplateDescription is the public inventory of a role template.
type TemplateDescription struct {
	Name              string   `json:"name"`
	Description       string   `json:"description,omitempty"`
	SourceIPs         []string `json:"source_ips,omitempty"`
	SourceIPFromAgent bool     `json:"source_ip_from_agent"`
	// AllowedRegions lists the AWS Regions the template permits (all when empty).
	AllowedRegions []string `json:"allowed_regions,omitempty"`
	// Refused is set when Bxtion policy refuses the agent a request for
	// the template without a resource restriction.
	Refused bool `json:"refused,omitempty"`
	// AllowedTargets lists, sorted, the resource-restricted targets
	// (<template>@<arn>) policy allows the agent when it refuses the
	// template without a restriction.
	AllowedTargets []string `json:"allowed_targets,omitempty"`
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
			SourceIPFromAgent: tmpl.EffectiveSourceIPFromAgent(),
			AllowedRegions:    slices.Clone(tmpl.AllowedRegions),
		})
	}
	return out
}

// CredentialSummaries returns the status page credential row for AWS STS
// configuration when static keys or role templates are configured.
func CredentialSummaries(c Config, loadedAt time.Time) []cfgval.CredentialSummary {
	if strings.TrimSpace(c.AccessKeyID) != "" {
		return []cfgval.CredentialSummary{{Name: "aws_access_key", Type: "aws-access-key", LoadedAt: loadedAt}}
	}
	if len(c.Templates) > 0 {
		return []cfgval.CredentialSummary{{Name: "aws_sts", Type: "aws-credential-chain", LoadedAt: loadedAt}}
	}
	return nil
}
