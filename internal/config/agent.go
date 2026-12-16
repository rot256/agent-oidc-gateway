package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// AgentConfig holds optional connection facts that capabilities() reports to
// agents. They describe how the agent machine reaches Baxter, which can
// differ from the listener bind addresses (NAT, DNS names, proxies), so the
// operator sets them explicitly. None of them is a secret, and none is needed
// for Baxter to run.
type AgentConfig struct {
	// HTTPSOrigin is the canonical https://host[:port] origin for enrollment.
	HTTPSOrigin string `yaml:"https-origin,omitempty"`
}

var decimalPort = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)

// IsZero reports whether no agent connection fact is configured.
func (a AgentConfig) IsZero() bool {
	return a == AgentConfig{}
}

var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// validateAgentHost accepts a DNS name or an IP address without port, scheme,
// brackets, user information or whitespace.
func validateAgentHost(field, host string) error {
	if host != strings.TrimSpace(host) || host == "" {
		return fmt.Errorf("config: %s must be a host name or IP address without surrounding whitespace", field)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return fmt.Errorf("config: %s must not include an IPv6 zone", field)
		}
		return nil
	}
	name := strings.TrimSuffix(host, ".")
	if len(name) == 0 || len(name) > 253 {
		return fmt.Errorf("config: %s must be a valid host name or IP address", field)
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return fmt.Errorf("config: %s must be a valid host name or IP address without port or scheme", field)
		}
	}
	return nil
}

// validateAgentOrigin requires exactly "https://" + host[:port]: a lowercase
// scheme, a valid host name, IPv4 address or bracketed IPv6 address, an
// optional port from 1 to 65535, and nothing else (no user information, path,
// query, fragment, empty delimiter or trailing slash). capabilities() appends
// paths to it, so anything else would produce a broken URL.
func validateAgentOrigin(field, raw string) error {
	bad := func() error {
		return fmt.Errorf("config: %s must be exactly https://host[:port] with a valid host and optional port 1-65535, and no user information, path, query, fragment or trailing slash", field)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || raw != "https://"+u.Host || strings.HasSuffix(u.Host, ":") {
		return bad()
	}
	if err := validateAgentHost(field, u.Hostname()); err != nil {
		return bad()
	}
	if port := u.Port(); port != "" {
		if !decimalPort.MatchString(port) {
			return bad()
		}
		if n, _ := strconv.Atoi(port); n > 65535 {
			return bad()
		}
	}
	// A bracketed form is only valid for IPv6, and a bare IPv6 address needs brackets.
	if strings.HasPrefix(u.Host, "[") != strings.Contains(u.Hostname(), ":") {
		return bad()
	}
	return nil
}

// Validate checks the optional origin advertised to enrolled clients.
func (a AgentConfig) Validate() error {
	if a.HTTPSOrigin == "" {
		return nil
	}
	return validateAgentOrigin("agent.https-origin", a.HTTPSOrigin)
}
