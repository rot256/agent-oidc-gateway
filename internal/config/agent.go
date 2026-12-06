package config

import (
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

// AgentConfig holds optional connection facts that capabilities() reports to
// agents. They describe how the agent machine reaches the gateway, which can
// differ from the listener bind addresses (NAT, DNS names, proxies), so the
// operator sets them explicitly. None of them is a secret, and none is needed
// for the gateway to run.
type AgentConfig struct {
	// HTTPSOrigin is the https://host[:port] origin agents use for /mcp,
	// /fwd/..., /hcloud/..., /hetzner/... and /aws/creds/<template>.
	HTTPSOrigin string `yaml:"https_origin,omitempty"`
	// SSHHost is the host name or IP address agents use for the direct SSH
	// listener. It requires the ssh section.
	SSHHost string `yaml:"ssh_host,omitempty"`
	// SSHPort is the port agents use for the direct SSH listener. It defaults
	// to the port of ssh.addr when SSHHost is set. Only a literal decimal
	// integer from 1 to 65535 is accepted.
	SSHPort AgentPort `yaml:"ssh_port,omitempty"`
	// KnownHostsPath is the absolute path, on the agent machine, of the
	// known_hosts file that pins the gateway's SSH host key. It requires the
	// ssh section.
	KnownHostsPath string `yaml:"known_hosts_path,omitempty"`
	// CACertPath is the absolute path, on the agent machine, of the CA
	// certificate PEM that signs the gateway's agent listener certificate.
	CACertPath string `yaml:"ca_cert_path,omitempty"`
}

// AgentPort is a TCP port from the configuration. Zero means "not set"; the
// YAML decoder only accepts a plain decimal integer from 1 to 65535, so values
// such as 0, 2222.5, 1e3 and 0x10 are errors rather than silently truncated.
type AgentPort int

var decimalPort = regexp.MustCompile(`^[1-9][0-9]{0,4}$`)

// UnmarshalYAML implements yaml.Unmarshaler.
func (p *AgentPort) UnmarshalYAML(value *yaml.Node) error {
	if value.Kind != yaml.ScalarNode || value.Tag != "!!int" || !decimalPort.MatchString(value.Value) {
		return fmt.Errorf("config: agent.ssh_port must be a decimal integer between 1 and 65535 (got %q)", value.Value)
	}
	n, _ := strconv.Atoi(value.Value)
	if n > 65535 {
		return fmt.Errorf("config: agent.ssh_port must be between 1 and 65535 (got %d)", n)
	}
	*p = AgentPort(n)
	return nil
}

// IsZero reports whether no agent connection fact is configured.
func (a AgentConfig) IsZero() bool {
	return a == AgentConfig{}
}

// EffectiveSSHPort returns agent.ssh_port, or the port of sshAddr (the
// ssh.addr bind address) when agent.ssh_host is set and ssh_port is omitted.
// It returns 0 when there is no SSH host or no usable port.
func (a AgentConfig) EffectiveSSHPort(sshAddr string) int {
	if a.SSHHost == "" {
		return 0
	}
	if a.SSHPort != 0 {
		return int(a.SSHPort)
	}
	_, p, err := net.SplitHostPort(strings.TrimSpace(sshAddr))
	if err != nil {
		return 0
	}
	n, err := strconv.Atoi(p)
	if err != nil || n < 1 || n > 65535 {
		return 0
	}
	return n
}

var dnsLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// validateAgentHost accepts a DNS name or an IP address without port, scheme,
// brackets, user information or whitespace.
func validateAgentHost(field, host string) error {
	if host != strings.TrimSpace(host) || host == "" {
		return fmt.Errorf("config: %s must be a host name or IP address without surrounding whitespace (got %q)", field, host)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return fmt.Errorf("config: %s must not include an IPv6 zone (got %q)", field, host)
		}
		return nil
	}
	name := strings.TrimSuffix(host, ".")
	if len(name) == 0 || len(name) > 253 {
		return fmt.Errorf("config: %s must be a valid host name or IP address (got %q)", field, host)
	}
	for _, label := range strings.Split(name, ".") {
		if !dnsLabel.MatchString(label) {
			return fmt.Errorf("config: %s must be a valid host name or IP address without port or scheme (got %q)", field, host)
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
		return fmt.Errorf("config: %s must be exactly https://host[:port] with a valid host and optional port 1-65535, and no user information, path, query, fragment or trailing slash (got %q)", field, raw)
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

// safeAgentPath is the character allowlist for paths agents paste into shell
// commands and ssh_config: no whitespace, quotes, backslashes, shell
// metacharacters (such as $ ` ; & | * ? < > ( ) { } [ ] ! # ~) or the %
// tokens OpenSSH expands.
var safeAgentPath = regexp.MustCompile(`^[A-Za-z0-9._/+@-]+$`)

// validateAgentPath requires an absolute, clean, slash-separated path made
// only of the characters letters, digits and . _ / + @ -.
func validateAgentPath(field, p string) error {
	if p == "" {
		return nil
	}
	if !safeAgentPath.MatchString(p) {
		return fmt.Errorf("config: %s may only contain letters, digits and the characters . _ / + @ - (got %q)", field, p)
	}
	if !path.IsAbs(p) || path.Clean(p) != p || p == "/" {
		return fmt.Errorf("config: %s must be a clean absolute path (got %q)", field, p)
	}
	return nil
}

// Validate checks the agent section against the rest of the configuration;
// sshConfigured reports whether the ssh section is present.
func (a AgentConfig) Validate(sshConfigured bool) error {
	if a.HTTPSOrigin != "" {
		if err := validateAgentOrigin("agent.https_origin", a.HTTPSOrigin); err != nil {
			return err
		}
	}
	if a.SSHHost != "" {
		if !sshConfigured {
			return fmt.Errorf("config: agent.ssh_host requires the ssh section")
		}
		if err := validateAgentHost("agent.ssh_host", a.SSHHost); err != nil {
			return err
		}
	}
	if a.SSHPort != 0 {
		if a.SSHHost == "" {
			return fmt.Errorf("config: agent.ssh_port requires agent.ssh_host")
		}
		if a.SSHPort < 1 || a.SSHPort > 65535 {
			return fmt.Errorf("config: agent.ssh_port must be between 1 and 65535 (got %d)", a.SSHPort)
		}
	}
	if a.KnownHostsPath != "" && !sshConfigured {
		return fmt.Errorf("config: agent.known_hosts_path requires the ssh section")
	}
	if err := validateAgentPath("agent.known_hosts_path", a.KnownHostsPath); err != nil {
		return err
	}
	return validateAgentPath("agent.ca_cert_path", a.CACertPath)
}
