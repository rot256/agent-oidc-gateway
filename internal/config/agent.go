package config

import (
	"fmt"
	"net"
	"net/netip"
	"path"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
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
	// to the port of ssh.addr when SSHHost is set.
	SSHPort int `yaml:"ssh_port,omitempty"`
	// KnownHostsPath is the absolute path, on the agent machine, of the
	// known_hosts file that pins the gateway's SSH host key. It requires the
	// ssh section.
	KnownHostsPath string `yaml:"known_hosts_path,omitempty"`
	// CACertPath is the absolute path, on the agent machine, of the CA
	// certificate PEM that signs the gateway's agent listener certificate.
	CACertPath string `yaml:"ca_cert_path,omitempty"`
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
		return a.SSHPort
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

// validateAgentPath requires an absolute, clean, slash-separated path with no
// whitespace or control characters, because agents copy it into SSH and TLS
// client configuration.
func validateAgentPath(field, p string) error {
	if p == "" {
		return nil
	}
	if !path.IsAbs(p) || path.Clean(p) != p || p == "/" {
		return fmt.Errorf("config: %s must be a clean absolute path (got %q)", field, p)
	}
	for _, r := range p {
		if unicode.IsSpace(r) || unicode.IsControl(r) || r == '"' || r == '\'' || r == '\\' {
			return fmt.Errorf("config: %s must not contain whitespace, control characters, quotes or backslashes (got %q)", field, p)
		}
	}
	return nil
}

// Validate checks the agent section against the rest of the configuration;
// sshConfigured reports whether the ssh section is present.
func (a AgentConfig) Validate(sshConfigured bool) error {
	if a.HTTPSOrigin != "" {
		if a.HTTPSOrigin != strings.TrimSpace(a.HTTPSOrigin) {
			return fmt.Errorf("config: agent.https_origin must not have surrounding whitespace (got %q)", a.HTTPSOrigin)
		}
		if strings.HasSuffix(a.HTTPSOrigin, "/") {
			return fmt.Errorf("config: agent.https_origin must be an exact https://host[:port] origin without a trailing slash (got %q)", a.HTTPSOrigin)
		}
		if err := cfgval.ValidateHTTPSOrigin("agent.https_origin", a.HTTPSOrigin); err != nil {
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
