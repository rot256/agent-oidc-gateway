package config

import (
	"strings"
	"testing"
)

func agentConfigYAML(t *testing.T, agentBlock string, withSSH bool) []byte {
	t.Helper()
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	if withSSH {
		hostKey, _ := testSSHPrivateKeyPEM(t)
		caKey, _ := testSSHPrivateKeyPEM(t)
		indent := func(s string) string {
			lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
			for i := range lines {
				lines[i] = "    " + lines[i]
			}
			return strings.Join(lines, "\n")
		}
		base += "\nssh:\n  addr: 100.64.0.10:2222\n  host_key: |\n" + indent(hostKey) + "\n  ca_key: |\n" + indent(caKey) + "\n"
	}
	return []byte(base + "\n" + agentBlock + "\n")
}

func TestAgentConfigAccepted(t *testing.T) {
	cfg, err := ParseStrict(agentConfigYAML(t, `agent:
  https_origin: https://gateway.internal:8443
  ssh_host: gateway.internal
  ssh_port: 2200
  known_hosts_path: /etc/gateway/known_hosts
  ca_cert_path: /etc/gateway/ca.crt
`, true))
	if err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	want := AgentConfig{
		HTTPSOrigin:    "https://gateway.internal:8443",
		SSHHost:        "gateway.internal",
		SSHPort:        2200,
		KnownHostsPath: "/etc/gateway/known_hosts",
		CACertPath:     "/etc/gateway/ca.crt",
	}
	if cfg.Agent != want {
		t.Fatalf("agent = %+v, want %+v", cfg.Agent, want)
	}
	if got := cfg.Agent.EffectiveSSHPort(cfg.SSH.Addr); got != 2200 {
		t.Fatalf("EffectiveSSHPort = %d, want 2200", got)
	}
}

func TestAgentConfigOmittedIsZero(t *testing.T) {
	cfg, err := ParseStrict(agentConfigYAML(t, "", false))
	if err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	if !cfg.Agent.IsZero() {
		t.Fatalf("agent = %+v, want zero", cfg.Agent)
	}
}

func TestAgentConfigSSHPortDefaultsToListenerPort(t *testing.T) {
	cfg, err := ParseStrict(agentConfigYAML(t, "agent:\n  ssh_host: 192.0.2.10\n", true))
	if err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	if got := cfg.Agent.EffectiveSSHPort(cfg.SSH.Addr); got != 2222 {
		t.Fatalf("EffectiveSSHPort = %d, want 2222 from ssh.addr", got)
	}
	if got := (AgentConfig{}).EffectiveSSHPort(cfg.SSH.Addr); got != 0 {
		t.Fatalf("EffectiveSSHPort without host = %d, want 0", got)
	}
}

func TestAgentConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		block   string
		withSSH bool
		wantErr string
	}{
		{"origin with path", "agent:\n  https_origin: https://gw.example/mcp\n", false, "agent.https_origin"},
		{"origin trailing slash", "agent:\n  https_origin: https://gw.example/\n", false, "agent.https_origin"},
		{"origin http", "agent:\n  https_origin: http://gw.example\n", false, "agent.https_origin"},
		{"origin with user info", "agent:\n  https_origin: https://u@gw.example\n", false, "agent.https_origin"},
		{"origin with query", "agent:\n  https_origin: https://gw.example?x=1\n", false, "agent.https_origin"},
		{"ssh host without ssh section", "agent:\n  ssh_host: gw.example\n", false, "agent.ssh_host requires the ssh section"},
		{"ssh host with port", "agent:\n  ssh_host: gw.example:2222\n", true, "agent.ssh_host"},
		{"ssh host with scheme", "agent:\n  ssh_host: ssh://gw.example\n", true, "agent.ssh_host"},
		{"ssh host with space", "agent:\n  ssh_host: \"gw example\"\n", true, "agent.ssh_host"},
		{"ssh host with user", "agent:\n  ssh_host: git@gw.example\n", true, "agent.ssh_host"},
		{"ssh host bad label", "agent:\n  ssh_host: -gw.example\n", true, "agent.ssh_host"},
		{"ssh port without host", "agent:\n  ssh_port: 2222\n", true, "agent.ssh_port requires agent.ssh_host"},
		{"ssh port too large", "agent:\n  ssh_host: gw.example\n  ssh_port: 70000\n", true, "agent.ssh_port must be between 1 and 65535"},
		{"ssh port negative", "agent:\n  ssh_host: gw.example\n  ssh_port: -1\n", true, "agent.ssh_port must be between 1 and 65535"},
		{"known hosts without ssh section", "agent:\n  known_hosts_path: /etc/gateway/known_hosts\n", false, "agent.known_hosts_path requires the ssh section"},
		{"known hosts relative", "agent:\n  known_hosts_path: .gw/known_hosts\n", true, "agent.known_hosts_path must be a clean absolute path"},
		{"known hosts unclean", "agent:\n  known_hosts_path: /etc/gateway/../known_hosts\n", true, "agent.known_hosts_path must be a clean absolute path"},
		{"known hosts root", "agent:\n  known_hosts_path: /\n", true, "agent.known_hosts_path must be a clean absolute path"},
		{"ca path with space", "agent:\n  ca_cert_path: \"/etc/gateway/my ca.crt\"\n", false, "agent.ca_cert_path must not contain"},
		{"ca path with quote", "agent:\n  ca_cert_path: '/etc/gateway/\"ca.crt'\n", false, "agent.ca_cert_path must not contain"},
		{"ca path relative", "agent:\n  ca_cert_path: ca.crt\n", false, "agent.ca_cert_path must be a clean absolute path"},
		{"unknown field rejected", "agent:\n  secret: x\n", false, "secret"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseStrict(agentConfigYAML(t, tc.block, tc.withSSH))
			if err == nil {
				t.Fatalf("ParseStrict succeeded, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tc.wantErr)
			}
		})
	}
}

func TestAgentConfigDuplicateKeyRejected(t *testing.T) {
	_, err := ParseStrict(agentConfigYAML(t, "agent:\n  ca_cert_path: /a.crt\n  ca_cert_path: /b.crt\n", false))
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("error = %v, want duplicate key", err)
	}
}

func TestAgentConfigIPv6Host(t *testing.T) {
	if _, err := ParseStrict(agentConfigYAML(t, "agent:\n  ssh_host: 2001:db8::1\n", true)); err != nil {
		t.Fatalf("IPv6 ssh_host rejected: %v", err)
	}
	if _, err := ParseStrict(agentConfigYAML(t, "agent:\n  ssh_host: \"fe80::1%eth0\"\n", true)); err == nil {
		t.Fatal("IPv6 zone accepted")
	}
}
