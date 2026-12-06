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
		// https_origin must be exactly https://host[:port]
		{"origin with path", "agent:\n  https_origin: https://gw.example/mcp\n", false, "agent.https_origin"},
		{"origin trailing slash", "agent:\n  https_origin: https://gw.example/\n", false, "agent.https_origin"},
		{"origin http", "agent:\n  https_origin: http://gw.example\n", false, "agent.https_origin"},
		{"origin uppercase scheme", "agent:\n  https_origin: HTTPS://gw.example\n", false, "agent.https_origin"},
		{"origin with user info", "agent:\n  https_origin: https://u@gw.example\n", false, "agent.https_origin"},
		{"origin with password", "agent:\n  https_origin: https://u:p@gw.example\n", false, "agent.https_origin"},
		{"origin with query", "agent:\n  https_origin: https://gw.example?x=1\n", false, "agent.https_origin"},
		{"origin empty query delimiter", "agent:\n  https_origin: https://gw.example?\n", false, "agent.https_origin"},
		{"origin with fragment", "agent:\n  https_origin: https://gw.example#x\n", false, "agent.https_origin"},
		{"origin empty fragment delimiter", "agent:\n  https_origin: https://gw.example#\n", false, "agent.https_origin"},
		{"origin empty host", "agent:\n  https_origin: https://:8443\n", false, "agent.https_origin"},
		{"origin no host", "agent:\n  https_origin: https://\n", false, "agent.https_origin"},
		{"origin empty port", "agent:\n  https_origin: \"https://gw.example:\"\n", false, "agent.https_origin"},
		{"origin port zero", "agent:\n  https_origin: https://gw.example:0\n", false, "agent.https_origin"},
		{"origin port too large", "agent:\n  https_origin: https://gw.example:70000\n", false, "agent.https_origin"},
		{"origin port not numeric", "agent:\n  https_origin: https://gw.example:https\n", false, "agent.https_origin"},
		{"origin port with sign", "agent:\n  https_origin: https://gw.example:+443\n", false, "agent.https_origin"},
		{"origin bad host label", "agent:\n  https_origin: https://-gw.example\n", false, "agent.https_origin"},
		{"origin host with underscore", "agent:\n  https_origin: https://gw_x.example\n", false, "agent.https_origin"},
		{"origin unbracketed ipv6", "agent:\n  https_origin: https://2001:db8::1\n", false, "agent.https_origin"},
		{"origin bracketed non-ipv6", "agent:\n  https_origin: https://[gw.example]\n", false, "agent.https_origin"},
		{"origin ipv6 zone", "agent:\n  https_origin: \"https://[fe80::1%25eth0]\"\n", false, "agent.https_origin"},
		{"origin with space", "agent:\n  https_origin: \"https://gw .example\"\n", false, "agent.https_origin"},
		{"origin surrounding space", "agent:\n  https_origin: \" https://gw.example\"\n", false, "agent.https_origin"},
		// ssh_host
		{"ssh host without ssh section", "agent:\n  ssh_host: gw.example\n", false, "agent.ssh_host requires the ssh section"},
		{"ssh host with port", "agent:\n  ssh_host: gw.example:2222\n", true, "agent.ssh_host"},
		{"ssh host with scheme", "agent:\n  ssh_host: ssh://gw.example\n", true, "agent.ssh_host"},
		{"ssh host with space", "agent:\n  ssh_host: \"gw example\"\n", true, "agent.ssh_host"},
		{"ssh host with user", "agent:\n  ssh_host: git@gw.example\n", true, "agent.ssh_host"},
		{"ssh host bad label", "agent:\n  ssh_host: -gw.example\n", true, "agent.ssh_host"},
		// ssh_port
		{"ssh port without host", "agent:\n  ssh_port: 2222\n", true, "agent.ssh_port requires agent.ssh_host"},
		{"ssh port too large", "agent:\n  ssh_host: gw.example\n  ssh_port: 70000\n", true, "agent.ssh_port must be between 1 and 65535"},
		{"ssh port zero", "agent:\n  ssh_host: gw.example\n  ssh_port: 0\n", true, "agent.ssh_port must be a decimal integer"},
		{"ssh port negative", "agent:\n  ssh_host: gw.example\n  ssh_port: -1\n", true, "agent.ssh_port must be a decimal integer"},
		{"ssh port fractional", "agent:\n  ssh_host: gw.example\n  ssh_port: 2222.5\n", true, "agent.ssh_port must be a decimal integer"},
		{"ssh port float form", "agent:\n  ssh_host: gw.example\n  ssh_port: 2222.0\n", true, "agent.ssh_port must be a decimal integer"},
		{"ssh port exponent", "agent:\n  ssh_host: gw.example\n  ssh_port: 1e3\n", true, "agent.ssh_port must be a decimal integer"},
		{"ssh port hex", "agent:\n  ssh_host: gw.example\n  ssh_port: 0x10\n", true, "agent.ssh_port must be a decimal integer"},
		{"ssh port leading zero", "agent:\n  ssh_host: gw.example\n  ssh_port: 022\n", true, "agent.ssh_port must be a decimal integer"},
		{"ssh port string", "agent:\n  ssh_host: gw.example\n  ssh_port: \"2222\"\n", true, "agent.ssh_port must be a decimal integer"},
		// paths
		{"known hosts without ssh section", "agent:\n  known_hosts_path: /etc/gateway/known_hosts\n", false, "agent.known_hosts_path requires the ssh section"},
		{"known hosts relative", "agent:\n  known_hosts_path: .gw/known_hosts\n", true, "agent.known_hosts_path must be a clean absolute path"},
		{"known hosts unclean", "agent:\n  known_hosts_path: /etc/gateway/../known_hosts\n", true, "agent.known_hosts_path must be a clean absolute path"},
		{"known hosts root", "agent:\n  known_hosts_path: /\n", true, "agent.known_hosts_path must be a clean absolute path"},
		{"known hosts ssh token", "agent:\n  known_hosts_path: /home/%u/known_hosts\n", true, "agent.known_hosts_path may only contain"},
		{"known hosts tilde", "agent:\n  known_hosts_path: ~/known_hosts\n", true, "agent.known_hosts_path may only contain"},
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

func TestAgentConfigRejectsUnsafePathCharacters(t *testing.T) {
	for _, bad := range []string{
		"/etc/my ca.crt", "/etc/ca;crt", "/etc/$(id)/ca.crt", "/etc/`id`/ca.crt", "/etc/ca&backup.pem", "/etc/a|b",
		"/etc/*.crt", "/etc/ca?.crt", "/etc/\"ca.crt", "/etc/'ca.crt", "/etc/ca\\.crt", "/etc/ca<x>", "/etc/(x)", "/etc/{x}",
		"/etc/[x]", "/etc/ca!", "/etc/ca#", "/etc/ca%u", "/etc/ca=x", "/etc/ca,x", "/etc/ca:x", "/etc/\u00e9.crt",
	} {
		block := "agent:\n  ca_cert_path: '" + strings.ReplaceAll(bad, "'", "''") + "'\n"
		if _, err := ParseStrict(agentConfigYAML(t, block, false)); err == nil || !strings.Contains(err.Error(), "agent.ca_cert_path may only contain") {
			t.Errorf("ca_cert_path %q: error = %v, want allowlist rejection", bad, err)
		}
	}
	good := "agent:\n  ca_cert_path: /opt/Gateway_CA-2/root.v1+x@host.pem\n"
	if _, err := ParseStrict(agentConfigYAML(t, good, false)); err != nil {
		t.Errorf("safe path rejected: %v", err)
	}
}

func TestAgentConfigOriginForms(t *testing.T) {
	for _, origin := range []string{
		"https://gateway.internal", "https://gateway.internal:8443", "https://GW.Example.COM:1", "https://192.0.2.10:65535",
		"https://[2001:db8::1]", "https://[2001:db8::1]:8443", "https://localhost:8443", "https://gateway.internal.",
	} {
		cfg, err := ParseStrict(agentConfigYAML(t, "agent:\n  https_origin: "+origin+"\n", false))
		if err != nil {
			t.Errorf("origin %q rejected: %v", origin, err)
			continue
		}
		if cfg.Agent.HTTPSOrigin != origin {
			t.Errorf("origin %q was altered to %q", origin, cfg.Agent.HTTPSOrigin)
		}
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

// An explicit null (or empty value) is not the same as an omitted key: it must
// not silently fall back to a default such as the ssh.addr port.
func TestAgentConfigRejectsExplicitNull(t *testing.T) {
	for _, field := range []string{"https_origin", "ssh_host", "ssh_port", "known_hosts_path", "ca_cert_path"} {
		for _, value := range []string{"null", "~", "Null", ""} {
			block := "agent:\n  ssh_host: gw.example\n  " + field + ": " + value + "\n"
			if field == "ssh_host" {
				block = "agent:\n  " + field + ": " + value + "\n"
			}
			_, err := ParseStrict(agentConfigYAML(t, block, true))
			if err == nil || !strings.Contains(err.Error(), "agent."+field+" must not be null or empty") {
				t.Errorf("agent.%s: %q: error = %v, want explicit-null rejection", field, value, err)
			}
		}
	}
	// An empty agent section and an omitted ssh_port still work.
	for _, block := range []string{"agent:\n  https_origin: https://gw.example\n", "agent: {}\n"} {
		if _, err := ParseStrict(agentConfigYAML(t, block, true)); err != nil {
			t.Errorf("block %q rejected: %v", block, err)
		}
	}
}
