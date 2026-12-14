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
		base += "\nssh:\n  addr: 100.64.0.10:2222\n  host-key: |\n" + indent(hostKey) + "\n  ca-key: |\n" + indent(caKey) + "\n"
	}
	return []byte(base + "\n" + agentBlock + "\n")
}

func TestAgentConfigAccepted(t *testing.T) {
	cfg, err := ParseStrict(agentConfigYAML(t, `agent:
  https-origin: https://gateway.internal:8443
  ssh-host: gateway.internal
  ssh-port: 2200
  known-hosts-path: /etc/bastion/known_hosts
`, true))
	if err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	want := AgentConfig{
		HTTPSOrigin:    "https://gateway.internal:8443",
		SSHHost:        "gateway.internal",
		SSHPort:        2200,
		KnownHostsPath: "/etc/bastion/known_hosts",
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
	cfg, err := ParseStrict(agentConfigYAML(t, "agent:\n  ssh-host: 192.0.2.10\n", true))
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
		// https-origin must be exactly https://host[:port]
		{"origin with path", "agent:\n  https-origin: https://gw.example/enroll\n", false, "agent.https-origin"},
		{"origin trailing slash", "agent:\n  https-origin: https://gw.example/\n", false, "agent.https-origin"},
		{"origin http", "agent:\n  https-origin: http://gw.example\n", false, "agent.https-origin"},
		{"origin uppercase scheme", "agent:\n  https-origin: HTTPS://gw.example\n", false, "agent.https-origin"},
		{"origin with user info", "agent:\n  https-origin: https://u@gw.example\n", false, "agent.https-origin"},
		{"origin with password", "agent:\n  https-origin: https://u:p@gw.example\n", false, "agent.https-origin"},
		{"origin with query", "agent:\n  https-origin: https://gw.example?x=1\n", false, "agent.https-origin"},
		{"origin empty query delimiter", "agent:\n  https-origin: https://gw.example?\n", false, "agent.https-origin"},
		{"origin with fragment", "agent:\n  https-origin: https://gw.example#x\n", false, "agent.https-origin"},
		{"origin empty fragment delimiter", "agent:\n  https-origin: https://gw.example#\n", false, "agent.https-origin"},
		{"origin empty host", "agent:\n  https-origin: https://:8443\n", false, "agent.https-origin"},
		{"origin no host", "agent:\n  https-origin: https://\n", false, "agent.https-origin"},
		{"origin empty port", "agent:\n  https-origin: \"https://gw.example:\"\n", false, "agent.https-origin"},
		{"origin port zero", "agent:\n  https-origin: https://gw.example:0\n", false, "agent.https-origin"},
		{"origin port too large", "agent:\n  https-origin: https://gw.example:70000\n", false, "agent.https-origin"},
		{"origin port not numeric", "agent:\n  https-origin: https://gw.example:https\n", false, "agent.https-origin"},
		{"origin port with sign", "agent:\n  https-origin: https://gw.example:+443\n", false, "agent.https-origin"},
		{"origin bad host label", "agent:\n  https-origin: https://-gw.example\n", false, "agent.https-origin"},
		{"origin host with underscore", "agent:\n  https-origin: https://gw_x.example\n", false, "agent.https-origin"},
		{"origin unbracketed ipv6", "agent:\n  https-origin: https://2001:db8::1\n", false, "agent.https-origin"},
		{"origin bracketed non-ipv6", "agent:\n  https-origin: https://[gw.example]\n", false, "agent.https-origin"},
		{"origin ipv6 zone", "agent:\n  https-origin: \"https://[fe80::1%25eth0]\"\n", false, "agent.https-origin"},
		{"origin with space", "agent:\n  https-origin: \"https://gw .example\"\n", false, "agent.https-origin"},
		{"origin surrounding space", "agent:\n  https-origin: \" https://gw.example\"\n", false, "agent.https-origin"},
		// ssh-host
		{"ssh host without ssh section", "agent:\n  ssh-host: gw.example\n", false, "agent.ssh-host requires the ssh section"},
		{"ssh host with port", "agent:\n  ssh-host: gw.example:2222\n", true, "agent.ssh-host"},
		{"ssh host with scheme", "agent:\n  ssh-host: ssh://gw.example\n", true, "agent.ssh-host"},
		{"ssh host with space", "agent:\n  ssh-host: \"gw example\"\n", true, "agent.ssh-host"},
		{"ssh host with user", "agent:\n  ssh-host: git@gw.example\n", true, "agent.ssh-host"},
		{"ssh host bad label", "agent:\n  ssh-host: -gw.example\n", true, "agent.ssh-host"},
		// ssh-port
		{"ssh port without host", "agent:\n  ssh-port: 2222\n", true, "agent.ssh-port requires agent.ssh-host"},
		{"ssh port too large", "agent:\n  ssh-host: gw.example\n  ssh-port: 70000\n", true, "agent.ssh-port must be between 1 and 65535"},
		{"ssh port zero", "agent:\n  ssh-host: gw.example\n  ssh-port: 0\n", true, "agent.ssh-port must be a decimal integer"},
		{"ssh port negative", "agent:\n  ssh-host: gw.example\n  ssh-port: -1\n", true, "agent.ssh-port must be a decimal integer"},
		{"ssh port fractional", "agent:\n  ssh-host: gw.example\n  ssh-port: 2222.5\n", true, "agent.ssh-port must be a decimal integer"},
		{"ssh port float form", "agent:\n  ssh-host: gw.example\n  ssh-port: 2222.0\n", true, "agent.ssh-port must be a decimal integer"},
		{"ssh port exponent", "agent:\n  ssh-host: gw.example\n  ssh-port: 1e3\n", true, "agent.ssh-port must be a decimal integer"},
		{"ssh port hex", "agent:\n  ssh-host: gw.example\n  ssh-port: 0x10\n", true, "agent.ssh-port must be a decimal integer"},
		{"ssh port leading zero", "agent:\n  ssh-host: gw.example\n  ssh-port: 022\n", true, "agent.ssh-port must be a decimal integer"},
		{"ssh port string", "agent:\n  ssh-host: gw.example\n  ssh-port: \"2222\"\n", true, "agent.ssh-port must be a decimal integer"},
		// paths
		{"known hosts without ssh section", "agent:\n  known-hosts-path: /etc/bastion/known_hosts\n", false, "agent.known-hosts-path requires the ssh section"},
		{"known hosts relative", "agent:\n  known-hosts-path: .gw/known_hosts\n", true, "agent.known-hosts-path must be a clean absolute path"},
		{"known hosts unclean", "agent:\n  known-hosts-path: /etc/bastion/../known_hosts\n", true, "agent.known-hosts-path must be a clean absolute path"},
		{"known hosts root", "agent:\n  known-hosts-path: /\n", true, "agent.known-hosts-path must be a clean absolute path"},
		{"known hosts ssh token", "agent:\n  known-hosts-path: /home/%u/known_hosts\n", true, "agent.known-hosts-path may only contain"},
		{"known hosts tilde", "agent:\n  known-hosts-path: ~/known_hosts\n", true, "agent.known-hosts-path may only contain"},
		{"unknown field rejected", "agent:\n  secret: x\n", false, "secret"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseStrict(agentConfigYAML(t, tc.block, tc.withSSH))
			if err == nil {
				t.Fatalf("ParseStrict succeeded, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(errCauseText(err), tc.wantErr) {
				t.Fatalf("error = %v (cause: %s), want it to contain %q", err, errCauseText(err), tc.wantErr)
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
		block := "agent:\n  known-hosts-path: '" + strings.ReplaceAll(bad, "'", "''") + "'\n"
		if _, err := ParseStrict(agentConfigYAML(t, block, true)); err == nil || !strings.Contains(errCauseText(err), "agent.known-hosts-path may only contain") {
			t.Errorf("known-hosts-path %q: error = %v (cause: %s), want allowlist rejection", bad, err, errCauseText(err))
		}
	}
	good := "agent:\n  known-hosts-path: /opt/Gateway_CA-2/root.v1+x@host.pem\n"
	if _, err := ParseStrict(agentConfigYAML(t, good, true)); err != nil {
		t.Errorf("safe path rejected: %v", err)
	}
}

func TestAgentConfigOriginForms(t *testing.T) {
	for _, origin := range []string{
		"https://gateway.internal", "https://gateway.internal:8443", "https://GW.Example.COM:1", "https://192.0.2.10:65535",
		"https://[2001:db8::1]", "https://[2001:db8::1]:8443", "https://localhost:8443", "https://gateway.internal.",
	} {
		cfg, err := ParseStrict(agentConfigYAML(t, "agent:\n  https-origin: "+origin+"\n", false))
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
	_, err := ParseStrict(agentConfigYAML(t, "agent:\n  https-origin: https://a.example\n  https-origin: https://b.example\n", false))
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("error = %v, want duplicate key", err)
	}
}

func TestAgentConfigIPv6Host(t *testing.T) {
	if _, err := ParseStrict(agentConfigYAML(t, "agent:\n  ssh-host: 2001:db8::1\n", true)); err != nil {
		t.Fatalf("IPv6 ssh-host rejected: %v", err)
	}
	if _, err := ParseStrict(agentConfigYAML(t, "agent:\n  ssh-host: \"fe80::1%eth0\"\n", true)); err == nil {
		t.Fatal("IPv6 zone accepted")
	}
}

// An explicit null (or empty value) is not the same as an omitted key: it must
// not silently fall back to a default such as the ssh.addr port.
func TestAgentConfigRejectsExplicitNull(t *testing.T) {
	for _, field := range []string{"https-origin", "ssh-host", "ssh-port", "known-hosts-path"} {
		for _, value := range []string{"null", "~", "Null", ""} {
			block := "agent:\n  ssh-host: gw.example\n  " + field + ": " + value + "\n"
			if field == "ssh-host" {
				block = "agent:\n  " + field + ": " + value + "\n"
			}
			_, err := ParseStrict(agentConfigYAML(t, block, true))
			if err == nil || !strings.Contains(err.Error(), "agent."+field+" must not be null or empty") {
				t.Errorf("agent.%s: %q: error = %v, want explicit-null rejection", field, value, err)
			}
		}
	}
	// An empty agent section and an omitted ssh-port still work.
	for _, block := range []string{"agent:\n  https-origin: https://gw.example\n", "agent: {}\n"} {
		if _, err := ParseStrict(agentConfigYAML(t, block, true)); err != nil {
			t.Errorf("block %q rejected: %v", block, err)
		}
	}
}
