package config

import (
	"strings"
	"testing"
)

func agentConfigYAML(t *testing.T, agentBlock string) []byte {
	t.Helper()
	ghKey, _ := testSSHPrivateKeyPEM(t)
	signKey, _ := testSSHPrivateKeyPEM(t)
	base := string(sampleConfigYAML(t, ghKey, signKey))
	return []byte(base + "\n" + agentBlock + "\n")
}

func TestAgentConfigOmittedIsZero(t *testing.T) {
	cfg, err := ParseStrict(agentConfigYAML(t, ""))
	if err != nil {
		t.Fatalf("ParseStrict: %v", err)
	}
	if !cfg.Agent.IsZero() {
		t.Fatalf("agent = %+v, want zero", cfg.Agent)
	}
}

func TestAgentConfigValidation(t *testing.T) {
	tests := []struct {
		name    string
		block   string
		wantErr string
	}{
		// https-origin must be exactly https://host[:port]
		{"origin with path", "agent:\n  https-origin: https://gw.example/enroll\n", "agent.https-origin"},
		{"origin trailing slash", "agent:\n  https-origin: https://gw.example/\n", "agent.https-origin"},
		{"origin http", "agent:\n  https-origin: http://gw.example\n", "agent.https-origin"},
		{"origin uppercase scheme", "agent:\n  https-origin: HTTPS://gw.example\n", "agent.https-origin"},
		{"origin with user info", "agent:\n  https-origin: https://u@gw.example\n", "agent.https-origin"},
		{"origin with password", "agent:\n  https-origin: https://u:p@gw.example\n", "agent.https-origin"},
		{"origin with query", "agent:\n  https-origin: https://gw.example?x=1\n", "agent.https-origin"},
		{"origin empty query delimiter", "agent:\n  https-origin: https://gw.example?\n", "agent.https-origin"},
		{"origin with fragment", "agent:\n  https-origin: https://gw.example#x\n", "agent.https-origin"},
		{"origin empty fragment delimiter", "agent:\n  https-origin: https://gw.example#\n", "agent.https-origin"},
		{"origin empty host", "agent:\n  https-origin: https://:8443\n", "agent.https-origin"},
		{"origin no host", "agent:\n  https-origin: https://\n", "agent.https-origin"},
		{"origin empty port", "agent:\n  https-origin: \"https://gw.example:\"\n", "agent.https-origin"},
		{"origin port zero", "agent:\n  https-origin: https://gw.example:0\n", "agent.https-origin"},
		{"origin port too large", "agent:\n  https-origin: https://gw.example:70000\n", "agent.https-origin"},
		{"origin port not numeric", "agent:\n  https-origin: https://gw.example:https\n", "agent.https-origin"},
		{"origin port with sign", "agent:\n  https-origin: https://gw.example:+443\n", "agent.https-origin"},
		{"origin bad host label", "agent:\n  https-origin: https://-gw.example\n", "agent.https-origin"},
		{"origin host with underscore", "agent:\n  https-origin: https://gw_x.example\n", "agent.https-origin"},
		{"origin unbracketed ipv6", "agent:\n  https-origin: https://2001:db8::1\n", "agent.https-origin"},
		{"origin bracketed non-ipv6", "agent:\n  https-origin: https://[gw.example]\n", "agent.https-origin"},
		{"origin ipv6 zone", "agent:\n  https-origin: \"https://[fe80::1%25eth0]\"\n", "agent.https-origin"},
		{"origin with space", "agent:\n  https-origin: \"https://gw .example\"\n", "agent.https-origin"},
		{"origin surrounding space", "agent:\n  https-origin: \" https://gw.example\"\n", "agent.https-origin"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := ParseStrict(agentConfigYAML(t, tc.block))
			if err == nil {
				t.Fatalf("ParseStrict succeeded, want error containing %q", tc.wantErr)
			}
			if !strings.Contains(errCauseText(err), tc.wantErr) {
				t.Fatalf("error = %v (cause: %s), want it to contain %q", err, errCauseText(err), tc.wantErr)
			}
		})
	}
}

func TestAgentConfigOriginForms(t *testing.T) {
	for _, origin := range []string{
		"https://gateway.internal", "https://gateway.internal:8443", "https://GW.Example.COM:1", "https://192.0.2.10:65535",
		"https://[2001:db8::1]", "https://[2001:db8::1]:8443", "https://localhost:8443", "https://gateway.internal.",
	} {
		cfg, err := ParseStrict(agentConfigYAML(t, "agent:\n  https-origin: "+origin+"\n"))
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
	_, err := ParseStrict(agentConfigYAML(t, "agent:\n  https-origin: https://a.example\n  https-origin: https://b.example\n"))
	if err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("error = %v, want duplicate key", err)
	}
}

func TestAgentConfigRejectsExplicitNull(t *testing.T) {
	for _, value := range []string{"null", "~", "Null", ""} {
		block := "agent:\n  https-origin: " + value + "\n"
		_, err := ParseStrict(agentConfigYAML(t, block))
		if err == nil || !strings.Contains(err.Error(), "agent.https-origin must not be null or empty") {
			t.Errorf("https-origin %q: error = %v, want explicit-null rejection", value, err)
		}
	}
}
