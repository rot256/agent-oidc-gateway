package auditlog

import (
	"bytes"
	"strings"
	"testing"
)

func TestAuditLog_RedactsClientTokenInBothSinks(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)

	const clientTok = "gwc_secret_client_bearer_0123456789"
	log.Warn("request_failed",
		"path", "/mcp?bearer="+clientTok,
		"cmd", "curl -H 'Authorization: Bearer "+clientTok+"'",
		"plain", clientTok,
	)

	out := buf.String()
	if strings.Contains(out, clientTok) || strings.Contains(out, "gwc_") {
		t.Fatalf("client token leaked to JSON log output: %s", out)
	}

	tail := log.Tail()
	if len(tail) != 1 {
		t.Fatalf("tail len = %d, want 1", len(tail))
	}
	for _, a := range tail[0].Attrs {
		if a.Value != "[REDACTED]" {
			t.Errorf("tail attr %s = %q, want [REDACTED]", a.Key, a.Value)
		}
	}
}

func TestAuditLog_RedactsSecretsAndKeepsRollingTail(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 3)

	log.Info("event_1", "session_key", "gws_supersecretkey", "client_secret", "shh")
	log.Info("event_2", "note", "AGE-SECRET-KEY-1ABCDEF")
	log.Info("event_3", "repo", "acme/infra", "secret_name", "example-api")
	log.Info("event_4", "repo", "acme/other", "secret_name", "Bearer gwt_shouldredact")

	out := buf.String()
	for _, secret := range []string{"gws_supersecretkey", "shh", "AGE-SECRET-KEY-1ABCDEF", "gwt_shouldredact"} {
		if strings.Contains(out, secret) {
			t.Errorf("secret %q leaked to JSON log output: %s", secret, out)
		}
	}
	if !strings.Contains(out, `"secret_name":"example-api"`) {
		t.Errorf("expected secret_name=example-api in JSON log output: %s", out)
	}

	tail := log.Tail()
	if len(tail) != 3 {
		t.Fatalf("tail len = %d, want 3", len(tail))
	}
	if tail[0].Message != "event_2" || tail[1].Message != "event_3" || tail[2].Message != "event_4" {
		t.Errorf("unexpected rolling tail order: %+v", tail)
	}
	for _, a := range tail[0].Attrs {
		if strings.Contains(a.Value, "AGE-SECRET-KEY-") {
			t.Errorf("secret leaked into rolling tail: %+v", a)
		}
	}
}
