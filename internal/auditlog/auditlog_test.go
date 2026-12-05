package auditlog

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"reflect"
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

func TestAuditLog_RedactsNestedAttributesInBothSinks(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)
	const sessionKey = "gws_example"
	const bearer = "ghp_example"
	pairs := []string{"github:read acme/infra", "github:write acme/infra@" + sessionKey}
	log.Slog().With("pairs", pairs).Info("request_created",
		slog.Group("details", slog.Any("payload", []struct {
			Values map[string]string `json:"values"`
		}{{Values: map[string]string{"header": "Bearer " + bearer, "secret_name": "example-api", "password": "unprefixed-value"}}})),
	)
	if pairs[1] != "github:write acme/infra@"+sessionKey {
		t.Fatal("scrubbing mutated the caller's slice")
	}

	var event struct {
		Pairs   []string
		Details struct {
			Payload []struct{ Values map[string]string }
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if want := []string{pairs[0], redacted}; !reflect.DeepEqual(event.Pairs, want) {
		t.Errorf("logged pairs = %v, want %v", event.Pairs, want)
	}
	if want := map[string]string{"header": redacted, "secret_name": "example-api", "password": redacted}; len(event.Details.Payload) != 1 || !reflect.DeepEqual(event.Details.Payload[0].Values, want) {
		t.Errorf("logged payload = %v, want values %v", event.Details.Payload, want)
	}

	tail := log.Tail()
	if len(tail) != 1 || len(tail[0].Attrs) != 2 {
		t.Fatalf("unexpected tail: %+v", tail)
	}
	for _, secret := range []string{sessionKey, bearer, "unprefixed-value"} {
		if strings.Contains(buf.String(), secret) {
			t.Errorf("credential %q appeared in JSON output", secret)
		}
		for _, attr := range tail[0].Attrs {
			if strings.Contains(attr.Value, secret) {
				t.Errorf("credential %q appeared in tail attribute %q", secret, attr.Key)
			}
		}
	}
	for _, attr := range tail[0].Attrs {
		if !strings.Contains(attr.Value, redacted) {
			t.Errorf("tail attribute %q has no redaction: %s", attr.Key, attr.Value)
		}
	}
}

type brokenAuditValue struct{}

func (brokenAuditValue) MarshalJSON() ([]byte, error) {
	panic("gws_example")
}

func TestAuditLog_RedactsPanickingAttributeInBothSinks(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 1)
	log.Info("event", "detail", brokenAuditValue{})
	if !strings.Contains(buf.String(), `"detail":"[REDACTED]"`) {
		t.Errorf("unexpected JSON output: %s", buf.String())
	}
	if got := log.Tail()[0].Attrs[0].Value; got != redacted {
		t.Errorf("tail attribute = %q, want %q", got, redacted)
	}
}
