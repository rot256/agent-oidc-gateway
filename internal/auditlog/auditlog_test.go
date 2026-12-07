package auditlog

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"reflect"
	"strings"
	"testing"
)

func TestAuditLog_RedactsGatewayBearersInBothSinks(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)

	const clientTok = "gwc_secret_client_bearer_0123456789"
	const derivedTok = "gwd_0123456789abcdefghijklmnopqrstuvwxyzABCDEF-"
	const hcloudTok = "gwh_0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUV-_"
	log.Warn("request_failed",
		"path", "/gw/v1/enroll?bearer="+clientTok,
		"cmd", "curl -H 'Authorization: Bearer "+clientTok+"'",
		"plain", clientTok,
		"fwd", derivedTok,
		"hcloud", hcloudTok,
	)

	out := buf.String()
	for _, tok := range []string{clientTok, derivedTok, hcloudTok, "gwc_", "gwd_", "gwh_"} {
		if strings.Contains(out, tok) {
			t.Fatalf("token %q leaked to JSON log output: %s", tok, out)
		}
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

	log.Info("event_1", "bootstrap_token", "gwc_supersecretkey", "client_secret", "shh")
	log.Info("event_2", "note", "AGE-SECRET-KEY-1ABCDEF")
	log.Info("event_3", "repo", "acme/infra", "secret_name", "example-api")
	log.Info("event_4", "repo", "acme/other", "secret_name", "Bearer gwd_shouldredact")

	out := buf.String()
	for _, secret := range []string{"gwc_supersecretkey", "shh", "AGE-SECRET-KEY-1ABCDEF", "gwd_shouldredact"} {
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
	const bootstrapToken = "gwc_example"
	const bearer = "ghp_example"
	pairs := []string{"github:read acme/infra", "github:write acme/infra@" + bootstrapToken}
	log.Slog().With("pairs", pairs).Info("request_created",
		slog.Group("details", slog.Any("payload", []struct {
			Values map[string]string `json:"values"`
		}{{Values: map[string]string{"header": "Bearer " + bearer, "secret_name": "example-api", "password": "unprefixed-value"}}})),
	)
	if pairs[1] != "github:write acme/infra@"+bootstrapToken {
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
	for _, secret := range []string{bootstrapToken, bearer, "unprefixed-value"} {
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
	panic("gwc_example")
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

func TestAuditLog_RedactsKeysAndGroupPaths(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)
	log.Slog().
		With("event_id", "safe-event").
		WithGroup("outer").
		With("details", map[string]string{
			"prefix-gwd_fixture": "hidden-map-value",
			"safe_key":           "visible-map-value",
		}).
		WithGroup("authorization").
		With("scheme", "hidden-attached-value").
		WithGroup("nested").
		Info("request_created", "header", "hidden-record-value")

	var entry struct {
		EventID string `json:"event_id"`
		Outer   struct {
			Authorization string
			Details       map[string]string
		}
	}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.EventID != "safe-event" || entry.Outer.Authorization != redacted ||
		!reflect.DeepEqual(entry.Outer.Details, map[string]string{"safe_key": "visible-map-value"}) {
		t.Fatalf("unexpected JSON output: %s", buf.String())
	}
	want := []Attr{
		{Key: "event_id", Value: "safe-event"},
		{Key: "outer.details", Value: "map[safe_key:visible-map-value]"},
		{Key: "outer.authorization", Value: redacted},
	}
	tail := log.Tail()
	if len(tail) != 1 || !reflect.DeepEqual(tail[0].Attrs, want) {
		t.Fatalf("unexpected tail: %+v", tail)
	}

	buf.Reset()
	log.Slog().WithGroup("gwc_fixture").Info("group", "field", "hidden-group-value")
	if strings.Contains(buf.String(), "gwc_fixture") || strings.Contains(buf.String(), "hidden-group-value") ||
		len(log.Tail()[1].Attrs) != 0 {
		t.Fatal("credential-shaped group name was retained")
	}
}

func TestAuditLog_ScrubsRecordPairList(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)
	pairs := []string{"github:read example/repo", "github:write example/repo@agent/ghp_fixture"}
	log.Info("request_created", "pairs", pairs)

	var event struct{ Pairs []string }
	if err := json.Unmarshal(buf.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	want := []string{pairs[0], redacted}
	if !reflect.DeepEqual(event.Pairs, want) {
		t.Errorf("logged pairs = %v, want %v", event.Pairs, want)
	}
	if got := log.Tail()[0].Attrs[0].Value; got != "["+strings.Join(want, " ")+"]" {
		t.Errorf("tail pairs = %q", got)
	}
	if pairs[1] != "github:write example/repo@agent/ghp_fixture" {
		t.Error("scrubbing changed the caller's pair list")
	}
}
