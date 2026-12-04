package auditlog

import (
	"bytes"
	"strings"
	"testing"
)

func TestAuditLog_RedactsSecretsAndKeepsRollingTail(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 3)

	log.Info("event_1", "session_key", "gws_supersecretkey", "client_secret", "shh")
	log.Info("event_2", "note", "AGE-SECRET-KEY-1ABCDEF")
	log.Info("event_3", "repo", "rot256/infra")
	log.Info("event_4", "repo", "rot256/other")

	out := buf.String()
	for _, secret := range []string{"gws_supersecretkey", "shh", "AGE-SECRET-KEY-1ABCDEF"} {
		if strings.Contains(out, secret) {
			t.Errorf("secret %q leaked to JSON log output: %s", secret, out)
		}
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
