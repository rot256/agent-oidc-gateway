package auditlog

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/logscrub"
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
	if want := []string{pairs[0], "github:write acme/infra@" + redacted}; !reflect.DeepEqual(event.Pairs, want) {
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
	want := []string{pairs[0], "github:write example/repo@agent/" + redacted}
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

func TestAuditLog_RedactsEverySharedSecretPrefix(t *testing.T) {
	if len(logscrub.SecretPrefixes) == 0 {
		t.Fatal("logscrub.SecretPrefixes is empty")
	}
	for _, prefix := range logscrub.SecretPrefixes {
		t.Run(prefix, func(t *testing.T) {
			var buf bytes.Buffer
			log := New(&buf, 10)
			const suffix = "1A2B3C4D5E6F"
			secret := prefix + suffix

			log.Info("event"+secret,
				"plain", "Bearer "+secret,
				"after_letter", "abc"+secret,
				"after_digit", "123"+secret,
				"nested", map[string]string{
					"val":             secret,
					"letter_val":      "abc" + secret,
					"digit_val":       "9" + secret,
					"key-" + secret:   "hidden",
					"keyabc" + secret: "hidden-letter",
					"key9" + secret:   "hidden-digit",
					"safe":            "ok",
				},
			)

			out := buf.String()
			if strings.Contains(out, secret) || strings.Contains(out, suffix) || strings.Contains(out, "hidden") {
				t.Fatalf("prefix %q leaked in JSON output: %s", prefix, out)
			}
			tail := log.Tail()
			if len(tail) != 1 {
				t.Fatalf("tail len = %d, want 1", len(tail))
			}
			if tail[0].Message != redacted {
				t.Fatalf("tail message = %q, want %q", tail[0].Message, redacted)
			}
			for _, a := range tail[0].Attrs {
				if strings.Contains(a.Key, secret) || strings.Contains(a.Value, secret) ||
					strings.Contains(a.Value, suffix) || strings.Contains(a.Value, "hidden") {
					t.Fatalf("prefix %q leaked in tail attr %+v", prefix, a)
				}
			}

			if stem, ok := strings.CutSuffix(prefix, "_"); ok {
				for _, enc := range []string{"%5F", "%5f"} {
					buf.Reset()
					encLog := New(&buf, 4)
					encoded := stem + enc + suffix
					encLog.Info("encoded", "letter", "abc"+encoded, "digit", "9"+encoded)
					if strings.Contains(buf.String(), suffix) || strings.Contains(buf.String(), encoded) {
						t.Fatalf("encoded prefix %q leaked in JSON output: %s", encoded, buf.String())
					}
					for _, a := range encLog.Tail()[0].Attrs {
						if a.Value != redacted {
							t.Fatalf("encoded prefix %q leaked in tail attr %+v", encoded, a)
						}
					}
				}
			}
		})
	}
}

type recordingSink struct {
	entries []Entry
}

func (s *recordingSink) Record(e Entry) {
	s.entries = append(s.entries, e)
}

func TestAuditLog_AttachSinkReplaysInitialAndDeduplicatesKey(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 4)
	if log.Capacity() != 4 {
		t.Fatalf("Capacity() = %d, want 4", log.Capacity())
	}
	log.Info("early_1", "k", "v1")
	log.Info("early_2", "k", "v2")

	type sinkKey struct{}
	calls := 0
	initFn := func(initial []Entry, capacity int) Sink {
		calls++
		if capacity != 4 {
			t.Errorf("init capacity = %d, want 4", capacity)
		}
		s := &recordingSink{entries: append([]Entry(nil), initial...)}
		return s
	}

	s1 := log.AttachSink(sinkKey{}, initFn).(*recordingSink)
	s2 := log.AttachSink(sinkKey{}, initFn).(*recordingSink)
	if s1 != s2 || calls != 1 {
		t.Fatalf("AttachSink did not deduplicate key: calls=%d s1=%p s2=%p", calls, s1, s2)
	}

	for i := range 6 {
		log.Info("live", "idx", i)
	}
	if len(s1.entries) != 8 {
		t.Fatalf("sink recorded %d entries, want 8", len(s1.entries))
	}
	if s1.entries[0].Message != "early_1" || s1.entries[1].Message != "early_2" || s1.entries[7].Message != "live" {
		t.Fatalf("unexpected sink sequence: %+v", s1.entries)
	}
}

func TestAuditLog_ClientRingKeyPreservesDistinctPreScrubClients(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)

	// Both client names are valid per agentpki.ValidClientName and both contain
	// the "ghs_" secret prefix, so display scrubbing replaces both with [REDACTED].
	log.Info("identity_authority_started", "session", "s1", "client", "boroughs_east")
	log.Info("identity_authority_started", "session", "s2", "client", "boroughs_west")
	log.Slog().With("client", "boroughs_east").Info("with_attr_event")
	log.Info("empty_client", "client", "")
	log.Info("invalid_whitespace_client", "client", "bad client")

	out := buf.String()
	if strings.Contains(out, "boroughs_east") || strings.Contains(out, "boroughs_west") {
		t.Fatalf("secret-matching client name leaked to JSON output: %s", out)
	}

	tail := log.Tail()
	if len(tail) != 5 {
		t.Fatalf("tail len = %d, want 5", len(tail))
	}
	for _, idx := range []int{0, 1, 2} {
		if tail[idx].ClientKey == "" {
			t.Fatalf("entry %d ClientKey is empty", idx)
		}
		if strings.Contains(tail[idx].ClientKey, "boroughs") {
			t.Fatalf("entry %d ClientKey %q retained raw name", idx, tail[idx].ClientKey)
		}
		foundRedacted := false
		for _, a := range tail[idx].Attrs {
			if a.Key == "client" && a.Value == redacted {
				foundRedacted = true
			}
		}
		if !foundRedacted {
			t.Fatalf("entry %d client attr was not display-redacted: %+v", idx, tail[idx].Attrs)
		}
	}
	if tail[0].ClientKey == tail[1].ClientKey {
		t.Fatalf("distinct clients collided on ClientKey %q", tail[0].ClientKey)
	}
	if tail[0].ClientKey != tail[2].ClientKey {
		t.Fatalf("WithAttrs ClientKey %q != direct ClientKey %q", tail[2].ClientKey, tail[0].ClientKey)
	}
	if tail[3].ClientKey != "" || tail[4].ClientKey != "" {
		t.Fatalf("invalid client names produced non-empty ClientKey: %q, %q", tail[3].ClientKey, tail[4].ClientKey)
	}
}

func TestAuditLog_ScrubsStringSliceSubstringsPreservingContext(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)

	const (
		ghpSecret = "ghp_ABCDEFGH12345678"
		gwcSecret = "gwc_0123456789abcdef0123456789abcdef0123456"
		ageSecret = "AGE-SECRET-KEY-1ABCDEF123456"
	)
	refs := []string{
		"refs/heads/agent/alice-00000000/" + ghpSecret + ":111111111111->222222222222",
		"refs/heads/agent/alice-00000000/ghp%5FABCDEFGH12345678:333333333333->444444444444",
		"refs/heads/agent/alice-00000000/" + ghpSecret + "...#deadbeef:555555555555->666666666666",
		"refs/heads/agent/alice-00000000/" + gwcSecret + "/" + ageSecret + ":777777777777->888888888888",
		"refs/heads/agent/alice-00000000/clean:999999999999->aaaaaaaaaaaa",
	}
	origRefs := append([]string(nil), refs...)

	// Scalar strings, map values, structs, and sensitive-key slices must still
	// redact the entire value when a secret is embedded in a longer string.
	log.Info("git_op",
		"refs", refs,
		"embedded_scalar", "prefix "+ghpSecret+" suffix",
		"embedded_struct", struct {
			Note string `json:"note"`
		}{Note: "before " + gwcSecret + " after"},
		"tokens", []string{"refs/heads/agent/alice/clean"},
	)

	if !reflect.DeepEqual(refs, origRefs) {
		t.Fatal("scrubbing mutated caller's refs slice")
	}

	out := buf.String()
	for _, secret := range []string{ghpSecret, gwcSecret, ageSecret, "ABCDEFGH12345678", "ghp_", "gwc_", "AGE-SECRET-KEY-"} {
		if strings.Contains(out, secret) {
			t.Fatalf("secret fragment %q leaked to JSON log output: %s", secret, out)
		}
	}

	var event struct {
		Refs           []string `json:"refs"`
		EmbeddedScalar string   `json:"embedded_scalar"`
		EmbeddedStruct struct {
			Note string `json:"note"`
		} `json:"embedded_struct"`
		Tokens string `json:"tokens"`
	}
	if err := json.Unmarshal(buf.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	wantRefs := []string{
		"refs/heads/agent/alice-00000000/[REDACTED]:111111111111->222222222222",
		"refs/heads/agent/alice-00000000/[REDACTED]:333333333333->444444444444",
		"refs/heads/agent/alice-00000000/[REDACTED]...#deadbeef:555555555555->666666666666",
		"refs/heads/agent/alice-00000000/[REDACTED]/[REDACTED]:777777777777->888888888888",
		"refs/heads/agent/alice-00000000/clean:999999999999->aaaaaaaaaaaa",
	}
	if !reflect.DeepEqual(event.Refs, wantRefs) {
		t.Fatalf("logged refs =\n  %#v\nwant:\n  %#v", event.Refs, wantRefs)
	}
	if event.EmbeddedScalar != redacted {
		t.Fatalf("embedded_scalar = %q, want %q", event.EmbeddedScalar, redacted)
	}
	if event.EmbeddedStruct.Note != redacted {
		t.Fatalf("embedded_struct.note = %q, want %q", event.EmbeddedStruct.Note, redacted)
	}
	if event.Tokens != redacted {
		t.Fatalf("sensitive key slice tokens = %q, want %q", event.Tokens, redacted)
	}

	tail := log.Tail()
	if len(tail) != 1 {
		t.Fatalf("tail len = %d, want 1", len(tail))
	}
	wantTailRefs := "[" + strings.Join(wantRefs, " ") + "]"
	for _, a := range tail[0].Attrs {
		switch a.Key {
		case "refs":
			if a.Value != wantTailRefs {
				t.Fatalf("tail refs = %q, want %q", a.Value, wantTailRefs)
			}
		case "embedded_scalar", "tokens":
			if a.Value != redacted {
				t.Fatalf("tail %s = %q, want %q", a.Key, a.Value, redacted)
			}
		}
	}

	// Every shared secret prefix embedded in a []string ref update must be
	// scrubbed while keeping the surrounding ref path and old->new OIDs.
	for _, prefix := range logscrub.SecretPrefixes {
		t.Run(prefix, func(t *testing.T) {
			var pbuf bytes.Buffer
			plog := New(&pbuf, 4)
			const suffix = "1A2B3C4D5E6F"
			secret := prefix + suffix
			plog.Info("git_op",
				"refs", []string{"refs/heads/agent/alice/" + secret + ":000000000000->111111111111"},
				"scalar", "before "+secret+" after",
			)
			if strings.Contains(pbuf.String(), secret) || strings.Contains(pbuf.String(), suffix) {
				t.Fatalf("prefix %q leaked in JSON output: %s", prefix, pbuf.String())
			}
			var rec struct {
				Refs   []string `json:"refs"`
				Scalar string   `json:"scalar"`
			}
			if err := json.Unmarshal(pbuf.Bytes(), &rec); err != nil {
				t.Fatal(err)
			}
			want := []string{"refs/heads/agent/alice/[REDACTED]:000000000000->111111111111"}
			if !reflect.DeepEqual(rec.Refs, want) {
				t.Fatalf("refs = %v, want %v", rec.Refs, want)
			}
			if rec.Scalar != redacted {
				t.Fatalf("scalar = %q, want %q", rec.Scalar, redacted)
			}
		})
	}
}
