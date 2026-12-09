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

	const clientTok = "gwc_0123456789abcdefghijklmnopqrstuvwxyzABCDEF_"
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

	ageKey := "AGE-SECRET-KEY-1" + strings.Repeat("Q", 58)
	fwdTok := "gwd_" + strings.Repeat("d", 43)
	log.Info("event_1", "bootstrap_token", "gwc_supersecretkey", "client_secret", "shh")
	log.Info("event_2", "note", ageKey)
	log.Info("event_3", "repo", "acme/infra", "secret_name", "example-api")
	log.Info("event_4", "repo", "acme/other", "secret_name", "Bearer "+fwdTok)

	out := buf.String()
	for _, secret := range []string{"gwc_supersecretkey", "shh", ageKey, fwdTok} {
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
	const bootstrapToken = "gwc_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
	const bearer = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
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
	const gwdKey = "gwd_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
	const gwcGroup = "gwc_0123456789abcdefghijklmnopqrstuvwxyzABCDEFG"
	log.Slog().
		With("event_id", "safe-event").
		WithGroup("outer").
		With("details", map[string]string{
			"prefix-" + gwdKey: "hidden-map-value",
			"safe_key":         "visible-map-value",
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
	log.Slog().WithGroup(gwcGroup).Info("group", "field", "hidden-group-value")
	if strings.Contains(buf.String(), gwcGroup) || strings.Contains(buf.String(), "hidden-group-value") ||
		len(log.Tail()[1].Attrs) != 0 {
		t.Fatal("credential-shaped group name was retained")
	}
}

func TestAuditLog_ScrubsRecordPairList(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)
	const ghpTok = "ghp_0123456789abcdefghijklmnopqrstuvwxyz"
	pairs := []string{"github:read example/repo", "github:write example/repo@agent/" + ghpTok}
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
	if pairs[1] != "github:write example/repo@agent/"+ghpTok {
		t.Error("scrubbing changed the caller's pair list")
	}
}

func testTokenForPrefix(prefix string) (secret, suffix string) {
	switch prefix {
	case "gwc_", "gwd_":
		suffix = strings.Repeat("a", 41) + "-_"
	case "gwh_":
		suffix = strings.Repeat("b", 58) + "-_"
	case "cfat_", "cfut_", "cfoat_", "cfk_":
		suffix = strings.Repeat("c", 40) + "01234567"
	case "ghp_", "gho_", "ghu_", "ghr_":
		suffix = "0123456789abcdefghijklmnopqrstuvwxyz"
	case "ghs_":
		suffix = "1234567_eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	case "github_pat_":
		suffix = strings.Repeat("A", 22) + "_" + strings.Repeat("b", 59)
	case "AGE-SECRET-KEY-":
		suffix = "1" + strings.Repeat("Q", 58)
	default:
		panic("unexpected prefix: " + prefix)
	}
	return prefix + suffix, suffix
}

func isGHShortPrefix(prefix string) bool {
	return len(prefix) == 4 && strings.HasPrefix(prefix, "gh") && strings.HasSuffix(prefix, "_")
}

func TestAuditLog_RedactsEverySharedSecretPrefix(t *testing.T) {
	if len(logscrub.SecretPrefixes) == 0 {
		t.Fatal("logscrub.SecretPrefixes is empty")
	}
	for _, prefix := range logscrub.SecretPrefixes {
		t.Run(prefix, func(t *testing.T) {
			var buf bytes.Buffer
			log := New(&buf, 10)
			secret, suffix := testTokenForPrefix(prefix)

			nested := map[string]string{
				"val":           secret,
				"key-" + secret: "hidden",
				"safe":          "ok",
			}
			args := []any{
				"plain", "Bearer " + secret,
				"var_val", "var_" + secret,
				"nested", nested,
			}
			msg := "event:" + secret
			if !isGHShortPrefix(prefix) {
				msg = "event" + secret
				args = append(args, "after_letter", "abc"+secret, "after_digit", "123"+secret)
				nested["letter_val"] = "abc" + secret
				nested["digit_val"] = "9" + secret
				nested["keyabc"+secret] = "hidden-letter"
				nested["key9"+secret] = "hidden-digit"
			}
			log.Info(msg, args...)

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
					encoded := stem + enc + strings.ReplaceAll(suffix, "_", enc)
					if isGHShortPrefix(prefix) {
						encLog.Info("encoded", "url", "url=/"+encoded, "var", "var_"+encoded)
					} else {
						encLog.Info("encoded", "letter", "abc"+encoded, "digit", "9"+encoded)
					}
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

	// Both client names are valid per agentpki.ValidClientName and both embed a
	// token-shaped ghs_ credential, so display scrubbing replaces both with [REDACTED].
	const (
		clientEast = "ghs_0123456789abcdefghijklmnopqrstuvwxyz-east"
		clientWest = "ghs_0123456789abcdefghijklmnopqrstuvwxyz-west"
	)
	log.Info("identity_authority_started", "session", "s1", "client", clientEast)
	log.Info("identity_authority_started", "session", "s2", "client", clientWest)
	log.Slog().With("client", clientEast).Info("with_attr_event")
	log.Info("empty_client", "client", "")
	log.Info("invalid_whitespace_client", "client", "bad client")

	out := buf.String()
	if strings.Contains(out, clientEast) || strings.Contains(out, clientWest) {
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
		if strings.Contains(tail[idx].ClientKey, "ghs_") {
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

func TestAuditLog_DoesNotRedactBenignNamesContainingPrefixes(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)
	log.Info("git_op",
		"client", "boroughs_east",
		"repo", "octo/highs_and_lows",
		"refs", []string{
			"refs/heads/agent/highs_and_lows",
			"refs/heads/agent/fix-laughs_counter",
			"refs/heads/laughs_0123456789abcdef0123456789abcdef01234567",
		},
	)
	out := buf.String()
	for _, want := range []string{
		"boroughs_east",
		"octo/highs_and_lows",
		"refs/heads/agent/highs_and_lows",
		"refs/heads/agent/fix-laughs_counter",
		"refs/heads/laughs_0123456789abcdef0123456789abcdef01234567",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("benign value %q was unexpectedly redacted in %s", want, out)
		}
	}
	if strings.Contains(out, redacted) {
		t.Fatalf("unexpected redaction in %s", out)
	}
}

func TestAuditLog_RedactsStructuredGatewayCredentials(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)

	const (
		jwt    = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
		awsSec = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
	)
	log.Warn("leaked",
		"jwt", jwt,
		"hdr", "Authorization: Bearer opaque-secret-token-99",
		"json_hdr", `{"Authorization":"Bearer abcdef0123456789"}`,
		"map_hdr", "map[Authorization:[Bearer abcdef0123456789]]",
		"tok_hdr", "Authorization: token 0123456789abcdef0123456789abcdef01234567",
		"basic", "Authorization: Basic dXNlcjpwYXNz",
		"aws", "AKIAIOSFODNN7EXAMPLE:"+awsSec,
		"url", "https://alice:s3cr3tPass@github.com/octo/repo.git",
		"url_at", "https://user:p@ssw0rd@host",
		"safe_url", "ssh://git@github.com/octo/repo.git",
		"safe_url_kv", "url=https://example.com:8080,owner=bob@example.com",
		"safe_hdr", "Authorization: Bearer {}",
		"safe_hdr_prose", "authorization: bearer authentication is required",
		"safe_akia", "AKIAIOSFODNN7EXAMPLE",
	)

	var rec map[string]any
	if err := json.Unmarshal(buf.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"jwt", "hdr", "json_hdr", "map_hdr", "tok_hdr", "basic", "aws", "url", "url_at"} {
		if rec[k] != redacted {
			t.Errorf("attr %q = %v, want %q", k, rec[k], redacted)
		}
	}
	if rec["safe_url"] != "ssh://git@github.com/octo/repo.git" ||
		rec["safe_url_kv"] != "url=https://example.com:8080,owner=bob@example.com" ||
		rec["safe_hdr"] != "Authorization: Bearer {}" ||
		rec["safe_hdr_prose"] != "authorization: bearer authentication is required" ||
		rec["safe_akia"] != "AKIAIOSFODNN7EXAMPLE" {
		t.Errorf("safe attributes were unexpectedly modified: %v", rec)
	}
}
