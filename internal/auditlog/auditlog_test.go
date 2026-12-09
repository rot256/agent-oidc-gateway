package auditlog

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestAuditLog_WritesJSONAndKeepsRollingTail(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 3)

	log.Info("event_1", "repo", "acme/one")
	log.Info("event_2", "repo", "acme/two")
	log.Info("event_3", "repo", "acme/infra", "secret_name", "example-api")
	log.Info("event_4", "repo", "acme/other", "pairs", []string{"github:read acme/other"})

	out := buf.String()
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
	if got := tail[2].Attrs[1].Value; got != "[github:read acme/other]" {
		t.Errorf("tail pairs = %q", got)
	}
}

func TestAuditLog_WithAttrsAndWithGroup(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)
	log.Slog().
		With("event_id", "ev-1").
		WithGroup("outer").
		With("k", "v").
		Info("request_created", "extra", "ok")

	var entry struct {
		EventID string `json:"event_id"`
		Outer   struct {
			K     string `json:"k"`
			Extra string `json:"extra"`
		} `json:"outer"`
	}
	if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
		t.Fatal(err)
	}
	if entry.EventID != "ev-1" || entry.Outer.K != "v" || entry.Outer.Extra != "ok" {
		t.Fatalf("unexpected JSON output: %s", buf.String())
	}
	want := []Attr{
		{Key: "event_id", Value: "ev-1"},
		{Key: "outer.k", Value: "v"},
		{Key: "outer.extra", Value: "ok"},
	}
	tail := log.Tail()
	if len(tail) != 1 || !reflect.DeepEqual(tail[0].Attrs, want) {
		t.Fatalf("unexpected tail: %+v", tail)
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

func TestAuditLog_ClientRingKeyTracksValidClients(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)

	const (
		clientEast = "boroughs_east"
		clientWest = "boroughs_west"
	)
	log.Info("identity_authority_started", "session", "s1", "client", clientEast)
	log.Info("identity_authority_started", "session", "s2", "client", clientWest)
	log.Slog().With("client", clientEast).Info("with_attr_event")
	log.Info("empty_client", "client", "")
	log.Info("invalid_whitespace_client", "client", "bad client")

	tail := log.Tail()
	if len(tail) != 5 {
		t.Fatalf("tail len = %d, want 5", len(tail))
	}
	for _, idx := range []int{0, 1, 2} {
		if tail[idx].ClientKey == "" {
			t.Fatalf("entry %d ClientKey is empty", idx)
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

func TestHTTPServerErrorLoggerClassifiesAndSkipsRingForTLS(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 5)
	errLog := log.HTTPServerErrorLogger("status")

	log.Info("important_event", "k", "v")

	const canary = "raw-secret-canary-4242"
	cases := []struct {
		raw      string
		wantKind HTTPServerErrorKind
		inRing   bool
	}{
		{"http: TLS handshake error from 1.2.3.4: " + canary, HTTPServerErrorTLSHandshake, false},
		{"TLS handshake error from 1.2.3.4: " + canary, HTTPServerErrorTLSHandshake, false},
		{"http: Accept error: " + canary, HTTPServerErrorAccept, true},
		{"http: superfluous response.WriteHeader call from " + canary, HTTPServerErrorSuperfluousWriteHeader, true},
		{"http: panic serving 1.2.3.4: " + canary, HTTPServerErrorPanic, true},
		{"http: unexpected something " + canary, HTTPServerErrorOther, true},
	}

	// Flood TLS handshake noise well beyond ring capacity (5) first.
	for range 20 {
		errLog.Print("http: TLS handshake error from 10.0.0.1: " + canary)
	}
	if tail := log.Tail(); len(tail) != 1 || tail[0].Message != "important_event" {
		t.Fatalf("TLS handshake noise evicted or entered ring: %+v", tail)
	}

	for _, tc := range cases {
		buf.Reset()
		beforeLen := len(log.Tail())
		errLog.Print(tc.raw)

		out := buf.String()
		if strings.Contains(out, canary) {
			t.Fatalf("ErrorLog leaked raw message for %q: %s", tc.wantKind, out)
		}
		var entry struct {
			Msg    string `json:"msg"`
			Server string `json:"server"`
			Kind   string `json:"kind"`
		}
		if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
			t.Fatalf("unmarshal log JSON for %q: %v (%s)", tc.raw, err, out)
		}
		if entry.Msg != "http_server_error" || entry.Server != "status" || entry.Kind != string(tc.wantKind) {
			t.Fatalf("got %+v, want msg=http_server_error server=status kind=%s", entry, tc.wantKind)
		}

		after := log.Tail()
		if tc.inRing {
			if len(after) != beforeLen+1 {
				t.Fatalf("kind %s did not enter ring: before=%d after=%d", tc.wantKind, beforeLen, len(after))
			}
		} else {
			if len(after) != beforeLen {
				t.Fatalf("kind %s should bypass ring: before=%d after=%d", tc.wantKind, beforeLen, len(after))
			}
		}
	}

	// Nil logger must remain nil-safe.
	var nilLogger *Logger
	nilLogger.HTTPServerErrorLogger("agent").Print("http: TLS handshake error")
}
