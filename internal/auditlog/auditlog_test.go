package auditlog

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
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
	log.Info("event_4", "repo", "acme/other", "pairs", []string{"github:contents:read acme/other"})

	out := buf.String()
	if !strings.Contains(out, `"secret_name":"example-api"`) {
		t.Errorf("expected secret_name=example-api in JSON log output: %s", out)
	}
	var last struct {
		Pairs []string `json:"pairs"`
	}
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &last); err != nil {
		t.Fatal(err)
	}
	if len(last.Pairs) != 1 || last.Pairs[0] != "github:contents:read acme/other" {
		t.Errorf("logged pairs = %v, want [github:contents:read acme/other]", last.Pairs)
	}

	tail := log.Tail()
	if len(tail) != 3 {
		t.Fatalf("tail len = %d, want 3", len(tail))
	}
	if tail[0].Message != "event_2" || tail[1].Message != "event_3" || tail[2].Message != "event_4" {
		t.Errorf("unexpected rolling tail order: %+v", tail)
	}
	if got := tail[2].Attrs[1].Value; got != "[github:contents:read acme/other]" {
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

func TestHTTPServerErrorLoggerEmitsSingleEventWithoutParsing(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 5)
	errLog := log.HTTPServerErrorLogger("status")

	const canary = "raw-secret-canary-4242"
	messages := []string{
		"http: TLS handshake error from 1.2.3.4: " + canary,
		"http: Accept error: " + canary,
		"http: superfluous response.WriteHeader call from " + canary,
		"http: panic serving 1.2.3.4: " + canary,
		"http: unexpected something " + canary,
	}

	for _, raw := range messages {
		buf.Reset()
		beforeLen := len(log.Tail())
		errLog.Print(raw)

		out := buf.String()
		if strings.Contains(out, canary) {
			t.Fatalf("ErrorLog leaked raw message for %q: %s", raw, out)
		}
		var entry map[string]any
		if err := json.Unmarshal(buf.Bytes(), &entry); err != nil {
			t.Fatalf("unmarshal log JSON for %q: %v (%s)", raw, err, out)
		}
		if entry["msg"] != "http_server_error" || entry["server"] != "status" {
			t.Fatalf("got %+v, want msg=http_server_error server=status", entry)
		}
		if _, hasKind := entry["kind"]; hasKind {
			t.Fatalf("unexpected prose-classified kind field in http_server_error: %+v", entry)
		}
		if len(log.Tail()) != beforeLen+1 {
			t.Fatalf("http_server_error did not enter ring for %q: before=%d after=%d", raw, beforeLen, len(log.Tail()))
		}
		if lines := log.Window().Lines; len(lines) != 0 {
			t.Fatalf("http_server_error entered the log window for %q: %q", raw, lines)
		}
	}

	// Nil logger must remain nil-safe.
	var nilLogger *Logger
	nilLogger.HTTPServerErrorLogger("agent").Print("http: Accept error")
}

type testTimeoutErr struct{}

func (testTimeoutErr) Error() string   { return "i/o timeout" }
func (testTimeoutErr) Timeout() bool   { return true }
func (testTimeoutErr) Temporary() bool { return true }

func TestClassifyAndLogTLSHandshakeError(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want TLSHandshakeErrorKind
	}{
		{
			name: "record_header",
			err:  tls.RecordHeaderError{Msg: "first record does not look like a TLS handshake"},
			want: TLSHandshakeErrorRecordHeader,
		},
		{
			name: "alert",
			err:  tls.AlertError(42),
			want: TLSHandshakeErrorAlert,
		},
		{
			name: "cert_verification",
			err:  &tls.CertificateVerificationError{Err: errors.New("verify failed")},
			want: TLSHandshakeErrorCertificate,
		},
		{
			name: "x509_unknown_authority",
			err:  x509.UnknownAuthorityError{},
			want: TLSHandshakeErrorCertificate,
		},
		{
			name: "x509_cert_invalid",
			err:  x509.CertificateInvalidError{Reason: x509.Expired},
			want: TLSHandshakeErrorCertificate,
		},
		{
			name: "context_deadline",
			err:  context.DeadlineExceeded,
			want: TLSHandshakeErrorTimeout,
		},
		{
			name: "net_timeout",
			err:  testTimeoutErr{},
			want: TLSHandshakeErrorTimeout,
		},
		{
			name: "eof",
			err:  io.EOF,
			want: TLSHandshakeErrorEOF,
		},
		{
			name: "unexpected_eof",
			err:  io.ErrUnexpectedEOF,
			want: TLSHandshakeErrorEOF,
		},
		{
			name: "canceled",
			err:  context.Canceled,
			want: TLSHandshakeErrorCanceled,
		},
		{
			name: "net_op_error",
			err:  &net.OpError{Op: "read", Net: "tcp", Err: errors.New("reset")},
			want: TLSHandshakeErrorNet,
		},
		{
			name: "unknown_error_does_not_match_prose",
			err:  errors.New("TLS handshake error: bad certificate"),
			want: TLSHandshakeErrorOther,
		},
	}

	for _, tc := range cases {
		if got := ClassifyTLSHandshakeError(tc.err); got != tc.want {
			t.Errorf("%s: ClassifyTLSHandshakeError(%T) = %q, want %q", tc.name, tc.err, got, tc.want)
		}
	}

	var buf bytes.Buffer
	log := New(&buf, 5)
	log.Info("important_event", "k", "v")

	// Flood typed TLS handshake errors past ring capacity and verify they go
	// to stderr output only without entering or evicting the audit ring.
	const canary = "tls-handshake-canary-999"
	for range 20 {
		log.LogTLSHandshakeError("agent", tls.RecordHeaderError{Msg: canary})
	}
	if tail := log.Tail(); len(tail) != 1 || tail[0].Message != "important_event" {
		t.Fatalf("TLS handshake errors entered or evicted ring: %+v", tail)
	}
	out := buf.String()
	if strings.Contains(out, canary) {
		t.Fatalf("LogTLSHandshakeError leaked raw error text: %s", out)
	}
	if !strings.Contains(out, `"msg":"tls_handshake_error"`) ||
		!strings.Contains(out, `"server":"agent"`) ||
		!strings.Contains(out, `"kind":"record_header"`) {
		t.Fatalf("missing structured tls_handshake_error output: %s", out)
	}

	var nilLogger *Logger
	nilLogger.LogTLSHandshakeError("agent", io.EOF)
}

func TestAuditLog_LevelDropsDebugUnlessEnabled(t *testing.T) {
	var quiet, verbose bytes.Buffer
	if l := New(&quiet, 10); l.Enabled(slog.LevelDebug) {
		t.Fatal("debug enabled by default")
	} else if err := l.Emit(slog.LevelDebug, "detail", "k", "v"); err != nil || quiet.Len() != 0 {
		t.Fatalf("default logger wrote a debug entry: %q err=%v", quiet.String(), err)
	} else if err := l.Emit(slog.LevelInfo, "event"); err != nil || !strings.Contains(quiet.String(), `"msg":"event"`) {
		t.Fatalf("default logger dropped an info entry: %q err=%v", quiet.String(), err)
	}
	l := New(&verbose, 10, WithLevel(slog.LevelDebug))
	if err := l.Emit(slog.LevelDebug, "detail", "k", "v"); err != nil || !strings.Contains(verbose.String(), `"msg":"detail"`) {
		t.Fatalf("debug logger did not write the debug entry: %q err=%v", verbose.String(), err)
	}
}
