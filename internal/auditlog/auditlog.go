package auditlog

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"
	"time"
)

// Entry is a single sanitized audit log record kept in the rolling in-memory tail
// for the owner status page (§10b, §11).
type Entry struct {
	Time    time.Time
	Level   string
	Message string
	Attrs   []Attr
}

// Attr is a key/value pair attached to an audit Entry.
type Attr struct {
	Key   string
	Value string
}

// Logger emits structured JSON logs via log/slog and retains a bounded rolling
// tail in memory. Secrets and session keys are scrubbed as defense-in-depth (§11).
type Logger struct {
	slog *slog.Logger
	tail *ringBuffer
}

// New creates an audit Logger writing JSON to w (defaults to os.Stderr if nil)
// and retaining the last tailSize entries in memory (defaults to 200 if <= 0).
func New(w io.Writer, tailSize int) *Logger {
	if w == nil {
		w = os.Stderr
	}
	if tailSize <= 0 {
		tailSize = 200
	}
	rb := newRingBuffer(tailSize)
	jsonHandler := slog.NewJSONHandler(w, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	})
	h := &teeHandler{
		next: jsonHandler,
		tail: rb,
	}
	return &Logger{
		slog: slog.New(h),
		tail: rb,
	}
}

// Slog returns the underlying *slog.Logger for structured logging.
func (l *Logger) Slog() *slog.Logger {
	return l.slog
}

// Info logs a structured informational audit event.
func (l *Logger) Info(msg string, args ...any) {
	l.slog.Info(msg, args...)
}

// Warn logs a structured warning audit event.
func (l *Logger) Warn(msg string, args ...any) {
	l.slog.Warn(msg, args...)
}

// Error logs a structured error audit event.
func (l *Logger) Error(msg string, args ...any) {
	l.slog.Error(msg, args...)
}

// Tail returns a copy of the most recent audit log entries, oldest first.
func (l *Logger) Tail() []Entry {
	return l.tail.snapshot()
}

const redacted = "[REDACTED]"

func sensitiveKey(key string) bool {
	key = strings.ToLower(key)
	if key == "secret_name" {
		return false
	}
	for _, sensitive := range []string{"secret", "token", "password", "passphrase", "session_key", "private_key", "authorization"} {
		if strings.Contains(key, sensitive) {
			return true
		}
	}
	return false
}

func scrubString(value string) string {
	if looksLikeSecret(value) {
		return redacted
	}
	return value
}

func scrubAttr(a slog.Attr) slog.Attr {
	if sensitiveKey(a.Key) {
		return slog.String(a.Key, redacted)
	}
	a.Value = a.Value.Resolve()
	switch a.Value.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(scrubString(a.Value.String()))
	case slog.KindGroup:
		group := a.Value.Group()
		attrs := make([]slog.Attr, len(group))
		for i, child := range group {
			attrs[i] = scrubAttr(child)
		}
		a.Value = slog.GroupValue(attrs...)
	case slog.KindAny:
		a.Value = slog.AnyValue(scrubAny(a.Value.Any()))
	}
	return a
}

func scrubAny(value any) (sanitized any) {
	// Keep malformed custom values from interrupting the caller while logging.
	defer func() {
		if recover() != nil {
			sanitized = redacted
		}
	}()
	// Match slog's string encoding for errors without a custom JSON representation.
	if err, ok := value.(error); ok {
		if _, custom := value.(json.Marshaler); !custom {
			return scrubString(err.Error())
		}
	}
	// Walk the actual JSON values so typed slices, structs, and custom
	// marshalers are covered. Keep number literals, including large IDs.
	raw, err := json.Marshal(value)
	if err != nil {
		return redacted
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var decoded any
	if err := dec.Decode(&decoded); err != nil {
		return redacted
	}
	return scrubJSONValue(decoded)
}

func scrubJSONValue(value any) any {
	switch v := value.(type) {
	case string:
		return scrubString(v)
	case []any:
		for i, child := range v {
			v[i] = scrubJSONValue(child)
		}
	case map[string]any:
		for key, child := range v {
			if sensitiveKey(key) {
				v[key] = redacted
			} else {
				v[key] = scrubJSONValue(child)
			}
		}
	}
	return value
}

func looksLikeSecret(v string) bool {
	return strings.Contains(v, "gwc_") ||
		strings.Contains(v, "gws_") ||
		strings.Contains(v, "gwt_") ||
		strings.Contains(v, "ghp_") ||
		strings.Contains(v, "gho_") ||
		strings.Contains(v, "ghu_") ||
		strings.Contains(v, "ghs_") ||
		strings.Contains(v, "ghr_") ||
		strings.Contains(v, "github_pat_") ||
		strings.Contains(v, "AGE-SECRET-KEY-") ||
		strings.Contains(v, "PRIVATE KEY-----")
}

type teeHandler struct {
	next  slog.Handler
	tail  *ringBuffer
	attrs []slog.Attr
	group string
}

func (h *teeHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *teeHandler) Handle(ctx context.Context, r slog.Record) error {
	var collected []Attr
	appendAttr := func(a slog.Attr) {
		k := a.Key
		if h.group != "" {
			k = h.group + "." + k
		}
		collected = append(collected, Attr{Key: k, Value: a.Value.String()})
	}
	for _, a := range h.attrs {
		appendAttr(a)
	}
	safe := slog.NewRecord(r.Time, r.Level, scrubString(r.Message), r.PC)
	r.Attrs(func(a slog.Attr) bool {
		a = scrubAttr(a)
		safe.AddAttrs(a)
		appendAttr(a)
		return true
	})

	ts := r.Time
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	h.tail.push(Entry{
		Time:    ts.UTC(),
		Level:   r.Level.String(),
		Message: safe.Message,
		Attrs:   collected,
	})
	return h.next.Handle(ctx, safe)
}

func (h *teeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	merged = append(merged, h.attrs...)
	safe := make([]slog.Attr, len(attrs))
	for i, a := range attrs {
		safe[i] = scrubAttr(a)
	}
	merged = append(merged, safe...)
	return &teeHandler{
		next:  h.next.WithAttrs(safe),
		tail:  h.tail,
		attrs: merged,
		group: h.group,
	}
}

func (h *teeHandler) WithGroup(name string) slog.Handler {
	g := name
	if h.group != "" {
		g = h.group + "." + name
	}
	return &teeHandler{
		next:  h.next.WithGroup(name),
		tail:  h.tail,
		attrs: h.attrs,
		group: g,
	}
}

type ringBuffer struct {
	mu      sync.Mutex
	entries []Entry
	next    int
	full    bool
}

func newRingBuffer(size int) *ringBuffer {
	return &ringBuffer{entries: make([]Entry, size)}
}

func (r *ringBuffer) push(e Entry) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.entries[r.next] = e
	r.next = (r.next + 1) % len(r.entries)
	if r.next == 0 {
		r.full = true
	}
}

func (r *ringBuffer) snapshot() []Entry {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.full {
		out := make([]Entry, r.next)
		copy(out, r.entries[:r.next])
		return out
	}
	out := make([]Entry, len(r.entries))
	n := copy(out, r.entries[r.next:])
	copy(out[n:], r.entries[:r.next])
	return out
}
