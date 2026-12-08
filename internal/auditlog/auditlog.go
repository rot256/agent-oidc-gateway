package auditlog

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/bearer"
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
// tail in memory. Secrets are scrubbed as defense-in-depth (§11).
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

// Emit logs a structured audit event at level and returns any sink write error.
func (l *Logger) Emit(level slog.Level, msg string, args ...any) error {
	var pcs [1]uintptr
	runtime.Callers(2, pcs[:])
	r := slog.NewRecord(time.Now(), level, msg, pcs[0])
	r.Add(args...)
	return l.slog.Handler().Handle(context.Background(), r)
}

// NewQueued returns a Logger that shares l's rolling tail and routes every log
// record to enqueue without performing synchronous sink I/O.
func (l *Logger) NewQueued(enqueue func(level slog.Level, msg string, args ...any)) *Logger {
	return &Logger{
		slog: slog.New(&queuedHandler{enqueue: enqueue}),
		tail: l.tail,
	}
}

type queuedHandler struct {
	enqueue func(level slog.Level, msg string, args ...any)
	attrs   []slog.Attr
	group   string
}

func (h *queuedHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h *queuedHandler) Handle(_ context.Context, r slog.Record) error {
	args := make([]any, 0, (len(h.attrs)+r.NumAttrs())*2)
	prefix := ""
	if h.group != "" {
		prefix = h.group + "."
	}
	for _, a := range h.attrs {
		args = append(args, prefix+a.Key, a.Value.Any())
	}
	r.Attrs(func(a slog.Attr) bool {
		args = append(args, prefix+a.Key, a.Value.Any())
		return true
	})
	h.enqueue(r.Level, r.Message, args...)
	return nil
}

func (h *queuedHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	out := *h
	out.attrs = append(slices.Clone(h.attrs), attrs...)
	return &out
}

func (h *queuedHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	out := *h
	if out.group == "" {
		out.group = name
	} else {
		out.group += "." + name
	}
	return &out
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
	for _, sensitive := range []string{"secret", "token", "password", "passphrase", "private_key", "authorization"} {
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
	if looksLikeSecret(a.Key) {
		return slog.Attr{}
	}
	if sensitiveKey(a.Key) {
		return slog.String(a.Key, redacted)
	}
	a.Value = a.Value.Resolve()
	switch a.Value.Kind() {
	case slog.KindString:
		a.Value = slog.StringValue(scrubString(a.Value.String()))
	case slog.KindGroup:
		group := a.Value.Group()
		attrs := make([]slog.Attr, 0, len(group))
		for _, child := range group {
			if safe := scrubAttr(child); !safe.Equal(slog.Attr{}) {
				attrs = append(attrs, safe)
			}
		}
		a.Value = slog.GroupValue(attrs...)
	case slog.KindAny:
		a.Value = slog.AnyValue(scrubAny(a.Value.Any()))
	}
	return a
}

func scrubAny(value any) (sanitized any) {
	if values, ok := value.([]string); ok {
		if values == nil {
			return nil
		}
		safe := slices.Clone(values)
		for i, v := range safe {
			safe[i] = scrubString(v)
		}
		return safe
	}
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
			switch {
			case looksLikeSecret(key):
				delete(v, key)
			case sensitiveKey(key):
				v[key] = redacted
			default:
				v[key] = scrubJSONValue(child)
			}
		}
	}
	return value
}

func looksLikeSecret(v string) bool {
	return strings.Contains(v, "gwc_") ||
		strings.Contains(v, bearer.ForwardPrefix) ||
		strings.Contains(v, bearer.HetznerPrefix) ||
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
	next           slog.Handler
	tail           *ringBuffer
	attrs          []Attr
	group          string
	groupRedaction *slog.Attr
}

func (h *teeHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *teeHandler) tailAttr(a slog.Attr) Attr {
	key := a.Key
	if h.group != "" {
		key = h.group + "." + key
	}
	if values, ok := a.Value.Any().([]string); ok {
		return Attr{Key: key, Value: "[" + strings.Join(values, " ") + "]"}
	}
	return Attr{Key: key, Value: a.Value.String()}
}

func (h *teeHandler) Handle(ctx context.Context, r slog.Record) error {
	collected := slices.Clone(h.attrs)
	safe := slog.NewRecord(r.Time, r.Level, scrubString(r.Message), r.PC)
	appendAttr := func(a slog.Attr) {
		if !a.Equal(slog.Attr{}) {
			safe.AddAttrs(a)
			collected = append(collected, h.tailAttr(a))
		}
	}
	if h.groupRedaction != nil {
		appendAttr(*h.groupRedaction)
	} else {
		r.Attrs(func(a slog.Attr) bool {
			appendAttr(scrubAttr(a))
			return true
		})
	}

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
	if h.groupRedaction != nil {
		return h
	}
	out := *h
	out.attrs = slices.Clone(h.attrs)
	safe := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		a = scrubAttr(a)
		if !a.Equal(slog.Attr{}) {
			safe = append(safe, a)
			out.attrs = append(out.attrs, h.tailAttr(a))
		}
	}
	out.next = h.next.WithAttrs(safe)
	return &out
}

func (h *teeHandler) WithGroup(name string) slog.Handler {
	if name == "" || h.groupRedaction != nil {
		return h
	}
	out := *h
	switch {
	case looksLikeSecret(name):
		out.groupRedaction = &slog.Attr{}
	case sensitiveKey(name):
		marker := slog.String(name, redacted)
		out.groupRedaction = &marker
	default:
		out.next = h.next.WithGroup(name)
		out.group = name
		if h.group != "" {
			out.group = h.group + "." + name
		}
	}
	return &out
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
