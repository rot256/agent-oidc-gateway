package auditlog

import (
	"context"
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
		Level:       slog.LevelInfo,
		ReplaceAttr: scrubAttr,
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

func scrubAttr(_ []string, a slog.Attr) slog.Attr {
	keyLower := strings.ToLower(a.Key)
	if keyLower != "secret_name" {
		for _, sensitive := range []string{"secret", "token", "password", "passphrase", "session_key", "private_key", "authorization"} {
			if strings.Contains(keyLower, sensitive) {
				return slog.String(a.Key, "[REDACTED]")
			}
		}
	}
	if a.Value.Kind() == slog.KindString {
		v := a.Value.String()
		if looksLikeSecret(v) {
			return slog.String(a.Key, "[REDACTED]")
		}
	}
	return a
}

func looksLikeSecret(v string) bool {
	return strings.Contains(v, "gwc_") ||
		strings.Contains(v, "gws_") ||
		strings.Contains(v, "gwt_") ||
		strings.HasPrefix(v, "ghp_") ||
		strings.HasPrefix(v, "gho_") ||
		strings.HasPrefix(v, "ghu_") ||
		strings.HasPrefix(v, "ghs_") ||
		strings.HasPrefix(v, "ghr_") ||
		strings.HasPrefix(v, "github_pat_") ||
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
		a = scrubAttr(nil, a)
		k := a.Key
		if h.group != "" {
			k = h.group + "." + k
		}
		collected = append(collected, Attr{Key: k, Value: a.Value.String()})
	}
	for _, a := range h.attrs {
		appendAttr(a)
	}
	r.Attrs(func(a slog.Attr) bool {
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
		Message: r.Message,
		Attrs:   collected,
	})
	return h.next.Handle(ctx, r)
}

func (h *teeHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	merged := make([]slog.Attr, 0, len(h.attrs)+len(attrs))
	merged = append(merged, h.attrs...)
	merged = append(merged, attrs...)
	return &teeHandler{
		next:  h.next.WithAttrs(attrs),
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
