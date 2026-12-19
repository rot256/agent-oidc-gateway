package auditlog

import (
	"bytes"
	"io"
	"log/slog"
	"sync"
	"time"
)

const (
	// WindowSpan is how far back Window reaches.
	WindowSpan = 24 * time.Hour
	// DefaultWindowMaxBytes bounds the log lines kept for Window. Once the
	// lines of the last WindowSpan exceed it, the oldest lines are dropped
	// first, so a busy day keeps its most recent part.
	DefaultWindowMaxBytes = 32 << 20
)

// Option configures a Logger.
type Option func(*options)

type options struct {
	now            func() time.Time
	windowMaxBytes int
	level          slog.Level
}

// WithLevel sets the lowest level the Logger writes. The default is
// slog.LevelInfo; slog.LevelDebug adds verbose entries such as the
// request details and answers for every automatic decision.
func WithLevel(level slog.Level) Option {
	return func(o *options) { o.level = level }
}

// WithClock sets the clock that timestamps lines kept for Window and decides
// which of them are inside WindowSpan.
func WithClock(now func() time.Time) Option {
	return func(o *options) { o.now = now }
}

// WithWindowMaxBytes overrides DefaultWindowMaxBytes.
func WithWindowMaxBytes(n int) Option {
	return func(o *options) { o.windowMaxBytes = n }
}

// WindowSnapshot is the log of the last WindowSpan: the exact JSON lines the
// Baxter wrote to its output stream, oldest first.
type WindowSnapshot struct {
	Lines [][]byte
	// Truncated reports that lines from inside the window were dropped
	// because the window exceeded its byte limit.
	Truncated bool
}

// Window returns the log lines written in the last WindowSpan. TLS handshake
// diagnostics, which bypass the in-memory tail, are not kept here either, nor
// are records marked Unauthenticated. It is nil-safe.
func (l *Logger) Window() WindowSnapshot {
	if l == nil || l.window == nil {
		return WindowSnapshot{}
	}
	return l.window.snapshot()
}

// unauthenticatedMarker is the value of the attribute Unauthenticated returns.
// Its type, not its key or any text, identifies the marker.
type unauthenticatedMarker struct{}

// Unauthenticated returns an attribute that marks a record as caused by a
// peer Baxter has not authenticated: a request without a verified client
// certificate, bearer or bootstrap token, an SSH connection without a valid
// certificate, or a failed UI sign-in. Anyone who can reach a listener can
// cause such records, so they are left out of Window, where they could
// otherwise push out the entries of the last WindowSpan. The record is still
// written to the output stream, without the marker, and kept in the tail.
// Pass it among a log call's arguments, or to With.
func Unauthenticated() slog.Attr {
	return slog.Any("unauthenticated", unauthenticatedMarker{})
}

func isUnauthenticatedMarker(a slog.Attr) bool {
	if a.Value.Kind() != slog.KindAny {
		return false
	}
	_, ok := a.Value.Any().(unauthenticatedMarker)
	return ok
}

// withoutUnauthenticatedMarker returns a copy of r without the marker.
func withoutUnauthenticatedMarker(r slog.Record) slog.Record {
	out := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	r.Attrs(func(a slog.Attr) bool {
		if !isUnauthenticatedMarker(a) {
			out.AddAttrs(a)
		}
		return true
	})
	return out
}

type windowLine struct {
	at   time.Time
	line []byte
}

// lineWindow keeps the log lines of the last span, at most maxBytes of them.
// Lines arrive in write order under outputWriter's lock, so the oldest line is
// always at the front.
type lineWindow struct {
	mu       sync.Mutex
	now      func() time.Time
	span     time.Duration
	maxBytes int
	lines    []windowLine
	head     int
	bytes    int
	// capEvicted is when the newest line dropped for the byte limit was
	// written; zero if none was.
	capEvicted time.Time
}

func newLineWindow(now func() time.Time, maxBytes int) *lineWindow {
	return &lineWindow{now: now, span: WindowSpan, maxBytes: maxBytes}
}

func (w *lineWindow) add(p []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	w.pruneLocked(now)
	if len(p) > w.maxBytes {
		w.capEvicted = now
		return
	}
	for w.bytes+len(p) > w.maxBytes {
		w.capEvicted = w.lines[w.head].at
		w.dropFrontLocked()
	}
	w.lines = append(w.lines, windowLine{at: now, line: bytes.Clone(p)})
	w.bytes += len(p)
}

func (w *lineWindow) pruneLocked(now time.Time) {
	cutoff := now.Add(-w.span)
	for w.head < len(w.lines) && !w.lines[w.head].at.After(cutoff) {
		w.dropFrontLocked()
	}
}

func (w *lineWindow) dropFrontLocked() {
	w.bytes -= len(w.lines[w.head].line)
	w.lines[w.head] = windowLine{}
	w.head++
	if w.head == len(w.lines) {
		w.lines, w.head = w.lines[:0], 0
	} else if w.head >= 1024 && w.head*2 >= len(w.lines) {
		n := copy(w.lines, w.lines[w.head:])
		clear(w.lines[n:])
		w.lines, w.head = w.lines[:n], 0
	}
}

func (w *lineWindow) snapshot() WindowSnapshot {
	w.mu.Lock()
	defer w.mu.Unlock()
	now := w.now()
	w.pruneLocked(now)
	out := WindowSnapshot{
		Lines:     make([][]byte, 0, len(w.lines)-w.head),
		Truncated: !w.capEvicted.IsZero() && w.capEvicted.After(now.Add(-w.span)),
	}
	// Stored lines are never modified, so the snapshot can share them.
	for _, l := range w.lines[w.head:] {
		out.Lines = append(out.Lines, l.line)
	}
	return out
}

// outputWriter serializes every write to Baxter's output stream. Each
// write is one complete JSON line: slog's JSON handler makes a single Write
// call per record.
type outputWriter struct {
	mu     sync.Mutex
	w      io.Writer
	window *lineWindow
}

// recordWriter writes to the shared output; keep adds each line to the window.
type recordWriter struct {
	out  *outputWriter
	keep bool
}

func (r recordWriter) Write(p []byte) (int, error) {
	r.out.mu.Lock()
	defer r.out.mu.Unlock()
	if r.keep {
		r.out.window.add(p)
	}
	return r.out.w.Write(p)
}
