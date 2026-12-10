package auditlog

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func windowText(s WindowSnapshot) string {
	return string(bytes.Join(s.Lines, nil))
}

// The window holds the exact lines written to the output stream, from every
// logger derived from the same Logger.
func TestWindowKeepsWrittenLines(t *testing.T) {
	var out bytes.Buffer
	log := New(&out, 2)
	log.Info("first", "principal_id", "agent-a")
	log.Slog().With("principal_id", "agent-b").Warn("second")
	log.Info("third")

	got := log.Window()
	if windowText(got) != out.String() {
		t.Fatalf("window = %q, want the output stream %q", windowText(got), out.String())
	}
	if len(got.Lines) != 3 || got.Truncated {
		t.Fatalf("window has %d lines (truncated %v), want 3 untruncated; the 2-entry tail must not bound it", len(got.Lines), got.Truncated)
	}
	for _, l := range got.Lines {
		if !bytes.HasSuffix(l, []byte("\n")) || bytes.Count(l, []byte("\n")) != 1 {
			t.Fatalf("window line %q is not one JSON line", l)
		}
	}
}

// Lines older than WindowSpan are dropped; newer ones stay.
func TestWindowDropsLinesOlderThanSpan(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)}
	log := New(&bytes.Buffer{}, 0, WithClock(clock.Now))
	log.Info("old_event")
	clock.Advance(2 * time.Hour)
	log.Info("recent_event")
	clock.Advance(WindowSpan - time.Hour)

	text := windowText(log.Window())
	if strings.Contains(text, "old_event") || !strings.Contains(text, "recent_event") {
		t.Fatalf("window after 23h/25h = %q, want only recent_event", text)
	}
	clock.Advance(time.Hour)
	if got := log.Window(); len(got.Lines) != 0 {
		t.Fatalf("window after 24h = %q, want empty", windowText(got))
	}
}

// Past the byte limit the oldest lines go first and the snapshot says so.
func TestWindowByteLimitDropsOldest(t *testing.T) {
	clock := &testClock{now: time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)}
	var out bytes.Buffer
	log := New(&out, 0, WithClock(clock.Now), WithWindowMaxBytes(400))
	for i := range 20 {
		log.Info("event", "n", i)
	}
	got := log.Window()
	size := 0
	for _, l := range got.Lines {
		size += len(l)
	}
	if size > 400 || len(got.Lines) == 0 || len(got.Lines) == 20 {
		t.Fatalf("window holds %d lines, %d bytes; want some but not all within 400 bytes", len(got.Lines), size)
	}
	if !got.Truncated {
		t.Fatal("window over its byte limit is not marked truncated")
	}
	if !strings.HasSuffix(out.String(), windowText(got)) {
		t.Fatalf("window %q is not the newest part of the output %q", windowText(got), out.String())
	}
	if strings.Count(out.String(), "\n") != 20 {
		t.Fatal("the byte limit must not affect the output stream")
	}

	// Once the dropped lines would have aged out anyway, the window is whole.
	clock.Advance(WindowSpan)
	log.Info("later")
	if got := log.Window(); got.Truncated || len(got.Lines) != 1 {
		t.Fatalf("window a day later = %q (truncated %v), want just the new line", windowText(got), got.Truncated)
	}
}

// A single line larger than the limit is not kept, and does not evict others.
func TestWindowOversizedLineIsNotKept(t *testing.T) {
	log := New(&bytes.Buffer{}, 0, WithWindowMaxBytes(400))
	log.Info("small")
	log.Info("big", "pad", strings.Repeat("x", 500))
	got := log.Window()
	if len(got.Lines) != 1 || !strings.Contains(windowText(got), "small") || !got.Truncated {
		t.Fatalf("window = %q (truncated %v), want only the small line, marked truncated", windowText(got), got.Truncated)
	}
}

// TLS handshake diagnostics bypass the window, as they bypass the tail.
func TestWindowSkipsTLSHandshakeErrors(t *testing.T) {
	var out bytes.Buffer
	log := New(&out, 0)
	log.LogTLSHandshakeError("agent", errors.New("boom"))
	if !strings.Contains(out.String(), "tls_handshake_error") {
		t.Fatalf("output = %q, want the handshake diagnostic", out.String())
	}
	if got := log.Window(); len(got.Lines) != 0 {
		t.Fatalf("window = %q, want empty", windowText(got))
	}
}

func TestWindowNilLogger(t *testing.T) {
	var log *Logger
	if got := log.Window(); len(got.Lines) != 0 {
		t.Fatal("nil logger window is not empty")
	}
}

func TestWindowConcurrentWrites(t *testing.T) {
	var out bytes.Buffer
	log := New(&out, 0)
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				log.Info("event")
				log.LogTLSHandshakeError("agent", errors.New("boom"))
				_ = log.Window()
			}
		})
	}
	wg.Wait()
	if got := log.Window(); len(got.Lines) != 400 {
		t.Fatalf("window has %d lines, want 400", len(got.Lines))
	}
}

// Records marked Unauthenticated go to the output stream, unchanged and
// without the marker, and to the tail, but not to the window: whoever can
// reach a listener must not be able to push the window's entries out.
func TestWindowOmitsUnauthenticatedRecords(t *testing.T) {
	var out bytes.Buffer
	log := New(&out, 10, WithWindowMaxBytes(512))
	log.Info("kept", "principal_id", "agent-a")
	for range 100 {
		log.Warn("noise", "reason", "missing_token", Unauthenticated())
	}
	log.Slog().With(Unauthenticated()).Warn("noise_with")
	queued := log.NewQueued(func(level slog.Level, msg string, args ...any) {
		_ = log.Emit(level, msg, args...)
	})
	queued.Warn("noise_queued", Unauthenticated(), "status", 401)

	got := log.Window()
	if len(got.Lines) != 1 || got.Truncated || !strings.Contains(windowText(got), `"msg":"kept"`) {
		t.Fatalf("window = %q (truncated %v), want only the authenticated line", windowText(got), got.Truncated)
	}
	if strings.Contains(out.String(), "unauthenticated") {
		t.Fatalf("output stream shows the marker: %s", out.String())
	}
	var plain bytes.Buffer
	New(&plain, 1).Warn("noise", "reason", "missing_token")
	if line := strings.SplitN(out.String(), "\n", 3)[1]; stripTime(line) != stripTime(strings.TrimSuffix(plain.String(), "\n")) {
		t.Fatalf("marked line %q differs from an unmarked one %q", line, plain.String())
	}
	for _, msg := range []string{`"msg":"noise_with"`, `"msg":"noise_queued","status":401`} {
		if !strings.Contains(out.String(), msg) {
			t.Fatalf("output stream lacks %s: %s", msg, out.String())
		}
	}
	tail := log.Tail()
	last := tail[len(tail)-1]
	if last.Message != "noise_queued" || len(last.Attrs) != 1 || last.Attrs[0].Key != "status" {
		t.Fatalf("tail entry = %+v, want the queued record without the marker", last)
	}
}

func stripTime(line string) string {
	_, rest, _ := strings.Cut(line, `"level"`)
	return rest
}
