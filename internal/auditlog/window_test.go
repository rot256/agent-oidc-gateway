package auditlog

import (
	"bytes"
	"errors"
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
