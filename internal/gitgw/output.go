package gitgw

import (
	"context"
	"errors"
	"io"
	"sync"
)

const (
	defaultGitDiagBytes          = 8 << 10  // 8 KiB bounded tail for git stderr / combined diagnostics
	maxSmallGitStdoutBytes       = 4 << 10  // 4 KiB cap for single-value git queries (cat-file -t, rev-parse)
	defaultLSRemoteStdoutBytes   = 64 << 10 // 64 KiB cap for ls-remote --symref HEAD
	defaultMaxRefSnapshotBytes   = 8 << 20  // 8 MiB cap for for-each-ref mirror snapshots
	defaultMaxRefSnapshotRecords = 100_000  // 100k ref record cap for for-each-ref mirror snapshots
	maxRefSnapshotLineBytes      = 4 << 10  // 4 KiB per-line token limit for for-each-ref

	diagTruncatedPrefix = "... [truncated] "
)

var errOutputLimitExceeded = errors.New("git subprocess output exceeded limit")

func (h *Handler) diagLimit() int {
	if h.maxDiagBytes > 0 {
		return h.maxDiagBytes
	}
	return defaultGitDiagBytes
}

func (h *Handler) lsRemoteStdoutLimit() int {
	if h.maxLSRemoteBytes > 0 {
		return h.maxLSRemoteBytes
	}
	return defaultLSRemoteStdoutBytes
}

func (h *Handler) refSnapshotByteLimit() int {
	if h.maxRefSnapshotBytes > 0 {
		return h.maxRefSnapshotBytes
	}
	return defaultMaxRefSnapshotBytes
}

func (h *Handler) refSnapshotRecordLimit() int {
	if h.maxRefSnapshotRecords > 0 {
		return h.maxRefSnapshotRecords
	}
	return defaultMaxRefSnapshotRecords
}

// tailBuffer is a bounded sliding-window io.Writer that drains arbitrarily
// large diagnostic streams without blocking child pipes while retaining only
// the trailing limit bytes in memory.
type tailBuffer struct {
	mu        sync.Mutex
	limit     int
	buf       []byte
	start     int
	truncated bool
}

func newTailBuffer(limit int) *tailBuffer {
	return &tailBuffer{limit: limit}
}

func (t *tailBuffer) Write(p []byte) (int, error) {
	total := len(p)
	if total == 0 {
		return 0, nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()

	if t.limit <= 0 {
		t.truncated = true
		return total, nil
	}
	if len(p) >= t.limit {
		if len(t.buf) > 0 || total > t.limit {
			t.truncated = true
		}
		p = p[len(p)-t.limit:]
		if cap(t.buf) < t.limit {
			t.buf = make([]byte, t.limit)
		} else {
			t.buf = t.buf[:t.limit]
		}
		copy(t.buf, p)
		t.start = 0
		return total, nil
	}
	if len(t.buf)+len(p) <= t.limit {
		t.buf = append(t.buf, p...)
		return total, nil
	}
	if len(t.buf) < t.limit {
		rem := t.limit - len(t.buf)
		grown := make([]byte, t.limit)
		copy(grown, t.buf)
		copy(grown[len(t.buf):], p[:rem])
		t.buf = grown
		p = p[rem:]
		t.start = 0
	}
	t.truncated = true
	first := min(len(p), t.limit-t.start)
	copy(t.buf[t.start:], p[:first])
	if len(p) > first {
		copy(t.buf[0:], p[first:])
	}
	t.start = (t.start + len(p)) % t.limit
	return total, nil
}

func (t *tailBuffer) Bytes() []byte {
	t.mu.Lock()
	defer t.mu.Unlock()

	if !t.truncated {
		return append([]byte(nil), t.buf...)
	}
	out := make([]byte, 0, len(diagTruncatedPrefix)+len(t.buf))
	out = append(out, diagTruncatedPrefix...)
	out = append(out, t.buf[t.start:]...)
	out = append(out, t.buf[:t.start]...)
	return out
}

func (t *tailBuffer) String() string {
	return string(t.Bytes())
}

// limitCancelWriter buffers up to limit bytes and cancels the subprocess the
// moment the stream writes past limit, draining any remaining bytes while the
// child process group exits.
type limitCancelWriter struct {
	mu       sync.Mutex
	limit    int
	buf      []byte
	exceeded bool
	cancel   context.CancelFunc
}

func (w *limitCancelWriter) Write(p []byte) (int, error) {
	n := len(p)
	if n == 0 {
		return 0, nil
	}
	w.mu.Lock()
	if w.exceeded {
		w.mu.Unlock()
		return n, nil
	}
	if len(w.buf)+n <= w.limit {
		w.buf = append(w.buf, p...)
		w.mu.Unlock()
		return n, nil
	}
	rem := w.limit - len(w.buf)
	if rem > 0 {
		w.buf = append(w.buf, p[:rem]...)
	}
	w.exceeded = true
	cancel := w.cancel
	w.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	return n, nil
}

func (w *limitCancelWriter) Exceeded() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.exceeded
}

func (w *limitCancelWriter) Bytes() []byte {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([]byte(nil), w.buf...)
}

// byteLimitReader wraps an io.Reader and fails with errOutputLimitExceeded as
// soon as total bytes read exceed limit.
type byteLimitReader struct {
	r     io.Reader
	rem   int64
	limit int64
}

func newByteLimitReader(r io.Reader, limit int) *byteLimitReader {
	return &byteLimitReader{
		r:     r,
		rem:   int64(limit),
		limit: int64(limit),
	}
}

func (b *byteLimitReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	maxRead := int64(len(p))
	if maxRead > b.rem+1 {
		maxRead = b.rem + 1
	}
	n, err := b.r.Read(p[:maxRead])
	b.rem -= int64(n)
	if b.rem < 0 {
		return 0, errOutputLimitExceeded
	}
	return n, err
}
