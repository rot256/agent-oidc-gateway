package auditlog

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"net/http"
	"path"
	"runtime"
	"strings"
)

const defaultMaxPanicStackFrames = 8

// PanicStackFrames captures up to maxFrames stack frames (function name and
// file:line only, never argument values or panic payloads) starting at the
// panicking call site.
func PanicStackFrames(maxFrames int) []string {
	if maxFrames <= 0 {
		maxFrames = defaultMaxPanicStackFrames
	}
	var pcs [32]uintptr
	n := runtime.Callers(2, pcs[:])
	if n == 0 {
		return nil
	}

	frames := runtime.CallersFrames(pcs[:n])
	var all []string
	var afterPanic []string
	sawGoPanic := false
	for {
		f, more := frames.Next()
		entry := formatStackFrame(f)
		if len(all) < maxFrames {
			all = append(all, entry)
		}
		if !sawGoPanic {
			if f.Function == "runtime.gopanic" {
				sawGoPanic = true
			}
		} else if !isRuntimePanicHelper(f.Function) {
			afterPanic = append(afterPanic, entry)
			if len(afterPanic) >= maxFrames {
				break
			}
		}
		if !more {
			break
		}
	}
	if len(afterPanic) > 0 {
		return afterPanic
	}
	return all
}

func isRuntimePanicHelper(fn string) bool {
	return fn == "runtime.sigpanic" || strings.HasPrefix(fn, "runtime.panic")
}

func formatStackFrame(f runtime.Frame) string {
	fn := f.Function
	if fn == "" {
		fn = "unknown"
	}
	file := path.Base(f.File)
	if file == "" || file == "." || file == "/" {
		return fn
	}
	return fmt.Sprintf("%s (%s:%d)", fn, file, f.Line)
}

// ResponseTracker wraps an http.ResponseWriter and records whether any
// response headers, body bytes, flush, or connection hijack have started, while
// preserving http.ResponseController access via Unwrap.
type ResponseTracker struct {
	w       http.ResponseWriter
	written bool
}

// NewResponseTracker wraps w to track whether response output has started.
func NewResponseTracker(w http.ResponseWriter) *ResponseTracker {
	return &ResponseTracker{w: w}
}

func (t *ResponseTracker) Header() http.Header {
	return t.w.Header()
}

func (t *ResponseTracker) WriteHeader(code int) {
	t.written = true
	t.w.WriteHeader(code)
}

func (t *ResponseTracker) Write(p []byte) (int, error) {
	t.written = true
	return t.w.Write(p)
}

func (t *ResponseTracker) FlushError() error {
	err := http.NewResponseController(t.w).Flush()
	if !errors.Is(err, http.ErrNotSupported) {
		t.written = true
	}
	return err
}

func (t *ResponseTracker) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, brw, err := http.NewResponseController(t.w).Hijack()
	if err == nil {
		t.written = true
	}
	return conn, brw, err
}

// Unwrap exposes the underlying ResponseWriter to http.ResponseController.
func (t *ResponseTracker) Unwrap() http.ResponseWriter {
	return t.w
}

// Written reports whether any response header, body, flush, or hijack occurred.
func (t *ResponseTracker) Written() bool {
	return t.written
}

// FinishHTTPPanic completes panic recovery inside a deferred HTTP handler.
// It re-panics http.ErrAbortHandler unchanged without logging. For any other
// panic, it invokes logFn with top stack frames (function names and file:line
// only), then re-panics http.ErrAbortHandler if any output was already written
// (so net/http aborts the connection instead of appending a corrupt 500 to a
// 200 response) or writes a 500 Internal Server Error if nothing was written.
func FinishHTTPPanic(w *ResponseTracker, rec any, logFn func(stack []string)) {
	if rec == nil {
		return
	}
	if rec == http.ErrAbortHandler {
		panic(rec)
	}
	if logFn != nil {
		logFn(PanicStackFrames(defaultMaxPanicStackFrames))
	}
	if w != nil && w.Written() {
		panic(http.ErrAbortHandler)
	}
	if w != nil {
		http.Error(w, "internal server error", http.StatusInternalServerError)
	}
}
