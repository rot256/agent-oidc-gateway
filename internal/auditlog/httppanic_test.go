package auditlog

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func triggerTestPanic(secretArg string) {
	panic(secretArg)
}

func TestFinishHTTPPanicBeforeWrite(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)
	const canary = "super-secret-panic-arg-1234"

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw := NewResponseTracker(w)
		defer func() {
			FinishHTTPPanic(tw, recover(), func(stack []string) {
				log.Error("http_handler_panic", "server", "test", "stack", stack)
			})
		}()
		triggerTestPanic(canary)
	})

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}

	out := buf.String()
	if strings.Contains(out, canary) {
		t.Fatalf("panic log leaked panic payload: %s", out)
	}

	var parsed struct {
		Msg   string   `json:"msg"`
		Stack []string `json:"stack"`
	}
	if err := json.Unmarshal(buf.Bytes(), &parsed); err != nil {
		t.Fatalf("unmarshal log JSON: %v (%s)", err, out)
	}
	if parsed.Msg != "http_handler_panic" {
		t.Fatalf("msg = %q, want http_handler_panic", parsed.Msg)
	}
	if len(parsed.Stack) == 0 {
		t.Fatalf("expected non-empty stack frames: %s", out)
	}
	if !strings.Contains(parsed.Stack[0], "triggerTestPanic") || !strings.Contains(parsed.Stack[0], "httppanic_test.go:") {
		t.Fatalf("top stack frame = %q, want triggerTestPanic (httppanic_test.go:...)", parsed.Stack[0])
	}
}

func TestFinishHTTPPanicAfterPartialWriteAborts(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)
	const canary = "partial-write-panic-secret"

	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tw := NewResponseTracker(w)
		defer func() {
			FinishHTTPPanic(tw, recover(), func(stack []string) {
				log.Error("http_handler_panic", "server", "test", "stack", stack)
			})
		}()
		tw.Header().Set("Content-Length", "100")
		tw.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(tw, "partial")
		triggerTestPanic(canary)
	})

	// Unit check: re-panics http.ErrAbortHandler and does not append 500 text.
	rec := httptest.NewRecorder()
	var caught any
	func() {
		defer func() { caught = recover() }()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	if caught != http.ErrAbortHandler {
		t.Fatalf("recovered = %v, want http.ErrAbortHandler", caught)
	}
	if rec.Body.String() != "partial" {
		t.Fatalf("body = %q, want only %q without appended error text", rec.Body.String(), "partial")
	}
	if strings.Contains(buf.String(), canary) {
		t.Fatalf("panic log leaked panic payload: %s", buf.String())
	}
	if !strings.Contains(buf.String(), "triggerTestPanic") {
		t.Fatalf("panic log missing top frame: %s", buf.String())
	}

	// Integration check over real HTTP: client observes an aborted stream, not a clean 200.
	srv := httptest.NewServer(h)
	defer srv.Close()

	resp, err := srv.Client().Get(srv.URL)
	if err == nil {
		defer resp.Body.Close()
		_, readErr := io.ReadAll(resp.Body)
		if readErr == nil {
			t.Fatal("expected aborted connection read error after partial-write panic, got clean EOF")
		}
	}
}

func TestFinishHTTPPanicRePanicsErrAbortHandlerSilently(t *testing.T) {
	var buf bytes.Buffer
	log := New(&buf, 10)

	var caught any
	func() {
		defer func() { caught = recover() }()
		tw := NewResponseTracker(httptest.NewRecorder())
		defer func() {
			FinishHTTPPanic(tw, recover(), func(stack []string) {
				log.Error("http_handler_panic", "stack", stack)
			})
		}()
		panic(http.ErrAbortHandler)
	}()

	if caught != http.ErrAbortHandler {
		t.Fatalf("recovered = %v, want http.ErrAbortHandler", caught)
	}
	if buf.Len() != 0 {
		t.Fatalf("unexpected log on ErrAbortHandler: %s", buf.String())
	}
}
