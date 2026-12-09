package agenthttp

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

func TestNewServerErrorLogEmitsFixedEventWithoutText(t *testing.T) {
	var buf bytes.Buffer
	log := auditlog.New(&buf, 10)
	srv := NewServer(&Handler{log: log})
	if srv.ErrorLog == nil {
		t.Fatal("NewServer ErrorLog is nil")
	}
	const canary = "secret-bearer-token-12345"
	srv.ErrorLog.Printf("http: TLS handshake error with %s", canary)

	out := buf.String()
	if !strings.Contains(out, `"msg":"http_server_error"`) ||
		!strings.Contains(out, `"server":"agent"`) ||
		!strings.Contains(out, `"kind":"tls_handshake"`) {
		t.Fatalf("expected classified http_server_error event, got: %s", out)
	}
	if strings.Contains(out, canary) || strings.Contains(out, "TLS handshake") {
		t.Fatalf("ErrorLog leaked raw message text: %s", out)
	}
	if len(log.Tail()) != 0 {
		t.Fatalf("TLS handshake noise entered in-memory audit ring: %+v", log.Tail())
	}
}

func TestHandlerRecoverMiddleware(t *testing.T) {
	t.Run("recovers_panic_without_logging_value", func(t *testing.T) {
		var buf bytes.Buffer
		log := auditlog.New(&buf, 10)
		const canary = "panic-secret-value-999"
		h := &Handler{
			log: log,
			control: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic(canary)
			}),
		}
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/gw/v1/capabilities", nil)
		h.ServeHTTP(rec, req)

		if rec.Code != http.StatusInternalServerError {
			t.Fatalf("status = %d, want 500", rec.Code)
		}
		out := buf.String()
		if !strings.Contains(out, `"msg":"http_handler_panic"`) || !strings.Contains(out, `"server":"agent"`) {
			t.Fatalf("expected fixed http_handler_panic event, got: %s", out)
		}
		if !strings.Contains(out, `"stack":[`) || !strings.Contains(out, "handler_test.go:") {
			t.Fatalf("expected stack frames in panic log, got: %s", out)
		}
		if strings.Contains(out, canary) {
			t.Fatalf("panic recovery leaked panic value: %s", out)
		}
	})

	t.Run("partial_write_panic_aborts_handler", func(t *testing.T) {
		var buf bytes.Buffer
		log := auditlog.New(&buf, 10)
		const canary = "partial-panic-secret-999"
		h := &Handler{
			log: log,
			control: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte("partial"))
				panic(canary)
			}),
		}
		rec := httptest.NewRecorder()
		var caught any
		func() {
			defer func() { caught = recover() }()
			h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/gw/v1/capabilities", nil))
		}()
		if caught != http.ErrAbortHandler {
			t.Fatalf("recovered = %v, want http.ErrAbortHandler", caught)
		}
		if rec.Body.String() != "partial" {
			t.Fatalf("body = %q, want %q without appended 500 text", rec.Body.String(), "partial")
		}
		out := buf.String()
		if !strings.Contains(out, `"msg":"http_handler_panic"`) || !strings.Contains(out, `"stack":[`) {
			t.Fatalf("expected panic log with stack, got: %s", out)
		}
		if strings.Contains(out, canary) {
			t.Fatalf("panic recovery leaked panic value: %s", out)
		}
	})

	t.Run("repanics_ErrAbortHandler", func(t *testing.T) {
		var buf bytes.Buffer
		log := auditlog.New(&buf, 10)
		h := &Handler{
			log: log,
			control: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic(http.ErrAbortHandler)
			}),
		}
		var caught any
		func() {
			defer func() { caught = recover() }()
			h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/gw/v1/capabilities", nil))
		}()
		if caught != http.ErrAbortHandler {
			t.Fatalf("recovered = %v, want http.ErrAbortHandler", caught)
		}
		if buf.Len() != 0 {
			t.Fatalf("unexpected log on ErrAbortHandler: %s", buf.String())
		}
	})
}
