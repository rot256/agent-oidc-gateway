package tlsutil

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/tcptest"
)

type syncLogBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncLogBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncLogBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// TestWrapHandshakeListenerKeepsTLSNoiseOutOfHTTPServerAndRing verifies that
// WrapHandshakeListener runs TLS handshakes explicitly before http.Server sees
// connections, classifies failures by typed error without touching the audit
// ring, and delivers completed *tls.Conn connections to http.Server with r.TLS
// populated.
func TestWrapHandshakeListenerKeepsTLSNoiseOutOfHTTPServerAndRing(t *testing.T) {
	certPEM, keyPEM := testLeafCertPEM(t, "handshake.internal")
	innerLn, err := WrapWithReloaderLimit(tcptest.Listen(t), testReloader(t, certPEM, keyPEM), 32)
	if err != nil {
		t.Fatalf("WrapWithReloaderLimit: %v", err)
	}

	var logBuf syncLogBuffer
	log := auditlog.New(&logBuf, 5)
	log.Info("important_event", "k", "v")

	var (
		mu    sync.Mutex
		kinds []auditlog.TLSHandshakeErrorKind
	)
	wrapped := WrapHandshakeListener(innerLn, 150*time.Millisecond, func(hsErr error) {
		mu.Lock()
		kinds = append(kinds, auditlog.ClassifyTLSHandshakeError(hsErr))
		mu.Unlock()
		log.LogTLSHandshakeError("agent", hsErr)
	})

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.TLS == nil || !r.TLS.HandshakeComplete {
				http.Error(w, "missing TLS state", http.StatusInternalServerError)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, "ok")
		}),
		ErrorLog: log.HTTPServerErrorLogger("agent"),
	}
	serveDone := make(chan struct{})
	go func() {
		defer close(serveDone)
		_ = srv.Serve(wrapped)
	}()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		<-serveDone
	})

	addr := wrapped.Addr().String()

	// 1. Plaintext HTTP request to TLS listener -> typed tls.RecordHeaderError.
	for range 8 {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial plaintext: %v", err)
		}
		_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: handshake.internal\r\n\r\n")
		_, _ = io.Copy(io.Discard, c)
		_ = c.Close()
	}

	// 2. Immediate TCP close -> typed io.EOF.
	for range 4 {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial eof: %v", err)
		}
		_ = c.Close()
	}

	// 3. Stalled TCP client (never sends ClientHello) -> typed timeout.
	stall, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial stall: %v", err)
	}
	defer stall.Close()
	_ = stall.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	_, _ = stall.Read(one[:])

	// Wait for all 13 failed handshakes to be reported.
	deadline := time.Now().Add(3 * time.Second)
	for {
		mu.Lock()
		n := len(kinds)
		mu.Unlock()
		if n >= 13 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected >=13 handshake errors, got %d", n)
		}
		time.Sleep(10 * time.Millisecond)
	}

	// 4. Valid TLS 1.3 + X25519MLKEM768 client request must still succeed.
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(certPEM) {
		t.Fatal("AppendCertsFromPEM failed")
	}
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: GatewayClientConfig("handshake.internal", pool),
		},
		Timeout: 5 * time.Second,
	}
	defer client.CloseIdleConnections()
	resp, err := client.Get("https://" + addr + "/ping")
	if err != nil {
		t.Fatalf("valid TLS request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || string(body) != "ok" {
		t.Fatalf("valid TLS response = (%d, %q), want (200, ok)", resp.StatusCode, string(body))
	}

	// Verify typed classification saw record_header, eof, and timeout.
	mu.Lock()
	seen := make(map[auditlog.TLSHandshakeErrorKind]int)
	for _, k := range kinds {
		seen[k]++
	}
	mu.Unlock()
	if seen[auditlog.TLSHandshakeErrorRecordHeader] == 0 {
		t.Fatalf("expected record_header handshake error, saw %v", seen)
	}
	if seen[auditlog.TLSHandshakeErrorEOF] == 0 {
		t.Fatalf("expected eof handshake error, saw %v", seen)
	}
	if seen[auditlog.TLSHandshakeErrorTimeout] == 0 {
		t.Fatalf("expected timeout handshake error, saw %v", seen)
	}

	// Verify http.Server never saw any failed handshakes and the audit ring
	// retained important_event with zero evictions.
	logs := logBuf.String()
	if strings.Contains(logs, `"msg":"http_server_error"`) {
		t.Fatalf("http.Server unexpectedly logged http_server_error for failed handshakes:\n%s", logs)
	}
	if !strings.Contains(logs, `"msg":"tls_handshake_error"`) {
		t.Fatalf("expected tls_handshake_error events in stderr output:\n%s", logs)
	}
	if tail := log.Tail(); len(tail) != 1 || tail[0].Message != "important_event" {
		t.Fatalf("TLS handshake failures entered or evicted audit ring: %+v", tail)
	}
}
