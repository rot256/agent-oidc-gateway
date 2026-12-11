package agenthttp

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func TestNewServerErrorLogEmitsFixedEventWithoutText(t *testing.T) {
	var buf bytes.Buffer
	log := auditlog.New(&buf, 10)
	srv := NewServer(&Handler{log: log})
	if srv.ErrorLog == nil {
		t.Fatal("NewServer ErrorLog is nil")
	}
	const canary = "secret-bearer-token-12345"
	srv.ErrorLog.Printf("http: Accept error with %s", canary)

	out := buf.String()
	if !strings.Contains(out, `"msg":"http_server_error"`) ||
		!strings.Contains(out, `"server":"agent"`) {
		t.Fatalf("expected http_server_error event, got: %s", out)
	}
	if strings.Contains(out, `"kind"`) {
		t.Fatalf("ErrorLog unexpectedly parsed prose into kind: %s", out)
	}
	if strings.Contains(out, canary) || strings.Contains(out, "Accept error") {
		t.Fatalf("ErrorLog leaked raw message text: %s", out)
	}
	if tail := log.Tail(); len(tail) != 1 || tail[0].Message != "http_server_error" {
		t.Fatalf("expected http_server_error in audit ring, got %+v", tail)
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

type countingBody struct {
	io.ReadCloser
	readN *atomic.Int64
}

func (c *countingBody) Read(p []byte) (int, error) {
	n, err := c.ReadCloser.Read(p)
	c.readN.Add(int64(n))
	return n, err
}

func TestHetznerChunkedBodyCapThroughAgentServer(t *testing.T) {
	const testCap int64 = 256

	var upstreamHits atomic.Int32
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamHits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"server":{"id":1,"name":"ok"}}`)
	}))
	defer upstream.Close()
	upstreamCA := string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: upstream.Certificate().Raw,
	}))

	cfg := &config.Config{
		Instance: "test-gw",
		StatusPage: config.StatusPageConfig{
			Addr:    "127.0.0.1:8444",
			BaseURL: "https://status.example.internal",
		},
		IDP: config.IDPConfig{
			Issuer:   "https://idp.example.com",
			ClientID: "test-ui",
		},
		CredentialGroups: map[string][]string{
			"all-hcloud": {"hcloud:* *"},
		},
		Access: map[string]*config.AccessEntry{
			config.BuiltinPermSessions: {Principals: []string{"user:approver"}},
			config.BuiltinPermRevoke:   {Principals: []string{"user:approver"}},
			"all-hcloud":               {None: true},
		},
		Lifetimes: config.LifetimesConfig{
			LifetimeBounds: config.LifetimeBounds{Idle: new(config.Lifetime(1 * time.Hour))},
		},
		Hetzner: hetznerpolicy.HetznerConfig{
			Projects: map[string]hetznerpolicy.HetznerProjectConfig{
				"staging": {Token: secret.New("hc-test-secret-token"), Description: "Staging"},
			},
		},
	}

	var logBuf bytes.Buffer
	log := auditlog.New(&logBuf, 200)
	svc, err := credservice.NewUnlocked(enrolled.Config(t, cfg, time.Now()), log)
	if err != nil {
		t.Fatalf("NewUnlocked: %v", err)
	}
	defer func() { _ = svc.Close() }()

	// Enroll a peer and issue a real Hetzner project bearer bound to 127.0.0.1.
	ctrl := svc.AgentHandler()
	peer, _ := enrolled.Request(t, ctrl, enrolled.Origin, enrolled.Token, "hetzner")
	identity, err := svc.Admit(peer)
	if err != nil {
		t.Fatalf("Admit: %v", err)
	}
	grantRes, err := svc.RequestAccess(t.Context(), credservice.RequestAccessInput{
		Identity: identity, Lifetime: "default",
		Pairs: []credservice.PairInput{{Permission: "hcloud:write", Target: "staging"}},
	})
	if err != nil || !grantRes.GrantedImmediately {
		t.Fatalf("RequestAccess: %+v, %v", grantRes, err)
	}
	issueReq := httptest.NewRequest(http.MethodPost, enrolled.Origin+"/gw/v1/bearers", strings.NewReader(`{"audience":"hetzner/staging"}`))
	issueReq.TLS = peer.TLS
	issueReq.RemoteAddr = "127.0.0.1:44444"
	issueRec := httptest.NewRecorder()
	ctrl.ServeHTTP(issueRec, issueReq)
	var issued struct {
		Token string `json:"token"`
	}
	if err := json.Unmarshal(issueRec.Body.Bytes(), &issued); err != nil || issueRec.Code != http.StatusOK || issued.Token == "" {
		t.Fatalf("issue bearer: status=%d body=%q err=%v", issueRec.Code, issueRec.Body.String(), err)
	}

	h := New(svc, log,
		hcloudproxy.WithCloudBaseURL(upstream.URL+"/v1"),
		hcloudproxy.WithUpstreamCA(upstreamCA),
		hcloudproxy.WithMaxRequestBodyBytes(testCap),
	)
	defer h.CloseIdleConnections()

	// Start a real http.Server via NewServer(h) serving TLS HTTP/1.1.
	startServer := func(t *testing.T, handler http.Handler) string {
		t.Helper()
		tcpLn, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen: %v", err)
		}
		tlsLn := tls.NewListener(tcpLn, &tls.Config{
			Certificates: upstream.TLS.Certificates,
			NextProtos:   []string{"http/1.1"},
		})
		srv := NewServer(h)
		if handler != nil {
			srv.Handler = handler
		}
		go func() { _ = srv.Serve(tlsLn) }()
		t.Cleanup(func() { _ = srv.Close() })
		return tcpLn.Addr().String()
	}

	dialHTTP1 := func(t *testing.T, addr string) *tls.Conn {
		t.Helper()
		conn, err := tls.Dial("tcp", addr, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"http/1.1"},
		})
		if err != nil {
			t.Fatalf("tls.Dial: %v", err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		return conn
	}

	writeChunk := func(w io.Writer, data string) error {
		_, err := fmt.Fprintf(w, "%x\r\n%s\r\n", len(data), data)
		return err
	}

	t.Run("paused_sender_at_cap_plus_one_receives_prompt_413", func(t *testing.T) {
		upstreamHits.Store(0)
		addr := startServer(t, nil) // unmodified NewServer(h)
		conn := dialHTTP1(t, addr)
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		reqHead := fmt.Sprintf(
			"POST /hcloud/staging/v1/servers HTTP/1.1\r\n"+
				"Host: %s\r\n"+
				"Authorization: Bearer %s\r\n"+
				"Content-Type: application/json\r\n"+
				"Transfer-Encoding: chunked\r\n\r\n",
			addr, issued.Token,
		)
		if _, err := io.WriteString(conn, reqHead); err != nil {
			t.Fatalf("write headers: %v", err)
		}
		// Send cap bytes, then 1 byte (cap+1 total), and pause without sending
		// the terminating 0-length chunk or closing the write side.
		first := `{"name":"s"}` + strings.Repeat(" ", int(testCap)-len(`{"name":"s"}`))
		if err := writeChunk(conn, first); err != nil {
			t.Fatalf("write first chunk: %v", err)
		}
		if err := writeChunk(conn, " "); err != nil {
			t.Fatalf("write cap+1 chunk: %v", err)
		}

		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatalf("ReadResponse while paused at cap+1: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read 413 body: %v", err)
		}
		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d (%q), want 413", resp.StatusCode, string(body))
		}
		if !resp.Close {
			t.Fatalf("expected Connection: close on 413, got headers %v", resp.Header)
		}
		if !strings.Contains(string(body), hcloudproxy.ErrRequestBodyTooLarge.Error()) {
			t.Fatalf("body = %q, want %q", string(body), hcloudproxy.ErrRequestBodyTooLarge.Error())
		}
		if upstreamHits.Load() != 0 {
			t.Fatalf("over-cap request reached upstream %d times", upstreamHits.Load())
		}
	})

	t.Run("oversized_chunked_upload_reads_at_most_cap_plus_one", func(t *testing.T) {
		upstreamHits.Store(0)
		var bodyBytesRead atomic.Int64
		// Wrap ONLY r.Body so w stays the real net/http ResponseWriter.
		countingHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = &countingBody{ReadCloser: r.Body, readN: &bodyBytesRead}
			h.ServeHTTP(w, r)
		})
		addr := startServer(t, countingHandler)
		conn := dialHTTP1(t, addr)
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		reqHead := fmt.Sprintf(
			"POST /hcloud/staging/v1/servers HTTP/1.1\r\n"+
				"Host: %s\r\n"+
				"Authorization: Bearer %s\r\n"+
				"Content-Type: application/json\r\n"+
				"Transfer-Encoding: chunked\r\n\r\n",
			addr, issued.Token,
		)
		if _, err := io.WriteString(conn, reqHead); err != nil {
			t.Fatalf("write headers: %v", err)
		}
		// Send cap+1 bytes, then keep streaming 512 KiB of extra chunks in the
		// background while reading the response; the server must reply 413
		// promptly without reading past cap+1 body bytes.
		payload := `{"name":"big"}` + strings.Repeat(" ", int(testCap)-len(`{"name":"big"}`)+1)
		if err := writeChunk(conn, payload); err != nil {
			t.Fatalf("write initial chunk: %v", err)
		}
		writerDone := make(chan struct{})
		go func() {
			defer close(writerDone)
			extra := strings.Repeat("a", 4096)
			for range 128 {
				if err := writeChunk(conn, extra); err != nil {
					return
				}
			}
			_, _ = io.WriteString(conn, "0\r\n\r\n")
		}()

		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
		if err != nil {
			_ = conn.Close()
			<-writerDone
			t.Fatalf("ReadResponse: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		_ = conn.Close()
		<-writerDone

		if resp.StatusCode != http.StatusRequestEntityTooLarge {
			t.Fatalf("status = %d, want 413", resp.StatusCode)
		}
		if !resp.Close {
			t.Fatalf("expected Connection: close on 413, got headers %v", resp.Header)
		}
		if got := bodyBytesRead.Load(); got > testCap+1 {
			t.Fatalf("server read %d body bytes, want at most cap+1 (%d)", got, testCap+1)
		}
		if upstreamHits.Load() != 0 {
			t.Fatalf("over-cap request reached upstream %d times", upstreamHits.Load())
		}
	})

	t.Run("exact_at_cap_chunked_upload_succeeds", func(t *testing.T) {
		upstreamHits.Store(0)
		addr := startServer(t, nil)
		conn := dialHTTP1(t, addr)
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))

		reqHead := fmt.Sprintf(
			"POST /hcloud/staging/v1/servers HTTP/1.1\r\n"+
				"Host: %s\r\n"+
				"Authorization: Bearer %s\r\n"+
				"Content-Type: application/json\r\n"+
				"Transfer-Encoding: chunked\r\n\r\n",
			addr, issued.Token,
		)
		exact := `{"name":"exact"}` + strings.Repeat(" ", int(testCap)-len(`{"name":"exact"}`))
		if int64(len(exact)) != testCap {
			t.Fatalf("len(exact) = %d, want %d", len(exact), testCap)
		}
		if _, err := io.WriteString(conn, reqHead); err != nil {
			t.Fatalf("write headers: %v", err)
		}
		if err := writeChunk(conn, exact[:100]); err != nil {
			t.Fatalf("write chunk 1: %v", err)
		}
		if err := writeChunk(conn, exact[100:]); err != nil {
			t.Fatalf("write chunk 2: %v", err)
		}
		if _, err := io.WriteString(conn, "0\r\n\r\n"); err != nil {
			t.Fatalf("write terminating chunk: %v", err)
		}

		resp, err := http.ReadResponse(bufio.NewReader(conn), &http.Request{Method: http.MethodPost})
		if err != nil {
			t.Fatalf("ReadResponse: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			t.Fatalf("read body: %v", err)
		}
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("exact-at-cap status = %d (%q), want 201", resp.StatusCode, string(body))
		}
		if upstreamHits.Load() != 1 {
			t.Fatalf("upstreamHits = %d, want 1", upstreamHits.Load())
		}
	})
}
