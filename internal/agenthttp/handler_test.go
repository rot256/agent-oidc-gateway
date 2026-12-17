package agenthttp

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"
	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy"
	"github.com/rot256/agent-oidc-gateway/internal/hcloudproxy/hetznerpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/quictest"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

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

func TestHetznerStreamingBodyCapThroughAgentServer(t *testing.T) {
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
	peer, _, clientCert := enrolled.ClientCertificate(t, ctrl, enrolled.Origin, enrolled.Token)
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

	var read atomic.Int64
	socket := quictest.Listen(t)
	cert, ca := quictest.Certificate(t)
	serverTLS, err := tlsutil.AgentServerConfig(cert, svc.AgentTLSOptions())
	if err != nil {
		t.Fatal(err)
	}
	quictest.Serve(t, socket, serverTLS, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Body = &countingBody{ReadCloser: r.Body, readN: &read}
		h.ServeHTTP(w, r)
	}), nil)
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(ca)
	tr := &http3.Transport{TLSClientConfig: &tls.Config{
		RootCAs: roots, Certificates: []tls.Certificate{clientCert},
	}}
	defer tr.Close()
	client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
	url := "https://" + socket.LocalAddr().String() + "/hcloud/staging/v1/servers"

	for _, tc := range []struct {
		name     string
		bytes    int64
		paused   bool
		want     int
		wantHits int32
	}{
		{"paused after one extra byte", testCap + 1, true, http.StatusRequestEntityTooLarge, 0},
		{"streaming excess", 512 << 10, false, http.StatusRequestEntityTooLarge, 0},
		{"exact limit", testCap, false, http.StatusCreated, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			upstreamHits.Store(0)
			read.Store(0)
			// No Content-Length. In the paused case the server must respond
			// before the client sends its FIN.
			reader, writer := io.Pipe()
			defer reader.Close()
			defer writer.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				const prefix = `{"name":"test"}`
				_, _ = io.WriteString(writer, prefix+strings.Repeat(" ", int(tc.bytes)-len(prefix)))
				if !tc.paused {
					_ = writer.Close()
				}
			}()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, url, reader)
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+issued.Token)
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			_ = reader.Close()
			<-done
			if resp.StatusCode != tc.want || upstreamHits.Load() != tc.wantHits {
				t.Fatalf("status %d, upstream hits %d, want %d and %d", resp.StatusCode, upstreamHits.Load(), tc.want, tc.wantHits)
			}
			if got, want := read.Load(), min(tc.bytes, testCap+1); got != want {
				t.Fatalf("read %d bytes, want %d", got, want)
			}
		})
	}
}
