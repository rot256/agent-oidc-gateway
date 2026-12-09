package tokenproxy

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func encodingProxy(t *testing.T, handler http.HandlerFunc) (gw *httptest.Server, host string) {
	t.Helper()
	return encodingProxyLog(t, io.Discard, handler)
}

func encodingProxyLog(t *testing.T, logw io.Writer, handler http.HandlerFunc) (gw *httptest.Server, host string) {
	t.Helper()
	const secretVal = "enc-real-secret-0123456789"
	upstream, origin, caPEM := startTLSServerWithCA(t, handler)
	t.Cleanup(upstream.Close)
	auth := &staticAuth{tokens: map[string]*credservice.TokenAuthResult{
		encTok: {
			SessionID:   "sess-1",
			GrantID:     "gr-1",
			SecretName:  "enc-api",
			Destination: origin,
			SecretValue: secret.New(secretVal),
			Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
			UpstreamCA:  caPEM,
		},
	}}
	proxy := NewHandler(auth, auditlog.New(logw, 10))
	t.Cleanup(proxy.CloseIdleConnections)
	gw = httptest.NewServer(enrolled.WithTLSPeer(proxy))
	t.Cleanup(gw.Close)
	return gw, strings.TrimPrefix(origin, "https://")
}

const encTok = "gwd_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"

// rawClient does not decode responses, so the test sees exactly what the
// proxy sent.
func rawClient() *http.Client {
	return &http.Client{Transport: &http.Transport{DisableCompression: true}}
}

func TestHandler_GzipResponseIsDecodedAndScrubbed(t *testing.T) {
	var gotAE string
	gw, host := encodingProxy(t, func(w http.ResponseWriter, r *http.Request) {
		gotAE = r.Header.Get("Accept-Encoding")
		echo := []byte(`{"echo":"` + r.Header.Get("Authorization") + `"}`)
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			var buf bytes.Buffer
			zw := gzip.NewWriter(&buf)
			_, _ = zw.Write(echo)
			_ = zw.Close()
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(buf.Bytes())
			return
		}
		_, _ = w.Write(echo)
	})
	req, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+host+"/echo", nil)
	req.Header.Set("Authorization", "Bearer "+encTok)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := rawClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}
	if gotAE != "gzip" {
		t.Fatalf("upstream Accept-Encoding = %q, want the transport's gzip", gotAE)
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "" {
		t.Fatalf("agent got Content-Encoding %q, want a decoded body", ce)
	}
	if strings.Contains(string(body), "enc-real-secret") || !strings.Contains(string(body), redactedPlaceholder) {
		t.Fatalf("secret not scrubbed from gzip response: %q", body)
	}
}

func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

func TestHandler_UnaskedEncodingFailsClosed(t *testing.T) {
	cases := map[string][]string{
		"br":                 {"br"},
		"zstd":               {"zstd"},
		"deflate":            {"deflate"},
		"stack in one field": {"gzip, br"},
		"gzip twice":         {"gzip, gzip"},
		"two fields":         {"gzip", "br"}, // the transport would only see the first
		"two gzip fields":    {"gzip", "gzip"},
		"unknown":            {"x-custom"},
		"empty item":         {"gzip,"},
		"marker not logged":  {"x-enc-LOGMARKER"},
	}
	for name, encs := range cases {
		t.Run(name, func(t *testing.T) {
			var logBuf bytes.Buffer
			gw, host := encodingProxyLog(t, &logBuf, func(w http.ResponseWriter, r *http.Request) {
				w.Header()["Content-Encoding"] = encs
				_, _ = w.Write(gzipBytes(t, []byte("opaque-compressed-bytes enc-real-secret-0123456789")))
			})
			req, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+host+"/echo", nil)
			req.Header.Set("Authorization", "Bearer "+encTok)
			resp, err := rawClient().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadGateway {
				t.Fatalf("status %d, want 502", resp.StatusCode)
			}
			if strings.Contains(string(body), "opaque") || strings.Contains(string(body), "enc-real-secret") {
				t.Fatalf("upstream body forwarded: %q", body)
			}
			if strings.Contains(logBuf.String(), "LOGMARKER") {
				t.Fatal("upstream-controlled encoding value logged")
			}
		})
	}
}

func TestHandler_GzipEdgeCases(t *testing.T) {
	plain := []byte(`{"echo":"enc-real-secret-0123456789"}`)
	t.Run("mixed case with whitespace", func(t *testing.T) {
		gw, host := encodingProxy(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header()["Content-Encoding"] = []string{" GZip ", "identity"}
			_, _ = w.Write(gzipBytes(t, plain))
		})
		status, body, _ := encGet(t, gw, host)
		if status != 200 || strings.Contains(body, "enc-real-secret") || !strings.Contains(body, redactedPlaceholder) {
			t.Fatalf("status %d body %q", status, body)
		}
	})
	t.Run("corrupt gzip", func(t *testing.T) {
		gw, host := encodingProxy(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write([]byte("not gzip enc-real-secret-0123456789"))
		})
		status, body, _ := encGet(t, gw, host)
		if status != http.StatusBadGateway || strings.Contains(body, "enc-real-secret") {
			t.Fatalf("status %d body %q", status, body)
		}
	})
	t.Run("encoding declared in trailers", func(t *testing.T) {
		gw, host := encodingProxy(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Trailer", "Content-Encoding, X-Late")
			_, _ = w.Write(plain)
			w.Header().Set("Content-Encoding", "br")
			w.Header().Set("X-Late", "enc-real-secret-0123456789")
		})
		status, body, resp := encGet(t, gw, host)
		if status != 200 || strings.Contains(body, "enc-real-secret") {
			t.Fatalf("status %d body %q", status, body)
		}
		if len(resp.Trailer) != 0 || resp.Header.Get("Trailer") != "" {
			t.Fatalf("trailers forwarded: %v %v", resp.Trailer, resp.Header)
		}
	})
	t.Run("streamed gzip", func(t *testing.T) {
		gw, host := encodingProxy(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Content-Type", "text/event-stream")
			zw := gzip.NewWriter(w)
			for i := range 3 {
				_, _ = io.WriteString(zw, "data: event-"+string(rune('0'+i))+" enc-real-secret-0123456789\n\n")
				_ = zw.Flush()
				w.(http.Flusher).Flush()
			}
			_ = zw.Close()
		})
		status, body, resp := encGet(t, gw, host)
		if status != 200 || strings.Contains(body, "enc-real-secret") || strings.Count(body, redactedPlaceholder) != 3 {
			t.Fatalf("status %d body %q", status, body)
		}
		if resp.Header.Get("Content-Encoding") != "" {
			t.Fatal("decoded body still labelled gzip")
		}
	})
}

func encGet(t *testing.T, gw *httptest.Server, host string) (int, string, *http.Response) {
	t.Helper()
	req, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+host+"/echo", nil)
	req.Header.Set("Authorization", "Bearer "+encTok)
	resp, err := rawClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return resp.StatusCode, string(body), resp
}
