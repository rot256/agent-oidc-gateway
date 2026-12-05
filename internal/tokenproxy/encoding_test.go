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
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func encodingProxy(t *testing.T, handler http.HandlerFunc) (gw *httptest.Server, host string) {
	t.Helper()
	const secret = "enc-real-secret-0123456789"
	upstream, origin, caPEM := startTLSServerWithCA(t, handler)
	t.Cleanup(upstream.Close)
	auth := &staticAuth{tokens: map[string]*credservice.TokenAuthResult{
		encTok: {
			SessionID:   "sess-1",
			GrantID:     "gr-1",
			SecretName:  "enc-api",
			Destination: origin,
			SecretValue: secret,
			Inject:      config.InjectConfig{Header: "Authorization: Bearer {}"},
			UpstreamCA:  caPEM,
		},
	}}
	proxy := NewHandler(auth, auditlog.New(io.Discard, 10))
	t.Cleanup(proxy.CloseIdleConnections)
	gw = httptest.NewServer(proxy)
	t.Cleanup(gw.Close)
	return gw, strings.TrimPrefix(origin, "https://")
}

const encTok = "gwt_CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"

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

func TestHandler_UnaskedEncodingFailsClosed(t *testing.T) {
	for _, enc := range []string{"br", "zstd", "deflate", "gzip, br"} {
		t.Run(enc, func(t *testing.T) {
			gw, host := encodingProxy(t, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Encoding", enc)
				_, _ = w.Write([]byte("\x1b\x00opaque-compressed-bytes enc-real-secret-0123456789"))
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
		})
	}
}
