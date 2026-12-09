package tokenproxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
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

// rawClient does not add Accept-Encoding or auto-decompress responses, so the
// test sees exact wire bytes and headers.
func rawClient() *http.Client {
	return &http.Client{Transport: &http.Transport{DisableCompression: true}}
}

func gzipBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(b)
	_ = zw.Close()
	return buf.Bytes()
}

func TestHandler_AcceptEncodingAndEncodedResponsesPassThrough(t *testing.T) {
	gzPayload := gzipBytes(t, []byte(`{"ok":true,"payload":"hello world"}`))
	brPayload, err := base64.StdEncoding.DecodeString("G24AwIzTFfOihHUPFFtTvn7JPZBTQJg6LH06OT8ofTvejm1JQBhHeYydL4m48mNn8KPSoF8N+RfH3tZxX76gap/j3EoBUB1zP0CTaz/Sup1qZbK6sb4GpK+W7bieH4SRYQ==")
	if err != nil {
		t.Fatal(err)
	}
	zstdPayload := []byte("\x28\xb5\x2f\xfd\x00\x58\x29\x00\x00hello")

	cases := []struct {
		name            string
		reqAE           string
		respCE          []string
		payload         []byte
		setFixedLen     bool
		includeTrailers bool
	}{
		{
			name:        "gzip",
			reqAE:       "gzip",
			respCE:      []string{"gzip"},
			payload:     gzPayload,
			setFixedLen: true,
		},
		{
			name:        "br",
			reqAE:       "br, gzip",
			respCE:      []string{"br"},
			payload:     brPayload,
			setFixedLen: true,
		},
		{
			name:        "zstd",
			reqAE:       "zstd, br, gzip",
			respCE:      []string{"zstd"},
			payload:     zstdPayload,
			setFixedLen: true,
		},
		{
			name:    "stacked_encoding",
			reqAE:   "gzip, br",
			respCE:  []string{"gzip, br"},
			payload: brPayload,
		},
		{
			name:            "empty_accept_encoding_and_trailers_dropped",
			reqAE:           "",
			respCE:          nil,
			payload:         []byte(`{"plain":true}`),
			includeTrailers: true,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotAE string
			var gotHasAE bool
			gw, host := encodingProxy(t, func(w http.ResponseWriter, r *http.Request) {
				_, gotHasAE = r.Header["Accept-Encoding"]
				gotAE = r.Header.Get("Accept-Encoding")
				if len(tc.respCE) != 0 {
					w.Header()["Content-Encoding"] = tc.respCE
				}
				if tc.setFixedLen {
					w.Header().Set("Content-Length", strconv.Itoa(len(tc.payload)))
				}
				if tc.includeTrailers {
					w.Header().Set("Trailer", "X-Late")
				}
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(tc.payload)
				if tc.includeTrailers {
					w.Header().Set("X-Late", "dropped")
				}
			})

			req, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+host+"/data", nil)
			req.Header.Set("Authorization", "Bearer "+encTok)
			if tc.reqAE != "" {
				req.Header.Set("Accept-Encoding", tc.reqAE)
			}
			resp, err := rawClient().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}

			if resp.StatusCode != http.StatusOK {
				t.Fatalf("status = %d, want 200", resp.StatusCode)
			}
			if tc.reqAE == "" {
				if gotHasAE {
					t.Errorf("upstream got unexpected Accept-Encoding %q when agent sent none", gotAE)
				}
			} else if gotAE != tc.reqAE {
				t.Errorf("upstream Accept-Encoding = %q, want %q", gotAE, tc.reqAE)
			}
			if got := resp.Header["Content-Encoding"]; strings.Join(got, ",") != strings.Join(tc.respCE, ",") {
				t.Errorf("Content-Encoding = %v, want %v", got, tc.respCE)
			}
			if tc.setFixedLen {
				if got := resp.Header.Get("Content-Length"); got != strconv.Itoa(len(tc.payload)) {
					t.Errorf("Content-Length = %q, want %d", got, len(tc.payload))
				}
			}
			if !bytes.Equal(body, tc.payload) {
				t.Fatalf("body mismatch: got %x, want %x", body, tc.payload)
			}
			if len(resp.Trailer) != 0 || resp.Header.Get("Trailer") != "" {
				t.Errorf("hop-by-hop trailers forwarded: %v %v", resp.Trailer, resp.Header)
			}
		})
	}
}

func TestHandler_RangeResponsesPassThrough(t *testing.T) {
	fullBody := []byte("0123456789abcdef")

	cases := []struct {
		name         string
		reqRange     string
		reqIfRange   string
		respStatus   int
		contentType  string
		contentRange string
		payload      []byte
	}{
		{
			name:         "partial_206_byte_range",
			reqRange:     "bytes=2-7",
			reqIfRange:   `"etag-v1"`,
			respStatus:   http.StatusPartialContent,
			contentType:  "application/octet-stream",
			contentRange: "bytes 2-7/16",
			payload:      fullBody[2:8],
		},
		{
			name:         "content_range_on_200",
			reqRange:     "bytes=0-3",
			respStatus:   http.StatusOK,
			contentType:  "application/octet-stream",
			contentRange: "bytes 0-3/16",
			payload:      fullBody[0:4],
		},
		{
			name:        "multipart_byteranges",
			reqRange:    "bytes=0-1, 4-5",
			respStatus:  http.StatusPartialContent,
			contentType: "multipart/byteranges; boundary=example",
			payload:     []byte("--example\r\nContent-Range: bytes 0-1/16\r\n\r\n01\r\n--example--\r\n"),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var gotRange, gotIfRange string
			gw, host := encodingProxy(t, func(w http.ResponseWriter, r *http.Request) {
				gotRange = r.Header.Get("Range")
				gotIfRange = r.Header.Get("If-Range")
				w.Header().Set("Content-Type", tc.contentType)
				if tc.contentRange != "" {
					w.Header().Set("Content-Range", tc.contentRange)
				}
				w.Header().Set("Content-Length", strconv.Itoa(len(tc.payload)))
				w.WriteHeader(tc.respStatus)
				_, _ = w.Write(tc.payload)
			})

			req, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+host+"/blob", nil)
			req.Header.Set("Authorization", "Bearer "+encTok)
			req.Header.Set("Range", tc.reqRange)
			if tc.reqIfRange != "" {
				req.Header.Set("If-Range", tc.reqIfRange)
			}
			resp, err := rawClient().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			if err != nil {
				t.Fatal(err)
			}

			if gotRange != tc.reqRange {
				t.Errorf("upstream Range = %q, want %q", gotRange, tc.reqRange)
			}
			if gotIfRange != tc.reqIfRange {
				t.Errorf("upstream If-Range = %q, want %q", gotIfRange, tc.reqIfRange)
			}
			if resp.StatusCode != tc.respStatus {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.respStatus)
			}
			if got := resp.Header.Get("Content-Range"); got != tc.contentRange {
				t.Errorf("Content-Range = %q, want %q", got, tc.contentRange)
			}
			if got := resp.Header.Get("Content-Type"); got != tc.contentType {
				t.Errorf("Content-Type = %q, want %q", got, tc.contentType)
			}
			if got := resp.Header.Get("Content-Length"); got != strconv.Itoa(len(tc.payload)) {
				t.Errorf("Content-Length = %q, want %d", got, len(tc.payload))
			}
			if !bytes.Equal(body, tc.payload) {
				t.Fatalf("body = %q, want %q", body, tc.payload)
			}
		})
	}
}

func TestHandler_StreamedGzipPassThrough(t *testing.T) {
	var want bytes.Buffer
	gw, host := encodingProxy(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Type", "text/event-stream")
		zw := gzip.NewWriter(io.MultiWriter(w, &want))
		for i := range 3 {
			_, _ = io.WriteString(zw, "data: event-"+strconv.Itoa(i)+"\n\n")
			_ = zw.Flush()
			w.(http.Flusher).Flush()
		}
		_ = zw.Close()
	})
	req, _ := http.NewRequest(http.MethodGet, gw.URL+"/fwd/https/"+host+"/stream", nil)
	req.Header.Set("Authorization", "Bearer "+encTok)
	req.Header.Set("Accept-Encoding", "gzip")
	resp, err := rawClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
	if ce := resp.Header.Get("Content-Encoding"); ce != "gzip" {
		t.Fatalf("Content-Encoding = %q, want gzip", ce)
	}
	if !bytes.Equal(body, want.Bytes()) {
		t.Fatalf("streamed gzip bytes differed: got %d bytes, want %d", len(body), want.Len())
	}
}
