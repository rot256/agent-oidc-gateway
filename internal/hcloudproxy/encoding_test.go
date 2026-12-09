package hcloudproxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

func TestResponseContentEncoding(t *testing.T) {
	const plain = `{"zone":{"id":200,"name":"example.com","mode":"primary","labels":{"env":"dev"}}}`

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	// Brotli-compressed payload.
	br, err := base64.StdEncoding.DecodeString("G24AwIzTFfOihHUPFFtTvn7JPZBTQJg6LH06OT8ofTvejm1JQBhHeYydL4m48mNn8KPSoF8N+RfH3tZxX76gap/j3EoBUB1zP0CTaz/Sup1qZbK6sb4GpK+W7bieH4SRYQ==")
	if err != nil {
		t.Fatal(err)
	}

	t.Run("ordinary_routes_passthrough_gzip_and_br", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			ae          string
			ce          string
			payload     []byte
			setFixedLen bool
			addTrailer  bool
		}{
			{"gzip_fixed_len", "gzip", "gzip", buf.Bytes(), true, false},
			{"brotli_chunked_trailer", "br, gzip", "br", br, false, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var gotAE string
				up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if r.Header.Get("Authorization") != "Bearer "+testStagingToken {
						t.Error("upstream request missing project token")
					}
					gotAE = r.Header.Get("Accept-Encoding")
					w.Header().Set("Content-Type", "application/json")
					w.Header().Set("Content-Encoding", tc.ce)
					if tc.setFixedLen {
						w.Header().Set("Content-Length", strconv.Itoa(len(tc.payload)))
					}
					if tc.addTrailer {
						w.Header().Set("Trailer", "X-Late")
					}
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(tc.payload)
					if tc.addTrailer {
						w.Header().Set("X-Late", "dropped")
					}
				}))
				defer up.Close()
				ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
				h := newTestHarness(t)
				h.proxy = NewHandler(h.auth, nil, WithCloudBaseURL(up.URL+"/v1"), WithUpstreamCA(string(ca)))
				t.Cleanup(h.proxy.CloseIdleConnections)
				tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

				req := httptest.NewRequest(http.MethodGet, "https://gateway.internal/hcloud/staging/v1/servers/10", nil)
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set("Accept-Encoding", tc.ae)
				rec := httptest.NewRecorder()
				enrolled.WithTLSPeer(h.proxy).ServeHTTP(rec, req)
				res := rec.Result()
				_ = res.Body.Close()

				if res.StatusCode != http.StatusOK {
					t.Fatalf("status = %d, want 200", res.StatusCode)
				}
				if gotAE != tc.ae {
					t.Errorf("upstream Accept-Encoding = %q, want %q", gotAE, tc.ae)
				}
				if got := res.Header.Get("Content-Encoding"); got != tc.ce {
					t.Errorf("Content-Encoding = %q, want %q", got, tc.ce)
				}
				if tc.setFixedLen {
					if got := res.Header.Get("Content-Length"); got != strconv.Itoa(len(tc.payload)) {
						t.Errorf("Content-Length = %q, want %d", got, len(tc.payload))
					}
				}
				if len(res.Trailer) != 0 || res.Header.Get("Trailer") != "" {
					t.Errorf("trailers forwarded: %v %v", res.Trailer, res.Header)
				}
				if !bytes.Equal(rec.Body.Bytes(), tc.payload) {
					t.Errorf("body mismatch: got %d bytes, want %d identical bytes", rec.Body.Len(), len(tc.payload))
				}
			})
		}
	})

	t.Run("projected_zone_reads_force_identity", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			ce      string
			payload []byte
			status  int
		}{
			{"plain", "", []byte(plain), http.StatusOK},
			{"compressed_fails_closed", "gzip", buf.Bytes(), http.StatusBadGateway},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var gotAE string
				calls := 0
				up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls++
					if calls == 1 {
						// Policy preflight zone lookup.
						w.WriteHeader(http.StatusOK)
						_, _ = w.Write([]byte(plain))
						return
					}
					gotAE = r.Header.Get("Accept-Encoding")
					if tc.ce != "" {
						w.Header().Set("Content-Encoding", tc.ce)
					}
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(tc.payload)
				}))
				defer up.Close()
				ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
				h := newTestHarness(t)
				h.proxy = NewHandler(h.auth, nil, WithCloudBaseURL(up.URL+"/v1"), WithUpstreamCA(string(ca)))
				t.Cleanup(h.proxy.CloseIdleConnections)
				tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"})

				req := httptest.NewRequest(http.MethodGet, "https://gateway.internal/hcloud/staging/v1/zones/example.com", nil)
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set("Accept-Encoding", "gzip, br")
				rec := httptest.NewRecorder()
				enrolled.WithTLSPeer(h.proxy).ServeHTTP(rec, req)

				if gotAE != "identity" {
					t.Errorf("projected zone upstream Accept-Encoding = %q, want identity", gotAE)
				}
				if rec.Code != tc.status {
					t.Fatalf("status = %d, want %d", rec.Code, tc.status)
				}
				if tc.status == http.StatusOK {
					if strings.Contains(rec.Body.String(), "labels") || !strings.Contains(rec.Body.String(), `"name":"example.com"`) {
						t.Fatalf("projected zone response unexpected: %s", rec.Body.String())
					}
				}
			})
		}
	})
}

func TestRangeHeadersPassthroughAndZoneWithheld(t *testing.T) {
	t.Run("ordinary_route_forwards_range_and_if_range", func(t *testing.T) {
		full := []byte("0123456789abcdef")
		for _, tc := range []struct {
			name         string
			reqRange     string
			reqIfRange   string
			respStatus   int
			contentType  string
			contentRange string
			payload      []byte
		}{
			{
				name:         "partial_206",
				reqRange:     "bytes=2-7",
				reqIfRange:   `"etag-v1"`,
				respStatus:   http.StatusPartialContent,
				contentType:  "application/octet-stream",
				contentRange: "bytes 2-7/16",
				payload:      full[2:8],
			},
			{
				name:        "multipart_byteranges",
				reqRange:    "bytes=0-1, 4-5",
				respStatus:  http.StatusPartialContent,
				contentType: "multipart/byteranges; boundary=example",
				payload:     []byte("--example\r\nContent-Range: bytes 0-1/16\r\n\r\n01\r\n--example--\r\n"),
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var gotRange, gotIfRange string
				up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					gotRange = r.Header.Get("Range")
					gotIfRange = r.Header.Get("If-Range")
					w.Header().Set("Content-Type", tc.contentType)
					if tc.contentRange != "" {
						w.Header().Set("Content-Range", tc.contentRange)
					}
					w.Header().Set("Content-Length", strconv.Itoa(len(tc.payload)))
					w.WriteHeader(tc.respStatus)
					_, _ = w.Write(tc.payload)
				}))
				defer up.Close()
				ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
				h := newTestHarness(t)
				h.proxy = NewHandler(h.auth, nil, WithCloudBaseURL(up.URL+"/v1"), WithUpstreamCA(string(ca)))
				t.Cleanup(h.proxy.CloseIdleConnections)
				tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

				req := httptest.NewRequest(http.MethodGet, "https://gateway.internal/hcloud/staging/v1/servers/10", nil)
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set("Range", tc.reqRange)
				if tc.reqIfRange != "" {
					req.Header.Set("If-Range", tc.reqIfRange)
				}
				rec := httptest.NewRecorder()
				enrolled.WithTLSPeer(h.proxy).ServeHTTP(rec, req)

				if gotRange != tc.reqRange {
					t.Errorf("upstream Range = %q, want %q", gotRange, tc.reqRange)
				}
				if gotIfRange != tc.reqIfRange {
					t.Errorf("upstream If-Range = %q, want %q", gotIfRange, tc.reqIfRange)
				}
				if rec.Code != tc.respStatus {
					t.Fatalf("status = %d, want %d", rec.Code, tc.respStatus)
				}
				if got := rec.Header().Get("Content-Range"); got != tc.contentRange {
					t.Errorf("Content-Range = %q, want %q", got, tc.contentRange)
				}
				if got := rec.Header().Get("Content-Type"); got != tc.contentType {
					t.Errorf("Content-Type = %q, want %q", got, tc.contentType)
				}
				if !bytes.Equal(rec.Body.Bytes(), tc.payload) {
					t.Fatalf("body = %q, want %q", rec.Body.String(), string(tc.payload))
				}
			})
		}
	})

	t.Run("projected_zone_read_withholds_range_and_if_range", func(t *testing.T) {
		var gotRange, gotIfRange string
		calls := 0
		up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls++
			if calls == 2 {
				gotRange = r.Header.Get("Range")
				gotIfRange = r.Header.Get("If-Range")
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"zone":{"id":200,"name":"example.com","labels":{"env":"dev"}}}`))
		}))
		defer up.Close()
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
		h := newTestHarness(t)
		h.proxy = NewHandler(h.auth, nil, WithCloudBaseURL(up.URL+"/v1"), WithUpstreamCA(string(ca)))
		t.Cleanup(h.proxy.CloseIdleConnections)
		tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"})

		req := httptest.NewRequest(http.MethodGet, "https://gateway.internal/hcloud/staging/v1/zones/example.com", nil)
		req.Header.Set("Authorization", "Bearer "+tok)
		req.Header.Set("Range", "bytes=0-10")
		req.Header.Set("If-Range", `"etag-z"`)
		rec := httptest.NewRecorder()
		enrolled.WithTLSPeer(h.proxy).ServeHTTP(rec, req)

		if gotRange != "" || gotIfRange != "" {
			t.Fatalf("projected zone route forwarded Range=%q If-Range=%q, want both empty", gotRange, gotIfRange)
		}
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d, want 200", rec.Code)
		}
		if strings.Contains(rec.Body.String(), "labels") {
			t.Fatalf("projected zone response included labels: %s", rec.Body.String())
		}
	})
}

func TestOrdinaryResponseEdgeCases(t *testing.T) {
	largeBody := bytes.Repeat([]byte("x"), (16<<20)+64<<10)
	for _, tc := range []struct {
		name           string
		upstreamStatus int
		payload        []byte
		wantStatus     int
		wantReason     string
		wantBody       []byte
	}{
		{"large_over_16mib_streams_through", 200, largeBody, 200, "", largeBody},
		{"empty", 200, nil, 200, "", nil},
		{"no content", 204, nil, 204, "", nil},
		{"not modified", 304, nil, 304, "", nil},
		{"unexpected upgrade", 101, nil, 502, "unexpected_upgrade", []byte("unexpected protocol upgrade from upstream\n")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("X-Upstream", "fixture")
				if tc.upstreamStatus == http.StatusSwitchingProtocols {
					w.Header().Set("Connection", "Upgrade")
					w.Header().Set("Upgrade", "websocket")
				}
				w.WriteHeader(tc.upstreamStatus)
				if len(tc.payload) != 0 {
					_, _ = w.Write(tc.payload)
				}
			}))
			defer up.Close()
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
			h := newTestHarness(t)
			h.proxy = NewHandler(h.auth, auditlog.New(h.logBuf, 100), WithCloudBaseURL(up.URL+"/v1"), WithUpstreamCA(string(ca)))
			t.Cleanup(h.proxy.CloseIdleConnections)
			tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

			rec := h.do(http.MethodGet, "/hcloud/staging/v1/servers/10", tok, "")
			if rec.Code != tc.wantStatus || !bytes.Equal(rec.Body.Bytes(), tc.wantBody) {
				t.Fatalf("status = %d, body size = %d, want %d and %d bytes", rec.Code, rec.Body.Len(), tc.wantStatus, len(tc.wantBody))
			}
			if tc.wantReason != "" {
				logs := h.logBuf.String()
				if rec.Header().Get("X-Upstream") != "" || !strings.Contains(logs, `"reason":"`+tc.wantReason+`"`) ||
					!strings.Contains(logs, `"decision":"deny"`) || strings.Contains(logs, testStagingToken) {
					t.Fatal("invalid upstream response was not denied and audited safely")
				}
			}
		})
	}
}

func TestUnboundedParsedBodies(t *testing.T) {
	pad := strings.Repeat("a", (4<<20)+64<<10)

	t.Run("request_body_over_4mib", func(t *testing.T) {
		var gotBodyLen int
		up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/images" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"images":[{"id":82,"name":"ubuntu-24.04","type":"system"}],"meta":{"pagination":{"page":1,"next_page":null,"last_page":1}}}`))
				return
			}
			b := new(bytes.Buffer)
			_, _ = b.ReadFrom(r.Body)
			gotBodyLen = b.Len()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"server":{"id":10}}`))
		}))
		defer up.Close()
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
		h := newTestHarness(t)
		h.proxy = NewHandler(h.auth, nil, WithCloudBaseURL(up.URL+"/v1"), WithUpstreamCA(string(ca)))
		t.Cleanup(h.proxy.CloseIdleConnections)
		tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging"})

		reqBody := `{"name":"big-srv","server_type":"cx22","image":"ubuntu-24.04","user_data":"` + pad + `"}`
		rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers", tok, reqBody)
		if rec.Code != http.StatusCreated {
			t.Fatalf("status = %d (%s), want 201", rec.Code, rec.Body.String())
		}
		if gotBodyLen <= 4<<20 {
			t.Fatalf("upstream received %d bytes, want > 4 MiB", gotBodyLen)
		}
	})

	t.Run("projected_zone_response_over_4mib", func(t *testing.T) {
		zonePayload := []byte(`{"zone":{"id":200,"name":"example.com","labels":{"note":"` + pad + `"}}}`)
		up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(zonePayload)
		}))
		defer up.Close()
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
		h := newTestHarness(t)
		h.proxy = NewHandler(h.auth, nil, WithCloudBaseURL(up.URL+"/v1"), WithUpstreamCA(string(ca)))
		t.Cleanup(h.proxy.CloseIdleConnections)
		tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:dns", Target: "staging/example.com/www"})

		rec := h.do(http.MethodGet, "/hcloud/staging/v1/zones/example.com", tok, "")
		if rec.Code != http.StatusOK {
			t.Fatalf("status = %d (%s), want 200", rec.Code, rec.Body.String())
		}
		if rec.Body.String() != `{"zone":{"id":200,"name":"example.com"}}` {
			t.Fatalf("large projected zone response = %s", rec.Body.String())
		}
	})

	t.Run("preflight_get_over_4mib", func(t *testing.T) {
		preflightPayload := []byte(`{"server":{"id":10,"name":"dev-srv","labels":{"env":"dev"},"description":"` + pad + `"}}`)
		up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet && r.URL.Path == "/v1/servers/10" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(preflightPayload)
				return
			}
			if r.Method == http.MethodPost && r.URL.Path == "/v1/servers/10/actions/poweroff" {
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"action":{"id":1}}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		}))
		defer up.Close()
		ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
		h := newTestHarness(t)
		h.proxy = NewHandler(h.auth, nil, WithCloudBaseURL(up.URL+"/v1"), WithUpstreamCA(string(ca)))
		t.Cleanup(h.proxy.CloseIdleConnections)
		tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:write", Target: "staging[env=dev]"})

		rec := h.do(http.MethodPost, "/hcloud/staging/v1/servers/10/actions/poweroff", tok, "")
		if rec.Code != http.StatusCreated {
			t.Fatalf("status = %d (%s), want 201", rec.Code, rec.Body.String())
		}
	})
}
