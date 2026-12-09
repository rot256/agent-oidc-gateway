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
	const tsig = "fixture-tsig-key"
	const plain = `{"zone":{"name":"example.com","tsig_key":"` + tsig + `"}}`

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
			name    string
			ae      string
			ce      string
			payload []byte
		}{
			{"gzip", "gzip", "gzip", buf.Bytes()},
			{"brotli", "br, gzip", "br", br},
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
					w.Header().Set("Trailer", "X-Late")
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(tc.payload)
					w.Header().Set("X-Late", "dropped")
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
				if got := res.Header.Get("Content-Length"); got != strconv.Itoa(len(tc.payload)) {
					t.Errorf("Content-Length = %q, want %d", got, len(tc.payload))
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

	t.Run("zone_routes_force_identity_and_filter_tsig", func(t *testing.T) {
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
				up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
				tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

				req := httptest.NewRequest(http.MethodGet, "https://gateway.internal/hcloud/staging/v1/zones", nil)
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set("Accept-Encoding", "gzip, br")
				rec := httptest.NewRecorder()
				enrolled.WithTLSPeer(h.proxy).ServeHTTP(rec, req)

				if gotAE != "identity" {
					t.Errorf("zone upstream Accept-Encoding = %q, want identity", gotAE)
				}
				if rec.Code != tc.status {
					t.Fatalf("status = %d, want %d", rec.Code, tc.status)
				}
				if tc.status == http.StatusOK {
					if strings.Contains(rec.Body.String(), tsig) || !strings.Contains(rec.Body.String(), "[REDACTED]") {
						t.Fatalf("zone response did not filter tsig_key: %s", rec.Body.String())
					}
				}
			})
		}
	})
}

func TestOrdinaryResponseEdgeCases(t *testing.T) {
	for _, tc := range []struct {
		name           string
		upstreamStatus int
		payload        []byte
		wantStatus     int
		wantReason     string
		wantBody       string
	}{
		{"oversize", 200, bytes.Repeat([]byte("x"), maxResponseBytes+1), 502, "invalid_response", "upstream returned an invalid response\n"},
		{"empty", 200, nil, 200, "", ""},
		{"no content", 204, nil, 204, "", ""},
		{"not modified", 304, nil, 304, "", ""},
		{"unexpected upgrade", 101, nil, 502, "unexpected_upgrade", "unexpected protocol upgrade from upstream\n"},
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
			if rec.Code != tc.wantStatus || rec.Body.String() != tc.wantBody {
				t.Fatalf("status = %d, body size = %d, want %d and %q", rec.Code, rec.Body.Len(), tc.wantStatus, tc.wantBody)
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
