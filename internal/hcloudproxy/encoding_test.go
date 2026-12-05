package hcloudproxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
)

func TestResponseContentEncoding(t *testing.T) {
	const tsig = "fixture-tsig-key"
	const plain = `{"zone":{"name":"example.com","tsig_key":"` + tsig + `"},"echo":"` + testStagingToken + `"}`

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	// The same JSON compressed with Brotli.
	br, err := base64.StdEncoding.DecodeString("G24AwIzTFfOihHUPFFtTvn7JPZBTQJg6LH06OT8ofTvejm1JQBhHeYydL4m48mNn8KPSoF8N+RfH3tZxX76gap/j3EoBUB1zP0CTaz/Sup1qZbK6sb4GpK+W7bieH4SRYQ==")
	if err != nil {
		t.Fatal(err)
	}

	for _, tc := range []struct {
		name    string
		codings []string
		payload []byte
		status  int
	}{
		{"gzip", []string{"GZip"}, buf.Bytes(), http.StatusOK},
		{"brotli", []string{"br"}, br, http.StatusBadGateway},
		{"stacked", []string{"gzip, br"}, br, http.StatusBadGateway},
		{"multiple fields", []string{"gzip", "gzip"}, buf.Bytes(), http.StatusBadGateway},
		{"unknown", []string{"other"}, buf.Bytes(), http.StatusBadGateway},
		{"invalid gzip", []string{"gzip"}, []byte(plain), http.StatusBadGateway},
	} {
		t.Run(tc.name, func(t *testing.T) {
			up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Header.Get("Authorization") != "Bearer "+testStagingToken {
					t.Error("upstream request missing project token")
				}
				w.Header()["Content-Encoding"] = tc.codings
				w.Header().Set("X-Upstream", "fixture")
				w.Header().Set("Trailer", "Content-Encoding, X-Late")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(tc.payload)
				w.Header().Set("Content-Encoding", "other")
				w.Header().Set("X-Late", testStagingToken)
			}))
			defer up.Close()
			ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
			h := newTestHarness(t)
			h.proxy = NewHandler(h.svc, nil, WithCloudBaseURL(up.URL+"/v1"), WithUpstreamCA(string(ca)))
			t.Cleanup(h.proxy.CloseIdleConnections)
			tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

			for _, path := range []string{"/servers/10", "/zones"} {
				rec := h.do(http.MethodGet, "/hcloud/staging/v1"+path, tok, "")
				res := rec.Result()
				_ = res.Body.Close()
				if res.StatusCode != tc.status {
					t.Errorf("%s: status = %d, want %d", path, res.StatusCode, tc.status)
				}
				body := rec.Body.String()
				if strings.Contains(body, testStagingToken) || res.Header.Get("Content-Encoding") != "" || len(res.Trailer) != 0 {
					t.Errorf("%s: leaked token, content coding, or trailers", path)
				}
				if tc.status == http.StatusOK {
					if !strings.Contains(body, `"echo":"[REDACTED]"`) {
						t.Errorf("%s: missing scrubbed body: %s", path, body)
					}
					if path == "/zones" && strings.Contains(body, tsig) {
						t.Error("zone response leaked TSIG key")
					}
				} else if res.Header.Get("X-Upstream") != "" || body != "unsupported upstream content encoding\n" {
					t.Errorf("%s: rejected response forwarded upstream data", path)
				}
			}
		})
	}
}
