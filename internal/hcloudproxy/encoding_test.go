package hcloudproxy

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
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
			h.proxy = NewHandler(h.auth, nil, WithCloudBaseURL(up.URL+"/v1"), WithUpstreamCA(string(ca)))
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

func TestOrdinaryResponseRequiresBoundedJSON(t *testing.T) {
	var compressed bytes.Buffer
	zw := gzip.NewWriter(&compressed)
	_, _ = io.WriteString(zw, `{"token":"`+testStagingToken+`"}`)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name           string
		upstreamStatus int
		payload        []byte
		wantStatus     int
		wantReason     string
		wantBody       string
	}{
		{"undeclared gzip", 200, compressed.Bytes(), 502, "invalid_response", "upstream returned an invalid response\n"},
		{"non-JSON", 200, []byte("upstream debug " + testStagingToken), 502, "invalid_response", "upstream returned an invalid response\n"},
		{"oversize JSON", 200, []byte(`"` + strings.Repeat("x", maxResponseBytes-1) + `"`), 502, "invalid_response", "upstream returned an invalid response\n"},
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

func TestResponseScrubsDecodedJSONStrings(t *testing.T) {
	const projectToken = "fixture-secret/with-slash"
	const large = "9007199254740993123456789"
	const upstreamJSON = `{"\u0066ixture-secret/with-slash":"key-value","nested":["\u0066ixture-secret/with-slash","fixture-secret\/with-slash"],"large":` + large + `}`

	up := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+projectToken {
			t.Error("upstream request missing project token")
		}
		_, _ = io.WriteString(w, upstreamJSON)
	}))
	defer up.Close()
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: up.Certificate().Raw})
	h := newTestHarnessWithConfig(t, nil, func(cfg *config.Config) {
		p := cfg.Hetzner.Projects["staging"]
		p.Token = secret.New(projectToken)
		cfg.Hetzner.Projects["staging"] = p
	})
	h.proxy = NewHandler(h.auth, nil, WithCloudBaseURL(up.URL+"/v1"), WithUpstreamCA(string(ca)))
	t.Cleanup(h.proxy.CloseIdleConnections)
	tok, _, _ := h.grantToken(credservice.PairInput{Permission: "hcloud:read", Target: "staging"})

	for _, path := range []string{"/servers/10", "/zones"} {
		t.Run(path, func(t *testing.T) {
			rec := h.do(http.MethodGet, "/hcloud/staging/v1"+path, tok, "")
			if rec.Code != http.StatusOK {
				t.Fatalf("GET = %d, want 200", rec.Code)
			}
			// Compare serialized values so the test itself does not round numbers.
			var got map[string]json.RawMessage
			if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if len(got) != 3 || string(got["[REDACTED]"]) != `"key-value"` ||
				string(got["nested"]) != `["[REDACTED]","[REDACTED]"]` || string(got["large"]) != large {
				t.Fatalf("escaped value/key not scrubbed or number changed: %s", rec.Body.Bytes())
			}
		})
	}
}
