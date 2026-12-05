//go:build e2e

package e2e_test

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/mcpserver"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

const rotatedSecondarySecret = "integration-secondary-rotated-0123456789"

type integrationProxy struct {
	rotated atomic.Bool
	secrets map[string]secretpolicy.SecretConfig
}

func integrationTLS(t *testing.T, f *integration, handler http.Handler) string {
	t.Helper()
	server := httptest.NewUnstartedServer(handler)
	server.TLS = &tls.Config{Certificates: []tls.Certificate{f.pki.leafCert}, MinVersion: tls.VersionTLS13}
	server.StartTLS()
	t.Cleanup(server.Close)
	return server.URL
}

func configureIntegrationProxy(t *testing.T, f *integration) integrationScenario {
	f.proxy = startIntegrationProxy(t, f)
	return integrationScenario{
		config:   map[string]any{"secrets": f.proxy.secrets},
		approval: []mcpserver.PairArg{f.proxy.pair("inference")},
		probe: func(t *testing.T, s *integrationSession, allowed bool) {
			f.proxy.check(t, f, s.token, allowed)
		},
	}
}

func startIntegrationProxy(t *testing.T, f *integration) *integrationProxy {
	t.Helper()
	const secret = "integration-inference-upstream-0123456789"
	const secondary = "integration-secondary-upstream-0123456789"
	f.private = append(f.private, secret, secondary, rotatedSecondarySecret)
	proxy := &integrationProxy{}
	upstream := integrationTLS(t, f, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := secret
		if strings.HasPrefix(r.Host, "localhost:") {
			want = secondary
			if proxy.rotated.Load() {
				want = rotatedSecondarySecret
			}
		}
		if r.Header.Get("Authorization") != "Bearer "+want {
			http.Error(w, "wrong upstream authorization", http.StatusUnauthorized)
			return
		}
		switch r.Method + " " + r.URL.Path {
		case "GET /v1/models":
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("X-Upstream-Canary", want)
			fmt.Fprintf(w, `{"data":[{"id":"fixture-model","object":"model"}],"canary":%q}`, want)
		case "POST /v1/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "data: {\"id\":\"fixture-chunk\",\"canary\":%q,\"padding\":%q}\n\n", want, strings.Repeat("x", 512))
			w.(http.Flusher).Flush()
			<-r.Context().Done()
		default:
			http.NotFound(w, r)
		}
	}))
	secretConfig := func(value, origin string) secretpolicy.SecretConfig {
		return secretpolicy.SecretConfig{
			Value: value, Destinations: []string{origin}, UpstreamCA: string(f.pki.caPEM),
			Inject: secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		}
	}
	proxy.secrets = map[string]secretpolicy.SecretConfig{
		"inference": secretConfig(secret, upstream),
		"secondary": secretConfig(secondary, strings.Replace(upstream, "127.0.0.1", "localhost", 1)),
	}
	return proxy
}

func (p *integrationProxy) pair(name string) mcpserver.PairArg {
	return mcpserver.PairArg{Permission: "token:use", Target: name + "@" + p.secrets[name].Destinations[0]}
}

func (p *integrationProxy) forward(t *testing.T, f *integration, name, token, method, path string) *http.Response {
	t.Helper()
	origin := strings.TrimPrefix(p.secrets[name].Destinations[0], "https://")
	hc := newMCPHTTPClient(t, f.pki, token)
	req, err := http.NewRequestWithContext(f.ctx, method, "https://"+f.agentAddr+"/fwd/https/"+origin+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := hc.Do(req)
	if err != nil {
		t.Fatalf("proxy %s: %s", path, scrubSecrets(err.Error(), f.private...))
	}
	return resp
}

func (p *integrationProxy) check(t *testing.T, f *integration, token string, allowed bool) {
	t.Helper()
	resp := p.forward(t, f, "inference", token, http.MethodGet, "/v1/models")
	body := f.readResponse(t, resp)
	if allowed {
		if resp.StatusCode != http.StatusOK || !strings.Contains(body, "fixture-model") ||
			!strings.Contains(body, "[REDACTED]") || resp.Header.Get("X-Upstream-Canary") != "[REDACTED]" {
			t.Errorf("proxy model list failed with HTTP %d", resp.StatusCode)
		}
		return
	}
	if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
		t.Errorf("proxy with revoked grant returned HTTP %d", resp.StatusCode)
	}
}

func (p *integrationProxy) openStream(t *testing.T, f *integration, token string) func() {
	t.Helper()
	resp := p.forward(t, f, "inference", token, http.MethodPost, "/v1/chat/completions")
	t.Cleanup(func() { _ = resp.Body.Close() })
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		f.readResponse(t, resp)
		t.Fatalf("open completion stream: HTTP %d", resp.StatusCode)
	}
	f.record(fmt.Sprint(resp.Header))
	reader := bufio.NewReader(resp.Body)
	first, err := reader.ReadString('\n')
	f.record(first)
	if err != nil || !strings.Contains(first, "fixture-chunk") || !strings.Contains(first, "[REDACTED]") {
		t.Fatal("proxy did not forward the first SSE event with its canary redacted")
	}
	return func() {
		done := make(chan struct{})
		go func() {
			defer close(done)
			rest, _ := io.ReadAll(reader)
			f.record(string(rest) + fmt.Sprint(resp.Trailer))
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			_ = resp.Body.Close()
			<-done
			t.Error("active SSE request survived grant revocation")
		}
	}
}
