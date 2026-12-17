package gwclient

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func relayTestClient(t *testing.T, p *ToolRelay) *http.Client {
	t.Helper()
	ca, err := os.ReadFile(p.endpoint.CAPath)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("invalid local CA")
	}
	c := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}
	t.Cleanup(c.CloseIdleConnections)
	return c
}

func TestLocalForwardingInvocation(t *testing.T) {
	const prefix = "/fwd/https/example.com"
	const target = prefix + "/items/a%2Fb?label=A&label=B"
	remote := secret.New("fixture-authority")
	var calls atomic.Int32
	s := &GatewaySession{
		Generation: &LoadedGeneration{NotAfter: time.Now().Add(time.Hour)},
		Endpoint:   EndpointConfig{Origin: tlsutil.CanonicalOrigin{Canonical: "https://baxter.invalid:8443"}},
		HTTPClient: &http.Client{Transport: httpRoundTripFunc(func(r *http.Request) (*http.Response, error) {
			calls.Add(1)
			if r.URL.RequestURI() != target || r.Host != "baxter.invalid:8443" || r.URL.Host != r.Host || r.URL.Scheme != "https" ||
				r.Header.Get("X-Example") != "Key "+remote.Reveal() || r.Header.Get("Proxy-Authorization") != "" {
				t.Error("relay changed the target, forwarded proxy authentication or omitted the selected authority")
			}
			return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("ok"))}, nil
		})},
	}
	newInvocation := func() (*ToolRelay, *http.Client, string, string) {
		t.Helper()
		p := new(ToolRelay)
		t.Cleanup(p.Close)
		url, err := p.start(t.Context(), s, nil)
		if err != nil {
			t.Fatal(err)
		}
		key := p.bind(remote, prefix).Reveal()
		if key == remote.Reveal() || key != p.bind(remote, prefix).Reveal() {
			t.Fatal("expected a local value per invocation and audience")
		}
		c := relayTestClient(t, p)
		return p, c, url, key
	}
	p, c, origin, local := newInvocation()
	_, other, second, otherLocal := newInvocation()
	if local == otherLocal || origin == second {
		t.Fatal("concurrent invocations share local access")
	}
	if resp, err := other.Get(origin + target); err == nil {
		_ = resp.Body.Close()
		t.Fatal("second invocation trusted the first invocation's listener")
	}
	send := func(path string, headers []string, want int) {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, origin+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		for _, v := range headers {
			r.Header.Add("X-Example", "Key "+v)
		}
		r.Header.Set("Proxy-Authorization", "local-only")
		resp, err := c.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("status %d, want %d", resp.StatusCode, want)
		}
	}
	send(target, nil, http.StatusUnauthorized)
	send(target, []string{otherLocal}, http.StatusUnauthorized)
	send(target, []string{remote.Reveal()}, http.StatusUnauthorized)
	send(target, []string{local, local}, http.StatusUnauthorized)
	send(prefix+".other/items", []string{local}, http.StatusUnauthorized)
	send("/gw/v1/requests", []string{local}, http.StatusUnauthorized)
	send(target, []string{local}, http.StatusOK)
	if got := calls.Load(); got != 1 {
		t.Fatalf("%d requests reached Baxter, want one", got)
	}
	p.Close()
	if resp, err := c.Get(origin + target); err == nil {
		_ = resp.Body.Close()
		t.Fatal("listener survived the command")
	}
}
