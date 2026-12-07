package gwclient

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/net/http/httpproxy"
)

func TestAWSIPResponse(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		status     int
		want       string
	}{
		{name: "IPv4", body: "1.1.1.1\n", status: 200, want: "1.1.1.1"},
		{name: "limit", body: "1.1.1.1" + strings.Repeat(" ", 57), status: 200, want: "1.1.1.1"},
		{name: "oversized", body: "1.1.1.1" + strings.Repeat(" ", 58), status: 200},
		{name: "IPv6", body: "2606:4700:4700::1111\n", status: 200},
		{name: "private", body: "192.168.1.1\n", status: 200},
		{name: "redirect", body: "1.1.1.1\n", status: 307},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/followed" {
					fmt.Fprintln(w, "8.8.8.8")
					return
				}
				w.Header().Set("Location", "/followed")
				w.WriteHeader(tc.status)
				fmt.Fprint(w, tc.body)
			}))
			defer srv.Close()
			got, err := lookupAWSPublicIPv4(t.Context(), srv.Client().Transport, srv.URL)
			if got != tc.want || (err != nil) != (tc.want == "") || calls.Load() != 1 {
				t.Fatalf("lookup = %q, %v, calls=%d, want %q and one request", got, err, calls.Load(), tc.want)
			}
		})
	}
}

func TestAWSIPProxy(t *testing.T) {
	// Map the public check host to a loopback TLS fixture, while leaving its
	// request hostname non-loopback so NO_PROXY can control CONNECT.
	const host = "example.com"
	const target = host + ":443"
	const endpoint = "https://" + host + "/"
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprintln(w, "1.1.1.1")
	}))
	defer srv.Close()
	var tunnels atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect || r.Host != target {
			http.Error(w, "expected CONNECT", http.StatusBadRequest)
			return
		}
		tunnels.Add(1)
		upstream, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			http.Error(w, "fixture unavailable", http.StatusBadGateway)
			return
		}
		downstream, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		defer downstream.Close()
		defer upstream.Close()
		_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
		_ = buf.Flush()
		go func() { _, _ = io.Copy(upstream, buf) }()
		_, _ = io.Copy(downstream, upstream)
	}))
	defer proxy.Close()

	for _, tc := range []struct {
		name, proxy, bypass, network string
		tunnels                      int32
	}{
		{name: "direct", network: "tcp4"},
		{name: "proxy", proxy: proxy.URL, network: "tcp", tunnels: 1},
		{name: "bypass", proxy: proxy.URL, bypass: host, network: "tcp4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tunnels.Store(0)
			t.Setenv("HTTPS_PROXY", tc.proxy)
			t.Setenv("https_proxy", "")
			t.Setenv("NO_PROXY", tc.bypass)
			t.Setenv("no_proxy", "")
			var dialed atomic.Value
			tr := awsIPTransport(httpproxy.FromEnvironment(), func(ctx context.Context, network, addr string) (net.Conn, error) {
				dialed.Store(network)
				if addr == target {
					addr = srv.Listener.Addr().String()
				}
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}, target)
			defer tr.CloseIdleConnections()
			tr.TLSClientConfig.RootCAs = srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
			got, err := lookupAWSPublicIPv4(t.Context(), tr, endpoint)
			if got != "1.1.1.1" || err != nil || tunnels.Load() != tc.tunnels || dialed.Load() != tc.network {
				t.Fatalf("lookup = %q, %v, tunnels=%d, network=%v", got, err, tunnels.Load(), dialed.Load())
			}
		})
	}
}
