package gwclient

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

func TestPublicIPv4Responses(t *testing.T) {
	for _, tc := range []struct {
		name    string
		body    string
		status  int
		want    string
		wantErr string
	}{
		{name: "valid_IPv4", body: "  93.184.216.34\r\n", status: http.StatusOK, want: "93.184.216.34"},
		{name: "limit_boundary", body: "1.1.1.1" + strings.Repeat(" ", maxPublicIPv4ResponseBytes-len("1.1.1.1")), status: http.StatusOK, want: "1.1.1.1"},
		{name: "oversized", body: "1.1.1.1" + strings.Repeat(" ", maxPublicIPv4ResponseBytes-len("1.1.1.1")+1), status: http.StatusOK, wantErr: "sent an answer larger than an address"},

		// Non-public IPv4 ranges rejected via aws.ParseAgentSourceIP.
		{name: "rfc1918_10", body: "10.0.0.1\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "rfc1918_172_16", body: "172.16.0.1\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "rfc1918_192_168", body: "192.168.1.1\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "loopback", body: "127.0.0.1\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "link_local_imds", body: "169.254.169.254\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "cgnat", body: "100.64.0.1\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "documentation_testnet1", body: "192.0.2.1\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "documentation_testnet2", body: "198.51.100.1\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "documentation_testnet3", body: "203.0.113.1\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "benchmarking", body: "198.18.0.1\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "multicast", body: "224.0.0.1\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "reserved", body: "240.0.0.1\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "unspecified", body: "0.0.0.0\n", status: http.StatusOK, wantErr: "non-public IPv4"},
		{name: "broadcast", body: "255.255.255.255\n", status: http.StatusOK, wantErr: "non-public IPv4"},

		// IPv6 responses rejected with IPv6 guidance.
		{name: "public_IPv6", body: "2606:4700:4700::1111\n", status: http.StatusOK, wantErr: "IPv6"},
		{name: "documentation_IPv6", body: "2001:db8::42\n", status: http.StatusOK, wantErr: "IPv6"},
		{name: "loopback_IPv6", body: "::1\n", status: http.StatusOK, wantErr: "IPv6"},
		{name: "link_local_IPv6", body: "fe80::1\n", status: http.StatusOK, wantErr: "IPv6"},
		{name: "v4_mapped_public_IPv6", body: "::ffff:93.184.216.34\n", status: http.StatusOK, wantErr: "IPv6"},
		{name: "v4_mapped_loopback_IPv6", body: "::ffff:127.0.0.1\n", status: http.StatusOK, wantErr: "IPv6"},

		// Garbage, CIDR, multi-value, HTTP errors, and redirects.
		{name: "empty", body: "", status: http.StatusOK, wantErr: "did not return an IPv4 address"},
		{name: "whitespace_only", body: "   \n", status: http.StatusOK, wantErr: "did not return an IPv4 address"},
		{name: "garbage", body: "not-an-ip\n", status: http.StatusOK, wantErr: "did not return an IPv4 address"},
		{name: "cidr", body: "93.184.216.34/32\n", status: http.StatusOK, wantErr: "did not return an IPv4 address"},
		{name: "multiple_lines", body: "93.184.216.34\n1.1.1.1\n", status: http.StatusOK, wantErr: "did not return an IPv4 address"},
		{name: "http_503", body: "unavailable", status: http.StatusServiceUnavailable, wantErr: "HTTP 503"},
		{name: "redirect_307", body: "1.1.1.1\n", status: http.StatusTemporaryRedirect, wantErr: "HTTP 307"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				if r.URL.Path == "/followed" {
					fmt.Fprintln(w, "8.8.8.8")
					return
				}
				w.Header().Set("Location", "https://127.0.0.1/followed?secret=LOCATION_SECRET")
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()

			roots := x509.NewCertPool()
			roots.AddCert(srv.Certificate())

			got, err := lookupPublicIPv4(t.Context(), makeMapGetenv(nil), publicIPv4Options{
				endpoint: srv.URL,
				rootCAs:  roots,
			})
			if calls.Load() != 1 {
				t.Fatalf("calls = %d, want 1", calls.Load())
			}
			if tc.want != "" {
				if err != nil || got != tc.want {
					t.Fatalf("lookupPublicIPv4 = (%q, %v), want (%q, nil)", got, err, tc.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("lookupPublicIPv4(%q) = %q, want error containing %q", tc.body, got, tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %q, want substring %q", err.Error(), tc.wantErr)
			}
			if strings.Contains(err.Error(), "HTTP 200") {
				t.Fatalf("error unexpectedly contains 'HTTP 200': %v", err)
			}
			if strings.Contains(err.Error(), "LOCATION_SECRET") {
				t.Fatalf("error leaked redirect Location header: %v", err)
			}
		})
	}

	for _, badURL := range []string{
		"http://checkip.amazonaws.com/",
		"https://",
		"https://user:s3cr3t@checkip.amazonaws.com/",
		"://bad",
	} {
		if _, err := lookupPublicIPv4(t.Context(), makeMapGetenv(nil), publicIPv4Options{endpoint: badURL}); err == nil {
			t.Errorf("lookupPublicIPv4(%q) succeeded, want invalid URL error", badURL)
		} else if strings.Contains(err.Error(), "s3cr3t") {
			t.Fatalf("invalid URL error leaked credentials: %v", err)
		}
	}
}

func TestPublicIPv4DirectAndConnectProxy(t *testing.T) {
	checkCert, checkRoots, _ := makeTestCertAndCAFile(t, "checkip.amazonaws.com", []string{"checkip.amazonaws.com"}, []net.IP{net.ParseIP("127.0.0.1")})
	checkAddr := startTLSServer(t, "tcp4", "127.0.0.1:0", checkCert, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "93.184.216.34\n")
	})

	proxyCert, _, proxyCAFile := makeTestCertAndCAFile(t, "proxy.local", nil, []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")})
	_, _, wrongCAFile := makeTestCertAndCAFile(t, "wrong-proxy.local", nil, []net.IP{net.ParseIP("127.0.0.1")})

	rewrite := map[string]string{"checkip.amazonaws.com:443": checkAddr}
	httpProxyAddr, httpConnects := startTestConnectProxyServer(t, "tcp4", "127.0.0.1:0", nil, rewrite, false)
	httpsProxyAddr, httpsConnects := startTestConnectProxyServer(t, "tcp4", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{proxyCert},
	}, rewrite, false)

	for _, tc := range []struct {
		name        string
		env         map[string]string
		wantNetwork string
		connects    *atomic.Int64
		wantTunnels int64
	}{
		{
			name:        "direct_no_proxy",
			env:         nil,
			wantNetwork: "tcp4",
			connects:    httpsConnects,
			wantTunnels: 0,
		},
		{
			name:        "http_connect_proxy_not_disabled_by_dot_invalid_no_proxy",
			env:         map[string]string{"HTTPS_PROXY": "http://" + httpProxyAddr, "NO_PROXY": ".invalid"},
			wantNetwork: "tcp",
			connects:    httpConnects,
			wantTunnels: 1,
		},
		{
			name:        "lowercase_https_proxy",
			env:         map[string]string{"https_proxy": "http://" + httpProxyAddr},
			wantNetwork: "tcp",
			connects:    httpConnects,
			wantTunnels: 1,
		},
		{
			name: "https_connect_proxy_with_custom_CA",
			env: map[string]string{
				"HTTPS_PROXY":  "https://" + httpsProxyAddr,
				EnvProxyCAFile: proxyCAFile,
			},
			wantNetwork: "tcp",
			connects:    httpsConnects,
			wantTunnels: 1,
		},
		{
			name: "no_proxy_exact_host_bypasses_proxy",
			env: map[string]string{
				"HTTPS_PROXY":  "https://" + httpsProxyAddr,
				"NO_PROXY":     "checkip.amazonaws.com",
				EnvProxyCAFile: proxyCAFile,
			},
			wantNetwork: "tcp4",
			connects:    httpsConnects,
			wantTunnels: 0,
		},
		{
			name: "lowercase_no_proxy_domain_suffix_bypasses_proxy",
			env: map[string]string{
				"HTTPS_PROXY":  "https://" + httpsProxyAddr,
				"no_proxy":     ".amazonaws.com",
				EnvProxyCAFile: proxyCAFile,
			},
			wantNetwork: "tcp4",
			connects:    httpsConnects,
			wantTunnels: 0,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.connects.Store(0)
			var dialedNetwork atomic.Value
			got, err := lookupPublicIPv4(t.Context(), makeMapGetenv(tc.env), publicIPv4Options{
				directAddr: checkAddr,
				rootCAs:    checkRoots,
				onDial: func(network, _ string) {
					dialedNetwork.Store(network)
				},
			})
			if err != nil || got != "93.184.216.34" {
				t.Fatalf("lookupPublicIPv4 = (%q, %v), want (93.184.216.34, nil)", got, err)
			}
			if tc.connects.Load() != tc.wantTunnels {
				t.Fatalf("CONNECT tunnels = %d, want %d", tc.connects.Load(), tc.wantTunnels)
			}
			if dialedNetwork.Load() != tc.wantNetwork {
				t.Fatalf("dialed network = %v, want %q", dialedNetwork.Load(), tc.wantNetwork)
			}
		})
	}

	t.Run("ipv6_https_connect_proxy_with_custom_CA", func(t *testing.T) {
		probe, err := net.Listen("tcp6", "[::1]:0")
		if err != nil {
			t.Skipf("IPv6 loopback unavailable: %v", err)
		}
		_ = probe.Close()

		v6ProxyAddr, v6Connects := startTestConnectProxyServer(t, "tcp6", "[::1]:0", &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{proxyCert},
		}, rewrite, false)

		got, err := lookupPublicIPv4(t.Context(), makeMapGetenv(map[string]string{
			"HTTPS_PROXY":  "https://" + v6ProxyAddr,
			EnvProxyCAFile: proxyCAFile,
		}), publicIPv4Options{
			rootCAs: checkRoots,
		})
		if err != nil || got != "93.184.216.34" || v6Connects.Load() != 1 {
			t.Fatalf("IPv6 HTTPS proxy lookup = (%q, %v), connects=%d; want (93.184.216.34, nil), connects=1", got, err, v6Connects.Load())
		}
	})

	t.Run("https_proxy_without_or_with_wrong_CA_fails_outer_handshake", func(t *testing.T) {
		for _, caPath := range []string{"", wrongCAFile, filepath.Join(t.TempDir(), "missing.pem")} {
			httpsConnects.Store(0)
			_, err := lookupPublicIPv4(t.Context(), makeMapGetenv(map[string]string{
				"HTTPS_PROXY":  "https://" + httpsProxyAddr,
				EnvProxyCAFile: caPath,
			}), publicIPv4Options{
				rootCAs: checkRoots,
			})
			if err == nil || httpsConnects.Load() != 0 {
				t.Fatalf("ca=%q: err=%v, connects=%d; want outer failure with 0 CONNECT tunnels", caPath, err, httpsConnects.Load())
			}
		}
	})

	t.Run("proxy_CA_does_not_trust_inner_checkip_MITM_certificate", func(t *testing.T) {
		// Sign a checkip.amazonaws.com leaf with a separate CA used as BX_PROXY_CA_FILE.
		// Outer proxy TLS succeeds, CONNECT succeeds, and inner TLS must still reject it.
		mitmCert, _, mitmCAFile := makeTestCertAndCAFile(t, "checkip.amazonaws.com", []string{"checkip.amazonaws.com"}, []net.IP{net.ParseIP("127.0.0.1")})
		mitmCheckAddr := startTLSServer(t, "tcp4", "127.0.0.1:0", mitmCert, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "93.184.216.34\n")
		})
		mitmProxyAddr, mitmConnects := startTestConnectProxyServer(t, "tcp4", "127.0.0.1:0", &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{mitmCert},
		}, map[string]string{"checkip.amazonaws.com:443": mitmCheckAddr}, false)

		_, err := lookupPublicIPv4(t.Context(), makeMapGetenv(map[string]string{
			"HTTPS_PROXY":  "https://" + mitmProxyAddr,
			EnvProxyCAFile: mitmCAFile,
		}), publicIPv4Options{
			rootCAs: checkRoots,
		})
		if err == nil || mitmConnects.Load() != 1 {
			t.Fatalf("MITM checkip cert: err=%v, connects=%d; want inner TLS error after 1 CONNECT", err, mitmConnects.Load())
		}
	})

	t.Run("exported_PublicIPv4_honors_BX_PROXY_CA_FILE_and_redacts_bad_proxy_URL", func(t *testing.T) {
		// Proxy rejects CONNECT locally so no external network is ever dialed,
		// while proving PublicIPv4 completes the outer HTTPS proxy handshake using BX_PROXY_CA_FILE.
		rejectProxyAddr, rejectConnects := startTestConnectProxyServer(t, "tcp4", "127.0.0.1:0", &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{proxyCert},
		}, nil, true)

		_, err := PublicIPv4(t.Context(), makeMapGetenv(map[string]string{
			"HTTPS_PROXY":  "https://" + rejectProxyAddr,
			EnvProxyCAFile: proxyCAFile,
		}))
		if err == nil || rejectConnects.Load() != 1 {
			t.Fatalf("PublicIPv4 with BX_PROXY_CA_FILE: err=%v, connects=%d; want 1 CONNECT to HTTPS proxy", err, rejectConnects.Load())
		}

		if _, err := PublicIPv4(t.Context(), makeMapGetenv(map[string]string{
			"HTTPS_PROXY": "http://user:s3cr3tpass@bad host:8080",
		})); err == nil {
			t.Fatal("accepted malformed HTTPS_PROXY")
		} else if strings.Contains(err.Error(), "s3cr3tpass") {
			t.Fatalf("proxy config error leaked credentials: %v", err)
		}
	})

	t.Run("unsupported_proxy_forms_rejected_with_supported_forms_unless_NO_PROXY_matches", func(t *testing.T) {
		unsupported := []string{
			"proxy.example:3128",
			"127.0.0.1:3128",
			"socks5://127.0.0.1:1080",
			"socks5h://127.0.0.1:1080",
			"http://user:s3cr3tpass@bad host:8080",
		}
		for _, proxyVal := range unsupported {
			for _, nonMatchingNoProxy := range []string{"other.example.com", ".invalid", "checkip.amazonaws.com:8443"} {
				_, err := PublicIPv4(t.Context(), makeMapGetenv(map[string]string{
					"HTTPS_PROXY": proxyVal,
					"NO_PROXY":    nonMatchingNoProxy,
				}))
				if err == nil {
					t.Fatalf("PublicIPv4 accepted unsupported HTTPS_PROXY=%q with NO_PROXY=%q", proxyVal, nonMatchingNoProxy)
				}
				if strings.Contains(err.Error(), "s3cr3tpass") {
					t.Fatalf("HTTPS_PROXY=%q leaked credentials: %v", proxyVal, err)
				}
				if !strings.Contains(err.Error(), "http://host[:port]") || !strings.Contains(err.Error(), "https://host[:port]") {
					t.Fatalf("HTTPS_PROXY=%q error %q missing supported forms", proxyVal, err.Error())
				}
			}

			// When NO_PROXY matches checkip, dial directly over tcp4 regardless of HTTPS_PROXY's form.
			for _, bypass := range []string{"checkip.amazonaws.com", ".amazonaws.com", "checkip.amazonaws.com:443", "*"} {
				var dialedNetwork atomic.Value
				got, err := lookupPublicIPv4(t.Context(), makeMapGetenv(map[string]string{
					"HTTPS_PROXY":  proxyVal,
					"NO_PROXY":     bypass,
					EnvProxyCAFile: filepath.Join(t.TempDir(), "missing.pem"),
				}), publicIPv4Options{
					directAddr: checkAddr,
					rootCAs:    checkRoots,
					onDial: func(network, _ string) {
						dialedNetwork.Store(network)
					},
				})
				if err != nil || got != "93.184.216.34" || dialedNetwork.Load() != "tcp4" {
					t.Fatalf("HTTPS_PROXY=%q NO_PROXY=%q: got (%q, %v) network=%v, want (93.184.216.34, nil) tcp4",
						proxyVal, bypass, got, err, dialedNetwork.Load())
				}
			}
		}

		// CIDR and IP NO_PROXY rules also bypass proxy validation for matching IP-literal endpoints.
		ipCert, ipRoots, _ := makeTestCertAndCAFile(t, "203.0.113.10", nil, []net.IP{net.ParseIP("203.0.113.10")})
		ipCheckAddr := startTLSServer(t, "tcp4", "127.0.0.1:0", ipCert, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = io.WriteString(w, "93.184.216.34\n")
		})
		for _, bypass := range []string{"203.0.113.0/24", "203.0.113.10", "203.0.113.10:443"} {
			got, err := lookupPublicIPv4(t.Context(), makeMapGetenv(map[string]string{
				"HTTPS_PROXY": "socks5://127.0.0.1:1080",
				"NO_PROXY":    bypass,
			}), publicIPv4Options{
				endpoint:   "https://203.0.113.10/",
				directAddr: ipCheckAddr,
				rootCAs:    ipRoots,
			})
			if err != nil || got != "93.184.216.34" {
				t.Fatalf("CIDR/IP NO_PROXY=%q: got (%q, %v), want (93.184.216.34, nil)", bypass, got, err)
			}
		}
	})

	t.Run("oversized_proxy_CONNECT_response_headers_rejected", func(t *testing.T) {
		hugeProxyLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer hugeProxyLn.Close()
		go func() {
			c, err := hugeProxyLn.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			br := bufio.NewReader(c)
			if _, err := http.ReadRequest(br); err != nil {
				return
			}
			_, _ = io.WriteString(c, "HTTP/1.1 200 OK\r\nX-Huge: "+strings.Repeat("h", 80<<10)+"\r\n\r\n")
		}()

		_, err = lookupPublicIPv4(t.Context(), makeMapGetenv(map[string]string{
			"HTTPS_PROXY": "http://" + hugeProxyLn.Addr().String(),
		}), publicIPv4Options{
			rootCAs: checkRoots,
		})
		if !errors.Is(err, tlsutil.ErrProxyConnectHeadersTooLarge) || !strings.HasSuffix(err.Error(), "could not reach checkip.amazonaws.com through the HTTPS proxy") {
			t.Fatalf("oversized CONNECT headers err = %v, want the CONNECT header limit, shown as the proxy failing", err)
		}
	})
}

func TestPublicIPv4TimeoutAndCancellation(t *testing.T) {
	release := make(chan struct{})
	stalledSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		<-release
		// Abort without writing a response; returning normally on r.Context().Done()
		// would send an empty 200 OK if TLS close_notify wakes the server before the
		// client closes the TCP socket.
		panic(http.ErrAbortHandler)
	}))
	defer stalledSrv.Close()
	defer close(release)
	roots := x509.NewCertPool()
	roots.AddCert(stalledSrv.Certificate())

	t.Run("caller_context_timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(t.Context(), 60*time.Millisecond)
		defer cancel()
		start := time.Now()
		_, err := lookupPublicIPv4(ctx, makeMapGetenv(nil), publicIPv4Options{
			endpoint: stalledSrv.URL,
			rootCAs:  roots,
		})
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("caller timeout err = %v, want context.DeadlineExceeded", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("caller timeout took %v", elapsed)
		}
	})

	t.Run("builtin_lookup_timeout_on_stalled_server_and_proxy", func(t *testing.T) {
		start := time.Now()
		_, err := lookupPublicIPv4(context.Background(), makeMapGetenv(nil), publicIPv4Options{
			endpoint: stalledSrv.URL,
			rootCAs:  roots,
			timeout:  60 * time.Millisecond,
		})
		var netErr net.Error
		if !errors.Is(err, context.DeadlineExceeded) && (!errors.As(err, &netErr) || !netErr.Timeout()) {
			t.Fatalf("stalled server err = %v, want timeout", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("builtin server timeout took %v", elapsed)
		}

		// Stalled HTTPS proxy that accepts TCP and never completes TLS.
		stallLn, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer stallLn.Close()
		go func() {
			for {
				c, err := stallLn.Accept()
				if err != nil {
					return
				}
				go func(conn net.Conn) {
					defer conn.Close()
					<-release
				}(c)
			}
		}()

		start = time.Now()
		_, err = lookupPublicIPv4(context.Background(), makeMapGetenv(map[string]string{
			"HTTPS_PROXY": "https://" + stallLn.Addr().String(),
		}), publicIPv4Options{
			rootCAs: roots,
			timeout: 60 * time.Millisecond,
		})
		if !errors.Is(err, context.DeadlineExceeded) && (!errors.As(err, &netErr) || !netErr.Timeout()) {
			t.Fatalf("stalled HTTPS proxy err = %v, want timeout", err)
		}
		if elapsed := time.Since(start); elapsed > 2*time.Second {
			t.Fatalf("builtin proxy timeout took %v", elapsed)
		}
	})

	t.Run("caller_context_canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		_, err := lookupPublicIPv4(ctx, makeMapGetenv(nil), publicIPv4Options{
			endpoint: stalledSrv.URL,
			rootCAs:  roots,
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("canceled err = %v, want context.Canceled", err)
		}
	})
}

func makeTestCertAndCAFile(t *testing.T, cn string, dnsNames []string, ips []net.IP) (tls.Certificate, *x509.CertPool, string) {
	t.Helper()
	now := time.Now().UTC()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn + "-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, caKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
	caFile := filepath.Join(t.TempDir(), cn+"-ca.pem")
	if err := os.WriteFile(caFile, caPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(2),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dnsNames,
		IPAddresses:           ips,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, leafKey.Public(), caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{
		Certificate: [][]byte{leafDER},
		PrivateKey:  leafKey,
		Leaf:        leafCert,
	}, pool, caFile
}

func startTLSServer(t *testing.T, network, addr string, cert tls.Certificate, handler http.HandlerFunc) string {
	t.Helper()
	ln, err := tls.Listen(network, addr, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler:  handler,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return ln.Addr().String()
}

func startTestConnectProxyServer(t *testing.T, network, addr string, tlsCfg *tls.Config, rewrite map[string]string, reject bool) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		t.Fatal(err)
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	var connects atomic.Int64
	var wg sync.WaitGroup
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func(client net.Conn) {
				defer wg.Done()
				defer client.Close()
				br := bufio.NewReader(client)
				req, err := http.ReadRequest(br)
				if err != nil || req.Method != http.MethodConnect {
					return
				}
				connects.Add(1)
				if reject {
					_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Bastion\r\n\r\n")
					return
				}
				target := req.Host
				if mapped, ok := rewrite[target]; ok {
					target = mapped
				}
				up, err := net.DialTimeout("tcp", target, 5*time.Second)
				if err != nil {
					_, _ = io.WriteString(client, "HTTP/1.1 502 Bad Bastion\r\n\r\n")
					return
				}
				defer up.Close()
				_, _ = io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n")
				var pipeWG sync.WaitGroup
				pipeWG.Add(2)
				go func() {
					defer pipeWG.Done()
					_, _ = io.Copy(up, br)
					if tc, ok := up.(*net.TCPConn); ok {
						_ = tc.CloseWrite()
					}
				}()
				go func() {
					defer pipeWG.Done()
					_, _ = io.Copy(client, up)
					if cw, ok := client.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}()
				pipeWG.Wait()
			}(c)
		}
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	return ln.Addr().String(), &connects
}
