package ghproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
)

func TestInvocationConnectBoundaries(t *testing.T) {
	p, err := Start(t.Context(), time.Now().Add(time.Hour), func(context.Context, string, *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Body: io.NopCloser(strings.NewReader("ok"))}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = p.Close() })
	ca, err := os.ReadFile(p.CAPath)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		t.Fatal("missing proxy root")
	}
	u, err := url.Parse(p.URL)
	if err != nil {
		t.Fatal(err)
	}
	proxyPassword, _ := u.User.Password()
	for _, tc := range []struct {
		name, connect, sni, authority, version string
		password                               string
		code                                   int
	}{
		{"unauthenticated", "api.github.com:443", "", "", "1.1", "", 407},
		{"API stand-in", "api.github.com:443", "", "", "1.1", p.Token, 407},
		{"foreign host", "example.org:443", "", "", "1.1", proxyPassword, 403},
		{"wrong port", "api.github.com:444", "", "", "1.1", proxyPassword, 403},
		{"wrong SNI", "api.github.com:443", "github.com", "", "1.1", proxyPassword, 0},
		{"wrong authority", "api.github.com:443", "api.github.com", "github.com", "1.1", proxyPassword, 403},
		{"HTTP 1.0", "api.github.com:443", "api.github.com", "api.github.com", "1.0", proxyPassword, 505},
		{"success", "api.github.com:443", "api.github.com", "api.github.com", "1.1", proxyPassword, 200},
	} {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			req := &http.Request{Method: http.MethodConnect, URL: &url.URL{Host: tc.connect}, Host: tc.connect, Header: make(http.Header)}
			if tc.password != "" {
				req.SetBasicAuth("gw", tc.password)
				req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
				req.Header.Del("Authorization")
			}
			if err := req.Write(conn); err != nil {
				t.Fatal(err)
			}
			reader := bufio.NewReader(conn)
			resp, err := http.ReadResponse(reader, req)
			if err != nil {
				t.Fatal(err)
			}
			if tc.sni == "" {
				defer resp.Body.Close()
				if resp.StatusCode != tc.code {
					t.Fatalf("CONNECT status %d, want %d", resp.StatusCode, tc.code)
				}
				return
			}
			if resp.StatusCode != 200 {
				t.Fatalf("CONNECT status %d", resp.StatusCode)
			}
			inner := tls.Client(wire.BufferedConn{Conn: conn, Reader: reader}, &tls.Config{
				RootCAs: pool, ServerName: tc.sni, NextProtos: []string{"http/1.1"},
			})
			err = inner.Handshake()
			if tc.code == 0 {
				if err == nil {
					t.Fatal("TLS accepted another allowed host as SNI")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			count := 2
			if tc.version != "1.1" {
				count = 1
			}
			for range count {
				if _, err := fmt.Fprintf(inner, "GET / HTTP/%s\r\nHost: %s\r\n\r\n", tc.version, tc.authority); err != nil {
					t.Fatal(err)
				}
			}
			replies := bufio.NewReader(inner)
			for range count {
				resp, err := http.ReadResponse(replies, &http.Request{Method: http.MethodGet})
				if err != nil {
					t.Fatal(err)
				}
				_, err = io.Copy(io.Discard, resp.Body)
				_ = resp.Body.Close()
				if err != nil || resp.StatusCode != tc.code {
					t.Fatalf("inner status %d, want %d: %v", resp.StatusCode, tc.code, err)
				}
			}
		})
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p.CAPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("CA file remained: %v", err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, time.Second)
	if err == nil {
		_ = conn.Close()
		t.Fatal("proxy listener remained after exit")
	}
}
