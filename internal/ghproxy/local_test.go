package ghproxy

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
)

func TestInvocationReapsStaleTrust(t *testing.T) {
	start := func() *Invocation {
		t.Helper()
		p, err := Start(t.Context(), time.Now().Add(time.Hour), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = p.Close() })
		return p
	}
	if os.Getenv("GW_TEST_PROXY_STALE_CHILD") == "1" {
		p := start()
		fmt.Println(p.Dir)
		<-p.Context().Done()
		return
	}
	tmp, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", tmp)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestInvocationReapsStaleTrust$")
	cmd.Env = append(os.Environ(), "GW_TEST_PROXY_STALE_CHILD=1")
	output, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	cmd.Stderr = os.Stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	ready := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(output).ReadString('\n')
		ready <- strings.TrimSpace(line)
	}()
	var stale string
	select {
	case stale = <-ready:
	case <-time.After(10 * time.Second):
	}
	killErr := cmd.Process.Kill()
	_ = cmd.Wait()
	if killErr != nil || filepath.Dir(stale) != tmp || !strings.HasPrefix(filepath.Base(stale), proxyTempPrefix) {
		t.Fatalf("proxy child did not publish an invocation before SIGKILL: %v", killErr)
	}
	if _, err := os.Stat(filepath.Join(stale, "root.pem")); err != nil {
		t.Fatal(err)
	}

	makeDir := func(name string) string {
		t.Helper()
		dir := filepath.Join(tmp, name)
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		return dir
	}
	write := func(name string, data []byte) {
		t.Helper()
		if err := os.WriteFile(name, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	extra := makeDir(lockedTempPrefix + "101")
	write(filepath.Join(extra, "root.pem"), nil)
	write(filepath.Join(extra, "keep"), nil)
	unrelated := makeDir("other-invocation")
	write(filepath.Join(unrelated, "root.pem"), nil)
	caLink := makeDir(lockedTempPrefix + "102")
	if err := os.Symlink(filepath.Join(unrelated, "root.pem"), filepath.Join(caLink, "root.pem")); err != nil {
		t.Fatal(err)
	}
	dirLink := filepath.Join(tmp, lockedTempPrefix+"103")
	if err := os.Symlink(unrelated, dirLink); err != nil {
		t.Fatal(err)
	}
	empty := makeDir(lockedTempPrefix + "104")
	legacy := makeDir("gw-github-proxy-123")
	now := time.Now()
	expired, _, err := wire.Certificates(now.Add(-2*time.Hour), now.Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(legacy, "root.pem"), expired)
	legacyLive := makeDir("gw-github-proxy-456")
	unexpired, _, err := wire.Certificates(now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	write(filepath.Join(legacyLive, "root.pem"), unexpired)
	live := start()
	_ = start()
	for _, path := range []string{stale, legacy} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			t.Errorf("stale trust directory remained: %v", err)
		}
	}
	for _, path := range []string{live.CAPath, filepath.Join(legacyLive, "root.pem"),
		filepath.Join(extra, "keep"), filepath.Join(extra, "root.pem"), filepath.Join(caLink, "root.pem"),
		dirLink, empty, filepath.Join(unrelated, "root.pem")} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("removed %s: %v", filepath.Base(path), err)
		}
	}
}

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
		name, connect, connectHost, sni, authority, version string
		password                                            string
		code                                                int
	}{
		{"unauthenticated", "api.github.com:443", "", "", "", "1.1", "", 407},
		{"API stand-in", "api.github.com:443", "", "", "", "1.1", p.Token, 407},
		{"foreign host", "example.org:443", "api.github.com:443", "", "", "1.1", proxyPassword, 403},
		{"wrong port", "api.github.com:444", "", "", "", "1.1", proxyPassword, 403},
		{"wrong SNI", "api.github.com:443", "", "github.com", "", "1.1", proxyPassword, 0},
		{"wrong inner authority", "api.github.com:443", "example.org:443", "api.github.com", "example.org", "1.1", proxyPassword, 403},
		{"HTTP 1.0", "api.github.com:443", "", "api.github.com", "api.github.com", "1.0", proxyPassword, 505},
		{"success", "api.github.com:443", "", "api.github.com", "api.github.com", "1.1", proxyPassword, 200},
		{"CONNECT uses its request target", "api.github.com:443", "example.org:443", "api.github.com", "api.github.com", "1.1", proxyPassword, 200},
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
				req.SetBasicAuth("bx", tc.password)
				req.Header.Set("Proxy-Authorization", req.Header.Get("Authorization"))
				req.Header.Del("Authorization")
			}
			if tc.connectHost != "" {
				_, err = fmt.Fprintf(conn, "CONNECT %s HTTP/1.1\r\nHost: %s\r\nProxy-Authorization: %s\r\n\r\n",
					tc.connect, tc.connectHost, req.Header.Get("Proxy-Authorization"))
			} else {
				err = req.Write(conn)
			}
			if err != nil {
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

func TestInvocationPreservesGatewayErrorHeaderOnBxtionRefusals(t *testing.T) {
	cases := []struct {
		name        string
		status      int
		code        errcode.Code
		contentType string
		body        string
		wantMessage string
	}{
		{
			name:        "401_unauthorized_json",
			status:      http.StatusUnauthorized,
			code:        errcode.Unauthorized,
			contentType: "application/json",
			body:        errcode.Body(errcode.Unauthorized, "Client certificate required."),
			wantMessage: "Client certificate required.",
		},
		{
			name:        "426_upgrade_required_plain_text",
			status:      http.StatusUpgradeRequired,
			code:        errcode.UpgradeRequired,
			contentType: "text/plain; charset=utf-8",
			body:        "Upgrade bx to v0.4.0 or later.\n",
			wantMessage: "Upgrade bx to v0.4.0 or later.",
		},
		{
			name:        "429_limit_reached_json",
			status:      http.StatusTooManyRequests,
			code:        errcode.LimitReached,
			contentType: "application/json",
			body:        errcode.Body(errcode.LimitReached, "This client has too many active identities."),
			wantMessage: "This client has too many active identities.",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, err := Start(t.Context(), time.Now().Add(time.Hour), func(context.Context, string, *http.Request) (*http.Response, error) {
				h := make(http.Header)
				h.Set("Content-Type", tc.contentType)
				h.Set(wire.ErrorHeader, tc.code.String())
				return &http.Response{
					StatusCode: tc.status,
					Header:     h,
					Body:       io.NopCloser(strings.NewReader(tc.body)),
				}, nil
			})
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = p.Close() }()

			caPEM, err := os.ReadFile(p.CAPath)
			if err != nil {
				t.Fatal(err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				t.Fatal("failed to parse proxy CA")
			}
			u, err := url.Parse(p.URL)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{
				Transport: &http.Transport{
					Proxy:           http.ProxyURL(u),
					TLSClientConfig: &tls.Config{RootCAs: pool},
				},
			}
			resp, err := client.Get("https://" + wire.APIHost + "/user")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("status = %d, want %d", resp.StatusCode, tc.status)
			}
			if got := resp.Header.Get(wire.ErrorHeader); got != tc.code.String() {
				t.Fatalf("%s = %q, want %q", wire.ErrorHeader, got, tc.code.String())
			}
			var decoded struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if decoded.Code != tc.code.String() || decoded.Message != tc.wantMessage {
				t.Fatalf("decoded = %+v, want code=%q message=%q", decoded, tc.code, tc.wantMessage)
			}
			if p.TokenGrantMissing() {
				t.Fatal("unexpected TokenGrantMissing=true for non-grant refusal")
			}
		})
	}
}

func TestLocalProxyTokenGrantMissingUsesStructuredHeaderOnly(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		headerVal      string
		code           errcode.Code
		bodyMsg        string
		wantFlag       bool
		wantOutMessage string
	}{
		{
			name:           "header_and_errcode_with_unrelated_body",
			headerVal:      "1",
			code:           errcode.GrantMissing,
			bodyMsg:        "unrelated server text",
			wantFlag:       true,
			wantOutMessage: wire.TokenGrantMissingMessage,
		},
		{
			name:           "matching_prose_without_header_is_not_matched",
			headerVal:      "",
			code:           errcode.GrantMissing,
			bodyMsg:        wire.TokenGrantMissingMessage + " " + wire.TokenGrantAdvice,
			wantFlag:       false,
			wantOutMessage: wire.TokenGrantMissingMessage + " " + wire.TokenGrantAdvice,
		},
		{
			name:           "header_with_wrong_errcode_is_not_matched",
			headerVal:      "1",
			code:           errcode.PermissionDenied,
			bodyMsg:        "policy denied",
			wantFlag:       false,
			wantOutMessage: "policy denied",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			relay := func(_ context.Context, _ string, _ *http.Request) (*http.Response, error) {
				raw, err := json.Marshal(map[string]any{
					"error": map[string]any{
						"code":    tc.code.String(),
						"message": tc.bodyMsg,
					},
				})
				if err != nil {
					t.Fatal(err)
				}
				hdr := http.Header{
					"Content-Type":   {"application/json"},
					wire.ErrorHeader: {tc.code.String()},
				}
				if tc.headerVal != "" {
					hdr.Set(wire.TokenGrantMissingHeader, tc.headerVal)
				}
				return &http.Response{
					StatusCode: http.StatusForbidden,
					Header:     hdr,
					Body:       io.NopCloser(strings.NewReader(string(raw))),
				}, nil
			}

			p, err := Start(t.Context(), time.Now().Add(time.Hour), relay)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { _ = p.Close() }()

			caPEM, err := os.ReadFile(p.CAPath)
			if err != nil {
				t.Fatal(err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caPEM) {
				t.Fatal("failed to parse proxy CA")
			}
			u, err := url.Parse(p.URL)
			if err != nil {
				t.Fatal(err)
			}
			client := &http.Client{
				Transport: &http.Transport{
					Proxy:           http.ProxyURL(u),
					TLSClientConfig: &tls.Config{RootCAs: pool},
				},
			}
			resp, err := client.Get("https://" + wire.APIHost + "/user")
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()

			var decoded struct {
				Code    string `json:"code"`
				Message string `json:"message"`
			}
			if err := json.NewDecoder(resp.Body).Decode(&decoded); err != nil {
				t.Fatalf("decode response: %v", err)
			}
			if p.TokenGrantMissing() != tc.wantFlag {
				t.Fatalf("TokenGrantMissing() = %v, want %v", p.TokenGrantMissing(), tc.wantFlag)
			}
			if decoded.Code != tc.code.String() || decoded.Message != tc.wantOutMessage {
				t.Fatalf("decoded = %+v, want code=%q message=%q", decoded, tc.code, tc.wantOutMessage)
			}
		})
	}
}
