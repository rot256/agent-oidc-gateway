package tokenproxy

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
)

const duplexTimeout = 4 * time.Second

func duplexMatrix(t *testing.T, run func(t *testing.T, h2Front, h2Origin bool)) {
	t.Helper()
	for _, h2Front := range []bool{false, true} {
		for _, h2Origin := range []bool{false, true} {
			t.Run(fmt.Sprintf("front_h2=%t/origin_h2=%t", h2Front, h2Origin), func(t *testing.T) {
				t.Parallel()
				run(t, h2Front, h2Origin)
			})
		}
	}
}

// duplexFixture puts a real HTTP server on each side of the proxy and allows
// the tests to join the proxy handler independently of the response framing.
func duplexFixture(t *testing.T, h2Front, h2Origin bool, origin http.HandlerFunc, wrap func(http.Handler) http.Handler) (*concFixture, <-chan struct{}) {
	t.Helper()
	f := &concFixture{auth: newRevocableAuth()}
	checkOrigin := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if (r.ProtoMajor == 2) != h2Origin {
			t.Errorf("origin protocol = %s, want HTTP/2=%t", r.Proto, h2Origin)
		}
		origin(w, r)
	})
	if h2Origin {
		f.upstream, f.origin, f.caPEM = startUpgradeUpstreamTLS(t, checkOrigin)
	} else {
		f.upstream, f.origin, f.caPEM = startTLSServerWithCA(t, checkOrigin)
	}
	f.hostPort = strings.TrimPrefix(f.origin, "https://")
	f.proxy = NewHandler(f.auth, nil)
	exited := make(chan struct{})
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(exited)
		f.proxy.ServeHTTP(w, r)
	})
	var front http.Handler = handler
	if wrap != nil {
		front = wrap(front)
	}
	if !h2Front {
		front = enrolled.WithTLSPeer(front)
	}
	f.front = httptest.NewUnstartedServer(front)
	f.front.EnableHTTP2 = h2Front
	if h2Front {
		f.front.StartTLS()
	} else {
		f.front.Start()
	}
	t.Cleanup(func() {
		f.upstream.CloseClientConnections()
		f.front.Close()
		f.proxy.CloseIdleConnections()
	})
	return f, exited
}

type duplexResult struct {
	resp *http.Response
	err  error
}

type duplexClient struct {
	conn   net.Conn
	h1     *bufio.Reader
	h2     chan duplexResult
	h2Conn chan net.Conn
	pw     *io.PipeWriter
}

func dialDuplex(t *testing.T, f *concFixture, length int64) *duplexClient {
	t.Helper()
	return dialDuplexWithin(t, f, length, duplexTimeout)
}

func dialDuplexWithin(t *testing.T, f *concFixture, length int64, timeout time.Duration) *duplexClient {
	t.Helper()
	tok := concToken(44)
	f.grant(tok, "duplex-secret")
	path := "/fwd/https/" + f.hostPort + "/upload"
	if !f.front.EnableHTTP2 {
		conn, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), duplexTimeout)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = conn.Close() })
		if timeout > 0 {
			if err := conn.SetDeadline(time.Now().Add(timeout)); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n", path, tok, length); err != nil {
			t.Fatal(err)
		}
		return &duplexClient{conn: conn, h1: bufio.NewReader(conn)}
	}

	pr, pw := io.Pipe()
	c := &duplexClient{h2: make(chan duplexResult, 1), h2Conn: make(chan net.Conn, 1), pw: pw}
	var ctx context.Context
	var cancel context.CancelFunc
	if timeout > 0 {
		ctx, cancel = context.WithTimeout(t.Context(), timeout)
	} else {
		ctx, cancel = context.WithCancel(t.Context())
	}
	t.Cleanup(cancel)
	t.Cleanup(func() { _ = pw.Close() })
	trace := &httptrace.ClientTrace{GotConn: func(info httptrace.GotConnInfo) {
		c.h2Conn <- info.Conn
	}}
	req, err := http.NewRequestWithContext(httptrace.WithClientTrace(ctx, trace), http.MethodPost, f.front.URL+path, pr)
	if err != nil {
		t.Fatal(err)
	}
	req.ContentLength = length
	req.Header.Set("Authorization", "Bearer "+tok)
	go func() {
		resp, err := f.front.Client().Do(req)
		c.h2 <- duplexResult{resp, err}
	}()
	return c
}

func (c *duplexClient) send(t *testing.T, payload string, end bool) {
	t.Helper()
	var dst io.Writer = c.conn
	if c.pw != nil {
		dst = c.pw
	}
	if _, err := io.WriteString(dst, payload); err != nil {
		t.Fatalf("write upload: %v", err)
	}
	if end && c.pw != nil {
		_ = c.pw.Close()
	}
}

func (c *duplexClient) response(t *testing.T, want int) *http.Response {
	t.Helper()
	var res duplexResult
	if c.h1 != nil {
		res.resp, res.err = http.ReadResponse(c.h1, &http.Request{Method: http.MethodPost})
	} else {
		select {
		case res = <-c.h2:
		case <-time.After(duplexTimeout):
			t.Fatal("waiting for response headers")
		}
	}
	if res.err != nil {
		t.Fatalf("read response headers: %v", res.err)
	}
	t.Cleanup(func() { _ = res.resp.Body.Close() })
	if res.resp.StatusCode != want || (res.resp.ProtoMajor == 2) != (c.h2 != nil) {
		t.Fatalf("response = %s %d, want HTTP/2=%t status=%d", res.resp.Proto, res.resp.StatusCode, c.h2 != nil, want)
	}
	return res.resp
}

func (c *duplexClient) disconnect(t *testing.T) {
	t.Helper()
	conn := c.conn
	if conn == nil {
		select {
		case conn = <-c.h2Conn:
		case <-time.After(duplexTimeout):
			t.Fatal("no HTTP/2 socket to disconnect")
		}
	}
	_ = conn.Close()
}

func awaitDuplex(t *testing.T, ch <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(duplexTimeout):
		t.Fatalf("timed out waiting for %s", what)
	}
}

func readDuplexPrefix(t *testing.T, r io.Reader, want string) bool {
	t.Helper()
	got := make([]byte, len(want))
	if n, err := io.ReadFull(r, got); err != nil || string(got) != want {
		t.Errorf("read upload or response prefix: read %d of %d bytes, match=%t, err=%v", n, len(want), string(got) == want, err)
		return false
	}
	return true
}

func wantDuplexBody(t *testing.T, r io.Reader, want string) {
	t.Helper()
	body, err := io.ReadAll(r)
	if err != nil || string(body) != want {
		t.Fatalf("response body = (%q, %v), want %q", body, err, want)
	}
}

func TestDuplexEarlyRejection(t *testing.T) {
	for _, framed := range []bool{true, false} {
		t.Run(fmt.Sprintf("content_length=%t", framed), func(t *testing.T) {
			duplexMatrix(t, func(t *testing.T, h2Front, h2Origin bool) {
				const rejection = "upload rejected"
				f, exited := duplexFixture(t, h2Front, h2Origin, func(w http.ResponseWriter, r *http.Request) {
					rc := http.NewResponseController(w)
					_ = rc.EnableFullDuplex()
					if !readDuplexPrefix(t, r.Body, "x") {
						return
					}
					if framed {
						w.Header().Set("Content-Length", fmt.Sprint(len(rejection)))
					}
					// No Connection: close. Flushing before the payload gives
					// the unframed HTTP/1.1 response chunked transfer coding.
					w.WriteHeader(http.StatusBadRequest)
					_ = rc.Flush()
					_, _ = io.WriteString(w, rejection)
				}, nil)
				c := dialDuplex(t, f, stalledDeclared)
				c.send(t, "x", false)
				resp := c.response(t, http.StatusBadRequest)
				wantDuplexBody(t, resp.Body, rejection)
				awaitDuplex(t, exited, "proxy handler exit")
				if c.h1 != nil {
					if !resp.Close {
						t.Fatal("response did not advertise Connection: close with unread upload bytes")
					}
					if _, err := c.h1.ReadByte(); !errors.Is(err, io.EOF) {
						t.Fatalf("front connection did not close after response: %v", err)
					}
				}
			})
		})
	}
}

type expectReadProbe struct {
	io.ReadCloser
	started, exited chan struct{}
	reads           int
}

func (b *expectReadProbe) Read(p []byte) (int, error) {
	b.reads++
	if b.reads == 2 {
		close(b.started)
		defer close(b.exited)
	}
	return b.ReadCloser.Read(p)
}

func TestDuplexExpectEarlyResponse(t *testing.T) {
	for _, status := range []int{http.StatusBadRequest, http.StatusOK} {
		t.Run(fmt.Sprint(status), func(t *testing.T) {
			t.Parallel()
			testDuplexExpectEarlyResponse(t, status)
		})
	}
}

func testDuplexExpectEarlyResponse(t *testing.T, status int) {
	t.Helper()
	for _, h2Origin := range []bool{false, true} {
		for _, chunked := range []bool{false, true} {
			t.Run(fmt.Sprintf("origin_h2=%t/chunked=%t", h2Origin, chunked), func(t *testing.T) {
				t.Parallel()
				const response = "origin response"
				releaseBody := make(chan struct{})
				sendBody := make(chan struct{}, 1)
				defer close(releaseBody)
				readStarted, readExited := make(chan struct{}), make(chan struct{})
				var readDeadlines atomic.Int32
				f, exited := duplexFixture(t, false, h2Origin, func(w http.ResponseWriter, r *http.Request) {
					rc := http.NewResponseController(w)
					_ = rc.EnableFullDuplex()
					if !readDuplexPrefix(t, r.Body, "x") {
						return
					}
					select {
					case <-readStarted:
					case <-releaseBody:
						return
					}
					w.Header().Set("Content-Length", fmt.Sprint(len(response)))
					w.WriteHeader(status)
					if err := rc.Flush(); err != nil {
						t.Errorf("flush origin headers: %v", err)
						return
					}
					// Keep the origin stream open until the client sees the final
					// headers. A closed origin can mask a stalled relay.
					select {
					case <-sendBody:
						_, _ = io.WriteString(w, response)
					case <-releaseBody:
					}
				}, func(next http.Handler) http.Handler {
					return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						r.Body = &expectReadProbe{ReadCloser: r.Body, started: readStarted, exited: readExited}
						next.ServeHTTP(deadlineWriter{w, func(time.Time) { readDeadlines.Add(1) }}, r)
					})
				})
				tok := concToken(44)
				f.grant(tok, "duplex-secret")
				conn, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), duplexTimeout)
				if err != nil {
					t.Fatal(err)
				}
				defer conn.Close()
				if err := conn.SetDeadline(time.Now().Add(duplexTimeout)); err != nil {
					t.Fatal(err)
				}
				framing, partial := fmt.Sprintf("Content-Length: %d", stalledDeclared), "x"
				if chunked {
					framing, partial = "Transfer-Encoding: chunked", "1\r\nx\r\n"
				}
				if _, err := fmt.Fprintf(conn, "POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nExpect: 100-continue\r\n%s\r\n\r\n", f.hostPort, tok, framing); err != nil {
					t.Fatal(err)
				}
				c := &duplexClient{conn: conn, h1: bufio.NewReader(conn)}
				c.response(t, http.StatusContinue)
				c.send(t, partial, false)
				resp := c.response(t, status)
				if !resp.Close {
					t.Fatal("response did not advertise Connection: close with unread upload bytes")
				}
				select {
				case <-readExited:
				default:
					t.Fatal("final headers reached the client with an upload read still pending")
				}
				sendBody <- struct{}{}
				wantDuplexBody(t, resp.Body, response)
				awaitDuplex(t, exited, "proxy handler exit")
				if got := readDeadlines.Load(); got != 1 {
					t.Fatalf("set %d read deadlines, want one", got)
				}
				if _, err := c.h1.ReadByte(); !errors.Is(err, io.EOF) {
					t.Fatalf("front connection did not close after response: %v", err)
				}
			})
		}
	}
}

func TestDuplexEarlySuccessKeepsUploading(t *testing.T) {
	duplexMatrix(t, func(t *testing.T, h2Front, h2Origin bool) {
		const head, tail = "response head\n", "response tail\n"
		const first = "first upload part"
		rest := strings.Repeat("upload tail ", 8192)
		f, exited := duplexFixture(t, h2Front, h2Origin, func(w http.ResponseWriter, r *http.Request) {
			rc := http.NewResponseController(w)
			_ = rc.EnableFullDuplex()
			if !readDuplexPrefix(t, r.Body, first) {
				return
			}
			if !h2Origin {
				w.Header().Set("Connection", "close")
			}
			w.Header().Set("Content-Length", fmt.Sprint(len(head)+len(tail)))
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, head)
			_ = rc.Flush()
			if !readDuplexPrefix(t, r.Body, rest) {
				return
			}
			if n, err := io.Copy(io.Discard, r.Body); n != 0 || err != nil {
				t.Errorf("end of origin upload = (%d, %v), want EOF", n, err)
				return
			}
			_, _ = io.WriteString(w, tail)
		}, nil)
		c := dialDuplex(t, f, int64(len(first)+len(rest)))
		c.send(t, first, false)
		resp := c.response(t, http.StatusOK)
		if !readDuplexPrefix(t, resp.Body, head) {
			t.FailNow()
		}
		c.send(t, rest, true)
		wantDuplexBody(t, resp.Body, tail)
		awaitDuplex(t, exited, "proxy handler exit")
	})
}

func TestDuplexClientDisconnect(t *testing.T) {
	for _, phase := range []string{"before_headers", "after_headers_mid_upload", "after_upload_eof"} {
		t.Run(phase, func(t *testing.T) {
			duplexMatrix(t, func(t *testing.T, h2Front, h2Origin bool) {
				const prefix = "first"
				const head = "response head\n"
				ready, canceled := make(chan struct{}), make(chan struct{})
				release := make(chan struct{})
				defer close(release)
				f, exited := duplexFixture(t, h2Front, h2Origin, func(w http.ResponseWriter, r *http.Request) {
					rc := http.NewResponseController(w)
					_ = rc.EnableFullDuplex()
					if !readDuplexPrefix(t, r.Body, prefix) {
						return
					}
					if phase == "after_upload_eof" {
						if n, err := io.Copy(io.Discard, r.Body); n != 0 || err != nil {
							t.Errorf("end of origin upload = (%d, %v), want EOF", n, err)
							return
						}
					}
					if phase != "before_headers" {
						w.WriteHeader(http.StatusOK)
						_, _ = io.WriteString(w, head)
						_ = rc.Flush()
					}
					close(ready)
					if phase != "after_upload_eof" {
						// HTTP/1.1 detects a disconnected peer through reads
						// until the entire request body has been consumed.
						_, _ = io.Copy(io.Discard, r.Body)
					}
					select {
					case <-r.Context().Done():
						close(canceled)
					case <-release:
					}
				}, nil)
				length := int64(stalledDeclared)
				end := phase == "after_upload_eof"
				if end {
					length = int64(len(prefix))
				}
				c := dialDuplex(t, f, length)
				c.send(t, prefix, end)
				awaitDuplex(t, ready, "origin to reach disconnect phase")
				if phase != "before_headers" {
					resp := c.response(t, http.StatusOK)
					if !readDuplexPrefix(t, resp.Body, head) {
						t.FailNow()
					}
				}
				select {
				case <-canceled:
					t.Fatal("origin was canceled before the client disconnected")
				default:
				}
				c.disconnect(t)
				awaitDuplex(t, canceled, "origin cancellation")
				awaitDuplex(t, exited, "proxy handler exit")
			})
		})
	}
}

type gatedEOFBody struct {
	io.ReadCloser
	eof, release chan struct{}
}

func (b gatedEOFBody) Read(p []byte) (int, error) {
	n, err := b.ReadCloser.Read(p)
	if err == io.EOF {
		close(b.eof)
		<-b.release
	}
	return n, err
}

type deadlineWriter struct {
	http.ResponseWriter
	onDeadline func(time.Time)
}

func (w deadlineWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w deadlineWriter) SetReadDeadline(deadline time.Time) error {
	w.onDeadline(deadline)
	return http.NewResponseController(w.ResponseWriter).SetReadDeadline(deadline)
}

// Force the final read to overlap the early response header decision. The
// underlying HTTP/1.1 body has reached EOF, but the result is still in flight
// when the origin flushes its headers.
func TestDuplexDisconnectAsUploadReachesEOF(t *testing.T) {
	const prefix, tail, head = "first", "last", "response head\n"
	eof, release := make(chan struct{}), make(chan struct{})
	var once sync.Once
	releaseEOF := func() { once.Do(func() { close(release) }) }
	firstAtOrigin, canceled, cleanupOrigin := make(chan struct{}), make(chan struct{}), make(chan struct{})
	defer close(cleanupOrigin)
	defer releaseEOF()
	f, exited := duplexFixture(t, false, false, func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex()
		if !readDuplexPrefix(t, r.Body, prefix) {
			return
		}
		close(firstAtOrigin)
		select {
		case <-eof:
		case <-cleanupOrigin:
			return
		}
		w.Header().Set("Connection", "close")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, head)
		_ = rc.Flush()
		_, _ = io.Copy(io.Discard, r.Body)
		select {
		case <-r.Context().Done():
			close(canceled)
		case <-cleanupOrigin:
		}
	}, func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			r.Body = gatedEOFBody{r.Body, eof, release}
			next.ServeHTTP(deadlineWriter{w, func(time.Time) { releaseEOF() }}, r)
		})
	})
	c := dialDuplex(t, f, int64(len(prefix)+len(tail)))
	c.send(t, prefix, false)
	awaitDuplex(t, firstAtOrigin, "first upload part at origin")
	c.send(t, tail, true)
	awaitDuplex(t, eof, "inbound EOF")
	resp := c.response(t, http.StatusOK)
	if !readDuplexPrefix(t, resp.Body, head) {
		t.FailNow()
	}
	releaseEOF()
	c.disconnect(t)
	awaitDuplex(t, canceled, "origin cancellation after inbound EOF")
	awaitDuplex(t, exited, "proxy handler exit")
}

func TestDuplexStreamsLargeEarlyResponse(t *testing.T) {
	duplexMatrix(t, func(t *testing.T, h2Front, h2Origin bool) {
		const size = 65 << 20
		block := strings.Repeat("x", 32<<10)
		firstRead, cleanupOrigin := make(chan struct{}), make(chan struct{})
		defer close(cleanupOrigin)
		var stops atomic.Int32
		f, exited := duplexFixture(t, h2Front, h2Origin, func(w http.ResponseWriter, r *http.Request) {
			rc := http.NewResponseController(w)
			_ = rc.EnableFullDuplex()
			if !readDuplexPrefix(t, r.Body, "x") {
				return
			}
			w.Header().Set("Content-Length", fmt.Sprint(size))
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, block)
			_ = rc.Flush()
			select {
			case <-firstRead:
			case <-cleanupOrigin:
				return
			}
			for range size/len(block) - 1 {
				if _, err := io.WriteString(w, block); err != nil {
					return
				}
			}
		}, func(next http.Handler) http.Handler {
			return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				next.ServeHTTP(deadlineWriter{w, func(time.Time) { stops.Add(1) }}, r)
			})
		})
		// The origin waits for the client to observe the first response
		// block while the upload is still open. Bound that handoff, then
		// let the response body and handler completion establish progress
		// independent of host throughput.
		c := dialDuplexWithin(t, f, stalledDeclared, 0)
		if c.conn != nil {
			if err := c.conn.SetReadDeadline(time.Now().Add(duplexTimeout)); err != nil {
				t.Fatal(err)
			}
		}
		c.send(t, "x", false)
		resp := c.response(t, http.StatusBadRequest)
		firstBlock := make(chan error, 1)
		go func() {
			_, err := io.ReadFull(resp.Body, make([]byte, len(block)))
			firstBlock <- err
		}()
		select {
		case err := <-firstBlock:
			if err != nil {
				t.Fatalf("read first response block: %v", err)
			}
		case <-time.After(duplexTimeout):
			t.Fatal("origin's first response block did not reach the client")
		}
		if c.conn != nil {
			if err := c.conn.SetReadDeadline(time.Time{}); err != nil {
				t.Fatal(err)
			}
		}
		close(firstRead)
		if n, err := io.Copy(io.Discard, resp.Body); err != nil || n+int64(len(block)) != size {
			t.Fatalf("response remainder = (%d bytes, %v), want %d bytes", n, err, size-len(block))
		}
		awaitDuplex(t, exited, "proxy handler exit")
		if n := stops.Load(); n != 1 {
			t.Fatalf("upload read deadline set %d times, want exactly 1", n)
		}
	})
}
