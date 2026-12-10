package tokenproxy

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/secret"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/enrolled"
	"github.com/rot256/agent-oidc-gateway/internal/tokenproxy/secretpolicy"
)

func newTLSHTTP1FrontFixture(t *testing.T, h2Upstream bool, upstream http.Handler) *concFixture {
	t.Helper()
	f := &concFixture{auth: newRevocableAuth()}
	if h2Upstream {
		f.upstream, f.origin, f.caPEM = startUpgradeUpstreamTLS(t, upstream)
	} else {
		f.upstream, f.origin, f.caPEM = startTLSServerWithCA(t, upstream)
	}
	f.hostPort = strings.TrimPrefix(f.origin, "https://")
	f.proxy = NewHandler(f.auth, nil)
	f.front = httptest.NewUnstartedServer(f.proxy)
	f.front.EnableHTTP2 = false
	f.front.StartTLS()
	t.Cleanup(func() {
		f.front.Close()
		f.proxy.CloseIdleConnections()
	})
	return f
}

// TestUploadContinuesAfterEarlySuccess verifies that when upstream reads part
// of a POST, flushes 200 early, and continues reading while the client sends
// the remaining body 150 ms later, the full upload reaches upstream and the
// full response reaches the client — with and without Expect: 100-continue,
// over plain HTTP/1.1, TLS HTTP/1.1, and HTTP/2 fronts against both HTTP/1.1
// and HTTP/2 upstreams.
func TestUploadContinuesAfterEarlySuccess(t *testing.T) {
	t.Parallel()
	const part1 = "first-16-bytes!!"
	part2 := strings.Repeat("b", 48<<10)
	wantUpload := part1 + part2

	type frontMode string
	const (
		frontH1Plain frontMode = "h1_plain"
		frontH1TLS   frontMode = "h1_tls"
		frontH2TLS   frontMode = "h2_tls"
	)

	for _, fm := range []frontMode{frontH1Plain, frontH1TLS, frontH2TLS} {
		for _, h2Up := range []bool{false, true} {
			for _, expect := range []bool{false, true} {
				for _, chunked := range []bool{false, true} {
					if fm == frontH2TLS && chunked {
						continue
					}
					name := fmt.Sprintf("front=%s/h2up=%v/expect=%v/chunked=%v", fm, h2Up, expect, chunked)
					t.Run(name, func(t *testing.T) {
						t.Parallel()
						tok := concToken(31)
						uploadErrCh := make(chan error, 1)
						upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
							rc := http.NewResponseController(w)
							_ = rc.EnableFullDuplex()
							var head [len(part1)]byte
							if _, err := io.ReadFull(r.Body, head[:]); err != nil {
								uploadErrCh <- fmt.Errorf("read part1: %w", err)
								return
							}
							w.Header().Set("Content-Type", "text/plain")
							w.WriteHeader(http.StatusOK)
							_, _ = io.WriteString(w, "head\n")
							_ = rc.Flush()

							tail, err := io.ReadAll(r.Body)
							if err != nil {
								uploadErrCh <- fmt.Errorf("read part2: %w", err)
								return
							}
							got := string(head[:]) + string(tail)
							if got != wantUpload {
								uploadErrCh <- fmt.Errorf("upstream got %d bytes, want %d", len(got), len(wantUpload))
								return
							}
							uploadErrCh <- nil
							_, _ = io.WriteString(w, "tail-ok\n")
						})

						var f *concFixture
						switch fm {
						case frontH1Plain:
							f = newConcFixtureFront(t, h2Up, false, upstream)
						case frontH1TLS:
							f = newTLSHTTP1FrontFixture(t, h2Up, upstream)
						case frontH2TLS:
							f = newConcFixtureFront(t, h2Up, true, upstream)
						}
						f.grant(tok, "continued-upload-secret")

						if fm == frontH2TLS {
							pr, pw := io.Pipe()
							headSeen := make(chan struct{})
							go func() {
								_, _ = io.WriteString(pw, part1)
								// HTTP/2 fronts support full duplex: verify the
								// early response head arrives before part2 is sent.
								select {
								case <-headSeen:
								case <-time.After(5 * time.Second):
								}
								_, _ = io.WriteString(pw, part2)
								_ = pw.Close()
							}()
							req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
								f.front.URL+"/fwd/https/"+f.hostPort+"/upload", pr)
							if err != nil {
								t.Fatalf("new request: %v", err)
							}
							req.ContentLength = int64(len(wantUpload))
							req.Header.Set("Authorization", "Bearer "+tok)
							if expect {
								req.Header.Set("Expect", "100-continue")
							}
							resp, err := f.front.Client().Do(req)
							if err != nil {
								t.Fatalf("Do: %v", err)
							}
							br := bufio.NewReader(resp.Body)
							firstLine, lerr := br.ReadString('\n')
							if lerr != nil || resp.StatusCode != http.StatusOK || firstLine != "head\n" {
								close(headSeen)
								_ = resp.Body.Close()
								t.Fatalf("early head = (%d, %q, %v), want (200, %q, nil)", resp.StatusCode, firstLine, lerr, "head\n")
							}
							close(headSeen)
							rest, rerr := io.ReadAll(br)
							_ = resp.Body.Close()
							if rerr != nil || string(rest) != "tail-ok\n" {
								t.Fatalf("tail = (%q, %v), want (%q, nil)", string(rest), rerr, "tail-ok\n")
							}
						} else {
							var conn net.Conn
							var err error
							if fm == frontH1TLS {
								addr := strings.TrimPrefix(f.front.URL, "https://")
								conn, err = tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, &tls.Config{
									InsecureSkipVerify: true, //nolint:gosec // test loopback server
									NextProtos:         []string{"http/1.1"},
								})
							} else {
								addr := strings.TrimPrefix(f.front.URL, "http://")
								conn, err = net.DialTimeout("tcp", addr, 5*time.Second)
							}
							if err != nil {
								t.Fatalf("dial front: %v", err)
							}
							defer conn.Close()
							_ = conn.SetDeadline(time.Now().Add(10 * time.Second))

							var hdr strings.Builder
							fmt.Fprintf(&hdr, "POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\n", f.hostPort, tok)
							if expect {
								hdr.WriteString("Expect: 100-continue\r\n")
							}
							if chunked {
								hdr.WriteString("Transfer-Encoding: chunked\r\n\r\n")
							} else {
								fmt.Fprintf(&hdr, "Content-Length: %d\r\n\r\n", len(wantUpload))
							}
							if _, err := io.WriteString(conn, hdr.String()); err != nil {
								t.Fatalf("write headers: %v", err)
							}

							br := bufio.NewReader(conn)
							if expect {
								cont, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
								if err != nil {
									t.Fatalf("read 100-continue: %v", err)
								}
								if cont.StatusCode != http.StatusContinue {
									t.Fatalf("expected 100 Continue, got %d", cont.StatusCode)
								}
							}

							writeChunk := func(s string) error {
								if !chunked {
									_, err := io.WriteString(conn, s)
									return err
								}
								_, err := fmt.Fprintf(conn, "%x\r\n%s\r\n", len(s), s)
								return err
							}
							if err := writeChunk(part1); err != nil {
								t.Fatalf("write part1: %v", err)
							}

							writeErrCh := make(chan error, 1)
							go func() {
								time.Sleep(150 * time.Millisecond)
								if err := writeChunk(part2); err != nil {
									writeErrCh <- err
									return
								}
								if chunked {
									if _, err := io.WriteString(conn, "0\r\n\r\n"); err != nil {
										writeErrCh <- err
										return
									}
								}
								writeErrCh <- nil
							}()

							resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
							if err != nil {
								t.Fatalf("read response: %v", err)
							}
							body, rerr := io.ReadAll(resp.Body)
							_ = resp.Body.Close()
							if werr := <-writeErrCh; werr != nil {
								t.Fatalf("write part2: %v", werr)
							}
							if rerr != nil || resp.StatusCode != http.StatusOK || string(body) != "head\ntail-ok\n" {
								t.Fatalf("resp = (%d, %q, %v), want (200, %q, nil)", resp.StatusCode, string(body), rerr, "head\ntail-ok\n")
							}
						}

						select {
						case err := <-uploadErrCh:
							if err != nil {
								t.Fatalf("upstream upload check: %v", err)
							}
						case <-time.After(5 * time.Second):
							t.Fatal("upstream did not finish reading continued upload")
						}
					})
				}
			}
		}
	}
}

// TestEarly4xxFullErrorBodyMatrix verifies that a stalled upload receives the
// complete error body when the upstream transport stops the upload or the
// front supports full duplex. It covers both HTTP/1.1 body framings and
// Expect: 100-continue.
func TestEarly4xxFullErrorBodyMatrix(t *testing.T) {
	t.Parallel()
	wantBody := strings.Repeat("detailed early rejection error body\n", 120)

	for _, h2Front := range []bool{false, true} {
		for _, h2Up := range []bool{false, true} {
			// An HTTP/1.1 upstream response can arrive while the transport
			// is still writing the request. An HTTP/1.1 front waits for
			// that writer, so the client must keep sending in that case.
			if !h2Front && !h2Up {
				continue
			}
			for _, expect := range []bool{false, true} {
				for _, partial := range []bool{false, true} {
					for _, chunked := range []bool{false, true} {
						if h2Front && chunked {
							continue
						}
						name := fmt.Sprintf("h2front=%v/h2up=%v/expect=%v/partial=%v/chunked=%v", h2Front, h2Up, expect, partial, chunked)
						t.Run(name, func(t *testing.T) {
							t.Parallel()
							const firstBytes = 32
							tok := concToken(32)
							f := newConcFixtureFront(t, h2Up, h2Front, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
								_ = http.NewResponseController(w).EnableFullDuplex()
								if partial {
									var buf [firstBytes]byte
									if _, err := io.ReadFull(r.Body, buf[:]); err != nil {
										return
									}
								}
								w.Header().Set("Content-Type", "text/plain")
								w.WriteHeader(http.StatusBadRequest)
								_, _ = io.WriteString(w, wantBody)
							}))
							f.grant(tok, "early-4xx-matrix-secret")

							if h2Front {
								pr, pw := io.Pipe()
								defer pw.Close()
								if partial {
									go func() {
										_, _ = io.WriteString(pw, strings.Repeat("x", firstBytes))
									}()
								}
								req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
									f.front.URL+"/fwd/https/"+f.hostPort+"/upload", pr)
								if err != nil {
									t.Fatalf("new request: %v", err)
								}
								req.ContentLength = stalledDeclared
								req.Header.Set("Authorization", "Bearer "+tok)
								if expect {
									req.Header.Set("Expect", "100-continue")
								}
								resp, err := f.front.Client().Do(req)
								if err != nil {
									t.Fatalf("Do: %v", err)
								}
								body, rerr := io.ReadAll(resp.Body)
								_ = resp.Body.Close()
								if rerr != nil || resp.StatusCode != http.StatusBadRequest || string(body) != wantBody {
									t.Fatalf("got status=%d bodyLen=%d err=%v, want 400 bodyLen=%d", resp.StatusCode, len(body), rerr, len(wantBody))
								}
								return
							}

							c, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), 5*time.Second)
							if err != nil {
								t.Fatalf("dial front: %v", err)
							}
							defer c.Close()
							_ = c.SetDeadline(time.Now().Add(10 * time.Second))

							partialChunk := strings.Repeat("x", firstBytes)
							if chunked {
								partialChunk = fmt.Sprintf("%x\r\n%s\r\n", firstBytes, partialChunk)
							}

							var req strings.Builder
							fmt.Fprintf(&req, "POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\n", f.hostPort, tok)
							if expect {
								req.WriteString("Expect: 100-continue\r\n")
							}
							if chunked {
								req.WriteString("Transfer-Encoding: chunked\r\n\r\n")
							} else {
								fmt.Fprintf(&req, "Content-Length: %d\r\n\r\n", stalledDeclared)
							}
							if !expect && partial {
								req.WriteString(partialChunk)
							}
							if _, err := io.WriteString(c, req.String()); err != nil {
								t.Fatalf("write request: %v", err)
							}

							br := bufio.NewReader(c)
							var resp *http.Response
							for {
								resp, err = http.ReadResponse(br, &http.Request{Method: http.MethodPost})
								if err != nil {
									t.Fatalf("read response: %v", err)
								}
								if resp.StatusCode == http.StatusContinue {
									if partial {
										if _, err := io.WriteString(c, partialChunk); err != nil {
											t.Fatalf("write partial after 100: %v", err)
										}
									}
									continue
								}
								break
							}
							body, rerr := io.ReadAll(resp.Body)
							_ = resp.Body.Close()
							if rerr != nil || resp.StatusCode != http.StatusBadRequest || string(body) != wantBody {
								t.Fatalf("got status=%d bodyLen=%d err=%v, want 400 bodyLen=%d", resp.StatusCode, len(body), rerr, len(wantBody))
							}
							if !resp.Close {
								t.Fatalf("expected Connection: close on HTTP/1.1 early 4xx with incomplete upload, got Connection=%q", resp.Header.Get("Connection"))
							}
							if _, eofErr := br.ReadByte(); !errors.Is(eofErr, io.EOF) {
								t.Fatalf("expected prompt EOF after HTTP/1.1 early 4xx, got %v", eofErr)
							}
						})
					}
				}
			}
		}
	}
}

// TestClientDisconnectMidUploadCancelsUpstream verifies that disconnecting the
// client mid-upload always cancels the upstream request on both HTTP/1.1 and
// HTTP/2 fronts, including HTTP/1.1 Expect: 100-continue uploads where upstream
// has already flushed early 200 response headers.
func TestClientDisconnectMidUploadCancelsUpstream(t *testing.T) {
	t.Parallel()
	const firstBytes = 16

	for _, tc := range []struct {
		name         string
		h2Front      bool
		h2Up         bool
		expect       bool
		chunked      bool
		earlyHeaders bool
	}{
		{name: "h1_front/h1_up/mid_upload", h2Front: false, h2Up: false},
		{name: "h1_front/h2_up/mid_upload", h2Front: false, h2Up: true},
		{name: "h1_front/h2_up/expect_fixed_early_200", h2Front: false, h2Up: true, expect: true, earlyHeaders: true},
		{name: "h1_front/h2_up/expect_chunked_early_200", h2Front: false, h2Up: true, expect: true, chunked: true, earlyHeaders: true},
		{name: "h2_front/h1_up/mid_upload", h2Front: true, h2Up: false},
		{name: "h2_front/h2_up/mid_upload", h2Front: true, h2Up: true},
		{name: "h2_front/h2_up/early_200", h2Front: true, h2Up: true, earlyHeaders: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tok := concToken(35)
			ready := make(chan struct{}, 1)
			canceled := make(chan struct{}, 1)
			stop := make(chan struct{})
			defer close(stop)

			f := newConcFixtureFront(t, tc.h2Up, tc.h2Front, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				rc := http.NewResponseController(w)
				_ = rc.EnableFullDuplex()
				var head [firstBytes]byte
				if _, err := io.ReadFull(r.Body, head[:]); err != nil {
					return
				}
				if tc.earlyHeaders {
					w.Header().Set("Content-Type", "text/plain")
					w.WriteHeader(http.StatusOK)
					_, _ = io.WriteString(w, "early\n")
					_ = rc.Flush()
				}
				select {
				case ready <- struct{}{}:
				default:
				}
				if !tc.earlyHeaders {
					// Keep reading the upload so HTTP/1.1 upstream servers
					// observe connection close promptly (net/http only starts
					// backgroundRead after Body EOF).
					_, _ = io.Copy(io.Discard, r.Body)
				}
				select {
				case <-r.Context().Done():
					canceled <- struct{}{}
				case <-stop:
				}
			}))
			f.grant(tok, "disconnect-cancel-secret")

			if tc.h2Front {
				ctx, cancel := context.WithCancel(context.Background())
				pr, pw := io.Pipe()
				go func() {
					_, _ = io.WriteString(pw, strings.Repeat("x", firstBytes))
					<-ctx.Done()
					_ = pw.Close()
				}()
				req, err := http.NewRequestWithContext(ctx, http.MethodPost,
					f.front.URL+"/fwd/https/"+f.hostPort+"/upload", pr)
				if err != nil {
					cancel()
					t.Fatalf("new request: %v", err)
				}
				req.ContentLength = stalledDeclared
				req.Header.Set("Authorization", "Bearer "+tok)

				done := make(chan struct{})
				go func() {
					defer close(done)
					resp, err := f.front.Client().Do(req)
					if err == nil {
						_, _ = io.Copy(io.Discard, resp.Body)
						_ = resp.Body.Close()
					}
				}()

				select {
				case <-ready:
				case <-time.After(5 * time.Second):
					cancel()
					t.Fatal("upstream never received initial upload bytes")
				}
				cancel()
				select {
				case <-canceled:
				case <-time.After(promptBound):
					t.Fatal("upstream request was not canceled promptly on HTTP/2 client disconnect")
				}
				<-done
				return
			}

			c, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), 5*time.Second)
			if err != nil {
				t.Fatalf("dial front: %v", err)
			}
			defer c.Close()

			var hdr strings.Builder
			fmt.Fprintf(&hdr, "POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\n", f.hostPort, tok)
			if tc.expect {
				hdr.WriteString("Expect: 100-continue\r\n")
			}
			if tc.chunked {
				hdr.WriteString("Transfer-Encoding: chunked\r\n\r\n")
			} else {
				fmt.Fprintf(&hdr, "Content-Length: %d\r\n\r\n", stalledDeclared)
			}
			if _, err := io.WriteString(c, hdr.String()); err != nil {
				t.Fatalf("write headers: %v", err)
			}
			br := bufio.NewReader(c)
			if tc.expect {
				cont, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
				if err != nil {
					t.Fatalf("read 100-continue: %v", err)
				}
				if cont.StatusCode != http.StatusContinue {
					t.Fatalf("expected 100 Continue, got %d", cont.StatusCode)
				}
			}
			firstPayload := strings.Repeat("x", firstBytes)
			if tc.chunked {
				firstPayload = fmt.Sprintf("%x\r\n%s\r\n", firstBytes, firstPayload)
			}
			if _, err := io.WriteString(c, firstPayload); err != nil {
				t.Fatalf("write partial body: %v", err)
			}

			select {
			case <-ready:
			case <-time.After(5 * time.Second):
				t.Fatal("upstream never received initial upload bytes")
			}
			if tc.earlyHeaders {
				// Give the proxy a moment to receive the early upstream headers
				// before the client disconnects mid-upload.
				time.Sleep(50 * time.Millisecond)
			}
			_ = c.Close()

			select {
			case <-canceled:
			case <-time.After(promptBound):
				t.Fatal("upstream request was not canceled promptly on HTTP/1.1 client disconnect")
			}
		})
	}
}

// TestClientDisconnectAfterExpectEarly200CancelsUpstream verifies that client
// disconnect cancellation propagation remains active after an HTTP/1.1
// Expect: 100-continue upload where upstream flushed early 200 response headers
// before the upload finished.
func TestClientDisconnectAfterExpectEarly200CancelsUpstream(t *testing.T) {
	t.Parallel()
	const (
		part1 = "first-16-bytes!!"
		part2 = "second-16-bytes!"
	)
	tok := concToken(36)
	uploadDone := make(chan struct{}, 1)
	canceled := make(chan struct{}, 1)
	stop := make(chan struct{})
	defer close(stop)

	f := newConcFixtureFront(t, true, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		_ = rc.EnableFullDuplex()
		var head [len(part1)]byte
		if _, err := io.ReadFull(r.Body, head[:]); err != nil {
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "early\n")
		_ = rc.Flush()

		if _, err := io.ReadAll(r.Body); err != nil {
			return
		}
		uploadDone <- struct{}{}
		select {
		case <-r.Context().Done():
			canceled <- struct{}{}
		case <-stop:
		}
	}))
	f.grant(tok, "disconnect-after-early-200-secret")

	c, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), 5*time.Second)
	if err != nil {
		t.Fatalf("dial front: %v", err)
	}
	defer c.Close()

	_, err = fmt.Fprintf(c, "POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nExpect: 100-continue\r\nContent-Length: %d\r\n\r\n",
		f.hostPort, tok, len(part1)+len(part2))
	if err != nil {
		t.Fatalf("write headers: %v", err)
	}
	br := bufio.NewReader(c)
	cont, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil || cont.StatusCode != http.StatusContinue {
		t.Fatalf("100-continue = (%v, %v)", cont, err)
	}
	if _, err := io.WriteString(c, part1); err != nil {
		t.Fatalf("write part1: %v", err)
	}
	time.Sleep(100 * time.Millisecond)
	if _, err := io.WriteString(c, part2); err != nil {
		t.Fatalf("write part2: %v", err)
	}
	select {
	case <-uploadDone:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream did not finish reading upload")
	}

	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatalf("read response: %v", err)
	}
	line, err := bufio.NewReader(resp.Body).ReadString('\n')
	if err != nil || line != "early\n" {
		t.Fatalf("read early line = (%q, %v)", line, err)
	}
	_ = c.Close()

	select {
	case <-canceled:
	case <-time.After(promptBound):
		t.Fatal("upstream request was not canceled promptly after HTTP/1.1 client disconnect")
	}
}

// TestOrdinaryCompleteUpload verifies complete uploads across HTTP/1.1 and
// HTTP/2 fronts and upstreams, including HTTP/1.1 keep-alive connection reuse.
func TestOrdinaryCompleteUpload(t *testing.T) {
	t.Parallel()
	payload := bytes.Repeat([]byte("upload-data-chunk-0123456789abcdef"), 4096)

	for _, h2Front := range []bool{false, true} {
		for _, h2Up := range []bool{false, true} {
			name := fmt.Sprintf("h2front=%v/h2up=%v", h2Front, h2Up)
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				tok := concToken(33)
				f := newConcFixtureFront(t, h2Up, h2Front, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					body, err := io.ReadAll(r.Body)
					if err != nil {
						http.Error(w, err.Error(), http.StatusInternalServerError)
						return
					}
					w.Header().Set("Content-Type", "application/octet-stream")
					w.WriteHeader(http.StatusOK)
					_, _ = fmt.Fprintf(w, "len=%d", len(body))
				}))
				f.grant(tok, "ordinary-upload-secret")

				want := fmt.Sprintf("len=%d", len(payload))
				for i := range 2 {
					req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
						f.front.URL+"/fwd/https/"+f.hostPort+"/upload", bytes.NewReader(payload))
					if err != nil {
						t.Fatalf("req %d: %v", i, err)
					}
					req.Header.Set("Authorization", "Bearer "+tok)
					resp, err := f.front.Client().Do(req)
					if err != nil {
						t.Fatalf("Do %d: %v", i, err)
					}
					body, rerr := io.ReadAll(resp.Body)
					_ = resp.Body.Close()
					if rerr != nil || resp.StatusCode != http.StatusOK || string(body) != want {
						t.Fatalf("attempt %d: got (%d, %q, %v), want (200, %q, nil)", i, resp.StatusCode, string(body), rerr, want)
					}
				}
			})
		}
	}
}

// TestUploadLifetimeNoGoroutineLeak exercises early 4xx, continued uploads,
// dial failures, and ordinary complete uploads and verifies no proxy
// goroutines remain live after servers and connections close.
func TestUploadLifetimeNoGoroutineLeak(t *testing.T) {
	settle := func() {
		for range 5 {
			runtime.GC()
			time.Sleep(10 * time.Millisecond)
		}
	}
	settle()
	before := runtime.NumGoroutine()

	tok := concToken(34)

	runEarly4xx := func(h2Front, h2Up, expect, chunked bool) {
		up := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_ = http.NewResponseController(w).EnableFullDuplex()
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, "early-reject\n")
		})
		f := newConcFixtureFront(t, h2Up, h2Front, up)
		f.grant(tok, "leak-secret")
		defer func() {
			f.front.Close()
			f.proxy.CloseIdleConnections()
			f.upstream.Close()
		}()
		if h2Front {
			pr, pw := io.Pipe()
			defer pw.Close()
			req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost,
				f.front.URL+"/fwd/https/"+f.hostPort+"/upload", pr)
			req.ContentLength = stalledDeclared
			req.Header.Set("Authorization", "Bearer "+tok)
			resp, err := f.front.Client().Do(req)
			if err != nil {
				t.Fatalf("h2 early 4xx: %v", err)
			}
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			f.front.Client().CloseIdleConnections()
			return
		}
		c, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), 5*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		var hdr strings.Builder
		fmt.Fprintf(&hdr, "POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\n", f.hostPort, tok)
		if expect {
			hdr.WriteString("Expect: 100-continue\r\n")
		}
		if chunked {
			hdr.WriteString("Transfer-Encoding: chunked\r\n\r\n")
		} else {
			fmt.Fprintf(&hdr, "Content-Length: %d\r\n\r\n", stalledDeclared)
		}
		_, _ = io.WriteString(c, hdr.String())
		br := bufio.NewReader(c)
		resp, _, err := readFinalHTTP1Response(br, http.MethodPost)
		if err != nil {
			t.Fatalf("read early 4xx: %v", err)
		}
		_, _ = io.ReadAll(resp.Body)
		_ = resp.Body.Close()
	}

	runEarly4xx(false, true, false, false)
	runEarly4xx(false, true, true, false)
	runEarly4xx(false, true, true, true)
	runEarly4xx(true, true, false, false)

	// Also exercise a dial failure with a stalled HTTP/1.1 upload.
	{
		auth := newRevocableAuth()
		auth.add(tok, credservice.TokenAuthResult{
			SessionID:   "sess-leak-dial",
			GrantID:     "grant-leak-dial",
			SecretName:  "test-api",
			Destination: "https://nonexistent.invalid",
			SecretValue: secret.New("secret"),
			Inject:      secretpolicy.InjectConfig{Header: "Authorization: Bearer {}"},
		})
		proxy := NewHandler(auth, nil, WithResolver(failingIPResolver{err: errors.New("dns fail")}))
		front := httptest.NewServer(enrolled.WithTLSPeer(proxy))
		c, err := net.DialTimeout("tcp", strings.TrimPrefix(front.URL, "http://"), 5*time.Second)
		if err != nil {
			front.Close()
			proxy.CloseIdleConnections()
			t.Fatalf("dial front: %v", err)
		}
		_, _ = fmt.Fprintf(c, "POST /fwd/https/nonexistent.invalid/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nContent-Length: 1024\r\n\r\npart", tok)
		resp, err := http.ReadResponse(bufio.NewReader(c), &http.Request{Method: http.MethodPost})
		if err == nil {
			_, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
		}
		_ = c.Close()
		front.Close()
		proxy.CloseIdleConnections()
	}

	deadline := time.Now().Add(2 * time.Second)
	for {
		settle()
		after := runtime.NumGoroutine()
		buf := make([]byte, 1<<20)
		stacks := string(buf[:runtime.Stack(buf, true)])
		hasProxyGoroutine := strings.Contains(stacks, "uploadPipe") || strings.Contains(stacks, "tokenproxy.(*Handler).ServeHTTP")
		if !hasProxyGoroutine && after <= before+2 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("goroutines did not settle: before=%d after=%d hasProxyGoroutine=%v\n%s", before, after, hasProxyGoroutine, stacks)
		}
	}
}

type repeatingReader struct {
	chunk []byte
}

func (r *repeatingReader) Read(p []byte) (int, error) {
	return copy(p, r.chunk), nil
}

func (r *repeatingReader) Close() error { return nil }

func BenchmarkUploadPipeRead(b *testing.B) {
	src := &repeatingReader{chunk: bytes.Repeat([]byte("a"), 32<<10)}
	u := newUploadPipe(src, nil)
	defer u.finish()

	buf := make([]byte, 32<<10)
	// Warm up lazy copy goroutine start outside measured iterations.
	if _, err := u.Read(buf); err != nil {
		b.Fatalf("warmup read: %v", err)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		if _, err := u.Read(buf); err != nil {
			b.Fatalf("read: %v", err)
		}
	}
}

func TestUploadPipeZeroAllocsPerRead(t *testing.T) {
	src := &repeatingReader{chunk: bytes.Repeat([]byte("a"), 32<<10)}
	u := newUploadPipe(src, nil)
	defer u.finish()

	buf := make([]byte, 32<<10)
	if _, err := u.Read(buf); err != nil {
		t.Fatalf("warmup read: %v", err)
	}

	allocs := testing.AllocsPerRun(100, func() {
		if _, err := u.Read(buf); err != nil {
			t.Fatalf("read: %v", err)
		}
	})
	if allocs != 0 {
		t.Fatalf("uploadPipe.Read allocated %.1f times per 32 KiB read, want 0", allocs)
	}
}
