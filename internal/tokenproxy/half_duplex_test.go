package tokenproxy

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestHTTP1UploadContinuesAfterEmptyResponse(t *testing.T) {
	const first, tail = "first", "tail"
	early := make(chan struct{})
	uploaded := make(chan string, 1)
	f := newConcFixtureFront(t, false, false, http.NotFoundHandler())
	tr, err := f.proxy.transportForCA(f.caPEM, false)
	if err != nil {
		t.Fatal(err)
	}
	tr.RegisterProtocol("https", uploadRoundTripper(func(req *http.Request) (*http.Response, error) {
		var prefix [len(first)]byte
		if _, err := io.ReadFull(req.Body, prefix[:]); err != nil {
			_ = req.Body.Close()
			return nil, err
		}
		go func() {
			defer req.Body.Close()
			rest, err := io.ReadAll(req.Body)
			if err != nil {
				uploaded <- err.Error()
				return
			}
			uploaded <- string(prefix[:]) + string(rest)
		}()
		close(early)
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Length": {"0"}},
			Body:       http.NoBody,
		}, nil
	}))
	tok := concToken(44)
	f.grant(tok, "upload-secret")
	c := dialHTTP1Upload(t, f)
	if _, err := fmt.Fprintf(c, "POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nContent-Length: %d\r\n\r\n%s", f.hostPort, tok, len(first)+len(tail), first); err != nil {
		t.Fatal(err)
	}
	select {
	case <-early:
	case got := <-uploaded:
		t.Fatalf("upstream failed before sending headers: %s", got)
	case <-time.After(5 * time.Second):
		t.Fatal("upstream did not flush response headers")
	}

	// The transport returned an empty response while continuing to read.
	br := bufio.NewReader(c)
	if err := c.SetReadDeadline(time.Now().Add(250 * time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if _, err := br.Peek(1); err == nil {
		t.Fatal("front sent the empty upstream response while the upload was still active")
	} else if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
		t.Fatalf("waiting for response: %v", err)
	}
	if err := c.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(c, tail); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.Close {
		t.Fatalf("response status=%d close=%t, want 200 with keep-alive", resp.StatusCode, resp.Close)
	}
	select {
	case got := <-uploaded:
		if got != first+tail {
			t.Fatalf("upstream received %q, want %q", got, first+tail)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("upstream did not receive the completed upload")
	}
}

func TestHTTP1StreamsLargeEarlyRejection(t *testing.T) {
	for _, h2Upstream := range []bool{false, true} {
		t.Run(fmt.Sprintf("h2upstream=%v", h2Upstream), func(t *testing.T) {
			testHTTP1StreamsLargeEarlyRejection(t, h2Upstream)
		})
	}
}

func testHTTP1StreamsLargeEarlyRejection(t *testing.T, h2Upstream bool) {
	t.Helper()
	const bodySize = 65 << 20
	chunk := strings.Repeat("x", 32<<10)
	f := newConcFixtureFront(t, h2Upstream, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = http.NewResponseController(w).EnableFullDuplex()
		var first [1]byte
		if _, err := io.ReadFull(r.Body, first[:]); err != nil {
			return
		}
		if r.ProtoMajor == 1 {
			w.Header().Set("Connection", "close")
		}
		w.Header().Set("Content-Length", fmt.Sprint(bodySize))
		w.WriteHeader(http.StatusBadRequest)
		for range bodySize / len(chunk) {
			if _, err := io.WriteString(w, chunk); err != nil {
				return
			}
		}
	}))
	tok := concToken(45)
	f.grant(tok, "upload-secret")
	c := dialHTTP1Upload(t, f)
	if _, err := fmt.Fprintf(c, "POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\nExpect: 100-continue\r\nContent-Length: %d\r\n\r\n", f.hostPort, tok, stalledDeclared); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(c)
	req := &http.Request{Method: http.MethodPost}
	cont, err := http.ReadResponse(br, req)
	if err != nil || cont.StatusCode != http.StatusContinue {
		t.Fatalf("100 Continue: %v, %v", cont, err)
	}
	if _, err := io.WriteString(c, "x"); err != nil {
		t.Fatal(err)
	}
	resp, err := http.ReadResponse(br, req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || !resp.Close {
		t.Fatalf("response status=%d close=%t, want 400 with Connection: close", resp.StatusCode, resp.Close)
	}
	if n, err := io.Copy(io.Discard, resp.Body); err != nil || n != bodySize {
		t.Fatalf("copied %d response bytes with error %v, want %d", n, err, bodySize)
	}
}

func dialHTTP1Upload(t *testing.T, f *concFixture) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	if err := c.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestUploadStopExpiresDeadlineOnce(t *testing.T) {
	expirations := 0
	upload := newUploadPipe(http.NoBody, func(time.Time) error {
		expirations++
		return nil
	})
	upload.stop()
	upload.finish()
	if expirations != 1 {
		t.Fatalf("read deadline expired %d times, want 1", expirations)
	}
}

type uploadRoundTripper func(*http.Request) (*http.Response, error)

func (f uploadRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}
