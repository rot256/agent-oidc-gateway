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

func TestHTTP1DisconnectAfterEarlyRejectionHeaders(t *testing.T) {
	const responseBody = "upload rejected"
	for _, framing := range []struct {
		name, headers, first string
	}{
		{"content length", fmt.Sprintf("Content-Length: %d\r\n", stalledDeclared), "x"},
		{"expect and chunked", "Expect: 100-continue\r\nTransfer-Encoding: chunked\r\n", "1\r\nx\r\n"},
	} {
		t.Run(framing.name, func(t *testing.T) {
			releaseBody := make(chan struct{})
			defer close(releaseBody)
			upstreamCanceled := make(chan struct{})
			f := newConcFixtureFront(t, true, false, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.ProtoMajor != 2 {
					t.Error("upstream request did not use HTTP/2")
				}
				var first [1]byte
				if _, err := io.ReadFull(r.Body, first[:]); err != nil {
					t.Errorf("read first upload byte: %v", err)
					return
				}
				w.Header().Set("Content-Length", fmt.Sprint(len(responseBody)))
				w.WriteHeader(http.StatusBadRequest)
				// The client can close immediately after these headers reach it,
				// even before Flush returns and reports a closed HTTP/2 stream.
				_ = http.NewResponseController(w).Flush()
				select {
				case <-r.Context().Done():
					close(upstreamCanceled)
				case <-releaseBody:
					_, _ = io.WriteString(w, responseBody)
				}
			}))
			tok := concToken(46)
			f.grant(tok, "upload-secret")
			conn, err := net.DialTimeout("tcp", strings.TrimPrefix(f.front.URL, "http://"), 3*time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			if err := conn.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
				t.Fatal(err)
			}
			if _, err := fmt.Fprintf(conn, "POST /fwd/https/%s/upload HTTP/1.1\r\nHost: gw\r\nAuthorization: Bearer %s\r\n%s\r\n%s",
				f.hostPort, tok, framing.headers, framing.first); err != nil {
				t.Fatal(err)
			}
			br := bufio.NewReader(conn)
			for {
				resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodPost})
				if err != nil {
					t.Fatalf("read early rejection headers: %v", err)
				}
				if resp.StatusCode == http.StatusContinue {
					continue
				}
				if resp.StatusCode != http.StatusBadRequest || !resp.Close {
					t.Fatalf("response status=%d close=%t, want 400 with Connection: close", resp.StatusCode, resp.Close)
				}
				break
			}
			select {
			case <-upstreamCanceled:
				t.Fatal("proxy canceled upstream before the client disconnected")
			default:
			}
			if err := conn.Close(); err != nil {
				t.Fatal(err)
			}
			select {
			case <-upstreamCanceled:
			case <-time.After(3 * time.Second):
				t.Fatal("client disconnected after receiving headers, but upstream was not canceled")
			}
		})
	}
}
