package hcloudproxy

import (
	"errors"
	"io"
	"sync"
	"testing"
)

func TestReleaseOnEOFReaderConcurrentClose(t *testing.T) {
	// The HTTP transport may close a request body while its writer is reading.
	// Run both from the same barrier so the race detector can check that access.
	body := make([]byte, 64<<10)
	for range 100 {
		r := &releaseOnEOFReader{b: body}
		start := make(chan struct{})
		var wg sync.WaitGroup
		wg.Go(func() {
			<-start
			var buf [32 << 10]byte
			_, _ = r.Read(buf[:])
		})
		wg.Go(func() {
			<-start
			_ = r.Close()
		})
		close(start)
		wg.Wait()
		if n, err := r.Read(body[:1]); n != 0 || !errors.Is(err, io.EOF) {
			t.Fatalf("read after close = (%d, %v), want (0, EOF)", n, err)
		}
	}
}
