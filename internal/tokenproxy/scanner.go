package tokenproxy

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"sync/atomic"
)

var errTokenInBody = errors.New("token found in request body")

const scanChunkSize = 32 << 10

// tokenScanReader streams bytes from src while ensuring needle never appears
// anywhere in the stream (including across arbitrary Read boundaries). It uses
// O(1) memory regardless of body size and holds back len(needle)-1 trailing
// bytes until subsequent bytes or EOF confirm they do not start needle, so no
// byte of needle is ever emitted upstream.
type tokenScanReader struct {
	src       io.ReadCloser
	needle    []byte
	buf       []byte
	scratch   []byte
	eof       bool
	readErr   error
	found     atomic.Bool
	onFound   func()
	closeOnce sync.Once
	closeErr  error
}

func newTokenScanReader(src io.ReadCloser, needle []byte, onFound func()) *tokenScanReader {
	return &tokenScanReader{
		src:     src,
		needle:  append([]byte(nil), needle...),
		scratch: make([]byte, scanChunkSize),
		onFound: onFound,
	}
}

// PreScan reads up to limit bytes from src before dialing upstream so small
// bodies containing the token are rejected before any upstream connection is
// opened. Larger bodies continue streaming via Read with no size cap.
func (r *tokenScanReader) PreScan(limit int) error {
	if r.src == nil {
		r.eof = true
		return nil
	}
	for len(r.buf) < limit && !r.eof {
		want := min(len(r.scratch), limit-len(r.buf))
		n, err := r.src.Read(r.scratch[:want])
		if n > 0 {
			r.buf = append(r.buf, r.scratch[:n]...)
			if bytes.Contains(r.buf, r.needle) {
				r.markFound()
				return errTokenInBody
			}
		}
		if err == io.EOF {
			r.eof = true
			return nil
		}
		if err != nil {
			r.readErr = err
			r.eof = true
			return err
		}
	}
	return nil
}

func (r *tokenScanReader) markFound() {
	r.found.Store(true)
	clear(r.buf)
	r.buf = nil
	if r.onFound != nil {
		r.onFound()
	}
}

// Found reports whether needle was detected in the body stream.
func (r *tokenScanReader) Found() bool {
	return r.found.Load()
}

func (r *tokenScanReader) Read(p []byte) (int, error) {
	if r.found.Load() {
		return 0, errTokenInBody
	}
	if len(p) == 0 {
		return 0, nil
	}
	overlap := len(r.needle) - 1
	for {
		safe := len(r.buf)
		if !r.eof {
			safe -= overlap
		}
		if safe > 0 {
			n := copy(p, r.buf[:safe])
			rem := len(r.buf) - n
			copy(r.buf, r.buf[n:])
			r.buf = r.buf[:rem]
			return n, nil
		}
		if r.eof {
			if r.readErr != nil {
				return 0, r.readErr
			}
			return 0, io.EOF
		}

		n, err := r.src.Read(r.scratch)
		if n > 0 {
			r.buf = append(r.buf, r.scratch[:n]...)
			if bytes.Contains(r.buf, r.needle) {
				r.markFound()
				return 0, errTokenInBody
			}
		}
		if err == io.EOF {
			r.eof = true
			continue
		}
		if err != nil {
			r.readErr = err
			r.eof = true
			return 0, err
		}
	}
}

func (r *tokenScanReader) Close() error {
	r.closeOnce.Do(func() {
		clear(r.buf)
		r.buf = nil
		if r.src != nil {
			r.closeErr = r.src.Close()
		}
	})
	return r.closeErr
}
