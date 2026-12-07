package tokenproxy

import (
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
)

var errTokenInBody = errors.New("token found in request body")

const scanChunkSize = 32 << 10

// tokenScanReader rejects credential matches across arbitrary Read boundaries.
// It holds back the longest possible partial match before forwarding bytes.
//
// Close may be called concurrently with Read (per the net/http request-body
// contract): Close closes src immediately to interrupt any blocked Read, and
// bufMu synchronizes buffer access without ever being held across src.Read.
type tokenScanReader struct {
	src       io.ReadCloser
	match     func([]byte) bool
	overlap   int
	scratch   []byte
	bufMu     sync.Mutex
	buf       []byte
	eof       bool
	readErr   error
	found     atomic.Bool
	closed    atomic.Bool
	onFound   func()
	closeOnce sync.Once
	closeErr  error
}

func newTokenScanReader(src io.ReadCloser, longest int, match func([]byte) bool, onFound func()) *tokenScanReader {
	return &tokenScanReader{
		src: src, match: match, overlap: longest - 1,
		scratch: make([]byte, scanChunkSize), onFound: onFound,
	}
}

// PreScan reads up to limit bytes from src before dialing upstream so small
// bodies containing the token are rejected before any upstream connection is
// opened. Larger bodies continue streaming via Read with no size cap.
func (r *tokenScanReader) PreScan(limit int) error {
	if r.src == nil {
		r.bufMu.Lock()
		r.eof = true
		r.bufMu.Unlock()
		return nil
	}
	for {
		r.bufMu.Lock()
		if r.closed.Load() {
			r.bufMu.Unlock()
			return net.ErrClosed
		}
		if len(r.buf) >= limit || r.eof {
			r.bufMu.Unlock()
			return nil
		}
		want := min(len(r.scratch), limit-len(r.buf))
		r.bufMu.Unlock()

		n, err := r.src.Read(r.scratch[:want])

		r.bufMu.Lock()
		if r.closed.Load() {
			clear(r.scratch[:n])
			r.bufMu.Unlock()
			return net.ErrClosed
		}
		if n > 0 {
			r.buf = append(r.buf, r.scratch[:n]...)
			clear(r.scratch[:n])
			if r.match(r.buf[max(0, len(r.buf)-n-r.overlap):]) {
				r.markFoundLocked()
				r.bufMu.Unlock()
				if r.onFound != nil {
					r.onFound()
				}
				return errTokenInBody
			}
		}
		if err == io.EOF {
			r.eof = true
			r.bufMu.Unlock()
			return nil
		}
		if err != nil {
			r.readErr = err
			r.eof = true
			r.bufMu.Unlock()
			return err
		}
		r.bufMu.Unlock()
	}
}

func (r *tokenScanReader) markFoundLocked() {
	r.found.Store(true)
	clear(r.buf)
	r.buf = nil
}

// SrcDone reports whether src has been read to its end or has failed, so
// no further Read of src will be made.
func (r *tokenScanReader) SrcDone() bool {
	r.bufMu.Lock()
	defer r.bufMu.Unlock()
	return r.eof
}

// Found reports whether needle was detected in the body stream.
func (r *tokenScanReader) Found() bool {
	return r.found.Load()
}

func (r *tokenScanReader) Read(p []byte) (int, error) {
	if r.found.Load() {
		return 0, errTokenInBody
	}
	if r.closed.Load() {
		return 0, net.ErrClosed
	}
	if len(p) == 0 {
		return 0, nil
	}
	for {
		r.bufMu.Lock()
		if r.found.Load() {
			r.bufMu.Unlock()
			return 0, errTokenInBody
		}
		if r.closed.Load() {
			r.bufMu.Unlock()
			return 0, net.ErrClosed
		}
		safe := len(r.buf)
		if !r.eof {
			safe -= r.overlap
		}
		if safe > 0 {
			n := copy(p, r.buf[:safe])
			rem := len(r.buf) - n
			copy(r.buf, r.buf[n:])
			clear(r.buf[rem:])
			r.buf = r.buf[:rem]
			r.bufMu.Unlock()
			return n, nil
		}
		if r.eof {
			err := r.readErr
			clear(r.buf)
			r.buf = nil
			r.bufMu.Unlock()
			if err != nil {
				return 0, err
			}
			return 0, io.EOF
		}
		r.bufMu.Unlock()

		n, err := r.src.Read(r.scratch)

		r.bufMu.Lock()
		if r.closed.Load() {
			clear(r.scratch[:n])
			r.bufMu.Unlock()
			return 0, net.ErrClosed
		}
		if n > 0 {
			r.buf = append(r.buf, r.scratch[:n]...)
			clear(r.scratch[:n])
			if r.match(r.buf[max(0, len(r.buf)-n-r.overlap):]) {
				r.markFoundLocked()
				r.bufMu.Unlock()
				if r.onFound != nil {
					r.onFound()
				}
				return 0, errTokenInBody
			}
		}
		if err == io.EOF {
			r.eof = true
			r.bufMu.Unlock()
			continue
		}
		if err != nil {
			r.readErr = err
			r.eof = true
			r.bufMu.Unlock()
			return 0, err
		}
		r.bufMu.Unlock()
	}
}

func (r *tokenScanReader) Close() error {
	r.closeOnce.Do(func() {
		r.closed.Store(true)
		if r.src != nil {
			r.closeErr = r.src.Close()
		}
		r.bufMu.Lock()
		clear(r.buf)
		r.buf = nil
		r.bufMu.Unlock()
	})
	return r.closeErr
}
