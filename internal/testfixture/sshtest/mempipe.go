package sshtest

import (
	"bytes"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// halfPipe is one direction of a MemPipe.
type halfPipe struct {
	mu     sync.Mutex
	cond   *sync.Cond
	buf    bytes.Buffer
	closed bool  // no more writes: readers drain buf, then get endErr
	endErr error // io.EOF for a FIN, ECONNRESET for a reset
	gone   bool  // the reader closed: writes fail
	// failWrites: writes fail at once, as on a broken connection whose
	// reads still drain; stall: writes block until the writer closes.
	failWrites, stall, stalled bool
	stallReads                 bool
}

func newHalfPipe() *halfPipe {
	h := &halfPipe{}
	h.cond = sync.NewCond(&h.mu)
	return h
}

func (h *halfPipe) read(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for (h.buf.Len() == 0 || h.stallReads) && !h.closed && !h.gone {
		h.cond.Wait()
	}
	if h.buf.Len() > 0 && !h.stallReads {
		return h.buf.Read(p)
	}
	if h.gone {
		return 0, net.ErrClosed
	}
	return 0, h.endErr
}

func (h *halfPipe) write(p []byte) (int, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for h.stall && !h.gone && !h.closed {
		h.stalled = true
		h.cond.Wait()
	}
	if h.gone || h.closed || h.failWrites {
		return 0, syscall.EPIPE
	}
	h.buf.Write(p)
	h.cond.Broadcast()
	return len(p), nil
}

// end stops writes with err for the reader, after what is buffered.
func (h *halfPipe) end(err error) {
	h.mu.Lock()
	if !h.closed {
		h.closed, h.endErr = true, err
	}
	h.cond.Broadcast()
	h.mu.Unlock()
}

// leave is the reader closing: writes fail, reads return.
func (h *halfPipe) leave() {
	h.mu.Lock()
	h.gone = true
	h.cond.Broadcast()
	h.mu.Unlock()
}

// MemPipe is one end of an in-memory, buffered, TCP-like connection, for
// tests that script how a transport ends: everything written before a FIN
// (Close) or a reset (Reset) is delivered, then EOF or ECONNRESET; after
// Corrupt, the packets written fail their MAC at the other end. Waits use
// sync.Cond, so they block durably inside a testing/synctest bubble.
type MemPipe struct {
	in, out *halfPipe
	// corrupt, once set, flips the last byte of every later write: the
	// packets it then sends fail their MAC at the other end.
	corrupt atomic.Bool
	addr    memAddr
}

// Corrupt makes every later write arrive corrupted.
func (m *MemPipe) Corrupt() { m.corrupt.Store(true) }

// FailPeerWrites makes every later write of the other end fail (EPIPE)
// while this end's writes, and the other end's reads, go on: a connection
// the peer can no longer send on, such as the gateway's window adjustments
// and keepalives failing while the upstream's output still arrives.
func (m *MemPipe) FailPeerWrites() {
	m.in.mu.Lock()
	m.in.failWrites = true
	m.in.mu.Unlock()
}

// StallPeerWrites blocks the peer's writes until either end closes.
func (m *MemPipe) StallPeerWrites() {
	m.in.mu.Lock()
	m.in.stall = true
	m.in.mu.Unlock()
}

// StallReads stops this end from consuming packets while peer writes still
// succeed. Closing either end releases the reader.
func (m *MemPipe) StallReads() {
	m.in.mu.Lock()
	m.in.stallReads = true
	m.in.mu.Unlock()
}

// ResumeReads releases a StallReads pause.
func (m *MemPipe) ResumeReads() {
	m.in.mu.Lock()
	m.in.stallReads = false
	m.in.cond.Broadcast()
	m.in.mu.Unlock()
}

// PeerWriteStalled reports whether a peer write hit the stall.
func (m *MemPipe) PeerWriteStalled() bool {
	m.in.mu.Lock()
	defer m.in.mu.Unlock()
	return m.in.stalled
}

// NewMemPipes returns the two ends of a MemPipe; addr is the address both
// report.
func NewMemPipes(addr string) (*MemPipe, *MemPipe) {
	a, b := newHalfPipe(), newHalfPipe()
	return &MemPipe{in: a, out: b, addr: memAddr(addr)}, &MemPipe{in: b, out: a, addr: memAddr(addr)}
}

func (m *MemPipe) Read(p []byte) (int, error) { return m.in.read(p) }

func (m *MemPipe) Write(p []byte) (int, error) {
	if m.corrupt.Load() && len(p) > 0 {
		q := append([]byte(nil), p...)
		q[len(q)-1] ^= 0xff
		p = q
	}
	return m.out.write(p)
}

// Close is a FIN: the peer reads what was sent, then EOF.
func (m *MemPipe) Close() error {
	m.out.end(io.EOF)
	m.in.leave()
	return nil
}

// Reset is a TCP reset arriving after the data: the peer reads what was
// sent, then ECONNRESET.
func (m *MemPipe) Reset() {
	m.out.end(syscall.ECONNRESET)
	m.in.leave()
}

func (m *MemPipe) LocalAddr() net.Addr              { return m.addr }
func (m *MemPipe) RemoteAddr() net.Addr             { return m.addr }
func (m *MemPipe) SetDeadline(time.Time) error      { return nil }
func (m *MemPipe) SetReadDeadline(time.Time) error  { return nil }
func (m *MemPipe) SetWriteDeadline(time.Time) error { return nil }

type memAddr string

func (memAddr) Network() string  { return "mem" }
func (a memAddr) String() string { return string(a) }
