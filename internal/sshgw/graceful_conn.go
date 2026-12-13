package sshgw

import (
	"net"
	"sync"
	"sync/atomic"
	"time"
)

// closeDrainTimeout bounds how long a closed agent connection keeps
// reading what the agent still sends before the socket is closed.
const closeDrainTimeout = 5 * time.Second

// shutdownDrainTimeout bounds the drain when the server shuts down: the
// agents get this long to close their side before the remaining sockets
// are closed.
const shutdownDrainTimeout = 500 * time.Millisecond

// halfCloser is a connection whose sending side can be closed alone, such
// as a TCP connection.
type halfCloser interface {
	net.Conn
	CloseWrite() error
}

// gracefulConn is the gateway's side of an agent's connection. Once the
// SSH handshake has succeeded (enable), Close ends the connection as a
// server closing it does: it closes the sending side (the agent reads end
// of file) and keeps reading, and so discarding, what the agent still
// sends until the agent closes its side or closeDrainTimeout passes; only
// then is the socket closed. Closing a socket with unread data instead
// sends a reset, which an SSH client uploading at that moment reports as a
// failure to reach the server rather than the connection being closed.
// When the agent has already closed its side (a read ended), there is
// nothing to drain and Close closes the socket at once. Before enable,
// Close also closes at once. Done is closed once the socket is closed;
// forceClose closes it without draining.
//
// Only the socket lingers: everything that depends on the connection is
// ended by its owner when it closes it, not when the drain finishes.
type gracefulConn struct {
	halfCloser
	enabled   atomic.Bool
	closing   atomic.Bool
	peerDone  atomic.Bool
	startOnce sync.Once
	closeOnce sync.Once
	done      chan struct{}
}

func newGracefulConn(c halfCloser) *gracefulConn {
	return &gracefulConn{halfCloser: c, done: make(chan struct{})}
}

// enableGracefulClose makes later closes of c graceful, if c is a
// gracefulConn.
func enableGracefulClose(c net.Conn) {
	if gc, ok := c.(*gracefulConn); ok {
		gc.enabled.Store(true)
	}
}

func (c *gracefulConn) Read(p []byte) (int, error) {
	n, err := c.halfCloser.Read(p)
	if err != nil {
		// The agent closed its side, the connection failed, or the
		// drain time is up: nothing more to read.
		c.peerDone.Store(true)
		if c.closing.Load() {
			c.forceClose()
		}
	}
	return n, err
}

func (c *gracefulConn) Close() error {
	c.closing.Store(true)
	if !c.enabled.Load() || c.peerDone.Load() {
		c.forceClose()
		return nil
	}
	c.startOnce.Do(func() {
		if err := c.halfCloser.CloseWrite(); err != nil {
			c.forceClose()
			return
		}
		// Bound the drain: a reader blocked in Read gets a timeout, and
		// the timer closes the socket even if nothing reads any more.
		_ = c.halfCloser.SetReadDeadline(time.Now().Add(closeDrainTimeout))
		time.AfterFunc(closeDrainTimeout, c.forceClose)
	})
	return nil
}

// forceClose closes the socket now.
func (c *gracefulConn) forceClose() {
	c.closeOnce.Do(func() {
		_ = c.halfCloser.Close()
		close(c.done)
	})
}

// Done is closed once the socket is closed.
func (c *gracefulConn) Done() <-chan struct{} { return c.done }
