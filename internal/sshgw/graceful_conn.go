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
// Before enable, and for connections that cannot half-close, Close closes
// at once.
type gracefulConn struct {
	halfCloser
	enabled   atomic.Bool
	closing   atomic.Bool
	startOnce sync.Once
	closeOnce sync.Once
	timer     *time.Timer
}

// newGracefulConn wraps c when it can half-close, else returns c.
func newGracefulConn(c net.Conn) net.Conn {
	hc, ok := c.(halfCloser)
	if !ok {
		return c
	}
	return &gracefulConn{halfCloser: hc}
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
	if err != nil && c.closing.Load() {
		// The agent closed its side, or the drain time is up.
		c.closeNow()
	}
	return n, err
}

func (c *gracefulConn) Close() error {
	if !c.enabled.Load() {
		c.closeNow()
		return nil
	}
	c.startOnce.Do(func() {
		c.closing.Store(true)
		if err := c.halfCloser.CloseWrite(); err != nil {
			c.closeNow()
			return
		}
		// Bound the drain: a reader blocked in Read gets a timeout, and
		// the timer closes the socket even if nothing reads any more.
		_ = c.halfCloser.SetReadDeadline(time.Now().Add(closeDrainTimeout))
		c.timer = time.AfterFunc(closeDrainTimeout, c.closeNow)
	})
	return nil
}

func (c *gracefulConn) closeNow() {
	c.closeOnce.Do(func() {
		_ = c.halfCloser.Close()
	})
}
