package wire

import (
	"bufio"
	"net"
)

// BufferedConn preserves bytes already read by the HTTP CONNECT parser.
type BufferedConn struct {
	net.Conn
	Reader *bufio.Reader
}

func (c BufferedConn) Read(p []byte) (int, error) {
	if buffered := c.Reader.Buffered(); buffered != 0 {
		return c.Reader.Read(p[:min(len(p), buffered)])
	}
	return c.Conn.Read(p)
}
