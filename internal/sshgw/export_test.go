package sshgw

import (
	"context"
	"net"
)

// SetDialContextForTest overrides the upstream dialer on s for in-memory tests.
func (s *Server) SetDialContextForTest(fn func(ctx context.Context, network, addr string) (net.Conn, error)) {
	s.dialContext = fn
}
