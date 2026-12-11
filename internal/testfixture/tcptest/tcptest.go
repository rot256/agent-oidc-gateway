// Package tcptest binds loopback TCP listeners for tests.
package tcptest

import (
	"net"
	"testing"
)

// Listen binds a TCP listener on an ephemeral loopback port. The caller owns
// it, typically by handing it to a tlsutil Wrap* function.
func Listen(t testing.TB) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen on loopback: %v", err)
	}
	return ln
}
