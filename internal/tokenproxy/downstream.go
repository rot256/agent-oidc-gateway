package tokenproxy

import (
	"context"
	"io"
	"net"
	"time"
)

type downstreamConnKey struct{}

// WithDownstreamConn is the agent HTTP server's ConnContext hook. It lets the
// proxy watch for disconnects after interrupting an abandoned HTTP/1.x upload.
func WithDownstreamConn(ctx context.Context, conn net.Conn) context.Context {
	return context.WithValue(ctx, downstreamConnKey{}, conn)
}

// watchDownstreamDisconnect takes over disconnect detection after the HTTP/1.x
// upload reader has stopped. A read deadline cancels net/http's request context
// and can leave the body decoder unusable, so watch the socket itself. This
// response closes the connection, so any further inbound bytes can be discarded.
func watchDownstreamDisconnect(conn net.Conn, deadline time.Time, cancel context.CancelFunc) func() {
	if err := conn.SetReadDeadline(deadline); err != nil {
		cancel()
		return func() {}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, _ = io.Copy(io.Discard, conn)
		cancel()
	}()
	return func() {
		_ = conn.SetReadDeadline(aLongTimeAgo)
		<-done
	}
}
