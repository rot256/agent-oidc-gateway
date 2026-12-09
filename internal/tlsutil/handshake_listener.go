package tlsutil

import (
	"context"
	"crypto/tls"
	"net"
	"sync"
	"time"
)

// DefaultHandshakeTimeout is the per-connection TLS handshake deadline used by
// WrapHandshakeListener when no explicit timeout is provided.
const DefaultHandshakeTimeout = 10 * time.Second

type handshakeResult struct {
	conn net.Conn
	err  error
}

type handshakeListener struct {
	inner   net.Listener
	timeout time.Duration
	onError func(error)

	ctx    context.Context
	cancel context.CancelFunc
	ready  chan handshakeResult

	wg        sync.WaitGroup
	closeOnce sync.Once
	closeErr  error
}

// WrapHandshakeListener wraps a TLS net.Listener so TLS handshakes run
// explicitly via tls.Conn.HandshakeContext before connections are returned
// from Accept. Concurrency is bounded by the inner listener's connection limit
// and each handshake is bounded by timeout (default DefaultHandshakeTimeout).
// Failed handshakes are reported to onError and closed without ever reaching
// http.Server.
func WrapHandshakeListener(inner net.Listener, timeout time.Duration, onError func(error)) net.Listener {
	if timeout <= 0 {
		timeout = DefaultHandshakeTimeout
	}
	ctx, cancel := context.WithCancel(context.Background())
	l := &handshakeListener{
		inner:   inner,
		timeout: timeout,
		onError: onError,
		ctx:     ctx,
		cancel:  cancel,
		ready:   make(chan handshakeResult, 16),
	}
	l.wg.Add(1)
	go l.acceptLoop()
	return l
}

func (l *handshakeListener) acceptLoop() {
	defer l.wg.Done()
	for {
		conn, err := l.inner.Accept()
		if err != nil {
			if l.ctx.Err() != nil {
				return
			}
			select {
			case l.ready <- handshakeResult{err: err}:
			case <-l.ctx.Done():
				return
			}
			continue
		}
		tc, ok := conn.(*tls.Conn)
		if !ok {
			select {
			case l.ready <- handshakeResult{conn: conn}:
			case <-l.ctx.Done():
				_ = conn.Close()
				return
			}
			continue
		}
		l.wg.Add(1)
		go l.handshakeConn(tc)
	}
}

func (l *handshakeListener) handshakeConn(tc *tls.Conn) {
	defer l.wg.Done()
	hsCtx, cancel := context.WithTimeout(l.ctx, l.timeout)
	err := tc.HandshakeContext(hsCtx)
	cancel()
	if err != nil {
		_ = tc.Close()
		if l.onError != nil && l.ctx.Err() == nil {
			l.onError(err)
		}
		return
	}
	select {
	case l.ready <- handshakeResult{conn: tc}:
	case <-l.ctx.Done():
		_ = tc.Close()
	}
}

func (l *handshakeListener) Accept() (net.Conn, error) {
	select {
	case res, ok := <-l.ready:
		if !ok {
			return nil, net.ErrClosed
		}
		return res.conn, res.err
	case <-l.ctx.Done():
		return nil, net.ErrClosed
	}
}

func (l *handshakeListener) Close() error {
	l.closeOnce.Do(func() {
		l.cancel()
		l.closeErr = l.inner.Close()
		l.wg.Wait()
		close(l.ready)
		for res := range l.ready {
			if res.conn != nil {
				_ = res.conn.Close()
			}
		}
	})
	return l.closeErr
}

func (l *handshakeListener) Addr() net.Addr {
	return l.inner.Addr()
}
