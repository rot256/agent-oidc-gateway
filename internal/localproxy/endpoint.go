package localproxy

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"sync"
	"time"
)

// Endpoint lives for one supervised command. The only TLS private key it
// retains is for the loopback address, and only the trust bundle is inherited.
type Endpoint struct {
	Trust
	Origin string

	server *http.Server
	cancel context.CancelFunc
	once   sync.Once
}

const loopback = "127.0.0.1"

func Start(ctx context.Context, until time.Time, roots []byte, h http.Handler) (*Endpoint, error) {
	ca, leaves, err := Certificates(time.Now(), until, "", loopback)
	if err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp4", loopback+":0")
	if err != nil {
		return nil, err
	}
	host := listener.Addr().String()
	p := &Endpoint{Origin: "https://" + host}
	if len(roots) != 0 {
		ca = append(ca, roots...)
	}
	if err := p.Trust.Setup(ca); err != nil {
		_ = listener.Close()
		_ = p.Trust.Close()
		return nil, err
	}
	ctx, p.cancel = context.WithDeadline(ctx, until)
	p.server = &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ErrorLog:          log.New(io.Discard, "", 0),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host != host || r.Method == http.MethodConnect || r.URL.IsAbs() || r.URL.User != nil {
				http.Error(w, "invalid local API target", http.StatusBadRequest)
				return
			}
			h.ServeHTTP(w, r)
		}),
	}
	tlsListener := tls.NewListener(listener, &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*leaves[loopback]},
	})
	go func() {
		if err := p.server.Serve(tlsListener); !errors.Is(err, http.ErrServerClosed) {
			p.cancel()
		}
	}()
	context.AfterFunc(ctx, func() { _ = p.server.Close() })
	return p, nil
}

func (p *Endpoint) Close() {
	p.once.Do(func() {
		p.cancel()
		_ = p.server.Close()
		_ = p.Trust.Close()
	})
}
