package ghproxy

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/errcode"
	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
)

type Relay func(context.Context, string, *http.Request) (*http.Response, error)

// Invocation owns all intercepting TLS material and the loopback listener.
type Invocation struct {
	URL    string
	Token  string // gh's stand-in API token
	CAPath string
	Dir    string

	server            *http.Server
	dirLock           *os.File
	ctx               context.Context
	cancel            context.CancelFunc
	once              sync.Once
	err               error
	tokenGrantMissing atomic.Bool
}

func Start(ctx context.Context, until time.Time, relay Relay) (*Invocation, error) {
	pem, leaves, err := wire.Certificates(time.Now(), until)
	if err != nil {
		return nil, err
	}
	// gh helpers can change directories before using the trust bundle.
	tempRoot, err := filepath.EvalSymlinks(os.TempDir())
	if err != nil {
		return nil, err
	}
	tempRoot, err = filepath.Abs(tempRoot)
	if err != nil {
		return nil, err
	}
	reapStaleProxyDirs(tempRoot)
	dir, err := os.MkdirTemp(tempRoot, lockedTempPrefix)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithDeadline(ctx, until)
	p := &Invocation{Token: rand.Text(), Dir: dir, CAPath: filepath.Join(dir, rootPEM), ctx: ctx, cancel: cancel}
	success := false
	defer func() {
		if !success {
			_ = p.Close()
		}
	}()
	p.dirLock, err = lockProxyDir(dir)
	if err != nil {
		return nil, err
	}
	if err := os.WriteFile(p.CAPath, pem, 0600); err != nil {
		return nil, err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	proxyPassword := rand.Text()
	p.URL = (&url.URL{Scheme: "http", Host: listener.Addr().String(), User: url.UserPassword("bx", proxyPassword)}).String()
	auth := "Basic " + base64.StdEncoding.EncodeToString([]byte("bx:"+proxyPassword))
	p.server = &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token := r.Header.Values("Proxy-Authorization")
			if len(token) != 1 || subtle.ConstantTimeCompare([]byte(token[0]), []byte(auth)) != 1 {
				w.Header().Set("Proxy-Authenticate", `Basic realm="GitHub proxy"`)
				wire.Reject(w, http.StatusProxyAuthRequired, errcode.Unauthorized, "GitHub proxy authentication is required.")
				return
			}
			host, err := wire.ConnectHost(r)
			switch {
			case errors.Is(err, wire.ErrHost):
				wire.Reject(w, http.StatusForbidden, errcode.GithubProxyHost, err.Error())
			case err != nil:
				wire.Reject(w, http.StatusBadRequest, errcode.InvalidRequest, err.Error())
			default:
				p.connect(w, r, host, leaves[host], relay)
			}
		}),
	}
	go func() { _ = p.server.Serve(listener) }()
	context.AfterFunc(ctx, func() { _ = p.Close() })
	success = true
	return p, nil
}

// TokenGrantMissing reports whether Bastion refused a request for lack of blanket GitHub access.
func (p *Invocation) TokenGrantMissing() bool {
	return p.tokenGrantMissing.Load()
}

// Context ends when the listener is closed or its trust expires.
func (p *Invocation) Context() context.Context {
	return p.ctx
}

func (p *Invocation) Close() error {
	p.once.Do(func() {
		p.cancel()
		if p.server != nil {
			_ = p.server.Close()
		}
		p.err = os.RemoveAll(p.Dir)
		if p.dirLock != nil {
			_ = p.dirLock.Close()
		}
	})
	return p.err
}

func (p *Invocation) connect(w http.ResponseWriter, r *http.Request, host string, leaf *tls.Certificate, relay Relay) {
	conn, buf, err := http.NewResponseController(w).Hijack()
	if err != nil {
		wire.Reject(w, http.StatusBadRequest, errcode.InvalidRequest, "GitHub proxy requires HTTP/1.1.")
		return
	}
	defer conn.Close()
	stop := context.AfterFunc(r.Context(), func() { _ = conn.Close() })
	defer stop()

	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		return
	}
	if _, err := buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil || buf.Flush() != nil {
		return
	}
	inner := tls.Server(wire.BufferedConn{Conn: conn, Reader: buf.Reader}, &tls.Config{
		MinVersion:             tls.VersionTLS12,
		NextProtos:             []string{"http/1.1"},
		SessionTicketsDisabled: true,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if !strings.EqualFold(hello.ServerName, host) {
				return nil, wire.ErrHost
			}
			return leaf, nil
		},
	})
	if err := inner.HandshakeContext(r.Context()); err != nil || conn.SetDeadline(time.Time{}) != nil {
		return
	}

	server := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		BaseContext:       func(net.Listener) context.Context { return r.Context() },
		Handler: http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.ProtoMajor != 1 || req.ProtoMinor != 1 {
				wire.Reject(w, http.StatusHTTPVersionNotSupported, errcode.InvalidRequest, "GitHub proxy requests require HTTP/1.1.")
				return
			}
			if req.URL.IsAbs() || !wire.MatchesHost(req.Host, host) || req.Method == http.MethodConnect {
				wire.Reject(w, http.StatusForbidden, errcode.GithubProxyHost, "The request does not match the GitHub CONNECT host.")
				return
			}
			p.serve(w, req, host, relay)
		}),
	}
	defer server.Close()
	_ = server.Serve(&singleConnListener{conn: inner, done: make(chan struct{})})
}

func (p *Invocation) serve(w http.ResponseWriter, req *http.Request, host string, relay Relay) {
	controller := http.NewResponseController(w)
	if req.ContentLength != 0 && controller.EnableFullDuplex() != nil {
		wire.Reject(w, http.StatusInternalServerError, errcode.InternalError, "GitHub proxy could not open the request stream.")
		return
	}
	resp, err := relay(req.Context(), host, req)
	if err != nil {
		wire.Reject(w, http.StatusBadGateway, errcode.UpstreamError, "Could not reach Bastion’s GitHub proxy.")
		return
	}
	defer resp.Body.Close()
	if code := resp.Header.Get(wire.ErrorHeader); code != "" {
		// Native gh prints the top-level message on HTTP failures.
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		var e struct {
			Error struct{ Message string }
		}
		_ = json.Unmarshal(raw, &e)
		if e.Error.Message == "" {
			e.Error.Message = strings.TrimSpace(string(raw))
		}
		// Older gateways send the same error without the explicit marker.
		// Leave the advice to the launcher so the invocation prints it once.
		if code == errcode.GrantMissing.String() &&
			(resp.Header.Get(wire.TokenGrantMissingHeader) == "1" ||
				e.Error.Message == wire.TokenGrantMissingMessage+" "+wire.TokenGrantAdvice) {
			p.tokenGrantMissing.Store(true)
			e.Error.Message = wire.TokenGrantMissingMessage
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set(wire.ErrorHeader, code)
		w.WriteHeader(resp.StatusCode)
		_ = json.NewEncoder(w).Encode(map[string]string{"message": e.Error.Message, "code": code})
		return
	}

	wire.CopyHeaders(w.Header(), resp.Header)
	w.WriteHeader(resp.StatusCode)
	// Flush response headers before copying in case either side is still
	// streaming the request body.
	if controller.Flush() != nil {
		return
	}
	if _, err := io.Copy(wire.FlushWriter{Context: req.Context(), ResponseWriter: w, ResponseController: controller}, resp.Body); err != nil {
		panic(http.ErrAbortHandler)
	}
}

// net/http owns the decrypted HTTP/1.1 connection and its keepalive loop.
type singleConnListener struct {
	conn  net.Conn
	done  chan struct{}
	given bool
	once  sync.Once
}

func (l *singleConnListener) Accept() (net.Conn, error) {
	if l.given {
		<-l.done
		return nil, net.ErrClosed
	}
	l.given = true
	return singleConn{Conn: l.conn, close: l.Close}, nil
}

func (l *singleConnListener) Addr() net.Addr { return l.conn.LocalAddr() }
func (l *singleConnListener) Close() error {
	l.once.Do(func() {
		_ = l.conn.Close()
		close(l.done)
	})
	return nil
}

type singleConn struct {
	net.Conn
	close func() error
}

func (c singleConn) Close() error { return c.close() }
