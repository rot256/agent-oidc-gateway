package tlsutil

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/textproto"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/http/httpproxy"
)

const (
	defaultHandshakeTimeout       = 10 * time.Second
	defaultRequestTimeout         = 30 * time.Second
	defaultIdleConnTimeout        = 60 * time.Second
	maxConnectResponseHeaderBytes = 64 << 10
	connectReadBufSize            = 4 << 10

	proxySupportedForms = "use http://host[:port] or https://host[:port]"
)

var (
	// ErrInvalidProxyURL indicates HTTPS_PROXY is malformed, missing a host, or
	// uses an unsupported scheme. Error messages never include the raw URL.
	ErrInvalidProxyURL = errors.New("invalid HTTPS_PROXY (" + proxySupportedForms + ")")
	// ErrInvalidProxyCAFile indicates GW_PROXY_CA_FILE could not be read or
	// contained no valid PEM certificates.
	ErrInvalidProxyCAFile = errors.New("invalid or unreadable GW_PROXY_CA_FILE")
	// ErrProxyConnectHeadersTooLarge indicates a proxy's CONNECT response
	// headers exceed maxConnectResponseHeaderBytes.
	ErrProxyConnectHeadersTooLarge = errors.New("tlsutil: proxy CONNECT response headers exceed maximum size")
)

// ProxyConnectRefusedError is a proxy that answered CONNECT with a status
// other than 2xx.
type ProxyConnectRefusedError struct {
	StatusCode int
}

func (e *ProxyConnectRefusedError) Error() string {
	return fmt.Sprintf("tlsutil: proxy CONNECT rejected with status %d", e.StatusCode)
}

// ProxyConfig configures explicit HTTP/HTTPS CONNECT proxying for gateway HTTPS
// and SSH connections.
type ProxyConfig struct {
	HTTPSProxy   string
	NOProxy      string
	ProxyCAFile  string
	ProxyRootCAs *x509.CertPool
	DialTimeout  time.Duration
}

type resolvedProxy struct {
	scheme  string
	addr    string
	host    string
	auth    string
	rootCAs *x509.CertPool
}

// ProxyDialer dials target addresses directly or through an explicit HTTP or
// HTTPS CONNECT proxy, honoring standard Go NO_PROXY bypass rules per target.
// Proxy URL and GW_PROXY_CA_FILE validation runs lazily when a non-bypassed
// dial needs the proxy. For an HTTPS proxy, the outer TLS handshake uses
// proxy-only roots (system roots or GW_PROXY_CA_FILE) and never presents
// gateway pins or enrollment client certificates.
type ProxyDialer struct {
	hasProxy    bool
	proxySelect func(*url.URL) (*url.URL, error)
	resolveOnce func() (resolvedProxy, error)
	dialTimeout time.Duration
	dialer      *net.Dialer
}

// NewProxyDialer constructs a ProxyDialer for cfg. NO_PROXY matching is
// evaluated per destination address at dial time, and HTTPS_PROXY /
// GW_PROXY_CA_FILE validation is deferred until a non-bypassed dial needs the
// proxy. Error messages never include raw proxy URLs or credentials.
func NewProxyDialer(cfg ProxyConfig) (*ProxyDialer, error) {
	timeout := cfg.DialTimeout
	if timeout <= 0 {
		timeout = defaultHandshakeTimeout
	}
	d := &ProxyDialer{
		dialTimeout: timeout,
		dialer:      &net.Dialer{Timeout: timeout},
	}

	rawProxy := strings.TrimSpace(cfg.HTTPSProxy)
	if rawProxy == "" {
		return d, nil
	}
	d.hasProxy = true
	hpCfg := &httpproxy.Config{
		HTTPSProxy: "http://127.0.0.1:80",
		NoProxy:    cfg.NOProxy,
	}
	d.proxySelect = hpCfg.ProxyFunc()
	proxyCAFile := strings.TrimSpace(cfg.ProxyCAFile)
	proxyRootCAs := cfg.ProxyRootCAs
	d.resolveOnce = sync.OnceValues(func() (resolvedProxy, error) {
		return parseAndLoadProxy(rawProxy, proxyCAFile, proxyRootCAs)
	})
	return d, nil
}

func parseAndLoadProxy(rawProxy, proxyCAFile string, proxyRootCAs *x509.CertPool) (resolvedProxy, error) {
	if strings.Index(rawProxy, "://") <= 0 {
		// Fixed error string avoids echoing credentials or bare host:port values.
		return resolvedProxy{}, fmt.Errorf("tlsutil: %w", ErrInvalidProxyURL)
	}
	u, err := url.Parse(rawProxy)
	if err != nil {
		// Fixed error string avoids echoing credentials embedded in malformed proxy URLs.
		return resolvedProxy{}, fmt.Errorf("tlsutil: %w", ErrInvalidProxyURL)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return resolvedProxy{}, fmt.Errorf("tlsutil: unsupported scheme: %w", ErrInvalidProxyURL)
	}
	host := u.Hostname()
	if host == "" {
		return resolvedProxy{}, fmt.Errorf("tlsutil: missing host: %w", ErrInvalidProxyURL)
	}
	port := u.Port()
	if port == "" {
		if scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	} else {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return resolvedProxy{}, fmt.Errorf("tlsutil: invalid port: %w", ErrInvalidProxyURL)
		}
		port = strconv.FormatUint(p, 10)
	}
	rp := resolvedProxy{
		scheme: scheme,
		host:   host,
		addr:   net.JoinHostPort(host, port),
	}
	if u.User != nil {
		pass, _ := u.User.Password()
		cred := u.User.Username() + ":" + pass
		rp.auth = "Basic " + base64.StdEncoding.EncodeToString([]byte(cred))
	}
	if scheme == "https" {
		if proxyRootCAs != nil {
			rp.rootCAs = proxyRootCAs
		} else if proxyCAFile != "" {
			pemBytes, err := os.ReadFile(proxyCAFile)
			if err != nil {
				return resolvedProxy{}, fmt.Errorf("tlsutil: %w: %w", ErrInvalidProxyCAFile, err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pemBytes) {
				return resolvedProxy{}, fmt.Errorf("tlsutil: %w: contains no valid PEM certificates", ErrInvalidProxyCAFile)
			}
			rp.rootCAs = pool
		}
	}
	return rp, nil
}

func capContextDeadline(ctx context.Context, limit time.Duration) (context.Context, context.CancelFunc) {
	if limit <= 0 {
		return ctx, func() {}
	}
	wantDeadline := time.Now().Add(limit)
	if existing, ok := ctx.Deadline(); ok && existing.Before(wantDeadline) {
		return ctx, func() {}
	}
	return context.WithDeadline(ctx, wantDeadline)
}

// UsesProxy reports whether targetAddr ("host:port") routes through HTTPS_PROXY
// rather than dialing directly under Go's httpproxy NO_PROXY and loopback rules.
func (d *ProxyDialer) UsesProxy(targetAddr string) bool {
	if d == nil || !d.hasProxy || d.proxySelect == nil || strings.TrimSpace(targetAddr) == "" {
		return false
	}
	selected, err := d.proxySelect(&url.URL{Scheme: "https", Host: targetAddr})
	return err == nil && selected != nil
}

// ValidateTarget validates HTTPS_PROXY and GW_PROXY_CA_FILE eagerly when
// targetAddr ("host:port") routes through the proxy, and returns nil when
// targetAddr bypasses the proxy.
func (d *ProxyDialer) ValidateTarget(targetAddr string) error {
	if !d.UsesProxy(targetAddr) {
		return nil
	}
	_, err := d.resolveOnce()
	return err
}

// DialContext connects to targetAddr ("host:port") either directly (when
// unproxied or matched by NO_PROXY) or through an HTTP/HTTPS CONNECT tunnel,
// capping the entire TCP + outer-TLS + CONNECT negotiation by the earlier of
// ctx's deadline and the configured DialTimeout.
func (d *ProxyDialer) DialContext(ctx context.Context, network, targetAddr string) (net.Conn, error) {
	timeout := defaultHandshakeTimeout
	dialer := &net.Dialer{Timeout: timeout}
	if d != nil {
		if d.dialTimeout > 0 {
			timeout = d.dialTimeout
		}
		if d.dialer != nil {
			dialer = d.dialer
		}
	}

	dialCtx, cancel := capContextDeadline(ctx, timeout)
	defer cancel()

	if !d.UsesProxy(targetAddr) {
		return dialer.DialContext(dialCtx, network, targetAddr)
	}

	proxyCfg, err := d.resolveOnce()
	if err != nil {
		return nil, err
	}

	// Enforce explicit IPv4/IPv6 target-family requests before dialing the
	// proxy: IP literals must match the requested family, and DNS hostnames
	// cannot have their proxy-side resolution restricted by client flags.
	if network == "tcp4" || network == "tcp6" {
		targetHost, _, err := net.SplitHostPort(targetAddr)
		if err != nil {
			return nil, fmt.Errorf("tlsutil: invalid target address: %w", err)
		}
		addr, err := netip.ParseAddr(targetHost)
		if err != nil {
			return nil, errors.New("tlsutil: explicit IPv4/IPv6 restriction is not supported for hostnames through HTTPS_PROXY")
		}
		unmapped := addr.Unmap()
		if network == "tcp4" && !unmapped.Is4() {
			return nil, errors.New("tlsutil: target address is not IPv4")
		}
		if network == "tcp6" && !unmapped.Is6() {
			return nil, errors.New("tlsutil: target address is not IPv6")
		}
	}

	// Do not restrict the outer proxy dial to the target's address family.
	conn, err := dialer.DialContext(dialCtx, "tcp", proxyCfg.addr)
	if err != nil {
		return nil, fmt.Errorf("tlsutil: dial proxy %s: %w", proxyCfg.addr, err)
	}

	if proxyCfg.scheme == "https" {
		// Distinct outer TLS handshake for the HTTPS proxy ONLY:
		// verifies proxy hostname against proxy roots (system or GW_PROXY_CA_FILE),
		// never sends gateway pin or enrollment client cert.
		proxyTLS := &tls.Config{
			MinVersion:             tls.VersionTLS12,
			ServerName:             proxyCfg.host,
			RootCAs:                proxyCfg.rootCAs,
			SessionTicketsDisabled: true,
		}
		tlsConn := tls.Client(conn, proxyTLS)
		if err := tlsConn.HandshakeContext(dialCtx); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("tlsutil: outer HTTPS proxy handshake failed: %w", err)
		}
		conn = tlsConn
	}

	if deadline, ok := dialCtx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	}
	stopCancel := context.AfterFunc(dialCtx, func() {
		_ = conn.SetDeadline(time.Now())
	})
	defer stopCancel()

	connectReq := &http.Request{
		Method: http.MethodConnect,
		URL:    &url.URL{Opaque: targetAddr},
		Host:   targetAddr,
		Header: make(http.Header),
	}
	if proxyCfg.auth != "" {
		connectReq.Header.Set("Proxy-Authorization", proxyCfg.auth)
	}
	if err := connectReq.Write(conn); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("tlsutil: write CONNECT request: %w", err)
	}

	initialLimit := int64(maxConnectResponseHeaderBytes + connectReadBufSize + 1)
	lr := &io.LimitedReader{R: conn, N: initialLimit}
	br := bufio.NewReaderSize(lr, connectReadBufSize)
	statusCode, err := readConnectResponseStatus(br)
	if err != nil {
		_ = conn.Close()
		if lr.N == 0 {
			return nil, ErrProxyConnectHeadersTooLarge
		}
		return nil, fmt.Errorf("tlsutil: read CONNECT response: %w", err)
	}
	headerBytes := initialLimit - lr.N - int64(br.Buffered())
	if headerBytes > maxConnectResponseHeaderBytes {
		_ = conn.Close()
		return nil, ErrProxyConnectHeadersTooLarge
	}

	// Do not follow CONNECT redirects; accept any 2xx status per RFC 9110 §9.3.6.
	if statusCode < 200 || statusCode > 299 {
		_ = conn.Close()
		return nil, &ProxyConnectRefusedError{StatusCode: statusCode}
	}

	stopCancel()
	if err := dialCtx.Err(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	if n := br.Buffered(); n > 0 {
		prefix := make([]byte, n)
		if _, err := io.ReadFull(br, prefix); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("tlsutil: drain buffered CONNECT bytes: %w", err)
		}
		return &bufferedConn{Conn: conn, prefix: prefix}, nil
	}
	return conn, nil
}

// readConnectResponseStatus parses the HTTP status line and header block of a
// proxy CONNECT response without interpreting Content-Length or
// Transfer-Encoding. Per RFC 9110 §9.3.6, a 2xx response to CONNECT has no
// content and switches immediately to tunnel mode after the empty header line.
func readConnectResponseStatus(r *bufio.Reader) (int, error) {
	tp := textproto.NewReader(r)
	line, err := tp.ReadLine()
	if err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, err
	}
	proto, status, ok := strings.Cut(line, " ")
	if !ok {
		return 0, errors.New("malformed HTTP response")
	}
	if _, _, ok := http.ParseHTTPVersion(proto); !ok {
		return 0, errors.New("malformed HTTP version")
	}
	status = strings.TrimLeft(status, " ")
	codeStr, _, _ := strings.Cut(status, " ")
	if len(codeStr) != 3 {
		return 0, errors.New("malformed HTTP status code")
	}
	code, err := strconv.Atoi(codeStr)
	if err != nil || code < 100 || code > 999 {
		return 0, errors.New("malformed HTTP status code")
	}
	if _, err := tp.ReadMIMEHeader(); err != nil {
		if errors.Is(err, io.EOF) {
			err = io.ErrUnexpectedEOF
		}
		return 0, err
	}
	return code, nil
}

type bufferedConn struct {
	net.Conn
	prefix []byte
}

func (c *bufferedConn) Read(p []byte) (int, error) {
	if len(c.prefix) > 0 {
		n := copy(p, c.prefix)
		c.prefix = c.prefix[n:]
		return n, nil
	}
	return c.Conn.Read(p)
}

// PinnedHTTPClientOptions configures NewPinnedGatewayHTTPClient.
type PinnedHTTPClientOptions struct {
	ClientCert            *tls.Certificate
	Now                   func() time.Time
	HandshakeTimeout      time.Duration
	ResponseHeaderTimeout time.Duration
	RequestTimeout        time.Duration
	IdleConnTimeout       time.Duration
}

type originBoundTransport struct {
	origin CanonicalOrigin
	base   *http.Transport
}

func (t *originBoundTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil {
		return nil, errors.New("tlsutil: request URL is required")
	}
	if req.URL.Scheme != "https" {
		return nil, errors.New("tlsutil: pinned gateway client requires lowercase https scheme")
	}
	if req.URL.User != nil {
		return nil, errors.New("tlsutil: request URL must not include credentials")
	}
	reqOrigin, err := CanonicalizeOrigin("https://" + req.URL.Host)
	if err != nil || reqOrigin.Canonical != t.origin.Canonical {
		return nil, errors.New("tlsutil: request origin does not match pinned gateway origin")
	}
	if req.Host != "" {
		hostOrigin, err := CanonicalizeOrigin("https://" + req.Host)
		if err != nil || hostOrigin.Canonical != t.origin.Canonical {
			return nil, errors.New("tlsutil: request Host header does not match pinned gateway origin")
		}
	}
	return t.base.RoundTrip(req)
}

func (t *originBoundTransport) CloseIdleConnections() {
	t.base.CloseIdleConnections()
}

// NewPinnedGatewayHTTPClient builds an *http.Client strictly bound to origin:
// plaintext http:// URLs, mismatched hosts/ports, and conflicting Host header
// overrides are rejected before any outbound dial. Allowed HTTPS requests dial
// origin over proxyDialer (when configured) and perform a separate pinned
// TLS 1.3 + X25519MLKEM768 handshake inside the channel, with redirects
// disabled and finite handshake and total request/body deadlines.
func NewPinnedGatewayHTTPClient(origin CanonicalOrigin, pins []PinnedSPKI, proxyDialer *ProxyDialer, opts PinnedHTTPClientOptions) (*http.Client, error) {
	tlsCfg, err := PinnedGatewayTLSConfig(origin, pins, PinnedTLSOptions{
		ClientCert: opts.ClientCert,
		Now:        opts.Now,
	})
	if err != nil {
		return nil, err
	}
	if proxyDialer == nil {
		proxyDialer, err = NewProxyDialer(ProxyConfig{})
		if err != nil {
			return nil, err
		}
	}
	handshakeTimeout := opts.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultHandshakeTimeout
	}
	respHeaderTimeout := opts.ResponseHeaderTimeout
	if respHeaderTimeout <= 0 {
		respHeaderTimeout = defaultRequestTimeout
	}
	requestTimeout := opts.RequestTimeout
	if requestTimeout <= 0 {
		requestTimeout = defaultRequestTimeout
	}
	idleTimeout := opts.IdleConnTimeout
	if idleTimeout <= 0 {
		idleTimeout = defaultIdleConnTimeout
	}

	targetAddr := origin.DialAddr()
	base := &http.Transport{
		Proxy: nil, // never reuse gateway TLS config for HTTPS proxies
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("tlsutil: plaintext HTTP dials are forbidden on pinned gateway client")
		},
		DialTLSContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			dialCtx, cancel := capContextDeadline(ctx, handshakeTimeout)
			defer cancel()
			rawConn, err := proxyDialer.DialContext(dialCtx, network, targetAddr)
			if err != nil {
				return nil, err
			}
			innerTLS := tls.Client(rawConn, tlsCfg.Clone())
			if err := innerTLS.HandshakeContext(dialCtx); err != nil {
				_ = rawConn.Close()
				return nil, err
			}
			return innerTLS, nil
		},
		TLSHandshakeTimeout:   handshakeTimeout,
		ResponseHeaderTimeout: respHeaderTimeout,
		IdleConnTimeout:       idleTimeout,
	}

	return &http.Client{
		Transport: &originBoundTransport{origin: origin, base: base},
		Timeout:   requestTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("tlsutil: redirects are disallowed for gateway requests")
		},
	}, nil
}
