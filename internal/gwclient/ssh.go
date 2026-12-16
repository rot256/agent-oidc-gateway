package gwclient

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
	"github.com/rot256/agent-oidc-gateway/internal/tlsutil"
)

const (
	// RouteSSHCert is the mTLS-authenticated ephemeral SSH certificate mint route.
	RouteSSHCert = "/gw/v1/ssh/cert"

	defaultSSHHandshakeTimeout = 15 * time.Second
	sshExitTransportError      = int(sshwire.ExitTransportError)
)

// ErrSSHExecRejected is returned when the remote SSH server replies false to
// the session "exec" request.
var ErrSSHExecRejected = errors.New("remote server rejected exec request")

// ErrSSHConnectionClosed is returned when the server closed the SSH
// connection before it closed the session channel, as Baxter does when
// the grant a session runs under is revoked or expires.
var ErrSSHConnectionClosed = safeError("connection closed by remote host")

// SSHPermissionDeniedError is returned when Baxter refused the session
// certificate for the requested user, as it does for a box or account it
// does not have. Methods are the authentication methods the server offered.
type SSHPermissionDeniedError struct {
	Methods []string
}

func (e *SSHPermissionDeniedError) Error() string {
	return "Permission denied (" + strings.Join(e.Methods, ",") + ")"
}

// SSHAuthConnectionClosedError is returned when the server closed the
// connection during authentication instead of answering it. Addr and Port
// name the peer as OpenSSH does: the connected address and port, or UNKNOWN
// and 65535 when the connection runs through a proxy (OpenSSH prints those
// for a ProxyCommand or ProxyJump connection, which is not a socket to the
// server either).
type SSHAuthConnectionClosedError struct {
	Addr string
	Port int
}

func (e *SSHAuthConnectionClosedError) Error() string {
	return "Connection closed by " + e.Addr + " port " + strconv.Itoa(e.Port)
}

// sshPeer returns the peer of conn as OpenSSH names it: the remote IP
// address and port of a direct TCP connection, else UNKNOWN and 65535.
func sshPeer(conn net.Conn, proxied bool) (string, int) {
	if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok && !proxied {
		ap := tcp.AddrPort()
		return ap.Addr().Unmap().String(), int(ap.Port())
	}
	return "UNKNOWN", 65535
}

func (e *SSHAuthConnectionClosedError) Unwrap() error { return io.EOF }

// sshTransportConn records the first errors reading from and writing to an
// SSH connection. x/crypto/ssh counts a method whose exchange failed on the
// transport as tried, so authentication checks the recorded errors before it
// reads a tried method as the server's refusal; and a session channel that
// ends after a read failed was ended by the transport, not by the server.
type sshTransportConn struct {
	net.Conn
	mu       sync.Mutex
	readErr  error
	writeErr error
}

func (c *sshTransportConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if err != nil {
		c.mu.Lock()
		if c.readErr == nil {
			c.readErr = err
		}
		c.mu.Unlock()
	}
	return n, err
}

func (c *sshTransportConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if err != nil {
		c.mu.Lock()
		if c.writeErr == nil {
			c.writeErr = err
		}
		c.mu.Unlock()
	}
	return n, err
}

// readFailure returns the first read error, if a read has failed.
func (c *sshTransportConn) readFailure() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.readErr
}

// transportErr returns the first read error, else the first write error.
func (c *sshTransportConn) transportErr() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.readErr != nil {
		return c.readErr
	}
	return c.writeErr
}

// SSHClient is an SSH client connection that records how its transport
// failed, so a session can tell a connection the server closed from a
// session the server ended.
type SSHClient struct {
	*ssh.Client
	conn *sshTransportConn
}

// NewSSHClient runs the client side of the SSH handshake on conn, as
// ssh.NewClientConn does, and returns the client.
func NewSSHClient(conn net.Conn, addr string, cfg *ssh.ClientConfig) (*SSHClient, error) {
	return newSSHClient(&sshTransportConn{Conn: conn}, addr, cfg)
}

func newSSHClient(conn *sshTransportConn, addr string, cfg *ssh.ClientConfig) (*SSHClient, error) {
	c, chans, reqs, err := ssh.NewClientConn(conn, addr, cfg)
	if err != nil {
		return nil, err
	}
	return &SSHClient{Client: ssh.NewClient(c, chans, reqs), conn: conn}, nil
}

type sshCertRequest struct {
	PublicKey string `json:"public_key"`
}

// SSHCertificate is the response payload returned by POST /gw/v1/ssh/cert.
type SSHCertificate struct {
	Certificate string    `json:"certificate"`
	ValidAfter  time.Time `json:"valid_after"`
	ValidBefore time.Time `json:"valid_before"`
}

// SSHEndpoint holds the verified Baxter SSH host, port, and known_hosts path
// for one invocation.
type SSHEndpoint struct {
	Host           string
	Port           int
	KnownHostsPath string
}

// SSHExecRequest describes one SSH exec channel invocation on an established
// ssh.Client connection.
type SSHExecRequest struct {
	Command string
	SendEnv map[string]string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
}

// SSHExecOptions configures ExecGatewaySSH.
type SSHExecOptions struct {
	SessionOptions
	User             string
	Host             string
	Port             int // 0 to use capabilities port, or explicit port to verify
	Network          string
	SendEnv          map[string]string
	Command          string
	Stdin            io.Reader
	Stdout           io.Writer
	Stderr           io.Writer
	HandshakeTimeout time.Duration
}

// MintSSHCertificate generates an in-memory ephemeral Ed25519 key pair,
// requests a short-lived OpenSSH user certificate from POST /gw/v1/ssh/cert,
// validates the returned certificate against the ephemeral public key, and
// returns an ssh.Signer ready for SSH public-key authentication.
func (s *GatewaySession) MintSSHCertificate(ctx context.Context) (ssh.Signer, SSHCertificate, error) {
	if err := s.requireInitialized(); err != nil {
		return nil, SSHCertificate{}, err
	}

	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, SSHCertificate{}, fmt.Errorf("generate ephemeral SSH key: %w", err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		return nil, SSHCertificate{}, fmt.Errorf("encode ephemeral SSH public key: %w", err)
	}
	keySigner, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return nil, SSHCertificate{}, fmt.Errorf("create ephemeral SSH signer: %w", err)
	}

	req := sshCertRequest{
		PublicKey: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub))),
	}
	var resp SSHCertificate
	if err := doJSONPost(ctx, s.HTTPClient, s.Endpoint.Origin.Canonical+RouteSSHCert, "", req, &resp); err != nil {
		return nil, SSHCertificate{}, err
	}

	parsed, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(resp.Certificate)))
	if err != nil {
		return nil, SSHCertificate{}, errors.New("malformed SSH certificate returned by Baxter")
	}
	cert, ok := parsed.(*ssh.Certificate)
	if !ok || cert.CertType != ssh.UserCert {
		return nil, SSHCertificate{}, errors.New("non-user SSH certificate returned by Baxter")
	}
	if cert.Key == nil || !bytes.Equal(cert.Key.Marshal(), sshPub.Marshal()) {
		return nil, SSHCertificate{}, errors.New("the SSH certificate from Baxter does not match the ephemeral key")
	}
	if cert.ValidAfter == 0 || cert.ValidBefore == ssh.CertTimeInfinity || cert.ValidBefore <= cert.ValidAfter {
		return nil, SSHCertificate{}, errors.New("invalid validity window on the SSH certificate returned by Baxter")
	}
	nowUnix := s.now().Unix()
	if nowUnix > 0 && uint64(nowUnix) >= cert.ValidBefore {
		return nil, SSHCertificate{}, errors.New("expired SSH certificate returned by Baxter")
	}

	certSigner, err := ssh.NewCertSigner(cert, keySigner)
	if err != nil {
		return nil, SSHCertificate{}, fmt.Errorf("build SSH certificate signer: %w", err)
	}
	return certSigner, resp, nil
}

// ResolveSSHEndpoint confirms Baxter's advertised SSH host and port from
// authenticated capabilities against expectedHost and requestedPort, and
// resolves the known_hosts file path from BX_KNOWN_HOSTS_FILE (falling back to
// capabilities agent.known_hosts_path).
func ResolveSSHEndpoint(caps CapabilitiesResponse, expectedHost string, requestedPort int, getenv GetenvFunc) (SSHEndpoint, error) {
	getenv = defaultGetenv(getenv)
	if caps.Agent == nil || caps.Agent.SSHHost == "" || caps.Agent.SSHPort < 1 || caps.Agent.SSHPort > 65535 {
		return SSHEndpoint{}, safeError("Baxter does not advertise an SSH endpoint")
	}
	advHost, err := CanonicalizeSSHHost(caps.Agent.SSHHost)
	if err != nil {
		return SSHEndpoint{}, safeError("Baxter advertised an invalid SSH host")
	}
	if expectedHost != "" {
		wantHost, err := CanonicalizeSSHHost(expectedHost)
		if err != nil {
			return SSHEndpoint{}, safeWrap("invalid SSH destination host", err)
		}
		if wantHost != advHost {
			return SSHEndpoint{}, safeError(fmt.Sprintf("SSH destination host does not match Baxter SSH host; use Baxter SSH hostname in both the destination and %s", EnvSSHHost))
		}
	}
	if requestedPort != 0 && requestedPort != caps.Agent.SSHPort {
		return SSHEndpoint{}, safeError(fmt.Sprintf("requested port %d does not match Baxter SSH port %d", requestedPort, caps.Agent.SSHPort))
	}

	khPath := getenv(EnvKnownHostsFile)
	if khPath == "" {
		khPath = caps.Agent.KnownHostsPath
	}
	if khPath == "" {
		return SSHEndpoint{}, safeError(fmt.Sprintf("no SSH known_hosts file configured; set %s", EnvKnownHostsFile))
	}
	return SSHEndpoint{
		Host:           advHost,
		Port:           caps.Agent.SSHPort,
		KnownHostsPath: khPath,
	}, nil
}

// DialGatewaySSH loads and validates the pinned known_hosts file, mints an
// ephemeral SSH user certificate on demand, dials Baxter SSH listener
// through the shared HTTP/HTTPS CONNECT ProxyDialer, and performs an
// mlkem768x25519-sha256 SSH handshake verifying the pinned host key.
func DialGatewaySSH(
	ctx context.Context,
	sess *GatewaySession,
	user string,
	ep SSHEndpoint,
	network string,
	handshakeTimeout time.Duration,
) (*SSHClient, error) {
	if err := sess.requireInitialized(); err != nil {
		return nil, err
	}
	if user == "" {
		return nil, safeError("SSH username is required")
	}
	if network == "" {
		network = "tcp"
	}
	switch network {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("unsupported network %q", network)
	}
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultSSHHandshakeTimeout
	}

	// Read and validate the pinned known_hosts file BEFORE minting a cert or dialing.
	hostKeyCB, hostKeyAlgos, err := LoadKnownHostsCallback(ep.KnownHostsPath, ep.Host, ep.Port)
	if err != nil {
		return nil, err
	}

	certSigner, _, err := sess.MintSSHCertificate(ctx)
	if err != nil {
		return nil, err
	}

	proxyDialer := sess.Endpoint.ProxyDialer
	if proxyDialer == nil {
		proxyDialer, err = tlsutil.NewProxyDialer(tlsutil.ProxyConfig{})
		if err != nil {
			return nil, err
		}
	}

	targetAddr := net.JoinHostPort(ep.Host, strconv.Itoa(ep.Port))
	dialCtx, cancelDial := context.WithTimeout(ctx, handshakeTimeout)
	defer cancelDial()

	rawConn, err := proxyDialer.DialContext(dialCtx, network, targetAddr)
	if err != nil {
		return nil, fmt.Errorf("dial Baxter SSH: %w", err)
	}
	peerAddr, peerPort := sshPeer(rawConn, proxyDialer.UsesProxy(targetAddr))

	conn := &sshTransportConn{Conn: rawConn}
	clientCfg := &ssh.ClientConfig{
		Config: ssh.Config{
			KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519},
		},
		User: user,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(certSigner)},
		// The certificate is the only credential: once the server refused
		// it, stop with the methods the server offered, as OpenSSH reports.
		// A method also counts as tried when its exchange failed on the
		// transport, so a broken connection is reported first.
		AuthCallback: func(ac *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			if err := conn.transportErr(); err != nil {
				if errors.Is(err, io.EOF) {
					return nil, &SSHAuthConnectionClosedError{Addr: peerAddr, Port: peerPort}
				}
				return nil, err
			}
			if slices.Contains(ac.TriedMethods, "publickey") {
				return nil, &SSHPermissionDeniedError{Methods: ac.AllowedMethods}
			}
			return nil, nil
		},
		HostKeyCallback:   hostKeyCB,
		HostKeyAlgorithms: hostKeyAlgos,
		Timeout:           handshakeTimeout,
	}

	// The handshake deadline is dialCtx's alone: closing the connection
	// when dialCtx ends makes every handshake failure it causes report
	// dialCtx's error. A socket deadline as well could fire first and
	// surface as a bare i/o timeout.
	stopCancel := context.AfterFunc(dialCtx, func() { _ = rawConn.Close() })
	client, err := newSSHClient(conn, targetAddr, clientCfg)
	stopCancel()
	if err != nil {
		_ = rawConn.Close()
		if ctxErr := dialCtx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			return nil, fmt.Errorf("SSH handshake failed: %w (%w)", ctxErr, err)
		}
		return nil, fmt.Errorf("SSH handshake failed: %w", err)
	}

	return client, nil
}

// closedByServer reports whether the server closed the connection: reading
// from it ended at end of file. A request or channel open that fails then
// failed because the connection went away before the server answered, as
// when Baxter drops the connection because the grant ended while it
// was starting the command; OpenSSH reports that as a closed connection.
func (c *SSHClient) closedByServer() bool {
	return c.conn.closedByServer()
}

// closedByServer reports whether reading from the connection ended at end
// of file: the server closed it.
func (c *sshTransportConn) closedByServer() bool {
	return errors.Is(c.readFailure(), io.EOF)
}

// RunSSHExec opens a single SSH session channel on client, optionally sends
// requested env variables, sends an "exec" request with req.Command, relays
// binary stdin (half-closing on EOF) and separate stdout/stderr streams to
// completion, and parses "exit-status" explicitly.
//
// Matching OpenSSH 10.6p2, missing exit-status, exit-signal without
// exit-status, refused exec requests, and transport/cancellation errors return
// exit code 255. A session the transport ended (the server closed the
// connection before closing the channel) returns ErrSSHConnectionClosed with
// the exit status received, if any, as OpenSSH reports it.
func RunSSHExec(ctx context.Context, client *SSHClient, req SSHExecRequest) (int, error) {
	if client == nil {
		return sshExitTransportError, errors.New("SSH client is nil")
	}
	if err := ctx.Err(); err != nil {
		return sshExitTransportError, err
	}

	ch, chReqs, err := client.OpenChannel("session", nil)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			return sshExitTransportError, fmt.Errorf("open SSH session channel: %w (%w)", ctxErr, err)
		}
		if client.closedByServer() {
			return sshExitTransportError, ErrSSHConnectionClosed
		}
		return sshExitTransportError, fmt.Errorf("open SSH session channel: %w", err)
	}

	return runSSHSession(ctx, client.conn, ch, chReqs, req)
}

// runSSHSession runs req on the session channel ch, opened on the
// connection whose transport is conn.
func runSSHSession(ctx context.Context, conn *sshTransportConn, ch ssh.Channel, chReqs <-chan *ssh.Request, req SSHExecRequest) (int, error) {
	var pr *io.PipeReader
	var pw *io.PipeWriter
	if req.Stdin != nil {
		pr, pw = io.Pipe()
	}
	closePipe := func() {
		if pw != nil {
			_ = pw.Close()
		}
		if pr != nil {
			_ = pr.Close()
		}
	}

	stopCancel := context.AfterFunc(ctx, func() {
		if pw != nil {
			_ = pw.Close()
		}
		_ = ch.Close()
	})
	defer stopCancel()

	if len(req.SendEnv) > 0 {
		keys := make([]string, 0, len(req.SendEnv))
		for k := range req.SendEnv {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		for _, k := range keys {
			payload := ssh.Marshal(struct {
				Name  string
				Value string
			}{Name: k, Value: req.SendEnv[k]})
			// OpenSSH sends requested env vars before exec and continues if declined.
			if _, err := ch.SendRequest("env", true, payload); err != nil {
				closePipe()
				_ = ch.Close()
				if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
					return sshExitTransportError, fmt.Errorf("send SSH env request: %w (%w)", ctxErr, err)
				}
				if conn.closedByServer() {
					return sshExitTransportError, ErrSSHConnectionClosed
				}
				return sshExitTransportError, fmt.Errorf("send SSH env request: %w", err)
			}
		}
	}

	ok, err := ch.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{Command: req.Command}))
	if err != nil {
		closePipe()
		_ = ch.Close()
		if ctxErr := ctx.Err(); ctxErr != nil && !errors.Is(err, ctxErr) {
			return sshExitTransportError, fmt.Errorf("send SSH exec request: %w (%w)", ctxErr, err)
		}
		if conn.closedByServer() {
			return sshExitTransportError, ErrSSHConnectionClosed
		}
		return sshExitTransportError, fmt.Errorf("send SSH exec request: %w", err)
	}
	if !ok {
		closePipe()
		_ = ch.Close()
		return sshExitTransportError, ErrSSHExecRejected
	}

	// Stdin forwarding: use an io.Pipe so we can unblock the channel writer as
	// soon as the remote session closes without hanging on an open local stdin.
	stdinCopyDone := make(chan struct{})
	if req.Stdin == nil {
		_ = ch.CloseWrite()
		close(stdinCopyDone)
	} else {
		go func() {
			_, copyErr := io.Copy(pw, req.Stdin)
			_ = pw.CloseWithError(copyErr)
		}()
		go func() {
			defer close(stdinCopyDone)
			_, _ = io.Copy(ch, pr)
			_ = ch.CloseWrite()
		}()
	}

	stdout := req.Stdout
	if stdout == nil {
		stdout = io.Discard
	}
	stderr := req.Stderr
	if stderr == nil {
		stderr = io.Discard
	}

	var (
		outWG         sync.WaitGroup
		stdoutErr     error
		stderrErr     error
		hasExitStatus bool
		exitStatus    int
		// readFailed is the transport's read error when the channel ended:
		// x/crypto/ssh ends every channel once a read fails, after
		// delivering what was read before, so a channel the server closed
		// first ends with no read error recorded.
		readFailed error
	)
	outWG.Add(3)

	go func() {
		defer outWG.Done()
		if err := copyOutput(stdout, ch, conn); err != nil {
			if isBrokenPipeErr(err) {
				// Match OpenSSH: inform remote peer via eow@openssh.com and drain
				// remaining output so we still receive exit-status.
				_, _ = ch.SendRequest("eow@openssh.com", false, nil)
				_, _ = io.Copy(io.Discard, ch)
				return
			}
			stdoutErr = err
			_ = ch.Close()
		}
	}()

	go func() {
		defer outWG.Done()
		if err := copyOutput(stderr, ch.Stderr(), conn); err != nil {
			if isBrokenPipeErr(err) {
				_, _ = io.Copy(io.Discard, ch.Stderr())
				return
			}
			stderrErr = err
			_ = ch.Close()
		}
	}()

	go func() {
		defer outWG.Done()
		for r := range chReqs {
			switch sshwire.ChannelRequestType(r.Type) {
			case sshwire.ReqExitStatus:
				if len(r.Payload) == 4 {
					code := binary.BigEndian.Uint32(r.Payload)
					exitStatus = int(code & 0xff)
					hasExitStatus = true
				}
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			case sshwire.ReqExitSignal:
				// OpenSSH returns 255 on exit-signal without exit-status;
				// never synthesize 128+signal.
				if r.WantReply {
					_ = r.Reply(true, nil)
				}
			default:
				if r.WantReply {
					_ = r.Reply(false, nil)
				}
			}
		}
		readFailed = conn.readFailure()
		if pw != nil {
			_ = pw.Close()
		}
	}()

	done := make(chan struct{})
	go func() {
		outWG.Wait()
		close(done)
	}()

	select {
	case <-done:
		_ = ch.Close()
		<-stdinCopyDone
		closePipe()
	case <-ctx.Done():
		_ = ch.Close()
		closePipe()
		// Wait briefly for goroutines not blocked on a paused local pipe, then
		// return immediately without reading shared outcome fields so SIGINT or
		// SIGTERM never hangs under output backpressure.
		select {
		case <-done:
			<-stdinCopyDone
		case <-time.After(100 * time.Millisecond):
		}
		return sshExitTransportError, ctx.Err()
	}

	if err := ctx.Err(); err != nil {
		return sshExitTransportError, err
	}
	if stdoutErr != nil {
		return sshExitTransportError, stdoutErr
	}
	if stderrErr != nil {
		return sshExitTransportError, stderrErr
	}
	code := sshExitTransportError
	if hasExitStatus {
		code = exitStatus
	}
	if readFailed != nil {
		// OpenSSH reports a connection that ended before the session did,
		// with the exit status it received.
		if errors.Is(readFailed, io.EOF) {
			return code, ErrSSHConnectionClosed
		}
		return code, fmt.Errorf("read from SSH connection: %w", readFailed)
	}
	return code, nil
}

// copyOutput copies a session's output stream to dst until it ends. When
// the server closed the connection in the middle of a packet, every read
// of output already received reports io.ErrUnexpectedEOF along with its
// bytes (transportEndedMidPacket); the copy goes on, so all output that
// arrived is delivered, and the stream's end is the transport's.
func copyOutput(dst io.Writer, src io.Reader, conn *sshTransportConn) error {
	for {
		_, err := io.Copy(dst, src)
		if err == nil || !transportEndedMidPacket(conn, err) {
			return err
		}
	}
}

// transportEndedMidPacket reports whether reading output failed because
// the server closed the connection in the middle of an SSH packet: the
// transport's read ended at end of file, and x/crypto/ssh reports the
// truncated packet as io.ErrUnexpectedEOF (to a read of output already
// received, through the window adjustment it triggers). OpenSSH reports a
// read of end of file as the connection closed by the remote host whatever
// the packet state, so the session's end is classified from the transport
// (ErrSSHConnectionClosed), not as a failed read.
func transportEndedMidPacket(conn *sshTransportConn, err error) bool {
	return errors.Is(err, io.ErrUnexpectedEOF) && conn.closedByServer()
}

func isBrokenPipeErr(err error) bool {
	return errors.Is(err, syscall.EPIPE) || errors.Is(err, os.ErrClosed) || errors.Is(err, io.ErrClosedPipe)
}

// OpenSSHSession fetches the box catalog and the SSH endpoint together.
// The caller owns the session and uses the same response for routing and exec.
func OpenSSHSession(ctx context.Context, opts SessionOptions) (*GatewaySession, CapabilitiesResponse, error) {
	opts.Mode = CallModeWrapper
	opts.Warnings = nil
	sess, err := OpenGatewaySession(ctx, opts)
	if err != nil {
		return nil, CapabilitiesResponse{}, err
	}
	caps, err := sess.GetCapabilities(ctx)
	if err != nil {
		sess.Close()
		return nil, CapabilitiesResponse{}, err
	}
	return sess, caps, nil
}

// ExecGatewaySSH opens a session for a known Baxter destination.
func ExecGatewaySSH(ctx context.Context, opts SSHExecOptions) (int, error) {
	sess, caps, err := OpenSSHSession(ctx, opts.SessionOptions)
	if err != nil {
		return sshExitTransportError, err
	}
	defer sess.Close()
	return sess.ExecSSH(ctx, caps, opts)
}

// ExecSSH verifies the advertised endpoint and runs one remote command.
func (sess *GatewaySession) ExecSSH(ctx context.Context, caps CapabilitiesResponse, opts SSHExecOptions) (int, error) {
	ep, err := ResolveSSHEndpoint(caps, opts.Host, opts.Port, opts.Getenv)
	if err != nil {
		return sshExitTransportError, err
	}

	client, err := DialGatewaySSH(ctx, sess, opts.User, ep, opts.Network, opts.HandshakeTimeout)
	if err != nil {
		return sshExitTransportError, err
	}
	stopClient := context.AfterFunc(ctx, func() { _ = client.Close() })
	defer func() {
		stopClient()
		_ = client.Close()
	}()

	return RunSSHExec(ctx, client, SSHExecRequest{
		Command: opts.Command,
		SendEnv: opts.SendEnv,
		Stdin:   opts.Stdin,
		Stdout:  opts.Stdout,
		Stderr:  opts.Stderr,
	})
}
