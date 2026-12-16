// Package sshgw implements Baxter's direct SSH server, SSH-to-box
// box relay, and commit-signing endpoint (§3a, §7, §8). It accepts only
// mlkem768x25519-sha256 key exchange and short-lived OpenSSH user certificates
// signed by Baxter's SSH CA, re-checks live sessions and grants at exec
// admission, closes connections when a session ends or a grant is revoked or
// expires, and permits only exec to configured boxes, `git@` exec channels, or
// the bounded `sign` exec command on `sign@`.
package sshgw

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
)

const (
	defaultHandshakeTimeout      = 15 * time.Second
	defaultDialTimeout           = 15 * time.Second
	defaultRecheckInterval       = 60 * time.Second
	defaultSignTimeout           = 30 * time.Second
	defaultIdleChannelTimeout    = 15 * time.Second
	defaultMaxConnections        = 256
	defaultMaxConnsPerSession    = 16
	defaultMaxChannelsPerConn    = 16
	defaultMaxChannelsPerSession = 64
	defaultMaxChannels           = 512
)

const (
	extSessionID  = "gw_session_id"
	extClient     = "gw_client"
	extCertExpiry = "gw_cert_expiry"
	extMode       = "gw_mode"
	extBox        = "gw_box"
	extAccount    = "gw_account"

	connModeBox  = "box"
	connModeSign = "sign"
	connModeGit  = "git"
)

// GitExecRequest carries an authenticated git@ SSH exec request (§3a, §6.2).
type GitExecRequest struct {
	SessionID   string
	Client      string
	Command     string
	GitProtocol string
	Channel     ssh.Channel
	Request     *ssh.Request
	// Transport closes the SSH connection, unblocking flow-controlled writes.
	Transport io.Closer
	// ConnectionWorkers owns forwarding that is still waiting for the
	// agent's SSH channel to close after its Git operation has ended.
	ConnectionWorkers *sync.WaitGroup
}

// GitHandler serves authenticated git@ SSH exec requests.
type GitHandler interface {
	HandleExec(ctx context.Context, req GitExecRequest)
}

type closableConn interface {
	closeAll()
}

// Config configures the direct SSH listener, box relay, git, and signing server (§3a, §6.2, §7, §8).
type Config struct {
	HostKeyPEM            string
	CAKeyPEM              string
	GitHandler            GitHandler
	Now                   func() time.Time
	HandshakeTimeout      time.Duration
	DialTimeout           time.Duration
	RecheckInterval       time.Duration
	SignTimeout           time.Duration
	IdleChannelTimeout    time.Duration
	MaxConnections        int
	MaxConnsPerSession    int
	MaxChannelsPerConn    int
	MaxChannelsPerSession int
	MaxChannels           int
}

// Server serves direct SSH connections for authorized box channels
// (exec only), commit and tag signing (`sign@`, exec `sign` and `sign-tag`), and
// `git@` exec channels when a GitHandler is configured.
// Authority supplies the grant checks used by the SSH transport.
type Authority interface {
	OpenSSH(context.Context, *tls.ConnectionState, string) (*credservice.SSHSession, error)
	SessionLive(string) (<-chan struct{}, bool)
	AuthorizeSession(context.Context, string, grants.Pair) (*credservice.AuthorizationResult, error)
	BoxCredentials(string, string) (*sshpolicy.BoxCredentials, error)
	SigningPublicKey() string
	CommitIdentity() *sshpolicy.CommitIdentityCapability
	SignCommit(context.Context, string, []byte) (*credservice.SignResult, error)
	SignTag(context.Context, string, []byte) (*credservice.SignResult, error)
}

type Server struct {
	svc                   Authority
	gitHandler            GitHandler
	log                   *auditlog.Logger
	now                   func() time.Time
	handshakeTimeout      time.Duration
	dialTimeout           time.Duration
	recheckInterval       time.Duration
	signTimeout           time.Duration
	idleChannelTimeout    time.Duration
	maxConnections        int
	maxConnsPerSession    int
	maxChannelsPerConn    int
	maxChannelsPerSession int
	maxChannels           int
	dialContext           func(ctx context.Context, network, addr string) (net.Conn, error)

	caPubKeyBytes []byte
	hostPublicKey ssh.PublicKey
	sshConfig     *ssh.ServerConfig

	baseCtx    context.Context
	cancelBase context.CancelFunc

	closeOnce sync.Once
	closeErr  error

	mu                sync.Mutex
	closed            bool
	ln                net.Listener
	conns             map[closableConn]struct{}
	sockets           map[*gracefulConn]struct{}
	connsBySession    map[string]int
	activeChannels    int
	streams           int
	channelsBySession map[string]int
	channelsByConn    map[closableConn]int
	wg                sync.WaitGroup
}

// NewServer constructs a direct SSH server backed by svc.
func NewServer(cfg Config, svc Authority, log *auditlog.Logger) (*Server, error) {
	if strings.TrimSpace(cfg.HostKeyPEM) == "" {
		return nil, errors.New("sshgw: host key is required")
	}
	hostSigner, err := ssh.ParsePrivateKey([]byte(cfg.HostKeyPEM))
	if err != nil {
		return nil, errors.New("sshgw: invalid host private key")
	}
	if hostSigner.PublicKey().Type() != ssh.KeyAlgoED25519 {
		return nil, fmt.Errorf("sshgw: host key must be Ed25519 (got %s)", hostSigner.PublicKey().Type())
	}

	if strings.TrimSpace(cfg.CAKeyPEM) == "" {
		return nil, errors.New("sshgw: CA key is required")
	}
	caSigner, err := ssh.ParsePrivateKey([]byte(cfg.CAKeyPEM))
	if err != nil {
		return nil, errors.New("sshgw: invalid CA private key")
	}

	s, err := NewRelay(cfg, svc, log)
	if err != nil {
		return nil, err
	}
	s.caPubKeyBytes = caSigner.PublicKey().Marshal()
	s.hostPublicKey = hostSigner.PublicKey()
	srvCfg := &ssh.ServerConfig{
		Config: ssh.Config{
			KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519},
		},
		NoClientAuth:      false,
		MaxAuthTries:      6,
		PublicKeyCallback: s.authenticatePublicKey,
		// PasswordCallback and KeyboardInteractiveCallback are intentionally nil.
	}
	srvCfg.AddHostKey(hostSigner)
	s.sshConfig = srvCfg
	return s, nil
}

// NewRelay constructs the Git and box relay for the authenticated QUIC
// endpoint. Only the outbound SSH connections need SSH keys.
func NewRelay(cfg Config, svc Authority, log *auditlog.Logger) (*Server, error) {
	if svc == nil {
		return nil, errors.New("sshgw: credential service is required")
	}
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	handshakeTimeout := cfg.HandshakeTimeout
	if handshakeTimeout <= 0 {
		handshakeTimeout = defaultHandshakeTimeout
	}
	dialTimeout := cfg.DialTimeout
	if dialTimeout <= 0 {
		dialTimeout = defaultDialTimeout
	}
	recheckInterval := cfg.RecheckInterval
	if recheckInterval <= 0 {
		recheckInterval = defaultRecheckInterval
	}
	signTimeout := cfg.SignTimeout
	if signTimeout <= 0 {
		signTimeout = defaultSignTimeout
	}
	idleChannelTimeout := cfg.IdleChannelTimeout
	if idleChannelTimeout <= 0 {
		idleChannelTimeout = defaultIdleChannelTimeout
	}
	maxConnections := cfg.MaxConnections
	if maxConnections <= 0 {
		maxConnections = defaultMaxConnections
	}
	maxConnsPerSession := cfg.MaxConnsPerSession
	if maxConnsPerSession <= 0 {
		maxConnsPerSession = defaultMaxConnsPerSession
	}
	maxChannelsPerConn := cfg.MaxChannelsPerConn
	if maxChannelsPerConn <= 0 {
		maxChannelsPerConn = defaultMaxChannelsPerConn
	}
	maxChannelsPerSession := cfg.MaxChannelsPerSession
	if maxChannelsPerSession <= 0 {
		maxChannelsPerSession = defaultMaxChannelsPerSession
	}
	maxChannels := cfg.MaxChannels
	if maxChannels <= 0 {
		maxChannels = defaultMaxChannels
	}

	baseCtx, cancel := context.WithCancel(context.Background())
	s := &Server{
		svc:                   svc,
		gitHandler:            cfg.GitHandler,
		log:                   log,
		now:                   nowFn,
		handshakeTimeout:      handshakeTimeout,
		dialTimeout:           dialTimeout,
		recheckInterval:       recheckInterval,
		signTimeout:           signTimeout,
		idleChannelTimeout:    idleChannelTimeout,
		maxConnections:        maxConnections,
		maxConnsPerSession:    maxConnsPerSession,
		maxChannelsPerConn:    maxChannelsPerConn,
		maxChannelsPerSession: maxChannelsPerSession,
		maxChannels:           maxChannels,

		baseCtx:           baseCtx,
		cancelBase:        cancel,
		conns:             make(map[closableConn]struct{}),
		sockets:           make(map[*gracefulConn]struct{}),
		connsBySession:    make(map[string]int),
		channelsBySession: make(map[string]int),
		channelsByConn:    make(map[closableConn]int),
	}

	return s, nil
}

// HostPublicKey returns the server's Ed25519 host public key.
func (s *Server) HostPublicKey() ssh.PublicKey {
	return s.hostPublicKey
}

// ErrAlreadyServing is returned by a second Serve on the same server.
var ErrAlreadyServing = errors.New("sshgw: server is already serving a listener")

// Serve accepts incoming TCP connections on ln until Close is called or ln
// returns a fatal accept error. A server serves one listener: a second
// Serve closes ln and returns ErrAlreadyServing. Serve owns ln: it is closed when the server
// closes, also when Serve is called after Close (which returns
// net.ErrClosed). Close waits for Serve to return, so a connection Serve
// has just accepted is handled or closed before Close returns.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		_ = ln.Close()
		return net.ErrClosed
	}
	if s.ln != nil {
		// One listener per server: Close closes only that one.
		s.mu.Unlock()
		_ = ln.Close()
		return ErrAlreadyServing
	}
	s.ln = ln
	s.wg.Add(1)
	s.mu.Unlock()
	defer s.wg.Done()

	// At most maxConnections connections are handled at once; Accept
	// waits for a free slot. (Not netutil.LimitListener: its connection
	// wrapper hides the TCP connection's CloseWrite, which the graceful
	// close needs.)
	var slots chan struct{}
	if s.maxConnections > 0 {
		slots = make(chan struct{}, s.maxConnections)
	}
	release := func() {
		if slots != nil {
			<-slots
		}
	}
	for {
		if slots != nil {
			select {
			case slots <- struct{}{}:
			case <-s.baseCtx.Done():
				return nil
			}
		}
		conn, err := ln.Accept()
		if err != nil {
			release()
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		// Check closed and register the handler under s.mu so a Close that
		// already ran (or is waiting on s.wg) never misses this connection.
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			release()
			return nil
		}
		// The socket counts against the limit, and Close waits for it,
		// until it is closed: a connection whose close is still draining
		// what the agent sends is still open.
		var socket *gracefulConn
		if hc, ok := conn.(halfCloser); ok {
			socket = newGracefulConn(hc)
			conn = socket
			s.sockets[socket] = struct{}{}
		}
		s.wg.Add(1)
		s.mu.Unlock()
		go func(c net.Conn) {
			defer s.wg.Done()
			defer release()
			s.handleConn(c)
			if socket != nil {
				_ = socket.Close()
				<-socket.Done()
				s.mu.Lock()
				delete(s.sockets, socket)
				s.mu.Unlock()
			}
		}(conn)
	}
}

// Close stops accepting new connections, closes all active connections, and
// waits for Serve and all connection goroutines to finish. A Close called
// while another is in progress waits for it to finish too.
func (s *Server) Close() error {
	s.closeOnce.Do(func() { s.closeErr = s.closeServer() })
	return s.closeErr
}

func (s *Server) closeServer() error {
	s.mu.Lock()
	s.closed = true
	ln := s.ln
	active := make([]closableConn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.mu.Unlock()

	var lnErr error
	if ln != nil {
		lnErr = ln.Close()
	}
	// Close the active connections before cancelling the base context
	// their operations derive from: each closeAll drops the agent's
	// connection before cancelling, and cancelling first would let a
	// cancelled git relay end the agent's session with an exit status
	// over a connection that is still open. Cancelling then stops what is
	// not yet registered (handshakes in progress).
	for _, c := range active {
		c.closeAll()
	}
	s.cancelBase()
	// Shutting down: the agent sockets get the same graceful close, but
	// only shutdownDrainTimeout for the agents to close their side; then
	// the rest are closed. Closing a socket that still holds unread agent
	// data at once would send a reset instead of the end of file the
	// agent reads as the connection closing.
	s.mu.Lock()
	sockets := make([]*gracefulConn, 0, len(s.sockets))
	for c := range s.sockets {
		sockets = append(sockets, c)
	}
	s.mu.Unlock()
	for _, c := range sockets {
		_ = c.Close()
	}
	deadline := time.NewTimer(shutdownDrainTimeout)
	defer deadline.Stop()
	for _, c := range sockets {
		select {
		case <-c.Done():
		case <-deadline.C:
			for _, c := range sockets {
				c.forceClose()
			}
		}
	}
	s.wg.Wait()
	return lnErr
}

// parseBoxUser parses `<box>+<account>` and refuses all other usernames,
// including `git` and `sign` which are reserved for later phases.
func parseBoxUser(user string) (box, account string, ok bool) {
	if user == "" || user == "git" || user == "sign" {
		return "", "", false
	}
	box, account, hasPlus := strings.Cut(user, "+")
	if !hasPlus || strings.Contains(account, "+") {
		return "", "", false
	}
	if !sshpolicy.ValidBoxName(box) || !sshpolicy.ValidAccountName(account) {
		return "", "", false
	}
	return box, account, true
}

func (s *Server) verifySessionCert(pubKey ssh.PublicKey) (string, error) {
	cert, ok := pubKey.(*ssh.Certificate)
	if !ok {
		return "", errors.New("ssh user certificate required")
	}
	if cert.CertType != ssh.UserCert {
		return "", errors.New("certificate must be a user certificate")
	}
	if cert.SignatureKey == nil || subtle.ConstantTimeCompare(cert.SignatureKey.Marshal(), s.caPubKeyBytes) != 1 {
		return "", errors.New("certificate signed by unrecognized CA")
	}
	if cert.Key == nil {
		return "", errors.New("certificate missing subject key")
	}
	if _, nested := cert.Key.(*ssh.Certificate); nested {
		return "", errors.New("nested certificates are not permitted")
	}
	if len(cert.ValidPrincipals) != 1 || cert.ValidPrincipals[0] == "" {
		return "", errors.New("certificate must carry a single session principal")
	}
	sessionID := cert.ValidPrincipals[0]
	if cert.KeyId != sessionID {
		return "", errors.New("certificate key ID does not match session principal")
	}
	if cert.ValidAfter == 0 || cert.ValidBefore == ssh.CertTimeInfinity || cert.ValidBefore <= cert.ValidAfter {
		return "", errors.New("certificate validity window is invalid")
	}

	checker := ssh.CertChecker{
		Clock: s.now,
	}
	if err := checker.CheckCert(sessionID, cert); err != nil {
		return "", err
	}
	return sessionID, nil
}

func (s *Server) authenticatePublicKey(conn ssh.ConnMetadata, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
	perms, err := s.authenticateUser(conn.User(), pubKey)
	if err != nil {
		return nil, err
	}
	// Every successful authentication verified a session certificate. Keep
	// its expiry with the permissions for the credential that actually won
	// authentication, not a key merely offered during the handshake.
	perms.Extensions[extCertExpiry] = strconv.FormatUint(pubKey.(*ssh.Certificate).ValidBefore, 10)
	return perms, nil
}

func appendClientAttr(client string, args []any) []any {
	if client == "" {
		return args
	}
	out := make([]any, 0, len(args)+2)
	out = append(out, args...)
	return append(out, "client", client)
}

func (s *Server) sessionClient(sessionID string) string {
	if sessionID == "" {
		return ""
	}
	if sc, ok := s.svc.(interface{ SessionClient(string) string }); ok {
		return sc.SessionClient(sessionID)
	}
	return ""
}

func (s *Server) authenticateUser(user string, pubKey ssh.PublicKey) (*ssh.Permissions, error) {
	if user == "sign" {
		return s.authenticateSignUser(pubKey)
	}
	if user == "git" && s.gitHandler != nil {
		sessionID, err := s.verifySessionCert(pubKey)
		if err != nil {
			s.log.Warn("ssh_auth_rejected", "reason", "invalid_certificate", "user", "git", auditlog.Unauthenticated())
			return nil, errors.New("invalid certificate")
		}
		if _, live := s.svc.SessionLive(sessionID); !live {
			s.log.Warn("ssh_auth_rejected", "session", sessionID, "reason", "session_not_live", "user", "git")
			return nil, errors.New("session is not live")
		}
		return &ssh.Permissions{
			Extensions: map[string]string{
				extSessionID: sessionID,
				extClient:    s.sessionClient(sessionID),
				extMode:      connModeGit,
			},
		}, nil
	}

	box, account, ok := parseBoxUser(user)
	if !ok {
		s.log.Warn("ssh_auth_rejected", "reason", auditlog.DenialInvalidUsername, auditlog.Unauthenticated())
		return nil, errors.New("username not permitted")
	}

	sessionID, err := s.verifySessionCert(pubKey)
	if err != nil {
		s.log.Warn("ssh_auth_rejected", "reason", auditlog.DenialInvalidCertificate, auditlog.Unauthenticated())
		return nil, errors.New("invalid certificate")
	}

	if _, live := s.svc.SessionLive(sessionID); !live {
		s.log.Warn("ssh_auth_rejected", "session", sessionID, "reason", auditlog.DenialSessionNotLive)
		return nil, errors.New("session is not live")
	}

	if _, err := s.svc.BoxCredentials(box, account); err != nil {
		s.log.Warn("ssh_auth_rejected", "session", sessionID, "reason", auditlog.DenialUnknownBoxOrAccount)
		return nil, errors.New("box or account not configured")
	}

	return &ssh.Permissions{
		Extensions: map[string]string{
			extSessionID: sessionID,
			extClient:    s.sessionClient(sessionID),
			extMode:      connModeBox,
			extBox:       box,
			extAccount:   account,
		},
	}, nil
}

func sshBoxPair(box, account, mode string) grants.Pair {
	perm := "ssh:" + box + ":" + account
	if mode != "" {
		perm += ":" + mode
	}
	return grants.Pair{
		Permission: perm,
		Target:     grants.Target{Kind: grants.TargetBox, Box: box},
	}
}

func (s *Server) authorizeBoxMode(ctx context.Context, sessionID, box, account, mode string) (*credservice.AuthorizationResult, error) {
	return s.svc.AuthorizeSession(ctx, sessionID, sshBoxPair(box, account, mode))
}

type boxConn struct {
	srv       *Server
	sconn     *ssh.ServerConn
	transport io.Closer // QUIC transport when the agent uses baxter-ssh/1
	pty       []byte
	sessionID string
	client    string
	mode      string
	box       string
	account   string
	sessDone  <-chan struct{}

	ctx    context.Context
	cancel context.CancelFunc

	dialMu sync.Mutex

	closeOnce sync.Once

	mu        sync.Mutex
	closed    bool
	upstream  *boxConnection              // available for new sessions
	upstreams map[*boxConnection]struct{} // includes connections draining existing sessions
	watched   map[string]struct{}

	wg sync.WaitGroup
}

func (s *Server) registerConn(c closableConn, sessionID string) (bool, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false, false
	}
	if s.connsBySession[sessionID] >= s.maxConnsPerSession {
		return false, true
	}
	s.conns[c] = struct{}{}
	s.connsBySession[sessionID]++
	return true, false
}

func (s *Server) unregisterConn(c closableConn, sessionID string) {
	s.mu.Lock()
	if _, ok := s.conns[c]; ok {
		delete(s.conns, c)
		if s.connsBySession[sessionID] <= 1 {
			delete(s.connsBySession, sessionID)
		} else {
			s.connsBySession[sessionID]--
		}
	}
	s.mu.Unlock()
}

func (s *Server) tryAcquireChannel(c closableConn, sessionID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return false
	}
	if s.activeChannels >= s.maxChannels ||
		s.channelsBySession[sessionID] >= s.maxChannelsPerSession ||
		s.channelsByConn[c] >= s.maxChannelsPerConn {
		return false
	}
	s.activeChannels++
	s.channelsBySession[sessionID]++
	s.channelsByConn[c]++
	return true
}

func (s *Server) releaseChannel(c closableConn, sessionID string) {
	s.mu.Lock()
	s.activeChannels--
	if s.channelsBySession[sessionID] <= 1 {
		delete(s.channelsBySession, sessionID)
	} else {
		s.channelsBySession[sessionID]--
	}
	if s.channelsByConn[c] <= 1 {
		delete(s.channelsByConn, c)
	} else {
		s.channelsByConn[c]--
	}
	s.mu.Unlock()
}

// closeAll closes the agent's connection, then cancels the connection's
// work and closes the box connection. Concurrent callers all return only
// once that is done, so none of them can go on to cancel a parent context
// while the agent's connection is still open.
func (bc *boxConn) closeAll() {
	bc.closeOnce.Do(bc.closeOrdered)
}

func (bc *boxConn) closeOrdered() {
	bc.mu.Lock()
	bc.closed = true
	upstreams := bc.upstreams
	bc.upstream = nil
	bc.upstreams = nil
	bc.mu.Unlock()

	// Close the agent's connection first. Closing the box connection or
	// cancelling first lets the relay close the agent's session channel
	// over a connection that is still open, which an SSH client reads as
	// the command ending; OpenSSH then exits 255 silently instead of
	// reporting "Connection to <host> closed by remote host.".
	if bc.transport != nil {
		_ = bc.transport.Close()
	} else {
		_ = bc.sconn.Close()
	}
	bc.cancel()
	for up := range upstreams {
		_ = up.Close()
	}
}

func (bc *boxConn) watchGrant(authRes *credservice.AuthorizationResult, mode string) {
	if authRes == nil {
		return
	}
	key := authRes.GrantID + ":" + mode
	bc.mu.Lock()
	if bc.closed {
		bc.mu.Unlock()
		return
	}
	if _, ok := bc.watched[key]; ok {
		bc.mu.Unlock()
		return
	}
	bc.watched[key] = struct{}{}
	bc.mu.Unlock()

	bc.wg.Add(1)
	go func() {
		defer bc.wg.Done()
		current := authRes
		follow := func(next *credservice.AuthorizationResult) {
			current = next
		}

		recheckTicker := time.NewTicker(bc.srv.recheckInterval)
		defer recheckTicker.Stop()

		for {
			var expC <-chan time.Time
			var expTimer *time.Timer
			if !current.ExpiresAt.IsZero() {
				expTimer = time.NewTimer(max(0, current.ExpiresAt.Sub(bc.srv.now())))
				expC = expTimer.C
			}
			stopExpiry := func() {
				if expTimer != nil {
					expTimer.Stop()
				}
			}

			select {
			case <-bc.ctx.Done():
				stopExpiry()
				return
			case <-bc.sessDone:
				stopExpiry()
				bc.closeAll()
				return
			case <-current.Done:
				stopExpiry()
				bc.closeAll()
				return
			case <-expC:
				next, err := bc.checkGrant(mode, false)
				if err != nil {
					bc.closeAll()
					return
				}
				if !next.ExpiresAt.IsZero() && !next.ExpiresAt.After(current.ExpiresAt) {
					// Guard against sub-millisecond boundary spins between clocks.
					select {
					case <-bc.ctx.Done():
						return
					case <-time.After(10 * time.Millisecond):
					}
				}
				follow(next)
			case <-recheckTicker.C:
				stopExpiry()
				next, err := bc.checkGrant(mode, false)
				if err != nil {
					bc.closeAll()
					return
				}
				follow(next)
			}
		}
	}()
}

// watchSignGrant watches a signing operation's grant for the lifetime of that
// single channel operation only. Ending or revoking the grant aborts only this
// channel while waiting for input or signing (leaving the shared SSH transport
// and any concurrent or subsequent signing operations under another permission
// untouched); a revocation while a signature delivery is actively guarded by
// GuardDelivery still closes the shared transport so queued packets cannot
// flush, and ending the session closes the whole connection. The returned stop
// function cancels the watcher and waits for it to exit.
func (bc *boxConn) watchSignGrant(
	opCtx context.Context,
	cancelOp context.CancelFunc,
	ch ssh.Channel,
	authRes *credservice.AuthorizationResult,
	perm string,
) func() {
	if authRes == nil {
		return func() {}
	}
	watchCtx, cancelWatch := context.WithCancel(opCtx)
	done := make(chan struct{})

	bc.wg.Add(1)
	go func() {
		defer bc.wg.Done()
		defer close(done)
		current := authRes
		follow := func(next *credservice.AuthorizationResult) {
			current = next
		}

		recheckTicker := time.NewTicker(bc.srv.recheckInterval)
		defer recheckTicker.Stop()

		abortOp := func() {
			cancelOp()
			_ = ch.Close()
		}

		for {
			var expC <-chan time.Time
			var expTimer *time.Timer
			if !current.ExpiresAt.IsZero() {
				expTimer = time.NewTimer(max(0, current.ExpiresAt.Sub(bc.srv.now())))
				expC = expTimer.C
			}
			stopExpiry := func() {
				if expTimer != nil {
					expTimer.Stop()
				}
			}

			select {
			case <-watchCtx.Done():
				stopExpiry()
				return
			case <-bc.sessDone:
				stopExpiry()
				bc.closeAll()
				return
			case <-current.Done:
				stopExpiry()
				abortOp()
				return
			case <-expC:
				next, err := bc.checkGrantCtx(watchCtx, perm, false)
				if err != nil {
					if errors.Is(err, credservice.ErrInvalidSession) || errors.Is(err, credservice.ErrClosed) {
						bc.closeAll()
					} else {
						abortOp()
					}
					return
				}
				if !next.ExpiresAt.IsZero() && !next.ExpiresAt.After(current.ExpiresAt) {
					// Guard against sub-millisecond boundary spins between clocks.
					select {
					case <-watchCtx.Done():
						return
					case <-time.After(10 * time.Millisecond):
					}
				}
				follow(next)
			case <-recheckTicker.C:
				stopExpiry()
				next, err := bc.checkGrantCtx(watchCtx, perm, false)
				if err != nil {
					if errors.Is(err, credservice.ErrInvalidSession) || errors.Is(err, credservice.ErrClosed) {
						bc.closeAll()
					} else {
						abortOp()
					}
					return
				}
				follow(next)
			}
		}
	}()

	var stopOnce sync.Once
	return func() {
		stopOnce.Do(func() {
			cancelWatch()
			<-done
		})
	}
}

func (bc *boxConn) checkGrant(mode string, use bool) (*credservice.AuthorizationResult, error) {
	return bc.checkGrantCtx(bc.ctx, mode, use)
}

func (bc *boxConn) checkGrantCtx(parentCtx context.Context, mode string, use bool) (*credservice.AuthorizationResult, error) {
	timeout := bc.srv.handshakeTimeout
	if use && bc.mode == connModeSign && bc.srv.signTimeout > timeout {
		timeout = bc.srv.signTimeout
	}
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	if !use {
		ctx = credservice.WithoutGrantActivity(ctx)
	}
	if bc.mode == connModeSign {
		var pair grants.Pair
		switch mode {
		case sshpolicy.PermSignCommit:
			pair = signCommitPair()
		case sshpolicy.PermSignTag:
			pair = signTagPair()
		default:
			return nil, credservice.ErrAccessDenied
		}
		return bc.srv.authorizeSign(ctx, bc.sessionID, pair)
	}
	if mode == "" {
		mode = "exec"
	}
	return bc.srv.authorizeBoxMode(ctx, bc.sessionID, bc.box, bc.account, mode)
}

// certExpiry ends a connection when its certificate expires: through its
// owner's closeAll once one is registered, else by closing the transport.
type certExpiry struct {
	sconn   *ssh.ServerConn
	mu      sync.Mutex
	expired bool
	owner   closableConn
}

func (e *certExpiry) expire() {
	e.mu.Lock()
	e.expired = true
	owner := e.owner
	e.mu.Unlock()
	if owner != nil {
		owner.closeAll()
		return
	}
	_ = e.sconn.Close()
}

// own registers the connection's owner; if the certificate has already
// expired, the owner closes the connection now.
func (e *certExpiry) own(c closableConn) {
	e.mu.Lock()
	e.owner = c
	expired := e.expired
	e.mu.Unlock()
	if expired {
		c.closeAll()
	}
}

func (s *Server) handleConn(rawConn net.Conn) {
	stopHandshakeCancel := context.AfterFunc(s.baseCtx, func() { _ = rawConn.Close() })
	_ = rawConn.SetDeadline(time.Now().Add(s.handshakeTimeout))
	sconn, chans, reqs, err := ssh.NewServerConn(rawConn, s.sshConfig)
	stopHandshakeCancel()
	if err != nil {
		_ = rawConn.Close()
		return
	}
	_ = rawConn.SetDeadline(time.Time{})
	// From here on, closing the connection ends it as a server closing it
	// does (end of file), even while the agent is still sending.
	enableGracefulClose(rawConn)
	if recorder, ok := s.svc.(interface{ RecordCredentialUse(string) }); ok {
		recorder.RecordCredentialUse("ssh_host_key")
	}

	if sconn.Permissions == nil {
		_ = sconn.Close()
		return
	}
	ext := sconn.Permissions.Extensions
	expiry, err := strconv.ParseInt(ext[extCertExpiry], 10, 64)
	remaining := time.Unix(expiry, 0).Sub(s.now())
	if err != nil || remaining <= 0 {
		_ = sconn.Close()
		return
	}
	// When the certificate expires, the connection's owner closes it: the
	// agent's connection first, and its operations are cancelled at once,
	// not when the agent finishes closing its side. Before an owner is
	// registered, closing the transport ends the connection.
	certEnd := &certExpiry{sconn: sconn}
	certTimer := time.AfterFunc(remaining, certEnd.expire)
	defer certTimer.Stop()

	sessionID, client, mode, box, account := ext[extSessionID], ext[extClient], ext[extMode], ext[extBox], ext[extAccount]
	if client == "" {
		client = s.sessionClient(sessionID)
	}
	if mode == connModeGit && s.gitHandler != nil {
		if sessionID == "" {
			_ = sconn.Close()
			return
		}
		s.handleGitConn(sconn, chans, reqs, sessionID, client, certEnd)
		return
	}
	valid := sessionID != "" && (mode == connModeSign || (mode == connModeBox && box != "" && account != ""))
	if !valid {
		_ = sconn.Close()
		return
	}

	sessDone, live := s.svc.SessionLive(sessionID)
	if !live {
		_ = sconn.Close()
		return
	}

	// Box connections hold their grant for the life of the connection; signing
	// connections scope WithOperation and grant watches per exec channel so
	// commit and tag signing remain independent across reused connections.
	connBase := s.baseCtx
	endOperation := func() {}
	if mode != connModeSign {
		connBase, endOperation = credservice.WithOperation(s.baseCtx)
	}
	connCtx, cancelConn := context.WithCancel(connBase)
	bc := &boxConn{
		srv:       s,
		sconn:     sconn,
		sessionID: sessionID,
		client:    client,
		mode:      mode,
		box:       box,
		account:   account,
		sessDone:  sessDone,
		ctx:       connCtx,
		cancel:    cancelConn,
		watched:   make(map[string]struct{}),
	}
	if ok, limited := s.registerConn(bc, sessionID); !ok {
		if limited {
			s.log.Warn("ssh_conn_limit_reached", "session", sessionID, "mode", mode, "limit", s.maxConnsPerSession)
		}
		bc.closeAll()
		endOperation()
		return
	}
	certEnd.own(bc)
	defer func() {
		bc.closeAll()
		bc.wg.Wait()
		endOperation()
		s.unregisterConn(bc, sessionID)
	}()

	// Close the SSH connection immediately when the authority generation ends
	// or is reset, even when no grant has been exercised on this connection.
	bc.wg.Add(1)
	go func() {
		defer bc.wg.Done()
		select {
		case <-bc.sessDone:
			bc.closeAll()
		case <-bc.ctx.Done():
		}
	}()
	// For box connections, if the identity already holds a matching grant when
	// connecting, watch it so revocation or expiry closes this connection
	// promptly. A valid identity with zero grants still stays connected so exec
	// can return a grant hint.
	//
	// Signing connections defer grant checks and watches until handleSignChannel
	// receives the exec command ("sign" vs "sign-tag"), so each signing operation
	// depends on, watches, and activates standing access for only the permission
	// it actually uses.
	if bc.mode != connModeSign {
		if initAuth, err := bc.checkGrant("", false); err == nil {
			bc.watchGrant(initAuth, "")
		}
	}

	// Close upstream if the client disconnects.
	bc.wg.Add(1)
	go func() {
		defer bc.wg.Done()
		_ = sconn.Wait()
		bc.closeAll()
	}()

	// Refuse all global requests (remote port forwarding tcpip-forward, etc.).
	bc.wg.Add(1)
	go func() {
		defer bc.wg.Done()
		for req := range reqs {
			bc.logRefused("ssh_global_request_refused", req.Type)
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}()

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			bc.logRefused("ssh_channel_refused", newChannel.ChannelType())
			_ = newChannel.Reject(ssh.Prohibited, "channel type not permitted")
			continue
		}

		// Re-check authority generation liveness on every new channel.
		if _, live := s.svc.SessionLive(bc.sessionID); !live {
			_ = newChannel.Reject(ssh.Prohibited, "session ended")
			bc.closeAll()
			return
		}

		if !s.tryAcquireChannel(bc, bc.sessionID) {
			bc.logRefused("ssh_channel_limit_reached", newChannel.ChannelType())
			_ = newChannel.Reject(ssh.ResourceShortage, "channel limit reached")
			continue
		}

		ch, inReqs, err := newChannel.Accept()
		if err != nil {
			s.releaseChannel(bc, bc.sessionID)
			continue
		}
		var releaseOnce sync.Once
		releaseSlot := func() {
			releaseOnce.Do(func() { s.releaseChannel(bc, bc.sessionID) })
		}
		bc.wg.Add(1)
		go func(c ssh.Channel, r <-chan *ssh.Request) {
			defer bc.wg.Done()
			defer releaseSlot()
			if bc.mode == connModeSign {
				bc.handleSignChannel(c, r, releaseSlot)
				return
			}
			bc.handleSessionChannel(c, r, releaseSlot)
		}(ch, inReqs)
	}
}

func (bc *boxConn) handleSessionChannel(ch ssh.Channel, inReqs <-chan *ssh.Request, releaseSlot func()) {
	defer func() {
		releaseSlot()
		_ = ch.Close()
	}()

	idleTimer := time.NewTimer(bc.srv.idleChannelTimeout)
	defer idleTimer.Stop()

	for {
		var req *ssh.Request
		var ok bool
		select {
		case <-idleTimer.C:
			bc.srv.log.Warn("ssh_channel_idle_timeout",
				"session", bc.sessionID,
				"box", bc.box,
				"account", bc.account,
			)
			return
		case <-bc.ctx.Done():
			return
		case req, ok = <-inReqs:
			if !ok {
				return
			}
		}

		switch req.Type {
		case "exec":
			var payload struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil || strings.TrimSpace(payload.Command) == "" {
				replyRequest(req, false)
				continue
			}
			idleTimer.Stop()
			authRes, err := bc.checkGrant("exec", true)
			if err != nil {
				bc.srv.log.Warn("ssh_exec_denied", bc.channelAuditFields("", "exec", payload.Command)...)
				replyRequest(req, true)
				msg, ended := authFailureStderr(err, sshBoxPair(bc.box, bc.account, "exec"))
				finishChannelError(ch, msg)
				if ended {
					bc.closeAll()
				}
				return
			}
			bc.watchGrant(authRes, "exec")

			bc.proxyToUpstream(ch, req, inReqs, authRes.GrantID, "exec", payload.Command, releaseSlot)
			return

		default:
			// Refuse shell, pty-req, subsystem (including sftp), env, agent forwarding, X11, window-change, etc.
			bc.logWarn("ssh_request_refused",
				"session", bc.sessionID,
				"box", bc.box,
				"account", bc.account,
				"type", logSSHRequestType(req.Type),
			)
			replyRequest(req, false)
		}
	}
}

func handleExecChannelRequests(inReqs <-chan *ssh.Request, bc *boxConn, upCh ssh.Channel) {
	for req := range inReqs {
		if sshwire.ValidControl(req.Type, req.Payload, len(bc.pty) != 0) {
			_, err := upCh.SendRequest(req.Type, false, req.Payload)
			replyRequest(req, err == nil)
			continue
		}
		bc.logWarn("ssh_request_refused",
			"session", bc.sessionID,
			"box", bc.box,
			"account", bc.account,
			"type", logSSHRequestType(req.Type),
		)
		replyRequest(req, false)
	}
}

func replyRequest(req *ssh.Request, ok bool) {
	if req != nil && req.WantReply {
		_ = req.Reply(ok, nil)
	}
}

// boxConnection is an SSH transport with one reference per channel setup
// or exec using it. boxConn.mu protects users and the cache.
type boxConnection struct {
	*ssh.Client
	credentials sshpolicy.BoxCredentials
	users       int
}

func (up *boxConnection) matches(creds *sshpolicy.BoxCredentials) bool {
	return up.credentials.Addr == creds.Addr &&
		up.credentials.Account == creds.Account &&
		up.credentials.HostKey == creds.HostKey &&
		up.credentials.PrivateKey.Equal(creds.PrivateKey)
}

// getUpstream acquires a reference that the caller releases after the session.
func (bc *boxConn) getUpstream() (*boxConnection, error) {
	bc.dialMu.Lock()
	defer bc.dialMu.Unlock()

	creds, err := bc.srv.svc.BoxCredentials(bc.box, bc.account)
	if err != nil {
		return nil, err
	}

	bc.mu.Lock()
	if bc.closed {
		bc.mu.Unlock()
		return nil, net.ErrClosed
	}
	if up := bc.upstream; up != nil && up.matches(creds) {
		up.users++
		bc.mu.Unlock()
		return up, nil
	}
	// A credential change invalidates both the cached connection and any
	// older connections draining channels admitted with those credentials.
	bc.upstream = nil
	var stale []*boxConnection
	for up := range bc.upstreams {
		if !up.matches(creds) {
			delete(bc.upstreams, up)
			stale = append(stale, up)
		}
	}
	bc.mu.Unlock()
	for _, up := range stale {
		_ = up.Close()
	}

	client, err := bc.dialUpstream(creds)
	if err != nil {
		return nil, err
	}
	up := &boxConnection{Client: client, credentials: *creds, users: 1}
	bc.mu.Lock()
	if bc.closed {
		bc.mu.Unlock()
		_ = up.Close()
		return nil, net.ErrClosed
	}
	if bc.upstreams == nil {
		bc.upstreams = make(map[*boxConnection]struct{})
	}
	bc.upstreams[up] = struct{}{}
	bc.upstream = up
	bc.mu.Unlock()
	return up, nil
}

// retireUpstream stops sharing up with new sessions. Its last user closes it.
func (bc *boxConn) retireUpstream(up *boxConnection) {
	bc.mu.Lock()
	if bc.upstream == up {
		bc.upstream = nil
	}
	bc.mu.Unlock()
}

func (bc *boxConn) releaseUpstream(up *boxConnection) {
	bc.mu.Lock()
	up.users--
	_, tracked := bc.upstreams[up]
	closeNow := tracked && up.users == 0 && bc.upstream != up
	if closeNow {
		delete(bc.upstreams, up)
	}
	bc.mu.Unlock()
	if closeNow {
		_ = up.Close()
	}
}

// resetUpstream closes a broken transport, including its active sessions.
func (bc *boxConn) resetUpstream(up *boxConnection) {
	bc.mu.Lock()
	if bc.upstream == up {
		bc.upstream = nil
	}
	_, tracked := bc.upstreams[up]
	delete(bc.upstreams, up)
	bc.mu.Unlock()
	if tracked {
		_ = up.Close()
	}
}

func (bc *boxConn) dialUpstream(creds *sshpolicy.BoxCredentials) (*ssh.Client, error) {
	pinnedKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(creds.HostKey)))
	if err != nil {
		return nil, NewUpstreamConnectError(ConnectStageOther, errors.New("invalid pinned upstream host key"))
	}

	acctSigner, err := ssh.ParsePrivateKey([]byte(creds.PrivateKey.Reveal()))
	if err != nil {
		return nil, NewUpstreamConnectError(ConnectStageOther, errors.New("invalid upstream account private key"))
	}

	var tcpConn net.Conn
	if bc.srv.dialContext != nil {
		tcpConn, err = bc.srv.dialContext(bc.ctx, "tcp", creds.Addr)
	} else {
		dialer := &net.Dialer{Timeout: bc.srv.dialTimeout}
		tcpConn, err = dialer.DialContext(bc.ctx, "tcp", creds.Addr)
	}
	if err != nil {
		return nil, NewUpstreamConnectError(ConnectStageDial, fmt.Errorf("dial upstream tcp: %w", err))
	}

	var (
		hostKeyMismatch atomic.Bool
		authAttempted   atomic.Bool
	)
	fixedHostKey := ssh.FixedHostKey(pinnedKey)
	clientCfg := &ssh.ClientConfig{
		Config: ssh.Config{
			KeyExchanges: []string{ssh.KeyExchangeMLKEM768X25519},
		},
		User: creds.Account,
		Auth: []ssh.AuthMethod{ssh.PublicKeys(acctSigner)},
		AuthCallback: func(_ *ssh.ClientAuthContext) (ssh.AuthMethod, error) {
			authAttempted.Store(true)
			return nil, nil
		},
		HostKeyCallback: func(hostname string, remote net.Addr, key ssh.PublicKey) error {
			err := fixedHostKey(hostname, remote, key)
			if err != nil {
				hostKeyMismatch.Store(true)
			}
			return err
		},
		HostKeyAlgorithms: hostKeyAlgosFor(pinnedKey),
		Timeout:           bc.srv.dialTimeout,
	}

	stopDialCancel := context.AfterFunc(bc.ctx, func() { _ = tcpConn.Close() })
	_ = tcpConn.SetDeadline(time.Now().Add(bc.srv.dialTimeout))
	c, chans, reqs, err := ssh.NewClientConn(tcpConn, creds.Addr, clientCfg)
	stopDialCancel()
	if err != nil {
		stage := HandshakeStage(HandshakeFailure{
			Err:               err,
			HostKeyAlgorithms: clientCfg.HostKeyAlgorithms,
			HostKeyRejected:   hostKeyMismatch.Load(),
			AuthAttempted:     authAttempted.Load(),
		})
		_ = tcpConn.Close()
		return nil, NewUpstreamConnectError(stage, fmt.Errorf("upstream ssh handshake: %w", err))
	}
	_ = tcpConn.SetDeadline(time.Time{})

	if recorder, ok := bc.srv.svc.(interface{ RecordCredentialUse(string) }); ok {
		recorder.RecordCredentialUse("box:" + bc.box + ":" + bc.account)
	}
	return ssh.NewClient(c, chans, reqs), nil
}

func hostKeyAlgosFor(pub ssh.PublicKey) []string {
	if pub.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{pub.Type()}
}

type boxExecStart struct {
	ch       ssh.Channel
	requests <-chan *ssh.Request
	accepted bool
	stage    UpstreamConnectStage
	err      error
}

// startBoxExec gives the channel open and exec reply one setup deadline.
// It hands off an open channel before sending exec so a reply timeout can
// also close that channel.
func (bc *boxConn) startBoxExec(up *boxConnection, mode, command string) boxExecStart {
	ctx, cancel := context.WithTimeout(bc.ctx, bc.srv.dialTimeout)
	defer cancel()
	opened := make(chan boxExecStart)
	started := make(chan boxExecStart, 1)
	bc.wg.Go(func() {
		res := boxExecStart{stage: ConnectStageOpenChannel, err: ctx.Err()}
		if res.err == nil {
			res.ch, res.requests, res.err = up.OpenChannel("session", nil)
		}
		select {
		case opened <- res:
		case <-ctx.Done():
			bc.discardBoxExec(up, res)
			return
		}
		if res.err != nil {
			return
		}

		res.stage = ConnectStageExecReply
		if res.err = ctx.Err(); res.err == nil {
			if len(bc.pty) != 0 {
				res.accepted, res.err = res.ch.SendRequest("pty-req", true, bc.pty)
				if res.err != nil || !res.accepted {
					started <- res
					return
				}
			}
			var reqType string
			var payload []byte
			switch mode {
			case "exec":
				reqType = "exec"
				payload = ssh.Marshal(struct{ Command string }{command})
			case "shell":
				reqType = "shell"
			case "sftp":
				reqType = "subsystem"
				payload = ssh.Marshal(struct{ Name string }{"sftp"})
			default:
				res.err = sshwire.ErrProtocol
			}
			if res.err == nil {
				res.err = ctx.Err()
			}
			if res.err == nil {
				res.accepted, res.err = res.ch.SendRequest(reqType, true, payload)
			}
		}
		started <- res
	})

	var res boxExecStart
	select {
	case res = <-opened:
		if res.err != nil {
			return res
		}
	case <-ctx.Done():
		return boxExecStart{stage: ConnectStageOpenChannel, err: ctx.Err()}
	}
	select {
	case res := <-started:
		return res
	case <-ctx.Done():
		res.stage, res.err = ConnectStageExecReply, ctx.Err()
		return res
	}
}

func (bc *boxConn) discardBoxExec(up *boxConnection, res boxExecStart) {
	if res.ch != nil {
		go ssh.DiscardRequests(res.requests)
		bc.closeExecChannel(res.ch, func() { bc.resetUpstream(up) })
	}
}

func (bc *boxConn) openUpstreamExec(mode, command string) (*boxConnection, boxExecStart, error) {
	for attempt := 0; ; attempt++ {
		up, err := bc.getUpstream()
		if err != nil {
			return nil, boxExecStart{}, err
		}
		res := bc.startBoxExec(up, mode, command)
		if res.err == nil {
			return up, res, nil
		}

		// Retry only a failed channel open. Once the exec request may
		// have reached the box, repeating it could run the command twice.
		// A channel refusal such as MaxSessions leaves the transport usable.
		var openErr *ssh.OpenChannelError
		timedOut := errors.Is(res.err, context.DeadlineExceeded)
		retryOpen := res.stage == ConnectStageOpenChannel && !errors.As(res.err, &openErr)
		switch {
		case timedOut || res.stage == ConnectStageExecReply:
			bc.retireUpstream(up)
		case retryOpen:
			bc.resetUpstream(up)
		}
		if timedOut || bc.ctx.Err() != nil {
			bc.wg.Go(func() { bc.discardBoxExec(up, res) })
		} else {
			bc.discardBoxExec(up, res)
		}
		bc.releaseUpstream(up)
		if attempt == 1 || bc.ctx.Err() != nil || !retryOpen {
			return nil, boxExecStart{}, NewUpstreamConnectError(res.stage, fmt.Errorf("start upstream exec: %w", res.err))
		}
	}
}

// channelAuditFields records only the byte count of the original SSH exec
// payload. The entire command, including the program name, is caller-controlled.
func (bc *boxConn) channelAuditFields(grantID, mode, command string) []any {
	fields := []any{"session", bc.sessionID, "box", bc.box, "account", bc.account, "operation", mode}
	if grantID != "" {
		fields = append(fields, "grant", grantID)
	}
	if mode == "exec" {
		fields = append(fields, "command_bytes", len(command))
	}
	return appendClientAttr(bc.client, fields)
}

// failUpstream reports setup failures with exit 255 and a diagnostic tied
// to the audit by its log id. Losing the exec reply leaves the command's
// outcome unknown.
func (bc *boxConn) failUpstream(ch ssh.Channel, req *ssh.Request, grantID, mode, command string, connectErr *UpstreamConnectError) {
	fields := append(bc.channelAuditFields(grantID, mode, command), connectErr.LogFields()...)
	if connectErr.Stage == ConnectStageExecReply {
		fields = append(fields, "result", "unknown", "exit_status", int(sshwire.ExitTransportError))
	}
	bc.srv.log.Warn("ssh_upstream_failed", fields...)
	replyRequest(req, true)
	_, _ = io.WriteString(ch.Stderr(), boxConnectMessage(bc.box, bc.account, connectErr))
	_ = ch.CloseWrite()
	_, _ = sshwire.SendExitStatus(ch, sshwire.ExitTransportError)
}

func (bc *boxConn) proxyToUpstream(ch ssh.Channel, req *ssh.Request, inReqs <-chan *ssh.Request, grantID, mode, command string, releaseSlot func()) {
	upClient, started, err := bc.openUpstreamExec(mode, command)
	if err != nil {
		bc.failUpstream(ch, req, grantID, mode, command, AsUpstreamConnectError(err))
		return
	}
	defer bc.releaseUpstream(upClient)
	upCh, upReqs := started.ch, started.requests
	resetTransport := sync.OnceFunc(func() { bc.resetUpstream(upClient) })
	endUpstream := sync.OnceFunc(func() { bc.closeExecChannel(upCh, resetTransport) })
	defer endUpstream()

	if !started.accepted {
		// The box itself refused the command: refuse it in turn, as
		// the box would to a direct ssh.
		go ssh.DiscardRequests(upReqs)
		bc.srv.log.Warn("ssh_upstream_request_rejected", bc.channelAuditFields(grantID, mode, command)...)
		if req == nil {
			finishChannelError(ch, "Baxter: remote SSH server refused the session\n")
		} else {
			replyRequest(req, false)
		}
		return
	}

	if req == nil {
		if _, err := ch.SendRequest("started", false, nil); err != nil {
			return
		}
	} else {
		replyRequest(req, true)
	}

	// inReqs ends only when the client closes its channel, which tells
	// the proxy that the client is gone.
	clientClosed := make(chan struct{})
	bc.wg.Add(1)
	go func() {
		defer bc.wg.Done()
		defer close(clientClosed)
		handleExecChannelRequests(inReqs, bc, upCh)
	}()

	// Tear down the upstream session when the client closes its channel.
	// Stdin EOF is forwarded separately and does not end the session, so
	// without this a remote command that ignores EOF keeps running until the
	// whole connection closes.
	proxyDone := make(chan struct{})
	var closeWG sync.WaitGroup
	closeWG.Add(1)
	go func() {
		defer closeWG.Done()
		select {
		case <-clientClosed:
			endUpstream()
		case <-proxyDone:
		}
	}()
	defer func() {
		close(proxyDone)
		closeWG.Wait()
	}()

	stdin := StartUpstreamInput(upCh, ch, nil, &bc.wg)

	// Pipe stdout and stderr (upstream -> client), reading through
	// window-adjust errors (UpstreamOutput). If writing to the agent fails,
	// close the upstream session to release the other copy.
	var (
		outWG              sync.WaitGroup
		outClean, errClean atomic.Bool
		windowFailed       atomic.Bool
	)
	onWindowFailure := sync.OnceFunc(func() {
		windowFailed.Store(true)
		resetTransport()
	})
	copyOut := func(dst io.Writer, src io.Reader, clean *atomic.Bool) {
		defer outWG.Done()
		if _, err := io.Copy(dst, UpstreamOutput(src, onWindowFailure)); err != nil {
			endUpstream()
			return
		}
		clean.Store(true)
	}
	outWG.Add(2)
	go copyOut(ch, upCh, &outClean)
	go copyOut(ch.Stderr(), upCh.Stderr(), &errClean)

	// The box's exit status or signal (ExitRequests: exactly one, or none
	// is trusted).
	exit := NewExitRequests(upReqs)

	outWG.Wait()
	var reason RelayFailure
	switch {
	case !outClean.Load() || !errClean.Load():
		reason = RelayFailureOutputIncomplete
	case windowFailed.Load():
		reason = RelayFailureWindowFailed
	default:
		select {
		case <-exit.Known():
		case <-bc.ctx.Done():
		}
	}
	var res ExitResult
	switch {
	case bc.ctx.Err() != nil:
		reason = RelayFailureCancelled
	case reason != "":
	case !exit.Result().Valid():
		reason = RelayFailureNoExitStatus
	default:
		// The completion rule (rule 93, design.md "SSH box exec"): the
		// box reported its result and both streams ended; a keepalive
		// reply proves those ends were the box's own, not ones
		// x/crypto/ssh synthesized when the connection ended. The result
		// is read once the reply arrived, with every request the box
		// sent before it.
		var err error
		res, err = exit.ConfirmAndResult(bc.ctx, upClient, UpstreamKeepaliveTimeout)
		switch {
		case bc.ctx.Err() != nil:
			reason = RelayFailureCancelled
		case err != nil:
			reason = RelayFailureUnconfirmed
			// A stalled keepalive write can hold up the channel close.
			resetTransport()
		case !res.Valid():
			reason = RelayFailureNoExitStatus
		}
	}

	// Forward EOF and the exit request AFTER all stdout/stderr bytes have
	// been copied. A result Baxter cannot confirm is reported as
	// 255, as ssh reports a lost connection, with a message naming the
	// reason and the log id.
	reqType, payload := res.Type, res.Payload
	status := sshwire.ExitStatusNone
	if reason != "" {
		status = sshwire.AuditExitStatus(sshwire.ExitTransportError)
	} else if reqType == sshwire.ReqExitStatus {
		status = sshwire.AuditExitStatus(res.Status)
	}
	fields := append(bc.channelAuditFields(grantID, mode, command), "exit_status", int(status))
	var diagnostic string
	if reason != "" {
		logID := newLogID()
		fields = append(fields, "reason", string(reason), "log_id", logID)
		if reason != RelayFailureCancelled {
			diagnostic = boxIncompleteMessage(bc.box, reason, logID)
		}
		reqType, payload = sshwire.ReqExitStatus, sshwire.ExitStatusPayload(sshwire.ExitTransportError)
	}
	bc.srv.log.Info("ssh_box_channel", fields...)

	if diagnostic != "" {
		_, _ = io.WriteString(ch.Stderr(), diagnostic)
	}
	_ = ch.CloseWrite()
	if bc.ctx.Err() == nil {
		_, _ = ch.SendRequest(string(reqType), false, payload)
	}
	writesDone := stdin.Stop()
	// Release the slot before the client observes the channel close.
	releaseSlot()
	_ = ch.Close()
	cleanup, cancel := context.WithTimeout(bc.ctx, upstreamCloseTimeout)
	defer cancel()
	endUpstream()
	// A box that never answers CLOSE may leave the writer waiting for
	// window. Stop opening sessions on that connection and let its
	// existing siblings finish.
	select {
	case <-writesDone:
	case <-cleanup.Done():
		select {
		case <-writesDone:
		default:
			bc.retireUpstream(upClient)
		}
	}
}

// Bound channel teardown independently from confirmation. A failed or
// stalled CLOSE write indicates that the transport cannot carry requests.
const upstreamCloseTimeout = 15 * time.Second

func (bc *boxConn) closeExecChannel(ch ssh.Channel, resetTransport func()) {
	ctx, cancel := context.WithTimeout(bc.ctx, upstreamCloseTimeout)
	defer cancel()

	done := make(chan error, 1)
	go func() { done <- ch.Close() }()
	select {
	case err := <-done:
		if err != nil && !errors.Is(err, io.EOF) {
			resetTransport()
		}
	case <-ctx.Done():
		resetTransport()
		<-done
	}
}

// RelayFailure classifies why an SSH or Git relay could not confirm or deliver
// an upstream command result (reported as exit 255 and logged as "reason").
type RelayFailure string

const (
	RelayFailureOutputIncomplete RelayFailure = "output_incomplete"      // delivering output failed
	RelayFailureWindowFailed     RelayFailure = "upstream_window_failed" // an SSH window adjustment failed
	RelayFailureNoExitStatus     RelayFailure = "no_exit_status"         // upstream sent no exit request, or contradictory ones
	RelayFailureUnconfirmed      RelayFailure = "upstream_unconfirmed"   // upstream did not answer the keepalive
	RelayFailureCancelled        RelayFailure = "cancelled"              // the grant, session or Baxter ended
)

// boxIncompleteMessage is the agent's stderr line when Baxter reports
// a box command's result as 255: what went wrong and the log id.
func boxIncompleteMessage(box string, reason RelayFailure, logID string) string {
	var what string
	switch reason {
	case RelayFailureOutputIncomplete:
		what = "the command's output could not be relayed in full"
	case RelayFailureWindowFailed:
		what = "the SSH connection failed while relaying the command's output"
	case RelayFailureNoExitStatus:
		what = "the box did not report one exit status for the command"
	default:
		what = "Baxter could not confirm the command's result with the box"
	}
	return "Baxter: box " + box + ": " + what + " (log " + logID + ")\n"
}
