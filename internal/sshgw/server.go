// Package sshgw implements the gateway's direct SSH server, SSH-to-box
// bastion, and commit-signing endpoint (§3a, §7, §8). It accepts only
// mlkem768x25519-sha256 key exchange and short-lived OpenSSH user certificates
// signed by the gateway's SSH CA, re-checks live sessions and grants at exec
// admission, closes connections when a session ends or a grant is revoked or
// expires, and permits only exec to configured boxes, `git@` exec channels, or
// the bounded `sign` exec command on `sign@`.
package sshgw

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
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
	"golang.org/x/net/netutil"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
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
}

// GitHandler serves authenticated git@ SSH exec requests.
type GitHandler interface {
	HandleExec(ctx context.Context, req GitExecRequest)
}

type closableConn interface {
	closeAll()
}

// Config configures the direct SSH listener, bastion, git, and signing server (§3a, §6.2, §7, §8).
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

// Server serves direct SSH connections for authorized box bastion channels
// (exec only), commit and tag signing (`sign@`, exec `sign` and `sign-tag`), and
// `git@` exec channels when a GitHandler is configured.
// Authority supplies the grant checks used by the SSH transport.
type Authority interface {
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

	mu                sync.Mutex
	closed            bool
	ln                net.Listener
	conns             map[closableConn]struct{}
	connsBySession    map[string]int
	activeChannels    int
	channelsBySession map[string]int
	channelsByConn    map[closableConn]int
	wg                sync.WaitGroup
}

// NewServer constructs a direct SSH server backed by svc.
func NewServer(cfg Config, svc Authority, log *auditlog.Logger) (*Server, error) {
	if svc == nil {
		return nil, errors.New("sshgw: credential service is required")
	}
	if log == nil {
		log = auditlog.New(nil, 200)
	}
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
		caPubKeyBytes:         caSigner.PublicKey().Marshal(),
		hostPublicKey:         hostSigner.PublicKey(),
		baseCtx:               baseCtx,
		cancelBase:            cancel,
		conns:                 make(map[closableConn]struct{}),
		connsBySession:        make(map[string]int),
		channelsBySession:     make(map[string]int),
		channelsByConn:        make(map[closableConn]int),
	}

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

// HostPublicKey returns the server's Ed25519 host public key.
func (s *Server) HostPublicKey() ssh.PublicKey {
	return s.hostPublicKey
}

// Serve accepts incoming TCP connections on ln until Close is called or ln
// returns a fatal accept error.
func (s *Server) Serve(ln net.Listener) error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return net.ErrClosed
	}
	if s.maxConnections > 0 {
		ln = netutil.LimitListener(ln, s.maxConnections)
	}
	s.ln = ln
	s.mu.Unlock()

	for {
		conn, err := ln.Accept()
		if err != nil {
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
			return nil
		}
		s.wg.Add(1)
		s.mu.Unlock()
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

// Close stops accepting new connections, closes all active connections, and
// waits for all connection goroutines to finish.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	active := make([]closableConn, 0, len(s.conns))
	for c := range s.conns {
		active = append(active, c)
	}
	s.mu.Unlock()

	s.cancelBase()
	var lnErr error
	if ln != nil {
		lnErr = ln.Close()
	}
	for _, c := range active {
		c.closeAll()
	}
	s.wg.Wait()
	return lnErr
}

// parseBastionUser parses `<box>+<account>` and refuses all other usernames,
// including `git` and `sign` which are reserved for later phases.
func parseBastionUser(user string) (box, account string, ok bool) {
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

	box, account, ok := parseBastionUser(user)
	if !ok {
		s.log.Warn("ssh_auth_rejected", "reason", auditlog.DenialCode("invalid_username"), auditlog.Unauthenticated())
		return nil, errors.New("username not permitted")
	}

	sessionID, err := s.verifySessionCert(pubKey)
	if err != nil {
		s.log.Warn("ssh_auth_rejected", "reason", auditlog.DenialCode("invalid_certificate"), auditlog.Unauthenticated())
		return nil, errors.New("invalid certificate")
	}

	if _, live := s.svc.SessionLive(sessionID); !live {
		s.log.Warn("ssh_auth_rejected", "session", sessionID, "reason", auditlog.DenialCode("session_not_live"))
		return nil, errors.New("session is not live")
	}

	if _, err := s.svc.BoxCredentials(box, account); err != nil {
		s.log.Warn("ssh_auth_rejected", "session", sessionID, "reason", auditlog.DenialCode("unknown_box_or_account"))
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

type bastionConn struct {
	srv       *Server
	sconn     *ssh.ServerConn
	sessionID string
	client    string
	mode      string
	box       string
	account   string
	sessDone  <-chan struct{}

	ctx    context.Context
	cancel context.CancelFunc

	dialMu sync.Mutex

	mu             sync.Mutex
	closed         bool
	upstream       *ssh.Client
	upstreamConfig sshpolicy.BoxCredentials
	watched        map[string]struct{}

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

func (bc *bastionConn) closeAll() {
	bc.mu.Lock()
	if bc.closed {
		bc.mu.Unlock()
		return
	}
	bc.closed = true
	up := bc.upstream
	bc.upstream = nil
	bc.upstreamConfig = sshpolicy.BoxCredentials{}
	bc.mu.Unlock()

	// Close the agent's connection first. Closing the box connection or
	// cancelling first lets the relay close the agent's session channel
	// over a connection that is still open, which an SSH client reads as
	// the command ending; OpenSSH then exits 255 silently instead of
	// reporting "Connection to <host> closed by remote host.".
	_ = bc.sconn.Close()
	bc.cancel()
	if up != nil {
		_ = up.Close()
	}
}

func (bc *bastionConn) watchGrant(authRes *credservice.AuthorizationResult, mode string) {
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
func (bc *bastionConn) watchSignGrant(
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

func (bc *bastionConn) checkGrant(mode string, use bool) (*credservice.AuthorizationResult, error) {
	return bc.checkGrantCtx(bc.ctx, mode, use)
}

func (bc *bastionConn) checkGrantCtx(parentCtx context.Context, mode string, use bool) (*credservice.AuthorizationResult, error) {
	ctx, cancel := context.WithTimeout(parentCtx, bc.srv.handshakeTimeout)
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
	// Closing the transport ends existing channels and prevents new ones
	// from using an expired certificate in any connection mode.
	certTimer := time.AfterFunc(remaining, func() { _ = sconn.Close() })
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
		s.handleGitConn(sconn, chans, reqs, sessionID, client)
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
	bc := &bastionConn{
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

func (bc *bastionConn) handleSessionChannel(ch ssh.Channel, inReqs <-chan *ssh.Request, releaseSlot func()) {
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

func handleExecChannelRequests(inReqs <-chan *ssh.Request, bc *bastionConn, upCh ssh.Channel) {
	for req := range inReqs {
		// Forward OpenSSH end-of-write notification so remote producers exit
		// promptly when the client's local stdout pipe closes.
		if req.Type == "eow@openssh.com" && len(req.Payload) == 0 {
			_, _ = upCh.SendRequest("eow@openssh.com", false, nil)
			replyRequest(req, true)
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
	if req.WantReply {
		_ = req.Reply(ok, nil)
	}
}

func (bc *bastionConn) getUpstream() (*ssh.Client, error) {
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
	previous := bc.upstream
	if previous != nil &&
		bc.upstreamConfig.Addr == creds.Addr &&
		bc.upstreamConfig.Account == creds.Account &&
		bc.upstreamConfig.HostKey == creds.HostKey &&
		bc.upstreamConfig.PrivateKey.Equal(creds.PrivateKey) {
		bc.mu.Unlock()
		return previous, nil
	}
	bc.upstream = nil
	bc.upstreamConfig = sshpolicy.BoxCredentials{}
	bc.mu.Unlock()
	if previous != nil {
		_ = previous.Close()
	}

	up, err := bc.dialUpstream(creds)
	if err != nil {
		return nil, err
	}

	bc.mu.Lock()
	if bc.closed {
		bc.mu.Unlock()
		_ = up.Close()
		return nil, net.ErrClosed
	}
	bc.upstream = up
	bc.upstreamConfig = *creds
	bc.mu.Unlock()
	return up, nil
}

func (bc *bastionConn) resetUpstream(failed *ssh.Client) {
	bc.mu.Lock()
	if bc.upstream == failed {
		bc.upstream = nil
		bc.upstreamConfig = sshpolicy.BoxCredentials{}
	}
	bc.mu.Unlock()
	if failed != nil {
		_ = failed.Close()
	}
}

// UpstreamConnectStage classifies which phase of connecting to an upstream SSH
// server failed so audit logs record a fixed enum instead of raw x/crypto/ssh
// error text. Shared by bastion sessions and the stateless git relay.
type UpstreamConnectStage string

const (
	ConnectStageDial            UpstreamConnectStage = "dial"
	ConnectStageHandshake       UpstreamConnectStage = "handshake"
	ConnectStageHostKeyMismatch UpstreamConnectStage = "hostkey_mismatch"
	ConnectStageAuth            UpstreamConnectStage = "auth"
	ConnectStageOpenChannel     UpstreamConnectStage = "open_channel"
	ConnectStageEnv             UpstreamConnectStage = "env"
	ConnectStageExecRejected    UpstreamConnectStage = "exec_rejected"
	ConnectStageOther           UpstreamConnectStage = "other"
)

// AuditValue returns s if it is a known stage constant, else ConnectStageOther.
func (s UpstreamConnectStage) AuditValue() string {
	switch s {
	case ConnectStageDial,
		ConnectStageHandshake,
		ConnectStageHostKeyMismatch,
		ConnectStageAuth,
		ConnectStageOpenChannel,
		ConnectStageEnv,
		ConnectStageExecRejected,
		ConnectStageOther:
		return string(s)
	default:
		return string(ConnectStageOther)
	}
}

type upstreamConnectError struct {
	stage UpstreamConnectStage
	err   error
}

func (e *upstreamConnectError) Error() string { return e.err.Error() }
func (e *upstreamConnectError) Unwrap() error { return e.err }

func upstreamConnectStage(err error) UpstreamConnectStage {
	var ce *upstreamConnectError
	if errors.As(err, &ce) {
		return ce.stage
	}
	return ConnectStageOther
}

func (bc *bastionConn) dialUpstream(creds *sshpolicy.BoxCredentials) (*ssh.Client, error) {
	pinnedKey, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(creds.HostKey)))
	if err != nil {
		return nil, &upstreamConnectError{stage: ConnectStageOther, err: errors.New("invalid pinned upstream host key")}
	}

	acctSigner, err := ssh.ParsePrivateKey([]byte(creds.PrivateKey.Reveal()))
	if err != nil {
		return nil, &upstreamConnectError{stage: ConnectStageOther, err: errors.New("invalid upstream account private key")}
	}

	var tcpConn net.Conn
	if bc.srv.dialContext != nil {
		tcpConn, err = bc.srv.dialContext(bc.ctx, "tcp", creds.Addr)
	} else {
		dialer := &net.Dialer{Timeout: bc.srv.dialTimeout}
		tcpConn, err = dialer.DialContext(bc.ctx, "tcp", creds.Addr)
	}
	if err != nil {
		return nil, &upstreamConnectError{stage: ConnectStageDial, err: fmt.Errorf("dial upstream tcp: %w", err)}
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
		_ = tcpConn.Close()
		stage := ConnectStageHandshake
		if hostKeyMismatch.Load() {
			stage = ConnectStageHostKeyMismatch
		} else if authAttempted.Load() {
			stage = ConnectStageAuth
		}
		return nil, &upstreamConnectError{stage: stage, err: fmt.Errorf("upstream ssh handshake: %w", err)}
	}
	_ = tcpConn.SetDeadline(time.Time{})

	return ssh.NewClient(c, chans, reqs), nil
}

func hostKeyAlgosFor(pub ssh.PublicKey) []string {
	if pub.Type() == ssh.KeyAlgoRSA {
		return []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	return []string{pub.Type()}
}

func (bc *bastionConn) openUpstreamSession() (ssh.Channel, <-chan *ssh.Request, error) {
	up, err := bc.getUpstream()
	if err != nil {
		return nil, nil, err
	}
	upCh, upReqs, err := up.OpenChannel("session", nil)
	// The box refusing the channel (for example OpenSSH's MaxSessions) says
	// nothing about the shared upstream connection: refuse this session and
	// keep the connection and the sessions running on it. Only redial when
	// the connection itself failed.
	var openErr *ssh.OpenChannelError
	if err != nil && !errors.As(err, &openErr) && bc.ctx.Err() == nil {
		bc.resetUpstream(up)
		up, err = bc.getUpstream()
		if err != nil {
			return nil, nil, err
		}
		upCh, upReqs, err = up.OpenChannel("session", nil)
	}
	if err != nil {
		return nil, nil, &upstreamConnectError{stage: ConnectStageOpenChannel, err: err}
	}
	return upCh, upReqs, nil
}

// channelAuditFields records only the byte count of the original SSH exec
// payload. The entire command, including the program name, is caller-controlled.
func (bc *bastionConn) channelAuditFields(grantID, mode, command string) []any {
	fields := []any{"session", bc.sessionID, "box", bc.box, "account", bc.account, "operation", mode}
	if grantID != "" {
		fields = append(fields, "grant", grantID)
	}
	if mode == "exec" {
		fields = append(fields, "command_bytes", len(command))
	}
	return appendClientAttr(bc.client, fields)
}

func (bc *bastionConn) proxyToUpstream(ch ssh.Channel, req *ssh.Request, inReqs <-chan *ssh.Request, grantID, mode, command string, releaseSlot func()) {
	upCh, upReqs, err := bc.openUpstreamSession()
	if err != nil {
		fields := append(bc.channelAuditFields(grantID, mode, command), "stage", upstreamConnectStage(err).AuditValue())
		bc.srv.log.Warn("ssh_upstream_failed", fields...)
		replyRequest(req, false)
		return
	}
	defer upCh.Close()

	var ok bool
	switch mode {
	case "exec":
		ok, err = upCh.SendRequest("exec", true, ssh.Marshal(struct{ Command string }{Command: command}))
	default:
		replyRequest(req, false)
		return
	}
	if err != nil || !ok {
		go ssh.DiscardRequests(upReqs)
		bc.srv.log.Warn("ssh_upstream_request_rejected", bc.channelAuditFields(grantID, mode, command)...)
		replyRequest(req, false)
		return
	}

	replyRequest(req, true)

	// Forward eow@openssh.com and refuse all other channel requests while exec
	// runs. inReqs ends only when the client closes its channel, which tells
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
			_ = upCh.Close()
		case <-proxyDone:
		}
	}()
	defer func() {
		close(proxyDone)
		closeWG.Wait()
	}()

	// Pipe stdin (client -> upstream) in a separate goroutine; closing ch at
	// the end unblocks it cleanly if the upstream finishes before client EOF.
	var stdinWG sync.WaitGroup
	stdinWG.Add(1)
	go func() {
		defer stdinWG.Done()
		_, _ = io.Copy(upCh, ch)
		_ = upCh.CloseWrite()
	}()

	// Pipe stdout and stderr (upstream -> client) and capture exit status/signal.
	var outWG sync.WaitGroup
	outWG.Add(3)

	go func() {
		defer outWG.Done()
		_, _ = io.Copy(ch, upCh)
	}()

	go func() {
		defer outWG.Done()
		_, _ = io.Copy(ch.Stderr(), upCh.Stderr())
	}()

	var (
		exitMu      sync.Mutex
		exitStatus  = -1
		exitReqType string
		exitPayload []byte
	)
	go func() {
		defer outWG.Done()
		for upReq := range upReqs {
			switch upReq.Type {
			case "exit-status":
				if len(upReq.Payload) >= 4 {
					code := int(binary.BigEndian.Uint32(upReq.Payload[:4]))
					exitMu.Lock()
					exitStatus = code
					exitReqType = "exit-status"
					exitPayload = append([]byte(nil), upReq.Payload...)
					exitMu.Unlock()
				}
				replyRequest(upReq, true)
			case "exit-signal":
				exitMu.Lock()
				exitReqType = "exit-signal"
				exitPayload = append([]byte(nil), upReq.Payload...)
				exitMu.Unlock()
				replyRequest(upReq, true)
			default:
				replyRequest(upReq, false)
			}
		}
	}()

	outWG.Wait()

	// Forward EOF AFTER all stdout/stderr bytes have been copied.
	_ = ch.CloseWrite()
	exitMu.Lock()
	reqType := exitReqType
	payload := exitPayload
	status := exitStatus
	exitMu.Unlock()

	// Close the upstream channel and record the audit entry before telling the
	// client the channel has closed, and release the channel slot immediately
	// before SSH_MSG_CHANNEL_CLOSE so a client opening the next channel upon
	// completion never races against post-close logging or deferred cleanup.
	_ = upCh.Close()
	bc.srv.log.Info("ssh_bastion_channel", append(bc.channelAuditFields(grantID, mode, command), "exit_status", status)...)

	if reqType != "" {
		_, _ = ch.SendRequest(reqType, false, payload)
	}
	releaseSlot()
	_ = ch.Close()
	stdinWG.Wait()
}
