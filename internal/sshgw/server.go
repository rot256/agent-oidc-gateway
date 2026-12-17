// Package sshgw relays authenticated QUIC sessions to configured SSH boxes and Git.
package sshgw

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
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

// GitExecRequest carries an authenticated Git operation on one QUIC connection.
type GitExecRequest struct {
	SessionID   string
	Client      string
	Command     string
	GitProtocol string
	Channel     ssh.Channel
	// Transport closes the agent connection, unblocking flow-controlled writes.
	Transport io.Closer
	// ConnectionWorkers owns forwarding that is still waiting for the
	// agent's QUIC stream to close after its Git operation has ended.
	ConnectionWorkers *sync.WaitGroup
}

// GitHandler serves authenticated Git operations.
type GitHandler interface {
	HandleExec(ctx context.Context, req GitExecRequest)
}

type Config struct {
	GitHandler         GitHandler
	Now                func() time.Time
	DialTimeout        time.Duration
	RecheckInterval    time.Duration
	MaxConnections     int
	MaxConnsPerSession int
}

// Authority admits enrolled agents and checks each box operation.
type Authority interface {
	OpenSSH(context.Context, *tls.ConnectionState, string) (*credservice.SSHSession, error)
	AuthorizeSession(context.Context, string, grants.Pair) (*credservice.AuthorizationResult, error)
	BoxCredentials(string, string) (*sshpolicy.BoxCredentials, error)
}

type Server struct {
	svc                                Authority
	gitHandler                         GitHandler
	log                                *auditlog.Logger
	now                                func() time.Time
	dialTimeout, recheckInterval       time.Duration
	maxConnections, maxConnsPerSession int
	dialContext                        func(context.Context, string, string) (net.Conn, error)

	baseCtx        context.Context
	cancelBase     context.CancelFunc
	mu             sync.Mutex
	closed         bool
	streams        int
	connsBySession map[string]int
	wg             sync.WaitGroup
}

func NewRelay(cfg Config, svc Authority, log *auditlog.Logger) (*Server, error) {
	if svc == nil {
		return nil, errors.New("sshgw: credential service is required")
	}
	if log == nil {
		log = auditlog.New(nil, 200)
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.DialTimeout <= 0 {
		cfg.DialTimeout = 15 * time.Second
	}
	if cfg.RecheckInterval <= 0 {
		cfg.RecheckInterval = time.Minute
	}
	if cfg.MaxConnections <= 0 {
		cfg.MaxConnections = 256
	}
	if cfg.MaxConnsPerSession <= 0 {
		cfg.MaxConnsPerSession = 16
	}
	ctx, cancel := context.WithCancel(context.Background())
	return &Server{
		svc:                svc,
		log:                log,
		gitHandler:         cfg.GitHandler,
		now:                cfg.Now,
		dialTimeout:        cfg.DialTimeout,
		recheckInterval:    cfg.RecheckInterval,
		maxConnections:     cfg.MaxConnections,
		maxConnsPerSession: cfg.MaxConnsPerSession,
		baseCtx:            ctx,
		cancelBase:         cancel,
		connsBySession:     make(map[string]int),
	}, nil
}

// Close prevents new operations and drops every agent transport, including
// connections still waiting for a start request. It waits for the relays.
func (s *Server) Close() error {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
	s.cancelBase()
	s.wg.Wait()
	return nil
}

func (s *Server) acquire(session string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.connsBySession[session] >= s.maxConnsPerSession {
		return false
	}
	s.connsBySession[session]++
	return true
}

func (s *Server) release(session string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.connsBySession[session] <= 1 {
		delete(s.connsBySession, session)
	} else {
		s.connsBySession[session]--
	}
}

type boxConn struct {
	srv                             *Server
	transport                       io.Closer
	ctx                             context.Context
	cancel                          context.CancelFunc
	closeOnce                       sync.Once
	wg                              sync.WaitGroup
	sessionID, client, box, account string
	pty                             []byte
}

// Closing the agent first prevents a cancellation during a Git or SSH
// operation from looking like normal command completion.
func (bc *boxConn) closeAll() {
	bc.closeOnce.Do(func() {
		_ = bc.transport.Close()
		bc.cancel()
	})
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

func (bc *boxConn) checkGrant(mode string, use bool) (*credservice.AuthorizationResult, error) {
	ctx, cancel := context.WithTimeout(bc.ctx, 15*time.Second)
	defer cancel()
	if !use {
		ctx = credservice.WithoutGrantActivity(ctx)
	}
	return bc.srv.svc.AuthorizeSession(ctx, bc.sessionID, sshBoxPair(bc.box, bc.account, mode))
}

// An idle connection must end with the grant. Periodic checks also cover
// policy reloads and refreshes without extending idle time.
func (bc *boxConn) watchGrant(grant *credservice.AuthorizationResult, mode string) {
	bc.wg.Go(func() {
		for {
			delay := bc.srv.recheckInterval
			if !grant.ExpiresAt.IsZero() {
				delay = min(delay, max(0, grant.ExpiresAt.Sub(bc.srv.now())))
			}
			timer := time.NewTimer(delay)
			select {
			case <-bc.ctx.Done():
				timer.Stop()
				return
			case <-grant.Done:
				timer.Stop()
				bc.closeAll()
				return
			case <-timer.C:
			}
			next, err := bc.checkGrant(mode, false)
			if err != nil || next.GrantID != grant.GrantID || (!next.ExpiresAt.IsZero() && !next.ExpiresAt.After(bc.srv.now())) {
				bc.closeAll()
				return
			}
			grant = next
		}
	})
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

// A QUIC session owns its upstream connection. Closing it bounds setup
// even when the box never acknowledges a channel open, PTY or command.
func (bc *boxConn) startBoxExec(up *ssh.Client, mode, command string) (ssh.Channel, <-chan *ssh.Request, bool, error) {
	ctx, cancel := context.WithTimeout(bc.ctx, bc.srv.dialTimeout)
	defer cancel()
	stop := context.AfterFunc(ctx, func() { _ = up.Close() })
	defer stop()
	ch, reqs, err := up.OpenChannel("session", nil)
	if err != nil {
		return nil, nil, false, NewUpstreamConnectError(ConnectStageOpenChannel, err)
	}
	send := func(kind string, payload []byte) (bool, error) {
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return ch.SendRequest(kind, true, payload)
	}
	accepted := true
	if len(bc.pty) != 0 {
		accepted, err = send("pty-req", bc.pty)
	}
	if err == nil && accepted {
		switch mode {
		case "exec":
			accepted, err = send("exec", ssh.Marshal(struct{ Command string }{command}))
		case "shell":
			accepted, err = send("shell", nil)
		case "sftp":
			accepted, err = send("subsystem", ssh.Marshal(struct{ Name string }{"sftp"}))
		default:
			err = sshwire.ErrProtocol
		}
	}
	if err != nil {
		return nil, nil, false, NewUpstreamConnectError(ConnectStageExecReply, err)
	}
	return ch, reqs, accepted, nil
}

func appendClientAttr(client string, args []any) []any {
	if client == "" {
		return args
	}
	out := make([]any, 0, len(args)+2)
	out = append(out, args...)
	return append(out, "client", client)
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
func (bc *boxConn) failUpstream(ch ssh.Channel, grantID, mode, command string, connectErr *UpstreamConnectError) {
	fields := append(bc.channelAuditFields(grantID, mode, command), connectErr.LogFields()...)
	if connectErr.Stage == ConnectStageExecReply {
		fields = append(fields, "result", "unknown", "exit_status", int(sshwire.ExitTransportError))
	}
	bc.srv.log.Warn("ssh_upstream_failed", fields...)
	_, _ = io.WriteString(ch.Stderr(), boxConnectMessage(bc.box, bc.account, connectErr))
	_ = ch.CloseWrite()
	_, _ = sshwire.SendExitStatus(ch, sshwire.ExitTransportError)
}

func (bc *boxConn) proxyToUpstream(ch ssh.Channel, grantID, mode, command string, started func(ssh.Channel) error) {
	creds, err := bc.srv.svc.BoxCredentials(bc.box, bc.account)
	if err != nil {
		bc.failUpstream(ch, grantID, mode, command, AsUpstreamConnectError(err))
		return
	}
	upClient, err := bc.dialUpstream(creds)
	if err != nil {
		bc.failUpstream(ch, grantID, mode, command, AsUpstreamConnectError(err))
		return
	}
	resetTransport := sync.OnceFunc(func() { _ = upClient.Close() })
	defer resetTransport()
	stop := context.AfterFunc(bc.ctx, resetTransport)
	defer stop()

	upCh, upReqs, accepted, err := bc.startBoxExec(upClient, mode, command)
	if err != nil {
		bc.failUpstream(ch, grantID, mode, command, AsUpstreamConnectError(err))
		return
	}
	if !accepted {
		bc.srv.log.Warn("ssh_upstream_request_rejected", bc.channelAuditFields(grantID, mode, command)...)
		finishChannelError(ch, "Baxter: remote SSH server refused the session\n")
		return
	}
	if err := started(upCh); err != nil {
		return
	}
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
			resetTransport()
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
		// The box reported its result and both streams ended. A keepalive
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
	stdin.Stop()
	_ = ch.Close()
	// A blocked channel close cannot hold a completed request indefinitely.
	closeTimer := time.AfterFunc(15*time.Second, resetTransport)
	_ = upCh.Close()
	closeTimer.Stop()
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
