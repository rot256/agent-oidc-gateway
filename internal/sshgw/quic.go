package sshgw

import (
	"context"
	"errors"
	"strings"
	"sync"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/gwcompat"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
)

// streamTransport aborts both directions, including stalled data writes.
// Clean completion uses ServerChannel.Drain before closing the connection.
type streamTransport struct{ conn *quic.Conn }

func (t streamTransport) Close() error { return t.conn.CloseWithError(1, "session ended") }

func validOpen(r sshwire.Open) bool {
	if len(r.Version) > 128 || strings.IndexByte(r.Command, 0) >= 0 {
		return false
	}
	if r.Operation == "git" {
		return r.Box == "" && r.Account == "" && len(r.PTY) == 0 && r.Command != "" && (r.GitProtocol == "" || validGitProtocol(r.GitProtocol))
	}
	if !sshpolicy.ValidBoxName(r.Box) || !sshpolicy.ValidAccountName(r.Account) || r.GitProtocol != "" {
		return false
	}
	if len(r.PTY) != 0 && !sshwire.ValidPTY(r.PTY) {
		return false
	}
	switch r.Operation {
	case "exec":
		return strings.TrimSpace(r.Command) != ""
	case "shell":
		return r.Command == ""
	case "sftp":
		return r.Command == "" && len(r.PTY) == 0
	default:
		return false
	}
}

// ServeQUIC handles one baxter-ssh/1 operation. Validate the entire start
// request before resolving a box or consulting any credential provider.
func (s *Server) ServeQUIC(conn *quic.Conn) {
	s.mu.Lock()
	if s.closed || s.streams >= s.maxConnections {
		s.mu.Unlock()
		_ = conn.CloseWithError(1, "SSH unavailable")
		return
	}
	s.streams++
	s.wg.Add(1)
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.streams--
		s.mu.Unlock()
		s.wg.Done()
	}()
	transport := streamTransport{conn}
	defer transport.Close()
	stopShutdown := context.AfterFunc(s.baseCtx, func() { _ = transport.Close() })
	defer stopShutdown()
	ch, open, err := sshwire.Accept(conn.Context(), conn)
	if err != nil {
		return
	}
	fail := func(msg string) {
		finishChannelError(ch, "Baxter: "+msg+"\n")
		ch.Drain(s.baseCtx)
	}
	if !validOpen(open) {
		fail("invalid SSH session")
		return
	}
	state := conn.ConnectionState().TLS
	session, err := s.svc.OpenSSH(conn.Context(), &state, open.Version)
	if err != nil {
		if errors.Is(err, gwcompat.ErrUpgradeRequired) {
			fail("upgrade bx to " + gwcompat.Minimum + " or later")
		} else {
			fail("could not open an enrolled session")
		}
		return
	}
	defer session.Close()
	ctx, cancel := context.WithCancel(session.Context)
	bc := &boxConn{srv: s, transport: transport, sessionID: session.SessionID, client: session.Client,
		box: open.Box, account: open.Account, pty: open.PTY, mode: connModeBox, ctx: ctx, cancel: cancel,
		sessDone: session.Context.Done(), watched: make(map[string]struct{}), upstreams: make(map[*boxConnection]struct{})}
	if open.Operation == "git" {
		bc.mode = connModeGit
	}
	defer func() { bc.closeAll(); bc.wg.Wait() }()
	stop := context.AfterFunc(session.Context, bc.closeAll)
	defer stop()
	if ok, _ := s.registerConn(bc, session.SessionID); !ok {
		fail("SSH connection limit reached")
		return
	}
	defer s.unregisterConn(bc, session.SessionID)
	if !s.tryAcquireChannel(bc, session.SessionID) {
		fail("SSH channel limit reached")
		return
	}
	release := sync.OnceFunc(func() { s.releaseChannel(bc, session.SessionID) })
	defer release()
	if ctx.Err() != nil {
		return
	}
	if open.Operation == "git" {
		if s.gitHandler == nil {
			fail("Git is unavailable")
			return
		}
		s.gitHandler.HandleExec(ctx, GitExecRequest{SessionID: session.SessionID, Client: session.Client,
			Command: open.Command, GitProtocol: open.GitProtocol, Channel: ch, Transport: transport, ConnectionWorkers: &bc.wg})
	} else {
		bc.serveBox(ch, open, release)
	}
	ch.Drain(ctx)
}

func (bc *boxConn) serveBox(ch *sshwire.ServerChannel, open sshwire.Open, release func()) {
	mode := open.Operation
	if mode == "shell" {
		mode = "exec"
	}
	auth, err := bc.checkGrant(mode, true)
	if err != nil {
		bc.srv.log.Warn("ssh_channel_denied", bc.channelAuditFields("", open.Operation, open.Command)...)
		msg, _ := authFailureStderr(err, sshBoxPair(bc.box, bc.account, mode))
		finishChannelError(ch, msg)
		return
	}
	bc.watchGrant(auth, mode)
	control := make(chan *ssh.Request)
	bc.wg.Go(func() {
		defer close(control)
		for {
			msg, err := ch.Next()
			if err != nil || !sshwire.ValidControl(msg.Type, msg.Payload, len(bc.pty) != 0) {
				bc.closeAll()
				return
			}
			select {
			case control <- &ssh.Request{Type: msg.Type, Payload: msg.Payload}:
			case <-bc.ctx.Done():
				return
			}
		}
	})
	bc.proxyToUpstream(ch, nil, control, auth.GrantID, open.Operation, open.Command, release)
}
