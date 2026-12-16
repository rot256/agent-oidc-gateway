package sshgw

import (
	"context"
	"errors"
	"io"
	"strings"

	"github.com/quic-go/quic-go"
	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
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
			s.log.Warn("ssh_auth_rejected", "reason", "upgrade_required")
			fail("upgrade bx to " + gwcompat.Minimum + " or later")
		} else {
			s.log.Warn("ssh_auth_rejected", "reason", "session_not_live")
			fail("could not open an enrolled session")
		}
		return
	}
	defer session.Close()
	if !s.acquire(session.SessionID) {
		s.log.Warn("ssh_conn_limit_reached", "client", session.Client, "session", session.SessionID)
		fail("SSH connection limit reached")
		return
	}
	defer s.release(session.SessionID)
	ctx, cancel := context.WithCancel(session.Context)
	bc := &boxConn{
		srv: s, transport: transport,
		sessionID: session.SessionID, client: session.Client,
		box: open.Box, account: open.Account, pty: open.PTY,
		ctx: ctx, cancel: cancel,
	}
	defer bc.wg.Wait()
	defer bc.closeAll()
	stop := context.AfterFunc(session.Context, bc.closeAll)
	defer stop()
	if ctx.Err() != nil {
		return
	}
	if open.Operation == "git" {
		if s.gitHandler == nil {
			fail("Git is unavailable")
			return
		}
		s.gitHandler.HandleExec(ctx, GitExecRequest{
			SessionID: session.SessionID, Client: session.Client,
			Command: open.Command, GitProtocol: open.GitProtocol,
			Channel: ch, Transport: transport, ConnectionWorkers: &bc.wg,
		})
	} else {
		bc.serveBox(ch, open)
	}
	ch.Drain(ctx)
}

func (bc *boxConn) serveBox(ch *sshwire.ServerChannel, open sshwire.Open) {
	mode := open.Operation
	if mode == "shell" {
		mode = "exec"
	}
	auth, err := bc.checkGrant(mode, true)
	if err != nil {
		bc.srv.log.Warn("ssh_channel_denied", bc.channelAuditFields("", open.Operation, open.Command)...)
		msg := authFailureStderr(err, sshBoxPair(bc.box, bc.account, mode))
		finishChannelError(ch, msg)
		return
	}
	bc.watchGrant(auth, mode)
	bc.proxyToUpstream(ch, auth.GrantID, open.Operation, open.Command, func(up ssh.Channel) error {
		if _, err := ch.SendRequest("started", false, nil); err != nil {
			return err
		}
		bc.wg.Go(func() {
			for {
				msg, err := ch.Next()
				if err != nil || !sshwire.ValidControl(msg.Type, msg.Payload, len(bc.pty) != 0) {
					bc.closeAll()
					return
				}
				if _, err = up.SendRequest(msg.Type, false, msg.Payload); err != nil {
					return
				}
			}
		})
		return nil
	})
}

func validGitProtocol(v string) bool {
	if v == "" || len(v) > 128 {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '=' || c == ':' || c == '_' || c == '.' || c == '-' || c == ',' {
			continue
		}
		return false
	}
	return true
}

// missingGrantStderr formats the refusal for pair, with the policy advice
// err carries when it is a MissingGrantError for that pair.
func missingGrantStderr(pair grants.Pair, err error) string {
	var advice credservice.PairAdvice
	var missing *credservice.MissingGrantError
	if errors.As(err, &missing) && missing.Pair == pair {
		advice = missing.AdviceFor(0)
	}
	return credservice.MissingGrantMessage(pair, advice) + "\n"
}

func authFailureStderr(err error, pair grants.Pair) string {
	var missing *credservice.MissingGrantError
	var autoRL *credservice.AutoDecideRateLimitError
	switch {
	case errors.Is(err, credservice.ErrInvalidSession), errors.Is(err, credservice.ErrClosed):
		return "Baxter: session ended\n"
	case errors.As(err, &autoRL):
		return "Baxter: " + autoRL.Error() + "\n"
	case errors.Is(err, credservice.ErrStandingLimit):
		return "Baxter: standing access limit reached: every standing access record of this identity is in use; retry when one of its operations or bearers ends\n"
	case errors.Is(err, credservice.ErrActiveIdentityLimit):
		return "Baxter: this client has too many active identities; release unused access and retry\n"
	case errors.Is(err, credservice.ErrConfigChanged):
		return "Baxter: configuration changed; retry\n"
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "Baxter: access check interrupted; retry\n"
	case errors.As(err, &missing), errors.Is(err, credservice.ErrAccessDenied):
		return missingGrantStderr(pair, err)
	default:
		return "Baxter: could not check access; retry\n"
	}
}

func finishChannelError(ch ssh.Channel, stderrMsg string) {
	_, _ = io.WriteString(ch.Stderr(), stderrMsg)
	_ = ch.CloseWrite()
	_, _ = sshwire.SendExitStatus(ch, sshwire.ExitError)
}
