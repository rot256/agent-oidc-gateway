package sshgw

import (
	"context"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

type gitConn struct {
	srv       *Server
	sconn     *ssh.ServerConn
	sessionID string
	client    string
	sessDone  <-chan struct{}

	ctx    context.Context
	cancel context.CancelFunc

	closeOnce sync.Once
	wg        sync.WaitGroup
}

// closeAll closes the agent's connection, then cancels its git operations.
// Concurrent callers (session end, the client going away, Server.Close)
// all return only once both are done, so none of them can go on to cancel
// a parent context while the connection is still open.
func (gc *gitConn) closeAll() {
	gc.closeOnce.Do(func() {
		// Close the agent's connection before cancelling its git
		// operations, as bastionConn.closeAll does: a cancelled relay
		// would otherwise end the agent's session with an exit status
		// over the still-open connection, which git's SSH client takes
		// for the command ending instead of the connection being dropped.
		_ = gc.sconn.Close()
		gc.cancel()
	})
}

func (gc *gitConn) logWarn(event string, args ...any) {
	gc.srv.log.Warn(event, appendClientAttr(gc.client, args)...)
}

func (s *Server) handleGitConn(sconn *ssh.ServerConn, chans <-chan ssh.NewChannel, reqs <-chan *ssh.Request, sessionID, client string, expiry *certExpiry) {
	sessDone, live := s.svc.SessionLive(sessionID)
	if !live {
		_ = sconn.Close()
		return
	}

	connCtx, cancelConn := context.WithCancel(s.baseCtx)
	gc := &gitConn{
		srv:       s,
		sconn:     sconn,
		sessionID: sessionID,
		client:    client,
		sessDone:  sessDone,
		ctx:       connCtx,
		cancel:    cancelConn,
	}
	if ok, limited := s.registerConn(gc, sessionID); !ok {
		if limited {
			s.log.Warn("ssh_conn_limit_reached", "session", sessionID, "mode", connModeGit, "limit", s.maxConnsPerSession)
		}
		gc.closeAll()
		return
	}
	expiry.own(gc)
	defer func() {
		gc.closeAll()
		gc.wg.Wait()
		s.unregisterConn(gc, sessionID)
	}()

	// Close the SSH connection immediately when the session ends or is revoked.
	gc.wg.Add(1)
	go func() {
		defer gc.wg.Done()
		select {
		case <-gc.sessDone:
			gc.closeAll()
		case <-gc.ctx.Done():
		}
	}()

	// Cancel in-flight handlers if the client disconnects.
	gc.wg.Add(1)
	go func() {
		defer gc.wg.Done()
		_ = sconn.Wait()
		gc.closeAll()
	}()

	// Refuse all global requests (remote port forwarding tcpip-forward, etc.).
	gc.wg.Add(1)
	go func() {
		defer gc.wg.Done()
		for req := range reqs {
			gc.logWarn("ssh_global_request_refused",
				"session", gc.sessionID,
				"user", "git",
				"type", logSSHRequestType(req.Type),
			)
			replyRequest(req, false)
		}
	}()

	for newChannel := range chans {
		if newChannel.ChannelType() != "session" {
			gc.logWarn("ssh_channel_refused",
				"session", gc.sessionID,
				"user", "git",
				"type", logSSHChannelType(newChannel.ChannelType()),
			)
			_ = newChannel.Reject(ssh.Prohibited, "channel type not permitted")
			continue
		}

		// Re-check session liveness on every channel (§3a).
		if _, live := s.svc.SessionLive(gc.sessionID); !live {
			_ = newChannel.Reject(ssh.Prohibited, "session ended")
			gc.closeAll()
			return
		}

		if !s.tryAcquireChannel(gc, gc.sessionID) {
			gc.logWarn("ssh_channel_limit_reached",
				"session", gc.sessionID,
				"user", "git",
				"type", logSSHChannelType(newChannel.ChannelType()),
			)
			_ = newChannel.Reject(ssh.ResourceShortage, "channel limit reached")
			continue
		}

		ch, inReqs, err := newChannel.Accept()
		if err != nil {
			s.releaseChannel(gc, gc.sessionID)
			continue
		}
		var releaseOnce sync.Once
		releaseSlot := func() {
			releaseOnce.Do(func() { s.releaseChannel(gc, gc.sessionID) })
		}
		gc.wg.Add(1)
		go func(c ssh.Channel, r <-chan *ssh.Request) {
			defer gc.wg.Done()
			defer releaseSlot()
			gc.handleSessionChannel(c, r, releaseSlot)
		}(ch, inReqs)
	}
}

func (gc *gitConn) handleSessionChannel(ch ssh.Channel, inReqs <-chan *ssh.Request, releaseSlot func()) {
	defer func() {
		releaseSlot()
		_ = ch.Close()
	}()

	idleTimer := time.NewTimer(gc.srv.idleChannelTimeout)
	defer idleTimer.Stop()

	var gitProtocol string

	for {
		var req *ssh.Request
		var ok bool
		select {
		case <-idleTimer.C:
			gc.srv.log.Warn("ssh_channel_idle_timeout",
				"session", gc.sessionID,
				"user", "git",
			)
			return
		case <-gc.ctx.Done():
			return
		case req, ok = <-inReqs:
			if !ok {
				return
			}
		}

		switch req.Type {
		case "env":
			var payload struct {
				Name  string
				Value string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil || payload.Name != "GIT_PROTOCOL" || !validGitProtocol(payload.Value) {
				gc.logWarn("ssh_request_refused",
					"session", gc.sessionID,
					"user", "git",
					"type", logSSHRequestType(req.Type),
				)
				replyRequest(req, false)
				continue
			}
			gitProtocol = payload.Value
			replyRequest(req, true)

		case "exec":
			var payload struct {
				Command string
			}
			if err := ssh.Unmarshal(req.Payload, &payload); err != nil || strings.TrimSpace(payload.Command) == "" {
				replyRequest(req, false)
				return
			}
			idleTimer.Stop()

			// Refuse any further requests on this session channel while exec runs.
			gc.wg.Add(1)
			go func() {
				defer gc.wg.Done()
				for extra := range inReqs {
					gc.logWarn("ssh_request_refused",
						"session", gc.sessionID,
						"user", "git",
						"type", logSSHRequestType(extra.Type),
					)
					replyRequest(extra, false)
				}
			}()

			gc.srv.gitHandler.HandleExec(gc.ctx, GitExecRequest{
				SessionID:         gc.sessionID,
				Client:            gc.client,
				Command:           payload.Command,
				GitProtocol:       gitProtocol,
				Channel:           ch,
				Request:           req,
				Transport:         gc.sconn,
				ConnectionWorkers: &gc.wg,
			})
			return

		default:
			// Refuse shell, pty-req, subsystem (including sftp), agent/X11 forwarding, etc.
			gc.logWarn("ssh_request_refused",
				"session", gc.sessionID,
				"user", "git",
				"type", logSSHRequestType(req.Type),
			)
			replyRequest(req, false)
		}
	}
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
