package sshgw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/credservice"
	"github.com/rot256/agent-oidc-gateway/internal/grants"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
	"github.com/rot256/agent-oidc-gateway/internal/termtext"
)

const (
	signExecCommand    = "sign"
	signTagExecCommand = "sign-tag"
)

func signCommitPair() grants.Pair {
	return grants.Pair{
		Permission: sshpolicy.PermSignCommit,
		Target:     grants.Target{Kind: grants.TargetNone},
	}
}

func signTagPair() grants.Pair {
	return grants.Pair{
		Permission: sshpolicy.PermSignTag,
		Target:     grants.Target{Kind: grants.TargetNone},
	}
}

func signCommandPair(cmd string) (grants.Pair, bool) {
	switch cmd {
	case signExecCommand:
		return signCommitPair(), true
	case signTagExecCommand:
		return signTagPair(), true
	default:
		return grants.Pair{}, false
	}
}

func (s *Server) authorizeSign(ctx context.Context, sessionID string, pair grants.Pair) (*credservice.AuthorizationResult, error) {
	if s.svc.SigningPublicKey() == "" {
		return nil, sshpolicy.ErrSigningNotConfigured
	}
	return s.svc.AuthorizeSession(ctx, sessionID, pair)
}

func (s *Server) authenticateSignUser(pubKey ssh.PublicKey) (*ssh.Permissions, error) {
	sessionID, err := s.verifySessionCert(pubKey)
	if err != nil {
		s.log.Warn("ssh_auth_rejected", "reason", "invalid_certificate", "user", "sign", auditlog.Unauthenticated())
		return nil, errors.New("invalid certificate")
	}

	if _, live := s.svc.SessionLive(sessionID); !live {
		s.log.Warn("ssh_auth_rejected", "session", sessionID, "reason", "session_not_live", "user", "sign")
		return nil, errors.New("session is not live")
	}

	if s.svc.SigningPublicKey() == "" {
		s.log.Warn("ssh_auth_rejected", "session", sessionID, "reason", "signing_not_configured", "user", "sign")
		return nil, errors.New("commit signing is not configured")
	}

	return &ssh.Permissions{
		Extensions: map[string]string{
			extSessionID: sessionID,
			extClient:    s.sessionClient(sessionID),
			extMode:      connModeSign,
		},
	}, nil
}

func (bc *boxConn) handleSignChannel(ch ssh.Channel, inReqs <-chan *ssh.Request, releaseSlot func()) {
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
				"mode", connModeSign,
			)
			return
		case <-bc.ctx.Done():
			return
		case req, ok = <-inReqs:
			if !ok {
				return
			}
		}

		if req.Type != "exec" {
			bc.logWarn("ssh_request_refused",
				"session", bc.sessionID,
				"mode", connModeSign,
				"type", logSSHRequestType(req.Type),
			)
			replyRequest(req, false)
			continue
		}

		var payload struct {
			Command string
		}
		if err := ssh.Unmarshal(req.Payload, &payload); err != nil {
			bc.logWarn("ssh_sign_command_refused",
				"session", bc.sessionID,
				"reason", "invalid_command",
			)
			replyRequest(req, false)
			return
		}
		pair, ok := signCommandPair(payload.Command)
		if !ok {
			bc.logWarn("ssh_sign_command_refused",
				"session", bc.sessionID,
				"reason", "invalid_command",
			)
			replyRequest(req, false)
			return
		}
		idleTimer.Stop()

		opBaseCtx, endOperation := credservice.WithOperation(bc.ctx)
		defer endOperation()
		opCtx, cancelOp := context.WithCancel(opBaseCtx)
		defer cancelOp()

		authRes, err := bc.checkGrantCtx(opCtx, pair.Permission, true)
		if err != nil {
			bc.logWarn("ssh_sign_denied",
				"session", bc.sessionID,
				"reason", signErrorReason(err),
			)
			replyRequest(req, true)
			if errors.Is(err, sshpolicy.ErrSigningNotConfigured) {
				if pair.Permission == sshpolicy.PermSignTag {
					finishSignChannelError(ch, sshpolicy.SignExitNotConfigured, "Bxtion: tag signing is not configured\n")
				} else {
					finishSignChannelError(ch, sshpolicy.SignExitNotConfigured, "Bxtion: commit signing is not configured\n")
				}
				return
			}
			msg, ended := authFailureStderr(err, pair)
			finishSignChannelError(ch, signExitCode(err), msg)
			if ended {
				bc.closeAll()
			}
			return
		}
		stopWatch := bc.watchSignGrant(opCtx, cancelOp, ch, authRes, pair.Permission)
		defer stopWatch()

		replyRequest(req, true)

		// Refuse any further requests on this session channel while signing runs.
		bc.wg.Add(1)
		go func() {
			defer bc.wg.Done()
			for extra := range inReqs {
				bc.logWarn("ssh_request_refused",
					"session", bc.sessionID,
					"mode", connModeSign,
					"type", logSSHRequestType(extra.Type),
				)
				replyRequest(extra, false)
			}
		}()

		bc.executeSign(opCtx, ch, pair, stopWatch)
		return
	}
}

func (bc *boxConn) executeSign(opCtx context.Context, ch ssh.Channel, pair grants.Pair, stopWatch func()) {
	readTimer := time.AfterFunc(bc.srv.signTimeout, func() { _ = ch.Close() })
	data, err := io.ReadAll(io.LimitReader(ch, sshpolicy.MaxSignPayloadBytes+1))
	readTimer.Stop()
	if opCtx.Err() != nil {
		return
	}
	if err != nil {
		finishSignChannelError(ch, sshpolicy.SignExitRefused, "failed to read signing payload\n")
		return
	}
	if len(data) > sshpolicy.MaxSignPayloadBytes {
		bc.logWarn("ssh_sign_rejected",
			"session", bc.sessionID,
			"reason", "payload_too_large",
			"max_bytes", sshpolicy.MaxSignPayloadBytes,
		)
		finishSignChannelError(ch, sshpolicy.SignExitInvalidPayload, "signing payload exceeds maximum size\n")
		return
	}

	signCtx, cancel := context.WithTimeout(opCtx, bc.srv.signTimeout)
	defer cancel()

	var res *credservice.SignResult
	if pair.Permission == sshpolicy.PermSignTag {
		res, err = bc.srv.svc.SignTag(signCtx, bc.sessionID, data)
	} else {
		res, err = bc.srv.svc.SignCommit(signCtx, bc.sessionID, data)
	}
	var unguard func()
	if err == nil {
		unguard, err = res.GuardDelivery(signCtx, bc.sconn)
		if err == nil {
			defer func() {
				if unguard != nil {
					unguard()
				}
			}()
		}
	}
	if err != nil {
		bc.logWarn("ssh_sign_failed",
			"session", bc.sessionID,
			"reason", signErrorReason(err),
		)
		code := signExitCode(err)
		switch {
		case errors.Is(err, credservice.ErrInvalidSession) || errors.Is(err, credservice.ErrClosed):
			msg, _ := authFailureStderr(err, pair)
			finishSignChannelError(ch, code, msg)
			bc.closeAll()
		case errors.Is(err, sshpolicy.ErrSigningNotConfigured):
			if pair.Permission == sshpolicy.PermSignTag {
				finishSignChannelError(ch, code, "Bxtion: tag signing is not configured\n")
			} else {
				finishSignChannelError(ch, code, "Bxtion: commit signing is not configured\n")
			}
		case errors.Is(err, credservice.ErrAccessDenied):
			msg, _ := authFailureStderr(err, pair)
			finishSignChannelError(ch, code, msg)
		case errors.Is(err, sshpolicy.ErrCommitIdentityMismatch):
			finishSignChannelError(ch, code, identityMismatchStderr(false, bc.srv.svc.CommitIdentity()))
		case errors.Is(err, sshpolicy.ErrTagIdentityMismatch):
			finishSignChannelError(ch, code, identityMismatchStderr(true, bc.srv.svc.CommitIdentity()))
		case errors.Is(err, sshpolicy.ErrInvalidCommit):
			finishSignChannelError(ch, code, "Bxtion: commit signing refused: invalid unsigned git commit payload\n")
		case errors.Is(err, sshpolicy.ErrInvalidTag):
			finishSignChannelError(ch, code, "Bxtion: tag signing refused: invalid unsigned git tag payload\n")
		case errors.Is(err, sshpolicy.ErrPayloadTooLarge):
			finishSignChannelError(ch, code, "signing payload exceeds maximum size\n")
		case isAuthFailure(err):
			msg, _ := authFailureStderr(err, pair)
			finishSignChannelError(ch, code, msg)
		default:
			if pair.Permission == sshpolicy.PermSignTag {
				finishSignChannelError(ch, code, "tag signing refused\n")
			} else {
				finishSignChannelError(ch, code, "commit signing refused\n")
			}
		}
		return
	}

	// An unresponsive peer can stall even a small write by draining its SSH
	// window or ignoring the delivery-flush keepalive. Close the transport on
	// timeout (or revocation) to bound the guarded delivery.
	stopWriteTimeout := context.AfterFunc(signCtx, func() { _ = bc.sconn.Close() })
	_, writeErr := io.WriteString(ch, res.Signature)
	if writeErr == nil {
		_ = ch.CloseWrite()
		// Flush past any in-progress SSH rekey queue while GuardDelivery is
		// still active: the peer cannot reply until every preceding packet
		// (the signature and channel EOF) has left the server transport.
		_, _, writeErr = bc.sconn.SendRequest("keepalive@openssh.com", true, nil)
	}
	if !stopWriteTimeout() || writeErr != nil {
		return
	}
	// The signature is delivered beyond recall. Release the delivery guard and
	// stop watching this operation's grant before sending exit-status so a
	// client reusing this connection sees a clean happens-before boundary.
	unguard()
	unguard = nil
	stopWatch()
	_, _ = sshwire.SendExitStatus(ch, sshwire.ExitStatus(sshpolicy.SignExitOK))
}

func (bc *boxConn) logWarn(event string, args ...any) {
	bc.srv.log.Warn(event, appendClientAttr(bc.client, args)...)
}

func logSSHRequestType(reqType string) string {
	switch reqType {
	case "exec", "shell", "pty-req", "subsystem", "env", "window-change",
		"signal", string(sshwire.ReqExitStatus), string(sshwire.ReqExitSignal), "break", "xon-xoff",
		"auth-agent-req@openssh.com", "x11-req",
		"tcpip-forward", "cancel-tcpip-forward",
		"keepalive@openssh.com", "no-more-sessions@openssh.com", "eow@openssh.com":
		return reqType
	default:
		return "other"
	}
}

func logSSHChannelType(channelType string) string {
	switch channelType {
	case "session", "direct-tcpip", "forwarded-tcpip", "auth-agent@openssh.com", "x11":
		return channelType
	default:
		return "other"
	}
}

func (bc *boxConn) logRefused(event, rawType string) {
	safeType := logSSHChannelType(rawType)
	if event == "ssh_global_request_refused" {
		safeType = logSSHRequestType(rawType)
	}

	if bc.mode == connModeSign {
		bc.logWarn(event,
			"session", bc.sessionID,
			"mode", connModeSign,
			"type", safeType,
		)
		return
	}
	bc.logWarn(event,
		"session", bc.sessionID,
		"box", bc.box,
		"account", bc.account,
		"type", safeType,
	)
}

// missingGrantStderr formats the refusal for pair, with the policy advice
// err carries when it is a MissingGrantError for that pair.
func missingGrantStderr(pair grants.Pair, err error) string {
	var advice credservice.PairAdvice
	var missing *credservice.MissingGrantError
	if errors.As(err, &missing) && missing.Pair == pair {
		advice = missing.AdviceFor(0)
	}
	msg := credservice.MissingGrantMessage(pair, advice)
	switch pair.Permission {
	case sshpolicy.PermSignTag:
		msg += `, or tag without signing with "git tag --no-sign" (or set tag.gpgSign=false)`
	case sshpolicy.PermSignCommit:
		msg += `, or commit without signing with "git commit --no-gpg-sign" (or set commit.gpgSign=false)`
	}
	return msg + "\n"
}

func identityMismatchStderr(tag bool, ident *sshpolicy.CommitIdentityCapability) string {
	if tag {
		if ident != nil {
			name := termtext.EscapeDisplayName(ident.Name)
			email := termtext.EscapeDisplayName(ident.Email)
			return fmt.Sprintf(
				"Bxtion: tagger does not match configured commit identity: tagger must be %s <%s>; set git config user.name %q and git config user.email %q (or -c user.name=... -c user.email=..., remove GIT_COMMITTER_* overrides), or tag unsigned with --no-sign\n",
				name, email, name, email,
			)
		}
		return "Bxtion: tagger does not match configured commit identity; set git config user.name and git config user.email to Bxtion commit identity, or tag unsigned with --no-sign\n"
	}
	if ident != nil {
		name := termtext.EscapeDisplayName(ident.Name)
		email := termtext.EscapeDisplayName(ident.Email)
		return fmt.Sprintf(
			"Bxtion: commit author/committer does not match configured commit identity: both author and committer must be %s <%s>; set git config user.name %q and git config user.email %q (or -c user.name=... -c user.email=..., remove --author / GIT_AUTHOR_* overrides, or pass --reset-author when cherry-picking/rebasing/amending others' commits), or commit unsigned with --no-gpg-sign\n",
			name, email, name, email,
		)
	}
	return "Bxtion: commit author/committer does not match configured commit identity; set git config user.name and git config user.email to Bxtion commit identity, or commit unsigned with --no-gpg-sign\n"
}

// isAuthFailure reports whether err is an authorization outcome that
// authFailureStderr has its own message for.
func isAuthFailure(err error) bool {
	var missing *credservice.MissingGrantError
	var autoRL *credservice.AutoDecideRateLimitError
	return errors.As(err, &missing) ||
		errors.As(err, &autoRL) ||
		errors.Is(err, credservice.ErrStandingLimit) ||
		errors.Is(err, credservice.ErrActiveIdentityLimit) ||
		errors.Is(err, credservice.ErrConfigChanged)
}

// authFailureStderr maps an authorization error for pair to the agent's
// stderr line by type, and reports whether the session has ended. Only a
// missing or ended grant names the pair to add.
func authFailureStderr(err error, pair grants.Pair) (string, bool) {
	var missing *credservice.MissingGrantError
	var autoRL *credservice.AutoDecideRateLimitError
	switch {
	case errors.Is(err, credservice.ErrInvalidSession), errors.Is(err, credservice.ErrClosed):
		return "Bxtion: session ended\n", true
	case errors.As(err, &autoRL):
		return "Bxtion: " + autoRL.Error() + "\n", false
	case errors.Is(err, credservice.ErrStandingLimit):
		return "Bxtion: standing access limit reached: every standing access record of this identity is in use; retry when one of its operations or bearers ends\n", false
	case errors.Is(err, credservice.ErrActiveIdentityLimit):
		return "Bxtion: this client has too many active identities; release unused access and retry\n", false
	case errors.Is(err, credservice.ErrConfigChanged):
		return "Bxtion: configuration changed; retry\n", false
	case errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded):
		return "Bxtion: access check interrupted; retry\n", false
	case errors.As(err, &missing), errors.Is(err, credservice.ErrAccessDenied):
		return missingGrantStderr(pair, err), false
	default:
		return "Bxtion: could not check access; retry\n", false
	}
}

func finishChannelError(ch ssh.Channel, stderrMsg string) {
	_, _ = io.WriteString(ch.Stderr(), stderrMsg)
	_ = ch.CloseWrite()
	_, _ = sshwire.SendExitStatus(ch, sshwire.ExitError)
}

func finishSignChannelError(ch ssh.Channel, code sshpolicy.SignExit, stderrMsg string) {
	_, _ = io.WriteString(ch.Stderr(), stderrMsg)
	_ = ch.CloseWrite()
	_, _ = sshwire.SendExitStatus(ch, sshwire.ExitStatus(code))
}

func signExitCode(err error) sshpolicy.SignExit {
	var missing *credservice.MissingGrantError
	var autoRL *credservice.AutoDecideRateLimitError
	switch {
	case errors.Is(err, sshpolicy.ErrSigningNotConfigured):
		return sshpolicy.SignExitNotConfigured
	case errors.As(err, &autoRL):
		return sshpolicy.SignExitRateLimited
	case errors.As(err, &missing), errors.Is(err, credservice.ErrAccessDenied):
		return sshpolicy.SignExitGrantMissing
	case errors.Is(err, sshpolicy.ErrCommitIdentityMismatch), errors.Is(err, sshpolicy.ErrTagIdentityMismatch):
		return sshpolicy.SignExitIdentityMismatch
	case errors.Is(err, sshpolicy.ErrInvalidCommit), errors.Is(err, sshpolicy.ErrInvalidTag), errors.Is(err, sshpolicy.ErrPayloadTooLarge):
		return sshpolicy.SignExitInvalidPayload
	default:
		return sshpolicy.SignExitRefused
	}
}

func signErrorReason(err error) auditlog.DenialCode {
	var autoRL *credservice.AutoDecideRateLimitError
	switch {
	case errors.Is(err, sshpolicy.ErrSigningNotConfigured):
		return auditlog.DenialSigningNotConfigured
	case errors.Is(err, sshpolicy.ErrPayloadTooLarge):
		return auditlog.DenialPayloadTooLarge
	case errors.Is(err, sshpolicy.ErrInvalidCommit):
		return auditlog.DenialInvalidCommit
	case errors.Is(err, sshpolicy.ErrInvalidTag):
		return auditlog.DenialInvalidTag
	case errors.Is(err, sshpolicy.ErrCommitIdentityMismatch):
		return auditlog.DenialCommitIdentityMismatch
	case errors.Is(err, sshpolicy.ErrTagIdentityMismatch):
		return auditlog.DenialTagIdentityMismatch
	case errors.Is(err, credservice.ErrInvalidSession):
		return auditlog.DenialSessionNotLive
	case errors.As(err, &autoRL), errors.Is(err, credservice.ErrStandingLimit), errors.Is(err, credservice.ErrActiveIdentityLimit):
		return auditlog.DenialLimitReached
	case errors.Is(err, credservice.ErrConfigChanged):
		return auditlog.DenialConfigChanged
	case errors.Is(err, credservice.ErrAccessDenied),
		errors.Is(err, credservice.ErrRequestExpired),
		errors.Is(err, credservice.ErrRequestDeclined):
		return auditlog.DenialAccessDenied
	default:
		return auditlog.DenialSigningFailed
	}
}
