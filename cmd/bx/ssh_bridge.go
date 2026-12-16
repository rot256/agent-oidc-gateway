package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/sshgw/sshpolicy"
	"github.com/rot256/agent-oidc-gateway/internal/sshwire"
)

const sshBridgeFlag = "--internal-ssh-bridge"

// The only link between OpenSSH and bx is the pair of anonymous pipes
// OpenSSH creates for its ProxyCommand. Only the ephemeral public host
// key goes in this invocation's private known_hosts file.
func runBoxSSH(ctx context.Context, inv gwclient.SSHInvocation, opts cliOptions) exitCode {
	path, code := resolveNativeTool("ssh", opts.getenv, opts.stderr)
	if code != exitOK {
		return code
	}
	self, err := os.Executable()
	if err != nil {
		return launchFailure(opts.stderr, "bx ssh", err)
	}
	dir, err := os.MkdirTemp("", "bx-ssh-")
	if err != nil {
		return launchFailure(opts.stderr, "bx ssh", err)
	}
	defer os.RemoveAll(dir)
	pin, err := filepath.Abs(filepath.Join(dir, "known_hosts"))
	if err != nil {
		return launchFailure(opts.stderr, "bx ssh", err)
	}
	env, err := withIncrementedWrapDepth(gwclient.StripBootstrapEnv(os.Environ()))
	if err != nil {
		return launchFailure(opts.stderr, "bx ssh", err)
	}
	env = slices.DeleteFunc(env, func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "SHELL", "BX_SSH_BRIDGE", "BX_SSH_PIN", "BX_SSH_FAMILY":
			return true
		}
		return false
	})
	env = append(env, "SHELL=/bin/sh", "BX_SSH_BRIDGE="+self, "BX_SSH_PIN="+pin, "BX_SSH_FAMILY="+inv.Network)
	// No target, user option, or command is interpolated into shell syntax.
	login := inv.User
	if inv.Box != "" {
		login = inv.Box + "+" + inv.User
	}
	args := []string{"ssh", "-F", "none", "-l", login,
		"-o", `ProxyCommand="$BX_SSH_BRIDGE" ` + sshBridgeFlag + ` "$BX_SSH_PIN" "$BX_SSH_FAMILY"`,
		"-o", `UserKnownHostsFile="${BX_SSH_PIN}"`,
		"-oGlobalKnownHostsFile=/dev/null", "-oHostKeyAlias=bx-local", "-oStrictHostKeyChecking=yes", "-oCheckHostIP=no",
		"-oControlPath=none", "-oClearAllForwardings=yes", "-oIdentityAgent=none", "-oIdentityFile=none", "-oBatchMode=yes", "-oPreferredAuthentications=none",
	}
	args = append(args, inv.NativeOptions...)
	if inv.Subsystem {
		args = append(args, "-s")
	}
	args = append(args, "--", inv.DisplayHost)
	if inv.Command != "" {
		args = append(args, inv.Command)
	}
	if ctx.Err() != nil {
		return exitSSHError
	}
	code, sig, started := superviseWithSignals([]string{path}, exitNotFound, args, env, true)
	if !started {
		return runExecFailure(opts.stderr, code)
	}
	if sig != 0 {
		_ = os.RemoveAll(dir)
		dieBySignal(sig)
	}
	return code
}

// sshPipes exists only in the single-use ProxyCommand subprocess.
type sshPipes struct{ in, out *os.File }

func (p sshPipes) Read(b []byte) (int, error)  { return p.in.Read(b) }
func (p sshPipes) Write(b []byte) (int, error) { return p.out.Write(b) }
func (p sshPipes) Close() error                { return errors.Join(p.in.Close(), p.out.Close()) }
func (p sshPipes) LocalAddr() net.Addr         { return &net.UnixAddr{Name: "bx", Net: "pipe"} }
func (p sshPipes) RemoteAddr() net.Addr        { return &net.UnixAddr{Name: "ssh", Net: "pipe"} }
func (p sshPipes) SetDeadline(t time.Time) error {
	return errors.Join(p.SetReadDeadline(t), p.SetWriteDeadline(t))
}
func (p sshPipes) SetReadDeadline(t time.Time) error  { return p.in.SetReadDeadline(t) }
func (p sshPipes) SetWriteDeadline(t time.Time) error { return p.out.SetWriteDeadline(t) }

func runSSHBridge(ctx context.Context, args []string, opts cliOptions) exitCode {
	if len(args) != 2 {
		return exitUsage
	}
	// OpenSSH sends its ProxyCommand SIGHUP on exit. Finish the QUIC close
	// before exiting, or a box command can outlive its terminal until idle timeout.
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGHUP)
	defer stop()
	if err := serveLocalSSH(ctx, sshPipes{os.Stdin, os.Stdout}, args[0], args[1], opts); err != nil {
		if !errors.Is(err, io.EOF) && !errors.Is(err, context.Canceled) {
			fmt.Fprintln(opts.stderr, "bx ssh:", gwclient.FormatClientError(err))
		}
		return exitSSHError
	}
	return exitOK
}

func serveLocalSSH(ctx context.Context, pipes sshPipes, pin, network string, opts cliOptions) error {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	signer, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(pin, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = file.Write(append([]byte("bx-local "), ssh.MarshalAuthorizedKey(signer.PublicKey())...))
	if err = errors.Join(err, file.Close()); err != nil {
		return err
	}
	// No network listener exists. This handshake is solely between the two
	// ends of OpenSSH's private pipes. Only Baxter can authorize an operation.
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	stop := context.AfterFunc(ctx, func() { _ = pipes.Close() })
	defer stop()
	local, channels, global, err := ssh.NewServerConn(pipes, cfg)
	if err != nil {
		return err
	}
	defer local.Close()
	go ssh.DiscardRequests(global)
	box, account, ok := strings.Cut(local.User(), "+")
	if !ok || !sshpolicy.ValidBoxName(box) || !sshpolicy.ValidAccountName(account) {
		return sshwire.ErrProtocol
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	go func() { _ = local.Wait(); cancel() }()
	channel, ok := <-channels
	if !ok {
		return io.EOF
	}
	if channel.ChannelType() != "session" || len(channel.ExtraData()) != 0 {
		_ = channel.Reject(ssh.Prohibited, "session required")
		return sshwire.ErrProtocol
	}
	ch, requests, err := channel.Accept()
	if err != nil {
		return err
	}
	// An interrupted session must close the transport without sending an
	// ordinary channel CLOSE, so OpenSSH can report the disconnect.
	go func() {
		for extra := range channels {
			_ = extra.Reject(ssh.Prohibited, "single session only")
		}
	}()
	req := sshwire.Open{Box: box, Account: account}
	for msg := range requests {
		switch msg.Type {
		case "pty-req":
			ok := len(req.PTY) == 0 && sshwire.ValidPTY(msg.Payload)
			if ok {
				req.PTY = msg.Payload
			}
			if err := msg.Reply(ok, nil); err != nil {
				return err
			}
			continue
		case "exec", "subsystem":
			var payload struct{ Value string }
			if ssh.Unmarshal(msg.Payload, &payload) != nil {
				return sshwire.ErrProtocol
			}
			if msg.Type == "exec" {
				req.Operation = "exec"
				req.Command = payload.Value
			} else if payload.Value == "sftp" && len(req.PTY) == 0 {
				req.Operation = "sftp"
			} else {
				return gwclient.ErrSSHSubsystemRefused
			}
		case "shell":
			if len(msg.Payload) != 0 {
				return sshwire.ErrProtocol
			}
			req.Operation = "shell"
		default:
			if err := msg.Reply(false, nil); err != nil {
				return err
			}
			continue
		}
		options := opts.sessionOptions()
		options.Mode = gwclient.CallModeWrapper
		s, err := gwclient.OpenGatewaySession(ctx, options)
		if err != nil {
			return err
		}
		defer s.Close()
		stream, err := s.OpenSSHStream(ctx, req, network)
		if err != nil {
			return err
		}
		defer stream.Close()
		if err := relayLocalSSH(ch, requests, msg, stream, len(req.PTY) > 0); err != nil {
			// Once handed off, OpenSSH owns diagnostics and exit status. A
			// dropped relay is a lost SSH connection, including on revocation.
			return io.EOF
		}
		// Let OpenSSH process channel CLOSE and send its disconnect before
		// ending the pipes. An earlier EOF looks like a lost connection.
		_ = ch.Close()
		select {
		case <-ctx.Done():
		case <-time.After(5 * time.Second):
		}
		return nil
	}
	return io.EOF
}

func relayLocalSSH(ch ssh.Channel, requests <-chan *ssh.Request, start *ssh.Request, stream *sshwire.Client, pty bool) error {
	go func() {
		if _, err := io.Copy(stream.Data, ch); err != nil {
			_ = stream.Close()
			return
		}
		_ = stream.Data.Close()
	}()
	go func() {
		for msg := range requests {
			ok := sshwire.ValidControl(msg.Type, msg.Payload, pty)
			if ok {
				if err := stream.Send(sshwire.Message{Type: msg.Type, Payload: msg.Payload}); err != nil {
					_ = stream.Close()
					return
				}
			}
			if err := msg.Reply(ok, nil); err != nil {
				_ = stream.Close()
				return
			}
		}
		_ = stream.Close()
	}()
	started := false
	result, err := stream.Receive(ch, ch.Stderr(), func() error { started = true; return start.Reply(true, nil) })
	if started && errors.Is(err, sshwire.ErrMissingExit) {
		// Propagate a bare channel close. OpenSSH reports exit code 255.
		return nil
	}
	if err != nil {
		return err
	}
	if !started {
		// A denial or upstream setup error already carries its own diagnostic.
		// Let OpenSSH report its exit rather than replacing it with a generic error.
		if err := start.Reply(true, nil); err != nil {
			return err
		}
	}
	if err := ch.CloseWrite(); err != nil {
		return err
	}
	_, err = ch.SendRequest(result.Type, false, result.Payload)
	return err
}
