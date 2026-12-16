package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const sshBoxPermissionDeniedHint = "bx ssh: check the destination and account (<box>+<account>@<host>; run \"bx caps --full\" to list boxes)\n"

func printSSHUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx ssh [-4 | -6] [-T] [-p <port>] <user>@<host> <command> [arg ...]")
	fmt.Fprintln(w, "       bx ssh [-4 | -6] [-T] [-p <port>] -l <user> <host> <command> [arg ...]")
	fmt.Fprintln(w, "       bx ssh [-4 | -6] [-T] [-p <port>] ssh://<user>@<host>[:<port>] <command> [arg ...]")
	fmt.Fprintln(w, "       bx ssh [-o SendEnv=GIT_PROTOCOL] git@<host> <git-command>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Use an account and box name or hostname from bx caps --full.")
	fmt.Fprintln(w, "For example, bx ssh ops@build1 uptime. Use -p for the box’s port.")
	fmt.Fprintln(w, "Copy files with rsync -e 'bx ssh' or tar over bx ssh; scp and sftp do not work.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Other hosts, bare aliases and queries run native ssh unchanged.")
	fmt.Fprintln(w, "Explicit <box>+<account>@<host>, git@<host> and sign@<host> still use")
	fmt.Fprintln(w, "the Baxter host and port. Encode '+' as %2B in ssh:// URLs.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Environment:")
	fmt.Fprintln(w, "  BX_SSH_HOST          Baxter SSH host when distinct from BX_ORIGIN host")
	fmt.Fprintln(w, "  BX_KNOWN_HOSTS_FILE  Absolute path to pinned Baxter known_hosts file")
}

func runSSH(ctx context.Context, args []string, opts cliOptions) exitCode {
	sessionOpts := gwclient.SessionOptions{Cwd: opts.cwd, Getenv: opts.getenv, Now: opts.nowFn, Notices: opts.stderr}
	var sess *gwclient.GatewaySession
	var caps gwclient.CapabilitiesResponse
	loadBoxes := func() ([]gwclient.BoxCapability, error) {
		if opts.getenv(gwclient.EnvOrigin) == "" {
			return nil, nil
		}
		var err error
		sess, caps, err = gwclient.OpenSSHSession(ctx, sessionOpts)
		if errors.Is(err, gwclient.ErrWorkspaceNotFound) || errors.Is(err, gwclient.ErrNotEnrolled) {
			return nil, nil
		}
		if err != nil {
			return nil, errors.New(gwclient.FormatClientError(err))
		}
		return caps.Boxes, nil
	}
	inv := gwclient.ClassifySSHArgs(args, opts.getenv, loadBoxes)
	if sess != nil && inv.Action != gwclient.SSHActionGateway {
		sess.Close()
	}
	switch inv.Action {
	case gwclient.SSHActionNative:
		return execNativeSSH(args, opts.getenv, opts.stderr)

	case gwclient.SSHActionError:
		fmt.Fprintf(opts.stderr, "bx ssh: %s\n", gwclient.SanitizeDisplayText(inv.Err.Error()))
		return exitSSHError

	case gwclient.SSHActionGateway:
		var sendEnv map[string]string
		if inv.SendGitProtocol {
			if val := opts.getenv("GIT_PROTOCOL"); val != "" {
				sendEnv = map[string]string{"GIT_PROTOCOL": val}
			}
		}
		execOpts := gwclient.SSHExecOptions{
			SessionOptions: sessionOpts,
			User:           inv.User,
			Host:           inv.Host,
			Port:           inv.Port,
			Network:        inv.Network,
			SendEnv:        sendEnv,
			Command:        inv.Command,
			Stdin:          opts.stdin,
			Stdout:         opts.stdout,
			Stderr:         opts.stderr,
		}
		var code int
		var err error
		if inv.Box != "" {
			defer sess.Close()
			execOpts.User = inv.Box + "+" + inv.User
			code, err = sess.ExecSSH(ctx, caps, execOpts)
		} else {
			code, err = gwclient.ExecGatewaySSH(ctx, execOpts)
		}
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, syscall.EPIPE) {
				return exitSSHError
			}
			var denied *gwclient.SSHPermissionDeniedError
			if errors.As(err, &denied) {
				fmt.Fprintf(opts.stderr, "%s@%s: %s.\r\n", inv.User, inv.DisplayHost, gwclient.SanitizeDisplayText(denied.Error()))
				if opts.invokedAs == "" && strings.Contains(inv.User, "+") {
					fmt.Fprint(opts.stderr, sshBoxPermissionDeniedHint)
				}
				return exitSSHError
			}
			var authClosed *gwclient.SSHAuthConnectionClosedError
			if errors.As(err, &authClosed) {
				// OpenSSH's wording for a connection closed during login.
				fmt.Fprintf(opts.stderr, "%s\r\n", gwclient.SanitizeDisplayText(authClosed.Error()))
				return exitSSHError
			}
			if errors.Is(err, gwclient.ErrSSHConnectionClosed) {
				// OpenSSH's own wording and exit status (the remote
				// command's, if it reported one), so callers see what ssh
				// does.
				fmt.Fprintf(opts.stderr, "Connection to %s closed by remote host.\r\n", inv.DisplayHost)
				return exitCode(code)
			}
			fmt.Fprintf(opts.stderr, "bx ssh: %s\n", gwclient.FormatClientError(err))
			return exitSSHError
		}
		return exitCode(code)

	default:
		fmt.Fprintln(opts.stderr, "bx ssh: internal error")
		return exitSSHError
	}
}

func execNativeSSH(args []string, getenv gwclient.GetenvFunc, stderr io.Writer) exitCode {
	if err := checkWrapDepth(getenv); err != nil {
		fmt.Fprintf(stderr, "bx ssh: %s\n", err)
		return exitSSHError
	}
	path, code := findNativeExecutable("ssh", getenv)
	switch code {
	case exitNotExecutable:
		fmt.Fprintln(stderr, "bx ssh: ssh is not executable")
		return code
	case exitNotFound:
		fmt.Fprintln(stderr, "bx ssh: ssh not found in PATH")
		return code
	}
	nextEnv, err := withIncrementedWrapDepth(gwclient.StripBootstrapEnv(os.Environ()))
	if err != nil {
		fmt.Fprintf(stderr, "bx ssh: %s\n", err)
		return exitSSHError
	}
	if code := execProgram(path, append([]string{"ssh"}, args...), nextEnv); code == exitNotFound {
		fmt.Fprintln(stderr, "bx ssh: ssh not found")
		return code
	}
	fmt.Fprintln(stderr, "bx ssh: could not execute ssh")
	return exitNotExecutable
}
