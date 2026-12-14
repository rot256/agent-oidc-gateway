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

const exitSSHError = 255

func printSSHUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw ssh [-4 | -6] [-T] [-p <port>] <user>@<host> <command> [arg ...]")
	fmt.Fprintln(w, "       gw ssh [-4 | -6] [-T] [-p <port>] -l <user> <host> <command> [arg ...]")
	fmt.Fprintln(w, "       gw ssh [-4 | -6] [-T] [-p <port>] ssh://<user>@<host>[:<port>] <command> [arg ...]")
	fmt.Fprintln(w, "       gw ssh [-o SendEnv=GIT_PROTOCOL] git@<host> <git-command>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Run remote commands on <box>+<account>@<host>, git@<host>, or sign@<host>")
	fmt.Fprintln(w, "through the gateway. Example: gw ssh box+ops@gw.example.com uptime")
	fmt.Fprintln(w, "Copy files with rsync -e 'gw ssh' or tar over gw ssh; scp and sftp do not work.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "In ssh:// URIs, OpenSSH decodes literal '+' as a space; encode '+' as %2B")
	fmt.Fprintln(w, "(ssh://box%2Bops@gw.example.com:2222) or use <box>+<account>@<host>.")
	fmt.Fprintln(w, "Gateway -p accepts numeric ports 1-65535. Foreign destinations, indirect")
	fmt.Fprintln(w, "SSH config aliases, and -V, -Q, and -G queries run native ssh unchanged")
	fmt.Fprintln(w, "(indirect aliases to the gateway fail authentication without a gateway cert).")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Environment:")
	fmt.Fprintln(w, "  GW_SSH_HOST          Gateway SSH host when distinct from GW_ORIGIN host")
	fmt.Fprintln(w, "  GW_KNOWN_HOSTS_FILE  Absolute path to pinned gateway known_hosts file")
}

func runSSH(ctx context.Context, args []string, opts cliOptions) int {
	if opts.invokedAs == "" && len(args) == 1 && (args[0] == "--help" || args[0] == "-h") {
		printSSHUsage(opts.stdout)
		return exitOK
	}
	inv := gwclient.ClassifySSHArgs(args, opts.getenv)
	switch inv.Action {
	case gwclient.SSHActionNative:
		return execNativeSSH(args, opts.getenv, opts.stderr)

	case gwclient.SSHActionError:
		fmt.Fprintf(opts.stderr, "gw ssh: %s\n", gwclient.SanitizeDisplayText(inv.Err.Error()))
		return exitSSHError

	case gwclient.SSHActionGateway:
		var sendEnv map[string]string
		if inv.SendGitProtocol {
			if val := opts.getenv("GIT_PROTOCOL"); val != "" {
				sendEnv = map[string]string{"GIT_PROTOCOL": val}
			}
		}
		code, err := gwclient.ExecGatewaySSH(ctx, gwclient.SSHExecOptions{
			SessionOptions: gwclient.SessionOptions{
				Cwd:    opts.cwd,
				Getenv: opts.getenv,
				Now:    opts.nowFn,
			},
			User:    inv.User,
			Host:    inv.Host,
			Port:    inv.Port,
			Network: inv.Network,
			SendEnv: sendEnv,
			Command: inv.Command,
			Stdin:   opts.stdin,
			Stdout:  opts.stdout,
			Stderr:  opts.stderr,
		})
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, syscall.EPIPE) {
				return exitSSHError
			}
			var denied *gwclient.SSHPermissionDeniedError
			if errors.As(err, &denied) {
				fmt.Fprintf(opts.stderr, "%s@%s: %s.\r\n", inv.User, inv.DisplayHost, gwclient.SanitizeDisplayText(denied.Error()))
				if opts.invokedAs == "" && strings.Contains(inv.User, "+") {
					fmt.Fprintln(opts.stderr, "gw ssh: unknown box or account (use <box>+<account>@<host>; run \"gw caps\" to list boxes)")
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
				return code
			}
			fmt.Fprintf(opts.stderr, "gw ssh: %s\n", gwclient.FormatClientError(err))
			return exitSSHError
		}
		return code

	default:
		fmt.Fprintln(opts.stderr, "gw ssh: internal error")
		return exitSSHError
	}
}

func execNativeSSH(args []string, getenv gwclient.GetenvFunc, stderr io.Writer) int {
	if err := checkWrapDepth(getenv); err != nil {
		fmt.Fprintf(stderr, "gw ssh: %s\n", err)
		return exitSSHError
	}
	path, code := findNativeExecutable("ssh", getenv)
	switch code {
	case 126:
		fmt.Fprintln(stderr, "gw ssh: ssh is not executable")
		return code
	case 127:
		fmt.Fprintln(stderr, "gw ssh: ssh not found in PATH")
		return code
	}
	nextEnv, err := withIncrementedWrapDepth(gwclient.StripBootstrapEnv(os.Environ()))
	if err != nil {
		fmt.Fprintf(stderr, "gw ssh: %s\n", err)
		return exitSSHError
	}
	if code := execProgram(path, append([]string{"ssh"}, args...), nextEnv); code == 127 {
		fmt.Fprintln(stderr, "gw ssh: ssh not found")
		return code
	}
	fmt.Fprintln(stderr, "gw ssh: could not execute ssh")
	return 126
}
