package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

func printSSHUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx ssh [-4 | -6] [-t | -T] [-p <port>] <user>@<host> [command ...]")
	fmt.Fprintln(w, "       bx ssh [-4 | -6] [-t | -T] [-p <port>] -l <user> <host> [command ...]")
	fmt.Fprintln(w, "       bx ssh [-4 | -6] [-t | -T] [-p <port>] ssh://<user>@<host>[:<port>] [command ...]")
	fmt.Fprintln(w, "       bx ssh [-o SendEnv=GIT_PROTOCOL] git@<host> <git-command>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Use an account and box name or hostname from bx caps --full.")
	fmt.Fprintln(w, "For example, bx ssh ops@build1 uptime. Use -p for the box’s port.")
	fmt.Fprintln(w, "Omit the command for a shell. Copy files with bx scp or rsync -e 'bx ssh'.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Other hosts, bare aliases and queries run native ssh unchanged.")
	fmt.Fprintln(w, "Baxter uses the pinned agent endpoint for Git and box traffic.")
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
		return execNativeSSH(args, opts.getenv, opts.stderr, gwclient.MaintainExisting(ctx, opts.sessionOptions()))

	case gwclient.SSHActionError:
		fmt.Fprintf(opts.stderr, "bx ssh: %s\n", gwclient.SanitizeDisplayText(inv.Err.Error()))
		return exitSSHError

	case gwclient.SSHActionGateway:
		if inv.Port != 0 {
			origin, err := gwclient.LoadOrigin(opts.getenv)
			if err != nil || origin.Port != strconv.Itoa(inv.Port) {
				fmt.Fprintln(opts.stderr, "bx ssh: requested port does not match the Baxter agent endpoint")
				return exitSSHError
			}
		}
		if inv.Box != "" || strings.Contains(inv.User, "+") {
			if sess == nil {
				var err error
				sess, caps, err = gwclient.OpenSSHSession(ctx, sessionOpts)
				if err != nil {
					return launchFailure(opts.stderr, "bx ssh", err)
				}
			}
			_ = sess.Close()
			box, account := inv.Box, inv.User
			if box == "" {
				box, account, _ = strings.Cut(inv.User, "+")
			}
			if !slices.ContainsFunc(caps.Boxes, func(b gwclient.BoxCapability) bool {
				return b.Name == box && slices.Contains(b.Accounts, account)
			}) {
				fmt.Fprintf(opts.stderr, "bx ssh: %s@%s is unavailable. Check the box and account with bx caps --full.\n", account, box)
				return exitSSHError
			}
			return runBoxSSH(ctx, inv, opts)
		}
		var sendEnv map[string]string
		if inv.SendGitProtocol {
			if val := opts.getenv("GIT_PROTOCOL"); val != "" {
				sendEnv = map[string]string{"GIT_PROTOCOL": val}
			}
		}
		sessionOpts.Mode = gwclient.CallModeWrapper
		s, err := gwclient.OpenGatewaySession(ctx, sessionOpts)
		if err != nil {
			return launchFailure(opts.stderr, "bx ssh", err)
		}
		defer s.Close()
		var code int
		if inv.User == "git" {
			code, err = s.RunGitStream(ctx, gwclient.SSHExecOptions{
				Network: inv.Network, SendEnv: sendEnv, Command: inv.Command,
				Stdin: opts.stdin, Stdout: opts.stdout, Stderr: opts.stderr,
			})
		} else {
			code, err = s.RunSignCommand(ctx, inv.Command, opts.stdin, opts.stdout, opts.stderr)
		}
		if err != nil {
			if !errors.Is(err, context.Canceled) && !errors.Is(err, syscall.EPIPE) {
				fmt.Fprintf(opts.stderr, "bx ssh: %s\n", gwclient.FormatClientError(err))
			}
			return exitSSHError
		}
		return exitCode(code)

	default:
		fmt.Fprintln(opts.stderr, "bx ssh: internal error")
		return exitSSHError
	}
}

func execNativeSSH(args []string, getenv gwclient.GetenvFunc, stderr io.Writer, keep bool) exitCode {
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
	if keep {
		return runWithRelay([]string{path}, exitNotFound, append([]string{"ssh"}, args...), nextEnv, stderr, nil)
	}
	if code := execProgram(path, append([]string{"ssh"}, args...), nextEnv); code == exitNotFound {
		fmt.Fprintln(stderr, "bx ssh: ssh not found")
		return code
	}
	fmt.Fprintln(stderr, "bx ssh: could not execute ssh")
	return exitNotExecutable
}
