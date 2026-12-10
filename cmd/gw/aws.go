package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

func (opts cliOptions) sessionOptions() gwclient.SessionOptions {
	return gwclient.SessionOptions{Cwd: opts.cwd, Getenv: opts.getenv, Now: opts.nowFn, DetectSourceIP: opts.resolveAutoIP}
}

func runAWS(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) int {
	if err := checkWrapDepth(opts.Getenv); err != nil {
		fmt.Fprintf(stderr, "gw aws: %s\n", err)
		return exitError
	}
	path, code := resolveNativeTool("aws", opts.Getenv, stderr)
	if code != exitOK {
		return code
	}
	wiring, err := gwclient.PrepareAWSExec(ctx, opts)
	if err != nil {
		return launchFailure(stderr, "gw aws", err)
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(stderr, "gw aws", err)
	}
	return runAWSTool(ctx, path, append([]string{"aws"}, args...), wiring.Environ(os.Environ()), opts, stderr)
}

// runAWSTool runs aws in place, or supervised when standing AWS access bound
// this workspace's credentials to a public source IP gw reported.
func runAWSTool(ctx context.Context, path string, argv, environ []string, opts gwclient.SessionOptions, stderr io.Writer) int {
	recorded, standing := gwclient.RecordedAWSSourceIP(ctx, opts)
	if !standing {
		return execNativeTool(path, argv[0], argv[1:], environ, stderr)
	}
	nextEnv, err := withIncrementedWrapDepth(environ)
	if err != nil {
		fmt.Fprintf(stderr, "gw %s: %s\n", argv[0], err)
		return exitError
	}
	return superviseAWS(ctx, path, argv, nextEnv, opts, recorded, "gw "+argv[0], stderr)
}

// superviseAWS runs aws as a child instead of in place: after it fails, gw
// finds the public IP once and reports it if it changed from recorded, so
// the next command's credentials are bound to the right address. Nothing is
// printed; the exit status and any terminating signal are the child's.
func superviseAWS(ctx context.Context, path string, argv, environ []string, opts gwclient.SessionOptions, recorded, command string, stderr io.Writer) int {
	code, sig, err := runChildTool(path, argv, environ)
	if err != nil {
		return childStartFailure(stderr, command, err)
	}
	if sig == 0 && code != 0 {
		recheckCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), awsRecheckTimeout)
		gwclient.RecheckAWSSourceIP(recheckCtx, opts, recorded)
		cancel()
	}
	if sig != 0 {
		raiseSignal(sig)
	}
	return code
}

const awsRecheckTimeout = 20 * time.Second

func parseAWSHelperArgs(args []string) (string, string, bool) {
	if len(args) != 2 || args[0] == "" || args[1] == "" {
		return "", "", false
	}
	return args[0], args[1], true
}

func runAWSHelper(ctx context.Context, args []string, opts cliOptions) int {
	if isTerminal(opts.stdout) {
		fmt.Fprintln(opts.stderr, "gw AWS credentials: stdout must be a pipe or file")
		return exitError
	}
	workspaceDir, genID, ok := parseAWSHelperArgs(args)
	if !ok {
		fmt.Fprintln(opts.stderr, "gw AWS credentials: invalid helper arguments")
		return exitError
	}
	creds, err := gwclient.ReadAWSCredentialProcess(ctx, workspaceDir, genID, gwclient.SessionOptions{
		Getenv:         opts.getenv,
		Now:            opts.nowFn,
		DetectSourceIP: opts.resolveAutoIP,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(opts.stderr, "gw AWS credentials: interrupted")
			return exitError
		}
		fmt.Fprintf(opts.stderr, "gw AWS credentials: %s\n", gwclient.FormatClientError(err))
		return exitError
	}
	// The credential_process JSON is a machine protocol, not display text.
	out, err := creds.MarshalWireJSON()
	if err != nil {
		fmt.Fprintln(opts.stderr, "gw AWS credentials: could not encode credentials")
		return exitError
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "gw AWS credentials", append(out, '\n'), "") {
		return exitError
	}
	return exitOK
}
