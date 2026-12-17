package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

func (opts cliOptions) sessionOptions() gwclient.SessionOptions {
	return gwclient.SessionOptions{
		Cwd:            opts.cwd,
		Getenv:         opts.getenv,
		Now:            opts.nowFn,
		DetectSourceIP: opts.resolveAutoIP,
		Warnings:       opts.stderr,
		Notices:        opts.stderr,
	}
}

func runAWS(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) exitCode {
	if err := checkWrapDepth(opts.Getenv); err != nil {
		fmt.Fprintf(stderr, "bx aws: %s\n", err)
		return exitError
	}
	path, code := resolveNativeTool("aws", opts.Getenv, stderr)
	if code != exitOK {
		return code
	}
	wiring, err := gwclient.PrepareAWSExec(ctx, opts)
	if err != nil {
		return launchFailure(stderr, "bx aws", err)
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(stderr, "bx aws", err)
	}
	return runAWSTool(ctx, path, append([]string{"aws"}, args...), wiring.Environ(os.Environ()), opts, stderr)
}

// runAWSTool runs aws in place, or supervised when standing AWS access bound
// the selection's last credentials to a public source IP bx reported.
func runAWSTool(ctx context.Context, path string, argv, environ []string, opts gwclient.SessionOptions, stderr io.Writer) exitCode {
	keep := gwclient.MaintainExisting(ctx, opts)
	recorded, bound := gwclient.RecordedAWSSourceIP(ctx, opts)
	if !bound {
		return runNativeWithRelay(path, argv[0], argv[1:], environ, stderr, nil, keep)
	}
	nextEnv, err := withIncrementedWrapDepth(environ)
	if err != nil {
		fmt.Fprintf(stderr, "bx %s: %s\n", argv[0], err)
		return exitError
	}
	code, started := superviseAWS(ctx, []string{path}, exitNotFound, argv, nextEnv, opts, recorded)
	if !started {
		if code == exitNotFound {
			fmt.Fprintf(stderr, "bx %s: %s not found\n", argv[0], argv[0])
			return exitNotFound
		}
		fmt.Fprintf(stderr, "bx %s: could not execute %s\n", argv[0], argv[0])
		return exitNotExecutable
	}
	return code
}

// superviseAWS runs aws as a child instead of in place, choosing among paths
// as exec would: after AWS refuses a request, bx finds the public IP once
// and reports it if it changed from recorded, so the next command's
// credentials are bound to the right address. Nothing is printed; the exit
// status and any terminating signal are the child's. started is false when
// no candidate could run, with code the status exec would have reported.
func superviseAWS(ctx context.Context, paths []string, status exitCode, argv, environ []string, opts gwclient.SessionOptions, recorded string, extraFiles ...*os.File) (code exitCode, started bool) {
	// SIGINT, SIGTERM and SIGQUIT end bx only by ending aws; one that aws
	// survives must not stop a recheck after aws fails later. Only those
	// that arrive after aws ended cancel the recheck (^\ included, instead
	// of ending bx with a Go trace). A bx already cancelled before aws
	// started does not start a lookup.
	cancelled := ctx.Err() != nil
	ending := make(chan os.Signal, 1)
	if stops := slices.DeleteFunc([]os.Signal{os.Interrupt, syscall.SIGTERM, syscall.SIGQUIT}, isInheritedIgnored); len(stops) != 0 {
		signal.Notify(ending, stops...)
		defer signal.Stop(ending)
	}
	code, sig, started := superviseChild(paths, status, argv, environ, extraFiles...)
	if !started {
		return code, false
	}
	if sig != 0 {
		dieBySignal(sig)
	}
	// The AWS CLI exits 254 when a service returned an error (v2), 255 for
	// errors in general (v1) and 1 when an S3 transfer (s3 cp, sync, mv, rm)
	// failed; AWS refusing credentials bound to an address the agent no
	// longer has is one of each. Usage errors (2, 252), configuration
	// errors (253) and interrupts (130) are not.
	if (code != 1 && code != 254 && code != 255) || cancelled {
		return code, true
	}
	// Drop a signal that arrived while aws ran: aws outlived it, so bx is
	// not ending.
	select {
	case <-ending:
	default:
	}
	recheckCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), awsRecheckTimeout)
	defer cancel()
	go func() {
		select {
		case <-ending:
			cancel()
		case <-recheckCtx.Done():
		}
	}()
	gwclient.RecheckAWSSourceIP(recheckCtx, opts, recorded)
	return code, true
}

const awsRecheckTimeout = 20 * time.Second

func parseAWSHelperArgs(args []string) (string, string, bool) {
	if len(args) != 2 || args[0] == "" || args[1] == "" {
		return "", "", false
	}
	return args[0], args[1], true
}

func runAWSHelper(ctx context.Context, args []string, opts cliOptions) exitCode {
	if isTerminal(opts.stdout) {
		fmt.Fprintln(opts.stderr, "bx AWS credentials: stdout must be a pipe or file")
		return exitError
	}
	workspaceDir, genID, ok := parseAWSHelperArgs(args)
	if !ok {
		fmt.Fprintln(opts.stderr, "bx AWS credentials: invalid helper arguments")
		return exitError
	}
	creds, err := gwclient.ReadAWSCredentialProcess(ctx, workspaceDir, genID, gwclient.SessionOptions{
		Getenv:         opts.getenv,
		Now:            opts.nowFn,
		DetectSourceIP: opts.resolveAutoIP,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(opts.stderr, "bx AWS credentials: interrupted")
			return exitError
		}
		fmt.Fprintf(opts.stderr, "bx AWS credentials: %s\n", gwclient.FormatClientError(err))
		return exitError
	}
	// The credential_process JSON is a machine protocol, not display text.
	out, err := creds.MarshalWireJSON()
	if err != nil {
		fmt.Fprintln(opts.stderr, "bx AWS credentials: could not encode credentials")
		return exitError
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "bx AWS credentials", append(out, '\n'), "") {
		return exitError
	}
	return exitOK
}
