package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/sys/unix"
)

func (opts cliOptions) sessionOptions() gwclient.SessionOptions {
	return gwclient.SessionOptions{Cwd: opts.cwd, Getenv: opts.getenv, Now: opts.nowFn}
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
	return execNativeTool(path, "aws", args, wiring.Environ(os.Environ()), stderr)
}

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
		Getenv: opts.getenv,
		Now:    opts.nowFn,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) {
			fmt.Fprintln(opts.stderr, "gw AWS credentials: interrupted")
			return exitError
		}
		fmt.Fprintf(opts.stderr, "gw AWS credentials: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		return exitError
	}
	// The credential_process JSON is a machine protocol, not display text.
	out, err := json.Marshal(creds)
	if err != nil {
		fmt.Fprintln(opts.stderr, "gw AWS credentials: could not encode credentials")
		return exitError
	}
	if !writeCheckedOutput(opts.stdout, opts.stderr, "gw AWS credentials", append(out, '\n'), "") {
		return exitError
	}
	return exitOK
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}
