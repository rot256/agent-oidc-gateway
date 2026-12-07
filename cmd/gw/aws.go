package main

import (
	"bytes"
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

func printAWSUsage(w io.Writer, verb string) {
	if verb == "env" {
		fmt.Fprintln(w, "Usage: gw env aws")
	}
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

func runAWSEnv(ctx context.Context, args []string, opts gwclient.SessionOptions, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "aws" {
		printAWSUsage(stderr, "env")
		return exitUsage
	}
	if isTerminal(stdout) {
		fmt.Fprintln(stderr, "gw env aws: redirect stdout to a file, then source it")
		return exitError
	}
	w, err := gwclient.PrepareAWSExport(ctx, opts)
	if err != nil {
		return launchFailure(stderr, "gw env aws", err)
	}
	// The script contains quoted local paths, not display text. Do not
	// transform it with a display scrubber.
	var buf bytes.Buffer
	if err := w.WriteShell(&buf); err != nil {
		return launchFailure(stderr, "gw env aws", err)
	}
	if !writeCheckedOutput(stdout, stderr, "gw env aws", buf.Bytes(), "") {
		return exitError
	}
	return exitOK
}

func parseAWSHelperArgs(args []string) (string, string, gwclient.AWSSelection, bool) {
	switch len(args) {
	case 2:
		if args[0] == "" || args[1] == "" {
			return "", "", gwclient.AWSSelection{}, false
		}
		return args[0], args[1], gwclient.AWSSelection{}, true
	case 3:
		if args[0] == "" || args[1] == "" || args[2] == "" {
			return "", "", gwclient.AWSSelection{}, false
		}
		sel, err := gwclient.ParseAWSSelection(args[1], "")
		if err != nil {
			return "", "", gwclient.AWSSelection{}, false
		}
		return args[0], args[2], sel, true
	case 4:
		if args[0] == "" || args[1] == "" || args[2] == "" || args[3] == "" {
			return "", "", gwclient.AWSSelection{}, false
		}
		sel, err := gwclient.ParseAWSSelection(args[1], args[2])
		if err != nil {
			return "", "", gwclient.AWSSelection{}, false
		}
		return args[0], args[3], sel, true
	default:
		return "", "", gwclient.AWSSelection{}, false
	}
}

func runAWSHelper(ctx context.Context, args []string, opts cliOptions) int {
	if isTerminal(opts.stdout) {
		fmt.Fprintln(opts.stderr, "gw AWS credentials: stdout must be a pipe or file")
		return exitError
	}
	workspaceDir, genID, sel, ok := parseAWSHelperArgs(args)
	if !ok {
		fmt.Fprintln(opts.stderr, "gw AWS credentials: invalid helper arguments")
		return exitError
	}
	creds, err := gwclient.ReadAWSCredentialProcess(ctx, workspaceDir, genID, sel, gwclient.SessionOptions{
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
