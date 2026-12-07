package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const runUsage = "Usage: gw run PROG [ARGS...]"

func runProgram(ctx context.Context, argv []string, opts cliOptions) int {
	if len(argv) == 0 || argv[0] == "" {
		fmt.Fprintln(opts.stderr, runUsage)
		return exitUsage
	}
	paths, code := findExecutablePaths(argv[0], opts.getenv)
	if len(paths) == 0 {
		return runExecFailure(opts.stderr, code)
	}
	path := paths[0]
	for _, candidate := range paths[1:] {
		if len(candidate) > len(path) {
			path = candidate
		}
	}
	env, cleanup, err := gwclient.PrepareRun(ctx, opts.sessionOptions(), path, argv, os.Environ())
	if err != nil {
		return launchFailure(opts.stderr, "gw run", err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(opts.stderr, "gw run", err)
	}
	return runExecFailure(opts.stderr, execProgramPaths(paths, code, argv, env))
}

func runExecFailure(stderr io.Writer, code int) int {
	if code == 127 {
		fmt.Fprintln(stderr, "gw run: program not found")
	} else {
		fmt.Fprintln(stderr, "gw run: could not execute program")
	}
	return code
}

func launchFailure(stderr io.Writer, command string, err error) int {
	if errors.Is(err, context.Canceled) {
		err = errors.New("interrupted")
	}
	fmt.Fprintf(stderr, "%s: %s\n", command, gwclient.SanitizeDisplayText(err.Error()))
	switch {
	case errors.Is(err, gwclient.ErrRunUsage), errors.Is(err, gwclient.ErrForwardUsage),
		errors.Is(err, gwclient.ErrAWSUsage), errors.Is(err, gwclient.ErrHCloudUsage), errors.Is(err, gwclient.ErrServiceCAUsage):
		return exitUsage
	case errors.Is(err, gwclient.ErrForwardGrant), errors.Is(err, gwclient.ErrAWSGrant), errors.Is(err, gwclient.ErrHCloudGrant):
		return 4
	default:
		return exitError
	}
}
