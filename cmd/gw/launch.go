package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const runUsage = "Usage: gw run PROG [ARGS...]"

func runProgram(ctx context.Context, argv []string, opts cliOptions) int {
	if len(argv) == 0 || argv[0] == "" {
		fmt.Fprintln(opts.stderr, runUsage)
		return exitUsage
	}
	var paths []string
	var code int
	if !strings.ContainsRune(argv[0], '/') && (argv[0] == "aws" || argv[0] == "hcloud") {
		paths, code = findNativeExecutablePaths(argv[0], opts.getenv)
	} else {
		paths, code = findExecutablePaths(argv[0], opts.getenv)
	}
	if len(paths) == 0 {
		return runExecFailure(opts.stderr, code)
	}
	path := paths[0]
	for _, candidate := range paths[1:] {
		if len(candidate) > len(path) {
			path = candidate
		}
	}
	parent, err := withIncrementedWrapDepth(os.Environ())
	if err != nil {
		fmt.Fprintf(opts.stderr, "gw run: %s\n", err)
		return exitError
	}
	env, cleanup, err := gwclient.PrepareRun(ctx, opts.sessionOptions(), path, argv, parent)
	if err != nil {
		if filepath.Base(argv[0]) == "hcloud" {
			return hcloudLaunchFailure(opts.stderr, "gw run", argv[1:], err)
		}
		return launchFailure(opts.stderr, "gw run", err)
	}
	if cleanup != nil {
		defer cleanup()
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(opts.stderr, "gw run", err, rawRunValues(parent, env)...)
	}
	code = execProgramPaths(paths, code, argv, env)
	return runExecFailure(opts.stderr, code, rawRunValues(parent, env)...)
}

// Collect the redeemed values for diagnostics only if launch returns.
func rawRunValues(parent, child []string) []string {
	names := make(map[string]bool)
	for _, entry := range parent {
		name, value, _ := strings.Cut(entry, "=")
		if strings.HasPrefix(value, "gwref:raw/") || strings.HasPrefix(value, "gwref:own/") {
			names[name] = true
		}
	}
	var values []string
	for _, entry := range child {
		name, value, _ := strings.Cut(entry, "=")
		if names[name] {
			values = append(values, value)
		}
	}
	return values
}

func runExecFailure(stderr io.Writer, code int, knownSecrets ...string) int {
	message := "gw run: could not execute program"
	if code == 127 {
		message = "gw run: program not found"
	}
	fmt.Fprintln(stderr, scrubLaunchDiagnostic(message, knownSecrets))
	return code
}

func launchFailure(stderr io.Writer, command string, err error, knownSecrets ...string) int {
	if errors.Is(err, context.Canceled) {
		err = errors.New("interrupted")
	}
	fmt.Fprintln(stderr, scrubLaunchDiagnostic(command+": "+err.Error(), knownSecrets))
	switch {
	case errors.Is(err, gwclient.ErrRunUsage), errors.Is(err, gwclient.ErrForwardUsage),
		errors.Is(err, gwclient.ErrAWSUsage), errors.Is(err, gwclient.ErrHCloudUsage), errors.Is(err, gwclient.ErrServiceCAUsage):
		return exitUsage
	case errors.Is(err, gwclient.ErrForwardGrant), errors.Is(err, gwclient.ErrAWSGrant), errors.Is(err, gwclient.ErrHCloudGrant),
		errors.Is(err, gwclient.ErrRawGrant):
		return 4
	default:
		return exitError
	}
}

func scrubLaunchDiagnostic(message string, knownSecrets []string) string {
	return gwclient.FormatSafeDiagnostic(message, knownSecrets...)
}
