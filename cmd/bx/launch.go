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

const runUsage = "Usage: bx run PROG [ARGS...]"

func runProgram(ctx context.Context, argv []string, opts cliOptions) exitCode {
	if len(argv) == 0 || argv[0] == "" {
		fmt.Fprintln(opts.stderr, runUsage)
		return exitUsage
	}
	if argv[0] == "gh" || argv[0] == "git" {
		return runGitHubNative(ctx, "bx run", argv, opts)
	}
	var paths []string
	var code exitCode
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
		fmt.Fprintf(opts.stderr, "bx run: %s\n", err)
		return exitError
	}
	var relay gwclient.ToolRelay
	defer relay.Close()
	env, err := relay.PrepareRun(ctx, opts.sessionOptions(), path, argv, parent)
	if err != nil {
		if filepath.Base(argv[0]) == "hcloud" {
			return hcloudLaunchFailure(opts.stderr, "bx run", argv[1:], err)
		}
		return launchFailure(opts.stderr, "bx run", err)
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(opts.stderr, "bx run", err)
	}
	keep := gwclient.MaintainExisting(ctx, opts.sessionOptions())
	if filepath.Base(argv[0]) == "aws" {
		if recorded, bound := gwclient.RecordedAWSSourceIP(ctx, opts.sessionOptions()); bound {
			code, started := superviseAWS(ctx, paths, code, argv, env, opts.sessionOptions(), recorded, relay.ChildFiles()...)
			if !started {
				return runExecFailure(opts.stderr, code)
			}
			return code
		}
	}
	if relay.Active() || keep {
		return runWithRelay(paths, code, argv, env, opts.stderr, &relay)
	}
	code = execProgramPaths(paths, code, argv, env)
	return runExecFailure(opts.stderr, code)
}

func runWithRelay(paths []string, status exitCode, argv, env []string, stderr io.Writer, relay *gwclient.ToolRelay) exitCode {
	code, sig, started := superviseWithSignals(paths, status, argv, env, true, relay.ChildFiles()...)
	if !started {
		return runExecFailure(stderr, code)
	}
	if sig != 0 {
		relay.Close()
		dieBySignal(sig)
	}
	return code
}

func runExecFailure(stderr io.Writer, code exitCode) exitCode {
	message := "bx run: could not execute program"
	if code == exitNotFound {
		message = "bx run: program not found"
	}
	fmt.Fprintln(stderr, message)
	return code
}

func launchFailure(stderr io.Writer, command string, err error) exitCode {
	fmt.Fprintf(stderr, "%s: %s\n", command, gwclient.FormatClientError(err))
	switch {
	case errors.Is(err, gwclient.ErrRunUsage),
		errors.Is(err, gwclient.ErrAWSUsage), errors.Is(err, gwclient.ErrHCloudUsage), errors.Is(err, gwclient.ErrCloudflareUsage),
		errors.Is(err, gwclient.ErrServiceCAUsage):
		return exitUsage
	case errors.Is(err, gwclient.ErrForwardGrant), errors.Is(err, gwclient.ErrAWSGrant), errors.Is(err, gwclient.ErrHCloudGrant),
		errors.Is(err, gwclient.ErrRawGrant), errors.Is(err, gwclient.ErrStoredGrant):
		return exitMissingGrant
	default:
		return exitError
	}
}
