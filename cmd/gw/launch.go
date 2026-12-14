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
	if argv[0] == "gh" {
		args, proxy, err := planGitHubCLI(ctx, argv[1:], opts)
		if err != nil {
			fmt.Fprintln(opts.stderr, "gw run:", err)
			return exitUsage
		}
		argv = append([]string{"gh"}, args...)
		if proxy {
			return runGitHubNative(ctx, argv, opts)
		}
	}
	if argv[0] == "git" {
		plan, err := planGitHubGit(ctx, argv[1:], opts)
		if err != nil {
			fmt.Fprintln(opts.stderr, "gw run:", err)
			return exitUsage
		}
		if plan != nil {
			return runGitHubNative(ctx, append([]string{"git"}, plan.args...), opts, plan.config...)
		}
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
	env, err := gwclient.PrepareRun(ctx, opts.sessionOptions(), path, argv, parent)
	if err != nil {
		if filepath.Base(argv[0]) == "hcloud" {
			return hcloudLaunchFailure(opts.stderr, "gw run", argv[1:], err)
		}
		return launchFailure(opts.stderr, "gw run", err)
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(opts.stderr, "gw run", err)
	}
	if filepath.Base(argv[0]) == "aws" {
		if recorded, bound := gwclient.RecordedAWSSourceIP(ctx, opts.sessionOptions()); bound {
			code, started := superviseAWS(ctx, paths, code, argv, env, opts.sessionOptions(), recorded)
			if !started {
				return runExecFailure(opts.stderr, code)
			}
			return code
		}
	}
	code = execProgramPaths(paths, code, argv, env)
	return runExecFailure(opts.stderr, code)
}

func runExecFailure(stderr io.Writer, code int) int {
	message := "gw run: could not execute program"
	if code == 127 {
		message = "gw run: program not found"
	}
	fmt.Fprintln(stderr, message)
	return code
}

func launchFailure(stderr io.Writer, command string, err error) int {
	fmt.Fprintf(stderr, "%s: %s\n", command, gwclient.FormatClientError(err))
	switch {
	case errors.Is(err, gwclient.ErrRunUsage),
		errors.Is(err, gwclient.ErrAWSUsage), errors.Is(err, gwclient.ErrHCloudUsage), errors.Is(err, gwclient.ErrCloudflareUsage),
		errors.Is(err, gwclient.ErrServiceCAUsage):
		return exitUsage
	case errors.Is(err, gwclient.ErrForwardGrant), errors.Is(err, gwclient.ErrAWSGrant), errors.Is(err, gwclient.ErrHCloudGrant),
		errors.Is(err, gwclient.ErrRawGrant), errors.Is(err, gwclient.ErrStoredGrant):
		return 4
	default:
		return exitError
	}
}
