package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"syscall"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const (
	envNativeGHGit = "BX_INTERNAL_NATIVE_GH_GIT"
	envNativeGH    = "BX_INTERNAL_NATIVE_GH"
)

// bx run opts into native GitHub proxying. bx gh and bx git retain their
// existing scoped API and SSH workflows.
func runGitHubNative(ctx context.Context, argv []string, opts cliOptions) int {
	paths, status := findNativeExecutablePaths(argv[0], opts.getenv)
	if len(paths) == 0 {
		return runExecFailure(opts.stderr, status)
	}
	parent, err := withIncrementedWrapDepth(gwclient.StripBootstrapEnv(os.Environ()))
	if err != nil {
		fmt.Fprintf(opts.stderr, "bx run: %s\n", err)
		return exitError
	}
	proxy, err := gwclient.StartNativeGitHubProxy(ctx, opts.sessionOptions(), argv[0] == "gh")
	if err != nil {
		return launchFailure(opts.stderr, "bx run", err)
	}
	defer func() {
		_ = proxy.Close()
		if err := proxy.SessionError(); err != nil {
			fmt.Fprintf(opts.stderr, "bx run: %s\n", gwclient.FormatClientError(err))
		}
		if proxy.TokenGrantMissing() {
			fmt.Fprintln(opts.stderr, "bx run: "+wire.TokenGrantAdvice)
		}
	}()

	env, err := gwclient.GitHubProxyEnvironment(proxy.Invocation, argv[0], parent)
	if err != nil {
		return launchFailure(opts.stderr, "bx run", err)
	}
	if argv[0] == "gh" {
		env = append(env, envNativeGHGit+"=1", envNativeGH+"=1")
		if selfExe, exeErr := os.Executable(); exeErr == nil {
			env = gwclient.WrapGitHubProxyBrowserEnv(parent, env, selfExe, proxy.URL)
		}
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(opts.stderr, "bx run", err)
	}
	for _, path := range paths {
		cmd := exec.Command(path, argv[1:]...)
		cmd.Dir, cmd.Env = opts.cwd, env
		cmd.Stdin, cmd.Stdout, cmd.Stderr = opts.stdin, opts.stdout, opts.stderr
		if err := cmd.Start(); err != nil {
			switch {
			case errors.Is(err, os.ErrNotExist):
				// ENOENT on an existing file means a missing #! interpreter or
				// dynamic loader rather than a vanished PATH entry.
				if _, statErr := os.Stat(path); statErr == nil {
					return runExecFailure(opts.stderr, 126)
				}
				continue
			case errors.Is(err, syscall.ENOTDIR),
				errors.Is(err, syscall.ESTALE), errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.ETIMEDOUT):
				continue
			case errors.Is(err, syscall.EACCES):
				status = 126
				continue
			default:
				return runExecFailure(opts.stderr, 126)
			}
		}
		stopCancel := context.AfterFunc(ctx, func() {
			if cmd.Process != nil {
				_ = cmd.Process.Signal(syscall.SIGTERM)
			}
		})
		waitErr := cmd.Wait()
		stopCancel()
		if waitErr == nil {
			return 0
		}
		var exit *exec.ExitError
		if errors.As(waitErr, &exit) {
			if ws, ok := exit.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
				return 128 + int(ws.Signal())
			}
			if exit.ExitCode() < 0 {
				return exitError
			}
			return exit.ExitCode()
		}
		return exitError
	}
	return runExecFailure(opts.stderr, status)
}

func runGHBrowserHelper(args []string, opts cliOptions) int {
	if len(args) < 1 {
		fmt.Fprintln(opts.stderr, "bx browser: missing browser selector")
		return exitUsage
	}
	spec, cleanEnv, ok := gwclient.CleanGitHubProxyBrowserEnv(os.Environ(), args[0])
	if !ok {
		fmt.Fprintln(opts.stderr, "bx browser: browser command not set")
		return exitError
	}
	parts, err := gwclient.SplitBrowserCommand(spec)
	if err != nil {
		fmt.Fprintf(opts.stderr, "bx browser: %s\n", err)
		return exitError
	}
	paths, status := findExecutablePaths(parts[0], opts.getenv)
	if len(paths) == 0 {
		return runExecFailure(opts.stderr, status)
	}
	argv := append(parts, args[1:]...)
	code := execProgramPaths(paths, status, argv, cleanEnv)
	return runExecFailure(opts.stderr, code)
}
