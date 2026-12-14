package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const envNativeGHGit = "GW_INTERNAL_NATIVE_GH_GIT"

// gw run opts into native GitHub proxying. gw gh and gw git retain their
// existing scoped API and SSH workflows.
func runGitHubNative(ctx context.Context, argv []string, opts cliOptions) int {
	paths, status := findNativeExecutablePaths(argv[0], opts.getenv)
	if len(paths) == 0 {
		return runExecFailure(opts.stderr, status)
	}
	parent, err := withIncrementedWrapDepth(gwclient.StripBootstrapEnv(os.Environ()))
	if err != nil {
		fmt.Fprintf(opts.stderr, "gw run: %s\n", err)
		return exitError
	}
	proxy, err := gwclient.StartNativeGitHubProxy(ctx, opts.sessionOptions(), argv[0] == "gh")
	if err != nil {
		return launchFailure(opts.stderr, "gw run", err)
	}
	defer func() {
		_ = proxy.Close()
		if err := proxy.SessionError(); err != nil {
			fmt.Fprintf(opts.stderr, "gw run: %s\n", gwclient.FormatClientError(err))
		}
		if proxy.TokenGrantMissing() {
			fmt.Fprintln(opts.stderr, "gw run: "+wire.TokenGrantAdvice)
		}
	}()

	env, err := gwclient.GitHubProxyEnvironment(proxy.Invocation, argv[0], parent)
	if err != nil {
		return launchFailure(opts.stderr, "gw run", err)
	}
	if argv[0] == "gh" {
		env = append(env, envNativeGHGit+"=1")
	}
	for _, path := range paths {
		cmd := exec.CommandContext(ctx, path, argv[1:]...)
		cmd.Dir, cmd.Env = opts.cwd, env
		cmd.Stdin, cmd.Stdout, cmd.Stderr = opts.stdin, opts.stdout, opts.stderr
		err := cmd.Run()
		if err == nil {
			return 0
		}
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			if exit.ExitCode() < 0 {
				return exitError
			}
			return exit.ExitCode()
		}
	}
	return runExecFailure(opts.stderr, status)
}
