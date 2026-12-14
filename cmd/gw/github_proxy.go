package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"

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
	proxy, err := gwclient.StartNativeGitHubProxy(ctx, opts.sessionOptions())
	if err != nil {
		return launchFailure(opts.stderr, "gw run", err)
	}
	defer proxy.Close()

	env, err := gwclient.GitHubProxyEnvironment(proxy, argv[0], gwclient.StripBootstrapEnv(os.Environ()))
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
			// gh displays the gateway's JSON advice. Git reports the HTTP
			// status alone, so attach the advice to its native failure.
			if argv[0] == "git" && proxy.GrantMissing() {
				fmt.Fprintln(opts.stderr, "gw run: Missing GitHub token grant. Run gw add github:token.")
			}
			if exit.ExitCode() < 0 {
				return exitError
			}
			return exit.ExitCode()
		}
	}
	return runExecFailure(opts.stderr, status)
}
