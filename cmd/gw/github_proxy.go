package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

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

	parent := os.Environ()
	if argv[0] == "gh" {
		parent, err = withGitShim(parent, proxy.Dir, opts)
		if err != nil {
			return launchFailure(opts.stderr, "gw run", err)
		}
	}
	env, err := gwclient.GitHubProxyEnvironment(proxy, argv[0], parent)
	if err != nil {
		return launchFailure(opts.stderr, "gw run", err)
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

// withGitShim skips the gw Git wrapper for gh's Git subprocesses. Put only
// Git ahead of the caller's search path, so other programs keep their order.
func withGitShim(env []string, invocationDir string, opts cliOptions) ([]string, error) {
	getenv := opts.getenv
	if getenv == nil {
		getenv = commandGetenv
	}
	paths, _ := findExecutablePathsWithOptions("git", getenv, opts.cwd, false)
	self := gwclient.SelfExecutableInfo()
	if len(paths) < 2 || !gwclient.IsSameFileAs(paths[0], self) {
		return env, nil
	}
	for _, path := range paths[1:] {
		if gwclient.IsSameFileAs(path, self) {
			continue
		}
		git, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		dir, err := os.MkdirTemp(invocationDir, "git-")
		if err != nil {
			return nil, err
		}
		if err := os.Symlink(git, filepath.Join(dir, "git")); err != nil {
			return nil, err
		}
		return append(env, "PATH="+dir+string(os.PathListSeparator)+getenv("PATH")), nil
	}
	return env, nil
}
