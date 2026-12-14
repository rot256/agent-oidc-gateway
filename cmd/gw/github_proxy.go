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
func runGitHubNative(ctx context.Context, argv []string, opts cliOptions, config ...gwclient.GitConfigEntry) int {
	paths, status := findNativeExecutablePaths(argv[0], opts.getenv)
	if len(paths) == 0 {
		return runExecFailure(opts.stderr, status)
	}
	session, err := gwclient.OpenGatewaySession(ctx, opts.sessionOptions())
	if err != nil {
		return launchFailure(opts.stderr, "gw run", err)
	}
	defer session.Close()
	proxy, err := session.StartGitHubProxy(ctx)
	if err != nil {
		if errors.Is(err, gwclient.ErrGitHubProxyGrant) {
			fmt.Fprintln(opts.stderr, "gw run:", err)
			return 4
		}
		return launchFailure(opts.stderr, "gw run", err)
	}
	defer proxy.Close()

	parent := os.Environ()
	if argv[0] == "gh" {
		if git, _ := findNativeExecutable("git", opts.getenv); git != "" {
			dir, err := filepath.Abs(filepath.Dir(git))
			if err != nil {
				return launchFailure(opts.stderr, "gw run", err)
			}
			parent = append(parent, "PATH="+dir+string(os.PathListSeparator)+os.Getenv("PATH"))
		}
	}
	env, err := gwclient.GitHubProxyEnvironment(proxy, parent)
	if err != nil {
		return launchFailure(opts.stderr, "gw run", err)
	}
	if len(config) != 0 {
		env, err = gwclient.AppendGitConfigEnv(env, config)
		if err != nil {
			return launchFailure(opts.stderr, "gw run", err)
		}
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
