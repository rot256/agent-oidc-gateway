package main

import (
	"context"
	"fmt"
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/ghproxy/wire"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const (
	envNativeGHGit = "BX_INTERNAL_NATIVE_GH_GIT"
	envNativeGH    = "BX_INTERNAL_NATIVE_GH"
)

// bx run opts into native GitHub proxying. bx gh and bx git retain their
// existing scoped API and SSH workflows.
func runGitHubNative(ctx context.Context, argv []string, opts cliOptions) exitCode {
	paths, status := findNativeExecutablePaths(argv[0], opts.getenv)
	if len(paths) == 0 {
		return runExecFailure(opts.stderr, status)
	}
	parent, err := withIncrementedWrapDepth(gwclient.StripBootstrapEnv(os.Environ()))
	if err != nil {
		fmt.Fprintf(opts.stderr, "bx run: %s\n", err)
		return exitError
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(opts.stderr, "bx run", err)
	}
	// Keep the local proxy alive while the supervised child handles forwarded
	// signals (e.g. SIGTERM cleanup); superviseChild owns signal forwarding and
	// cleanupProxy tears the proxy down explicitly once the child returns.
	proxyCtx, cancelProxy := context.WithCancel(context.WithoutCancel(ctx))
	proxy, err := gwclient.StartNativeGitHubProxy(proxyCtx, opts.sessionOptions(), argv[0] == "gh")
	if err != nil {
		cancelProxy()
		return launchFailure(opts.stderr, "bx run", err)
	}
	cleaned := false
	cleanupProxy := func() {
		if cleaned {
			return
		}
		cleaned = true
		cancelProxy()
		_ = proxy.Close()
		if err := proxy.SessionError(); err != nil {
			fmt.Fprintf(opts.stderr, "bx run: %s\n", gwclient.FormatClientError(err))
		}
		if proxy.TokenGrantMissing() {
			fmt.Fprintln(opts.stderr, "bx run: "+wire.TokenGrantAdvice)
		}
	}
	defer cleanupProxy()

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
	code, sig, started := superviseChild(paths, status, argv, env)
	cleanupProxy()
	if !started {
		return runExecFailure(opts.stderr, code)
	}
	if sig != 0 {
		dieBySignal(sig)
	}
	return code
}

func runGHBrowserHelper(args []string, opts cliOptions) exitCode {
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
