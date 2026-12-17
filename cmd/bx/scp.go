package main

import (
	"context"
	"os"
	"path/filepath"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// Let scp implement the file protocol, quoting and glob handling. Its
// remote shell goes through the same destination selection as bx ssh.
func runSCP(ctx context.Context, args []string, opts cliOptions) exitCode {
	path, code := resolveNativeTool("scp", opts.getenv, opts.stderr)
	if code != exitOK {
		return code
	}
	self, err := os.Executable()
	if err != nil {
		return launchFailure(opts.stderr, "bx scp", err)
	}
	dir, err := os.MkdirTemp("", "bx-scp-")
	if err != nil {
		return launchFailure(opts.stderr, "bx scp", err)
	}
	defer os.RemoveAll(dir)
	bridge := filepath.Join(dir, "ssh")
	if err := os.Symlink(self, bridge); err != nil {
		return launchFailure(opts.stderr, "bx scp", err)
	}
	// Enroll here if needed so the bootstrap token never enters scp.
	if opts.getenv(gwclient.EnvOrigin) != "" && (opts.getenv(gwclient.EnvClientToken) != "" || opts.getenv(gwclient.EnvClientTokenFile) != "") {
		opt := opts.sessionOptions()
		opt.Mode = gwclient.CallModeWrapper
		s, err := gwclient.OpenGatewaySession(ctx, opt)
		if err != nil {
			return launchFailure(opts.stderr, "bx scp", err)
		}
		_ = s.Close()
	}
	env, err := withIncrementedWrapDepth(gwclient.StripBootstrapEnv(os.Environ()))
	if err != nil {
		return launchFailure(opts.stderr, "bx scp", err)
	}
	argv := append([]string{"scp", "-S", bridge}, args...)
	gwclient.MaintainExisting(ctx, opts.sessionOptions())
	code, sig, started := superviseWithSignals([]string{path}, exitNotFound, argv, env, true)
	if !started {
		return runExecFailure(opts.stderr, code)
	}
	if sig != 0 {
		_ = os.RemoveAll(dir)
		dieBySignal(sig)
	}
	return code
}
