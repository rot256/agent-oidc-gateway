package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/cfcli"
	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// runCF runs the native cf CLI. Commands that call the Cloudflare API get the
// gateway's forwarding URL as their API base and a gateway bearer as their
// API token; every other invocation (help, version, dry runs, local
// development) runs unchanged and needs no grant.
func runCF(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) int {
	if err := checkWrapDepth(opts.Getenv); err != nil {
		fmt.Fprintf(stderr, "gw cf: %s\n", err)
		return exitError
	}
	path, code := resolveNativeTool("cf", opts.Getenv, stderr)
	if code != exitOK {
		return code
	}
	env := gwclient.StripBootstrapEnv(os.Environ())
	if cfcli.NeedsGateway(args) {
		wiring, err := gwclient.PrepareCloudflare(ctx, opts)
		if err != nil {
			return launchFailure(stderr, "gw cf", err)
		}
		env = wiring.Environ(env)
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(stderr, "gw cf", err)
	}
	return execNativeTool(path, "cf", args, env, stderr)
}
