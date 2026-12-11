package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// runCF runs the native cf CLI with the gateway's forwarding URL as its API
// base and, when a Cloudflare grant is selectable, the grant's gateway bearer
// as its API token. Without one, commands that call the API get the
// gateway's answer saying how to get a grant; the others run unchanged.
// Without a gateway route, or when the gateway cannot be reached or used
// (down, locked, bearer limit), cf runs too, after a note on stderr. Usage
// errors, a malformed GW_CLOUDFLARE_GRANT or one the gateway refuses as a
// target for its scope, stop gw cf.
func runCF(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) int {
	if err := checkWrapDepth(opts.Getenv); err != nil {
		fmt.Fprintf(stderr, "gw cf: %s\n", err)
		return exitError
	}
	path, code := resolveNativeTool("cf", opts.Getenv, stderr)
	if code != exitOK {
		return code
	}
	wiring, err := gwclient.PrepareCloudflare(ctx, opts)
	var gatewayErr *gwclient.CloudflareGatewayError
	switch {
	case errors.Is(err, gwclient.ErrCloudflareOffline), errors.Is(err, gwclient.ErrCloudflareNotConfigured),
		errors.As(err, &gatewayErr):
		// cf still runs; only its API calls need the gateway.
		fmt.Fprintf(stderr, "gw cf: %s; cf commands that call the Cloudflare API will fail\n", gwclient.FormatClientError(err))
		wiring = gwclient.CloudflareNoRoute()
	case err != nil:
		return launchFailure(stderr, "gw cf", err)
	}
	env := wiring.Environ(os.Environ())
	if err := ctx.Err(); err != nil {
		return launchFailure(stderr, "gw cf", err)
	}
	return execNativeTool(path, "cf", args, env, stderr)
}
