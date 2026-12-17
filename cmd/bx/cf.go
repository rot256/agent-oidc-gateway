package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// runCF runs the native cf CLI with Baxter's forwarding URL as its API
// base and, when a Cloudflare grant is selectable, the grant's Baxter bearer
// as its API token. Without one, commands that call the API get the
// Baxter's answer saying how to get a grant; the others run unchanged.
// Without a Baxter route, or when Baxter cannot be reached or used
// (down, locked, bearer limit), cf runs too, after a note on stderr. Usage
// errors, a malformed BX_CLOUDFLARE_GRANT or one Baxter refuses as a
// target for its scope, stop bx cf.
func runCF(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) exitCode {
	if err := checkWrapDepth(opts.Getenv); err != nil {
		fmt.Fprintf(stderr, "bx cf: %s\n", err)
		return exitError
	}
	var relay gwclient.ToolRelay
	defer relay.Close()
	path, code := resolveNativeTool("cf", opts.Getenv, stderr)
	if code != exitOK {
		return code
	}
	wiring, err := relay.PrepareCloudflare(ctx, opts)
	var gatewayErr *gwclient.CloudflareGatewayError
	switch {
	case errors.Is(err, gwclient.ErrCloudflareOffline), errors.Is(err, gwclient.ErrCloudflareNotConfigured),
		errors.As(err, &gatewayErr):
		// cf still runs; only its API calls need Baxter.
		fmt.Fprintf(stderr, "bx cf: %s; cf commands that call the Cloudflare API will fail\n", gwclient.FormatClientError(err))
		wiring = gwclient.CloudflareNoRoute()
	case err != nil:
		return launchFailure(stderr, "bx cf", err)
	}
	env := wiring.Environ(os.Environ())
	if err := ctx.Err(); err != nil {
		return launchFailure(stderr, "bx cf", err)
	}
	return runNativeWithRelay(path, "cf", args, env, stderr, &relay, gwclient.MaintainExisting(ctx, opts))
}
