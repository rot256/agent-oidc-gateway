package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

// runCF launches the native CLI. Its private relay authenticates to Baxter
// over mTLS, and Baxter checks the selected grant when an API call arrives.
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
	return runNativeWithRelay(path, "cf", args, env, stderr, &relay)
}
