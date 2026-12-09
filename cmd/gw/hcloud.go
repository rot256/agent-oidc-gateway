package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const hcloudHelpHint = "for help, run plain `hcloud <args>` (no gateway needed)"

func hasHCloudHelpArg(args []string) bool {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-h") || strings.HasPrefix(arg, "--help") {
			return true
		}
	}
	return false
}

func hcloudLaunchFailure(stderr io.Writer, command string, args []string, err error) int {
	code := launchFailure(stderr, command, err)
	if !errors.Is(err, context.Canceled) && hasHCloudHelpArg(args) {
		fmt.Fprintln(stderr, hcloudHelpHint)
	}
	return code
}

func runHCloud(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) int {
	if err := checkWrapDepth(opts.Getenv); err != nil {
		fmt.Fprintf(stderr, "gw hcloud: %s\n", err)
		return exitError
	}
	path, code := resolveNativeTool("hcloud", opts.Getenv, stderr)
	if code != exitOK {
		return code
	}
	var wiring gwclient.HCloudWiring
	if !gwclient.HCloudLocalCommand(args) {
		var err error
		wiring, err = gwclient.PrepareHCloud(ctx, opts)
		if err != nil {
			getenv := opts.Getenv
			if getenv == nil {
				getenv = os.Getenv
			}
			if getenv(gwclient.EnvHCloudProject) != "" ||
				!errors.Is(err, gwclient.ErrHCloudOffline) && !errors.Is(err, gwclient.ErrHCloudGrant) {
				return hcloudLaunchFailure(stderr, "gw hcloud", args, err)
			}
		}
	}
	defer wiring.FinishHandoff(ctx, false)
	if err := ctx.Err(); err != nil {
		return launchFailure(stderr, "gw hcloud", err)
	}
	if wiring.HasHandoff() {
		return runChildNativeTool(path, "hcloud", args, wiring.Environ(os.Environ()), stderr)
	}
	return execNativeTool(path, "hcloud", args, wiring.Environ(os.Environ()), stderr)
}
