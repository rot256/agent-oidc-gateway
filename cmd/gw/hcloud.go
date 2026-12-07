package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const (
	hcloudEnvUsage = "Usage: gw env hcloud --out /absolute/path"
	hcloudHelpHint = "for help, run plain `hcloud <args>` (no gateway needed)"
)

func hasHCloudHelpArg(args []string) bool {
	for _, arg := range args {
		if strings.HasPrefix(arg, "-h") || strings.HasPrefix(arg, "--help") {
			return true
		}
	}
	return false
}

func hcloudLaunchFailure(stderr io.Writer, command string, args []string, err error, knownSecrets ...string) int {
	code := launchFailure(stderr, command, err, knownSecrets...)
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
	return execNativeTool(path, "hcloud", args, wiring.Environ(os.Environ()), stderr)
}

func runHCloudEnv(ctx context.Context, args []string, opts cliOptions) int {
	const command = "gw env hcloud"
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("out", "", "Write a fixed bearer to a new private shell file")
	if err := fs.Parse(args); errors.Is(err, flag.ErrHelp) {
		if !writeCheckedOutput(opts.stdout, opts.stderr, command, []byte(hcloudEnvUsage+"\n"), "") {
			return exitError
		}
		return exitOK
	} else if err != nil || fs.NArg() != 0 || *path == "" {
		fmt.Fprintln(opts.stderr, hcloudEnvUsage)
		return exitUsage
	}
	if err := gwclient.ValidateHCloudExportPath(*path); err != nil {
		return launchFailure(opts.stderr, command, err)
	}
	if isTerminal(opts.stdout) {
		fmt.Fprintln(opts.stderr, "gw env hcloud: redirect stdout to a pipe or file")
		return exitError
	}
	expires, err := gwclient.ExportHCloud(ctx, opts.sessionOptions(), *path)
	if err != nil {
		return launchFailure(opts.stderr, command, err)
	}
	return printExportStatus(opts, command, *path, expires)
}

func printExportStatus(opts cliOptions, command, path string, expires time.Time) int {
	status := fmt.Appendf(nil, "path: %s\nexpires_at: %s\n", gwclient.SanitizeDisplayText(path), expires.UTC().Format(time.RFC3339))
	if !writeCheckedOutput(opts.stdout, opts.stderr, command, status, "") {
		return exitError
	}
	return exitOK
}
