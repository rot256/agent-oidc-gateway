package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const (
	hcloudEnvUsage = "Usage: gw env hcloud --out /absolute/path"
	hcloudUseUsage = "Usage: gw use hcloud PROJECT | gw use none hcloud"
)

func runHCloud(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) int {
	path, code := resolveNativeTool("hcloud", opts.Getenv, stderr)
	if code != exitOK {
		return code
	}
	// An unconfigured workspace can run local hcloud commands. Once gateway
	// setup is present, a failed preparation must stop before native exec.
	wiring, err := gwclient.PrepareHCloud(ctx, opts)
	if err != nil && !errors.Is(err, gwclient.ErrHCloudOffline) {
		return hcloudFailure(stderr, "gw hcloud", err)
	}
	defer wiring.FinishHandoff(ctx, false)
	if err := ctx.Err(); err != nil {
		return hcloudFailure(stderr, "gw hcloud", err)
	}
	return execNativeTool(path, "hcloud", args, wiring.Environ(os.Environ()), stderr)
}

func runHCloudUse(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) int {
	var project string
	switch {
	case len(args) == 2 && args[0] == "none" && args[1] == "hcloud":
	case len(args) == 2 && args[0] == "hcloud" && args[1] != "":
		project = args[1]
	default:
		fmt.Fprintln(stderr, hcloudUseUsage)
		return exitUsage
	}
	if err := gwclient.SetHCloudSelection(ctx, opts, project); err != nil {
		return hcloudFailure(stderr, "gw use hcloud", err)
	}
	return exitOK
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
		return hcloudFailure(opts.stderr, command, err)
	}
	if isTerminal(opts.stdout) {
		fmt.Fprintln(opts.stderr, "gw env hcloud: redirect stdout to a pipe or file")
		return exitError
	}
	expires, err := gwclient.ExportHCloud(ctx, opts.sessionOptions(), *path)
	if err != nil {
		return hcloudFailure(opts.stderr, command, err)
	}
	status := fmt.Appendf(nil, "path: %s\nexpires_at: %s\n", gwclient.SanitizeDisplayText(*path), expires.UTC().Format(time.RFC3339))
	if !writeCheckedOutput(opts.stdout, opts.stderr, command, status, "") {
		return exitError
	}
	return exitOK
}

func hcloudFailure(stderr io.Writer, command string, err error) int {
	if errors.Is(err, context.Canceled) {
		err = errors.New("interrupted")
	}
	fmt.Fprintf(stderr, "%s: %s\n", command, gwclient.SanitizeDisplayText(err.Error()))
	switch {
	case errors.Is(err, gwclient.ErrHCloudUsage):
		return exitUsage
	case errors.Is(err, gwclient.ErrHCloudGrant):
		return 4
	default:
		return exitError
	}
}
