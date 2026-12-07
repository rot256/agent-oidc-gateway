package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

const tokenEnvUsage = "Usage: gw env token SECRET@https://host[:port] --out /absolute/path"

func runTokenEnv(ctx context.Context, args []string, opts cliOptions) int {
	const command = "gw env token"
	if len(args) > 0 && (args[0] == "--help" || args[0] == "-h") {
		if !writeCheckedOutput(opts.stdout, opts.stderr, command, []byte(tokenEnvUsage+"\n"), "") {
			return exitError
		}
		return exitOK
	}
	if len(args) < 2 {
		fmt.Fprintln(opts.stderr, tokenEnvUsage)
		return exitUsage
	}
	fs := flag.NewFlagSet(command, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	path := fs.String("out", "", "Write a forwarding bearer to a new private shell file")
	if err := fs.Parse(args[1:]); errors.Is(err, flag.ErrHelp) {
		if !writeCheckedOutput(opts.stdout, opts.stderr, command, []byte(tokenEnvUsage+"\n"), "") {
			return exitError
		}
		return exitOK
	} else if err != nil || fs.NArg() != 0 || *path == "" {
		fmt.Fprintln(opts.stderr, tokenEnvUsage)
		return exitUsage
	}
	if err := gwclient.ValidateTokenExport(args[0], *path); err != nil {
		return launchFailure(opts.stderr, command, err)
	}
	if isTerminal(opts.stdout) {
		fmt.Fprintln(opts.stderr, "gw env token: redirect stdout to a pipe or file")
		return exitError
	}
	expires, err := gwclient.ExportToken(ctx, opts.sessionOptions(), args[0], *path)
	if err != nil {
		return launchFailure(opts.stderr, command, err)
	}
	return printExportStatus(opts, command, *path, expires)
}
