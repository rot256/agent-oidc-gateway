package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

func runAWS(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) exitCode {
	if err := checkWrapDepth(opts.Getenv); err != nil {
		fmt.Fprintf(stderr, "bx aws: %s\n", err)
		return exitError
	}
	path, code := resolveNativeTool("aws", opts.Getenv, stderr)
	if code != exitOK {
		return code
	}
	if !validAWSArgs(args, stderr) {
		return exitUsage
	}
	var relay gwclient.ToolRelay
	defer relay.Close()
	env, err := relay.PrepareAWSCLI(ctx, opts, os.Environ())
	if err != nil {
		return launchFailure(stderr, "bx aws", err)
	}
	if err := ctx.Err(); err != nil {
		return launchFailure(stderr, "bx aws", err)
	}
	return runNativeWithRelay(path, "aws", args, env, stderr, &relay)
}

func validAWSArgs(args []string, stderr io.Writer) bool {
	for _, arg := range args {
		flag, _, _ := strings.Cut(arg, "=")
		switch flag {
		case "--endpoint-url", "--profile", "--no-sign-request", "--ca-bundle", "--no-verify-ssl":
			fmt.Fprintf(stderr, "bx aws: %s is incompatible with the private AWS relay\n", flag)
			return false
		}
	}
	return true
}
