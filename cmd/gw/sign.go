package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

func runDefaultSigningKeyHelper(args []string, stdout, stderr io.Writer) int {
	if len(args) != 0 {
		fmt.Fprintln(stderr, "gw: unexpected argument")
		return exitUsage
	}
	if !writeCheckedOutput(stdout, stderr, "gw", []byte("key::"+gwclient.GitSigningKeySentinel+"\n"), "") {
		return exitError
	}
	return exitOK
}

func runSignHelper(ctx context.Context, args []string, stderr io.Writer) int {
	res, err := gwclient.RunSignHelper(ctx, args, gwclient.SignHelperOptions{
		Getenv:  commandGetenv,
		Environ: os.Environ(),
		Now:     time.Now,
		Stderr:  stderr,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, syscall.EPIPE) {
			return exitError
		}
		fmt.Fprintf(stderr, "gw: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		return exitError
	}
	if res.Action == gwclient.SignHelperActionNative {
		return execNativeSSHKeygen(args, commandGetenv, res.NativeEnv, stderr)
	}
	return res.ExitCode
}

func execNativeSSHKeygen(args []string, getenv gwclient.GetenvFunc, env []string, stderr io.Writer) int {
	nextEnv, err := withIncrementedWrapDepth(env)
	if err != nil {
		fmt.Fprintf(stderr, "gw: %s\n", err)
		return exitError
	}
	paths, status := findNativeExecutablePaths("ssh-keygen", getenv)
	if len(paths) == 0 {
		if status == 126 {
			fmt.Fprintln(stderr, "gw: ssh-keygen is not executable")
		} else {
			fmt.Fprintln(stderr, "gw: ssh-keygen not found in PATH")
		}
		return status
	}
	code := execProgramPaths(paths, status, append([]string{"ssh-keygen"}, args...), nextEnv)
	if code == 127 {
		fmt.Fprintln(stderr, "gw: ssh-keygen not found")
		return 127
	}
	fmt.Fprintln(stderr, "gw: could not execute ssh-keygen")
	return 126
}
