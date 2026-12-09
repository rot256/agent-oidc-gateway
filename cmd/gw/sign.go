package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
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
		return execNativeSignProgram(res.NativeProgram, args, commandGetenv, res.NativeEnv, stderr)
	}
	return res.ExitCode
}

func execNativeSignProgram(program string, args []string, getenv gwclient.GetenvFunc, env []string, stderr io.Writer) int {
	prog := program
	if prog == "" || isSameExecutable(prog, getenv) {
		prog = "ssh-keygen"
	}
	nextEnv, err := withIncrementedWrapDepth(env)
	if err != nil {
		fmt.Fprintf(stderr, "gw: %s\n", err)
		return exitError
	}
	paths, status := findNativeExecutablePaths(prog, getenv)
	if len(paths) == 0 {
		if status == 126 {
			fmt.Fprintf(stderr, "gw: %s is not executable\n", gwclient.SanitizeDisplayText(prog))
		} else if strings.ContainsRune(prog, '/') {
			fmt.Fprintf(stderr, "gw: %s not found\n", gwclient.SanitizeDisplayText(prog))
		} else {
			fmt.Fprintf(stderr, "gw: %s not found in PATH\n", gwclient.SanitizeDisplayText(prog))
		}
		return status
	}
	code := execProgramPaths(paths, status, append([]string{prog}, args...), nextEnv)
	if code == 127 {
		fmt.Fprintf(stderr, "gw: %s not found\n", gwclient.SanitizeDisplayText(prog))
		return 127
	}
	fmt.Fprintf(stderr, "gw: could not execute %s\n", gwclient.SanitizeDisplayText(prog))
	return 126
}
