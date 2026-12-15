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

func runSignHelper(ctx context.Context, args []string, stderr io.Writer) exitCode {
	warner := gwclient.NewLegacyWarner(stderr)
	wrappedGetenv := gwclient.WrapLegacyEnv(commandGetenv, os.LookupEnv, warner)
	res, err := gwclient.RunSignHelper(ctx, args, gwclient.SignHelperOptions{
		Getenv:  wrappedGetenv,
		Environ: os.Environ(),
		Now:     time.Now,
		Stderr:  stderr,
	})
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, syscall.EPIPE) {
			return exitError
		}
		fmt.Fprintf(stderr, "bx: %s\n", gwclient.FormatClientError(err))
		return exitError
	}
	if res.Action == gwclient.SignHelperActionNative {
		return execNativeSignProgram(res.NativeProgram, args, commandGetenv, res.NativeEnv, stderr)
	}
	return exitCode(res.ExitCode)
}

func execNativeSignProgram(program string, args []string, getenv gwclient.GetenvFunc, env []string, stderr io.Writer) exitCode {
	prog := program
	if prog == "" || isSameExecutable(prog, getenv) {
		prog = "ssh-keygen"
	}
	nextEnv, err := withIncrementedWrapDepth(env)
	if err != nil {
		fmt.Fprintf(stderr, "bx: %s\n", err)
		return exitError
	}
	paths, status := findNativeExecutablePaths(prog, getenv)
	if len(paths) == 0 {
		if status == exitNotExecutable {
			fmt.Fprintf(stderr, "bx: %s is not executable\n", gwclient.SanitizeDisplayText(prog))
		} else if strings.ContainsRune(prog, '/') {
			fmt.Fprintf(stderr, "bx: %s not found\n", gwclient.SanitizeDisplayText(prog))
		} else {
			fmt.Fprintf(stderr, "bx: %s not found in PATH\n", gwclient.SanitizeDisplayText(prog))
		}
		return status
	}
	code := execProgramPaths(paths, status, append([]string{prog}, args...), nextEnv)
	if code == exitNotFound {
		fmt.Fprintf(stderr, "bx: %s not found\n", gwclient.SanitizeDisplayText(prog))
		return exitNotFound
	}
	fmt.Fprintf(stderr, "bx: could not execute %s\n", gwclient.SanitizeDisplayText(prog))
	return exitNotExecutable
}
