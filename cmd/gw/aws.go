package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/sys/unix"
)

func (opts cliOptions) awsSessionOptions() gwclient.SessionOptions {
	return gwclient.SessionOptions{Cwd: opts.cwd, Getenv: opts.getenv, Now: opts.nowFn}
}

func printAWSUsage(w io.Writer, verb string) {
	switch verb {
	case "aws-ip":
		fmt.Fprintln(w, "Usage: gw aws-ip")
	case "env":
		fmt.Fprintln(w, "Usage: gw env aws")
	case "use":
		fmt.Fprintln(w, "Usage: gw use aws TARGET [IP] | gw use none aws")
	}
}

func runAWS(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) int {
	path, code := findAWS(opts.Getenv)
	switch code {
	case 126:
		fmt.Fprintln(stderr, "gw aws: aws is not executable")
		return code
	case 127:
		fmt.Fprintln(stderr, "gw aws: aws not found in PATH")
		return code
	}
	wiring, config, err := gwclient.PrepareAWSExec(ctx, opts)
	if err != nil {
		return awsFailure(stderr, "gw aws", err)
	}
	defer config.Close()
	if err := ctx.Err(); err != nil {
		return awsFailure(stderr, "gw aws", err)
	}
	err = syscall.Exec(path, append([]string{"aws"}, args...), wiring.Environ(os.Environ()))
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(stderr, "gw aws: aws not found")
		return 127
	}
	fmt.Fprintln(stderr, "gw aws: could not execute aws")
	return 126
}

func findAWS(getenv gwclient.GetenvFunc) (string, int) {
	return findExecutable("aws", getenv)
}

func findExecutable(name string, getenv gwclient.GetenvFunc) (string, int) {
	path := getenv("PATH")
	blocked := false
	for _, dir := range strings.Split(path, ":") {
		candidate := name
		if dir != "" {
			candidate = dir + "/" + name
		}
		st, err := os.Stat(candidate)
		if err != nil {
			if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
				blocked = true
			}
			continue
		}
		if st.Mode().IsRegular() && unix.Faccessat(unix.AT_FDCWD, candidate, unix.X_OK, unix.AT_EACCESS) == nil {
			return candidate, exitOK
		}
		blocked = blocked || !st.IsDir()
	}
	if blocked {
		return "", 126
	}
	return "", 127
}

func runAWSEnv(ctx context.Context, args []string, opts gwclient.SessionOptions, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] != "aws" {
		printAWSUsage(stderr, "env")
		return exitUsage
	}
	if isTerminal(stdout) {
		fmt.Fprintln(stderr, "gw env aws: redirect stdout to a file, then source it")
		return exitError
	}
	w, err := gwclient.PrepareAWSExport(ctx, opts)
	if err != nil {
		return awsFailure(stderr, "gw env aws", err)
	}
	// The script contains quoted local paths, not display text. Do not
	// transform it with a display scrubber.
	var buf bytes.Buffer
	if err := w.WriteShell(&buf); err != nil {
		return awsFailure(stderr, "gw env aws", err)
	}
	if !writeCheckedOutput(stdout, stderr, "gw env aws", buf.Bytes(), "") {
		return exitError
	}
	return exitOK
}

func runAWSUse(ctx context.Context, args []string, opts gwclient.SessionOptions, stderr io.Writer) int {
	var sel gwclient.AWSSelection
	switch {
	case len(args) == 2 && args[0] == "none" && args[1] == "aws":
	case (len(args) == 2 || len(args) == 3) && args[0] == "aws":
		ip := ""
		if len(args) == 3 {
			ip = args[2]
			if ip == "" {
				return awsFailure(stderr, "gw use aws", gwclient.ErrAWSUsage)
			}
		}
		var err error
		sel, err = gwclient.ParseAWSSelection(args[1], ip)
		if err != nil {
			return awsFailure(stderr, "gw use aws", err)
		}
	default:
		printAWSUsage(stderr, "use")
		return exitUsage
	}
	if err := gwclient.SetAWSSelection(ctx, opts, sel); err != nil {
		return awsFailure(stderr, "gw use", err)
	}
	return exitOK
}

func runAWSIP(ctx context.Context, args []string, opts cliOptions) int {
	if len(args) != 0 {
		printAWSUsage(opts.stderr, "aws-ip")
		return exitUsage
	}
	var ip string
	var err error
	if opts.resolveAutoIP != nil {
		ip, err = opts.resolveAutoIP(ctx, opts.getenv)
	} else {
		ip, err = gwclient.AWSPublicIPv4(ctx)
	}
	if err != nil {
		return awsFailure(opts.stderr, "gw aws-ip", err)
	}
	out := []byte(gwclient.SanitizeDisplayText(ip) + "\n")
	if !writeCheckedOutput(opts.stdout, opts.stderr, "gw aws-ip", out, "") {
		return exitError
	}
	return exitOK
}

func runAWSHelper(ctx context.Context, argv []string, stdout, stderr io.Writer) int {
	if isTerminal(stdout) {
		fmt.Fprintln(stderr, "gw AWS credentials: stdout must be a pipe or file")
		return exitError
	}
	if len(argv) < 2 || len(argv) > 3 || len(argv) == 3 && argv[2] == "" {
		fmt.Fprintln(stderr, "gw AWS credentials: invalid helper arguments")
		return exitError
	}
	var ip string
	if len(argv) == 3 {
		ip = argv[2]
	}
	sel, err := gwclient.ParseAWSSelection(argv[1], ip)
	if err != nil {
		fmt.Fprintln(stderr, "gw AWS credentials: invalid helper arguments")
		return exitError
	}
	creds, err := gwclient.ReadAWSCredentialProcess(ctx, argv[0], sel, gwclient.SessionOptions{Getenv: os.Getenv, Now: time.Now})
	if err != nil {
		fmt.Fprintf(stderr, "gw AWS credentials: %s\n", gwclient.SanitizeDisplayText(err.Error()))
		return exitError
	}
	// The credential_process JSON is a machine protocol, not display text.
	out, err := json.Marshal(creds)
	if err != nil {
		fmt.Fprintln(stderr, "gw AWS credentials: could not encode credentials")
		return exitError
	}
	if !writeCheckedOutput(stdout, stderr, "gw AWS credentials", append(out, '\n'), "") {
		return exitError
	}
	return exitOK
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	_, err := unix.IoctlGetTermios(int(f.Fd()), unix.TCGETS)
	return err == nil
}

func awsFailure(stderr io.Writer, command string, err error) int {
	if errors.Is(err, context.Canceled) {
		fmt.Fprintf(stderr, "%s: interrupted\n", command)
		return exitError
	}
	fmt.Fprintf(stderr, "%s: %s\n", command, gwclient.SanitizeDisplayText(err.Error()))
	switch {
	case errors.Is(err, gwclient.ErrAWSUsage):
		return exitUsage
	case errors.Is(err, gwclient.ErrAWSGrant):
		return 4
	default:
		return exitError
	}
}
