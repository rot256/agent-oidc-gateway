package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"syscall"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/sys/unix"
)

func findExecutable(tool string, getenv gwclient.GetenvFunc) (string, int) {
	if getenv == nil {
		getenv = commandGetenv
	}
	blocked := false
	for dir := range strings.SplitSeq(getenv("PATH"), ":") {
		candidate := tool
		if dir != "" {
			candidate = dir + "/" + tool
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

func resolveNativeTool(tool string, getenv gwclient.GetenvFunc, stderr io.Writer) (string, int) {
	path, code := findExecutable(tool, getenv)
	switch code {
	case 126:
		fmt.Fprintf(stderr, "gw %s: %s is not executable\n", tool, tool)
	case 127:
		fmt.Fprintf(stderr, "gw %s: %s not found in PATH\n", tool, tool)
	}
	return path, code
}

func execNativeTool(path, tool string, args, environ []string, stderr io.Writer) int {
	err := syscall.Exec(path, append([]string{tool}, args...), environ)
	if errors.Is(err, os.ErrNotExist) {
		fmt.Fprintf(stderr, "gw %s: %s not found\n", tool, tool)
		return 127
	}
	fmt.Fprintf(stderr, "gw %s: could not execute %s\n", tool, tool)
	return 126
}
