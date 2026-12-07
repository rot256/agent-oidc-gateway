package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/sys/unix"
)

func findExecutable(tool string, getenv gwclient.GetenvFunc) (string, int) {
	paths, code := findExecutablePaths(tool, getenv)
	if len(paths) == 0 {
		return "", code
	}
	return paths[0], exitOK
}

func findExecutablePaths(tool string, getenv gwclient.GetenvFunc) ([]string, int) {
	if getenv == nil {
		getenv = commandGetenv
	}
	if strings.ContainsRune(tool, '/') {
		if code := executableStatus(tool); code == exitOK {
			return []string{tool}, 127
		} else {
			return nil, code
		}
	}
	var paths []string
	status := 127
	for dir := range strings.SplitSeq(getenv("PATH"), ":") {
		candidate := tool
		if dir != "" {
			candidate = dir + "/" + tool
		}
		switch executableStatus(candidate) {
		case exitOK:
			paths = append(paths, candidate)
		case 126:
			status = 126
		}
	}
	return paths, status
}

func executableStatus(path string) int {
	st, err := os.Stat(path)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ENOTDIR) {
		return 127
	}
	if err != nil || !st.Mode().IsRegular() ||
		unix.Faccessat(unix.AT_FDCWD, path, unix.X_OK, unix.AT_EACCESS) != nil {
		return 126
	}
	return exitOK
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
	code := execProgram(path, append([]string{tool}, args...), environ)
	if code == 127 {
		fmt.Fprintf(stderr, "gw %s: %s not found\n", tool, tool)
		return 127
	}
	fmt.Fprintf(stderr, "gw %s: could not execute %s\n", tool, tool)
	return 126
}

func execProgram(path string, argv, environ []string) int {
	return execProgramPaths([]string{path}, 127, argv, environ)
}

// A missing interpreter or an access failure can leave a later PATH entry
// runnable. An exec format error is reported without invoking a shell.
func execProgramPaths(paths []string, status int, argv, environ []string) int {
	for _, sig := range inheritedIgnoredSignals {
		signal.Ignore(sig)
	}
	for _, path := range paths {
		switch err := syscall.Exec(path, argv, environ); {
		case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, syscall.ESTALE), errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.ETIMEDOUT):
			continue
		case errors.Is(err, syscall.EACCES):
			status = 126
		default:
			return 126
		}
	}
	return status
}

// Go makes inherited SIG_IGN observable through os/signal for signals it
// preserves at startup. Snapshot those before gw registers any handlers.
var inheritedIgnoredSignals []os.Signal

func recordInheritedIgnoredSignals() {
	for sig := syscall.Signal(1); sig <= 64; sig++ {
		if sig != syscall.SIGKILL && sig != syscall.SIGSTOP && signal.Ignored(sig) {
			inheritedIgnoredSignals = append(inheritedIgnoredSignals, sig)
		}
	}
}
