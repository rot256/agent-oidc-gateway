package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"slices"
	"strconv"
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

// findNativeExecutable returns the first PATH candidate that is a regular
// executable file and does not resolve to gw itself. Candidates that aren't
// regular executable files are skipped; callers do not try to emulate shell
// ENOEXEC or bad-interpreter retries across later PATH entries beyond that.
func findNativeExecutable(tool string, getenv gwclient.GetenvFunc) (string, int) {
	paths, code := findNativeExecutablePaths(tool, getenv)
	if len(paths) == 0 {
		return "", code
	}
	return paths[0], exitOK
}

func findExecutablePaths(tool string, getenv gwclient.GetenvFunc) ([]string, int) {
	return findExecutablePathsWithOptions(tool, getenv, false)
}

func findNativeExecutablePaths(tool string, getenv gwclient.GetenvFunc) ([]string, int) {
	return findExecutablePathsWithOptions(tool, getenv, true)
}

func findExecutablePathsWithOptions(tool string, getenv gwclient.GetenvFunc, skipSelf bool) ([]string, int) {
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
	pathEnv := getenv("PATH")
	var selfInfo os.FileInfo
	if skipSelf {
		selfInfo = gwclient.SelfExecutableInfo()
	}
	var paths []string
	status := 127
	for dir := range strings.SplitSeq(pathEnv, ":") {
		candidate := "./" + tool
		if dir != "" {
			candidate = dir + "/" + tool
		}
		switch executableStatus(candidate) {
		case exitOK:
			if skipSelf && gwclient.IsSameFileAs(candidate, selfInfo) {
				continue
			}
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
	path, code := findNativeExecutable(tool, getenv)
	switch code {
	case 126:
		fmt.Fprintf(stderr, "gw %s: %s is not executable\n", tool, tool)
	case 127:
		fmt.Fprintf(stderr, "gw %s: %s not found in PATH\n", tool, tool)
	}
	return path, code
}

const (
	envWrapDepth = "GW_WRAP_DEPTH"
	maxWrapDepth = 16
)

func parseNextWrapDepth(raw string) (int, error) {
	if raw == "" {
		return 1, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("invalid %s; unset %s or check PATH for duplicate gw binaries", envWrapDepth, envWrapDepth)
	}
	if n >= maxWrapDepth {
		return 0, fmt.Errorf("wrapper nesting limit exceeded (max %d); check PATH for duplicate gw binaries", maxWrapDepth)
	}
	return n + 1, nil
}

func checkWrapDepth(getenv gwclient.GetenvFunc) error {
	if getenv == nil {
		getenv = commandGetenv
	}
	_, err := parseNextWrapDepth(getenv(envWrapDepth))
	return err
}

func withIncrementedWrapDepth(environ []string) ([]string, error) {
	prefix := envWrapDepth + "="
	raw := ""
	for _, kv := range environ {
		if after, ok := strings.CutPrefix(kv, prefix); ok {
			raw = after
		}
	}
	next, err := parseNextWrapDepth(raw)
	if err != nil {
		return nil, err
	}
	replaced := false
	out := make([]string, 0, len(environ)+1)
	for _, kv := range environ {
		if strings.HasPrefix(kv, prefix) {
			if !replaced {
				out = append(out, prefix+strconv.Itoa(next))
				replaced = true
			}
			continue
		}
		out = append(out, kv)
	}
	if !replaced {
		out = append(out, prefix+strconv.Itoa(next))
	}
	return out, nil
}

func execNativeTool(path, tool string, args, environ []string, stderr io.Writer) int {
	nextEnv, err := withIncrementedWrapDepth(environ)
	if err != nil {
		fmt.Fprintf(stderr, "gw %s: %s\n", tool, err)
		return exitError
	}
	code := execProgram(path, append([]string{tool}, args...), nextEnv)
	if code == 127 {
		fmt.Fprintf(stderr, "gw %s: %s not found\n", tool, tool)
		return 127
	}
	fmt.Fprintf(stderr, "gw %s: could not execute %s\n", tool, tool)
	return 126
}

// runChildNativeTool runs tool as a child process so callers can clean up
// per-run temp files or minted bearers after the tool exits.
func runChildNativeTool(path, tool string, args, environ []string, stderr io.Writer) int {
	nextEnv, err := withIncrementedWrapDepth(environ)
	if err != nil {
		fmt.Fprintf(stderr, "gw %s: %s\n", tool, err)
		return exitError
	}
	code, started := runChildProgramPaths([]string{path}, 127, append([]string{tool}, args...), nextEnv)
	if started {
		return code
	}
	if code == 127 {
		fmt.Fprintf(stderr, "gw %s: %s not found\n", tool, tool)
		return 127
	}
	fmt.Fprintf(stderr, "gw %s: could not execute %s\n", tool, tool)
	return 126
}

func runChildProgramPaths(paths []string, status int, argv, environ []string) (int, bool) {
	var startedCmd *exec.Cmd
	for _, path := range paths {
		cmd := &exec.Cmd{
			Path:   path,
			Args:   argv,
			Env:    environ,
			Stdin:  os.Stdin,
			Stdout: os.Stdout,
			Stderr: os.Stderr,
		}
		err := cmd.Start()
		if err == nil {
			startedCmd = cmd
			break
		}
		switch {
		case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ENOTDIR),
			errors.Is(err, syscall.ESTALE), errors.Is(err, syscall.ENODEV), errors.Is(err, syscall.ETIMEDOUT):
			continue
		case errors.Is(err, syscall.EACCES):
			status = 126
		default:
			return 126, false
		}
	}
	if startedCmd == nil {
		return status, false
	}

	var forward []os.Signal
	for _, sig := range []os.Signal{syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGQUIT} {
		if !slices.Contains(inheritedIgnoredSignals, sig) {
			forward = append(forward, sig)
		}
	}
	sigCh := make(chan os.Signal, 4)
	done := make(chan struct{})
	if len(forward) > 0 {
		signal.Notify(sigCh, forward...)
		go func() {
			for {
				select {
				case sig := <-sigCh:
					_ = startedCmd.Process.Signal(sig)
				case <-done:
					return
				}
			}
		}()
	}
	err := startedCmd.Wait()
	if len(forward) > 0 {
		signal.Stop(sigCh)
	}
	close(done)

	if err == nil {
		return 0, true
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		if ws, ok := exitErr.Sys().(syscall.WaitStatus); ok && ws.Signaled() {
			return 128 + int(ws.Signal()), true
		}
		return exitErr.ExitCode(), true
	}
	return exitError, true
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
