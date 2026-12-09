package gwclient

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"
)

const sanitizedGitTimeout = 10 * time.Second

// minimalSanitizedGitEnv constructs a minimal child environment for internal
// git probes, stripping all caller environment variables (including GIT_* and
// bootstrap tokens).
func minimalSanitizedGitEnv() []string {
	return []string{
		"PATH=/usr/bin:/bin",
		"HOME=/dev/null",
		"LC_ALL=C",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_NO_LAZY_FETCH=1",
	}
}

func runSanitizedGit(ctx context.Context, gitBin, dir string, args ...string) (stdout, stderr []byte, err error) {
	runCtx, cancel := context.WithTimeout(ctx, sanitizedGitTimeout)
	defer cancel()

	fullArgs := make([]string, 0, len(args)+11)
	fullArgs = append(fullArgs,
		"--no-lazy-fetch",
		"-C", dir,
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.untrackedCache=false",
		"-c", "core.quotePath=false",
	)
	fullArgs = append(fullArgs, args...)

	cmd := exec.CommandContext(runCtx, gitBin, fullArgs...)
	cmd.Env = minimalSanitizedGitEnv()
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err = cmd.Run()
	if err != nil && runCtx.Err() != nil && !errors.Is(err, runCtx.Err()) {
		err = fmt.Errorf("%w: %w", runCtx.Err(), err)
	}
	return outBuf.Bytes(), errBuf.Bytes(), err
}
