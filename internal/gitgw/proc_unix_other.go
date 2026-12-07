//go:build unix && !linux

package gitgw

import (
	"context"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// gitProcess runs a Git child on non-Linux Unix systems. Passing lockFile via
// cmd.ExtraFiles preserves cross-process flock ownership across descendants on
// flock-capable platforms if the gateway crashes. Non-Linux Unix targets lack
// Linux Pdeathsig and golang.org/x/sys/unix.Waitid(WNOWAIT), so cancellation
// terminates only the direct Git child via cmd.Process.Kill (which Go guards
// against PID reuse) rather than signaling a raw PGID, and orphaned
// grandchildren are not automatically killed on parent crash.
type gitProcess struct {
	cmd  *exec.Cmd
	ctx  context.Context
	stop func() bool
}

func startGitProcess(ctx context.Context, cmd *exec.Cmd, lockFile *os.File) (*gitProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	if lockFile != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, lockFile)
	}
	cmd.WaitDelay = 2 * time.Second
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	stop := context.AfterFunc(ctx, func() {
		_ = cmd.Process.Kill()
	})
	return &gitProcess{cmd: cmd, ctx: ctx, stop: stop}, nil
}

func (p *gitProcess) Wait() error {
	err := p.cmd.Wait()
	p.stop()
	if err == nil && p.ctx.Err() != nil {
		err = p.ctx.Err()
	}
	return err
}
