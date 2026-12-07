//go:build !unix

package gitgw

import (
	"context"
	"os"
	"os/exec"
)

// gitProcess runs a Git child on non-Unix platforms. Non-Unix targets lack
// process-group supervision, Linux Pdeathsig, and inherited flock descriptors;
// cancellation falls back to terminating the direct child via cmd.Process.Kill.
type gitProcess struct {
	cmd  *exec.Cmd
	ctx  context.Context
	stop func() bool
}

func startGitProcess(ctx context.Context, cmd *exec.Cmd, _ *os.File) (*gitProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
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
