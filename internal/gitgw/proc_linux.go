//go:build linux

package gitgw

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

// gitProcess supervises a Git child process group on Linux without PID-reuse
// races. The leader runs in its own process group (Setpgid), inherits the
// gateway's data-dir lock descriptor via ExtraFiles so the OS flock stays held
// until the gateway and all Git descendants exit, and receives best-effort
// Pdeathsig=SIGKILL while the launching supervisor goroutine stays pinned to
// its OS thread.
//
// The supervisor observes leader exit via waitid(P_PID, pid, WEXITED|WNOWAIT)
// so the leader remains an unreaped zombie while cancellation and post-exit
// process-group SIGKILL calls run. Only after all signaling is complete and
// Wait is invoked does cmd.Wait reap the leader; the process group is never
// signaled after reaping.
type gitProcess struct {
	reapOnce  sync.Once
	reapReady chan struct{}
	reaped    chan error
}

func startGitProcess(ctx context.Context, cmd *exec.Cmd, lockFile *os.File) (*gitProcess, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setpgid:   true,
		Pdeathsig: syscall.SIGKILL,
	}
	if lockFile != nil {
		cmd.ExtraFiles = append(cmd.ExtraFiles, lockFile)
	}
	cmd.WaitDelay = 2 * time.Second

	started := make(chan error, 1)
	exited := make(chan struct{})
	reapReady := make(chan struct{})
	reaped := make(chan error, 1)

	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		if err := cmd.Start(); err != nil {
			started <- err
			return
		}
		pid := cmd.Process.Pid
		started <- nil

		cancelDone := make(chan struct{})
		go func() {
			defer close(cancelDone)
			select {
			case <-ctx.Done():
				// Leader is guaranteed unreaped until cancelDone closes and
				// cmd.Wait runs below, so -pid cannot be reused.
				_ = unix.Kill(-pid, unix.SIGKILL)
			case <-exited:
			}
		}()

		var siginfo unix.Siginfo
		var waitidErr error
		for {
			waitidErr = unix.Waitid(unix.P_PID, pid, &siginfo, unix.WEXITED|unix.WNOWAIT, nil)
			if !errors.Is(waitidErr, unix.EINTR) {
				break
			}
		}
		close(exited)
		<-cancelDone
		if waitidErr == nil {
			// Leader is still an unreaped zombie; kill any surviving
			// descendants in its process group before reaping.
			_ = unix.Kill(-pid, unix.SIGKILL)
		}

		// Wait until the caller invokes Wait() before calling cmd.Wait() so
		// callers draining cmd.StdoutPipe() are not cut off early when
		// cmd.Wait() closes parent-side pipes.
		<-reapReady
		err := cmd.Wait()
		if err == nil && ctx.Err() != nil {
			err = ctx.Err()
		}
		reaped <- err
	}()

	if err := <-started; err != nil {
		return nil, err
	}
	return &gitProcess{
		reapReady: reapReady,
		reaped:    reaped,
	}, nil
}

func (p *gitProcess) Wait() error {
	p.reapOnce.Do(func() {
		close(p.reapReady)
	})
	return <-p.reaped
}
