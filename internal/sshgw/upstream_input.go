package sshgw

import (
	"io"
	"sync"

	"golang.org/x/crypto/ssh"
)

// UpstreamInput tracks the write side of an exec's stdin copy independently
// of agent reads. An SSH channel Read can stay blocked until the agent
// acknowledges CLOSE, for example while it drains buffered output.
type UpstreamInput struct {
	ch ssh.Channel

	mu      sync.Mutex
	writing bool
	stopped chan struct{}
}

// StartUpstreamInput forwards prefix and then stdin, followed by SSH EOF.
// If the agent has yet to acknowledge CLOSE when its operation ends, the
// connection's workers still own the reader until the channel closes.
func StartUpstreamInput(ch ssh.Channel, stdin io.Reader, prefix []byte, workers *sync.WaitGroup) *UpstreamInput {
	input := &UpstreamInput{ch: ch}
	copyInput := func() {
		defer input.closeWrite()
		if len(prefix) != 0 {
			if _, err := input.Write(prefix); err != nil {
				return
			}
		}
		_, _ = io.Copy(input, stdin)
	}
	if workers != nil {
		workers.Go(copyInput)
	} else {
		go copyInput()
	}
	return input
}

// Stop prevents more writes and returns a channel that closes when the
// current upstream write, if any, ends. Agent reads do not delay it.
func (i *UpstreamInput) Stop() <-chan struct{} {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.stopped == nil {
		i.stopped = make(chan struct{})
		if !i.writing {
			close(i.stopped)
		}
	}
	return i.stopped
}

func (i *UpstreamInput) beginWrite() bool {
	i.mu.Lock()
	defer i.mu.Unlock()
	if i.stopped != nil {
		return false
	}
	i.writing = true
	return true
}

func (i *UpstreamInput) endWrite() {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.writing = false
	if i.stopped != nil {
		close(i.stopped)
	}
}

// Write implements io.Writer for the single stdin copier.
func (i *UpstreamInput) Write(p []byte) (int, error) {
	if !i.beginWrite() {
		return 0, io.EOF
	}
	defer i.endWrite()
	return i.ch.Write(p)
}

func (i *UpstreamInput) closeWrite() {
	if i.beginWrite() {
		defer i.endWrite()
		_ = i.ch.CloseWrite()
	}
}
