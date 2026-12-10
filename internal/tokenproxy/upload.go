package tokenproxy

import (
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// uploadPipe separates the transport's ownership of the outbound body from
// the handler's ownership of the inbound body. The transport can close its
// body without canceling a response still being relayed.
type uploadPipe struct {
	src       io.ReadCloser
	pr        *io.PipeReader
	pw        *io.PipeWriter
	setReadDL func(time.Time) error
	cancel    func()

	done      atomic.Bool // inbound body reached EOF
	paused    atomic.Bool // relay stopped the source but still needs the response
	startOnce sync.Once
	stopOnce  sync.Once
	closeOnce sync.Once
	stopping  chan struct{}
	copyDone  chan struct{}
	closed    chan struct{}
}

func newUploadPipe(src io.ReadCloser, setReadDL func(time.Time) error, cancel func()) *uploadPipe {
	pr, pw := io.Pipe()
	return &uploadPipe{
		src: src, pr: pr, pw: pw, setReadDL: setReadDL, cancel: cancel,
		stopping: make(chan struct{}), copyDone: make(chan struct{}), closed: make(chan struct{}),
	}
}

func (u *uploadPipe) Read(p []byte) (int, error) {
	// Start only when the transport reads, so a failed dial does not send
	// an unsolicited 100 Continue to an HTTP/1.x client.
	u.startOnce.Do(func() { go u.copy() })
	n, err := u.pr.Read(p)
	if err != nil && u.paused.Load() {
		// Keep the transport from seeing a short upload while it can still
		// read the response. An HTTP/1 transport closes the origin connection
		// on a request-body error, truncating even a response already begun.
		<-u.closed
	}
	return n, err
}

func (u *uploadPipe) Close() error {
	u.closeOnce.Do(func() { close(u.closed) })
	return u.pr.Close()
}

func (u *uploadPipe) copy() {
	defer close(u.copyDone)
	buf := make([]byte, 32<<10)
	forward := true
	for {
		select {
		case <-u.stopping:
			return
		default:
		}

		n, err := u.src.Read(buf)
		if err == io.EOF {
			u.done.Store(true)
		} else if err != nil {
			select {
			case <-u.stopping:
				return
			default:
			}
			// A malformed or interrupted client upload must cancel even
			// when net/http has not canceled the inbound context.
			u.cancel()
			_ = u.pw.CloseWithError(err)
			return
		}

		if n > 0 && forward {
			if _, err := u.pw.Write(buf[:n]); err != nil {
				// The transport stopped reading. Keep watching the client
				// through its request body until EOF (when net/http takes
				// over) or until the handler finishes the response.
				forward = false
			}
		}
		if err == io.EOF {
			_ = u.pw.Close()
			return
		}
	}
}

// stopCopy interrupts an unfinished inbound read and unblocks any pipe write.
// It can be called concurrently by the grant watcher and the handler.
func (u *uploadPipe) stopCopy() {
	u.stopOnce.Do(func() {
		close(u.stopping)
		u.startOnce.Do(func() { close(u.copyDone) }) // no reader was started
		if !u.done.Load() {
			if u.setReadDL == nil || u.setReadDL(time.Now()) != nil {
				_ = u.src.Close()
			}
		}
		_ = u.pr.Close()
	})
}

// pause joins the upload reader, but defers exposing the closed pipe to the
// transport until the response ends or the transport itself closes the body.
func (u *uploadPipe) pause() {
	u.paused.Store(true)
	u.stopCopy()
	<-u.copyDone
}

func (u *uploadPipe) stop() {
	u.stopCopy()
	_ = u.Close()
}

// finish joins the copy goroutine before net/http takes back the inbound body.
func (u *uploadPipe) finish() {
	u.stop()
	<-u.copyDone
}
