package cloudflare

// Handoff tracks retired managers for one gateway instance. Its owner
// serializes changes and calls Replace only when publishing a prepared config.
type Handoff struct {
	sweeps  <-chan struct{}
	retired <-chan struct{}
}

// Replace retires old at publication and sets the barriers for next. Nil
// managers represent a disabled provider. Barriers survive disable/re-enable.
func (h *Handoff) Replace(old, next *Manager) {
	if old != nil {
		sweep, retired := old.retire()
		h.sweeps = join(h.sweeps, sweep)
		h.retired = join(h.retired, retired)
	}
	if next != nil {
		next.mintReady = h.sweeps
		next.sweepReady = h.retired
	}
}

// Wait joins managers retired by earlier publications.
func (h *Handoff) Wait() {
	if h.retired != nil {
		<-h.retired
	}
}

func join(a, b <-chan struct{}) <-chan struct{} {
	switch {
	case finished(a):
		return b
	case finished(b):
		return a
	}
	done := make(chan struct{})
	go func() {
		<-a
		<-b
		close(done)
	}()
	return done
}

func finished(done <-chan struct{}) bool {
	if done == nil {
		return true
	}
	select {
	case <-done:
		return true
	default:
		return false
	}
}
