package main

import (
	"errors"
	"fmt"
	"net"
	"os"
)

// ErrInheritedListener reports an inherited listener file descriptor that
// cannot be used: it is not an open TCP listening socket.
var ErrInheritedListener = errors.New("inherited listener is not a TCP listening socket")

// InheritedAddrError reports an inherited listener bound to a different
// address than the configuration names for it. The configuration stays the
// source of truth for addresses the gateway advertises, so a mismatch is a
// startup error rather than a silent override.
type InheritedAddrError struct {
	Listener   string
	Configured string
	Bound      string
}

func (e *InheritedAddrError) Error() string {
	return fmt.Sprintf("inherited %s listener is bound to %s, but the configuration names %s", e.Listener, e.Bound, e.Configured)
}

// inheritedListeners holds TCP listeners passed in by the process that
// started the gateway (a service manager or a test harness), so the socket is
// bound before the gateway runs and nothing else can take its port in
// between. A nil field means the gateway binds that address itself.
type inheritedListeners struct {
	status net.Listener
	agent  net.Listener
	ssh    net.Listener
}

// inheritListenerFDs turns the -*-fd flags into listeners; a negative fd
// means not inherited.
func inheritListenerFDs(statusFD, agentFD, sshFD int) (inheritedListeners, error) {
	var out inheritedListeners
	for _, l := range []struct {
		flag string
		fd   int
		dst  *net.Listener
	}{
		{"status-page-fd", statusFD, &out.status},
		{"listen-fd", agentFD, &out.agent},
		{"ssh-fd", sshFD, &out.ssh},
	} {
		if l.fd < 0 {
			continue
		}
		ln, err := listenerFromFD(l.fd, l.flag)
		if err != nil {
			out.close()
			return inheritedListeners{}, fmt.Errorf("-%s %d: %w", l.flag, l.fd, err)
		}
		*l.dst = ln
	}
	return out, nil
}

func listenerFromFD(fd int, name string) (net.Listener, error) {
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		return nil, ErrInheritedListener
	}
	// FileListener duplicates the descriptor, so the original is closed either way.
	ln, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInheritedListener, err)
	}
	if _, ok := ln.(*net.TCPListener); !ok {
		_ = ln.Close()
		return nil, ErrInheritedListener
	}
	return ln, nil
}

func (l inheritedListeners) close() {
	for _, ln := range []net.Listener{l.status, l.agent, l.ssh} {
		if ln != nil {
			_ = ln.Close()
		}
	}
}

// bindTCP returns the inherited listener when there is one, after checking it
// is bound to the configured address, and otherwise binds addr.
func bindTCP(name string, inherited net.Listener, addr string) (net.Listener, error) {
	if inherited == nil {
		return net.Listen("tcp", addr)
	}
	want, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		return nil, err
	}
	got, ok := inherited.Addr().(*net.TCPAddr)
	if !ok || !sameTCPAddr(want, got) {
		return nil, &InheritedAddrError{Listener: name, Configured: addr, Bound: inherited.Addr().String()}
	}
	return inherited, nil
}

func sameTCPAddr(want, got *net.TCPAddr) bool {
	if want.Port != got.Port {
		return false
	}
	if len(want.IP) == 0 || want.IP.IsUnspecified() {
		return len(got.IP) == 0 || got.IP.IsUnspecified()
	}
	return want.IP.Equal(got.IP)
}
