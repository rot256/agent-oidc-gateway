package main

import (
	"errors"
	"fmt"
	"net"
	"os"

	"golang.org/x/sys/unix"

	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
)

var (
	// ErrInheritedListener reports a descriptor with the wrong socket type or state.
	ErrInheritedListener = errors.New("inherited socket has the wrong type or is not bound")
	// ErrStdioListenerFD reports an inherited listener fd naming standard
	// input, output or error.
	ErrStdioListenerFD = errors.New("inherited listener fd is standard input, output or error")
	// ErrDuplicateListenerFD reports one fd passed for two listeners. The
	// Baxter owns and closes each inherited descriptor, so sharing one would
	// close a live listener underneath the other.
	ErrDuplicateListenerFD = errors.New("inherited listener fd is given for two listeners")
)

// InheritedAddrError reports an inherited listener bound to a different
// address than the configuration names for it. The configuration stays the
// source of truth for addresses Baxter advertises, so a mismatch is a
// startup error rather than a silent override.
type InheritedAddrError struct {
	Listener   string
	Configured string
	Bound      string
}

func (e *InheritedAddrError) Error() string {
	return fmt.Sprintf("inherited %s listener is bound to %s, but the configuration names %s", e.Listener, e.Bound, e.Configured)
}

// inheritedListeners holds the status TCP listener and agent UDP socket passed in by the process that
// started Baxter (a service manager or a test harness), so the socket is
// bound before Baxter runs and nothing else can take its port in
// between. A nil field means Baxter binds that address itself.
type inheritedListeners struct {
	status net.Listener
	agent  net.PacketConn
}

// inheritListenerFDs turns the -*-fd flags into listeners; a negative fd
// means not inherited.
func inheritListenerFDs(statusFD, agentFD int) (inheritedListeners, error) {
	var out inheritedListeners
	fds := []struct {
		flag string
		fd   int
	}{
		{"status-page-fd", statusFD},
		{"listen-fd", agentFD},
	}
	// Validate every fd number before taking ownership of any descriptor.
	seen := make(map[int]string, len(fds))
	for _, l := range fds {
		if l.fd < 0 {
			continue
		}
		if l.fd <= 2 {
			return inheritedListeners{}, fmt.Errorf("-%s %d: %w", l.flag, l.fd, ErrStdioListenerFD)
		}
		if prev, ok := seen[l.fd]; ok {
			return inheritedListeners{}, fmt.Errorf("-%s %d and -%s %d: %w", prev, l.fd, l.flag, l.fd, ErrDuplicateListenerFD)
		}
		seen[l.fd] = l.flag
	}
	for _, l := range fds {
		if l.fd < 0 {
			continue
		}
		var err error
		if l.fd == agentFD {
			out.agent, err = packetConnFromFD(l.fd, l.flag)
		} else {
			out.status, err = listenerFromFD(l.fd, l.flag)
		}
		if err != nil {
			out.close()
			return inheritedListeners{}, fmt.Errorf("-%s %d: %w", l.flag, l.fd, err)
		}
	}
	return out, nil
}

func packetConnFromFD(fd int, name string) (net.PacketConn, error) {
	f := os.NewFile(uintptr(fd), name)
	if f == nil {
		return nil, ErrInheritedListener
	}
	defer f.Close()
	pc, err := net.FilePacketConn(f)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInheritedListener, err)
	}
	udp, ok := pc.(*net.UDPConn)
	if !ok || udp.RemoteAddr() != nil || udp.LocalAddr().(*net.UDPAddr).Port == 0 {
		_ = pc.Close()
		return nil, ErrInheritedListener
	}
	return pc, nil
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
	tcp, ok := ln.(*net.TCPListener)
	if !ok {
		_ = ln.Close()
		return nil, ErrInheritedListener
	}
	// FileListener accepts any TCP stream socket, including one that is
	// unbound, bound but not listening, or connected. Only a socket in the
	// listening state can serve.
	listening, err := isListening(tcp)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("%w: %w", ErrInheritedListener, err)
	}
	if !listening {
		_ = ln.Close()
		return nil, ErrInheritedListener
	}
	return ln, nil
}

func isListening(ln *net.TCPListener) (bool, error) {
	rc, err := ln.SyscallConn()
	if err != nil {
		return false, err
	}
	var (
		accepting int
		sockErr   error
	)
	if err := rc.Control(func(fd uintptr) {
		accepting, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	}); err != nil {
		return false, err
	}
	if sockErr != nil {
		return false, sockErr
	}
	return accepting != 0, nil
}

func (l inheritedListeners) close() {
	if l.status != nil {
		_ = l.status.Close()
	}
	if l.agent != nil {
		_ = l.agent.Close()
	}
}

// inheritedListenerCheck reports a listener startup failure to the operator.
// A mismatched inherited listener is named in full, since only the
// operator's service manager or flags can fix it; any other failure keeps
// the generic message.
func inheritedListenerCheck(message string, err error) error {
	var mismatch *InheritedAddrError
	if errors.As(err, &mismatch) {
		return cfgval.Check(mismatch.Error(), err)
	}

	return cfgval.Check(message, err)
}

// bindAgent uses UDP for both HTTP/3 and baxter-ssh/1.
func bindAgent(inherited net.PacketConn, addr string) (net.PacketConn, error) {
	if inherited == nil {
		return net.ListenPacket("udp", addr)
	}
	want, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	got, ok := inherited.LocalAddr().(*net.UDPAddr)
	if !ok || want.Port != got.Port || want.Zone != got.Zone ||
		(!want.IP.Equal(got.IP) && !((len(want.IP) == 0 || want.IP.IsUnspecified()) && got.IP.IsUnspecified())) {
		return nil, &InheritedAddrError{Listener: "listen", Configured: addr, Bound: inherited.LocalAddr().String()}
	}
	return inherited, nil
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
