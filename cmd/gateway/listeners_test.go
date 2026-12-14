package main

import (
	"bytes"
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
	"github.com/rot256/agent-oidc-gateway/internal/config/cfgval"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/agekey"
)

// dupFD returns a raw descriptor the gateway takes ownership of, as it does
// for one inherited from its parent process.
func dupFD(t *testing.T, f *os.File) int {
	t.Helper()
	fd, err := syscall.Dup(int(f.Fd()))
	if err != nil {
		t.Fatal(err)
	}
	return fd
}

func listenerFD(t *testing.T, ln net.Listener) int {
	t.Helper()
	f, err := ln.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return dupFD(t, f)
}

// An inherited listener keeps its port reserved for the gateway: nothing else
// can bind the configured address, and the gateway serves on the very socket
// it was handed.
func TestInheritedListenerHoldsConfiguredAddress(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	addr := held.Addr().String()

	inherited, err := inheritListenerFDs(listenerFD(t, held), -1, -1)
	if err != nil {
		t.Fatalf("inheritListenerFDs: %v", err)
	}
	defer inherited.close()
	if inherited.agent != nil || inherited.ssh != nil {
		t.Fatal("listeners without an fd must stay unset")
	}

	if squat, err := net.Listen("tcp", addr); err == nil {
		_ = squat.Close()
		t.Fatalf("another listener bound %s while the gateway's socket was held", addr)
	}

	ln, err := bindTCP("status_page", inherited.status, addr)
	if err != nil {
		t.Fatalf("bindTCP with the inherited listener: %v", err)
	}
	if ln != inherited.status {
		t.Fatal("bindTCP bound a new socket instead of using the inherited one")
	}
	accepted := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			_ = c.Close()
		}
		accepted <- err
	}()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	_ = c.Close()
	if err := <-accepted; err != nil {
		t.Fatalf("accept on inherited listener: %v", err)
	}
}

func TestInheritedListenerAddressMismatch(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()
	other, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	otherAddr := other.Addr().String()
	_ = other.Close()

	_, err = bindTCP("listen", held, otherAddr)
	var mismatch *InheritedAddrError
	if !errors.As(err, &mismatch) {
		t.Fatalf("bindTCP error = %v, want *InheritedAddrError", err)
	}
	if mismatch.Listener != "listen" || mismatch.Configured != otherAddr || mismatch.Bound != held.Addr().String() {
		t.Fatalf("mismatch = %+v", mismatch)
	}
}

func TestInheritedListenerRejectsNonSocket(t *testing.T) {
	f, err := os.Create(filepath.Join(t.TempDir(), "not-a-socket"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	_, err = inheritListenerFDs(-1, -1, dupFD(t, f))
	if !errors.Is(err, ErrInheritedListener) {
		t.Fatalf("inheritListenerFDs error = %v, want ErrInheritedListener", err)
	}
}

// rawTCPSocketFD returns a TCP socket that FileListener accepts but that is
// not listening: unbound, or bound to a loopback port without listen(2).
func rawTCPSocketFD(t *testing.T, bind bool) int {
	t.Helper()
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	if bind {
		if err := syscall.Bind(fd, &syscall.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
			_ = syscall.Close(fd)
			t.Fatal(err)
		}
	}
	return fd
}

func tcpConnFD(t *testing.T, c net.Conn) int {
	t.Helper()
	f, err := c.(*net.TCPConn).File()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	return dupFD(t, f)
}

// A TCP socket that is not in the listening state must be refused at
// startup rather than failing the first Accept (or the SSH listener at
// unlock).
func TestInheritedListenerRejectsNonListeningTCPSocket(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	for _, tc := range []struct {
		name string
		fd   func() int
	}{
		{"unbound", func() int { return rawTCPSocketFD(t, false) }},
		{"bound not listening", func() int { return rawTCPSocketFD(t, true) }},
		{"connected", func() int { return tcpConnFD(t, client) }},
		{"accepted", func() int { return tcpConnFD(t, server) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inherited, err := inheritListenerFDs(-1, tc.fd(), -1)
			if err == nil {
				inherited.close()
			}
			if !errors.Is(err, ErrInheritedListener) {
				t.Fatalf("inheritListenerFDs error = %v, want ErrInheritedListener", err)
			}
		})
	}
}

// One fd given for two listeners would let the second alias the first one's
// descriptor (or whatever reuses its number) and close it underneath it.
func TestInheritedListenerRejectsDuplicateFD(t *testing.T) {
	a, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	b, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	fdA, fdB := listenerFD(t, a), listenerFD(t, b)

	inherited, err := inheritListenerFDs(fdA, fdB, fdA)
	if err == nil {
		inherited.close()
	}
	if !errors.Is(err, ErrDuplicateListenerFD) {
		t.Fatalf("inheritListenerFDs error = %v, want ErrDuplicateListenerFD", err)
	}
	// Rejected up front: neither descriptor was taken over and closed.
	for _, fd := range []int{fdA, fdB} {
		if err := syscall.Close(fd); err != nil {
			t.Fatalf("fd %d was closed by the rejected call: %v", fd, err)
		}
	}
}

func TestInheritedListenerRejectsStdioFD(t *testing.T) {
	// Standard input: the pre-check must refuse it without closing it.
	inherited, err := inheritListenerFDs(0, -1, -1)
	if err == nil {
		inherited.close()
	}
	if !errors.Is(err, ErrStdioListenerFD) {
		t.Fatalf("inheritListenerFDs error = %v, want ErrStdioListenerFD", err)
	}
}

// startInheritedTestGateway starts the unlocked fixture gateway with the
// given inherited listeners.
func startInheritedTestGateway(t *testing.T, inherited inheritedListeners) (*runningGateway, error) {
	t.Helper()
	ageID := agekey.NewX25519(t)
	keyPath := filepath.Join(t.TempDir(), "instance.age")
	if err := os.WriteFile(keyPath, []byte(ageID.String()+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	idpSrv := newTestOIDCDiscoveryServer(t, []string{"S256"})
	encYAML, _ := makeGatewayFixture(t, idpSrv.URL, [][]string{{ageID.Recipient().String()}}, 0, nil)
	return startGateway(gatewayOptions{
		rawYAML:           encYAML,
		allowedTypes:      []string{"age"},
		allowedRecipients: []string{ageID.Recipient().String()},
		ageKeyFiles:       []string{keyPath},
		oidcHTTPClient:    idpSrv.Client(),
		githubHTTPClient:  stubGitHubHTTPClient(t),
		inherited:         inherited,
		log:               auditlog.New(&bytes.Buffer{}, 50),
	})
}

// The operator sees which addresses disagree, not a generic listen failure.
func TestInheritedAddrMismatchReachesOperator(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	gw, err := startInheritedTestGateway(t, inheritedListeners{status: held})
	if err == nil {
		_ = gw.shutdown(t.Context())
		t.Fatal("startGateway accepted a status listener bound to another address")
	}
	var mismatch *InheritedAddrError
	if !errors.As(err, &mismatch) {
		t.Fatalf("startGateway error = %v, want *InheritedAddrError", err)
	}
	if got := cfgval.Diagnostic(err, "gateway startup failed").Error(); got != mismatch.Error() {
		t.Fatalf("operator diagnostic = %q, want %q", got, mismatch.Error())
	}
}

// An -ssh-fd with no ssh.addr in the configuration is a startup error, not a
// socket silently held open and never served.
func TestInheritedSSHListenerWithoutSSHAddr(t *testing.T) {
	held, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer held.Close()

	gw, err := startInheritedTestGateway(t, inheritedListeners{ssh: held})
	if err == nil {
		_ = gw.shutdown(t.Context())
		t.Fatal("startGateway accepted -ssh-fd without ssh.addr")
	}
	if !errors.Is(err, ErrUnusedListenerFD) {
		t.Fatalf("startGateway error = %v, want ErrUnusedListenerFD", err)
	}
	if got := cfgval.Diagnostic(err, "gateway startup failed").Error(); got != err.Error() {
		t.Fatalf("operator diagnostic = %q, want %q", got, err.Error())
	}
}

func TestSameTCPAddr(t *testing.T) {
	for _, tc := range []struct {
		want, got string
		same      bool
	}{
		{"127.0.0.1:8443", "127.0.0.1:8443", true},
		{"127.0.0.1:8443", "127.0.0.1:8444", false},
		{"127.0.0.1:8443", "127.0.0.2:8443", false},
		{":8443", "[::]:8443", true},
		{"0.0.0.0:8443", "[::]:8443", true},
		{":8443", "127.0.0.1:8443", false},
	} {
		want, err := net.ResolveTCPAddr("tcp", tc.want)
		if err != nil {
			t.Fatal(err)
		}
		got, err := net.ResolveTCPAddr("tcp", tc.got)
		if err != nil {
			t.Fatal(err)
		}
		if sameTCPAddr(want, got) != tc.same {
			t.Errorf("sameTCPAddr(%s, %s) = %v, want %v", tc.want, tc.got, !tc.same, tc.same)
		}
	}
}
