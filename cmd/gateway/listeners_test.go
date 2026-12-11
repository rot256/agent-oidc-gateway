package main

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"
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
