// Package sshtest provides OpenSSH process and key helpers for E2E tests.
package sshtest

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"fmt"
	"net"
	"os"
	"os/exec"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// SyncBuffer is a goroutine-safe byte buffer for subprocess and audit logs.
type SyncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *SyncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *SyncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// FindSSHDBinary locates an OpenSSH server binary on standard paths or PATH.
func FindSSHDBinary() string {
	for _, p := range []string{"/usr/sbin/sshd", "/sbin/sshd"} {
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p
		}
	}
	p, err := exec.LookPath("sshd")
	if err != nil {
		return ""
	}
	return p
}

// PickFreePort allocates and releases an ephemeral loopback TCP port.
func PickFreePort(t testing.TB) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

// StartSSHD launches sshd in foreground mode on 127.0.0.1:port, registers
// cleanup on t, waits up to 5s for TCP readiness, and returns the listen addr.
func StartSSHD(t testing.TB, sshdBin, cfgPath string, port int) string {
	t.Helper()
	var stderrBuf SyncBuffer
	cmd := exec.Command(sshdBin, "-D", "-e", "-f", cfgPath)
	cmd.Stderr = &stderrBuf
	if err := cmd.Start(); err != nil {
		t.Fatalf("start sshd: %v", err)
	}
	t.Cleanup(func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
	})
	addr := fmt.Sprintf("127.0.0.1:%d", port)
	waitForTCP(t, addr, 5*time.Second, &stderrBuf)
	return addr
}

func waitForTCP(t testing.TB, addr string, timeout time.Duration, logBuf *SyncBuffer) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("sshd did not start listening on %s within %s:\n%s", addr, timeout, logBuf.String())
}

// GenerateEd25519KeyPair returns an OpenSSH private key PEM and authorized_keys line.
func GenerateEd25519KeyPair(t testing.TB) (privPEM string, pubAuthorized string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(block)), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}
