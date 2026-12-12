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
	"os/user"
	"path/filepath"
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

// Box is a real OpenSSH server that tests reach as one account with a key.
type Box struct {
	Addr           string // host:port
	User           string // account the key logs in as
	HostKey        string // authorized_keys form of the server's ed25519 host key
	PrivateKey     string // OpenSSH private key PEM for User
	PrivateKeyFile string // the same key in a 0600 file, for an ssh client
}

// TargetBox returns the OpenSSH server named by SSHGW_E2E_HOST,
// SSHGW_E2E_USER (default agent), SSHGW_E2E_HOST_KEY and
// SSHGW_E2E_PRIVATE_KEY_FILE, which CI starts as a container. Without
// SSHGW_E2E_HOST it starts a local sshd for the current user on a loopback
// port. It skips the test when neither is available, and fails it instead
// when CI or SSHGW_E2E_REQUIRED=1 is set.
func TargetBox(t testing.TB) Box {
	t.Helper()

	if host := strings.TrimSpace(os.Getenv("SSHGW_E2E_HOST")); host != "" {
		acct := strings.TrimSpace(os.Getenv("SSHGW_E2E_USER"))
		if acct == "" {
			acct = "agent"
		}
		hostKey := strings.TrimSpace(os.Getenv("SSHGW_E2E_HOST_KEY"))
		keyFile := strings.TrimSpace(os.Getenv("SSHGW_E2E_PRIVATE_KEY_FILE"))
		if hostKey == "" || keyFile == "" {
			t.Fatalf("SSHGW_E2E_HOST is set, but SSHGW_E2E_HOST_KEY or SSHGW_E2E_PRIVATE_KEY_FILE is empty")
		}
		keyBytes, err := os.ReadFile(keyFile)
		if err != nil {
			t.Fatalf("read SSHGW_E2E_PRIVATE_KEY_FILE: %v", err)
		}
		return Box{Addr: host, User: acct, HostKey: hostKey, PrivateKey: string(keyBytes), PrivateKeyFile: keyFile}
	}

	required := os.Getenv("CI") != "" || os.Getenv("SSHGW_E2E_REQUIRED") == "1"
	sshdBin := FindSSHDBinary()
	if sshdBin == "" {
		if required {
			t.Fatalf("real sshd binary or SSHGW_E2E_HOST is required in CI")
		}
		t.Skip("no sshd binary found and SSHGW_E2E_HOST is unset")
	}

	curUser, err := user.Current()
	if err != nil {
		t.Fatalf("current user: %v", err)
	}

	dir := t.TempDir()
	hostPrivPEM, hostPubAuth := GenerateEd25519KeyPair(t)
	acctPrivPEM, acctPubAuth := GenerateEd25519KeyPair(t)

	hostKeyPath := filepath.Join(dir, "ssh_host_ed25519_key")
	authKeysPath := filepath.Join(dir, "authorized_keys")
	acctKeyPath := filepath.Join(dir, "id_ed25519")
	pidPath := filepath.Join(dir, "sshd.pid")
	cfgPath := filepath.Join(dir, "sshd_config")
	for path, content := range map[string]string{
		hostKeyPath:  hostPrivPEM,
		authKeysPath: acctPubAuth + "\n",
		acctKeyPath:  acctPrivPEM,
	} {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	port := PickFreePort(t)
	sshdConf := fmt.Sprintf(`Port %d
ListenAddress 127.0.0.1
HostKey %s
AuthorizedKeysFile %s
PidFile %s
UsePAM no
StrictModes no
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
KexAlgorithms mlkem768x25519-sha256
Subsystem sftp internal-sftp
`, port, hostKeyPath, authKeysPath, pidPath)
	if err := os.WriteFile(cfgPath, []byte(sshdConf), 0o600); err != nil {
		t.Fatal(err)
	}

	// Verify sshd accepts mlkem768x25519-sha256 before launching.
	if out, err := exec.Command(sshdBin, "-T", "-f", cfgPath).CombinedOutput(); err != nil {
		if required {
			t.Fatalf("local sshd does not support test config (mlkem768x25519-sha256): %v\n%s", err, string(out))
		}
		t.Skipf("local sshd lacks mlkem768x25519-sha256: %v", err)
	}

	return Box{
		Addr:           StartSSHD(t, sshdBin, cfgPath, port),
		User:           curUser.Username,
		HostKey:        hostPubAuth,
		PrivateKey:     acctPrivPEM,
		PrivateKeyFile: acctKeyPath,
	}
}
