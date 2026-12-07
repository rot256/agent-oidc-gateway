//go:build linux

package gitgw

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/sys/unix"

	"github.com/rot256/agent-oidc-gateway/internal/auditlog"
)

func testMinimalHandlerConfig(t *testing.T, dataDir string) Config {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ssh key: %v", err)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatalf("marshal ssh key: %v", err)
	}
	pub, err := ssh.NewPublicKey(priv.Public())
	if err != nil {
		t.Fatalf("ssh public key: %v", err)
	}
	return Config{
		DataDir:      dataDir,
		SSHKeyPEM:    string(pem.EncodeToMemory(block)),
		UpstreamAddr: "127.0.0.1:1",
		HostKeys:     []string{strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))},
	}
}

func waitForPIDFile(t *testing.T, path string, timeout time.Duration) int {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		b, err := os.ReadFile(path)
		if err == nil {
			s := strings.TrimSpace(string(b))
			if s != "" {
				pid, err := strconv.Atoi(s)
				if err == nil && pid > 0 {
					return pid
				}
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for PID file %q", path)
	return 0
}

func waitForProcessGone(t *testing.T, pid int, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := unix.Kill(pid, 0); errors.Is(err, unix.ESRCH) {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = unix.Kill(pid, unix.SIGKILL)
	t.Fatalf("process %d is still alive after %v", pid, timeout)
}

// TestGitMirrorCrashParentHelper is invoked as a child test process by
// TestGitMirrorDataDirLockSurvivesParentCrashWhileChildRuns to simulate a
// gateway process holding the data-dir lock and spawning a Git-like worker
// hierarchy (child -> grandchild) before being abruptly SIGKILLed.
func TestGitMirrorCrashParentHelper(t *testing.T) {
	if os.Getenv("GITGW_TEST_CRASH_HELPER") != "1" {
		return
	}
	dataDir := os.Getenv("GITGW_TEST_DATA_DIR")
	pidFile := os.Getenv("GITGW_TEST_GRANDCHILD_PID_FILE")
	sockDirFile := os.Getenv("GITGW_TEST_SOCK_DIR_FILE")

	auth := newConcAuth(t, "alice")
	h, err := New(testMinimalHandlerConfig(t, dataDir), auth, auditlog.New(io.Discard, 50))
	if err != nil {
		t.Fatalf("helper New: %v", err)
	}
	if sockDirFile != "" {
		_ = os.WriteFile(sockDirFile, []byte(h.sockDir), 0o600)
	}

	// Start a supervised child that inherits h.dataDirLockFile via ExtraFiles
	// and spawns a grandchild (simulating git gc -> repack -> pack-objects).
	// Linux clears Pdeathsig on fork, so when the parent test sends SIGKILL to
	// this helper process, the direct sh child dies via Pdeathsig while the
	// grandchild survives holding the inherited flock descriptor.
	script := fmt.Sprintf("sleep 60 </dev/null >/dev/null 2>&1 & echo $! > %q.tmp && mv %q.tmp %q; wait", pidFile, pidFile, pidFile)
	cmd := exec.Command("sh", "-c", script)
	if _, err := startGitProcess(context.Background(), cmd, h.dataDirLockFile); err != nil {
		t.Fatalf("helper startGitProcess: %v", err)
	}

	// Block until the parent test simulates a hard crash via SIGKILL.
	select {}
}

func TestGitMirrorDataDirLockSurvivesParentCrashWhileChildRuns(t *testing.T) {
	dataDir := filepath.Join(t.TempDir(), "data")
	pidFile := filepath.Join(t.TempDir(), "grandchild.pid")
	sockDirFile := filepath.Join(t.TempDir(), "sockdir.txt")

	helper := exec.Command(os.Args[0], "-test.run=^TestGitMirrorCrashParentHelper$")
	helper.Env = append(os.Environ(),
		"GITGW_TEST_CRASH_HELPER=1",
		"GITGW_TEST_DATA_DIR="+dataDir,
		"GITGW_TEST_GRANDCHILD_PID_FILE="+pidFile,
		"GITGW_TEST_SOCK_DIR_FILE="+sockDirFile,
	)
	if err := helper.Start(); err != nil {
		t.Fatalf("start crash helper: %v", err)
	}
	t.Cleanup(func() {
		if helper.Process != nil {
			_ = unix.Kill(helper.Process.Pid, unix.SIGKILL)
		}
		_ = helper.Wait()
		if raw, err := os.ReadFile(sockDirFile); err == nil {
			if dir := strings.TrimSpace(string(raw)); dir != "" {
				_ = os.RemoveAll(dir)
			}
		}
	})

	grandchildPID := waitForPIDFile(t, pidFile, 10*time.Second)
	t.Cleanup(func() {
		_ = unix.Kill(grandchildPID, unix.SIGKILL)
	})

	// Simulate an abrupt gateway crash (SIGKILL) with no Handler.Close().
	if err := unix.Kill(helper.Process.Pid, unix.SIGKILL); err != nil {
		t.Fatalf("SIGKILL crash helper: %v", err)
	}
	_ = helper.Wait()

	// Confirm the orphaned grandchild survived the parent gateway's crash.
	if err := unix.Kill(grandchildPID, 0); err != nil {
		t.Fatalf("expected orphaned grandchild %d to remain alive after parent SIGKILL: %v", grandchildPID, err)
	}

	// Because the grandchild inherited the data-dir flock open file description,
	// a replacement gateway must refuse to start while the grandchild runs.
	auth := newConcAuth(t, "alice")
	if h2, err := New(testMinimalHandlerConfig(t, dataDir), auth, auditlog.New(io.Discard, 50)); !errors.Is(err, errDataDirLocked) || h2 != nil {
		if h2 != nil {
			_ = h2.Close()
		}
		t.Fatalf("replacement gateway while orphaned child holds lock: h=%v err=%v, want errDataDirLocked", h2, err)
	}

	// Once the surviving child exits, the kernel releases the flock and the
	// replacement gateway starts cleanly.
	if err := unix.Kill(grandchildPID, unix.SIGKILL); err != nil {
		t.Fatalf("SIGKILL orphaned grandchild: %v", err)
	}
	waitForProcessGone(t, grandchildPID, 5*time.Second)

	h2, err := New(testMinimalHandlerConfig(t, dataDir), auth, auditlog.New(io.Discard, 50))
	if err != nil {
		t.Fatalf("replacement gateway after orphaned child exited: %v", err)
	}
	if err := h2.Close(); err != nil {
		t.Fatalf("close replacement gateway: %v", err)
	}
}

func TestGitProcessCancelKillsSIGTERMResistantDescendant(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	pidFile := filepath.Join(t.TempDir(), "descendant.pid")
	// Set SIGTERM to SIG_IGN before spawning sleep 60 so the descendant ignores
	// SIGTERM (POSIX preserves SIG_IGN across exec).
	script := fmt.Sprintf("trap '' TERM; sleep 60 </dev/null >/dev/null 2>&1 & echo $! > %q.tmp && mv %q.tmp %q; wait", pidFile, pidFile, pidFile)
	cmd := exec.Command("sh", "-c", script)
	proc, err := startGitProcess(ctx, cmd, nil)
	if err != nil {
		t.Fatalf("startGitProcess: %v", err)
	}

	descPID := waitForPIDFile(t, pidFile, 5*time.Second)
	t.Cleanup(func() {
		_ = unix.Kill(descPID, unix.SIGKILL)
	})

	// Prove the descendant genuinely ignores SIGTERM.
	if err := unix.Kill(descPID, unix.SIGTERM); err != nil {
		t.Fatalf("send SIGTERM to descendant %d: %v", descPID, err)
	}
	time.Sleep(50 * time.Millisecond)
	if err := unix.Kill(descPID, 0); err != nil {
		t.Fatalf("descendant %d did not survive SIGTERM: %v", descPID, err)
	}

	// Canceling ctx must SIGKILL the entire process group while the leader is
	// held unreaped by waitid(WNOWAIT), killing the SIGTERM-resistant descendant.
	cancel()
	if err := proc.Wait(); err == nil {
		t.Fatal("expected non-nil error from proc.Wait after context cancellation")
	}
	waitForProcessGone(t, descPID, 5*time.Second)
}

func TestGitProcessNormalExitKillsStraySIGTERMResistantDescendant(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "stray.pid")
	// Leader exits 0 immediately while leaving a SIGTERM-ignoring background
	// descendant in its process group.
	script := fmt.Sprintf("trap '' TERM; sleep 60 </dev/null >/dev/null 2>&1 & echo $! > %q.tmp && mv %q.tmp %q", pidFile, pidFile, pidFile)
	cmd := exec.Command("sh", "-c", script)
	proc, err := startGitProcess(t.Context(), cmd, nil)
	if err != nil {
		t.Fatalf("startGitProcess: %v", err)
	}

	if err := proc.Wait(); err != nil {
		t.Fatalf("proc.Wait on normal exit: %v", err)
	}
	descPID := waitForPIDFile(t, pidFile, 5*time.Second)
	t.Cleanup(func() {
		_ = unix.Kill(descPID, unix.SIGKILL)
	})
	waitForProcessGone(t, descPID, 5*time.Second)
}

func TestNewShortSocketDirUnderLongTMPDIR(t *testing.T) {
	longTmp := filepath.Join(t.TempDir(), strings.Repeat("a", 80))
	if err := os.MkdirAll(longTmp, 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("TMPDIR", longTmp)

	auth := newConcAuth(t, "alice")
	h, err := New(testMinimalHandlerConfig(t, filepath.Join(t.TempDir(), "data")), auth, auditlog.New(io.Discard, 50))
	if err != nil {
		t.Fatalf("New under long TMPDIR: %v", err)
	}
	sockDir := h.sockDir
	t.Cleanup(func() { _ = h.Close() })

	if filepath.Dir(sockDir) != "/tmp" {
		t.Fatalf("sockDir = %q, want direct child of /tmp", sockDir)
	}
	st, err := os.Stat(sockDir)
	if err != nil {
		t.Fatalf("stat sockDir %q: %v", sockDir, err)
	}
	if got := st.Mode().Perm(); got != 0o700 {
		t.Fatalf("sockDir mode = %o, want 0700", got)
	}
	if err := h.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := os.Stat(sockDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("sockDir %q still exists after Close: %v", sockDir, err)
	}
}
