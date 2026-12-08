package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
)

func TestBubblewrapSandboxHiddenParentAndPlaceholderDotGit(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("skipping bubblewrap permission test as root (root bypasses mode 0111)")
	}
	bwrapBin, err := exec.LookPath("bwrap")
	if err != nil {
		t.Skipf("bwrap not installed: %v", err)
	}

	uid := strconv.Itoa(os.Getuid())
	gid := strconv.Itoa(os.Getgid())

	// Probe whether unprivileged user namespaces work with bwrap in this environment.
	probe := exec.Command(bwrapBin,
		"--unshare-user", "--uid", uid, "--gid", gid,
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"/bin/true",
	)
	if out, err := probe.CombinedOutput(); err != nil {
		t.Skipf("bwrap user namespace unavailable: %v (%s)", err, strings.TrimSpace(string(out)))
	}

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	cg := startCLIRealGateway(t, time.Now().UTC(), 30*24*time.Hour)

	// Host directories bound into the sandbox.
	hiddenMount := filepath.Join(root, "hidden-home")
	hostWork := filepath.Join(root, "host-work")
	hostWorkSub := filepath.Join(hostWork, "sub")
	hostBadWork := filepath.Join(root, "host-bad-work")
	emptyDotGit := filepath.Join(root, "empty-dotgit")
	nonEmptyDotGit := filepath.Join(root, "nonempty-dotgit")
	for _, d := range []string{
		hiddenMount,
		hostWorkSub,
		filepath.Join(hostWork, ".git"),
		hostBadWork,
		filepath.Join(hostBadWork, ".git"),
		emptyDotGit,
		nonEmptyDotGit,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(nonEmptyDotGit, "HEAD"), []byte("ref: refs/heads/main\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sandboxWork := filepath.Join(hiddenMount, "work")
	sandboxSub := filepath.Join(sandboxWork, "sub")
	sandboxBadWork := filepath.Join(hiddenMount, "bad-work")

	runInSandbox := func(chdir string, extraEnv []string, gwArgs ...string) (int, string, string) {
		t.Helper()
		bwrapArgs := []string{
			"--unshare-user", "--uid", uid, "--gid", gid,
			"--ro-bind", "/", "/",
			"--dev", "/dev",
			"--proc", "/proc",
			// Hide the parent directory with search-only permissions (0111).
			"--perms", "0111", "--tmpfs", hiddenMount,
			// Expose the non-repo workspace under the hidden parent, with a
			// read-only empty placeholder .git bind-mounted inside it and in
			// the hidden parent itself.
			"--ro-bind", emptyDotGit, filepath.Join(hiddenMount, ".git"),
			"--bind", hostWork, sandboxWork,
			"--ro-bind", emptyDotGit, filepath.Join(sandboxWork, ".git"),
			// Also expose a second workspace whose read-only .git is non-empty.
			"--bind", hostBadWork, sandboxBadWork,
			"--ro-bind", nonEmptyDotGit, filepath.Join(sandboxBadWork, ".git"),
			"--chdir", chdir,
			gwBin,
		}
		bwrapArgs = append(bwrapArgs, gwArgs...)

		cmd := exec.Command(bwrapBin, bwrapArgs...)
		env := append([]string{
			"PATH=/usr/bin:/bin",
			"HOME=" + hiddenMount,
			gwclient.EnvOrigin + "=" + cg.origin,
			gwclient.EnvServerCert + "=" + cg.pinFile,
		}, extraEnv...)
		cmd.Env = appendTestExecEnv(env)
		var outBuf, errBuf bytes.Buffer
		cmd.Stdout = &outBuf
		cmd.Stderr = &errBuf
		err := cmd.Run()
		code := 0
		if err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) {
				t.Fatalf("run bwrap %v: %v", gwArgs, err)
			}
			code = ee.ExitCode()
		}
		return code, outBuf.String(), errBuf.String()
	}

	// 1. gw init must succeed inside the bubblewrap sandbox with hidden parent
	//    and read-only empty .git placeholder.
	code, out, errOut := runInSandbox(sandboxWork, []string{
		gwclient.EnvClientToken + "=" + cg.token,
	}, "init", "--name", "bwrap-test")
	if code != exitOK {
		t.Fatalf("bwrap gw init exit=%d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "name: bwrap-test-00000000") {
		t.Fatalf("bwrap gw init unexpected stdout:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(hostWork, ".gw", "format")); err != nil {
		t.Fatalf("expected .gw/format to be created in hostWork: %v", err)
	}

	// 2. Subsequent gw status from a nested subdirectory must discover .gw
	//    through the hidden parent and authenticate over mTLS.
	code, out, errOut = runInSandbox(sandboxSub, nil, "status")
	if code != exitOK {
		t.Fatalf("bwrap gw status exit=%d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}

	// 3. gw git --version must pass installedExecutable() and signing preflight
	//    inside the same unshared userns + hidden parent + placeholder .git.
	code, out, errOut = runInSandbox(sandboxSub, nil, "git", "--version")
	if code != exitOK {
		t.Fatalf("bwrap gw git --version exit=%d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "git version") {
		t.Fatalf("unexpected gw git --version output: %q", out)
	}

	// 4. Fail-closed check: a read-only NON-EMPTY .git bind mount must still be
	//    rejected by gw init.
	code, _, errOut = runInSandbox(sandboxBadWork, []string{
		gwclient.EnvClientToken + "=" + cg.token,
	}, "init", "--name", "bwrap-fail")
	if code == exitOK {
		t.Fatalf("expected bwrap gw init to fail closed on non-empty .git mount")
	}
	if !strings.Contains(errOut, "workspace path rejected") {
		t.Fatalf("expected workspace path rejected diagnostic, got stderr:\n%s", errOut)
	}
}
