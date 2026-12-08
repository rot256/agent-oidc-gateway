package main

import (
	"context"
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

const (
	bwrapProbeTimeout = 10 * time.Second
	bwrapRunTimeout   = 60 * time.Second
	bwrapWaitDelay    = 2 * time.Second
)

// runBoundedExec executes bin with a hard context timeout and WaitDelay,
// redirecting stdout/stderr to regular temp files instead of pipes so an
// orphaned grandchild holding stdio open cannot hang cmd.Wait().
func runBoundedExec(t *testing.T, timeout time.Duration, bin string, args, env []string) (int, string, string, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	outDir := t.TempDir()
	stdoutPath := filepath.Join(outDir, "stdout")
	stderrPath := filepath.Join(outDir, "stderr")
	stdoutFile, err := os.Create(stdoutPath)
	if err != nil {
		t.Fatalf("create stdout file: %v", err)
	}
	stderrFile, err := os.Create(stderrPath)
	if err != nil {
		_ = stdoutFile.Close()
		t.Fatalf("create stderr file: %v", err)
	}

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.WaitDelay = bwrapWaitDelay
	cmd.Stdout = stdoutFile
	cmd.Stderr = stderrFile
	if env != nil {
		cmd.Env = env
	}

	runErr := cmd.Run()
	_ = stdoutFile.Close()
	_ = stderrFile.Close()

	outBytes, _ := os.ReadFile(stdoutPath)
	errBytes, _ := os.ReadFile(stderrPath)

	code := 0
	if runErr != nil {
		var ee *exec.ExitError
		if errors.As(runErr, &ee) && ctx.Err() == nil {
			code = ee.ExitCode()
		}
	}
	return code, string(outBytes), string(errBytes), runErr
}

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

	// Probe whether unprivileged user namespaces and the exact bwrap features
	// used below (--perms 0111 --tmpfs, --ro-bind of an empty dir, --bind,
	// --chdir, --die-with-parent, --new-session) work in this environment.
	probeRoot := t.TempDir()
	probeHidden := filepath.Join(probeRoot, "hidden")
	probeWork := filepath.Join(probeRoot, "work")
	probeEmpty := filepath.Join(probeRoot, "empty")
	for _, d := range []string{probeHidden, probeWork, probeEmpty} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	probeSandboxWork := filepath.Join(probeHidden, "work")
	probeArgs := []string{
		"--die-with-parent", "--new-session",
		"--unshare-user", "--uid", uid, "--gid", gid,
		"--ro-bind", "/", "/",
		"--dev", "/dev",
		"--proc", "/proc",
		"--perms", "0111", "--tmpfs", probeHidden,
		"--ro-bind", probeEmpty, filepath.Join(probeHidden, ".git"),
		"--bind", probeWork, probeSandboxWork,
		"--chdir", probeSandboxWork,
		"/bin/true",
	}
	if _, out, errOut, err := runBoundedExec(t, bwrapProbeTimeout, bwrapBin, probeArgs, nil); err != nil {
		t.Skipf("bwrap sandbox unavailable: %v (stdout=%q stderr=%q)", err, strings.TrimSpace(out), strings.TrimSpace(errOut))
	}

	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	gwBin := buildAWSFixtureGW(t, root)
	cg := startCLIRealGateway(t, time.Now().UTC(), 30*24*time.Hour)

	// Host directories bound into the sandbox.
	hiddenMount := filepath.Join(root, "hidden-home")
	hostWork := filepath.Join(root, "host-work")
	hostWorkSub := filepath.Join(hostWork, "sub")
	hostBadWork := filepath.Join(root, "host-bad-work")
	emptyDotGit := filepath.Join(root, "empty-dotgit")
	corruptDotGit := filepath.Join(root, "corrupt-dotgit")
	for _, d := range []string{
		hiddenMount,
		hostWorkSub,
		filepath.Join(hostWork, ".git"),
		hostBadWork,
		filepath.Join(hostBadWork, ".git"),
		emptyDotGit,
		filepath.Join(corruptDotGit, "objects"),
		filepath.Join(corruptDotGit, "refs"),
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	// A git directory with HEAD, objects/, and refs/ where HEAD is corrupted
	// causes git rev-parse to fail while matching is_git_directory's layout,
	// so gw must fail closed.
	if err := os.WriteFile(filepath.Join(corruptDotGit, "HEAD"), []byte("corrupt\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	sandboxWork := filepath.Join(hiddenMount, "work")
	sandboxSub := filepath.Join(sandboxWork, "sub")
	sandboxBadWork := filepath.Join(hiddenMount, "bad-work")

	runInSandbox := func(chdir string, extraEnv []string, gwArgs ...string) (int, string, string) {
		t.Helper()
		bwrapArgs := []string{
			"--die-with-parent", "--new-session",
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
			// Also expose a second workspace whose read-only .git has HEAD,
			// objects/, and refs/ with a corrupted HEAD.
			"--bind", hostBadWork, sandboxBadWork,
			"--ro-bind", corruptDotGit, filepath.Join(sandboxBadWork, ".git"),
			"--chdir", chdir,
			gwBin,
		}
		bwrapArgs = append(bwrapArgs, gwArgs...)

		env := append([]string{
			"PATH=/usr/bin:/bin",
			"HOME=" + hiddenMount,
			gwclient.EnvOrigin + "=" + cg.origin,
			gwclient.EnvServerCert + "=" + cg.pinFile,
		}, extraEnv...)
		code, out, errOut, err := runBoundedExec(t, bwrapRunTimeout, bwrapBin, bwrapArgs, appendTestExecEnv(env))
		if err != nil {
			var ee *exec.ExitError
			if !errors.As(err, &ee) || code == 0 {
				t.Fatalf("run bwrap %v: %v\nstdout:\n%s\nstderr:\n%s", gwArgs, err, out, errOut)
			}
		}
		return code, out, errOut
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

	// 4. Fail-closed check: a read-only .git mount with gitdir layout
	//    (HEAD + objects/ + refs/) must still be rejected by gw init.
	code, _, errOut = runInSandbox(sandboxBadWork, []string{
		gwclient.EnvClientToken + "=" + cg.token,
	}, "init", "--name", "bwrap-fail")
	if code == exitOK {
		t.Fatalf("expected bwrap gw init to fail closed on gitdir .git mount")
	}
	if !strings.Contains(errOut, "workspace path rejected") {
		t.Fatalf("expected workspace path rejected diagnostic, got stderr:\n%s", errOut)
	}
}
