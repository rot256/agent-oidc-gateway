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
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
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
	cg := startCLIRealGateway(t, time.Now().UTC().Add(-10*time.Second), 30*24*time.Hour)

	// Host directories bound into the sandbox.
	hiddenMount := filepath.Join(root, "hidden-home")
	hostWork := filepath.Join(root, "host-work")
	hostWorkSub := filepath.Join(hostWork, "sub")
	hostPlainWork := filepath.Join(root, "host-plain-work")
	hostStateParent := filepath.Join(root, "host-state-parent")
	emptyDotGit := filepath.Join(root, "empty-dotgit")
	for _, d := range []string{
		hiddenMount,
		hostWorkSub,
		filepath.Join(hostWork, ".git"),
		hostPlainWork,
		emptyDotGit,
	} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(hostStateParent, 0o700); err != nil {
		t.Fatal(err)
	}

	sandboxWork := filepath.Join(hiddenMount, "work")
	sandboxSub := filepath.Join(sandboxWork, "sub")
	sandboxPlainWork := filepath.Join(hiddenMount, "plain-work")
	sandboxStateParent := filepath.Join(hiddenMount, "private-state")
	sandboxGWDir := filepath.Join(sandboxStateParent, "agent-gw")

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
			// Expose a workspace under the hidden parent with read-only empty
			// placeholder .git directories, a plain non-repo directory, and a
			// private per-agent state parent outside the workspaces.
			"--ro-bind", emptyDotGit, filepath.Join(hiddenMount, ".git"),
			"--bind", hostWork, sandboxWork,
			"--ro-bind", emptyDotGit, filepath.Join(sandboxWork, ".git"),
			"--bind", hostPlainWork, sandboxPlainWork,
			"--bind", hostStateParent, sandboxStateParent,
			"--chdir", chdir,
			gwBin,
		}
		bwrapArgs = append(bwrapArgs, gwArgs...)

		env := append([]string{
			"PATH=/usr/bin:/bin",
			"HOME=" + hiddenMount,
			gwclient.EnvOrigin + "=" + cg.origin,
			gwclient.EnvServerCert + "=" + cg.pinFile,
			// The search runs through the hidden parent and stops just
			// above the test's root, never at a .gw above it.
			gwclient.EnvCeilingDirs + "=" + wsguard.Ceiling(t, hiddenMount),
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
	//    and read-only empty .git placeholder, without creating .gw/.gitignore.
	code, out, errOut := runInSandbox(sandboxWork, []string{
		gwclient.EnvClientToken + "=" + cg.token,
	}, "init")
	if code != exitOK {
		t.Fatalf("bwrap gw init exit=%d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "status: enrolled\n") {
		t.Fatalf("bwrap gw init unexpected stdout:\n%s", out)
	}
	workName := initOutputName(t, out)
	if _, err := os.Stat(filepath.Join(hostWork, ".gw", "format")); err != nil {
		t.Fatalf("expected .gw/format to be created in hostWork: %v", err)
	}
	if _, err := os.Lstat(filepath.Join(hostWork, ".gw", ".gitignore")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no .gw/.gitignore in hostWork, got err=%v", err)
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

	// 4. Plain non-repo directory without .git works as well.
	cg.Advance(time.Second)
	code, out, errOut = runInSandbox(sandboxPlainWork, []string{
		gwclient.EnvClientToken + "=" + cg.token,
	}, "init")
	if code != exitOK {
		t.Fatalf("bwrap plain gw init exit=%d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "status: enrolled\n") || initOutputName(t, out) == workName {
		t.Fatalf("bwrap plain gw init unexpected stdout:\n%s", out)
	}

	// 5. GW_DIR pointing at a private directory outside the workspace:
	//    before init, gw status does NOT fall back to sandboxWork/.gw;
	//    gw init creates it 0700 and enrolls a separate identity.
	code, _, errOut = runInSandbox(sandboxWork, []string{
		gwclient.EnvDir + "=" + sandboxGWDir,
	}, "status")
	if code == exitOK {
		t.Fatalf("expected bwrap gw status with nonexistent GW_DIR to fail instead of falling back to .gw")
	}
	if !strings.Contains(errOut, "workspace not found") {
		t.Fatalf("expected workspace not found diagnostic for nonexistent GW_DIR, got stderr:\n%s", errOut)
	}

	cg.Advance(time.Second)
	code, out, errOut = runInSandbox(sandboxWork, []string{
		gwclient.EnvDir + "=" + sandboxGWDir,
		gwclient.EnvClientToken + "=" + cg.token,
	}, "init")
	if code != exitOK {
		t.Fatalf("bwrap GW_DIR gw init exit=%d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	gwDirName := initOutputName(t, out)
	if !strings.Contains(out, "status: enrolled\n") || gwDirName == workName {
		t.Fatalf("bwrap GW_DIR gw init expected a separate identity, got:\n%s", out)
	}
	hostGWDir := filepath.Join(hostStateParent, "agent-gw")
	info, err := os.Lstat(hostGWDir)
	if err != nil {
		t.Fatalf("stat host GW_DIR: %v", err)
	}
	if !info.IsDir() || info.Mode().Perm() != 0o700 {
		t.Fatalf("host GW_DIR mode = %v, want dir 0700", info.Mode())
	}
	if _, err := os.Lstat(filepath.Join(hostGWDir, ".gitignore")); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected no .gitignore in host GW_DIR, got err=%v", err)
	}

	// gw status and gw git --version work from another dir with GW_DIR set.
	code, out, errOut = runInSandbox(sandboxPlainWork, []string{
		gwclient.EnvDir + "=" + sandboxGWDir,
	}, "status")
	if code != exitOK {
		t.Fatalf("bwrap GW_DIR gw status exit=%d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "name: "+gwDirName+"\n") {
		t.Fatalf("bwrap GW_DIR gw status expected %s, got:\n%s", gwDirName, out)
	}
	code, out, errOut = runInSandbox(sandboxPlainWork, []string{
		gwclient.EnvDir + "=" + sandboxGWDir,
	}, "git", "--version")
	if code != exitOK {
		t.Fatalf("bwrap GW_DIR gw git --version exit=%d, want 0\nstdout:\n%s\nstderr:\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "git version") {
		t.Fatalf("unexpected GW_DIR gw git --version output: %q", out)
	}
}
