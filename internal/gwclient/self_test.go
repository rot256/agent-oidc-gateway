package gwclient

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

func TestSelfExecutableAndLookPathExcludingSelf(t *testing.T) {
	selfInfo := SelfExecutableInfo()
	if selfInfo == nil {
		t.Fatal("SelfExecutableInfo returned nil")
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if !IsSameFileAs(selfExe, selfInfo) {
		t.Fatalf("IsSameFileAs(%q, selfInfo) = false, want true", selfExe)
	}

	dir := t.TempDir()
	linkDir := filepath.Join(dir, "links")
	chainDir := filepath.Join(dir, "chain")
	realDir := filepath.Join(dir, "real")
	for _, d := range []string{linkDir, chainDir, realDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	directLink := filepath.Join(linkDir, "git")
	if err := os.Symlink(selfExe, directLink); err != nil {
		t.Fatal(err)
	}
	chainedLink := filepath.Join(chainDir, "git")
	if err := os.Symlink(directLink, chainedLink); err != nil {
		t.Fatal(err)
	}
	realGit := filepath.Join(realDir, "git")
	if err := os.WriteFile(realGit, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	if !IsSameFileAs(directLink, selfInfo) {
		t.Fatalf("IsSameFileAs(%q, selfInfo) = false, want true", directLink)
	}
	if !IsSameFileAs(chainedLink, selfInfo) {
		t.Fatalf("IsSameFileAs(%q, selfInfo) = false, want true", chainedLink)
	}
	if IsSameFileAs(realGit, selfInfo) {
		t.Fatalf("IsSameFileAs(%q, selfInfo) = true, want false", realGit)
	}

	// Only self links in PATH -> ErrNotFound.
	onlySelfEnv := func(k string) string {
		if k == "PATH" {
			return chainDir + ":" + linkDir
		}
		return ""
	}
	if got, err := lookPathExcludingSelf("git", onlySelfEnv); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("lookPathExcludingSelf(only self) = (%q, %v), want ErrNotFound", got, err)
	}

	// Self links ahead of real binary -> returns real binary.
	mixedEnv := func(k string) string {
		if k == "PATH" {
			return chainDir + ":" + linkDir + ":" + realDir
		}
		return ""
	}
	got, err := lookPathExcludingSelf("git", mixedEnv)
	if err != nil {
		t.Fatalf("lookPathExcludingSelf(mixed): %v", err)
	}
	if got != realGit {
		t.Fatalf("lookPathExcludingSelf(mixed) = %q, want %q", got, realGit)
	}

	// Relative PATH entries match native wrapper lookup after excluding self.
	t.Chdir(dir)
	relNonSelfEnv := func(k string) string {
		if k == "PATH" {
			return "real:" + realDir
		}
		return ""
	}
	got, err = lookPathExcludingSelf("git", relNonSelfEnv)
	if err != nil || got != "real/git" {
		t.Fatalf("lookPathExcludingSelf(relative non-self) = (%q, %v), want (real/git, nil)", got, err)
	}

	// Relative self symlink is skipped and continues to a later absolute binary.
	relSelfEnv := func(k string) string {
		if k == "PATH" {
			return "links:" + realDir
		}
		return ""
	}
	got, err = lookPathExcludingSelf("git", relSelfEnv)
	if err != nil || got != realGit {
		t.Fatalf("lookPathExcludingSelf(relative self then abs real) = (%q, %v), want (%q, nil)", got, err, realGit)
	}

	// Empty PATH segment resolves cwd as "./<name>", skipping missing or self entries.
	emptySegEnv := func(k string) string {
		if k == "PATH" {
			return ":" + realDir
		}
		return ""
	}
	got, err = lookPathExcludingSelf("git", emptySegEnv)
	if err != nil || got != realGit {
		t.Fatalf("lookPathExcludingSelf(empty seg missing then abs real) = (%q, %v), want (%q, nil)", got, err, realGit)
	}
	cwdGit := filepath.Join(dir, "git")
	if err := os.Symlink(selfExe, cwdGit); err != nil {
		t.Fatal(err)
	}
	got, err = lookPathExcludingSelf("git", emptySegEnv)
	if err != nil || got != realGit {
		t.Fatalf("lookPathExcludingSelf(empty seg self then abs real) = (%q, %v), want (%q, nil)", got, err, realGit)
	}
	if err := os.Remove(cwdGit); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cwdGit, []byte("#!/bin/sh\nexit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	got, err = lookPathExcludingSelf("git", emptySegEnv)
	if err != nil || got != "./git" {
		t.Fatalf("lookPathExcludingSelf(empty seg real) = (%q, %v), want (./git, nil)", got, err)
	}

	// Explicitly empty PATH searches cwd as "./<name>" (matching /bin/sh),
	// skipping self links and returning ErrNotFound when absent.
	if got, err := lookPathExcludingSelf("git", func(string) string { return "" }); err != nil || got != "./git" {
		t.Fatalf("lookPathExcludingSelf(empty PATH, real ./git) = (%q, %v), want (./git, nil)", got, err)
	}
	// With nil getenv, PATH="" searches cwd while unset PATH defaults to /bin:/usr/bin.
	t.Setenv("PATH", "")
	if got, err := lookPathExcludingSelf("git", nil); err != nil || got != "./git" {
		t.Fatalf("lookPathExcludingSelf(nil getenv, PATH=\"\") = (%q, %v), want (./git, nil)", got, err)
	}
	if err := os.Unsetenv("PATH"); err != nil {
		t.Fatal(err)
	}
	if got, err := lookPathExcludingSelf("git", nil); err == nil && got == "./git" {
		t.Fatalf("lookPathExcludingSelf(nil getenv, unset PATH) unexpectedly returned ./git")
	}

	if err := os.Remove(cwdGit); err != nil {
		t.Fatal(err)
	}
	if got, err := lookPathExcludingSelf("git", func(string) string { return "" }); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("lookPathExcludingSelf(empty PATH, missing ./git) = (%q, %v), want ErrNotFound", got, err)
	}
	if err := os.Symlink(selfExe, cwdGit); err != nil {
		t.Fatal(err)
	}
	if got, err := lookPathExcludingSelf("git", func(string) string { return "" }); !errors.Is(err, exec.ErrNotFound) {
		t.Fatalf("lookPathExcludingSelf(empty PATH, self ./git) = (%q, %v), want ErrNotFound", got, err)
	}
}

func TestGitHubHelpersSkipSelfSymlink(t *testing.T) {
	realGit, err := lookPathExcludingSelf("git", nil)
	if err != nil {
		t.Skip("git binary unavailable in PATH")
	}
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	selfDir := filepath.Join(dir, "self-bin")
	if err := os.Mkdir(selfDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(selfExe, filepath.Join(selfDir, "git")); err != nil {
		t.Fatal(err)
	}

	repoDir := filepath.Join(dir, "repo")
	if err := os.Mkdir(repoDir, 0o700); err != nil {
		t.Fatal(err)
	}
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command(realGit, append([]string{"-C", repoDir}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v (%s)", args, err, out)
		}
	}
	runGit("init", "-b", "agent/demo-00000000/fix")
	runGit("remote", "add", "origin", "https://github.com/Acme/widgets.git")

	// PATH containing only a symlink to gw itself -> fails with "git not found in PATH".
	selfOnlyEnv := func(k string) string {
		if k == "PATH" {
			return selfDir
		}
		return ""
	}
	if _, err := ResolveGitHubRepo(t.Context(), repoDir, "", false, selfOnlyEnv); err == nil || !strings.Contains(err.Error(), "git not found in PATH") {
		t.Fatalf("ResolveGitHubRepo(self only) err = %v, want error containing %q", err, "git not found in PATH")
	}
	if _, err := CurrentGitBranch(t.Context(), repoDir, selfOnlyEnv); err == nil || !strings.Contains(err.Error(), "git not found in PATH") {
		t.Fatalf("CurrentGitBranch(self only) err = %v, want error containing %q", err, "git not found in PATH")
	}

	// Self symlink ahead of real git -> skips self and uses real git.
	mixedEnv := func(k string) string {
		if k == "PATH" {
			return selfDir + ":" + filepath.Dir(realGit)
		}
		return ""
	}
	gotRepo, err := ResolveGitHubRepo(t.Context(), repoDir, "", false, mixedEnv)
	if err != nil || gotRepo != "Acme/widgets" {
		t.Fatalf("ResolveGitHubRepo(self then real) = (%q, %v), want (%q, nil)", gotRepo, err, "Acme/widgets")
	}
	gotBranch, err := CurrentGitBranch(t.Context(), repoDir, mixedEnv)
	if err != nil || gotBranch != "agent/demo-00000000/fix" {
		t.Fatalf("CurrentGitBranch(self then real) = (%q, %v), want (%q, nil)", gotBranch, err, "agent/demo-00000000/fix")
	}
}

func TestPrepareGitExecNestedPassthrough(t *testing.T) {
	ownShimCmd, err := resolveGitSSHCommand()
	if err != nil {
		t.Fatalf("resolveGitSSHCommand: %v", err)
	}
	baseEnv := []string{
		"PATH=/usr/bin:/bin",
		"GIT_SSH_COMMAND=ssh -i /caller/key",
		"GIT_SSH_VARIANT=auto",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=user.name",
		"GIT_CONFIG_VALUE_0=Caller Override",
	}
	routed := buildRoutedGitEnv(baseEnv, "/work", func(string) string { return "" }, ownShimCmd, "/usr/local/bin/gw", "/usr/bin/git")

	// 1. Marker set (GW_INTERNAL_GIT_ROUTED=1) -> passthrough, scrubbing
	// bootstrap credentials and updating GW_INTERNAL_GIT_BIN to the git binary
	// selected by this nested invocation.
	withBootstrap := append(slices.Clone(routed), EnvClientToken+"=secret-bootstrap")
	plan, err := PrepareGitExec(context.Background(), []string{"status"}, GitExecOptions{
		Cwd:     "/work/sub",
		Environ: withBootstrap,
		Getenv:  func(string) string { return "" },
		GitBin:  "/usr/bin/git",
	})
	if err != nil {
		t.Fatalf("nested PrepareGitExec: %v", err)
	}
	if !slices.Equal(plan.Args, []string{"status"}) {
		t.Fatalf("nested plan.Args = %v, want [status]", plan.Args)
	}
	if !slices.Equal(plan.Env, routed) {
		t.Fatalf("nested plan.Env differed from inherited routed env:\n  got:  %v\n  want: %v", plan.Env, routed)
	}
	if _, leaked := lookupEnvSlice(plan.Env, EnvClientToken); leaked {
		t.Fatalf("nested plan.Env leaked %s", EnvClientToken)
	}

	// Nested gw git selecting a different git binary updates GW_INTERNAL_GIT_BIN
	// rather than keeping the inherited outer value (preserving symlink/.. paths).
	nestedOverride, err := PrepareGitExec(context.Background(), []string{"status"}, GitExecOptions{
		Cwd:     "/work/sub",
		Environ: routed,
		Getenv:  func(string) string { return "" },
		GitBin:  "link/../git",
	})
	if err != nil {
		t.Fatalf("nested PrepareGitExec with new GitBin: %v", err)
	}
	wantNestedGit := "/work/sub/link/../git"
	if got, ok := lookupEnvSlice(nestedOverride.Env, envGitBin); !ok || got != wantNestedGit {
		t.Fatalf("nested %s = (%q, %v), want (%q, true)", envGitBin, got, ok, wantNestedGit)
	}
	if !slices.Equal(nestedOverride.Env, setEnvVar(routed, envGitBin, wantNestedGit)) {
		t.Fatalf("nested PrepareGitExec altered unexpected env entries")
	}

	// Nested gw git with empty GitBin clears inherited GW_INTERNAL_GIT_BIN.
	nestedNoGit, err := PrepareGitExec(context.Background(), []string{"status"}, GitExecOptions{
		Cwd:     "/work/sub",
		Environ: routed,
		Getenv:  func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("nested PrepareGitExec without GitBin: %v", err)
	}
	if got, ok := lookupEnvSlice(nestedNoGit.Env, envGitBin); ok {
		t.Fatalf("nested PrepareGitExec without GitBin kept %s=%q", envGitBin, got)
	}

	// 2. Marker set with empty value (GW_INTERNAL_GIT_ROUTED=) -> passthrough
	// with GW_INTERNAL_GIT_BIN updated to selected git.
	emptyMarker := setEnvVar(routed, envGitRouted, "")
	plan, err = PrepareGitExec(context.Background(), []string{"status"}, GitExecOptions{
		Cwd:     "/work/sub",
		Environ: append(slices.Clone(emptyMarker), EnvClientToken+"=secret-bootstrap"),
		Getenv:  func(string) string { return "" },
		GitBin:  "/usr/bin/git",
	})
	if err != nil || !slices.Equal(plan.Env, emptyMarker) {
		t.Fatalf("empty-marker PrepareGitExec: err=%v, env changed=%v", err, !slices.Equal(plan.Env, emptyMarker))
	}

	// 3. Marker present with altered GIT_SSH_COMMAND -> passthrough with
	// GW_INTERNAL_GIT_BIN updated to selected git.
	alteredSSH := setEnvVar(routed, "GIT_SSH_COMMAND", "ssh -i /child/key")
	plan, err = PrepareGitExec(context.Background(), []string{"status"}, GitExecOptions{
		Cwd:     "/work/sub",
		Environ: alteredSSH,
		Getenv:  func(string) string { return "" },
		GitBin:  "/usr/bin/git",
	})
	if err != nil || !slices.Equal(plan.Env, alteredSSH) {
		t.Fatalf("alteredSSH PrepareGitExec: err=%v, env changed=%v", err, !slices.Equal(plan.Env, alteredSSH))
	}

	// 4. Marker absent -> fresh outer invocation (routes normally), resolves
	// relative GitBin against Cwd without Clean (preserving ".." after symlinks),
	// and overwrites any stale GW_INTERNAL_GIT_BIN.
	freshDir := t.TempDir()
	freshEnv := []string{
		"PATH=/usr/bin:/bin",
		"GIT_SSH_COMMAND=ssh -i /fresh/key",
		envGitBin + "=/stale/git",
	}
	freshPlan, err := PrepareGitExec(context.Background(), []string{"status"}, GitExecOptions{
		Cwd:     freshDir,
		Environ: freshEnv,
		Getenv:  func(string) string { return "" },
		GitBin:  "./bin/git",
	})
	if err != nil {
		t.Fatalf("fresh PrepareGitExec: %v", err)
	}
	if got, ok := lookupEnvSlice(freshPlan.Env, envGitRouted); !ok || got != "1" {
		t.Fatalf("fresh PrepareGitExec did not set %s=1: (%q, %v)", envGitRouted, got, ok)
	}
	wantGitBin := freshDir + "/./bin/git"
	if got, ok := lookupEnvSlice(freshPlan.Env, envGitBin); !ok || got != wantGitBin {
		t.Fatalf("fresh %s = (%q, %v), want (%q, true)", envGitBin, got, ok, wantGitBin)
	}
	if got, _ := lookupEnvSlice(freshPlan.Env, envGitOrigSSHCmd); got != "ssh -i /fresh/key" {
		t.Fatalf("fresh %s = %q, want %q", envGitOrigSSHCmd, got, "ssh -i /fresh/key")
	}
	wantCount := len(TransientHostConfigEntries()) + 1
	if got, _ := lookupEnvSlice(freshPlan.Env, "GIT_CONFIG_COUNT"); got != strconv.Itoa(wantCount) {
		t.Fatalf("fresh GIT_CONFIG_COUNT = %q, want %d", got, wantCount)
	}
	if got, _ := lookupEnvSlice(freshPlan.Env, "GIT_CONFIG_KEY_"+strconv.Itoa(wantCount-1)); got != "gpg.ssh.program" {
		t.Fatalf("fresh last GIT_CONFIG_KEY = %q, want gpg.ssh.program", got)
	}

	// Empty GitBin clears any inherited GW_INTERNAL_GIT_BIN on a fresh invocation.
	noGitPlan, err := PrepareGitExec(context.Background(), []string{"status"}, GitExecOptions{
		Cwd:     freshDir,
		Environ: freshEnv,
		Getenv:  func(string) string { return "" },
	})
	if err != nil {
		t.Fatalf("fresh PrepareGitExec without GitBin: %v", err)
	}
	if got, ok := lookupEnvSlice(noGitPlan.Env, envGitBin); ok {
		t.Fatalf("fresh PrepareGitExec without GitBin kept %s=%q", envGitBin, got)
	}
}
