package gwclient

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/rot256/agent-oidc-gateway/internal/gitgw"
)

func TestIsReservedAliasToken(t *testing.T) {
	for _, wantTrue := range []string{
		"gw.invalid",
		"GW.INVALID.",
		"git@gw.invalid",
		"other@gw.invalid",
		"git@gw.invalid:o/r.git",
		"ssh://git@gw.invalid/o/r.git",
		"ssh://git@gw.invalid:2222/o/r.git",
		"https://gw.invalid/o/r.git",
	} {
		if !isReservedAliasToken(wantTrue) {
			t.Errorf("isReservedAliasToken(%q) = false, want true", wantTrue)
		}
	}
	for _, wantFalse := range []string{
		"",
		"github.com",
		"git@github.com",
		"git@github.com:o/r.git",
		"ssh://git@example.com/o/r.git",
		"not-gw.invalid",
	} {
		if isReservedAliasToken(wantFalse) {
			t.Errorf("isReservedAliasToken(%q) = true, want false", wantFalse)
		}
	}
}

func TestIsOwnGitSSHCommand(t *testing.T) {
	for _, wantTrue := range []string{
		"'/usr/local/bin/gw' --gw-ssh",
		"'/tmp/dir '\"'\"'with'\"'\"' spaces/gw' --gw-ssh",
		"/usr/local/bin/gw --gw-ssh",
	} {
		if !isOwnGitSSHCommand(wantTrue) {
			t.Errorf("isOwnGitSSHCommand(%q) = false, want true", wantTrue)
		}
	}
	for _, wantFalse := range []string{
		"",
		"ssh -i /tmp/key",
		"/usr/bin/ssh",
		"'/usr/local/bin/gw' ssh",
	} {
		if isOwnGitSSHCommand(wantFalse) {
			t.Errorf("isOwnGitSSHCommand(%q) = true, want false", wantFalse)
		}
	}
}

func TestValidateGitShimPath(t *testing.T) {
	// Spaces and apostrophes are supported.
	okPath := "/tmp/my 'work' space/bin/gw"
	if err := validateGitShimPath(okPath); err != nil {
		t.Fatalf("validateGitShimPath(%q) = %v, want nil", okPath, err)
	}
	// Control characters and relative paths are rejected.
	for _, bad := range []string{"/tmp/bad\npath/gw", "/tmp/bad\x07path/gw", "relative/gw"} {
		if err := validateGitShimPath(bad); err == nil {
			t.Errorf("validateGitShimPath(%q) = nil, want error", bad)
		}
	}
}

func TestAppendGitConfigEnvPreservesCallerEntries(t *testing.T) {
	base := []string{
		"PATH=/usr/bin:/bin",
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=user.name",
		"GIT_CONFIG_VALUE_0=Caller",
	}
	out, err := AppendGitConfigEnv(base, []GitConfigEntry{
		{Key: "url.ssh://git@gw.invalid/.insteadOf", Value: "https://github.com/"},
	})
	if err != nil {
		t.Fatalf("AppendGitConfigEnv: %v", err)
	}
	gotCount, _ := lookupEnvSlice(out, "GIT_CONFIG_COUNT")
	gotK0, _ := lookupEnvSlice(out, "GIT_CONFIG_KEY_0")
	gotV0, _ := lookupEnvSlice(out, "GIT_CONFIG_VALUE_0")
	gotK1, _ := lookupEnvSlice(out, "GIT_CONFIG_KEY_1")
	gotV1, _ := lookupEnvSlice(out, "GIT_CONFIG_VALUE_1")
	if gotCount != "2" || gotK0 != "user.name" || gotV0 != "Caller" ||
		gotK1 != "url.ssh://git@gw.invalid/.insteadOf" || gotV1 != "https://github.com/" {
		t.Fatalf("unexpected env: %v", out)
	}

	for _, tc := range []struct {
		raw  string
		want int
	}{
		{"", 0},
		{"0", 0},
		{" 0", 0},
		{"\t1", 1},
		{"\n\v\f\r 2", 2},
		{"+0", 0},
		{" +1", 1},
		{"-0", 0},
		{" -00", 0},
		{"01", 1},
		{"08", 8},
	} {
		got, err := parseGitConfigCount(tc.raw)
		if err != nil || got != tc.want {
			t.Errorf("parseGitConfigCount(%q) = (%d, %v), want (%d, nil)", tc.raw, got, err, tc.want)
		}
	}

	for _, bad := range []string{
		"notanumber",
		"   ",
		"0 ",
		" 1 ",
		"+",
		"-",
		"-1",
		"0x1",
		"1k",
		"2147483648",
		"99999999999999999999999999",
	} {
		if _, err := AppendGitConfigEnv([]string{"GIT_CONFIG_COUNT=" + bad}, []GitConfigEntry{{Key: "a.b", Value: "1"}}); err == nil || !strings.Contains(err.Error(), "GIT_CONFIG_COUNT") {
			t.Errorf("AppendGitConfigEnv(%q) = %v, want error", bad, err)
		}
	}
	if _, err := AppendGitConfigEnv([]string{"GIT_CONFIG_COUNT=2147483647"}, []GitConfigEntry{{Key: "a.b", Value: "1"}}); err == nil {
		t.Error("expected overflow error for GIT_CONFIG_COUNT=INT_MAX")
	}
}

func TestResolveGitBinPreservesDotDotWithoutClean(t *testing.T) {
	// Absolute path with ".." after a symlink component must not be cleaned.
	absRaw := "/tmp/other/link/../git"
	if got := resolveAbsoluteGitBin(absRaw, "/ignored"); got != absRaw {
		t.Fatalf("resolveAbsoluteGitBin(%q) = %q, want %q", absRaw, got, absRaw)
	}

	// Relative path prefixes cwd without Clean.
	if got := resolveAbsoluteGitBin("link/../git", "/tmp/other"); got != "/tmp/other/link/../git" {
		t.Fatalf("resolveAbsoluteGitBin(rel) = %q, want /tmp/other/link/../git", got)
	}
	if got := resolveAbsoluteGitBin("link/../git", "/"); got != "/link/../git" {
		t.Fatalf("resolveAbsoluteGitBin(rel, /) = %q, want /link/../git", got)
	}

	// resolveHelperGitBinary returns the exact string without Clean.
	env := []string{
		envGitRouted + "=1",
		envGitBin + "=" + absRaw,
	}
	got, err := resolveHelperGitBinary(env, nil)
	if err != nil || got != absRaw {
		t.Fatalf("resolveHelperGitBinary(%q) = (%q, %v), want (%q, nil)", absRaw, got, err, absRaw)
	}
}

func TestRunGitSSHShimForeignStripsGitBinUnconditionally(t *testing.T) {
	cases := []struct {
		name     string
		extraEnv []string
	}{
		{
			name:     "unrouted-unset",
			extraEnv: []string{envGitBin + "=/usr/bin/git"},
		},
		{
			name:     "routed-empty",
			extraEnv: []string{envGitRouted + "=", envGitBin + "=/usr/bin/git"},
		},
		{
			name:     "routed-zero",
			extraEnv: []string{envGitRouted + "=0", envGitBin + "=/usr/bin/git"},
		},
		{
			name: "routed-one",
			extraEnv: []string{
				envGitRouted + "=1",
				envGitBin + "=/usr/bin/git",
				envGitHasSSHCmd + "=1",
				envGitOrigSSHCmd + "=ssh",
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := append([]string{"PATH=/usr/bin:/bin"}, tc.extraEnv...)
			res, err := RunGitSSHShim(context.Background(), []string{"git@example.com", "git-upload-pack", "org/repo.git"}, GitSSHShimOptions{
				Cwd:     t.TempDir(),
				Environ: env,
			})
			if err != nil {
				t.Fatalf("RunGitSSHShim: %v", err)
			}
			if res.Action != GitSSHActionForeignExec {
				t.Fatalf("Action = %v, want GitSSHActionForeignExec", res.Action)
			}
			if got, leaked := lookupEnvSlice(res.ForeignEnv, envGitBin); leaked {
				t.Fatalf("%s=%q leaked into ForeignEnv", envGitBin, got)
			}
		})
	}
}

func TestRunGitSSHShimRoutedInvalidGitBinFailsTyped(t *testing.T) {
	dir := t.TempDir()
	selfExe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	fakePathDir := filepath.Join(dir, "fake-path")
	if err := os.Mkdir(fakePathDir, 0o700); err != nil {
		t.Fatal(err)
	}
	marker := filepath.Join(dir, "ssh-fallback-git-ran")
	if err := os.WriteFile(filepath.Join(fakePathDir, "git"), []byte("#!/bin/sh\necho FALLBACK > "+strconv.Quote(marker)+"\nexit 99\n"), 0o700); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name       string
		extraEnv   []string
		wantReason GitBinErrorReason
	}{
		{
			name:       "missing",
			extraEnv:   []string{envGitRouted + "=1"},
			wantReason: GitBinReasonMissing,
		},
		{
			name:       "empty",
			extraEnv:   []string{envGitRouted + "=1", envGitBin + "="},
			wantReason: GitBinReasonEmpty,
		},
		{
			name:       "relative",
			extraEnv:   []string{envGitRouted + "=1", envGitBin + "=./git"},
			wantReason: GitBinReasonNotAbsolute,
		},
		{
			name:       "self",
			extraEnv:   []string{envGitRouted + "=1", envGitBin + "=" + selfExe},
			wantReason: GitBinReasonResolvesToSelf,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env := append([]string{"PATH=" + fakePathDir}, tc.extraEnv...)
			res, err := RunGitSSHShim(context.Background(), []string{"git@example.com", "git-upload-pack", "org/repo.git"}, GitSSHShimOptions{
				Cwd:     dir,
				Environ: env,
			})
			if res.Action != GitSSHActionDone || res.ExitCode != sshExitTransportError {
				t.Fatalf("res = %+v, want Action=Done ExitCode=%d", res, sshExitTransportError)
			}
			var gitBinErr *InvalidGitBinError
			if !errors.Is(err, ErrInvalidGitBin) || !errors.As(err, &gitBinErr) || gitBinErr.Reason != tc.wantReason {
				t.Fatalf("err = %v, want *InvalidGitBinError(reason=%d)", err, tc.wantReason)
			}
			if _, statErr := os.Stat(marker); !errors.Is(statErr, os.ErrNotExist) {
				t.Fatalf("SSH helper fell back to PATH git (stat err=%v)", statErr)
			}
		})
	}
}

// TestRunGitSSHShimRefusesGitLFS issues the SSH commands git-lfs runs against
// a remote that gw git routes to the gateway (one argument, with or without
// git-lfs's connection multiplexing options) and expects the typed LFS
// refusal, never a forward or an unrelated option error.
func TestRunGitSSHShimRefusesGitLFS(t *testing.T) {
	for _, args := range [][]string{
		{"git@gw.invalid", "git-lfs-authenticate octo/widgets.git download"},
		{"git@gw.invalid", "git-lfs-transfer octo/widgets.git upload"},
		{"-oControlMaster=auto", "-oControlPath=/tmp/sock-lfs", "git@gw.invalid", "git-lfs-transfer octo/widgets.git download"},
		{"-p", "22", "git@gw.invalid", "git-lfs-authenticate octo/widgets.git upload"},
	} {
		res, err := RunGitSSHShim(context.Background(), args, GitSSHShimOptions{
			Cwd:     t.TempDir(),
			Environ: []string{"PATH=/usr/bin:/bin", envGitRouted + "=1"},
		})
		if !errors.Is(err, gitgw.ErrLFSUnsupported) {
			t.Fatalf("RunGitSSHShim(%q) err = %v, want ErrLFSUnsupported", args, err)
		}
		if res.Action != GitSSHActionDone || res.ExitCode != sshExitTransportError {
			t.Fatalf("RunGitSSHShim(%q) = %+v, want done with exit %d", args, res, sshExitTransportError)
		}
		const want = "Git LFS is not supported through the gateway: git fetch and push work, LFS objects do not"
		if got := FormatClientError(err); got != want {
			t.Fatalf("FormatClientError = %q, want %q", got, want)
		}
	}
}
