package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"golang.org/x/sys/unix"
)

func TestLegacyGWArgv0CompatibilityAndNativeParity(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	bxBin := buildAWSFixtureGW(t, root)

	// Create a `gw` compatibility symlink pointing at `bx`.
	gwLink := filepath.Join(root, "gw")
	if err := os.Symlink(bxBin, gwLink); err != nil {
		t.Fatal(err)
	}

	env := awsFixtureEnv(root, "/usr/bin:/bin")

	// 1. `gw --version` matches `bx --version` stdout and exit code, with one
	// deprecation line on stderr.
	bxVer := runAWSFixture(t, bxBin, root, env, []string{"--version"}, "")
	gwVer := runAWSFixture(t, gwLink, root, env, []string{"--version"}, "")
	if exitCode(bxVer.code) != exitOK || bxVer.stderr != "" || !strings.HasPrefix(bxVer.stdout, "bx ") {
		t.Fatalf("bx --version = %+v", bxVer)
	}
	if gwVer.code != bxVer.code || gwVer.stdout != bxVer.stdout {
		t.Fatalf("gw --version mismatch: gw=%+v bx=%+v", gwVer, bxVer)
	}
	if count := strings.Count(gwVer.stderr, `"gw" is deprecated`); count != 1 {
		t.Fatalf("gw --version stderr = %q (count %d), want 1 deprecation line", gwVer.stderr, count)
	}
	if !strings.Contains(gwVer.stderr, "will be removed in a later release") {
		t.Fatalf("gw --version stderr missing removal text: %q", gwVer.stderr)
	}

	// 2. `gw` propagates non-zero exit codes unchanged (e.g. usage error exit 2).
	bxBad := runAWSFixture(t, bxBin, root, env, []string{"nonexistent-subcmd"}, "")
	gwBad := runAWSFixture(t, gwLink, root, env, []string{"nonexistent-subcmd"}, "")
	if exitCode(bxBad.code) != exitUsage || gwBad.code != bxBad.code || gwBad.stdout != bxBad.stdout {
		t.Fatalf("usage exit mismatch: gw=%+v bx=%+v", gwBad, bxBad)
	}
	if count := strings.Count(gwBad.stderr, `"gw" is deprecated`); count != 1 {
		t.Fatalf("gw bad cmd stderr = %q", gwBad.stderr)
	}

	// 3. Native-tool parity: `git`, `ssh`, `gh` symlinks pointing to `bx`
	// emit ZERO deprecation warnings and preserve stdout/exit status.
	linkDir := filepath.Join(root, "links")
	realDir := filepath.Join(root, "real")
	for _, d := range []string{linkDir, realDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"git", "ssh", "gh"} {
		writeFakeRealTool(t, realDir, tool)
		if err := os.Symlink(bxBin, filepath.Join(linkDir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	toolEnv := awsFixtureEnv(root, linkDir+":"+realDir+":/usr/bin:/bin")
	for _, tc := range []struct {
		tool string
		args []string
	}{
		{"git", []string{"--version"}},
		{"ssh", []string{"-V"}},
		{"gh", []string{"--version"}},
	} {
		native := runAWSFixture(t, filepath.Join(realDir, tc.tool), root, toolEnv, tc.args, "")
		wrapped := runAWSFixture(t, filepath.Join(linkDir, tc.tool), root, toolEnv, tc.args, "")
		if wrapped.code != native.code || wrapped.stdout != native.stdout || wrapped.stderr != native.stderr {
			t.Fatalf("%s symlink parity mismatch:\nwrapped=%+v\nnative=%+v", tc.tool, wrapped, native)
		}
		// Explicit `gw <tool> ...` keeps identical stdout and exit status,
		// adding only the single deprecation line to stderr.
		gwTool := runAWSFixture(t, gwLink, root, toolEnv, append([]string{tc.tool}, tc.args...), "")
		if gwTool.code != native.code || gwTool.stdout != native.stdout {
			t.Fatalf("gw %s mismatch:\ngw=%+v\nnative=%+v", tc.tool, gwTool, native)
		}
		if strings.Count(gwTool.stderr, `"gw" is deprecated`) != 1 {
			t.Fatalf("gw %s stderr = %q", tc.tool, gwTool.stderr)
		}
	}
}

func TestLegacyGWEnvVarsAndEmptyBXDirPrecedence(t *testing.T) {
	t.Parallel()
	gateway := startCLIRealGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), 30*24*time.Hour)
	work := t.TempDir()
	stateDir := filepath.Join(t.TempDir(), "state")

	// Enroll using legacy GW_* variables only (no BX_* set).
	legacyEnv := map[string]string{
		"GW_ORIGIN":       gateway.origin,
		"GW_SERVER_CERT":  gateway.pinFile,
		"GW_CLIENT_TOKEN": gateway.token,
		"GW_DIR":          stateDir,
	}
	var out, errOut bytes.Buffer
	code := runMainWithLookup(
		context.Background(),
		[]string{"bx", "init"},
		work,
		func(k string) string { return legacyEnv[k] },
		func(k string) (string, bool) { v, ok := legacyEnv[k]; return v, ok },
		&out,
		&errOut,
		func() time.Time { return gateway.now },
	)
	if code != exitOK || !strings.Contains(out.String(), "status: enrolled") {
		t.Fatalf("bx init with GW_* = code %d out=%q err=%q", code, out.String(), errOut.String())
	}
	for _, old := range []string{"GW_ORIGIN", "GW_SERVER_CERT", "GW_CLIENT_TOKEN", "GW_DIR"} {
		if !strings.Contains(errOut.String(), old) {
			t.Errorf("expected deprecation warning for %s in stderr: %q", old, errOut.String())
		}
	}

	// Explicit empty BX_DIR="" must be refused instead of falling back to GW_DIR.
	emptyBXEnv := map[string]string{
		"BX_ORIGIN":      gateway.origin,
		"BX_SERVER_CERT": gateway.pinFile,
		"BX_DIR":         "",
		"GW_DIR":         stateDir,
	}
	out.Reset()
	errOut.Reset()
	code = runMainWithLookup(
		context.Background(),
		[]string{"bx", "status"},
		work,
		func(k string) string { return emptyBXEnv[k] },
		func(k string) (string, bool) { v, ok := emptyBXEnv[k]; return v, ok },
		&out,
		&errOut,
		func() time.Time { return gateway.now },
	)
	if code != exitUsage || !strings.Contains(errOut.String(), "BX_DIR is set but empty") {
		t.Fatalf("empty BX_DIR with GW_DIR = code %d out=%q err=%q, want usage error", code, out.String(), errOut.String())
	}
	if strings.Contains(errOut.String(), "GW_DIR") {
		t.Fatalf("empty BX_DIR must not fall back to or warn about GW_DIR: %q", errOut.String())
	}

	// Explicit BX_DIR overrides GW_DIR with no GW_DIR warning.
	bothEnv := map[string]string{
		"BX_ORIGIN":      gateway.origin,
		"BX_SERVER_CERT": gateway.pinFile,
		"BX_DIR":         stateDir,
		"GW_DIR":         filepath.Join(t.TempDir(), "wrong"),
	}
	out.Reset()
	errOut.Reset()
	code = runMainWithLookup(
		context.Background(),
		[]string{"bx", "status"},
		work,
		func(k string) string { return bothEnv[k] },
		func(k string) (string, bool) { v, ok := bothEnv[k]; return v, ok },
		&out,
		&errOut,
		func() time.Time { return gateway.now },
	)
	if code != exitOK || errOut.Len() != 0 {
		t.Fatalf("bx status with BX_DIR overriding GW_DIR = code %d out=%q err=%q", code, out.String(), errOut.String())
	}
}

func TestCLIMigrateWorkspaceAndDotGWCompat(t *testing.T) {
	t.Parallel()
	gateway := startCLIRealGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), 30*24*time.Hour)
	work := t.TempDir()

	runDiscovery := func(withToken bool, argv ...string) (exitCode, string, string) {
		env := map[string]string{
			"BX_ORIGIN":              gateway.origin,
			"BX_SERVER_CERT":         gateway.pinFile,
			"BX_CEILING_DIRECTORIES": filepath.Dir(work),
		}
		if withToken {
			env["BX_CLIENT_TOKEN"] = gateway.token
		}
		var out, errOut bytes.Buffer
		c := runMainWithLookup(
			t.Context(),
			append([]string{"bx"}, argv...),
			work,
			func(k string) string { return env[k] },
			func(k string) (string, bool) { v, ok := env[k]; return v, ok },
			&out,
			&errOut,
			func() time.Time { return gateway.now },
		)
		return c, out.String(), errOut.String()
	}

	// Enroll normally into .bx, then move to .gw to simulate a pre-rename workspace.
	code, _, stderr := runDiscovery(true, "init")
	if code != exitOK {
		t.Fatalf("init failed: %s", stderr)
	}
	bxPath := filepath.Join(work, ".bx")
	gwPath := filepath.Join(work, ".gw")
	if err := os.Rename(bxPath, gwPath); err != nil {
		t.Fatal(err)
	}
	genBytes, err := os.ReadFile(filepath.Join(gwPath, "current"))
	if err != nil {
		t.Fatal(err)
	}
	gen := strings.TrimSpace(string(genBytes))
	recPath := filepath.Join(gwPath, "gens", gen, "record.json")
	rawRec, err := os.ReadFile(recPath)
	if err != nil {
		t.Fatal(err)
	}
	var rec gwclient.GenerationRecord
	if err := json.Unmarshal(rawRec, &rec); err != nil {
		t.Fatal(err)
	}
	rec.WorkspacePath = gwPath
	updatedRec, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(recPath, updatedRec, 0o600); err != nil {
		t.Fatal(err)
	}

	// `bx status` works against .gw with a one-line warning and does not move it.
	code, out, stderr := runDiscovery(false, "status")
	if code != exitOK || !strings.Contains(stderr, ".gw") || !strings.Contains(stderr, "bx migrate-workspace") {
		t.Fatalf("bx status on .gw = code %d out=%q err=%q", code, out, stderr)
	}
	if _, err := os.Lstat(bxPath); !os.IsNotExist(err) {
		t.Fatalf(".bx created unexpectedly during status: %v", err)
	}

	// Refusal when .gw is locked.
	lockFile, err := os.OpenFile(filepath.Join(gwPath, "lock"), os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.Flock(int(lockFile.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		lockFile.Close()
		t.Fatal(err)
	}
	code, _, stderr = runDiscovery(false, "migrate-workspace")
	_ = unix.Flock(int(lockFile.Fd()), unix.LOCK_UN)
	_ = lockFile.Close()
	if code != exitError || !strings.Contains(stderr, "locked") {
		t.Fatalf("migrate-workspace while locked = code %d err=%q", code, stderr)
	}

	// Refusal when .bx already exists.
	if err := os.Mkdir(bxPath, 0o700); err != nil {
		t.Fatal(err)
	}
	code, _, stderr = runDiscovery(false, "migrate-workspace")
	if code != exitError || !strings.Contains(stderr, "already") {
		t.Fatalf("migrate-workspace with existing .bx = code %d err=%q", code, stderr)
	}
	if err := os.Remove(bxPath); err != nil {
		t.Fatal(err)
	}

	// Successful migration.
	code, out, stderr = runDiscovery(false, "migrate-workspace")
	if code != exitOK || stderr != "" || !strings.Contains(out, "migrated: ") || !strings.Contains(out, ".bx") {
		t.Fatalf("bx migrate-workspace = code %d out=%q err=%q", code, out, stderr)
	}

	// Subsequent `bx status` uses .bx cleanly with zero warnings.
	code, out, stderr = runDiscovery(false, "status")
	if code != exitOK || stderr != "" {
		t.Fatalf("bx status after migration = code %d out=%q err=%q", code, out, stderr)
	}

	// Second `bx migrate-workspace` reports already migrated.
	code, _, stderr = runDiscovery(false, "migrate-workspace")
	if code != exitError || !strings.Contains(stderr, "already migrated") {
		t.Fatalf("second migrate-workspace = code %d err=%q, want already migrated", code, stderr)
	}
}

func TestCLIMigrateWorkspaceExplicitSelectorHintAndGuard(t *testing.T) {
	t.Parallel()

	for _, envName := range []string{"GW_DIR", "BX_DIR"} {
		t.Run(envName, func(t *testing.T) {
			gateway := startCLIRealGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), 30*24*time.Hour)
			work := t.TempDir()
			gwPath := filepath.Join(work, ".gw")
			bxPath := filepath.Join(work, ".bx")

			runEnv := func(env map[string]string, argv ...string) (exitCode, string, string) {
				var out, errOut bytes.Buffer
				c := runMainWithLookup(
					t.Context(),
					append([]string{"bx"}, argv...),
					work,
					func(k string) string { return env[k] },
					func(k string) (string, bool) { v, ok := env[k]; return v, ok },
					&out,
					&errOut,
					func() time.Time { return gateway.now },
				)
				return c, out.String(), errOut.String()
			}

			// Enroll initially at explicit <work>/.gw.
			initEnv := map[string]string{
				"BX_ORIGIN":       gateway.origin,
				"BX_SERVER_CERT":  gateway.pinFile,
				"BX_CLIENT_TOKEN": gateway.token,
				envName:           gwPath,
			}
			code, _, stderr := runEnv(initEnv, "init")
			if code != exitOK {
				t.Fatalf("init(%s=%s): code=%d err=%q", envName, gwPath, code, stderr)
			}

			// Migrate with explicit selector: stdout prints exact update hint.
			migEnv := map[string]string{
				"BX_ORIGIN":      gateway.origin,
				"BX_SERVER_CERT": gateway.pinFile,
				envName:          gwPath,
			}
			code, out, stderr := runEnv(migEnv, "migrate-workspace")
			wantHint := "set BX_DIR=" + bxPath + " and unset GW_DIR, or unset both to use discovery"
			if code != exitOK || !strings.Contains(out, "migrated: ") || !strings.Contains(out, wantHint) {
				t.Fatalf("migrate-workspace(%s): code=%d out=%q err=%q, want hint %q", envName, code, out, stderr, wantHint)
			}

			// Unchanged shell with bootstrap token enabled MUST refuse status
			// instead of silently enrolling a second identity at .gw.
			code, _, stderr = runEnv(initEnv, "status")
			if code != exitError || !strings.Contains(stderr, wantHint) {
				t.Fatalf("status with stale %s + bootstrap token: code=%d err=%q, want error with %q", envName, code, stderr, wantHint)
			}
			if _, err := os.Lstat(gwPath); !os.IsNotExist(err) {
				t.Fatalf("status with stale %s recreated .gw: %v", envName, err)
			}

			// Second migrate-workspace with stale selector reports already migrated + hint.
			code, _, stderr = runEnv(migEnv, "migrate-workspace")
			if code != exitError || !strings.Contains(stderr, "already migrated") || !strings.Contains(stderr, wantHint) {
				t.Fatalf("second migrate-workspace(%s): code=%d err=%q", envName, code, stderr)
			}

			// Updating to BX_DIR=<bxPath> (and unsetting GW_DIR) reuses the identity cleanly.
			updatedEnv := map[string]string{
				"BX_ORIGIN":      gateway.origin,
				"BX_SERVER_CERT": gateway.pinFile,
				"BX_DIR":         bxPath,
			}
			code, out, stderr = runEnv(updatedEnv, "status")
			if code != exitOK || stderr != "" {
				t.Fatalf("status with updated BX_DIR: code=%d out=%q err=%q", code, out, stderr)
			}
		})
	}
}

func TestCLILegacyGWRefStoredSecretCommands(t *testing.T) {
	t.Parallel()
	gateway := startCLIRealGateway(t, time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC), 30*24*time.Hour)
	work := t.TempDir()
	if code, _, stderr := gateway.execCLI(t, t.Context(), work, true, "", "init"); code != exitOK {
		t.Fatalf("init: %s", stderr)
	}
	// Store a secret; tokenize prints canonical bxref:stored/<id>.
	code, out, stderr := gateway.execCLI(t, t.Context(), work, false, "super-secret-value\n", "tokenize", "--description", "compat-test")
	if code != exitOK || stderr != "" {
		t.Fatalf("tokenize = code %d out=%q err=%q", code, out, stderr)
	}
	bxref := strings.TrimSpace(out)
	if !strings.HasPrefix(bxref, "bxref:stored/") {
		t.Fatalf("tokenize output missing bxref:stored/: %q", out)
	}
	gwref := "gwref:" + strings.TrimPrefix(bxref, "bxref:")

	// `bx rm token:redeem=gwref:stored/<id>` works and emits gwref: warning.
	code, _, stderr = gateway.execCLI(t, t.Context(), work, false, "", "rm", "token:redeem="+gwref)
	if code != exitOK || !strings.Contains(stderr, `"gwref:" is deprecated`) {
		t.Fatalf("bx rm gwref: = code %d err=%q", code, stderr)
	}

	// `bx add token:redeem=gwref:stored/<id>` accepts gwref: (reaching policy
	// evaluation rather than failing syntax validation) and emits warning.
	code, _, stderr = gateway.execCLI(t, t.Context(), work, false, "", "add", "token:redeem="+gwref)
	if strings.Contains(stderr, "invalid_pairs") || !strings.Contains(stderr, `"gwref:" is deprecated`) {
		t.Fatalf("bx add gwref: = code %d err=%q", code, stderr)
	}

	// `bx tokenize --delete gwref:stored/<id>` works and emits gwref: warning.
	code, _, stderr = gateway.execCLI(t, t.Context(), work, false, "", "tokenize", "--delete", gwref)
	if code != exitOK || !strings.Contains(stderr, `"gwref:" is deprecated`) {
		t.Fatalf("bx tokenize --delete gwref: = code %d err=%q", code, stderr)
	}
}

func TestCLILegacySigningKeySentinelGWGateway(t *testing.T) {
	t.Parallel()
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not found")
	}
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen not found")
	}
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("ssh not found")
	}

	root := t.TempDir()
	bxBin := buildAWSFixtureGW(t, root)
	sg := startSignTestGateway(t, root)

	repo := filepath.Join(root, "repo")
	if err := os.MkdirAll(repo, 0o700); err != nil {
		t.Fatal(err)
	}
	wsDir := filepath.Join(root, "ws")
	env := []string{
		"PATH=" + filepath.Dir(gitBin) + ":/usr/bin:/bin",
		"HOME=" + root,
		"LC_ALL=C",
		"TZ=UTC",
		"BX_ORIGIN=" + sg.origin,
		"BX_SERVER_CERT=" + sg.pinFile,
		"BX_KNOWN_HOSTS_FILE=" + sg.khFile,
		"BX_CLIENT_TOKEN=" + sg.token,
		"BX_DIR=" + wsDir,
	}

	if code, _, errOut := runSubprocess(t, repo, env, nil, bxBin, "init"); code != 0 {
		t.Fatalf("bx init: code=%d err=%s", code, errOut)
	}
	sg.grantSign(t, repo, env, bxBin)
	if code, _, errOut := runSubprocess(t, repo, env, nil, gitBin, "init", "-b", "main"); code != 0 {
		t.Fatalf("git init: code=%d err=%s", code, errOut)
	}
	if err := os.WriteFile(filepath.Join(repo, "hello.txt"), []byte("hi\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _, errOut := runSubprocess(t, repo, env, nil, gitBin, "add", "hello.txt"); code != 0 {
		t.Fatalf("git add: code=%d err=%s", code, errOut)
	}

	// Sign with legacy `user.signingKey=gw:gateway` sentinel via git commit -S.
	code, _, errOut := runSubprocess(t, repo, env, nil, bxBin,
		"git",
		"-c", "gpg.format=ssh",
		"-c", "user.signingKey=gw:gateway",
		"-c", "user.name="+sg.signName,
		"-c", "user.email="+sg.signEmail,
		"commit", "-S", "-m", "legacy sentinel commit",
	)
	if code != 0 {
		t.Fatalf("commit with legacy gw:gateway sentinel failed: code=%d err=%s", code, errOut)
	}
	// Verify the commit carries a real SSH signature.
	vCode, vOut, vErr := runSubprocess(t, repo, env, nil, gitBin, "cat-file", "commit", "HEAD")
	if vCode != 0 || !strings.Contains(string(vOut), "-----BEGIN SSH SIGNATURE-----") {
		t.Fatalf("commit missing SSH signature: code=%d out=%s err=%s", vCode, vOut, vErr)
	}

	// Direct -Y sign invocation with legacy `gw:gateway` emits the deprecation
	// warning on stderr (git itself suppresses gpg.ssh.program stderr on exit 0).
	payloadFile := filepath.Join(root, "payload.txt")
	commitPayload := "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n" +
		"author " + sg.signName + " <" + sg.signEmail + "> 1700000000 +0000\n" +
		"committer " + sg.signName + " <" + sg.signEmail + "> 1700000000 +0000\n\n" +
		"direct legacy sentinel test\n"
	if err := os.WriteFile(payloadFile, []byte(commitPayload), 0o600); err != nil {
		t.Fatal(err)
	}
	sCode, _, sErr := runSubprocess(t, repo, env, nil, bxBin,
		"-Y", "sign", "-n", "git", "-f", "gw:gateway", payloadFile,
	)
	if sCode != 0 {
		t.Fatalf("bx -Y sign -f gw:gateway failed: code=%d err=%s", sCode, sErr)
	}
	if !strings.Contains(string(sErr), `"gw:gateway" is deprecated`) {
		t.Fatalf("expected deprecation warning for gw:gateway in stderr: %q", sErr)
	}
	sigData, err := os.ReadFile(payloadFile + ".sig")
	if err != nil || !strings.Contains(string(sigData), "-----BEGIN SSH SIGNATURE-----") {
		t.Fatalf("direct -Y sign did not write SSH signature: %v %q", err, sigData)
	}
}
