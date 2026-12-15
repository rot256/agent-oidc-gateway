package main

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/rot256/agent-oidc-gateway/internal/gwclient"
	"github.com/rot256/agent-oidc-gateway/internal/testfixture/wsguard"
)

func TestArgv0DispatchUnit(t *testing.T) {
	wrapped := []string{"aws", "cf", "gh", "git", "hcloud", "ssh"}
	for _, name := range wrapped {
		if !isWrappedToolName(name) {
			t.Fatalf("isWrappedToolName(%q) = false, want true", name)
		}
	}
	notWrapped := []string{
		"", ".", "bx", "bx-custom", "gw", "gw-custom", "run", "ci-log", "env",
		"init", "add", "wait", "clear", "rm", "status", "caps", "docs", "tokenize",
		"ssh-keygen", "terraform",
	}
	for _, name := range notWrapped {
		if isWrappedToolName(name) {
			t.Fatalf("isWrappedToolName(%q) = true, want false", name)
		}
	}

	emptyEnv := func(string) string { return "" }

	// Unknown argv[0] names keep normal bx dispatch without a deprecation warning.
	for _, argv0 := range []string{"bx", "/usr/local/bin/bx", "bx-custom", "/opt/tools/not-a-wrapped-tool"} {
		var out, errOut bytes.Buffer
		code := runMain(context.Background(), []string{argv0, "--version"}, t.TempDir(), emptyEnv, &out, &errOut, time.Now)
		if code != exitOK || errOut.Len() != 0 || !strings.HasPrefix(out.String(), "bx ") {
			t.Fatalf("runMain(%q --version): code=%d out=%q err=%q", argv0, code, out.String(), errOut.String())
		}
	}

	// Explicit `bx gh --help` prints bx's offline subset help, whereas a `gh`
	// symlink delegates `--help` to native gh in PATH.
	var gwOut, gwErr, linkOut, linkErr bytes.Buffer
	gwCode := runMain(context.Background(), []string{"bx", "gh", "--help"}, t.TempDir(), emptyEnv, &gwOut, &gwErr, time.Now)
	if gwCode != exitOK || gwErr.Len() != 0 || !strings.HasPrefix(gwOut.String(), "Usage: bx gh ") {
		t.Fatalf("bx gh --help: code=%d out=%q err=%q", gwCode, gwOut.String(), gwErr.String())
	}
	linkCode := runMain(context.Background(), []string{"/usr/local/bin/gh", "--help"}, t.TempDir(), emptyEnv, &linkOut, &linkErr, time.Now)
	if linkCode != 127 || linkOut.Len() != 0 || !strings.Contains(linkErr.String(), "gh not found in PATH") {
		t.Fatalf("gh symlink --help without PATH gh: code=%d out=%q err=%q", linkCode, linkOut.String(), linkErr.String())
	}

	// Gateway-specific SSH usage lives under `bx help ssh`, while both `bx ssh`
	// and an `ssh` symlink delegate `--help` / `-h` to native ssh in PATH.
	var helpSSHOut, helpSSHErr bytes.Buffer
	helpSSHCode := runMain(context.Background(), []string{"bx", "help", "ssh"}, "", emptyEnv, &helpSSHOut, &helpSSHErr, time.Now)
	if helpSSHCode != exitOK || helpSSHErr.Len() != 0 || !strings.HasPrefix(helpSSHOut.String(), "Usage: bx ssh ") {
		t.Fatalf("bx help ssh: code=%d out=%q err=%q", helpSSHCode, helpSSHOut.String(), helpSSHErr.String())
	}
	for _, argv := range [][]string{
		{"bx", "ssh", "--help"},
		{"bx", "ssh", "-h"},
		{"/usr/local/bin/ssh", "--help"},
	} {
		var sshOut, sshErr bytes.Buffer
		sshCode := runMain(context.Background(), argv, "", emptyEnv, &sshOut, &sshErr, time.Now)
		if sshCode != 127 || sshOut.Len() != 0 || !strings.Contains(sshErr.String(), "ssh not found in PATH") {
			t.Fatalf("%v without PATH ssh: code=%d out=%q err=%q", argv, sshCode, sshOut.String(), sshErr.String())
		}
	}
}

func writeFakeRealTool(t *testing.T, dir, name string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	// Prints tool name, argument count, and each argument line-by-line so tests
	// can verify exact argv passthrough without invoking gw again.
	script := "#!/bin/sh\n" +
		"printf 'REAL:%s:%d\\n' \"" + name + "\" \"$#\"\n" +
		"for a in \"$@\"; do\n" +
		"  printf 'ARG:%s\\n' \"$a\"\n" +
		"done\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestArgv0SymlinkDispatch(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)

	linkDir := filepath.Join(root, "links")
	chainDir := filepath.Join(root, "chain")
	realDir := filepath.Join(root, "real")
	workDir := filepath.Join(root, "work")
	homeDir := filepath.Join(root, "home")
	for _, d := range []string{linkDir, chainDir, realDir, workDir, homeDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	for _, tool := range []string{"aws", "cf", "gh", "git", "hcloud", "ssh", "gw-alias"} {
		if err := os.Symlink(gwBin, filepath.Join(linkDir, tool)); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(filepath.Join(linkDir, "aws"), filepath.Join(chainDir, "aws")); err != nil {
		t.Fatal(err)
	}
	for _, tool := range []string{"aws", "cf", "gh", "git", "hcloud", "ssh"} {
		writeFakeRealTool(t, realDir, tool)
	}

	pathWithLinksFirst := linkDir + ":" + realDir + ":/usr/bin:/bin"
	baseEnv := []string{
		"PATH=" + pathWithLinksFirst,
		"HOME=" + homeDir,
		"LC_ALL=C",
		// No workspace: the search stops at the test's directory.
		gwclient.EnvCeilingDirs + "=" + wsguard.Ceiling(t, root),
	}

	t.Run("argv passthrough identical to bx <tool>", func(t *testing.T) {
		cases := []struct {
			tool string
			args []string
		}{
			{tool: "aws", args: []string{"s3", "ls", "--region", "us-east-1", "", "two words", "--help"}},
			{tool: "aws", args: []string{gwclient.AWSCredentialProcessInternalFlag}},
			{tool: "aws", args: []string{}},
			{tool: "git", args: []string{"status", "--short", "--", "a'b", "", "--version"}},
			{tool: "git", args: []string{gwclient.GitSSHInternalFlag}},
			{tool: "git", args: []string{}},
			{tool: "hcloud", args: []string{"version"}},
			{tool: "hcloud", args: []string{"--help"}},
			{tool: "cf", args: []string{"--version"}},
			{tool: "cf", args: []string{"dns", "records", "list", "--help", "", "two words"}},
			{tool: "ssh", args: []string{"-V"}},
			{tool: "ssh", args: []string{"-Y", "foreign@other.invalid", "echo", "hello world"}},
			{tool: "gh", args: []string{"--version"}},
			{tool: "gh", args: []string{"release", "list"}},
		}

		for _, tc := range cases {
			linkPath := filepath.Join(linkDir, tc.tool)
			wantCode, wantOut, wantErr := runSubprocess(t, workDir, baseEnv, nil, gwBin, append([]string{tc.tool}, tc.args...)...)
			gotCode, gotOut, gotErr := runSubprocess(t, workDir, baseEnv, nil, linkPath, tc.args...)
			if gotCode != wantCode || string(gotOut) != string(wantOut) || string(gotErr) != string(wantErr) {
				t.Fatalf("%s %v mismatch:\n  link: code=%d out=%q err=%q\n  gw:   code=%d out=%q err=%q",
					tc.tool, tc.args, gotCode, gotOut, gotErr, wantCode, wantOut, wantErr)
			}
			wantHeader := "REAL:" + tc.tool + ":" + strconv.Itoa(len(tc.args)) + "\n"
			if !strings.HasPrefix(string(gotOut), wantHeader) {
				t.Fatalf("%s %v did not reach fake real tool: out=%q err=%q", tc.tool, tc.args, gotOut, gotErr)
			}
		}

		// Under a `gh` symlink, all help forms pass through to native `gh`,
		// whereas explicit `bx gh --help` / `bx help gh` emit gw's subset help.
		for _, helpArgs := range [][]string{
			{},
			{"--help"},
			{"-h"},
			{"help"},
			{"help", "pr"},
			{"help", "pr", "list"},
			{"pr"},
			{"pr", "--help"},
			{"pr", "-h"},
			{"pr", "list", "--help"},
			{"pr", "view", "-h"},
		} {
			gotCode, gotOut, gotErr := runSubprocess(t, workDir, baseEnv, nil, filepath.Join(linkDir, "gh"), helpArgs...)
			wantHeader := "REAL:gh:" + strconv.Itoa(len(helpArgs)) + "\n"
			if gotCode != 0 || !strings.HasPrefix(string(gotOut), wantHeader) || len(gotErr) != 0 {
				t.Fatalf("gh symlink %v did not delegate to native gh: code=%d out=%q err=%q", helpArgs, gotCode, gotOut, gotErr)
			}
		}
	})

	t.Run("chained symlink skips all self links", func(t *testing.T) {
		env := []string{
			"PATH=" + chainDir + ":" + linkDir + ":" + realDir + ":/usr/bin:/bin",
			"HOME=" + homeDir,
			"LC_ALL=C",
			// No workspace: the search stops at the test's directory.
			gwclient.EnvCeilingDirs + "=" + wsguard.Ceiling(t, root),
		}
		code, out, errOut := runSubprocess(t, workDir, env, nil, filepath.Join(chainDir, "aws"), "sts", "get-caller-identity")
		if code != 0 || !strings.HasPrefix(string(out), "REAL:aws:2\n") {
			t.Fatalf("chained aws symlink failed: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("no recursion when real tool is missing from PATH", func(t *testing.T) {
		onlyLinksEnv := []string{
			"PATH=" + linkDir,
			"HOME=" + homeDir,
			"LC_ALL=C",
		}
		for _, tc := range []struct {
			tool string
			args []string
		}{
			{"aws", []string{"--version"}},
			{"gh", []string{"--help"}},
			{"git", []string{"--version"}},
			{"hcloud", []string{"version"}},
			{"cf", []string{"--version"}},
			{"ssh", []string{"-V"}},
		} {
			code, out, errOut := runSubprocess(t, workDir, onlyLinksEnv, nil, filepath.Join(linkDir, tc.tool), tc.args...)
			if code != 127 || len(out) != 0 || !strings.Contains(string(errOut), "not found in PATH") {
				t.Fatalf("%s without real tool: code=%d out=%q err=%q (want exit 127)", tc.tool, code, out, errOut)
			}
		}
	})

	t.Run("unknown symlink name keeps gw behavior", func(t *testing.T) {
		wantCode, wantOut, wantErr := runSubprocess(t, workDir, baseEnv, nil, gwBin, "--version")
		gotCode, gotOut, gotErr := runSubprocess(t, workDir, baseEnv, nil, filepath.Join(linkDir, "gw-alias"), "--version")
		if gotCode != wantCode || string(gotOut) != string(wantOut) || string(gotErr) != string(wantErr) {
			t.Fatalf("gw-alias --version mismatch: got=(%d, %q, %q) want=(%d, %q, %q)",
				gotCode, gotOut, gotErr, wantCode, wantOut, wantErr)
		}

		// Unknown alias can still invoke `gw-alias aws ...` without self-recursion.
		code, out, errOut := runSubprocess(t, workDir, baseEnv, nil, filepath.Join(linkDir, "gw-alias"), "aws", "--version")
		if code != 0 || !strings.HasPrefix(string(out), "REAL:aws:1\n") {
			t.Fatalf("gw-alias aws --version: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("bx run aws and hcloud skip symlinks in PATH", func(t *testing.T) {
		for _, tc := range []struct {
			tool string
			args []string
		}{
			{"aws", []string{"--version"}},
			{"hcloud", []string{"version"}},
		} {
			code, out, errOut := runSubprocess(t, workDir, baseEnv, nil, gwBin, append([]string{"run", tc.tool}, tc.args...)...)
			if code != 0 || !strings.HasPrefix(string(out), "REAL:"+tc.tool+":1\n") {
				t.Fatalf("bx run %s %v: code=%d out=%q err=%q", tc.tool, tc.args, code, out, errOut)
			}
		}

		onlyLinksEnv := []string{"PATH=" + linkDir, "HOME=" + homeDir, "LC_ALL=C"}
		code, out, errOut := runSubprocess(t, workDir, onlyLinksEnv, nil, gwBin, "run", "aws", "--version")
		if code != 127 || len(out) != 0 || !strings.Contains(string(errOut), "program not found") {
			t.Fatalf("bx run aws without real tool: code=%d out=%q err=%q", code, out, errOut)
		}
	})

	t.Run("child process calling git and aws via PATH re-enters gw without looping", func(t *testing.T) {
		childRealDir := filepath.Join(root, "child-real")
		if err := os.Mkdir(childRealDir, 0o700); err != nil {
			t.Fatal(err)
		}
		// Fake real git that spawns `git child-arg` via PATH once, printing
		// BX_INTERNAL_ORIG_GIT_SSH_COMMAND and GIT_CONFIG_COUNT at both depths.
		gitChildScript := `#!/bin/sh
printf 'DEPTH=%s ORIG=%s COUNT=%s ARG1=%s\n' "${GW_TEST_CHILD_DEPTH:-0}" "${BX_INTERNAL_ORIG_GIT_SSH_COMMAND:-UNSET}" "${GIT_CONFIG_COUNT:-UNSET}" "${1:-}"
if [ "${GW_TEST_CHILD_DEPTH:-0}" = "0" ]; then
  GW_TEST_CHILD_DEPTH=1 git child-arg
fi
`
		if err := os.WriteFile(filepath.Join(childRealDir, "git"), []byte(gitChildScript), 0o700); err != nil {
			t.Fatal(err)
		}
		awsChildScript := `#!/bin/sh
printf 'AWS_DEPTH=%s ARG1=%s\n' "${GW_TEST_CHILD_DEPTH:-0}" "${1:-}"
if [ "${GW_TEST_CHILD_DEPTH:-0}" = "0" ]; then
  GW_TEST_CHILD_DEPTH=1 aws child-arg
fi
`
		if err := os.WriteFile(filepath.Join(childRealDir, "aws"), []byte(awsChildScript), 0o700); err != nil {
			t.Fatal(err)
		}

		childEnv := []string{
			"PATH=" + linkDir + ":" + childRealDir + ":/usr/bin:/bin",
			"HOME=" + homeDir,
			"LC_ALL=C",
			"GIT_SSH_COMMAND=ssh -i /caller/custom",
			// No workspace: the search stops at the test's directory.
			gwclient.EnvCeilingDirs + "=" + wsguard.Ceiling(t, root),
		}
		code, out, errOut := runSubprocess(t, workDir, childEnv, nil, filepath.Join(linkDir, "git"), "parent-arg")
		if code != 0 {
			t.Fatalf("nested git via symlink failed: code=%d out=%q err=%q", code, out, errOut)
		}
		wantGitCount := strconv.Itoa(len(gwclient.TransientHostConfigEntries()) + 1)
		wantGitOut := "DEPTH=0 ORIG=ssh -i /caller/custom COUNT=" + wantGitCount + " ARG1=parent-arg\n" +
			"DEPTH=1 ORIG=ssh -i /caller/custom COUNT=" + wantGitCount + " ARG1=child-arg\n"
		if string(out) != wantGitOut {
			t.Fatalf("nested git output mismatch:\n  got:  %q\n  want: %q\n  err:  %q", out, wantGitOut, errOut)
		}

		code, out, errOut = runSubprocess(t, workDir, childEnv, nil, filepath.Join(linkDir, "aws"), "parent-arg")
		if code != 0 {
			t.Fatalf("nested aws via symlink failed: code=%d out=%q err=%q", code, out, errOut)
		}
		wantAWSOut := "AWS_DEPTH=0 ARG1=parent-arg\nAWS_DEPTH=1 ARG1=child-arg\n"
		if string(out) != wantAWSOut {
			t.Fatalf("nested aws output mismatch:\n  got:  %q\n  want: %q\n  err:  %q", out, wantAWSOut, errOut)
		}
	})
}

func TestArgv0GitSigningViaSymlink(t *testing.T) {
	gitBin, _ := requireGitBinary(t)
	sshKeygen := requireSSHKeygenBinary(t)
	oraclePATH := oracleToolPATH(t, gitBin, sshKeygen)

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)
	sg := startSignTestGateway(t, root)

	linkDir := filepath.Join(root, "links")
	homeDir := filepath.Join(root, "home")
	wsDir := filepath.Join(root, "ws")
	for _, d := range []string{linkDir, homeDir, wsDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	gitLink := filepath.Join(linkDir, "git")
	if err := os.Symlink(gwBin, gitLink); err != nil {
		t.Fatal(err)
	}

	// Put the git symlink ahead of real git and ssh-keygen in PATH.
	fullPATH := linkDir + ":" + oraclePATH
	baseEnv := signBaseEnv(homeDir, fullPATH, "/dev/null",
		"BX_ORIGIN="+sg.origin,
		"BX_SERVER_CERT="+sg.pinFile,
	)
	code, _, errOut := runSubprocess(t, wsDir, withGWDir(append(slices.Clone(baseEnv), "BX_CLIENT_TOKEN="+sg.token), wsDir), nil, gwBin, "init")
	if code != 0 {
		t.Fatalf("bx init failed: %s", errOut)
	}
	sg.grantSign(t, wsDir, baseEnv, gwBin)

	repo := filepath.Join(wsDir, "repo")
	mustRunGitBin(t, gitBin, wsDir, baseEnv, "init", "-b", "main", repo)
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "user.name", sg.signName)
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "user.email", sg.signEmail)
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "gpg.format", "ssh")
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "user.signingKey", gwclient.GitSigningKeySentinel)
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "commit.gpgSign", "true")
	if err := os.WriteFile(filepath.Join(repo, "file.txt"), []byte("hello\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "file.txt")

	// Status via the `git` symlink must not contact Bxtion at all.
	sg.resetCounts()
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gitLink, "status"); code != 0 {
		t.Fatalf("git symlink status failed: code=%d err=%q", code, errOut)
	}
	if sg.capsHits.Load() != 0 || sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("git symlink status contacted Bxtion: caps=%d mints=%d dials=%d",
			sg.capsHits.Load(), sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// Commit via the `git` symlink: gpg.ssh.program must resolve to gw (not the
	// git symlink) so Git's `-Y sign` callback runs gw's signing helper.
	code, out, errOut := runSubprocess(t, repo, baseEnv, nil, gitLink, "commit", "-m", "signed via git symlink")
	if code != 0 {
		t.Fatalf("git symlink commit failed: code=%d out=%q err=%q", code, out, errOut)
	}
	rawCommit := mustRunGitBin(t, gitBin, repo, baseEnv, "cat-file", "commit", "HEAD")
	if !strings.Contains(rawCommit, "gpgsig -----BEGIN SSH SIGNATURE-----") {
		t.Fatalf("commit created via git symlink was not signed:\n%s", rawCommit)
	}

	// Verify commit via the `git` symlink: `-Y verify` must pass through to real ssh-keygen.
	allowedSigners := filepath.Join(root, "allowed_signers")
	if err := os.WriteFile(allowedSigners, []byte(sg.signEmail+" "+sg.signPub+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	sg.resetCounts()
	code, out, errOut = runSubprocess(t, repo, baseEnv, nil, gitLink,
		"-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD")
	if code != 0 {
		t.Fatalf("git symlink verify-commit failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if sg.mintHits.Load() != 0 || sg.sshAccepts.Load() != 0 {
		t.Fatalf("verify-commit via git symlink unexpectedly contacted SSH Bxtion: mints=%d dials=%d",
			sg.mintHits.Load(), sg.sshAccepts.Load())
	}

	// Direct `gw -Y` passthrough still matches native ssh-keygen.
	wantCode, wantOut, wantErr := runSubprocess(t, repo, baseEnv, nil, sshKeygen, "-Y", "find-principals", "-f", allowedSigners, "-s", "/nonexistent-sig")
	code, out, errOut = runSubprocess(t, repo, baseEnv, nil, gwBin, "-Y", "find-principals", "-f", allowedSigners, "-s", "/nonexistent-sig")
	if code != wantCode || string(out) != string(wantOut) || string(errOut) != string(wantErr) {
		t.Fatalf("direct gw -Y passthrough mismatch:\n  got:  code=%d out=%q err=%q\n  want: code=%d out=%q err=%q",
			code, out, errOut, wantCode, wantOut, wantErr)
	}

	// Alias re-entry through the git symlink inherits the outer invocation's
	// transient config unchanged: exactly one gpg.ssh.program, no injected
	// gpg.format/gpg.ssh.defaultKeyCommand/user.signingKey, identical
	// GIT_CONFIG_* to the outer call, caller override preserved, and no extra
	// capabilities preflight on re-entry.
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "alias.reenter-prog", "!PATH="+strconv.Quote(fullPATH)+" git config --get-all gpg.ssh.program")
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "alias.reenter-list", "!PATH="+strconv.Quote(fullPATH)+" git config --list --show-origin")
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "alias.reenter-commit", "!PATH="+strconv.Quote(fullPATH)+" git commit -m 'alias signed'")
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "alias.reenter-caller", "!PATH="+strconv.Quote(fullPATH)+" git config --get test.caller")

	envWithCallerCfg := append(slices.Clone(baseEnv),
		"GIT_CONFIG_COUNT=1",
		"GIT_CONFIG_KEY_0=test.caller",
		"GIT_CONFIG_VALUE_0=preserved",
	)
	code, outerList, errOut := runSubprocess(t, repo, envWithCallerCfg, nil, gitLink, "config", "--list", "--show-origin")
	if code != 0 {
		t.Fatalf("outer git config --list failed: code=%d err=%q", code, errOut)
	}
	for _, forbidden := range []string{"command line:\tuser.signingkey=", "command line:\tgpg.format=", "command line:\tgpg.ssh.defaultkeycommand="} {
		if strings.Contains(string(outerList), forbidden) {
			t.Fatalf("bx git unexpectedly injected %q:\n%s", forbidden, outerList)
		}
	}
	sg.resetCounts()
	code, nestedList, errOut := runSubprocess(t, repo, envWithCallerCfg, nil, gitLink, "reenter-list")
	if code != 0 {
		t.Fatalf("alias reenter-list failed: code=%d err=%q", code, errOut)
	}
	if string(nestedList) != string(outerList) {
		t.Fatalf("alias re-entry config differed from outer call:\n  nested:\n%s\n  outer:\n%s", nestedList, outerList)
	}
	if sg.capsHits.Load() != 0 {
		t.Fatalf("alias re-entry made %d capabilities calls, want 0 (lazy signing)", sg.capsHits.Load())
	}

	code, out, errOut = runSubprocess(t, repo, envWithCallerCfg, nil, gitLink, "reenter-prog")
	if code != 0 {
		t.Fatalf("alias reenter-prog failed: code=%d out=%q err=%q", code, out, errOut)
	}
	progLines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(progLines) != 1 || progLines[0] != gwBin {
		t.Fatalf("alias reenter-prog got %q, want single gpg.ssh.program %q", progLines, gwBin)
	}
	code, out, errOut = runSubprocess(t, repo, envWithCallerCfg, nil, gitLink, "reenter-caller")
	if code != 0 || strings.TrimSpace(string(out)) != "preserved" {
		t.Fatalf("alias reenter-caller lost caller GIT_CONFIG_COUNT entry: code=%d out=%q err=%q", code, out, errOut)
	}
	if err := os.WriteFile(filepath.Join(repo, "file.txt"), []byte("alias-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, repo, baseEnv, "add", "file.txt")
	code, out, errOut = runSubprocess(t, repo, baseEnv, nil, gitLink, "reenter-commit")
	if code != 0 {
		t.Fatalf("alias reenter-commit failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, errOut := runSubprocess(t, repo, baseEnv, nil, gitLink,
		"-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD"); code != 0 {
		t.Fatalf("verify-commit after alias commit failed: code=%d err=%q", code, errOut)
	}

	// Cross-directory alias re-entry after `git -C` outside wsDir inherits the
	// outer invocation's transient config and signs cleanly.
	outsideRepo := filepath.Join(root, "outside-repo")
	mustRunGitBin(t, gitBin, root, baseEnv, "init", "-b", "main", outsideRepo)
	mustRunGitBin(t, gitBin, outsideRepo, baseEnv, "config", "user.name", sg.signName)
	mustRunGitBin(t, gitBin, outsideRepo, baseEnv, "config", "user.email", sg.signEmail)
	mustRunGitBin(t, gitBin, outsideRepo, baseEnv, "config", "gpg.format", "ssh")
	mustRunGitBin(t, gitBin, outsideRepo, baseEnv, "config", "user.signingKey", gwclient.GitSigningKeySentinel)
	mustRunGitBin(t, gitBin, outsideRepo, baseEnv, "config", "commit.gpgSign", "true")
	mustRunGitBin(t, gitBin, outsideRepo, baseEnv, "config", "alias.reenter-commit", "!PATH="+strconv.Quote(fullPATH)+" git commit -m 'outside signed'")
	if err := os.WriteFile(filepath.Join(outsideRepo, "o.txt"), []byte("outside\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mustRunGitBin(t, gitBin, outsideRepo, baseEnv, "add", "o.txt")
	code, out, errOut = runSubprocess(t, wsDir, baseEnv, nil, gitLink, "-C", outsideRepo, "reenter-commit")
	if code != 0 {
		t.Fatalf("cross-directory alias commit failed: code=%d out=%q err=%q", code, out, errOut)
	}
	if code, _, errOut := runSubprocess(t, outsideRepo, baseEnv, nil, gitBin,
		"-c", "gpg.ssh.allowedSignersFile="+allowedSigners, "verify-commit", "HEAD"); code != 0 {
		t.Fatalf("cross-directory alias commit was not signed with outer workspace key: code=%d err=%q", code, errOut)
	}

	// Empty BX_INTERNAL_GIT_ROUTED still counts as present -> pure passthrough.
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "alias.reenter-emptymarker", "!BX_INTERNAL_GIT_ROUTED='' PATH="+strconv.Quote(fullPATH)+" git config --get-all gpg.ssh.program")
	sg.resetCounts()
	code, out, errOut = runSubprocess(t, repo, baseEnv, nil, gitLink, "reenter-emptymarker")
	if code != 0 {
		t.Fatalf("alias reenter-emptymarker failed: code=%d out=%q err=%q", code, out, errOut)
	}
	progLines = strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(progLines) != 1 || progLines[0] != gwBin {
		t.Fatalf("alias reenter-emptymarker got %q, want single gpg.ssh.program %q", progLines, gwBin)
	}
	if sg.capsHits.Load() != 0 {
		t.Fatalf("empty-marker re-entry made %d capabilities calls, want 0 (lazy signing)", sg.capsHits.Load())
	}

	// Marker absent (unset) -> fresh outer invocation, still offline (0 caps calls).
	mustRunGitBin(t, gitBin, repo, baseEnv, "config", "alias.fresh-prog", "!unset BX_INTERNAL_GIT_ROUTED GIT_CONFIG_COUNT; PATH="+strconv.Quote(fullPATH)+" git config --get-all gpg.ssh.program")
	sg.resetCounts()
	code, out, errOut = runSubprocess(t, repo, baseEnv, nil, gitLink, "fresh-prog")
	if code != 0 {
		t.Fatalf("alias fresh-prog failed: code=%d out=%q err=%q", code, out, errOut)
	}
	progLines = strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(progLines) != 1 || progLines[0] != gwBin {
		t.Fatalf("alias fresh-prog got %q, want single gpg.ssh.program %q", progLines, gwBin)
	}
	if sg.capsHits.Load() != 0 {
		t.Fatalf("fresh invocation with marker absent made %d capabilities calls, want 0 (lazy signing)", sg.capsHits.Load())
	}
}

func copyExecutableFile(t *testing.T, src, dst string) {
	t.Helper()
	data, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, data, 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestArgv0DistinctCopyLoopGuard(t *testing.T) {
	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)

	dirA := filepath.Join(root, "copy-a")
	dirB := filepath.Join(root, "copy-b")
	workDir := filepath.Join(root, "work")
	homeDir := filepath.Join(root, "home")
	for _, d := range []string{dirA, dirB, workDir, homeDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}

	// Two distinct copies of gw (different inodes so os.SameFile is false)
	// pointing wrapped tool symlinks at each other in PATH.
	gwA := filepath.Join(dirA, "bx")
	gwB := filepath.Join(dirB, "bx")
	copyExecutableFile(t, gwBin, gwA)
	copyExecutableFile(t, gwBin, gwB)
	for _, tool := range []string{"aws", "git", "ssh"} {
		if err := os.Symlink(gwA, filepath.Join(dirA, tool)); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(gwB, filepath.Join(dirB, tool)); err != nil {
			t.Fatal(err)
		}
	}

	env := []string{
		"PATH=" + dirA + ":" + dirB,
		"HOME=" + homeDir,
		"LC_ALL=C",
		// No workspace: the search stops at the test's directory.
		gwclient.EnvCeilingDirs + "=" + wsguard.Ceiling(t, root),
	}

	for _, tc := range []struct {
		tool string
		args []string
	}{
		{"aws", []string{"--version"}},
		{"git", []string{"--version"}},
		{"ssh", []string{"-V"}},
	} {
		code, out, errOut := runSubprocess(t, workDir, env, nil, filepath.Join(dirA, tc.tool), tc.args...)
		if code == 0 || len(out) != 0 || !strings.Contains(string(errOut), "wrapper nesting limit exceeded") {
			t.Fatalf("distinct copies %s %v did not hit nesting guard: code=%d out=%q err=%q",
				tc.tool, tc.args, code, out, errOut)
		}
	}

	// Invalid BX_WRAP_DEPTH fails closed immediately.
	badEnv := append(slices.Clone(env), "BX_WRAP_DEPTH=not-a-number")
	code, out, errOut := runSubprocess(t, workDir, badEnv, nil, filepath.Join(dirA, "aws"), "--version")
	if code == 0 || len(out) != 0 || !strings.Contains(string(errOut), "invalid BX_WRAP_DEPTH") {
		t.Fatalf("invalid BX_WRAP_DEPTH did not fail closed: code=%d out=%q err=%q", code, out, errOut)
	}
}

func TestArgv0GitForeignSSHViaSymlink(t *testing.T) {
	gitBin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("git not found in PATH")
	}

	root := t.TempDir()
	gwBin := buildAWSFixtureGW(t, root)

	linkDir := filepath.Join(root, "links")
	realDir := filepath.Join(root, "real")
	homeDir := filepath.Join(root, "home")
	repo := filepath.Join(root, "repo")
	for _, d := range []string{linkDir, realDir, homeDir} {
		if err := os.Mkdir(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, tool := range []string{"git", "ssh"} {
		if err := os.Symlink(gwBin, filepath.Join(linkDir, tool)); err != nil {
			t.Fatal(err)
		}
	}

	// Fake real ssh logs its args and exits non-zero so git ls-remote terminates cleanly.
	sshLog := filepath.Join(root, "ssh.log")
	fakeSSH := filepath.Join(realDir, "ssh")
	sshScript := "#!/bin/sh\nprintf 'SSH_ARGS:%s\\n' \"$*\" >> " + strconv.Quote(sshLog) + "\nexit 23\n"
	if err := os.WriteFile(fakeSSH, []byte(sshScript), 0o700); err != nil {
		t.Fatal(err)
	}

	env := signBaseEnv(homeDir, linkDir+":"+realDir+":"+filepath.Dir(gitBin)+":/usr/bin:/bin", "/dev/null")
	mustRunGitBin(t, gitBin, root, env, "init", "-b", "main", repo)
	// Configure file-scope core.sshCommand with shell syntax calling `ssh` via PATH.
	// This exercises both lookupFileCoreSSHCommand skipping linkDir/git and
	// /bin/sh -> linkDir/ssh -> bx ssh (foreign) -> realDir/ssh without looping.
	mustRunGitBin(t, gitBin, repo, env, "config", "core.sshCommand", "ssh -i /fake/foreign-key")

	code, _, _ := runSubprocess(t, repo, env, nil, filepath.Join(linkDir, "git"), "ls-remote", "ssh://user@foreign.invalid/org/repo.git")
	if code == 0 {
		t.Fatal("expected non-zero exit from fake ssh")
	}
	data, err := os.ReadFile(sshLog)
	if err != nil {
		t.Fatalf("fake real ssh was not invoked: %v", err)
	}
	if !strings.Contains(string(data), "-i /fake/foreign-key") || !strings.Contains(string(data), "user@foreign.invalid") {
		t.Fatalf("unexpected fake ssh invocation log: %q", string(data))
	}
}

func TestBXNativeToolParity(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	bxBin := buildAWSFixtureGW(t, root)

	env := awsFixtureEnv(root, "/usr/bin:/bin")
	bxVer := runAWSFixture(t, bxBin, root, env, []string{"--version"}, "")
	if exitCode(bxVer.code) != exitOK || bxVer.stderr != "" || !strings.HasPrefix(bxVer.stdout, "bx ") {
		t.Fatalf("bx --version = %+v", bxVer)
	}
	bxBad := runAWSFixture(t, bxBin, root, env, []string{"nonexistent-subcmd"}, "")
	if exitCode(bxBad.code) != exitUsage {
		t.Fatalf("unexpected usage exit: %+v", bxBad)
	}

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
		explicit := runAWSFixture(t, bxBin, root, toolEnv, append([]string{tc.tool}, tc.args...), "")
		if explicit != native {
			t.Fatalf("bx %s mismatch: bx=%+v native=%+v", tc.tool, explicit, native)
		}
	}
}

func TestNoWorkspaceMigrationCommand(t *testing.T) {
	var out, stderr bytes.Buffer
	code := runMain(t.Context(), []string{"bx", "migrate-workspace"}, t.TempDir(), func(string) string { return "" }, &out, &stderr, time.Now)
	if code != exitUsage {
		t.Fatalf("exit %d, stderr %s", code, stderr.String())
	}
}
