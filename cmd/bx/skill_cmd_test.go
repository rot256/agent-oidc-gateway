package main

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	gwskill "github.com/rot256/agent-oidc-gateway/skill"
)

const installedSkillName = "bx-github-ssh-cloud-access"

func runSkillCLI(t *testing.T, cwd string, args ...string) (exitCode, string, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := run(context.Background(), append([]string{"skill"}, args...), cwd,
		func(string) string { return "" }, &out, &errOut, time.Now)
	return code, out.String(), errOut.String()
}

// skillDirAbs is skillDir as an absolute path, for tests that change the
// working directory.
var skillDirAbs = func() string {
	dir, err := filepath.Abs(skillDir)
	if err != nil {
		panic(err)
	}
	return dir
}()

// diskSkillFiles maps each default skill file in the repository (SKILL.md and
// references/*.md under skill/, excluding Go source and intent-first/) to its
// contents.
func diskSkillFiles(t *testing.T) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(skillDirAbs, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			if d.Name() == "intent-first" {
				return filepath.SkipDir
			}
			return nil
		}
		if strings.HasSuffix(p, ".go") {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(skillDirAbs, p)
		files[filepath.ToSlash(rel)] = string(raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func diskIntentFirstSkillFiles(t *testing.T) map[string]string {
	t.Helper()
	files := diskSkillFiles(t)
	raw, err := os.ReadFile(filepath.Join(skillDirAbs, "intent-first", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	files["SKILL.md"] = string(raw)
	return files
}

// installedFiles maps each file under dir to its contents, failing on
// anything that is neither a regular file nor a directory.
func installedFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if !d.Type().IsRegular() {
			t.Errorf("%s is not a regular file", p)
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		files[filepath.ToSlash(rel)] = string(raw)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func assertSkillInstalled(t *testing.T, dir string) {
	t.Helper()
	assertSkillFilesMatch(t, dir, diskSkillFiles(t))
}

func assertIntentFirstSkillInstalled(t *testing.T, dir string) {
	t.Helper()
	assertSkillFilesMatch(t, dir, diskIntentFirstSkillFiles(t))
}

func assertSkillFilesMatch(t *testing.T, dir string, want map[string]string) {
	t.Helper()
	got := installedFiles(t, dir)
	if len(got) != len(want) {
		t.Errorf("installed %d files %q, want the %d skill files", len(got), keys(got), len(want))
	}
	for name, text := range want {
		if got[name] != text {
			t.Errorf("installed %s differs from expected skill/%s", name, name)
		}
	}
}

func keys(m map[string]string) []string {
	var k []string
	for name := range m {
		k = append(k, name)
	}
	slices.Sort(k)
	return k
}

// assertNoTempDirs checks that an install left no temporary directory next
// to its target.
func assertNoTempDirs(t *testing.T, parent string) {
	t.Helper()
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp-") {
			t.Errorf("leftover temporary directory %s", e.Name())
		}
	}
}

func TestSkillPrintsSKILLMD(t *testing.T) {
	want, err := os.ReadFile(filepath.Join(skillDir, "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runSkillCLI(t, t.TempDir())
	if !strings.HasPrefix(out, "---\nname: "+installedSkillName+"\n") {
		t.Fatalf("gw skill output must name %q in the frontmatter", installedSkillName)
	}
	if code != exitOK || out != string(want) || errOut != "" {
		t.Fatalf("gw skill: exit %d, stderr %q, stdout equal to SKILL.md: %v", code, errOut, out == string(want))
	}
}

func TestSkillIntentFirstPrintAndInstall(t *testing.T) {
	if err := fstest.TestFS(gwskill.IntentFirstFS(), "SKILL.md", "references/requests.md"); err != nil {
		t.Fatalf("IntentFirstFS failed fstest.TestFS: %v", err)
	}
	wantAlt, err := os.ReadFile(filepath.Join(skillDir, "intent-first", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errOut := runSkillCLI(t, t.TempDir(), "--intent-first")
	if code != exitOK || out != string(wantAlt) || errOut != "" {
		t.Fatalf("bx skill --intent-first: exit %d, stderr %q, matches: %v", code, errOut, out == string(wantAlt))
	}

	root := t.TempDir()
	dir := filepath.Join(root, installedSkillName)
	// Install default first, then replace with --intent-first, then replace back with default.
	if code, _, errOut := runSkillCLI(t, root, "install", dir); code != exitOK {
		t.Fatalf("install default: exit %d stderr %q", code, errOut)
	}
	assertSkillInstalled(t, dir)

	if code, _, errOut := runSkillCLI(t, root, "install", "--intent-first", dir); code != exitOK {
		t.Fatalf("install --intent-first over default: exit %d stderr %q", code, errOut)
	}
	assertIntentFirstSkillInstalled(t, dir)
	assertNoTempDirs(t, root)

	if code, _, errOut := runSkillCLI(t, root, "install", dir); code != exitOK {
		t.Fatalf("install default over --intent-first: exit %d stderr %q", code, errOut)
	}
	assertSkillInstalled(t, dir)
	assertNoTempDirs(t, root)
}

func TestSkillInstallNewDirectory(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "skills", installedSkillName) // parent does not exist yet
	if code, out, errOut := runSkillCLI(t, root, "install", dir); code != exitOK || out != "" || errOut != "" {
		t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	assertSkillInstalled(t, dir)
	assertNoTempDirs(t, filepath.Dir(dir))
	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm()&0o055 != 0o055 {
		t.Errorf("installed directory mode = %v, %v; want readable by all", info.Mode(), err)
	}
}

func TestSkillInstallRelativeDirectory(t *testing.T) {
	root := t.TempDir()
	if code, _, errOut := runSkillCLI(t, root, "install", installedSkillName); code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	assertSkillInstalled(t, filepath.Join(root, installedSkillName))
}

func TestSkillInstallReplacesEarlierInstall(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, installedSkillName)
	if err := os.MkdirAll(filepath.Join(dir, "references", "old"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"SKILL.md":                     "old skill\n",
		"references/github.md":         "old page\n",
		"references/removed.md":        "a page a newer version dropped\n",
		"references/old/stale.md":      "stale\n",
		"notes-from-an-old-version.md": "stale\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if code, _, errOut := runSkillCLI(t, root, "install", dir); code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	assertSkillInstalled(t, dir)
	assertNoTempDirs(t, root)
	// A second install over the first is the usual update.
	if code, _, errOut := runSkillCLI(t, root, "install", dir); code != exitOK {
		t.Fatalf("second install: exit %d, stderr %q", code, errOut)
	}
	assertSkillInstalled(t, dir)
	assertNoTempDirs(t, root)
}

func TestSkillInstallIntoEmptyDirectory(t *testing.T) {
	dir := t.TempDir()
	if code, _, errOut := runSkillCLI(t, dir, "install", dir); code != exitOK {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	assertSkillInstalled(t, dir)
}

func TestSkillInstallRefusesOtherTargets(t *testing.T) {
	root := t.TempDir()
	notSkill := filepath.Join(root, "home")
	if err := os.MkdirAll(notSkill, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(notSkill, "important.txt"), []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	skillMDDir := filepath.Join(root, "skillmd-is-a-dir")
	if err := os.MkdirAll(filepath.Join(skillMDDir, "SKILL.md"), 0o755); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, []byte("keep\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(notSkill, link); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct{ target, want string }{
		{notSkill, "is not empty and has no SKILL.md; not replacing it"},
		{skillMDDir, "is not empty and has no SKILL.md; not replacing it"},
		{file, "is not a directory"},
		{link, "is not a directory"},
	} {
		code, out, errOut := runSkillCLI(t, root, "install", tc.target)
		if code != exitError || out != "" || errOut != "bx skill install: "+tc.target+" "+tc.want+"\n" {
			t.Errorf("install %s: exit %d, stdout %q, stderr %q", tc.target, code, out, errOut)
		}
	}
	if got := installedFiles(t, notSkill); len(got) != 1 || got["important.txt"] != "keep\n" {
		t.Errorf("refused directory changed: %q", keys(got))
	}
	if raw, err := os.ReadFile(file); err != nil || string(raw) != "keep\n" {
		t.Errorf("refused file changed: %q, %v", raw, err)
	}
	if target, err := os.Readlink(link); err != nil || target != notSkill {
		t.Errorf("refused link changed: %q, %v", target, err)
	}
	assertNoTempDirs(t, root)
}

func TestSkillInstallUnwritableParent(t *testing.T) {
	root := t.TempDir()
	if err := os.Chmod(root, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(root, 0o755) })
	if os.WriteFile(filepath.Join(root, "probe"), nil, 0o644) == nil {
		t.Skip("running with permission to write a read-only directory")
	}
	code, _, errOut := runSkillCLI(t, root, "install", filepath.Join(root, installedSkillName))
	if code != exitError || !strings.HasPrefix(errOut, "bx skill install: ") {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	if _, err := os.Lstat(filepath.Join(root, installedSkillName)); err == nil {
		t.Error("install into an unwritable parent created the target")
	}
}

func TestSkillUsage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"install"}, "bx skill install: expected one directory; run \"bx skill --help\" for usage\n"},
		{[]string{"install", "a", "b"}, "bx skill install: expected one directory; run \"bx skill --help\" for usage\n"},
		{[]string{"print"}, "bx skill: unknown subcommand; run \"bx skill --help\" for usage\n"},
		{[]string{"--force"}, "bx skill: invalid flags; run \"bx skill --help\" for usage\n"},
	} {
		code, out, errOut := runSkillCLI(t, t.TempDir(), tc.args...)
		if code != exitUsage || out != "" || errOut != tc.want {
			t.Errorf("bx skill %q: exit %d, stdout %q, stderr %q, want exit %d, %q", tc.args, code, out, errOut, exitUsage, tc.want)
		}
	}
	for _, args := range [][]string{{"skill", "--help"}, {"help", "skill"}} {
		var out, errOut bytes.Buffer
		code := run(context.Background(), args, t.TempDir(), func(string) string { return "" }, &out, &errOut, time.Now)
		if code != exitOK || !strings.HasPrefix(out.String(), "Usage: bx skill [--intent-first]\n       bx skill install [--intent-first] <dir>\n") || !strings.Contains(out.String(), "~/.claude/skills/"+installedSkillName) || errOut.Len() != 0 {
			t.Errorf("bx %q: exit %d, stdout %q, stderr %q", args, code, out.String(), errOut.String())
		}
	}
	var out bytes.Buffer
	printUsage(&out, nil)
	if !strings.Contains(out.String(), "  skill [install <dir>]") {
		t.Errorf("gw --help does not list gw skill:\n%s", out.String())
	}
}

func TestUsageDocumentsCapsFullAndExitCode13(t *testing.T) {
	var out bytes.Buffer
	printUsage(&out, nil)
	text := out.String()
	for _, want := range []string{
		"  caps [--full] [--json]",
		"  13  ",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("bx --help missing %q:\n%s", want, text)
		}
	}
}
