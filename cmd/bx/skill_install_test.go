package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The gw binary passes an empty cwd, so these run the command the same way,
// from inside the process's working directory.

func TestSkillInstallCurrentEmptyDirectory(t *testing.T) {
	dir := filepath.Join(t.TempDir(), installedSkillName)
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	code, out, errOut := runSkillCLI(t, "", "install", ".")
	if code != exitOK || out != "" {
		t.Fatalf("gw skill install . in an empty directory: exit %d, stdout %q, stderr %q", code, out, errOut)
	}
	assertSkillInstalled(t, dir)
	assertNoTempDirs(t, filepath.Dir(dir))
	if want := "bx skill install: installed; your current directory was the old copy, so run: cd '" + dir + "'\n"; errOut != want {
		t.Errorf("stderr %q, want %q", errOut, want)
	}
}

func TestSkillInstallCurrentEarlierInstall(t *testing.T) {
	dir := filepath.Join(t.TempDir(), installedSkillName)
	if err := os.MkdirAll(filepath.Join(dir, "references"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"SKILL.md": "old\n", "references/obsolete.md": "stale\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(filepath.Join(dir, "references"))
	if code, _, errOut := runSkillCLI(t, "", "install", ".."); code != exitOK || !strings.Contains(errOut, "your current directory was the old copy") {
		t.Fatalf("gw skill install .. from inside the old copy: exit %d, stderr %q", code, errOut)
	}
	assertSkillInstalled(t, dir)
	assertNoTempDirs(t, filepath.Dir(dir))
}

func TestSkillInstallRelativeToWorkingDirectory(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	if code, _, errOut := runSkillCLI(t, "", "install", filepath.Join("skills", installedSkillName)); code != exitOK || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	assertSkillInstalled(t, filepath.Join(root, "skills", installedSkillName))
	assertNoTempDirs(t, filepath.Join(root, "skills"))
}

// An old copy with a read-only directory is still replaced completely: no
// stale file remains, in the target or in a leftover temporary directory.
func TestSkillInstallReplacesReadOnlyOldCopy(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "skills", installedSkillName)
	refs := filepath.Join(dir, "references")
	if err := os.MkdirAll(refs, 0o755); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"SKILL.md": "old\n", "references/obsolete.md": "stale\n"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(refs, 0o555); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_ = filepath.WalkDir(root, func(p string, _ os.DirEntry, _ error) error { _ = os.Chmod(p, 0o755); return nil })
	})
	if os.WriteFile(filepath.Join(refs, "probe"), nil, 0o644) == nil {
		t.Skip("running with permission to write a read-only directory")
	}
	code, _, errOut := runSkillCLI(t, root, "install", dir)
	if code != exitOK || errOut != "" {
		t.Fatalf("exit %d, stderr %q", code, errOut)
	}
	assertSkillInstalled(t, dir)
	assertNoTempDirs(t, filepath.Dir(dir))
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.Name() == "obsolete.md" {
			t.Errorf("stale file remains at %s", p)
		}
		return nil
	})
}

// An exchange whose old copy cannot be removed is reported as a failure that
// says the new skill is installed and names the leftover directory.
func TestSkillInstallReportsLeftoverOldCopy(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, installedSkillName)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte("old\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var leftover string
	removeOldSkill = func(p string) error {
		leftover = p
		return os.ErrPermission
	}
	t.Cleanup(func() { removeOldSkill = removeTree })
	code, out, errOut := runSkillCLI(t, root, "install", dir)
	want := "bx skill install: installed the skill at " + dir + ", but could not remove the old copy at " +
		leftover + ": permission denied; remove it yourself\n"
	if code != exitError || out != "" || errOut != want {
		t.Fatalf("exit %d, stdout %q, stderr %q, want exit %d, %q", code, out, errOut, exitError, want)
	}
	assertSkillInstalled(t, dir)
	if raw, err := os.ReadFile(filepath.Join(leftover, "SKILL.md")); err != nil || string(raw) != "old\n" {
		t.Errorf("leftover %s does not hold the old copy: %q, %v", leftover, raw, err)
	}
}
