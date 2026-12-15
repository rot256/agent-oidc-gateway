//go:build e2e

package e2e_test

import (
	"bytes"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// TestIntegrationGWSkill runs the real gw binary's skill command, without
// enrollment, as an operator installing or updating the agent skill would.
func TestIntegrationGWSkill(t *testing.T) {
	const installedSkillName = "bx-github-ssh-cloud-access"
	root := t.TempDir()
	gw := buildRunGW(t, root)
	want := repoSkillFiles(t)
	intentText := want["intent-first/SKILL.md"]
	delete(want, "intent-first/SKILL.md")
	intentFiles := maps.Clone(want)
	intentFiles["SKILL.md"] = intentText
	env := []string{"PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=" + filepath.Join(root, "home"), "BX_DIR=" + filepath.Join(root, "gw-state")}

	run := func(t *testing.T, dir string, args ...string) (int, string, string) {
		t.Helper()
		cmd := exec.CommandContext(t.Context(), gw, args...)
		cmd.Dir = dir
		cmd.Env = env
		var out, errOut bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errOut
		err := cmd.Run()
		code := 0
		if exit, ok := err.(*exec.ExitError); ok {
			code = exit.ExitCode()
		} else if err != nil {
			t.Fatal(err)
		}
		return code, out.String(), errOut.String()
	}
	installed := func(t *testing.T, dir string, want map[string]string) {
		t.Helper()
		got := treeFiles(t, dir)
		if len(got) != len(want) {
			t.Errorf("%s holds %d files, want the %d skill files", dir, len(got), len(want))
		}
		for name, text := range want {
			if got[name] != text {
				t.Errorf("%s/%s differs from skill/%s", dir, name, name)
			}
		}
		entries, err := os.ReadDir(filepath.Dir(dir))
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range entries {
			if strings.Contains(e.Name(), ".tmp-") {
				t.Errorf("leftover temporary directory %s next to %s", e.Name(), dir)
			}
		}
	}
	oldCopy := func(t *testing.T, dir string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, "references"), 0o755); err != nil {
			t.Fatal(err)
		}
		for name, text := range map[string]string{"SKILL.md": "old\n", "references/obsolete.md": "stale\n"} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
				t.Fatal(err)
			}
		}
	}

	t.Run("print", func(t *testing.T) {
		code, out, errOut := run(t, root, "skill")
		if code != 0 || out != want["SKILL.md"] || errOut != "" {
			t.Fatalf("gw skill: exit %d, stderr %q, stdout is SKILL.md: %v", code, errOut, out == want["SKILL.md"])
		}
	})
	t.Run("fresh relative directory", func(t *testing.T) {
		base := t.TempDir()
		if code, out, errOut := run(t, base, "skill", "install", filepath.Join("skills", installedSkillName)); code != 0 || out != "" || errOut != "" {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
		}
		installed(t, filepath.Join(base, "skills", installedSkillName), want)
	})
	t.Run("switch between skill variants", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), installedSkillName)
		for _, tc := range []struct {
			args  []string
			files map[string]string
		}{
			{[]string{"skill", "install", dir}, want},
			{[]string{"skill", "install", "--intent-first", dir}, intentFiles},
			{[]string{"skill", "install", dir}, want},
		} {
			if code, out, errOut := run(t, root, tc.args...); code != 0 || out != "" || errOut != "" {
				t.Fatalf("%v: exit %d, stdout %q, stderr %q", tc.args, code, out, errOut)
			}
			installed(t, dir, tc.files)
		}
	})
	t.Run("update an earlier install", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), installedSkillName)
		oldCopy(t, dir)
		if code, _, errOut := run(t, root, "skill", "install", dir); code != 0 || errOut != "" {
			t.Fatalf("exit %d, stderr %q", code, errOut)
		}
		installed(t, dir, want)
	})
	t.Run("current empty directory", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), installedSkillName)
		if err := os.Mkdir(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := run(t, dir, "skill", "install", ".")
		if code != 0 || out != "" || errOut != "bx skill install: installed; your current directory was the old copy, so run: cd '"+dir+"'\n" {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
		}
		installed(t, dir, want)
	})
	t.Run("current earlier install", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), installedSkillName)
		oldCopy(t, dir)
		if code, _, errOut := run(t, dir, "skill", "install", "."); code != 0 || !strings.Contains(errOut, "your current directory was the old copy") {
			t.Fatalf("exit %d, stderr %q", code, errOut)
		}
		installed(t, dir, want)
	})
	t.Run("read-only old copy", func(t *testing.T) {
		base := t.TempDir()
		dir := filepath.Join(base, installedSkillName)
		oldCopy(t, dir)
		refs := filepath.Join(dir, "references")
		if err := os.Chmod(refs, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			_ = filepath.WalkDir(base, func(p string, _ fs.DirEntry, _ error) error { _ = os.Chmod(p, 0o755); return nil })
		})
		if os.WriteFile(filepath.Join(refs, "probe"), nil, 0o644) == nil {
			t.Skip("running with permission to write a read-only directory")
		}
		if code, _, errOut := run(t, root, "skill", "install", dir); code != 0 || errOut != "" {
			t.Fatalf("exit %d, stderr %q", code, errOut)
		}
		installed(t, dir, want)
		_ = filepath.WalkDir(base, func(p string, d fs.DirEntry, err error) error {
			if err == nil && d.Name() == "obsolete.md" {
				t.Errorf("stale file remains at %s", p)
			}
			return nil
		})
	})
	t.Run("refuses a directory that is not a skill", func(t *testing.T) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "keep.txt"), []byte("keep\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		code, out, errOut := run(t, root, "skill", "install", dir)
		if code != 1 || out != "" || errOut != "bx skill install: "+dir+" is not empty and has no SKILL.md; not replacing it\n" {
			t.Fatalf("exit %d, stdout %q, stderr %q", code, out, errOut)
		}
		if got := treeFiles(t, dir); len(got) != 1 || got["keep.txt"] != "keep\n" {
			t.Errorf("refused directory changed: %v", got)
		}
	})
	t.Run("unwritable parent", func(t *testing.T) {
		parent := t.TempDir()
		if err := os.Chmod(parent, 0o555); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(parent, 0o755) })
		if os.WriteFile(filepath.Join(parent, "probe"), nil, 0o644) == nil {
			t.Skip("running with permission to write a read-only directory")
		}
		code, _, errOut := run(t, root, "skill", "install", filepath.Join(parent, installedSkillName))
		if code != 1 || !strings.HasPrefix(errOut, "bx skill install: ") {
			t.Fatalf("exit %d, stderr %q", code, errOut)
		}
		if entries, _ := os.ReadDir(parent); len(entries) != 0 {
			t.Errorf("failed install left %d entries in %s", len(entries), parent)
		}
	})
}

// repoSkillFiles maps each file of the skill in the repository (skill/,
// without its Go source) to its contents.
func repoSkillFiles(t *testing.T) map[string]string {
	t.Helper()
	files := treeFiles(t, filepath.Join("..", "skill"))
	for name := range files {
		if strings.HasSuffix(name, ".go") {
			delete(files, name)
		}
	}
	return files
}

// treeFiles maps each regular file under dir, by slash-separated relative
// path, to its contents.
func treeFiles(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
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
