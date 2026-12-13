package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	gwskill "github.com/rot256/agent-oidc-gateway/skill"
	"golang.org/x/sys/unix"
)

// Errors from gw skill install. The target directory is replaced only when
// it is absent, empty or an earlier skill install (it has a SKILL.md), so a
// mistyped path such as a home directory is never deleted.
var (
	errSkillTargetNotDir   = errors.New("is not a directory")
	errSkillTargetNotSkill = errors.New("is not empty and has no SKILL.md; not replacing it")
)

func printSkillUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: gw skill")
	fmt.Fprintln(w, "       gw skill install <dir>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Print the gw agent skill (SKILL.md) built into this gw, or install the whole")
	fmt.Fprintln(w, "skill (SKILL.md and references/) as the directory <dir>, for example")
	fmt.Fprintln(w, "~/.claude/skills/gw. An existing <dir> is replaced in one step, so no file")
	fmt.Fprintln(w, "of an older version remains; it must be empty or an earlier install (it has")
	fmt.Fprintln(w, "a SKILL.md). Missing parent directories are created.")
}

func runSkill(_ context.Context, args []string, opts cliOptions) int {
	pf, errMsg, ok := parseInterspersedFlags(args, nil)
	if !ok {
		fmt.Fprintf(opts.stderr, "gw skill: %s; run \"gw skill --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printSkillUsage(opts.stdout)
		return exitOK
	}
	switch {
	case len(pf.positional) == 0:
		text, err := fs.ReadFile(gwskill.FS(), "SKILL.md")
		if err != nil {
			fmt.Fprintf(opts.stderr, "gw skill: %v\n", err)
			return exitError
		}
		if _, err := opts.stdout.Write(text); err != nil {
			fmt.Fprintf(opts.stderr, "gw skill: %v\n", err)
			return exitError
		}
		return exitOK
	case pf.positional[0] == "install" && len(pf.positional) == 2:
		dir := pf.positional[1]
		if !filepath.IsAbs(dir) {
			dir = filepath.Join(opts.cwd, dir)
		}
		if err := installSkill(gwskill.FS(), filepath.Clean(dir)); err != nil {
			fmt.Fprintf(opts.stderr, "gw skill install: %v\n", err)
			return exitError
		}
		return exitOK
	case pf.positional[0] == "install":
		fmt.Fprintln(opts.stderr, "gw skill install: expected one directory; run \"gw skill --help\" for usage")
		return exitUsage
	default:
		fmt.Fprintln(opts.stderr, "gw skill: unknown subcommand; run \"gw skill --help\" for usage")
		return exitUsage
	}
}

// installSkill writes every file of src into a new temporary directory next
// to dir, then moves it into place: a plain rename when dir is absent, or an
// atomic exchange (renameat2 RENAME_EXCHANGE) with the existing dir, whose
// old contents are then removed. Readers see either the old or the new
// skill, never a mix.
func installSkill(src fs.FS, dir string) error {
	replace, err := checkSkillTarget(dir)
	if err != nil {
		return err
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return err
	}
	tmp, err := os.MkdirTemp(parent, "."+filepath.Base(dir)+".tmp-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp) // after an exchange it holds the old skill
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if err := copySkillFiles(src, tmp); err != nil {
		return err
	}
	if !replace {
		return os.Rename(tmp, dir)
	}
	if err := unix.Renameat2(unix.AT_FDCWD, tmp, unix.AT_FDCWD, dir, unix.RENAME_EXCHANGE); err != nil {
		return &os.LinkError{Op: "exchange", Old: tmp, New: dir, Err: err}
	}
	return nil
}

// checkSkillTarget reports whether dir exists and may be replaced.
func checkSkillTarget(dir string) (bool, error) {
	info, err := os.Lstat(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !info.IsDir() {
		return false, fmt.Errorf("%s %w", dir, errSkillTargetNotDir)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return false, err
	}
	if len(entries) == 0 {
		return true, nil
	}
	skillMD, err := os.Lstat(filepath.Join(dir, "SKILL.md"))
	if err != nil || !skillMD.Mode().IsRegular() {
		return false, fmt.Errorf("%s %w", dir, errSkillTargetNotSkill)
	}
	return true, nil
}

func copySkillFiles(src fs.FS, dst string) error {
	return fs.WalkDir(src, ".", func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == "." {
			return err
		}
		target := filepath.Join(dst, filepath.FromSlash(p))
		if d.IsDir() {
			return os.Mkdir(target, 0o755)
		}
		data, err := fs.ReadFile(src, p)
		if err != nil {
			return err
		}
		return os.WriteFile(target, data, 0o644)
	})
}
