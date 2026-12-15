package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	gwskill "github.com/rot256/agent-oidc-gateway/skill"
)

// Errors from bx skill install. The target directory is replaced only when
// it is absent, empty or an earlier skill install (it has a SKILL.md), so a
// mistyped path such as a home directory is never deleted.
var (
	errSkillTargetNotDir   = errors.New("is not a directory")
	errSkillTargetNotSkill = errors.New("is not empty and has no SKILL.md; not replacing it")
)

var skillFlagSpecs = []flagSpec{
	{name: "intent-first", kind: flagBool},
}

func printSkillUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: bx skill [--intent-first]")
	fmt.Fprintln(w, "       bx skill install [--intent-first] <dir>")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Print the bx agent skill (SKILL.md) built into this bx, or install the whole")
	fmt.Fprintln(w, "skill (SKILL.md and references/) into <dir>. For example, use")
	fmt.Fprintln(w, "~/.claude/skills/bx-github-ssh-cloud-access.")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "Options:")
	fmt.Fprintln(w, "  --intent-first  Use the alternative intent-first skill instead of the")
	fmt.Fprintln(w, "                  default permission-by-permission skill")
	fmt.Fprintln(w, "")
	fmt.Fprintln(w, "An existing <dir> must be empty or contain SKILL.md. The new copy")
	fmt.Fprintln(w, "replaces it in one step (so switching between default and --intent-first")
	fmt.Fprintln(w, "replaces the other). Missing parent directories are created.")
	fmt.Fprintln(w, "To install into the current directory, run bx skill install . and")
	fmt.Fprintln(w, "then cd into the directory again.")
}

func runSkill(_ context.Context, args []string, opts cliOptions) exitCode {
	pf, errMsg, ok := parseInterspersedFlags(args, skillFlagSpecs)
	if !ok {
		fmt.Fprintf(opts.stderr, "bx skill: %s; run \"bx skill --help\" for usage\n", errMsg)
		return exitUsage
	}
	if pf.help {
		printSkillUsage(opts.stdout)
		return exitOK
	}
	srcFS := gwskill.FS()
	if pf.bools["intent-first"] {
		srcFS = gwskill.IntentFirstFS()
	}
	switch {
	case len(pf.positional) == 0:
		text, err := fs.ReadFile(srcFS, "SKILL.md")
		if err != nil {
			fmt.Fprintf(opts.stderr, "bx skill: %v\n", err)
			return exitError
		}
		if _, err := opts.stdout.Write(text); err != nil {
			fmt.Fprintf(opts.stderr, "bx skill: %v\n", err)
			return exitError
		}
		return exitOK
	case pf.positional[0] == "install" && len(pf.positional) == 2:
		dir, err := skillTargetPath(opts.cwd, pf.positional[1])
		if err != nil {
			fmt.Fprintf(opts.stderr, "bx skill install: %v\n", err)
			return exitError
		}
		// A shell whose working directory is the replaced directory (or is
		// inside it) still sits in the old copy, which is now deleted.
		inside := cwdWithin(dir)
		if err := installSkill(srcFS, dir); err != nil {
			fmt.Fprintf(opts.stderr, "bx skill install: %v\n", err)
			return exitError
		}
		if inside {
			fmt.Fprintf(opts.stderr, "bx skill install: installed; your current directory was the old copy, so run: cd %s\n", skillShellQuote(dir))
		}
		return exitOK
	case pf.positional[0] == "install":
		fmt.Fprintln(opts.stderr, "bx skill install: expected one directory; run \"bx skill --help\" for usage")
		return exitUsage
	default:
		fmt.Fprintln(opts.stderr, "bx skill: unknown subcommand; run \"bx skill --help\" for usage")
		return exitUsage
	}
}

// skillTargetPath returns the absolute, clean path of the install target.
// A relative path resolves against cwd, or against the process's working
// directory when cwd is empty (as in the bx binary), so "." names a real
// directory beside which the new copy is staged.
func skillTargetPath(cwd, dir string) (string, error) {
	if !filepath.IsAbs(dir) {
		if cwd == "" {
			wd, err := os.Getwd()
			if err != nil {
				return "", err
			}
			cwd = wd
		}
		dir = filepath.Join(cwd, dir)
	}
	dir = filepath.Clean(dir)
	if filepath.Dir(dir) == dir {
		return "", fmt.Errorf("%s %w", dir, errSkillTargetNotSkill)
	}
	return dir, nil
}

// cwdWithin reports whether the process's working directory is dir or lies
// inside it.
func cwdWithin(dir string) bool {
	wd, err := os.Getwd()
	if err != nil {
		return false
	}
	wd, err = filepath.EvalSymlinks(wd)
	if err != nil {
		return false
	}
	target, err := filepath.EvalSymlinks(dir)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(target, wd)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func skillShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'"'"'`) + "'"
}

// skillLeftoverError reports an install that finished, with the new skill
// at Dir, but whose old copy at Leftover could not be removed.
type skillLeftoverError struct {
	Dir, Leftover string
	Err           error
}

func (e *skillLeftoverError) Error() string {
	return fmt.Sprintf("installed the skill at %s, but could not remove the old copy at %s: %v; remove it yourself",
		e.Dir, e.Leftover, e.Err)
}

func (e *skillLeftoverError) Unwrap() error { return e.Err }

// installSkill writes every file of src into a new temporary directory next
// to dir, then moves it into place: a plain rename when dir is absent, or an
// atomic exchange with the existing dir, whose
// old contents are then removed. Readers see either the old or the new
// skill, never a mix. Every failure is returned: before the move, after
// removing the staged copy; after an exchange whose old copy cannot be
// removed, as a *skillLeftoverError that names it.
func installSkill(src fs.FS, dir string) (err error) {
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
	moved := false
	defer func() {
		if moved {
			return
		}
		if rmErr := removeTree(tmp); rmErr != nil {
			err = errors.Join(err, fmt.Errorf("could not remove the staged copy at %s: %w", tmp, rmErr))
		}
	}()
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	if err := copySkillFiles(src, tmp); err != nil {
		return err
	}
	if !replace {
		if err := os.Rename(tmp, dir); err != nil {
			return err
		}
		moved = true
		return nil
	}
	if err := exchangeSkillDirs(tmp, dir); err != nil {
		return &os.LinkError{Op: "exchange", Old: tmp, New: dir, Err: err}
	}
	moved = true // tmp now holds the old skill
	if err := removeOldSkill(tmp); err != nil {
		return &skillLeftoverError{Dir: dir, Leftover: tmp, Err: err}
	}
	return nil
}

// removeOldSkill removes the old copy after an exchange; tests replace it
// to make the removal fail.
var removeOldSkill = removeTree

// removeTree removes path and everything under it. An old skill copy may
// contain directories without write permission (made read-only by its
// owner), which RemoveAll cannot empty; on failure those directories get
// owner write and search permission and the removal is retried.
func removeTree(path string) error {
	if os.RemoveAll(path) == nil {
		return nil
	}
	_ = filepath.WalkDir(path, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			if info, infoErr := d.Info(); infoErr == nil {
				_ = os.Chmod(p, info.Mode().Perm()|0o700)
			}
		}
		return nil
	})
	return os.RemoveAll(path)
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
